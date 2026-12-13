package agents

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/authz"
	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
)

// Limits. They are far above any realistic deployment and exist to bound what
// a startup file can make the process do.
const (
	MaxFileBytes     = 256 << 10
	MaxAgents        = 64
	MaxKeysPerAgent  = 4
	MaxToolsPerAgent = 64

	// SupportedVersion is the only agents_version this code understands.
	SupportedVersion = 1

	maxStringBytes = 256
	// document object, agents array, agent object, keys/tools array, key object.
	maxDepth = 5
)

// Field names of the agent file.
const (
	fieldVersion = "agents_version"
	fieldAgents  = "agents"
	fieldAgentID = "agent_id"
	fieldKeys    = "keys"
	fieldTools   = "tools"
	fieldKeyID   = "key_id"
	fieldHash    = "hash"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func parseLimits() canonical.Limits {
	return canonical.Limits{
		MaxDepth:       maxDepth,
		MaxStringBytes: maxStringBytes,
		MaxArrayLen:    MaxAgents, // also bounds keys and tools: both are smaller or equal
		MaxInputBytes:  MaxFileBytes,
	}
}

// Directory is the result of loading the agent configuration: one Authenticator
// that knows credentials but no permissions, and one Authorizer that knows
// permissions but no credentials. Both are immutable.
type Directory struct {
	authenticator *authn.Authenticator
	authorizer    *authz.Authorizer
	agentIDs      map[string]struct{}
	keyHashes     map[[authn.HashLen]byte]struct{}
	agents, keys  int
}

// Authenticator returns the credential checker.
func (d *Directory) Authenticator() *authn.Authenticator { return d.authenticator }

// Authorizer returns the permission checker.
func (d *Directory) Authorizer() *authz.Authorizer { return d.authorizer }

// Agents returns how many agents were loaded.
func (d *Directory) Agents() int { return d.agents }

// HasAgent reports whether agent was part of the loaded configuration.
func (d *Directory) HasAgent(agent string) bool {
	if d == nil {
		return false
	}
	_, ok := d.agentIDs[agent]
	return ok
}

// HasKeyHash reports whether an agent credential uses this secret hash.
func (d *Directory) HasKeyHash(hash [authn.HashLen]byte) bool {
	if d == nil {
		return false
	}
	_, ok := d.keyHashes[hash]
	return ok
}

// Keys returns how many credentials were loaded.
func (d *Directory) Keys() int { return d.keys }

// Load reads and validates the agent configuration at path. toolExists reports
// whether a tool is registered; every tool an agent is granted must exist.
//
// At most MaxFileBytes are read. A directory, a larger file, or any other
// file that is not a regular file is refused. On any error Load returns a nil
// Directory, so a partly loaded configuration can never be used.
func Load(path string, toolExists func(tool string) bool) (*Directory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "cannot open the agent configuration file", Err: oneLine(err)}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "cannot inspect the agent configuration file", Err: oneLine(err)}
	}
	if !info.Mode().IsRegular() {
		return nil, loadErr(KindFile, "", "the agent configuration path is not a regular file")
	}
	if info.Size() > MaxFileBytes {
		return nil, loadErr(KindFile, "", fmt.Sprintf("the agent configuration file is larger than %d bytes", MaxFileBytes))
	}
	// Read one byte past the limit so a file that grows after the Stat is caught.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "cannot read the agent configuration file", Err: oneLine(err)}
	}
	if len(data) > MaxFileBytes {
		return nil, loadErr(KindFile, "", fmt.Sprintf("the agent configuration file is larger than %d bytes", MaxFileBytes))
	}
	return Parse(data, toolExists)
}

// Parse validates an agent configuration held in memory with the rules of Load.
func Parse(data []byte, toolExists func(tool string) bool) (*Directory, error) {
	if toolExists == nil {
		// Without a registry to check against, no grant can be trusted.
		return nil, loadErr(KindPermission, "", "no tool registry was supplied to check permissions against")
	}

	root, err := canonical.ParseWithLimits(data, parseLimits())
	if err != nil {
		return nil, syntaxError(err, data)
	}
	doc, ok := root.(map[string]any)
	if !ok {
		return nil, loadErr(KindStructure, "", "the configuration must be a JSON object")
	}
	if le := rejectUnknown(doc, []string{fieldVersion, fieldAgents}, ""); le != nil {
		return nil, le
	}

	rawVersion, present := doc[fieldVersion]
	if !present {
		return nil, loadErr(KindStructure, "", `missing required field "agents_version"`)
	}
	if n, ok := rawVersion.(json.Number); !ok || n.String() != "1" {
		return nil, loadErr(KindStructure, fieldVersion,
			fmt.Sprintf("must be the integer %d, the only supported version", SupportedVersion))
	}

	rawAgents, present := doc[fieldAgents]
	if !present {
		return nil, loadErr(KindStructure, "", `missing required field "agents"`)
	}
	list, ok := rawAgents.([]any)
	if !ok {
		return nil, loadErr(KindStructure, fieldAgents, "must be an array")
	}
	if len(list) == 0 {
		return nil, loadErr(KindStructure, fieldAgents, "must contain at least one agent")
	}
	if len(list) > MaxAgents {
		return nil, loadErr(KindStructure, fieldAgents, fmt.Sprintf("has more than the maximum of %d agents", MaxAgents))
	}

	var (
		entries []authn.KeyEntry
		grants  = make(map[string][]string, len(list))
		seenKey = map[string]string{}              // key ID -> where it was first used
		seenHsh = map[[authn.HashLen]byte]string{} // hash -> where it was first used
	)
	for i, raw := range list {
		where := fmt.Sprintf("agents[%d]", i)
		agent, le := parseAgent(where, raw)
		if le != nil {
			return nil, le
		}
		if _, dup := grants[agent.id]; dup {
			return nil, loadErr(KindIdentity, where+"."+fieldAgentID, "duplicate agent ID "+safeName(agent.id))
		}
		for j, k := range agent.keys {
			kw := fmt.Sprintf("%s.%s[%d]", where, fieldKeys, j)
			if first, dup := seenKey[k.id]; dup {
				return nil, loadErr(KindIdentity, kw+"."+fieldKeyID,
					"duplicate key ID "+safeName(k.id)+" (already used at "+first+")")
			}
			if first, dup := seenHsh[k.hash]; dup {
				return nil, loadErr(KindIdentity, kw+"."+fieldHash,
					"this hash is already used at "+first+"; one secret must not open two keys")
			}
			seenKey[k.id] = kw
			seenHsh[k.hash] = kw
			entries = append(entries, authn.KeyEntry{AgentID: agent.id, KeyID: k.id, Hash: k.hash})
		}
		for j, tool := range agent.tools {
			if !toolExists(tool) {
				return nil, loadErr(KindPermission, fmt.Sprintf("%s.%s[%d]", where, fieldTools, j),
					"tool "+safeName(tool)+" is not registered in the tool registry")
			}
		}
		grants[agent.id] = agent.tools
	}

	authenticator, err := authn.New(entries)
	if err != nil {
		// parseAgent already checked everything New checks, so this means the two
		// have drifted apart. Refuse to start rather than guess.
		return nil, &LoadError{Kind: KindIdentity, Msg: "credential table was refused", Err: oneLine(err)}
	}
	authorizer, err := authz.New(grants)
	if err != nil {
		return nil, &LoadError{Kind: KindPermission, Msg: "permission table was refused", Err: oneLine(err)}
	}
	agentIDs := make(map[string]struct{}, len(grants))
	for agent := range grants {
		agentIDs[agent] = struct{}{}
	}
	keyHashes := make(map[[authn.HashLen]byte]struct{}, len(entries))
	for _, entry := range entries {
		keyHashes[entry.Hash] = struct{}{}
	}
	return &Directory{
		authenticator: authenticator,
		authorizer:    authorizer,
		agentIDs:      agentIDs,
		keyHashes:     keyHashes,
		agents:        len(grants),
		keys:          len(entries),
	}, nil
}

type parsedKey struct {
	id   string
	hash [authn.HashLen]byte
}

type parsedAgent struct {
	id    string
	keys  []parsedKey
	tools []string
}

// parseAgent checks the shape of one agent entry. It does not look at other
// agents and does not consult the registry.
func parseAgent(where string, raw any) (*parsedAgent, *LoadError) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, loadErr(KindStructure, where, "must be an object")
	}
	if le := rejectUnknown(obj, []string{fieldAgentID, fieldKeys, fieldTools}, where); le != nil {
		return nil, le
	}
	for _, f := range []string{fieldAgentID, fieldKeys, fieldTools} {
		if _, present := obj[f]; !present {
			return nil, loadErr(KindStructure, where, fmt.Sprintf("missing required field %q", f))
		}
	}

	id, ok := obj[fieldAgentID].(string)
	if !ok || !authn.ValidAgentID(id) {
		return nil, loadErr(KindIdentity, where+"."+fieldAgentID,
			fmt.Sprintf("must be %d-%d characters: a lowercase letter, then lowercase letters, digits or underscores",
				authn.MinAgentIDLen, authn.MaxAgentIDLen))
	}
	out := &parsedAgent{id: id}

	rawKeys, ok := obj[fieldKeys].([]any)
	if !ok {
		return nil, loadErr(KindStructure, where+"."+fieldKeys, "must be an array")
	}
	if len(rawKeys) == 0 || len(rawKeys) > MaxKeysPerAgent {
		return nil, loadErr(KindStructure, where+"."+fieldKeys,
			fmt.Sprintf("must hold between 1 and %d keys", MaxKeysPerAgent))
	}
	for j, rk := range rawKeys {
		kw := fmt.Sprintf("%s.%s[%d]", where, fieldKeys, j)
		ko, ok := rk.(map[string]any)
		if !ok {
			return nil, loadErr(KindStructure, kw, "must be an object")
		}
		if le := rejectUnknown(ko, []string{fieldKeyID, fieldHash}, kw); le != nil {
			return nil, le
		}
		for _, f := range []string{fieldKeyID, fieldHash} {
			if _, present := ko[f]; !present {
				return nil, loadErr(KindStructure, kw, fmt.Sprintf("missing required field %q", f))
			}
		}
		keyID, ok := ko[fieldKeyID].(string)
		if !ok || !authn.ValidKeyID(keyID) {
			return nil, loadErr(KindIdentity, kw+"."+fieldKeyID,
				fmt.Sprintf("must be %d-%d characters from a-z and 0-9", authn.MinKeyIDLen, authn.MaxKeyIDLen))
		}
		hashText, ok := ko[fieldHash].(string)
		hash, valid := authn.ParseHash(hashText)
		if !ok || !valid {
			// The value is never shown: a person who pasted the token here
			// must not see it copied into a log.
			return nil, loadErr(KindIdentity, kw+"."+fieldHash,
				`must be "sha256:" followed by 64 lowercase hex digits (the hash printed by sentinelctl, not the token)`)
		}
		out.keys = append(out.keys, parsedKey{id: keyID, hash: hash})
	}

	rawTools, ok := obj[fieldTools].([]any)
	if !ok {
		return nil, loadErr(KindStructure, where+"."+fieldTools, "must be an array")
	}
	if len(rawTools) == 0 || len(rawTools) > MaxToolsPerAgent {
		return nil, loadErr(KindPermission, where+"."+fieldTools,
			fmt.Sprintf("must grant between 1 and %d tools; an agent with no tools should not be listed", MaxToolsPerAgent))
	}
	seen := make(map[string]struct{}, len(rawTools))
	for j, rt := range rawTools {
		tw := fmt.Sprintf("%s.%s[%d]", where, fieldTools, j)
		tool, ok := rt.(string)
		if !ok || tool == "" {
			return nil, loadErr(KindStructure, tw, "must be a non-empty string")
		}
		if _, dup := seen[tool]; dup {
			return nil, loadErr(KindPermission, tw, "tool "+safeName(tool)+" is listed twice")
		}
		seen[tool] = struct{}{}
		out.tools = append(out.tools, tool)
	}
	return out, nil
}

func rejectUnknown(obj map[string]any, allowed []string, where string) *LoadError {
	ok := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		ok[a] = struct{}{}
	}
	var unknown []string
	for k := range obj {
		if _, fine := ok[k]; !fine {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return loadErr(KindStructure, where, "unknown field "+safeName(unknown[0]))
}

func syntaxError(err error, data []byte) *LoadError {
	kind, _ := canonical.KindOf(err)
	le := &LoadError{Kind: KindSyntax, Err: err}
	switch kind {
	case canonical.KindTooLarge:
		le.Kind = KindFile
		le.Msg = fmt.Sprintf("the agent configuration is larger than %d bytes", MaxFileBytes)
	case canonical.KindInvalidUTF8:
		le.Msg = "the agent configuration is not valid UTF-8"
	case canonical.KindDuplicateKey:
		le.Msg = "the agent configuration has a duplicate object key"
	case canonical.KindTooDeep:
		le.Msg = "the agent configuration nests JSON deeper than allowed"
	case canonical.KindLimitExceeded:
		le.Msg = fmt.Sprintf("a string is longer than %d bytes or an array has more than %d elements", maxStringBytes, MaxAgents)
	default:
		le.Msg = "the agent configuration is not valid JSON"
		if bytes.HasPrefix(data, utf8BOM) {
			le.Msg += " (it starts with a UTF-8 byte-order mark; save the file as UTF-8 without BOM)"
		}
	}
	return le
}
