package reviewers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
)

const (
	SupportedVersion     = 1
	MaxFileBytes         = 256 << 10
	MaxReviewers         = 64
	MaxKeysPerReviewer   = 4
	MaxAgentsPerReviewer = 64
	MaxToolsPerReviewer  = 64

	maxStringBytes = 256
	maxDepth       = 5
)

const (
	fieldVersion       = "reviewers_version"
	fieldReviewers     = "reviewers"
	fieldReviewerID    = "reviewer_id"
	fieldKeys          = "keys"
	fieldKeyID         = "key_id"
	fieldHash          = "hash"
	fieldAllowedAgents = "allowed_agents"
	fieldAllowedTools  = "allowed_tools"
)

var (
	topFields      = []string{fieldVersion, fieldReviewers}
	reviewerFields = []string{fieldReviewerID, fieldKeys, fieldAllowedAgents, fieldAllowedTools}
	keyFields      = []string{fieldKeyID, fieldHash}
	utf8BOM        = []byte{0xEF, 0xBB, 0xBF}
	configLimits   = canonical.Limits{
		MaxDepth:       maxDepth,
		MaxStringBytes: maxStringBytes,
		MaxArrayLen:    MaxReviewers,
		MaxInputBytes:  MaxFileBytes,
	}
)

// Directory is the loaded reviewer configuration: authentication and scoped
// authorization built from one file.
type Directory struct {
	authenticator *Authenticator
	authorizer    *Authorizer
	keyHashes     [][authn.HashLen]byte
	reviewers     int
	keys          int
}

func (d *Directory) Authenticator() *Authenticator { return d.authenticator }
func (d *Directory) Authorizer() *Authorizer       { return d.authorizer }
func (d *Directory) Reviewers() int                { return d.reviewers }
func (d *Directory) Keys() int                     { return d.keys }

// KeyHashes returns a copy of the configured reviewer credential hashes so
// startup can reject accidental reuse of an agent secret.
func (d *Directory) KeyHashes() [][authn.HashLen]byte {
	if d == nil {
		return nil
	}
	return append([][authn.HashLen]byte(nil), d.keyHashes...)
}

// Load reads and validates reviewers.json. agentExists and toolExists are
// trusted startup checks; every referenced ID must exist.
func Load(path string, agentExists func(string) bool, toolExists func(string) bool) (*Directory, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "cannot open the reviewer configuration file", Err: fmt.Errorf("%s", oneLine(err))}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "cannot inspect the reviewer configuration file", Err: fmt.Errorf("%s", oneLine(err))}
	}
	if !info.Mode().IsRegular() {
		return nil, loadErr(KindFile, "", "the reviewer configuration path is not a regular file")
	}
	if info.Size() > MaxFileBytes {
		return nil, loadErr(KindFile, "", fmt.Sprintf("the reviewer configuration file is larger than %d bytes", MaxFileBytes))
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "cannot read the reviewer configuration file", Err: fmt.Errorf("%s", oneLine(err))}
	}
	if len(data) > MaxFileBytes {
		return nil, loadErr(KindFile, "", fmt.Sprintf("the reviewer configuration file is larger than %d bytes", MaxFileBytes))
	}
	return Parse(data, agentExists, toolExists)
}

// Parse validates reviewer configuration bytes with the rules of Load.
func Parse(data []byte, agentExists func(string) bool, toolExists func(string) bool) (*Directory, error) {
	if agentExists == nil || toolExists == nil {
		return nil, loadErr(KindPermission, "", "agent and tool registries are required to validate reviewer scopes")
	}
	root, err := canonical.ParseWithLimits(data, configLimits)
	if err != nil {
		if bytes.HasPrefix(data, utf8BOM) {
			return nil, &LoadError{Kind: KindSyntax, Msg: "the reviewer configuration must not start with a UTF-8 byte-order mark", Err: err}
		}
		return nil, &LoadError{Kind: KindSyntax, Msg: "the reviewer configuration is not valid JSON", Err: err}
	}
	doc, ok := root.(map[string]any)
	if !ok {
		return nil, loadErr(KindStructure, "", "the configuration must be a JSON object")
	}
	if err := rejectUnknown(doc, topFields, ""); err != nil {
		return nil, err
	}
	if err := requireFields(doc, topFields, ""); err != nil {
		return nil, err
	}
	version, ok := doc[fieldVersion].(json.Number)
	if !ok || version.String() != "1" {
		return nil, loadErr(KindStructure, fieldVersion, "must be the integer 1")
	}

	rawReviewers, ok := doc[fieldReviewers].([]any)
	if !ok || len(rawReviewers) == 0 || len(rawReviewers) > MaxReviewers {
		return nil, loadErr(KindStructure, fieldReviewers, fmt.Sprintf("must contain between 1 and %d reviewers", MaxReviewers))
	}

	entries := make([]KeyEntry, 0, len(rawReviewers))
	grants := make(map[string]Scope, len(rawReviewers))
	seenReviewer := map[string]struct{}{}
	seenKey := map[string]struct{}{}
	seenHash := map[[authn.HashLen]byte]struct{}{}
	keyCount := 0
	for i, raw := range rawReviewers {
		where := fmt.Sprintf("%s[%d]", fieldReviewers, i)
		obj, ok := raw.(map[string]any)
		if !ok {
			return nil, loadErr(KindStructure, where, "must be an object")
		}
		if err := rejectUnknown(obj, reviewerFields, where); err != nil {
			return nil, err
		}
		if err := requireFields(obj, reviewerFields, where); err != nil {
			return nil, err
		}
		reviewerID, ok := obj[fieldReviewerID].(string)
		if !ok || !ValidReviewerID(reviewerID) {
			return nil, loadErr(KindIdentity, where+"."+fieldReviewerID, "must be a valid reviewer ID")
		}
		if _, dup := seenReviewer[reviewerID]; dup {
			return nil, loadErr(KindStructure, where+"."+fieldReviewerID, "duplicate reviewer identity")
		}
		seenReviewer[reviewerID] = struct{}{}

		rawKeys, ok := obj[fieldKeys].([]any)
		if !ok || len(rawKeys) == 0 || len(rawKeys) > MaxKeysPerReviewer {
			return nil, loadErr(KindStructure, where+"."+fieldKeys, fmt.Sprintf("must contain between 1 and %d keys", MaxKeysPerReviewer))
		}
		for j, rawKey := range rawKeys {
			keyWhere := fmt.Sprintf("%s.%s[%d]", where, fieldKeys, j)
			keyObj, ok := rawKey.(map[string]any)
			if !ok {
				return nil, loadErr(KindStructure, keyWhere, "must be an object")
			}
			if err := rejectUnknown(keyObj, keyFields, keyWhere); err != nil {
				return nil, err
			}
			if err := requireFields(keyObj, keyFields, keyWhere); err != nil {
				return nil, err
			}
			keyID, ok := keyObj[fieldKeyID].(string)
			if !ok || !authn.ValidKeyID(keyID) {
				return nil, loadErr(KindIdentity, keyWhere+"."+fieldKeyID, "must be a valid key ID")
			}
			if _, dup := seenKey[keyID]; dup {
				return nil, loadErr(KindStructure, keyWhere+"."+fieldKeyID, "duplicate key ID")
			}
			seenKey[keyID] = struct{}{}
			hashText, ok := keyObj[fieldHash].(string)
			if !ok {
				return nil, loadErr(KindStructure, keyWhere+"."+fieldHash, "must be a string")
			}
			hash, ok := authn.ParseHash(hashText)
			if !ok {
				return nil, loadErr(KindIdentity, keyWhere+"."+fieldHash, "must be sha256: followed by 64 lowercase hex digits")
			}
			if _, dup := seenHash[hash]; dup {
				return nil, loadErr(KindStructure, keyWhere+"."+fieldHash, "duplicate credential hash")
			}
			seenHash[hash] = struct{}{}
			entries = append(entries, KeyEntry{ReviewerID: reviewerID, KeyID: keyID, Hash: hash})
			keyCount++
		}

		rawAgents, ok := obj[fieldAllowedAgents].([]any)
		if !ok || len(rawAgents) == 0 || len(rawAgents) > MaxAgentsPerReviewer {
			return nil, loadErr(KindStructure, where+"."+fieldAllowedAgents, fmt.Sprintf("must contain between 1 and %d agent IDs", MaxAgentsPerReviewer))
		}
		agents := make([]string, 0, len(rawAgents))
		seenAgent := map[string]struct{}{}
		for j, rawAgent := range rawAgents {
			agent, ok := rawAgent.(string)
			if !ok || !authn.ValidAgentID(agent) {
				return nil, loadErr(KindIdentity, fmt.Sprintf("%s.%s[%d]", where, fieldAllowedAgents, j), "must be a valid agent ID")
			}
			if _, dup := seenAgent[agent]; dup {
				return nil, loadErr(KindStructure, fmt.Sprintf("%s.%s[%d]", where, fieldAllowedAgents, j), "duplicate agent ID")
			}
			if !agentExists(agent) {
				return nil, loadErr(KindPermission, fmt.Sprintf("%s.%s[%d]", where, fieldAllowedAgents, j), "agent is not configured")
			}
			seenAgent[agent] = struct{}{}
			agents = append(agents, agent)
		}

		rawTools, ok := obj[fieldAllowedTools].([]any)
		if !ok || len(rawTools) == 0 || len(rawTools) > MaxToolsPerReviewer {
			return nil, loadErr(KindStructure, where+"."+fieldAllowedTools, fmt.Sprintf("must contain between 1 and %d tool names", MaxToolsPerReviewer))
		}
		tools := make([]string, 0, len(rawTools))
		seenTool := map[string]struct{}{}
		for j, rawTool := range rawTools {
			tool, ok := rawTool.(string)
			if !ok || !validScopedToolName(tool) {
				return nil, loadErr(KindIdentity, fmt.Sprintf("%s.%s[%d]", where, fieldAllowedTools, j), "must be a valid tool name")
			}
			if _, dup := seenTool[tool]; dup {
				return nil, loadErr(KindStructure, fmt.Sprintf("%s.%s[%d]", where, fieldAllowedTools, j), "duplicate tool name")
			}
			if !toolExists(tool) {
				return nil, loadErr(KindPermission, fmt.Sprintf("%s.%s[%d]", where, fieldAllowedTools, j), "tool is not registered")
			}
			seenTool[tool] = struct{}{}
			tools = append(tools, tool)
		}
		grants[reviewerID] = Scope{Agents: agents, Tools: tools}
	}

	authenticator, err := New(entries)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	authorizer, err := NewAuthorizer(grants)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	hashes := make([][authn.HashLen]byte, 0, len(entries))
	for _, entry := range entries {
		hashes = append(hashes, entry.Hash)
	}
	return &Directory{
		authenticator: authenticator,
		authorizer:    authorizer,
		keyHashes:     hashes,
		reviewers:     len(rawReviewers),
		keys:          keyCount,
	}, nil
}

func rejectUnknown(obj map[string]any, allowed []string, where string) error {
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	set := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		set[name] = struct{}{}
	}
	for _, name := range names {
		if _, ok := set[name]; !ok {
			location := where
			if location == "" {
				location = "$"
			}
			return loadErr(KindStructure, location, "unknown field")
		}
	}
	return nil
}

func requireFields(obj map[string]any, required []string, where string) error {
	for _, name := range required {
		if _, ok := obj[name]; !ok {
			location := name
			if where != "" {
				location = where + "." + name
			}
			return loadErr(KindStructure, location, "required field is missing")
		}
	}
	return nil
}
