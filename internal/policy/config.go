package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

const (
	// SupportedVersion is the only policy_version this package accepts.
	SupportedVersion = 1

	// MaxFileBytes is the largest policy configuration file that will be read.
	MaxFileBytes = 256 << 10
	// MaxAgents is the largest number of agent policies in one configuration.
	MaxAgents = 64
	// MaxTenantsPerAgent is the largest number of tenant grants for one agent.
	MaxTenantsPerAgent = 64
	// MaxToolMappings is the largest number of tool-to-tenant-field mappings.
	MaxToolMappings = 64

	// MaxStringBytes is the longest string accepted by the strict parser.
	MaxStringBytes = 256
	// MaxArgumentFieldLen is the longest tenant argument field name.
	MaxArgumentFieldLen = 64
	// MinTenantIDLen is the shortest tenant ID: t_ plus one character.
	MinTenantIDLen = 3
	// MaxTenantIDLen is the longest tenant ID: t_ plus 32 characters.
	MaxTenantIDLen = 34

	maxConfigDepth = 4
	maxEntries     = 64
)

const (
	fieldVersion          = "policy_version"
	fieldToolTenantFields = "tool_tenant_fields"
	fieldAgents           = "agents"
	fieldToolName         = "tool_name"
	fieldField            = "field"
	fieldAgentID          = "agent_id"
	fieldAllowedTenants   = "allowed_tenants"
)

var (
	topFields        = []string{fieldVersion, fieldToolTenantFields, fieldAgents}
	mappingFields    = []string{fieldToolName, fieldField}
	agentFields      = []string{fieldAgentID, fieldAllowedTenants}
	utf8BOM          = []byte{0xEF, 0xBB, 0xBF}
	policyParseLimit = canonical.Limits{
		MaxDepth:       maxConfigDepth,
		MaxStringBytes: MaxStringBytes,
		MaxArrayLen:    maxEntries,
		MaxInputBytes:  MaxFileBytes,
	}
)

// ToolTenantField maps a registered tool to the argument field that carries
// its requested tenant ID.
type ToolTenantField struct {
	ToolName string
	Field    string
}

// AgentPolicy grants an authenticated agent an exact set of tenant IDs.
type AgentPolicy struct {
	AgentID        string
	AllowedTenants []string
}

// Config is a typed policy configuration. New validates it and copies all
// slices, so later changes to a Config do not affect the resulting Engine.
type Config struct {
	Version          int
	ToolTenantFields []ToolTenantField
	Agents           []AgentPolicy
}

// ValidTenantID reports whether s is t_ followed by 1-32 lowercase letters or
// digits. Tenant IDs are exact and case-sensitive.
func ValidTenantID(s string) bool {
	if len(s) < MinTenantIDLen || len(s) > MaxTenantIDLen {
		return false
	}
	if s[0] != 't' || s[1] != '_' {
		return false
	}
	for i := 2; i < len(s); i++ {
		if !lowerOrDigit(s[i]) {
			return false
		}
	}
	return true
}

// ValidArgumentField reports whether s is a valid top-level argument field
// name: 1-64 characters, starting with a lowercase letter, followed by
// lowercase letters, digits or underscores.
func ValidArgumentField(s string) bool {
	if len(s) == 0 || len(s) > MaxArgumentFieldLen {
		return false
	}
	if !lowerLetter(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !lowerOrDigit(s[i]) && s[i] != '_' {
			return false
		}
	}
	return true
}

func lowerLetter(c byte) bool { return c >= 'a' && c <= 'z' }

func lowerOrDigit(c byte) bool { return lowerLetter(c) || (c >= '0' && c <= '9') }

// New validates a typed policy configuration and returns an immutable Engine.
// toolExists must be a trusted check against the loaded tool registry; a nil
// callback is refused. Every configured tool must exist.
func New(cfg Config, toolExists func(string) bool) (*Engine, error) {
	if toolExists == nil {
		return nil, loadErr(KindPermission, "", "no tool registry was supplied to validate tool mappings")
	}
	if cfg.Version != SupportedVersion {
		return nil, loadErr(KindStructure, fieldVersion,
			fmt.Sprintf("unsupported version; want %d", SupportedVersion))
	}
	if len(cfg.ToolTenantFields) == 0 || len(cfg.ToolTenantFields) > MaxToolMappings {
		return nil, loadErr(KindStructure, fieldToolTenantFields,
			fmt.Sprintf("must contain between 1 and %d tool mappings", MaxToolMappings))
	}
	if len(cfg.Agents) == 0 || len(cfg.Agents) > MaxAgents {
		return nil, loadErr(KindStructure, fieldAgents,
			fmt.Sprintf("must contain between 1 and %d agents", MaxAgents))
	}

	tenantFields := make(map[string]string, len(cfg.ToolTenantFields))
	for i, mapping := range cfg.ToolTenantFields {
		where := fmt.Sprintf("%s[%d]", fieldToolTenantFields, i)
		if !registry.ValidToolName(mapping.ToolName) {
			return nil, loadErr(KindIdentity, where+"."+fieldToolName,
				fmt.Sprintf("must be 1-%d lowercase letters, digits, underscores or dots", registry.MaxIdentifierLen))
		}
		if !ValidArgumentField(mapping.Field) {
			return nil, loadErr(KindIdentity, where+"."+fieldField,
				fmt.Sprintf("must be 1-%d characters, start with a lowercase letter, and contain only lowercase letters, digits or underscores", MaxArgumentFieldLen))
		}
		if _, exists := tenantFields[mapping.ToolName]; exists {
			return nil, loadErr(KindStructure, where+"."+fieldToolName, "duplicate tool mapping")
		}
		if !toolExists(mapping.ToolName) {
			return nil, loadErr(KindPermission, where+"."+fieldToolName,
				"tool is not registered in the tool registry")
		}
		tenantFields[mapping.ToolName] = mapping.Field
	}

	agentTenants := make(map[string]map[string]struct{}, len(cfg.Agents))
	for i, agent := range cfg.Agents {
		where := fmt.Sprintf("%s[%d]", fieldAgents, i)
		if !authn.ValidAgentID(agent.AgentID) {
			return nil, loadErr(KindIdentity, where+"."+fieldAgentID,
				"must be 3-64 lowercase letters, digits or underscores, starting with a lowercase letter")
		}
		if _, exists := agentTenants[agent.AgentID]; exists {
			return nil, loadErr(KindStructure, where+"."+fieldAgentID, "duplicate agent policy")
		}
		if len(agent.AllowedTenants) == 0 || len(agent.AllowedTenants) > MaxTenantsPerAgent {
			return nil, loadErr(KindStructure, where+"."+fieldAllowedTenants,
				fmt.Sprintf("must contain between 1 and %d tenant grants", MaxTenantsPerAgent))
		}
		tenants := make(map[string]struct{}, len(agent.AllowedTenants))
		for j, tenant := range agent.AllowedTenants {
			tw := fmt.Sprintf("%s.%s[%d]", where, fieldAllowedTenants, j)
			if !ValidTenantID(tenant) {
				return nil, loadErr(KindIdentity, tw,
					fmt.Sprintf("must be t_ followed by 1-%d lowercase letters or digits", MaxTenantIDLen-2))
			}
			if _, exists := tenants[tenant]; exists {
				return nil, loadErr(KindStructure, tw, "duplicate tenant grant")
			}
			tenants[tenant] = struct{}{}
		}
		agentTenants[agent.AgentID] = tenants
	}

	return &Engine{
		version:      cfg.Version,
		tenantFields: tenantFields,
		agentTenants: agentTenants,
	}, nil
}

// Load reads, strictly parses and validates a policy configuration file.
// toolExists must be a trusted check against the loaded tool registry.
func Load(path string, toolExists func(string) bool) (*Engine, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "the policy configuration could not be opened", Err: oneLine(err)}
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "the policy configuration could not be inspected", Err: oneLine(err)}
	}
	if !info.Mode().IsRegular() {
		return nil, loadErr(KindFile, "", "the policy configuration is not a regular file")
	}
	if info.Size() > MaxFileBytes {
		return nil, loadErr(KindFile, "", fmt.Sprintf("the policy configuration exceeds the %d-byte limit", MaxFileBytes))
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, &LoadError{Kind: KindFile, Msg: "the policy configuration could not be read", Err: oneLine(err)}
	}
	if len(data) > MaxFileBytes {
		return nil, loadErr(KindFile, "", fmt.Sprintf("the policy configuration exceeds the %d-byte limit", MaxFileBytes))
	}
	return Parse(data, toolExists)
}

// Parse strictly parses and validates policy configuration bytes. It rejects
// duplicate keys, unknown fields, non-canonical values and unsupported
// versions. toolExists must be a trusted check against the tool registry.
func Parse(data []byte, toolExists func(string) bool) (*Engine, error) {
	if toolExists == nil {
		return nil, loadErr(KindPermission, "", "no tool registry was supplied to validate tool mappings")
	}

	root, err := canonical.ParseWithLimits(data, policyParseLimit)
	if err != nil {
		return nil, policySyntaxError(data, err)
	}

	doc, ok := root.(map[string]any)
	if !ok {
		return nil, loadErr(KindStructure, "", "the policy configuration must be a JSON object")
	}
	if err := rejectUnknown(doc, topFields, ""); err != nil {
		return nil, err
	}
	if err := requireFields(doc, topFields, ""); err != nil {
		return nil, err
	}

	version, err := parseVersion(doc[fieldVersion])
	if err != nil {
		return nil, err
	}

	mappings, err := parseToolMappings(doc[fieldToolTenantFields])
	if err != nil {
		return nil, err
	}
	agents, err := parseAgents(doc[fieldAgents])
	if err != nil {
		return nil, err
	}

	return New(Config{
		Version:          version,
		ToolTenantFields: mappings,
		Agents:           agents,
	}, toolExists)
}

func parseVersion(raw any) (int, error) {
	n, ok := raw.(json.Number)
	if !ok || n.String() != "1" {
		return 0, loadErr(KindStructure, fieldVersion,
			fmt.Sprintf("must be the integer %d", SupportedVersion))
	}
	return SupportedVersion, nil
}

func parseToolMappings(raw any) ([]ToolTenantField, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, loadErr(KindStructure, fieldToolTenantFields, "must be an array")
	}
	mappings := make([]ToolTenantField, 0, len(list))
	for i, value := range list {
		where := fmt.Sprintf("%s[%d]", fieldToolTenantFields, i)
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, loadErr(KindStructure, where, "must be an object")
		}
		if err := rejectUnknown(obj, mappingFields, where); err != nil {
			return nil, err
		}
		if err := requireFields(obj, mappingFields, where); err != nil {
			return nil, err
		}
		name, ok := obj[fieldToolName].(string)
		if !ok {
			return nil, loadErr(KindStructure, where+"."+fieldToolName, "must be a string")
		}
		field, ok := obj[fieldField].(string)
		if !ok {
			return nil, loadErr(KindStructure, where+"."+fieldField, "must be a string")
		}
		mappings = append(mappings, ToolTenantField{ToolName: name, Field: field})
	}
	return mappings, nil
}

func parseAgents(raw any) ([]AgentPolicy, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, loadErr(KindStructure, fieldAgents, "must be an array")
	}
	agents := make([]AgentPolicy, 0, len(list))
	for i, value := range list {
		where := fmt.Sprintf("%s[%d]", fieldAgents, i)
		obj, ok := value.(map[string]any)
		if !ok {
			return nil, loadErr(KindStructure, where, "must be an object")
		}
		if err := rejectUnknown(obj, agentFields, where); err != nil {
			return nil, err
		}
		if err := requireFields(obj, agentFields, where); err != nil {
			return nil, err
		}
		agentID, ok := obj[fieldAgentID].(string)
		if !ok {
			return nil, loadErr(KindStructure, where+"."+fieldAgentID, "must be a string")
		}
		rawTenants, ok := obj[fieldAllowedTenants].([]any)
		if !ok {
			return nil, loadErr(KindStructure, where+"."+fieldAllowedTenants, "must be an array")
		}
		tenants := make([]string, 0, len(rawTenants))
		for j, rawTenant := range rawTenants {
			tenant, ok := rawTenant.(string)
			if !ok {
				return nil, loadErr(KindStructure,
					fmt.Sprintf("%s.%s[%d]", where, fieldAllowedTenants, j), "must be a string")
			}
			tenants = append(tenants, tenant)
		}
		agents = append(agents, AgentPolicy{AgentID: agentID, AllowedTenants: tenants})
	}
	return agents, nil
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

func policySyntaxError(data []byte, err error) error {
	kind, _ := canonical.KindOf(err)
	switch kind {
	case canonical.KindDuplicateKey:
		return &LoadError{Kind: KindSyntax, Msg: "duplicate object key", Err: err}
	case canonical.KindTooLarge:
		return &LoadError{Kind: KindFile, Msg: fmt.Sprintf("the policy configuration exceeds the %d-byte limit", MaxFileBytes), Err: err}
	case canonical.KindTooDeep:
		return &LoadError{Kind: KindSyntax, Msg: fmt.Sprintf("the policy configuration exceeds the depth limit of %d", maxConfigDepth), Err: err}
	case canonical.KindLimitExceeded:
		return &LoadError{Kind: KindSyntax, Msg: "the policy configuration exceeds a parser limit", Err: err}
	case canonical.KindInvalidUTF8:
		return &LoadError{Kind: KindSyntax, Msg: "the policy configuration is not valid UTF-8", Err: err}
	default:
		if bytes.HasPrefix(data, utf8BOM) {
			return &LoadError{Kind: KindSyntax, Msg: "the policy configuration must not start with a UTF-8 byte-order mark", Err: err}
		}
		return &LoadError{Kind: KindSyntax, Msg: "the policy configuration is not valid JSON", Err: err}
	}
}
