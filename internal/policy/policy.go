// Package policy decides whether an authenticated agent may perform one
// operation for a requested tenant, and whether a write needs human approval.
//
// # Ordering and authority
//
// M3 tool authorization must run before this package: policy assumes the agent
// is already permitted to use the tool name. Policy only adds a tenant-level
// check. It cannot grant tool access and is not a substitute for
// authz.Authorizer.
//
// Authenticated identity comes only from authn.Principal. Tool name and risk
// come only from registry.ToolInfo supplied by the server after a trusted
// registry lookup. Arguments are caller-controlled data that already passed
// JSON Schema validation. Values inside them, including tenant_id, account_id
// and any agent_id, are resource-scope requests, not identity or authority.
//
// # Outcomes
//
// ALLOW means the tenant check passed for a read tool and the call may continue
// to later controls. It is not approval to execute and cannot bypass approvals
// or any later check. REQUIRE_APPROVAL means the tenant check passed for a
// write tool and an approval is required before execution. DENY means no
// further processing may occur.
//
// # Scope
//
// This package implements tenant-level policy only. An allowed tenant does not
// prove that an order or account belongs to that tenant; a future trusted
// resource-ownership lookup is required. This package never executes a tool,
// logs, stores, or integrates with HTTP. An Engine is immutable after
// construction, deterministic, safe for concurrent use and fails closed.
package policy

import (
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// Outcome is the result of a policy evaluation.
type Outcome string

const (
	// OutcomeAllow permits processing to continue to later controls. It is not
	// approval to execute a tool and does not bypass approvals.
	OutcomeAllow Outcome = "ALLOW"
	// OutcomeDeny requires processing to stop.
	OutcomeDeny Outcome = "DENY"
	// OutcomeRequireApproval means the tool is a write and human approval is
	// required. It is never "approved".
	OutcomeRequireApproval Outcome = "REQUIRE_APPROVAL"
)

// String returns the stable outcome name.
func (o Outcome) String() string { return string(o) }

// ReasonCode is a fixed, non-sensitive explanation for a Decision. Reason
// codes never contain agent IDs, tenant IDs, tool names, argument values or
// other policy input.
type ReasonCode string

const (
	// ReasonAllowed accompanies OutcomeAllow.
	ReasonAllowed ReasonCode = "ALLOWED"
	// ReasonApprovalRequired accompanies OutcomeRequireApproval.
	ReasonApprovalRequired ReasonCode = "APPROVAL_REQUIRED"
	// ReasonEngineUnavailable means evaluation was attempted on a nil Engine.
	ReasonEngineUnavailable ReasonCode = "ENGINE_UNAVAILABLE"
	// ReasonInvalidPrincipal means the principal is zero or invalid.
	ReasonInvalidPrincipal ReasonCode = "INVALID_PRINCIPAL"
	// ReasonAgentNotConfigured means no policy entry exists for the principal.
	ReasonAgentNotConfigured ReasonCode = "AGENT_NOT_CONFIGURED"
	// ReasonToolNotMapped means no tenant argument field is configured for the
	// trusted tool name.
	ReasonToolNotMapped ReasonCode = "TOOL_NOT_MAPPED"
	// ReasonInvalidArguments means the arguments map is nil.
	ReasonInvalidArguments ReasonCode = "INVALID_ARGUMENTS"
	// ReasonTenantMissing means the configured tenant argument field is absent.
	ReasonTenantMissing ReasonCode = "TENANT_MISSING"
	// ReasonTenantNotString means the tenant argument is not a string.
	ReasonTenantNotString ReasonCode = "TENANT_NOT_STRING"
	// ReasonTenantNotAllowed means the agent does not have that exact tenant
	// grant.
	ReasonTenantNotAllowed ReasonCode = "TENANT_NOT_ALLOWED"
	// ReasonUnsupportedRisk means the trusted tool risk is not read or write.
	ReasonUnsupportedRisk ReasonCode = "UNSUPPORTED_RISK"
)

// String returns the stable reason-code name.
func (r ReasonCode) String() string { return string(r) }

// Decision is the immutable result of evaluating one policy Input.
type Decision struct {
	Outcome Outcome
	Reason  ReasonCode
	// TenantID is the exact tenant that policy authorized. It is set only for
	// ALLOW and REQUIRE_APPROVAL and is empty for DENY.
	TenantID string
	// TenantField is the argument field used for the tenant check, when the
	// tool has an effective mapping.
	TenantField string
}

// Input is one policy evaluation request.
//
// Principal must be the authenticated identity from authn. Tool must be the
// trusted registry.ToolInfo obtained by the server; it must never be
// constructed from request fields. Arguments are validated caller data and are
// read only by Evaluate.
type Input struct {
	Principal authn.Principal
	Tool      registry.ToolInfo
	Arguments map[string]any
}

// Engine is an immutable, concurrency-safe policy decision engine.
type Engine struct {
	version      int
	tenantFields map[string]string
	agentTenants map[string]map[string]struct{}
}

// Version returns the supported policy version, or zero for a nil Engine.
func (e *Engine) Version() int {
	if e == nil {
		return 0
	}
	return e.version
}

// Agents returns the number of configured agent policies, or zero for a nil
// Engine.
func (e *Engine) Agents() int {
	if e == nil {
		return 0
	}
	return len(e.agentTenants)
}

// ToolMappings returns the number of configured tool-to-tenant-field mappings,
// or zero for a nil Engine.
func (e *Engine) ToolMappings() int {
	if e == nil {
		return 0
	}
	return len(e.tenantFields)
}

// Evaluate applies tenant policy to one authenticated request. It never
// executes a tool and never mutates its input. It is safe to call concurrently.
//
// Every missing, malformed or unknown value denies. Arguments cannot override
// the principal, tool name or tool risk.
func (e *Engine) Evaluate(in Input) Decision {
	if e == nil {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonEngineUnavailable}
	}

	agentID := in.Principal.AgentID()
	if in.Principal.IsZero() || !authn.ValidAgentID(agentID) {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonInvalidPrincipal}
	}

	tenants, ok := e.agentTenants[agentID]
	if !ok {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonAgentNotConfigured}
	}

	field, ok := e.tenantFields[in.Tool.Name]
	if !ok {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonToolNotMapped}
	}

	if in.Arguments == nil {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonInvalidArguments, TenantField: field}
	}

	raw, ok := in.Arguments[field]
	if !ok {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonTenantMissing, TenantField: field}
	}

	tenant, ok := raw.(string)
	if !ok {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonTenantNotString, TenantField: field}
	}

	if _, ok := tenants[tenant]; !ok {
		return Decision{Outcome: OutcomeDeny, Reason: ReasonTenantNotAllowed, TenantField: field}
	}

	switch in.Tool.Risk {
	case registry.RiskRead:
		return Decision{Outcome: OutcomeAllow, Reason: ReasonAllowed, TenantID: tenant, TenantField: field}
	case registry.RiskWrite:
		return Decision{Outcome: OutcomeRequireApproval, Reason: ReasonApprovalRequired, TenantID: tenant, TenantField: field}
	default:
		return Decision{Outcome: OutcomeDeny, Reason: ReasonUnsupportedRisk, TenantField: field}
	}
}
