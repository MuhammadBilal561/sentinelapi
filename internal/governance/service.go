package governance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/executor"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

type Outcome string

const (
	OutcomeAllow           Outcome = "ALLOW"
	OutcomeDeny            Outcome = "DENY"
	OutcomeRequireApproval Outcome = "REQUIRE_APPROVAL"
)

type Config struct {
	Registry  *registry.Registry
	Policy    *policy.Engine
	Approvals *approval.Manager
	Executors *executor.Registry
	Ownership ownership.Provider
	Audit     *audit.Ledger
}

type Service struct {
	registry  *registry.Registry
	policy    *policy.Engine
	approvals *approval.Manager
	executors *executor.Registry
	ownership ownership.Provider
	audit     *audit.Ledger
}

type EvaluateRequest struct {
	Principal authn.Principal
	ToolName  string
	Arguments map[string]any
}

type Evaluation struct {
	Decision Outcome
	Reason   string
}

type ExecuteRequest struct {
	Principal      authn.Principal
	ToolName       string
	Arguments      map[string]any
	RequestID      string
	IdempotencyKey string
	ApprovalID     string
}

type ApprovalInfo struct {
	ID        string
	Status    string
	ExpiresAt time.Time
}

type ExecuteResult struct {
	Decision Outcome
	Reason   string
	Approval *ApprovalInfo
	Executed bool
	Output   map[string]any
}

func New(c Config) (*Service, error) {
	if c.Registry == nil {
		return nil, fmt.Errorf("%w: registry is required", ErrInvalidConfig)
	}
	if c.Policy == nil {
		return nil, fmt.Errorf("%w: policy is required", ErrInvalidConfig)
	}
	if c.Approvals == nil {
		return nil, fmt.Errorf("%w: approval manager is required", ErrInvalidConfig)
	}
	if c.Executors == nil {
		return nil, fmt.Errorf("%w: executor registry is required", ErrInvalidConfig)
	}
	if c.Ownership == nil {
		return nil, fmt.Errorf("%w: ownership provider is required", ErrInvalidConfig)
	}
	if c.Audit == nil {
		return nil, fmt.Errorf("%w: audit ledger is required", ErrInvalidConfig)
	}
	for _, name := range c.Registry.Names() {
		tool, ok := c.Registry.Tool(name)
		if !ok {
			return nil, fmt.Errorf("%w: tool metadata is unavailable", ErrInvalidConfig)
		}
		if !c.Executors.Has(tool.Executor) {
			return nil, fmt.Errorf("%w: executor %q", ErrUnknownExecutor, tool.Executor)
		}
	}
	return &Service{
		registry:  c.Registry,
		policy:    c.Policy,
		approvals: c.Approvals,
		executors: c.Executors,
		ownership: c.Ownership,
		audit:     c.Audit,
	}, nil
}

func (s *Service) usable() bool {
	return s != nil && s.registry != nil && s.policy != nil &&
		s.approvals != nil && s.executors != nil && s.ownership != nil && s.audit != nil
}

func (s *Service) Evaluate(req EvaluateRequest) (Evaluation, error) {
	return s.EvaluateContext(context.Background(), req)
}

func (s *Service) EvaluateContext(ctx context.Context, req EvaluateRequest) (Evaluation, error) {
	if !s.usable() {
		return Evaluation{}, failure(CodeUnavailable, nil)
	}
	tool, decision, fingerprint, err := s.decide(req.Principal, req.ToolName, req.Arguments)
	if err != nil {
		return Evaluation{}, err
	}
	if err := s.appendPolicyDecision(ctx, tool, req.Principal, fingerprint, decision, ""); err != nil {
		return Evaluation{}, err
	}
	outcome, err := outcomeOf(decision)
	if err != nil {
		return Evaluation{}, err
	}
	return Evaluation{Decision: outcome, Reason: decision.Reason.String()}, nil
}

func (s *Service) Execute(ctx context.Context, req ExecuteRequest) (ExecuteResult, error) {
	if !s.usable() {
		return ExecuteResult{}, failure(CodeUnavailable, nil)
	}
	// Snapshot the caller-owned argument tree once. Policy, approval binding and
	// executor dispatch all read this copy, never the caller's map again.
	req.Arguments = cloneMap(req.Arguments)
	if ctx == nil {
		return ExecuteResult{}, failure(CodeInternal, ErrInvalidRequest)
	}
	if req.ApprovalID != "" && !audit.ValidApprovalID(req.ApprovalID) {
		return ExecuteResult{}, failure(CodeInternal, ErrInvalidRequest)
	}

	tool, decision, fingerprint, err := s.decide(req.Principal, req.ToolName, req.Arguments)
	if err != nil {
		return ExecuteResult{}, err
	}
	if err := s.appendPolicyDecision(ctx, tool, req.Principal, fingerprint, decision, req.ApprovalID); err != nil {
		return ExecuteResult{}, err
	}
	if decision.Outcome == policy.OutcomeAllow && req.ApprovalID != "" {
		return ExecuteResult{}, failure(CodeApprovalNotRequired, nil)
	}
	if decision.Outcome != policy.OutcomeDeny {
		if err := s.verifyOwnership(ctx, tool, decision, req, fingerprint); err != nil {
			return ExecuteResult{}, err
		}
	}
	outcome, err := outcomeOf(decision)
	if err != nil {
		return ExecuteResult{}, err
	}

	switch decision.Outcome {
	case policy.OutcomeAllow:
		return s.run(ctx, req, tool, fingerprint, "")
	case policy.OutcomeDeny:
		return ExecuteResult{}, failure(CodePolicyDenied, nil)
	case policy.OutcomeRequireApproval:
		if req.ApprovalID == "" {
			binding := authorizationBinding(tool, decision)
			created, err := s.approvals.CreateContext(ctx, approval.Request{
				Decision: decision,
				Action:   actionFor(req, tool),
				Binding:  &binding,
			})
			if err != nil {
				return ExecuteResult{}, approvalFailure(err)
			}
			return ExecuteResult{
				Decision: outcome,
				Reason:   decision.Reason.String(),
				Approval: &ApprovalInfo{
					ID:        created.ID,
					Status:    string(created.Status),
					ExpiresAt: created.ExpiresAt,
				},
			}, nil
		}
		impl, err := s.executors.Lookup(tool.Executor)
		if err != nil {
			return ExecuteResult{}, failure(CodeExecutorUnavailable, err)
		}
		binding := authorizationBinding(tool, decision)
		consumed, err := s.approvals.ConsumeContextBound(ctx, req.ApprovalID, actionFor(req, tool), binding)
		if err != nil {
			return ExecuteResult{}, approvalFailure(err)
		}
		result, err := s.runWith(ctx, req, tool, fingerprint, req.ApprovalID, impl, outcome, decision.Reason)
		if err != nil {
			return ExecuteResult{}, err
		}
		result.Approval = &ApprovalInfo{
			ID:        consumed.ID,
			Status:    string(consumed.Status),
			ExpiresAt: consumed.ExpiresAt,
		}
		return result, nil
	default:
		return ExecuteResult{}, failure(CodeInternal, ErrInvalidRequest)
	}
}

func (s *Service) decide(principal authn.Principal, toolName string, arguments map[string]any) (registry.ToolInfo, policy.Decision, approval.ActionFingerprint, error) {
	tool, ok := s.registry.Tool(toolName)
	if !ok {
		return registry.ToolInfo{}, policy.Decision{}, "", failure(CodeInternal, ErrInvalidRequest)
	}
	fingerprint, err := approval.ComputeFingerprint(approval.Action{
		Principal: principal,
		Tool:      tool,
		Arguments: arguments,
	})
	if err != nil {
		return registry.ToolInfo{}, policy.Decision{}, "", failure(CodeInternal, err)
	}
	decision := s.policy.Evaluate(policy.Input{
		Principal: principal,
		Tool:      tool,
		Arguments: arguments,
	})
	return tool, decision, fingerprint, nil
}

func (s *Service) verifyOwnership(ctx context.Context, tool registry.ToolInfo, decision policy.Decision, req ExecuteRequest, fingerprint approval.ActionFingerprint) error {
	binding := tool.Resource
	if binding.Mode == registry.ResourceNone {
		return nil
	}
	denied := func() error {
		if err := s.appendOwnership(ctx, tool, req.Principal, fingerprint, req.ApprovalID, audit.EventOwnershipDenied, audit.ReasonOwnershipDenied); err != nil {
			return err
		}
		return failure(CodeOwnershipDenied, nil)
	}
	unavailable := func() error {
		if err := s.appendOwnership(ctx, tool, req.Principal, fingerprint, req.ApprovalID, audit.EventOwnershipUnavailable, audit.ReasonOwnershipUnavailable); err != nil {
			return err
		}
		return failure(CodeOwnershipUnavailable, nil)
	}

	if binding.Mode != registry.ResourceOwned || s.ownership == nil || decision.TenantID == "" {
		return unavailable()
	}
	if binding.TenantField != "" {
		rawTenant, ok := req.Arguments[binding.TenantField]
		tenant, ok := rawTenant.(string)
		if !ok || tenant != decision.TenantID {
			return denied()
		}
	}
	rawResourceID, ok := req.Arguments[binding.IDField]
	resourceID, ok := rawResourceID.(string)
	if !ok || !ownership.ValidResourceType(binding.Type) || !ownership.ValidResourceID(resourceID) {
		return denied()
	}

	owner, err := s.ownership.Owner(ctx, ownership.ResourceRef{Type: binding.Type, ID: resourceID})
	if err != nil {
		if errors.Is(err, ownership.ErrNotFound) {
			return denied()
		}
		return unavailable()
	}
	if err := ctx.Err(); err != nil {
		return unavailable()
	}
	if owner == "" {
		return unavailable()
	}
	if owner != decision.TenantID {
		return denied()
	}
	if err := s.appendOwnership(ctx, tool, req.Principal, fingerprint, req.ApprovalID, audit.EventOwnershipAllowed, audit.ReasonOwnershipAllowed); err != nil {
		return err
	}
	return nil
}

func (s *Service) appendOwnership(ctx context.Context, tool registry.ToolInfo, principal authn.Principal, fingerprint approval.ActionFingerprint, approvalID string, eventType audit.EventType, reason audit.ReasonCode) error {
	_, err := s.audit.AppendContext(ctx, audit.Event{
		Type:              eventType,
		ApprovalID:        approvalID,
		AgentID:           principal.AgentID(),
		ToolName:          tool.Name,
		ActionFingerprint: string(fingerprint),
		ReasonCode:        reason,
	})
	if err != nil {
		return failure(CodeAuditUnavailable, err)
	}
	return nil
}

func (s *Service) run(ctx context.Context, req ExecuteRequest, tool registry.ToolInfo, fingerprint approval.ActionFingerprint, approvalID string) (ExecuteResult, error) {
	impl, err := s.executors.Lookup(tool.Executor)
	if err != nil {
		return ExecuteResult{}, failure(CodeExecutorUnavailable, err)
	}
	return s.runWith(ctx, req, tool, fingerprint, approvalID, impl, OutcomeAllow, policy.ReasonAllowed)
}

func (s *Service) runWith(
	ctx context.Context,
	req ExecuteRequest,
	tool registry.ToolInfo,
	fingerprint approval.ActionFingerprint,
	approvalID string,
	impl executor.Executor,
	outcome Outcome,
	reason policy.ReasonCode,
) (ExecuteResult, error) {
	if err := s.appendExecution(ctx, tool, req.Principal, fingerprint, approvalID, audit.EventExecutionStarted, audit.ReasonExecutionStarted); err != nil {
		return ExecuteResult{}, err
	}

	result, execErr := impl.Execute(ctx, executor.Input{
		AgentID:        req.Principal.AgentID(),
		RequestID:      req.RequestID,
		ToolName:       tool.Name,
		Arguments:      req.Arguments,
		IdempotencyKey: req.IdempotencyKey,
	})
	if execErr != nil {
		if err := s.appendExecution(ctx, tool, req.Principal, fingerprint, approvalID, audit.EventExecutionFailed, audit.ReasonExecutionFailed); err != nil {
			return ExecuteResult{}, failure(CodeExecutionOutcomeUnknown, err)
		}
		return ExecuteResult{}, failure(CodeExecutionFailed, execErr)
	}
	if err := s.appendExecution(ctx, tool, req.Principal, fingerprint, approvalID, audit.EventExecutionSucceeded, audit.ReasonExecutionSucceeded); err != nil {
		return ExecuteResult{}, failure(CodeExecutionOutcomeUnknown, err)
	}
	return ExecuteResult{Decision: outcome, Reason: reason.String(), Executed: true, Output: result.Output}, nil
}

func (s *Service) appendPolicyDecision(ctx context.Context, tool registry.ToolInfo, principal authn.Principal, fingerprint approval.ActionFingerprint, decision policy.Decision, approvalID string) error {
	eventType, reason, err := policyEvent(decision)
	if err != nil {
		return err
	}
	_, err = s.audit.AppendContext(ctx, audit.Event{
		Type:              eventType,
		ApprovalID:        approvalID,
		AgentID:           principal.AgentID(),
		ToolName:          tool.Name,
		ActionFingerprint: string(fingerprint),
		ReasonCode:        reason,
	})
	if err != nil {
		return failure(CodeAuditUnavailable, err)
	}
	return nil
}

func (s *Service) appendExecution(ctx context.Context, tool registry.ToolInfo, principal authn.Principal, fingerprint approval.ActionFingerprint, approvalID string, eventType audit.EventType, reason audit.ReasonCode) error {
	_, err := s.audit.AppendContext(ctx, audit.Event{
		Type:              eventType,
		ApprovalID:        approvalID,
		AgentID:           principal.AgentID(),
		ToolName:          tool.Name,
		ActionFingerprint: string(fingerprint),
		ReasonCode:        reason,
	})
	if err != nil {
		return failure(CodeAuditUnavailable, err)
	}
	return nil
}

func policyEvent(decision policy.Decision) (audit.EventType, audit.ReasonCode, error) {
	switch decision.Outcome {
	case policy.OutcomeAllow:
		return audit.EventPolicyAllowed, audit.ReasonCode(decision.Reason), nil
	case policy.OutcomeDeny:
		return audit.EventPolicyDenied, audit.ReasonCode(decision.Reason), nil
	case policy.OutcomeRequireApproval:
		return audit.EventPolicyApprovalRequired, audit.ReasonCode(decision.Reason), nil
	default:
		return "", "", failure(CodeInternal, ErrInvalidRequest)
	}
}

func outcomeOf(decision policy.Decision) (Outcome, error) {
	switch decision.Outcome {
	case policy.OutcomeAllow:
		return OutcomeAllow, nil
	case policy.OutcomeDeny:
		return OutcomeDeny, nil
	case policy.OutcomeRequireApproval:
		return OutcomeRequireApproval, nil
	default:
		return "", failure(CodeInternal, ErrInvalidRequest)
	}
}

func authorizationBinding(tool registry.ToolInfo, decision policy.Decision) approval.AuthorizationBinding {
	return approval.AuthorizationBinding{
		ToolName:          tool.Name,
		AuthorizedTenant:  decision.TenantID,
		PolicyTenantField: decision.TenantField,
		PolicyOutcome:     decision.Outcome,
		Resource: approval.ResourceBinding{
			Mode:        approval.ResourceMode(tool.Resource.Mode),
			Type:        tool.Resource.Type,
			IDField:     tool.Resource.IDField,
			TenantField: tool.Resource.TenantField,
		},
	}
}

func actionFor(req ExecuteRequest, tool registry.ToolInfo) approval.Action {
	return approval.Action{
		Principal: req.Principal,
		Tool:      tool,
		Arguments: req.Arguments,
	}
}

func approvalFailure(err error) error {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		return failure(CodeApprovalNotFound, err)
	case errors.Is(err, approval.ErrRejected):
		return failure(CodeApprovalRejected, err)
	case errors.Is(err, approval.ErrExpired):
		return failure(CodeApprovalExpired, err)
	case errors.Is(err, approval.ErrConsumed):
		return failure(CodeApprovalConsumed, err)
	case errors.Is(err, approval.ErrFingerprintMismatch):
		return failure(CodeApprovalMismatch, err)
	case errors.Is(err, approval.ErrNotApproved), errors.Is(err, approval.ErrNotPending):
		return failure(CodeApprovalNotReady, err)
	case errors.Is(err, approval.ErrNotRequired):
		return failure(CodeApprovalNotRequired, err)
	case errors.Is(err, approval.ErrCapacity):
		return failure(CodeApprovalCapacity, err)
	case errors.Is(err, approval.ErrReviewDataTooLarge):
		return failure(CodeReviewDataTooLarge, err)
	case errors.Is(err, approval.ErrAudit):
		return failure(CodeAuditUnavailable, err)
	case errors.Is(err, approval.ErrUnavailable):
		return failure(CodeUnavailable, err)
	default:
		return failure(CodeInternal, err)
	}
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = cloneValue(item)
		}
		return out
	default:
		return v
	}
}
