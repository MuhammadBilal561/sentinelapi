package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

const (
	defaultApprovalListLimit = 20
	maxApprovalListLimit     = 100
	maxDecisionBodyBytes     = 4 << 10
)

type approvalHandlers struct {
	approvals *approval.Manager
	authz     *reviewers.Authorizer
}

type approvalSummary struct {
	ID          string `json:"id"`
	AgentID     string `json:"agent_id"`
	ToolName    string `json:"tool_name"`
	ToolVersion int    `json:"tool_version"`
	ToolRisk    string `json:"tool_risk"`
	Status      string `json:"status"`
	CreatedAt   string `json:"created_at"`
	ExpiresAt   string `json:"expires_at"`
}

type approvalDetail struct {
	approvalSummary
	ActionFingerprint string         `json:"action_fingerprint"`
	Review            map[string]any `json:"review,omitempty"`
	ReviewerID        string         `json:"reviewer_id,omitempty"`
	ConsumedAt        string         `json:"consumed_at,omitempty"`
}

type approvalListBody struct {
	RequestID  string            `json:"request_id"`
	Approvals  []approvalSummary `json:"approvals"`
	NextCursor string            `json:"next_cursor,omitempty"`
}

type approvalDetailBody struct {
	RequestID string         `json:"request_id"`
	Approval  approvalDetail `json:"approval"`
}

type approvalListOptions struct {
	Status   approval.Status
	AgentID  string
	ToolName string
	Limit    int
	Cursor   string
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func summarize(a approval.Approval) approvalSummary {
	return approvalSummary{
		ID:          a.ID,
		AgentID:     a.AgentID,
		ToolName:    a.ToolName,
		ToolVersion: a.ToolVersion,
		ToolRisk:    string(a.ToolRisk),
		Status:      string(a.Status),
		CreatedAt:   formatTime(a.CreatedAt),
		ExpiresAt:   formatTime(a.ExpiresAt),
	}
}

func detailOf(a approval.Approval) approvalDetail {
	return approvalDetail{
		approvalSummary:   summarize(a),
		ActionFingerprint: string(a.Fingerprint),
		Review:            a.ReviewData,
		ReviewerID:        a.ReviewerID,
		ConsumedAt:        formatTime(a.ConsumedAt),
	}
}

func (h *approvalHandlers) list(w http.ResponseWriter, r *http.Request) {
	principal, ok := ReviewerFromContext(r.Context())
	if !ok {
		writeUnauthenticated(w, r)
		return
	}
	if h.approvals == nil || !h.approvals.Available() || h.authz == nil {
		writeCode(w, r, CodeServiceUnavailable)
		return
	}
	opts, err := parseApprovalListOptions(r)
	if err != nil {
		writeCode(w, r, CodeInvalidRequest)
		return
	}

	list, err := h.approvals.ListSummariesContext(r.Context())
	if err != nil {
		writeApprovalError(w, r, err)
		return
	}
	var scoped []approval.Approval
	for _, a := range list {
		if h.authz.Authorize(principal, a.AgentID, a.ToolName) != nil {
			continue
		}
		if opts.Status != "" && a.Status != opts.Status {
			continue
		}
		if opts.AgentID != "" && a.AgentID != opts.AgentID {
			continue
		}
		if opts.ToolName != "" && a.ToolName != opts.ToolName {
			continue
		}
		if opts.Cursor != "" && a.ID <= opts.Cursor {
			continue
		}
		scoped = append(scoped, a)
	}
	sort.Slice(scoped, func(i, j int) bool { return scoped[i].ID < scoped[j].ID })

	next := ""
	if len(scoped) > opts.Limit {
		scoped = scoped[:opts.Limit]
		next = scoped[len(scoped)-1].ID
	}
	out := make([]approvalSummary, len(scoped))
	for i, a := range scoped {
		out[i] = summarize(a)
	}
	writeJSON(w, http.StatusOK, approvalListBody{
		RequestID:  RequestIDFromContext(r.Context()),
		Approvals:  out,
		NextCursor: next,
	})
}

func (h *approvalHandlers) detail(w http.ResponseWriter, r *http.Request) {
	principal, ok := ReviewerFromContext(r.Context())
	if !ok {
		writeUnauthenticated(w, r)
		return
	}
	a, code := h.accessible(r.Context(), principal, r.PathValue("id"))
	if code != "" {
		writeCode(w, r, code)
		return
	}
	writeJSON(w, http.StatusOK, approvalDetailBody{
		RequestID: RequestIDFromContext(r.Context()),
		Approval:  detailOf(a),
	})
}

func (h *approvalHandlers) approve(w http.ResponseWriter, r *http.Request) {
	h.decide(w, r, true)
}

func (h *approvalHandlers) reject(w http.ResponseWriter, r *http.Request) {
	h.decide(w, r, false)
}

func (h *approvalHandlers) decide(w http.ResponseWriter, r *http.Request, approveAction bool) {
	principal, ok := ReviewerFromContext(r.Context())
	if !ok {
		writeUnauthenticated(w, r)
		return
	}
	if r.URL.RawQuery != "" {
		writeCode(w, r, CodeInvalidRequest)
		return
	}
	if !h.emptyDecisionBody(w, r) {
		return
	}
	a, code := h.accessible(r.Context(), principal, r.PathValue("id"))
	if code != "" {
		writeCode(w, r, code)
		return
	}
	reviewer, err := approval.NewReviewer(principal.ReviewerID())
	if err != nil {
		writeCode(w, r, CodeInternalError)
		return
	}
	var updated approval.Approval
	if approveAction {
		updated, err = h.approvals.ApproveContext(r.Context(), a.ID, reviewer)
	} else {
		updated, err = h.approvals.RejectContext(r.Context(), a.ID, reviewer)
	}
	if err != nil {
		writeApprovalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, approvalDetailBody{
		RequestID: RequestIDFromContext(r.Context()),
		Approval:  detailOf(updated),
	})
}

func (h *approvalHandlers) accessible(ctx context.Context, principal reviewers.Principal, id string) (approval.Approval, string) {
	if h.approvals == nil || !h.approvals.Available() || h.authz == nil {
		return approval.Approval{}, CodeServiceUnavailable
	}
	if !validApprovalID(id) {
		return approval.Approval{}, CodeApprovalNotFound
	}
	a, err := h.approvals.GetContext(ctx, id)
	if err != nil {
		switch {
		case errors.Is(err, approval.ErrNotFound):
			return approval.Approval{}, CodeApprovalNotFound
		case errors.Is(err, approval.ErrUnavailable):
			return approval.Approval{}, CodeServiceUnavailable
		default:
			return approval.Approval{}, CodeInternalError
		}
	}
	if h.authz.Authorize(principal, a.AgentID, a.ToolName) != nil {
		return approval.Approval{}, CodeApprovalNotFound
	}
	return a, ""
}

func (h *approvalHandlers) emptyDecisionBody(w http.ResponseWriter, r *http.Request) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDecisionBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeCode(w, r, CodeRequestTooLarge)
		} else {
			writeCode(w, r, CodeInvalidRequest)
		}
		return false
	}
	if len(bytes.TrimSpace(body)) != 0 {
		writeCode(w, r, CodeInvalidRequest)
		return false
	}
	return true
}

func writeApprovalError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, approval.ErrNotFound):
		writeCode(w, r, CodeApprovalNotFound)
	case errors.Is(err, approval.ErrRejected):
		writeCode(w, r, CodeApprovalRejected)
	case errors.Is(err, approval.ErrExpired):
		writeCode(w, r, CodeApprovalExpired)
	case errors.Is(err, approval.ErrConsumed):
		writeCode(w, r, CodeApprovalConsumed)
	case errors.Is(err, approval.ErrNotApproved), errors.Is(err, approval.ErrNotPending):
		writeCode(w, r, CodeApprovalNotReady)
	case errors.Is(err, approval.ErrAudit):
		writeCode(w, r, CodeAuditUnavailable)
	case errors.Is(err, approval.ErrUnavailable):
		writeCode(w, r, CodeServiceUnavailable)
	default:
		writeCode(w, r, CodeInternalError)
	}
}

func parseApprovalListOptions(r *http.Request) (approvalListOptions, error) {
	opts := approvalListOptions{Limit: defaultApprovalListLimit}
	allowed := map[string]bool{
		"status": true, "agent_id": true, "tool_name": true, "limit": true, "cursor": true,
	}
	for name, values := range r.URL.Query() {
		if !allowed[name] || len(values) != 1 {
			return approvalListOptions{}, errors.New("invalid query")
		}
		value := values[0]
		switch name {
		case "status":
			opts.Status = approval.Status(value)
			if !validApprovalStatus(opts.Status) {
				return approvalListOptions{}, errors.New("invalid status")
			}
		case "agent_id":
			if !authn.ValidAgentID(value) {
				return approvalListOptions{}, errors.New("invalid agent")
			}
			opts.AgentID = value
		case "tool_name":
			if !registry.ValidToolName(value) {
				return approvalListOptions{}, errors.New("invalid tool")
			}
			opts.ToolName = value
		case "limit":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > maxApprovalListLimit {
				return approvalListOptions{}, errors.New("invalid limit")
			}
			opts.Limit = n
		case "cursor":
			if !validApprovalID(value) {
				return approvalListOptions{}, errors.New("invalid cursor")
			}
			opts.Cursor = value
		}
	}
	return opts, nil
}

func validApprovalStatus(s approval.Status) bool {
	switch s {
	case approval.Pending, approval.Approved, approval.Rejected, approval.Expired, approval.Consumed:
		return true
	default:
		return false
	}
}
