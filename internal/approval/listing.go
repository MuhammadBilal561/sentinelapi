package approval

import (
	"container/heap"
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

const (
	// DefaultListLimit matches the HTTP approval-list default.
	DefaultListLimit = 20
	// MaxListLimit matches the HTTP approval-list maximum.
	MaxListLimit = 100
)

// Summary is the bounded approval projection returned by listing APIs. It
// deliberately contains no review snapshot or raw arguments.
type Summary struct {
	ID          string
	Status      Status
	AgentID     string
	ToolName    string
	ToolVersion int
	ToolRisk    registry.Risk
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// ListOptions is one reviewer-scoped approval listing request. AgentScope and
// ToolScope must come from authenticated reviewer authorization, never from
// request data. Empty scope means deny-all.
type ListOptions struct {
	AgentScope []string
	ToolScope  []string

	Status   Status
	AgentID  string
	ToolName string
	Cursor   string
	Limit    int
}

// ListPage is a bounded page of approval summaries.
type ListPage struct {
	Approvals  []Summary
	NextCursor string
}

// Normalize validates listing options, copies mutable scope slices and applies
// the default limit. It is used by both manager and durable store boundaries.
func (o ListOptions) Normalize() (ListOptions, error) {
	o.AgentScope = append([]string(nil), o.AgentScope...)
	o.ToolScope = append([]string(nil), o.ToolScope...)
	for _, agent := range o.AgentScope {
		if !authn.ValidAgentID(agent) {
			return ListOptions{}, ErrInvalidScope
		}
	}
	for _, tool := range o.ToolScope {
		if !registry.ValidToolName(tool) {
			return ListOptions{}, ErrInvalidScope
		}
	}
	if o.Status != "" && !validListStatus(o.Status) {
		return ListOptions{}, ErrInvalidListOptions
	}
	if o.AgentID != "" && !authn.ValidAgentID(o.AgentID) {
		return ListOptions{}, ErrInvalidListOptions
	}
	if o.ToolName != "" && !registry.ValidToolName(o.ToolName) {
		return ListOptions{}, ErrInvalidListOptions
	}
	if o.Cursor != "" && !audit.ValidApprovalID(o.Cursor) {
		return ListOptions{}, ErrInvalidListOptions
	}
	if o.Limit == 0 {
		o.Limit = DefaultListLimit
	}
	if o.Limit < 1 || o.Limit > MaxListLimit {
		return ListOptions{}, ErrInvalidListOptions
	}
	return o, nil
}

func validListStatus(status Status) bool {
	switch status {
	case Pending, Approved, Rejected, Expired, Consumed:
		return true
	default:
		return false
	}
}

func inScope(scope []string, value string) bool {
	for _, allowed := range scope {
		if allowed == value {
			return true
		}
	}
	return false
}

// Summary returns the lightweight listing projection.
func (a Approval) Summary() Summary {
	return Summary{
		ID: a.ID, Status: a.Status, AgentID: a.AgentID, ToolName: a.ToolName,
		ToolVersion: a.ToolVersion, ToolRisk: a.ToolRisk,
		CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt,
	}
}

func (r *approvalRecord) summaryView() Summary {
	return Summary{
		ID: r.ID, Status: r.Status, AgentID: r.AgentID, ToolName: r.ToolName,
		ToolVersion: r.ToolVersion, ToolRisk: r.ToolRisk,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt,
	}
}

type summaryMaxHeap []Summary

func (h summaryMaxHeap) Len() int           { return len(h) }
func (h summaryMaxHeap) Less(i, j int) bool { return h[i].ID > h[j].ID }
func (h summaryMaxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *summaryMaxHeap) Push(x any)        { *h = append(*h, x.(Summary)) }
func (h *summaryMaxHeap) Pop() any {
	old := *h
	n := len(old)
	value := old[n-1]
	*h = old[:n-1]
	return value
}

// ListPageContext returns a bounded, reviewer-scoped page from memory mode.
// Durable page queries are implemented in a later stage.
func (m *Manager) ListPageContext(ctx context.Context, options ListOptions) (ListPage, error) {
	if !m.usable() {
		return ListPage{}, ErrUnavailable
	}
	if ctx == nil {
		return ListPage{}, ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return ListPage{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	options, err := options.Normalize()
	if err != nil {
		return ListPage{}, err
	}
	if len(options.AgentScope) == 0 || len(options.ToolScope) == 0 {
		return ListPage{Approvals: []Summary{}}, nil
	}
	if m.store != nil {
		return m.store.ListPage(ctx, options)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return ListPage{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	candidates := &summaryMaxHeap{}
	heap.Init(candidates)
	for _, rec := range m.approvals {
		if !inScope(options.AgentScope, rec.AgentID) || !inScope(options.ToolScope, rec.ToolName) {
			continue
		}
		if options.Status != "" && rec.Status != options.Status {
			continue
		}
		if options.AgentID != "" && rec.AgentID != options.AgentID {
			continue
		}
		if options.ToolName != "" && rec.ToolName != options.ToolName {
			continue
		}
		if options.Cursor != "" && rec.ID <= options.Cursor {
			continue
		}
		heap.Push(candidates, rec.summaryView())
		if candidates.Len() > options.Limit+1 {
			heap.Pop(candidates)
		}
	}
	out := make([]Summary, candidates.Len())
	for i := len(out) - 1; i >= 0; i-- {
		out[i] = heap.Pop(candidates).(Summary)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	page := ListPage{Approvals: out}
	if len(out) > options.Limit {
		page.Approvals = out[:options.Limit]
		page.NextCursor = page.Approvals[len(page.Approvals)-1].ID
	}
	return page, nil
}
