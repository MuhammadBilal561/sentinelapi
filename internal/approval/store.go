package approval

import (
	"context"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
)

// Store is the durable implementation seam for approval lifecycle operations.
// Implementations must commit each state transition and its audit event in one
// database transaction.
type Store interface {
	Available() bool
	Create(ctx context.Context, a Approval, event audit.Event) (Approval, error)
	Get(ctx context.Context, id string) (Approval, error)
	ListSummaries(ctx context.Context) ([]Approval, error)
	ListPage(ctx context.Context, options ListOptions) (ListPage, error)
	Approve(ctx context.Context, id string, reviewer Reviewer, now time.Time) (Approval, error)
	Reject(ctx context.Context, id string, reviewer Reviewer, now time.Time) (Approval, error)
	Expire(ctx context.Context, id string, now time.Time) (Approval, error)
	Consume(ctx context.Context, id string, action Action, now time.Time) (Approval, error)
	ConsumeBound(ctx context.Context, id string, action Action, binding BindingFingerprint, now time.Time) (Approval, error)
}

// EventFor builds the approval audit event for an approval snapshot.
func EventFor(a Approval, eventType audit.EventType, reviewerID string) audit.Event {
	return audit.Event{
		Type:              eventType,
		ApprovalID:        a.ID,
		AgentID:           a.AgentID,
		ToolName:          a.ToolName,
		ActionFingerprint: string(a.Fingerprint),
		ReviewerID:        reviewerID,
	}
}

// PendingStatusError maps a non-pending lifecycle state to the existing
// approval errors.
func PendingStatusError(status Status) error { return pendingStatusError(status) }
