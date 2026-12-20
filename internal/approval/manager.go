package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// Status is the lifecycle state of an approval.
type Status string

const (
	// Pending means the approval has been created but not yet decided.
	Pending Status = "PENDING"
	// Approved means the approval was accepted.
	Approved Status = "APPROVED"
	// Rejected means the approval was denied.
	Rejected Status = "REJECTED"
	// Expired means a pending approval reached its deadline without a decision.
	Expired Status = "EXPIRED"
	// Consumed means the approval was used exactly once.
	Consumed Status = "CONSUMED"
)

const (
	// MaxCapacity is the hard limit for stored approvals.
	MaxCapacity = 100_000
	// DefaultTTL is used when Request.TTL is zero.
	DefaultTTL = 15 * time.Minute
	// MaxTTL is the longest approval lifetime accepted.
	MaxTTL = 24 * time.Hour

	approvalIDBytes = 8
)

// Config configures a Manager. Capacity must be positive and at most MaxCapacity.
// Now supplies the trusted clock; if nil it defaults to time.Now.
// Audit must be a non-nil *audit.Ledger; appends are performed through it.
type Config struct {
	Capacity int
	Now      func() time.Time
	Audit    *audit.Ledger
	Store    Store
}

// Manager stores approvals in memory by default or in a configured durable
// Store. It enforces the approval lifecycle, action and authorization-binding
// fingerprint matching, capacity in memory mode, expiry and audit. It is safe
// for concurrent use.
type Manager struct {
	mu        sync.Mutex
	capacity  int
	now       func() time.Time
	audit     *audit.Ledger
	store     Store
	approvals map[string]*approvalRecord
}

// Approval is a point-in-time copy of one approval.
type Approval struct {
	ID                 string
	Status             Status
	AgentID            string
	ToolName           string
	ToolVersion        int
	ToolRisk           registry.Risk
	ToolExecutor       string
	Fingerprint        ActionFingerprint
	BindingFingerprint BindingFingerprint
	ReviewData         map[string]any
	CreatedAt          time.Time
	ExpiresAt          time.Time
	ReviewerID         string
	ConsumedAt         time.Time
}

// approvalRecord holds the persistent state of one approval.
type approvalRecord struct {
	ID                 string
	Status             Status
	AgentID            string
	ToolName           string
	ToolVersion        int
	ToolRisk           registry.Risk
	ToolExecutor       string
	Fingerprint        ActionFingerprint
	BindingFingerprint BindingFingerprint
	ReviewData         map[string]any
	CreatedAt          time.Time
	ExpiresAt          time.Time
	ReviewerID         string
	ConsumedAt         time.Time
}

// New returns a new Manager. It validates the config, checks that the
// supplied audit ledger is non-nil, and initialises the internal map.
func New(c Config) (*Manager, error) {
	if c.Capacity <= 0 || c.Capacity > MaxCapacity {
		return nil, fmt.Errorf("%w: capacity must be between 1 and %d", ErrInvalidConfig, MaxCapacity)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Audit == nil {
		return nil, fmt.Errorf("%w: audit ledger is required", ErrInvalidConfig)
	}
	return &Manager{
		capacity:  c.Capacity,
		now:       c.Now,
		audit:     c.Audit,
		store:     c.Store,
		approvals: make(map[string]*approvalRecord),
	}, nil
}

// Request gathers everything needed to create a new approval. The Decision
// must have Outcome equal to policy.OutcomeRequireApproval; otherwise
// Create returns ErrNotRequired. The Action provides the trusted principal,
// tool metadata and the JSON arguments.
type Request struct {
	Decision policy.Decision
	Action   Action
	TTL      time.Duration
	// Binding is optional during the M5.6 migration. When present, its
	// fingerprint is computed from the typed fields and stored with the approval.
	Binding *AuthorizationBinding
}

// Create creates a PENDING approval when req.Decision requires approval. It
// snapshots only the tool's configured review fields, bounded to
// MaxReviewDataBytes, for later reviewer display.
func (m *Manager) Create(req Request) (Approval, error) {
	return m.CreateContext(context.Background(), req)
}

// CreateContext is Create with request cancellation for durable stores.
func (m *Manager) CreateContext(ctx context.Context, req Request) (Approval, error) {
	if !m.usable() {
		return Approval{}, ErrUnavailable
	}
	if req.Decision.Outcome != policy.OutcomeRequireApproval {
		return Approval{}, ErrNotRequired
	}

	fingerprint, err := ComputeFingerprint(req.Action)
	if err != nil {
		return Approval{}, err
	}
	reviewData, err := snapshotReviewData(req.Action.Tool, req.Action.Arguments)
	if err != nil {
		return Approval{}, err
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < 0 || ttl > MaxTTL {
		return Approval{}, ErrInvalidTTL
	}
	var bindingFingerprint BindingFingerprint
	if req.Binding != nil {
		bindingFingerprint, err = ComputeBindingFingerprint(*req.Binding)
		if err != nil {
			return Approval{}, err
		}
	}
	if m.store != nil {
		now, err := m.currentTime()
		if err != nil {
			return Approval{}, err
		}
		id, err := newApprovalID()
		if err != nil {
			return Approval{}, err
		}
		a := Approval{
			ID: id, Status: Pending, AgentID: req.Action.Principal.AgentID(),
			ToolName: req.Action.Tool.Name, ToolVersion: req.Action.Tool.Version,
			ToolRisk: req.Action.Tool.Risk, ToolExecutor: req.Action.Tool.Executor,
			Fingerprint: fingerprint, BindingFingerprint: bindingFingerprint,
			ReviewData: reviewData, CreatedAt: now, ExpiresAt: now.Add(ttl),
		}
		return m.store.Create(ctx, a, EventFor(a, audit.EventApprovalRequested, ""))
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.approvals) >= m.capacity {
		return Approval{}, ErrCapacity
	}
	now, err := m.currentTime()
	if err != nil {
		return Approval{}, err
	}
	id, err := m.uniqueIDLocked()
	if err != nil {
		return Approval{}, err
	}
	rec := &approvalRecord{
		ID:                 id,
		Status:             Pending,
		AgentID:            req.Action.Principal.AgentID(),
		ToolName:           req.Action.Tool.Name,
		ToolVersion:        req.Action.Tool.Version,
		ToolRisk:           req.Action.Tool.Risk,
		ToolExecutor:       req.Action.Tool.Executor,
		Fingerprint:        fingerprint,
		BindingFingerprint: bindingFingerprint,
		ReviewData:         reviewData,
		CreatedAt:          now,
		ExpiresAt:          now.Add(ttl),
	}
	if _, err := m.audit.Append(eventFor(rec, audit.EventApprovalRequested, "")); err != nil {
		return Approval{}, auditFailure(err)
	}
	m.approvals[id] = rec
	return rec.approval(), nil
}

// Get returns a copy of the approval with the supplied ID.
func (m *Manager) Get(id string) (Approval, error) {
	return m.GetContext(context.Background(), id)
}

// GetContext is Get with request cancellation for durable stores.
func (m *Manager) GetContext(ctx context.Context, id string) (Approval, error) {
	if !m.usable() {
		return Approval{}, ErrUnavailable
	}
	if m.store != nil {
		return m.store.Get(ctx, id)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.lookupLocked(id)
	if err != nil {
		return Approval{}, err
	}
	return rec.approval(), nil
}

// Available reports whether the manager was constructed with its required
// dependencies.
func (m *Manager) Available() bool { return m.usable() }

// ListSummaries returns defensive copies of every stored approval without the
// review-field snapshot, in unspecified order. Callers that expose them must
// sort and filter. A nil or unusable manager returns nil.
func (m *Manager) ListSummaries() ([]Approval, error) {
	return m.ListSummariesContext(context.Background())
}

// ListSummariesContext is ListSummaries with an error for durable stores.
func (m *Manager) ListSummariesContext(ctx context.Context) ([]Approval, error) {
	if !m.usable() {
		return nil, ErrUnavailable
	}
	if m.store != nil {
		return m.store.ListSummaries(ctx)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Approval, 0, len(m.approvals))
	for _, rec := range m.approvals {
		out = append(out, rec.summary())
	}
	return out, nil
}

// Approve moves a pending approval to APPROVED.
func (m *Manager) Approve(id string, reviewer Reviewer) (Approval, error) {
	return m.ApproveContext(context.Background(), id, reviewer)
}

// ApproveContext is Approve with request cancellation for durable stores.
func (m *Manager) ApproveContext(ctx context.Context, id string, reviewer Reviewer) (Approval, error) {
	if !m.usable() {
		return Approval{}, ErrUnavailable
	}
	if reviewer.IsZero() {
		return Approval{}, ErrInvalidReviewer
	}
	if m.store != nil {
		now, err := m.currentTime()
		if err != nil {
			return Approval{}, err
		}
		return m.store.Approve(ctx, id, reviewer, now)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.lookupLocked(id)
	if err != nil {
		return Approval{}, err
	}
	if rec.Status != Pending {
		return Approval{}, pendingStatusError(rec.Status)
	}
	now, err := m.currentTime()
	if err != nil {
		return Approval{}, err
	}
	if !now.Before(rec.ExpiresAt) {
		if err := m.expireLocked(rec); err != nil {
			return Approval{}, err
		}
		return Approval{}, ErrExpired
	}
	if _, err := m.audit.Append(eventFor(rec, audit.EventApprovalApproved, reviewer.ID())); err != nil {
		return Approval{}, auditFailure(err)
	}
	rec.Status = Approved
	rec.ReviewerID = reviewer.ID()
	return rec.approval(), nil
}

// Reject moves a pending approval to REJECTED.
func (m *Manager) Reject(id string, reviewer Reviewer) (Approval, error) {
	return m.RejectContext(context.Background(), id, reviewer)
}

// RejectContext is Reject with request cancellation for durable stores.
func (m *Manager) RejectContext(ctx context.Context, id string, reviewer Reviewer) (Approval, error) {
	if !m.usable() {
		return Approval{}, ErrUnavailable
	}
	if reviewer.IsZero() {
		return Approval{}, ErrInvalidReviewer
	}
	if m.store != nil {
		now, err := m.currentTime()
		if err != nil {
			return Approval{}, err
		}
		return m.store.Reject(ctx, id, reviewer, now)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.lookupLocked(id)
	if err != nil {
		return Approval{}, err
	}
	if rec.Status != Pending {
		return Approval{}, pendingStatusError(rec.Status)
	}
	now, err := m.currentTime()
	if err != nil {
		return Approval{}, err
	}
	if !now.Before(rec.ExpiresAt) {
		if err := m.expireLocked(rec); err != nil {
			return Approval{}, err
		}
		return Approval{}, ErrExpired
	}
	if _, err := m.audit.Append(eventFor(rec, audit.EventApprovalRejected, reviewer.ID())); err != nil {
		return Approval{}, auditFailure(err)
	}
	rec.Status = Rejected
	rec.ReviewerID = reviewer.ID()
	return rec.approval(), nil
}

// Expire moves a pending approval to EXPIRED once its deadline is reached.
func (m *Manager) Expire(id string) (Approval, error) {
	return m.ExpireContext(context.Background(), id)
}

// ExpireContext is Expire with request cancellation for durable stores.
func (m *Manager) ExpireContext(ctx context.Context, id string) (Approval, error) {
	if !m.usable() {
		return Approval{}, ErrUnavailable
	}
	if m.store != nil {
		now, err := m.currentTime()
		if err != nil {
			return Approval{}, err
		}
		return m.store.Expire(ctx, id, now)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.lookupLocked(id)
	if err != nil {
		return Approval{}, err
	}
	if rec.Status != Pending {
		return Approval{}, pendingStatusError(rec.Status)
	}
	now, err := m.currentTime()
	if err != nil {
		return Approval{}, err
	}
	if now.Before(rec.ExpiresAt) {
		return Approval{}, ErrNotExpired
	}
	if err := m.expireLocked(rec); err != nil {
		return Approval{}, err
	}
	return rec.approval(), nil
}

// Consume uses an APPROVED approval exactly once for the bound action.
func (m *Manager) Consume(id string, action Action) (Approval, error) {
	return m.ConsumeContext(context.Background(), id, action)
}

// ConsumeContext is Consume with request cancellation for durable stores. It
// refuses approvals carrying an authorization binding; those must be consumed
// with ConsumeContextBound. The unbound path exists only for legacy
// compatibility during the M5.6 migration.
func (m *Manager) ConsumeContext(ctx context.Context, id string, action Action) (Approval, error) {
	if !m.usable() {
		return Approval{}, ErrUnavailable
	}
	if m.store != nil {
		now, err := m.currentTime()
		if err != nil {
			return Approval{}, err
		}
		return m.store.Consume(ctx, id, action, now)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.lookupLocked(id)
	if err != nil {
		return Approval{}, err
	}
	switch rec.Status {
	case Rejected:
		return Approval{}, ErrRejected
	case Expired:
		return Approval{}, ErrExpired
	case Consumed:
		return Approval{}, ErrConsumed
	case Pending, Approved:
	default:
		return Approval{}, ErrNotApproved
	}
	now, err := m.currentTime()
	if err != nil {
		return Approval{}, err
	}
	if rec.Status == Pending {
		if !now.Before(rec.ExpiresAt) {
			if err := m.expireLocked(rec); err != nil {
				return Approval{}, err
			}
			return Approval{}, ErrExpired
		}
		return Approval{}, ErrNotApproved
	}
	if !now.Before(rec.ExpiresAt) {
		return Approval{}, ErrExpired
	}
	fingerprint, err := ComputeFingerprint(action)
	if err != nil {
		return Approval{}, err
	}
	if fingerprint != rec.Fingerprint {
		return Approval{}, ErrFingerprintMismatch
	}
	if rec.BindingFingerprint != "" {
		return Approval{}, ErrFingerprintMismatch
	}
	if _, err := m.audit.Append(eventFor(rec, audit.EventApprovalConsumed, "")); err != nil {
		return Approval{}, auditFailure(err)
	}
	rec.Status = Consumed
	rec.ConsumedAt = now
	return rec.approval(), nil
}

// ConsumeContextBound consumes an approval only when both the exact action and
// the trusted authorization-binding fingerprints match. A legacy NULL binding
// is never treated as a wildcard.
func (m *Manager) ConsumeContextBound(ctx context.Context, id string, action Action, binding AuthorizationBinding) (Approval, error) {
	if !m.usable() {
		return Approval{}, ErrUnavailable
	}
	bindingFingerprint, err := ComputeBindingFingerprint(binding)
	if err != nil {
		return Approval{}, err
	}
	if m.store != nil {
		now, err := m.currentTime()
		if err != nil {
			return Approval{}, err
		}
		return m.store.ConsumeBound(ctx, id, action, bindingFingerprint, now)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.lookupLocked(id)
	if err != nil {
		return Approval{}, err
	}
	switch rec.Status {
	case Rejected:
		return Approval{}, ErrRejected
	case Expired:
		return Approval{}, ErrExpired
	case Consumed:
		return Approval{}, ErrConsumed
	case Pending, Approved:
	default:
		return Approval{}, ErrNotApproved
	}
	now, err := m.currentTime()
	if err != nil {
		return Approval{}, err
	}
	if rec.Status == Pending {
		if !now.Before(rec.ExpiresAt) {
			if err := m.expireLocked(rec); err != nil {
				return Approval{}, err
			}
			return Approval{}, ErrExpired
		}
		return Approval{}, ErrNotApproved
	}
	if !now.Before(rec.ExpiresAt) {
		return Approval{}, ErrExpired
	}
	fingerprint, err := ComputeFingerprint(action)
	if err != nil {
		return Approval{}, err
	}
	if fingerprint != rec.Fingerprint || rec.BindingFingerprint == "" || rec.BindingFingerprint != bindingFingerprint {
		return Approval{}, ErrFingerprintMismatch
	}
	if _, err := m.audit.Append(eventFor(rec, audit.EventApprovalConsumed, "")); err != nil {
		return Approval{}, auditFailure(err)
	}
	rec.Status = Consumed
	rec.ConsumedAt = now
	return rec.approval(), nil
}
func (m *Manager) usable() bool {
	return m != nil && m.audit != nil && m.now != nil && m.approvals != nil
}

func (m *Manager) currentTime() (time.Time, error) {
	now := m.now()
	if now.IsZero() {
		return time.Time{}, ErrClock
	}
	return now.UTC(), nil
}

func (m *Manager) lookupLocked(id string) (*approvalRecord, error) {
	rec, ok := m.approvals[id]
	if !ok {
		return nil, ErrNotFound
	}
	return rec, nil
}

func (m *Manager) uniqueIDLocked() (string, error) {
	for {
		id, err := newApprovalID()
		if err != nil {
			return "", err
		}
		if _, exists := m.approvals[id]; !exists {
			return id, nil
		}
	}
}

func (m *Manager) expireLocked(rec *approvalRecord) error {
	if _, err := m.audit.Append(eventFor(rec, audit.EventApprovalExpired, "")); err != nil {
		return auditFailure(err)
	}
	rec.Status = Expired
	return nil
}

func (r *approvalRecord) summary() Approval {
	return Approval{
		ID:                 r.ID,
		Status:             r.Status,
		AgentID:            r.AgentID,
		ToolName:           r.ToolName,
		ToolVersion:        r.ToolVersion,
		ToolRisk:           r.ToolRisk,
		ToolExecutor:       r.ToolExecutor,
		Fingerprint:        r.Fingerprint,
		BindingFingerprint: r.BindingFingerprint,
		CreatedAt:          r.CreatedAt,
		ExpiresAt:          r.ExpiresAt,
		ReviewerID:         r.ReviewerID,
		ConsumedAt:         r.ConsumedAt,
	}
}

func (r *approvalRecord) approval() Approval {
	a := r.summary()
	a.ReviewData = cloneReviewData(r.ReviewData)
	return a
}

func eventFor(rec *approvalRecord, eventType audit.EventType, reviewerID string) audit.Event {
	return audit.Event{
		Type:              eventType,
		ApprovalID:        rec.ID,
		AgentID:           rec.AgentID,
		ToolName:          rec.ToolName,
		ActionFingerprint: string(rec.Fingerprint),
		ReviewerID:        reviewerID,
	}
}

func pendingStatusError(status Status) error {
	switch status {
	case Rejected:
		return ErrRejected
	case Expired:
		return ErrExpired
	case Consumed:
		return ErrConsumed
	default:
		return ErrNotPending
	}
}

func auditFailure(err error) error {
	return fmt.Errorf("%w: %v", ErrAudit, err)
}

func newApprovalID() (string, error) {
	var raw [approvalIDBytes]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", ErrIDGeneration
	}
	return "apr_" + hex.EncodeToString(raw[:]), nil
}
