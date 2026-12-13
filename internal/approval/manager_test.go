package approval

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

type testClock struct {
	now time.Time
}

func (c *testClock) Now() time.Time { return c.now }

func (c *testClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

func newHarness(t *testing.T) (*Manager, *audit.Ledger, *testClock) {
	t.Helper()
	c := &testClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	ledger, err := audit.New(audit.Config{Capacity: 64, Now: c.Now})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	mgr, err := New(Config{Capacity: 16, Audit: ledger, Now: c.Now})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	return mgr, ledger, c
}

func mustPrincipal(t *testing.T, agentID string) authn.Principal {
	t.Helper()
	key, err := authn.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("authn.GenerateKey: %v", err)
	}
	auth, err := authn.New([]authn.KeyEntry{{AgentID: agentID, KeyID: key.ID, Hash: key.Hash}})
	if err != nil {
		t.Fatalf("authn.New: %v", err)
	}
	principal, err := auth.Authenticate(key.Token)
	if err != nil {
		t.Fatalf("authn.Authenticate: %v", err)
	}
	return principal
}

func refundTool() registry.ToolInfo {
	return registry.ToolInfo{
		Name:         "payments.refund",
		Version:      1,
		Risk:         registry.RiskWrite,
		Executor:     "mock.payments",
		ReviewFields: []string{"order_id", "amount_cents", "reason"},
		AuditFields:  []string{"tenant_id", "order_id", "amount_cents"},
	}
}

func refundArguments() map[string]any {
	return map[string]any{
		"tenant_id":    "t_demo",
		"order_id":     "ord_1001",
		"amount_cents": json.Number("2500"),
		"reason":       "customer request",
	}
}

func mustAction(t *testing.T) Action {
	t.Helper()
	return Action{
		Principal: mustPrincipal(t, "support_bot"),
		Tool:      refundTool(),
		Arguments: refundArguments(),
	}
}

func cloneArguments(args map[string]any) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	return out
}

func requireApproval() policy.Decision {
	return policy.Decision{Outcome: policy.OutcomeRequireApproval, Reason: policy.ReasonApprovalRequired}
}

func TestDecisionRequiresApproval(t *testing.T) {
	mgr, ledger, _ := newHarness(t)
	action := mustAction(t)
	wantFingerprint, err := ComputeFingerprint(action)
	if err != nil {
		t.Fatalf("ComputeFingerprint: %v", err)
	}

	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("REQUIRE_APPROVAL must create an approval: %v", err)
	}
	if created.ID == "" {
		t.Fatal("created approval has an empty ID")
	}
	if !audit.ValidApprovalID(created.ID) {
		t.Fatalf("approval ID %q has invalid format", created.ID)
	}
	if created.Status != Pending {
		t.Fatalf("created status = %s, want %s", created.Status, Pending)
	}
	if created.Fingerprint != wantFingerprint {
		t.Fatalf("fingerprint = %s, want %s", created.Fingerprint, wantFingerprint)
	}
	if created.AgentID != "support_bot" {
		t.Fatalf("agent ID = %q, want support_bot", created.AgentID)
	}
	if created.ToolName != "payments.refund" {
		t.Fatalf("tool name = %q, want payments.refund", created.ToolName)
	}
	if created.ToolVersion != 1 || created.ToolRisk != registry.RiskWrite {
		t.Fatalf("tool metadata = %q version %d, want write version 1", created.ToolRisk, created.ToolVersion)
	}
	if created.ToolExecutor != "mock.payments" {
		t.Fatalf("tool executor = %q, want mock.payments", created.ToolExecutor)
	}

	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Pending {
		t.Fatalf("stored status = %s, want %s", stored.Status, Pending)
	}
	if stored.Fingerprint != wantFingerprint {
		t.Fatalf("stored fingerprint = %s, want %s", stored.Fingerprint, wantFingerprint)
	}

	head, ok := ledger.Head()
	if !ok {
		t.Fatal("audit ledger has no head after approval creation")
	}
	if head.Event.Type != audit.EventApprovalRequested {
		t.Fatalf("audit event type = %s, want %s", head.Event.Type, audit.EventApprovalRequested)
	}
	if head.Event.ApprovalID != created.ID {
		t.Fatalf("audit approval ID = %s, want %s", head.Event.ApprovalID, created.ID)
	}
	if head.Event.AgentID != created.AgentID {
		t.Fatalf("audit agent ID = %s, want %s", head.Event.AgentID, created.AgentID)
	}
	if head.Event.ToolName != created.ToolName {
		t.Fatalf("audit tool name = %s, want %s", head.Event.ToolName, created.ToolName)
	}
	if head.Event.ActionFingerprint != string(wantFingerprint) {
		t.Fatalf("audit fingerprint = %s, want %s", head.Event.ActionFingerprint, wantFingerprint)
	}
	if head.Event.ReviewerID != "" {
		t.Fatalf("requested event reviewer = %q, want empty", head.Event.ReviewerID)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}

	before := ledger.Len()
	cases := []struct {
		name     string
		decision policy.Decision
	}{
		{name: "allow", decision: policy.Decision{Outcome: policy.OutcomeAllow, Reason: policy.ReasonAllowed}},
		{name: "deny", decision: policy.Decision{Outcome: policy.OutcomeDeny, Reason: policy.ReasonTenantNotAllowed}},
		{name: "zero", decision: policy.Decision{}},
		{name: "unknown", decision: policy.Decision{Outcome: policy.Outcome("NOT_A_REAL_OUTCOME")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mgr.Create(Request{Decision: tc.decision, Action: action})
			if err == nil {
				t.Fatalf("%s decision must fail", tc.name)
			}
			if !errors.Is(err, ErrNotRequired) {
				t.Fatalf("%s decision error = %v, want ErrNotRequired", tc.name, err)
			}
			if got.ID != "" {
				t.Fatalf("%s decision returned approval ID %q", tc.name, got.ID)
			}
		})
	}
	if ledger.Len() != before {
		t.Fatalf("invalid decisions appended audit records: got %d, want %d", ledger.Len(), before)
	}
}

func TestCreateApproval(t *testing.T) {
	mgr, ledger, clock := newHarness(t)
	action := mustAction(t)
	ttl := 10 * time.Minute

	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action, TTL: ttl})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !created.CreatedAt.Equal(clock.Now().UTC()) {
		t.Fatalf("CreatedAt = %s, want %s", created.CreatedAt, clock.Now().UTC())
	}
	if !created.ExpiresAt.Equal(clock.Now().UTC().Add(ttl)) {
		t.Fatalf("ExpiresAt = %s, want %s", created.ExpiresAt, clock.Now().UTC().Add(ttl))
	}
	if created.ToolExecutor != "mock.payments" {
		t.Fatalf("tool executor = %q, want mock.payments", created.ToolExecutor)
	}
	if created.ReviewerID != "" || !created.ConsumedAt.IsZero() {
		t.Fatal("new approval unexpectedly has reviewer or consumption data")
	}
	if ledger.Len() != 1 {
		t.Fatalf("audit length = %d, want 1", ledger.Len())
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestApprovalLifecycle(t *testing.T) {
	mgr, ledger, clock := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	approved, err := mgr.Approve(created.ID, reviewer)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if approved.Status != Approved {
		t.Fatalf("status after approve = %s, want %s", approved.Status, Approved)
	}
	if approved.ReviewerID != "alice_1" {
		t.Fatalf("reviewer = %q, want alice_1", approved.ReviewerID)
	}
	if _, err := mgr.Reject(created.ID, reviewer); !errors.Is(err, ErrNotPending) {
		t.Fatalf("Reject after Approve error = %v, want ErrNotPending", err)
	}

	consumed, err := mgr.Consume(created.ID, action)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if consumed.Status != Consumed {
		t.Fatalf("status after consume = %s, want %s", consumed.Status, Consumed)
	}
	if !consumed.ConsumedAt.Equal(clock.Now().UTC()) {
		t.Fatalf("ConsumedAt = %s, want %s", consumed.ConsumedAt, clock.Now().UTC())
	}
	if _, err := mgr.Consume(created.ID, action); !errors.Is(err, ErrConsumed) {
		t.Fatalf("second Consume error = %v, want ErrConsumed", err)
	}
	if _, err := mgr.Approve(created.ID, reviewer); !errors.Is(err, ErrConsumed) {
		t.Fatalf("Approve after Consume error = %v, want ErrConsumed", err)
	}

	snapshot := ledger.Snapshot()
	if len(snapshot) != 3 {
		t.Fatalf("audit length = %d, want 3", len(snapshot))
	}
	wantTypes := []audit.EventType{
		audit.EventApprovalRequested,
		audit.EventApprovalApproved,
		audit.EventApprovalConsumed,
	}
	for i, want := range wantTypes {
		if snapshot[i].Event.Type != want {
			t.Fatalf("audit event %d = %s, want %s", i, snapshot[i].Event.Type, want)
		}
	}
	if snapshot[1].Event.ReviewerID != "alice_1" {
		t.Fatalf("approved audit reviewer = %q, want alice_1", snapshot[1].Event.ReviewerID)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestRejectedLifecycle(t *testing.T) {
	mgr, ledger, _ := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("bob_2")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	rejected, err := mgr.Reject(created.ID, reviewer)
	if err != nil {
		t.Fatalf("Reject: %v", err)
	}
	if rejected.Status != Rejected {
		t.Fatalf("status after reject = %s, want %s", rejected.Status, Rejected)
	}
	if rejected.ReviewerID != "bob_2" {
		t.Fatalf("reviewer = %q, want bob_2", rejected.ReviewerID)
	}
	if _, err := mgr.Approve(created.ID, reviewer); !errors.Is(err, ErrRejected) {
		t.Fatalf("Approve after Reject error = %v, want ErrRejected", err)
	}
	if _, err := mgr.Consume(created.ID, action); !errors.Is(err, ErrRejected) {
		t.Fatalf("Consume after Reject error = %v, want ErrRejected", err)
	}
	if _, err := mgr.Expire(created.ID); !errors.Is(err, ErrRejected) {
		t.Fatalf("Expire after Reject error = %v, want ErrRejected", err)
	}

	snapshot := ledger.Snapshot()
	if len(snapshot) != 2 {
		t.Fatalf("audit length = %d, want 2", len(snapshot))
	}
	if snapshot[1].Event.Type != audit.EventApprovalRejected {
		t.Fatalf("audit event = %s, want %s", snapshot[1].Event.Type, audit.EventApprovalRejected)
	}
	if snapshot[1].Event.ReviewerID != "bob_2" {
		t.Fatalf("rejected audit reviewer = %q, want bob_2", snapshot[1].Event.ReviewerID)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestPendingApprovalExpires(t *testing.T) {
	mgr, ledger, clock := newHarness(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t), TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	clock.Advance(time.Minute)
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	if _, err := mgr.Approve(created.ID, reviewer); !errors.Is(err, ErrExpired) {
		t.Fatalf("Approve at deadline error = %v, want ErrExpired", err)
	}
	expired, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if expired.Status != Expired {
		t.Fatalf("status at deadline = %s, want %s", expired.Status, Expired)
	}
	if _, err := mgr.Consume(created.ID, mustAction(t)); !errors.Is(err, ErrExpired) {
		t.Fatalf("Consume expired error = %v, want ErrExpired", err)
	}
	if _, err := mgr.Expire(created.ID); !errors.Is(err, ErrExpired) {
		t.Fatalf("second Expire error = %v, want ErrExpired", err)
	}

	snapshot := ledger.Snapshot()
	if len(snapshot) != 2 {
		t.Fatalf("audit length = %d, want 2", len(snapshot))
	}
	if snapshot[1].Event.Type != audit.EventApprovalExpired {
		t.Fatalf("audit event = %s, want %s", snapshot[1].Event.Type, audit.EventApprovalExpired)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestExplicitExpire(t *testing.T) {
	mgr, ledger, clock := newHarness(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t), TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	clock.Advance(time.Minute)

	expired, err := mgr.Expire(created.ID)
	if err != nil {
		t.Fatalf("Expire: %v", err)
	}
	if expired.Status != Expired {
		t.Fatalf("status = %s, want %s", expired.Status, Expired)
	}
	if _, err := mgr.Consume(created.ID, mustAction(t)); !errors.Is(err, ErrExpired) {
		t.Fatalf("Consume expired error = %v, want ErrExpired", err)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestApprovedApprovalCannotBeConsumedAfterDeadline(t *testing.T) {
	mgr, ledger, clock := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action, TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	if _, err := mgr.Approve(created.ID, reviewer); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	clock.Advance(time.Minute)

	if _, err := mgr.Consume(created.ID, action); !errors.Is(err, ErrExpired) {
		t.Fatalf("Consume at deadline error = %v, want ErrExpired", err)
	}
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Approved {
		t.Fatalf("approved approval changed to %s after failed consume", stored.Status)
	}
	if ledger.Len() != 2 {
		t.Fatalf("audit length = %d, want 2 (no consumed event)", ledger.Len())
	}
}

func TestExactActionBinding(t *testing.T) {
	mgr, ledger, _ := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	if _, err := mgr.Approve(created.ID, reviewer); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	changedAmount := action
	changedAmount.Arguments = cloneArguments(action.Arguments)
	changedAmount.Arguments["amount_cents"] = json.Number("2501")

	changedVersion := action
	changedVersion.Tool = refundTool()
	changedVersion.Tool.Version = 2

	changedTool := action
	changedTool.Tool = registry.ToolInfo{Name: "accounts.close", Version: 1, Risk: registry.RiskWrite, Executor: "mock.accounts"}

	changedRisk := action
	changedRisk.Tool = refundTool()
	changedRisk.Tool.Risk = registry.RiskRead

	changedExecutor := action
	changedExecutor.Tool = refundTool()
	changedExecutor.Tool.Executor = "mock.payments.v2"

	changedAgent := action
	changedAgent.Principal = mustPrincipal(t, "admin_bot")

	cases := []struct {
		name   string
		action Action
	}{
		{name: "arguments", action: changedAmount},
		{name: "tool version", action: changedVersion},
		{name: "tool name", action: changedTool},
		{name: "tool risk", action: changedRisk},
		{name: "executor", action: changedExecutor},
		{name: "agent", action: changedAgent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := mgr.Consume(created.ID, tc.action); !errors.Is(err, ErrFingerprintMismatch) {
				t.Fatalf("Consume with changed %s error = %v, want ErrFingerprintMismatch", tc.name, err)
			}
			stored, err := mgr.Get(created.ID)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if stored.Status != Approved {
				t.Fatalf("status after mismatch = %s, want Approved", stored.Status)
			}
		})
	}
	if ledger.Len() != 2 {
		t.Fatalf("mismatched consumes appended audit events: length %d, want 2", ledger.Len())
	}

	if _, err := mgr.Consume(created.ID, action); err != nil {
		t.Fatalf("Consume exact action: %v", err)
	}
}

func TestInvalidReviewers(t *testing.T) {
	for _, id := range []string{"", "ab", "Alice", "alice!", strings.Repeat("a", 65)} {
		if _, err := NewReviewer(id); !errors.Is(err, ErrInvalidReviewer) {
			t.Fatalf("NewReviewer(%q) error = %v, want ErrInvalidReviewer", id, err)
		}
	}

	mgr, ledger, _ := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	before := ledger.Len()
	if _, err := mgr.Approve(created.ID, Reviewer{}); !errors.Is(err, ErrInvalidReviewer) {
		t.Fatalf("Approve with zero reviewer error = %v, want ErrInvalidReviewer", err)
	}
	if _, err := mgr.Reject(created.ID, Reviewer{}); !errors.Is(err, ErrInvalidReviewer) {
		t.Fatalf("Reject with zero reviewer error = %v, want ErrInvalidReviewer", err)
	}
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Pending {
		t.Fatalf("status after invalid reviewers = %s, want Pending", stored.Status)
	}
	if ledger.Len() != before {
		t.Fatalf("invalid reviewers appended audit events: got %d, want %d", ledger.Len(), before)
	}
}

func TestConsumeSingleUse(t *testing.T) {
	mgr, ledger, _ := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	if _, err := mgr.Approve(created.ID, reviewer); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	consumed, err := mgr.Consume(created.ID, action)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if consumed.Status != Consumed {
		t.Fatalf("status = %s, want %s", consumed.Status, Consumed)
	}
	if _, err := mgr.Consume(created.ID, action); !errors.Is(err, ErrConsumed) {
		t.Fatalf("second Consume error = %v, want ErrConsumed", err)
	}

	consumedEvents := 0
	for _, rec := range ledger.Snapshot() {
		if rec.Event.Type == audit.EventApprovalConsumed {
			consumedEvents++
		}
	}
	if consumedEvents != 1 {
		t.Fatalf("consumed audit events = %d, want 1", consumedEvents)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestConcurrentConsumptionAllowsExactlyOne(t *testing.T) {
	mgr, ledger, _ := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	if _, err := mgr.Approve(created.ID, reviewer); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	const consumers = 20
	results := make(chan error, consumers)
	var wg sync.WaitGroup
	for i := 0; i < consumers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := mgr.Consume(created.ID, action)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrConsumed):
		default:
			t.Fatalf("unexpected Consume error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("successful consumers = %d, want 1", successes)
	}
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Consumed {
		t.Fatalf("final status = %s, want %s", stored.Status, Consumed)
	}
	consumedEvents := 0
	for _, rec := range ledger.Snapshot() {
		if rec.Event.Type == audit.EventApprovalConsumed {
			consumedEvents++
		}
	}
	if consumedEvents != 1 {
		t.Fatalf("consumed audit events = %d, want 1", consumedEvents)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestCreateAuditAppendFailureLeavesNoApproval(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	action := mustAction(t)
	fingerprint, err := ComputeFingerprint(action)
	if err != nil {
		t.Fatalf("ComputeFingerprint: %v", err)
	}
	ledger, err := audit.New(audit.Config{Capacity: 1, Now: clock.Now})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	if _, err := ledger.Append(audit.Event{
		Type:              audit.EventApprovalRequested,
		ApprovalID:        "apr_0000000000000001",
		AgentID:           "support_bot",
		ToolName:          "payments.refund",
		ActionFingerprint: string(fingerprint),
	}); err != nil {
		t.Fatalf("prefill audit ledger: %v", err)
	}
	mgr, err := New(Config{Capacity: 4, Audit: ledger, Now: clock.Now})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}

	if _, err := mgr.Create(Request{Decision: requireApproval(), Action: action}); !errors.Is(err, ErrAudit) {
		t.Fatalf("Create with full audit ledger error = %v, want ErrAudit", err)
	}
	if ledger.Len() != 1 {
		t.Fatalf("audit length after failed Create = %d, want 1", ledger.Len())
	}
}

func TestTransitionAuditAppendFailureLeavesStateUnchanged(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	ledger, err := audit.New(audit.Config{Capacity: 1, Now: clock.Now})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	mgr, err := New(Config{Capacity: 4, Audit: ledger, Now: clock.Now})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t)})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	if _, err := mgr.Approve(created.ID, reviewer); !errors.Is(err, ErrAudit) {
		t.Fatalf("Approve with full audit ledger error = %v, want ErrAudit", err)
	}
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Pending {
		t.Fatalf("status after failed audit append = %s, want Pending", stored.Status)
	}
	head, ok := ledger.Head()
	if !ok {
		t.Fatal("audit ledger has no head")
	}
	if head.Event.Type != audit.EventApprovalRequested {
		t.Fatalf("audit head = %s, want %s", head.Event.Type, audit.EventApprovalRequested)
	}
	if ledger.Len() != 1 {
		t.Fatalf("audit length = %d, want 1", ledger.Len())
	}
}

func TestExpireBeforeDeadlineDoesNotChangeState(t *testing.T) {
	mgr, ledger, _ := newHarness(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t), TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	before := ledger.Len()

	if _, err := mgr.Expire(created.ID); !errors.Is(err, ErrNotExpired) {
		t.Fatalf("early Expire error = %v, want ErrNotExpired", err)
	}
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Pending {
		t.Fatalf("status after early Expire = %s, want Pending", stored.Status)
	}
	if ledger.Len() != before {
		t.Fatalf("early Expire appended audit events: got %d, want %d", ledger.Len(), before)
	}
}

func TestExpireAfterDeadline(t *testing.T) {
	mgr, ledger, clock := newHarness(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t), TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	clock.Advance(time.Minute + time.Second)

	expired, err := mgr.Expire(created.ID)
	if err != nil {
		t.Fatalf("Expire after deadline: %v", err)
	}
	if expired.Status != Expired {
		t.Fatalf("status = %s, want %s", expired.Status, Expired)
	}
	head, ok := ledger.Head()
	if !ok {
		t.Fatal("audit ledger has no head")
	}
	if head.Event.Type != audit.EventApprovalExpired {
		t.Fatalf("audit head = %s, want %s", head.Event.Type, audit.EventApprovalExpired)
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("audit Verify: %v", err)
	}
}

func TestTTLValidation(t *testing.T) {
	mgr, ledger, clock := newHarness(t)
	action := mustAction(t)

	zero, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create with zero TTL: %v", err)
	}
	if want := clock.Now().UTC().Add(DefaultTTL); !zero.ExpiresAt.Equal(want) {
		t.Fatalf("zero TTL expiry = %s, want %s", zero.ExpiresAt, want)
	}

	maximum, err := mgr.Create(Request{Decision: requireApproval(), Action: action, TTL: MaxTTL})
	if err != nil {
		t.Fatalf("Create with MaxTTL: %v", err)
	}
	if want := clock.Now().UTC().Add(MaxTTL); !maximum.ExpiresAt.Equal(want) {
		t.Fatalf("MaxTTL expiry = %s, want %s", maximum.ExpiresAt, want)
	}

	before := ledger.Len()
	for _, tc := range []struct {
		name string
		ttl  time.Duration
	}{
		{name: "negative", ttl: -time.Second},
		{name: "above maximum", ttl: MaxTTL + time.Nanosecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mgr.Create(Request{Decision: requireApproval(), Action: action, TTL: tc.ttl})
			if !errors.Is(err, ErrInvalidTTL) {
				t.Fatalf("Create TTL %s error = %v, want ErrInvalidTTL", tc.ttl, err)
			}
			if got.ID != "" {
				t.Fatalf("invalid TTL returned approval ID %q", got.ID)
			}
		})
	}
	if ledger.Len() != before {
		t.Fatalf("invalid TTL appended audit events: got %d, want %d", ledger.Len(), before)
	}
}

func TestManagerCapacity(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	ledger, err := audit.New(audit.Config{Capacity: 8, Now: clock.Now})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	mgr, err := New(Config{Capacity: 1, Audit: ledger, Now: clock.Now})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	if _, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t)}); err != nil {
		t.Fatalf("first Create: %v", err)
	}
	before := ledger.Len()
	if _, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t)}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("second Create error = %v, want ErrCapacity", err)
	}
	if ledger.Len() != before {
		t.Fatalf("capacity failure appended audit events: got %d, want %d", ledger.Len(), before)
	}
}

func TestFingerprintRejectsInvalidExecutor(t *testing.T) {
	for _, executor := range []string{"", "Mock.Payments", "mock..payments"} {
		action := mustAction(t)
		action.Tool.Executor = executor
		if _, err := ComputeFingerprint(action); !errors.Is(err, ErrInvalidTool) {
			t.Fatalf("executor %q error = %v, want ErrInvalidTool", executor, err)
		}
	}
}

func TestManagerClockCalledWhileLocked(t *testing.T) {
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ledger, err := audit.New(audit.Config{Capacity: 32, Now: func() time.Time { return fixed }})
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}

	var mgr *Manager
	var calls int32
	var outsideLock int32
	now := func() time.Time {
		atomic.AddInt32(&calls, 1)
		if mgr != nil && mgr.mu.TryLock() {
			mgr.mu.Unlock()
			atomic.AddInt32(&outsideLock, 1)
		}
		return fixed
	}
	mgr, err = New(Config{Capacity: 16, Audit: ledger, Now: now})
	if err != nil {
		t.Fatalf("approval.New: %v", err)
	}
	action := mustAction(t)
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	check := func(name string, operation func() error) {
		t.Helper()
		before := atomic.LoadInt32(&calls)
		if err := operation(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if atomic.LoadInt32(&calls) == before {
			t.Fatalf("%s did not call the manager clock", name)
		}
		if atomic.LoadInt32(&outsideLock) != 0 {
			t.Fatalf("%s called the manager clock outside the mutex", name)
		}
	}

	var approvedID string
	check("Create", func() error {
		created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
		if err == nil {
			approvedID = created.ID
		}
		return err
	})
	check("Approve", func() error {
		_, err := mgr.Approve(approvedID, reviewer)
		return err
	})

	rejected, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create for reject: %v", err)
	}
	check("Reject", func() error {
		_, err := mgr.Reject(rejected.ID, reviewer)
		return err
	})

	expired, err := mgr.Create(Request{Decision: requireApproval(), Action: action, TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create for expire: %v", err)
	}
	before := atomic.LoadInt32(&calls)
	if _, err := mgr.Expire(expired.ID); !errors.Is(err, ErrNotExpired) {
		t.Fatalf("Expire early error = %v, want ErrNotExpired", err)
	}
	if atomic.LoadInt32(&calls) == before {
		t.Fatal("Expire did not call the manager clock")
	}
	if atomic.LoadInt32(&outsideLock) != 0 {
		t.Fatal("Expire called the manager clock outside the mutex")
	}

	consumed, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
	if err != nil {
		t.Fatalf("Create for consume: %v", err)
	}
	if _, err := mgr.Approve(consumed.ID, reviewer); err != nil {
		t.Fatalf("Approve for consume: %v", err)
	}
	check("Consume", func() error {
		_, err := mgr.Consume(consumed.ID, action)
		return err
	})
}

func TestCreateUsesClockAfterLockAcquisition(t *testing.T) {
	mgr, _, clock := newHarness(t)
	action := mustAction(t)
	mgr.mu.Lock()
	started := make(chan struct{})
	type result struct {
		approval Approval
		err      error
	}
	done := make(chan result, 1)
	go func() {
		close(started)
		created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
		done <- result{approval: created, err: err}
	}()
	<-started
	clock.Advance(5 * time.Minute)
	mgr.mu.Unlock()

	got := <-done
	if got.err != nil {
		t.Fatalf("Create: %v", got.err)
	}
	if !got.approval.CreatedAt.Equal(clock.Now().UTC()) {
		t.Fatalf("CreatedAt = %s, want post-lock time %s", got.approval.CreatedAt, clock.Now().UTC())
	}
	if !got.approval.ExpiresAt.Equal(clock.Now().UTC().Add(DefaultTTL)) {
		t.Fatalf("ExpiresAt = %s, want TTL from post-lock time", got.approval.ExpiresAt)
	}
}

func TestApproveUsesFreshTimeAfterLockWait(t *testing.T) {
	mgr, _, clock := newHarness(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t), TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}

	mgr.mu.Lock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := mgr.Approve(created.ID, reviewer)
		done <- err
	}()
	<-started
	clock.Advance(time.Minute)
	mgr.mu.Unlock()

	if err := <-done; !errors.Is(err, ErrExpired) {
		t.Fatalf("Approve after lock wait error = %v, want ErrExpired", err)
	}
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Expired {
		t.Fatalf("status = %s, want %s", stored.Status, Expired)
	}
}

func TestConsumeUsesFreshTimeAfterLockWait(t *testing.T) {
	mgr, _, clock := newHarness(t)
	action := mustAction(t)
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: action, TTL: time.Minute})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	if _, err := mgr.Approve(created.ID, reviewer); err != nil {
		t.Fatalf("Approve: %v", err)
	}

	mgr.mu.Lock()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		_, err := mgr.Consume(created.ID, action)
		done <- err
	}()
	<-started
	clock.Advance(time.Minute)
	mgr.mu.Unlock()

	if err := <-done; !errors.Is(err, ErrExpired) {
		t.Fatalf("Consume after lock wait error = %v, want ErrExpired", err)
	}
	stored, err := mgr.Get(created.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if stored.Status != Approved {
		t.Fatalf("approved approval changed to %s after expired consume", stored.Status)
	}
}

func TestZeroClockDoesNotMutateState(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		mgr, ledger, clock := newHarness(t)
		clock.now = time.Time{}
		if _, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t)}); !errors.Is(err, ErrClock) {
			t.Fatalf("Create with zero clock error = %v, want ErrClock", err)
		}
		if ledger.Len() != 0 {
			t.Fatalf("zero-clock Create appended %d audit events", ledger.Len())
		}
	})

	reviewer, err := NewReviewer("alice_1")
	if err != nil {
		t.Fatalf("NewReviewer: %v", err)
	}
	cases := []struct {
		name    string
		prepare func(*Manager, Action) (string, Status)
		operate func(*Manager, string) error
	}{
		{
			name: "approve",
			prepare: func(mgr *Manager, action Action) (string, Status) {
				created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
				if err != nil {
					t.Fatalf("prepare Create: %v", err)
				}
				return created.ID, Pending
			},
			operate: func(mgr *Manager, id string) error {
				_, err := mgr.Approve(id, reviewer)
				return err
			},
		},
		{
			name: "reject",
			prepare: func(mgr *Manager, action Action) (string, Status) {
				created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
				if err != nil {
					t.Fatalf("prepare Create: %v", err)
				}
				return created.ID, Pending
			},
			operate: func(mgr *Manager, id string) error {
				_, err := mgr.Reject(id, reviewer)
				return err
			},
		},
		{
			name: "expire",
			prepare: func(mgr *Manager, action Action) (string, Status) {
				created, err := mgr.Create(Request{Decision: requireApproval(), Action: action, TTL: time.Minute})
				if err != nil {
					t.Fatalf("prepare Create: %v", err)
				}
				return created.ID, Pending
			},
			operate: func(mgr *Manager, id string) error {
				_, err := mgr.Expire(id)
				return err
			},
		},
		{
			name: "consume",
			prepare: func(mgr *Manager, action Action) (string, Status) {
				created, err := mgr.Create(Request{Decision: requireApproval(), Action: action})
				if err != nil {
					t.Fatalf("prepare Create: %v", err)
				}
				if _, err := mgr.Approve(created.ID, reviewer); err != nil {
					t.Fatalf("prepare Approve: %v", err)
				}
				return created.ID, Approved
			},
			operate: func(mgr *Manager, id string) error {
				_, err := mgr.Consume(id, mustAction(t))
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, ledger, clock := newHarness(t)
			id, wantStatus := tc.prepare(mgr, mustAction(t))
			before := ledger.Len()
			clock.now = time.Time{}
			if err := tc.operate(mgr, id); !errors.Is(err, ErrClock) {
				t.Fatalf("%s with zero clock error = %v, want ErrClock", tc.name, err)
			}
			stored, err := mgr.Get(id)
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if stored.Status != wantStatus {
				t.Fatalf("status after zero-clock %s = %s, want %s", tc.name, stored.Status, wantStatus)
			}
			if ledger.Len() != before {
				t.Fatalf("zero-clock %s appended audit events: got %d, want %d", tc.name, ledger.Len(), before)
			}
		})
	}
}
