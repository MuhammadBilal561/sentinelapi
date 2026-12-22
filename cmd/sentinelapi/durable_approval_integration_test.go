package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/agents"
	"github.com/MuhammadBilal561/sentinelapi/internal/approval"
	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/ownership"
	"github.com/MuhammadBilal561/sentinelapi/internal/persistence"
	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type durableClock struct {
	mu  sync.Mutex
	now time.Time
}

func newDurableClock() *durableClock {
	return &durableClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}
func (c *durableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *durableClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type durableHarness struct {
	admin     *sql.DB
	adminDSN  string
	dsn       string
	reg       *registry.Registry
	principal authn.Principal
	tool      registry.ToolInfo
	role      string
}

func newDurableHarness(t *testing.T) *durableHarness {
	t.Helper()
	adminDSN, _, _, approvalDSN := postgresIntegrationDSNs(t)
	admin := openIntegrationDB(t, adminDSN)
	applyOwnershipMigration(t, adminDSN)
	applyDurableMigration(t, adminDSN)
	role := ensureApprovalAuditRole(t, admin, approvalDSN)
	reg, err := registry.Load(exampleRegistryPath())
	if err != nil {
		t.Fatal(err)
	}
	agentDir, err := agents.Load(validAgentsPath(t), reg.Has)
	if err != nil {
		t.Fatal(err)
	}
	principal, err := agentDir.Authenticator().Authenticate(testToken(testSupportAgent))
	if err != nil {
		t.Fatal(err)
	}
	tool, ok := reg.Tool("payments.refund")
	if !ok {
		t.Fatal("payments.refund is not registered")
	}
	h := &durableHarness{admin: admin, adminDSN: adminDSN, dsn: approvalDSN, reg: reg, principal: principal, tool: tool, role: role}
	h.reset(t)
	return h
}

func (h *durableHarness) reset(t *testing.T) {
	t.Helper()
	tx, err := h.admin.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// Test reset must restore genesis even after a test has activated v3.
	if _, err := tx.Exec(`SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`TRUNCATE public.approval_records`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`TRUNCATE public.audit_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE public.audit_chain_head SET sequence = 0, hash = $1, format_version = 2, updated_at = now() WHERE id = 1`, audit.GenesisHash); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (h *durableHarness) open(t *testing.T, clock *durableClock) (*approval.Manager, *audit.Ledger, *persistence.Store) {
	t.Helper()
	store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn})
	if err != nil {
		t.Fatal("cannot open durable store")
	}
	ledger, err := audit.New(audit.Config{Backend: store})
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	mgr, err := approval.New(approval.Config{Capacity: 100, Now: clock.Now, Audit: ledger, Store: store})
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	return mgr, ledger, store
}

func (h *durableHarness) args() map[string]any {
	return map[string]any{"tenant_id": "t_acme", "order_id": "ord_1", "amount_cents": json.Number("500"), "reason": "x"}
}

func (h *durableHarness) request(ttl time.Duration) approval.Request {
	return approval.Request{
		Decision: policy.Decision{Outcome: policy.OutcomeRequireApproval, Reason: policy.ReasonApprovalRequired},
		Action:   approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()},
		TTL:      ttl,
	}
}

func (h *durableHarness) auditState(t *testing.T) (sequence int64, hash string, count int) {
	t.Helper()
	if err := h.admin.QueryRow(`SELECT sequence, hash FROM public.audit_chain_head WHERE id = 1`).Scan(&sequence, &hash); err != nil {
		t.Fatal(err)
	}
	if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return sequence, hash, count
}

func TestDurableApprovalRestartStates(t *testing.T) {
	h := newDurableHarness(t)
	reviewer, err := approval.NewReviewer("reviewer_1")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name          string
		prepare       func(t *testing.T, mgr *approval.Manager, a approval.Approval)
		wantStatus    approval.Status
		wantReviewer  string
		wantConsumed  bool
		reconsumeFail bool
	}{
		{"pending", func(*testing.T, *approval.Manager, approval.Approval) {}, approval.Pending, "", false, false},
		{"approved", func(t *testing.T, mgr *approval.Manager, a approval.Approval) {
			if _, err := mgr.Approve(a.ID, reviewer); err != nil {
				t.Fatal(err)
			}
		}, approval.Approved, "reviewer_1", false, false},
		{"rejected", func(t *testing.T, mgr *approval.Manager, a approval.Approval) {
			if _, err := mgr.Reject(a.ID, reviewer); err != nil {
				t.Fatal(err)
			}
		}, approval.Rejected, "reviewer_1", false, false},
		{"expired", func(t *testing.T, mgr *approval.Manager, a approval.Approval) {
			if _, err := mgr.Expire(a.ID); err != nil {
				t.Fatal(err)
			}
		}, approval.Expired, "", false, false},
		{"consumed", func(t *testing.T, mgr *approval.Manager, a approval.Approval) {
			if _, err := mgr.Approve(a.ID, reviewer); err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.Consume(a.ID, approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()}); err != nil {
				t.Fatal(err)
			}
		}, approval.Consumed, "reviewer_1", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.reset(t)
			clock := newDurableClock()
			mgr, _, store := h.open(t, clock)
			ttl := time.Duration(0)
			if tc.name == "expired" {
				ttl = time.Minute
			}
			created, err := mgr.Create(h.request(ttl))
			if err != nil {
				store.Close()
				t.Fatal(err)
			}
			if tc.name == "expired" {
				clock.Advance(time.Minute)
			}
			tc.prepare(t, mgr, created)
			before, err := mgr.Get(created.ID)
			if err != nil {
				store.Close()
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}

			reopened, ledger, store2 := h.open(t, clock)
			defer store2.Close()
			after, err := reopened.Get(created.ID)
			if err != nil {
				t.Fatal(err)
			}
			if !sameApproval(before, after) {
				t.Fatalf("approval changed across restart:\nbefore %+v\nafter  %+v", before, after)
			}
			if after.Status != tc.wantStatus || after.ReviewerID != tc.wantReviewer || after.ConsumedAt.IsZero() != !tc.wantConsumed {
				t.Fatalf("restored approval = %+v", after)
			}
			list, err := reopened.ListSummaries()
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != 1 || list[0].ID != created.ID {
				t.Fatalf("reviewer list after restart = %+v", list)
			}
			if tc.reconsumeFail {
				if _, err := reopened.Consume(created.ID, approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()}); !errors.Is(err, approval.ErrConsumed) {
					t.Fatalf("second consume after restart = %v, want ErrConsumed", err)
				}
			}
			head, ok, err := ledger.HeadContext(context.Background())
			if err != nil || !ok {
				t.Fatalf("audit head after restart = %+v, %v, %v", head, ok, err)
			}
			if _, err := ledger.AppendContext(context.Background(), audit.Event{
				Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
				ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
				ReasonCode:        audit.ReasonAllowed,
			}); err != nil {
				t.Fatal(err)
			}
			next, _, err := ledger.HeadContext(context.Background())
			if err != nil || next.Sequence != head.Sequence+1 || next.PreviousHash != head.Hash {
				t.Fatalf("head did not continue: before %+v after %+v err %v", head, next, err)
			}
			if err := ledger.VerifyContext(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDurableMultiInstanceConsumptionAndDecisions(t *testing.T) {
	h := newDurableHarness(t)
	reviewer, _ := approval.NewReviewer("reviewer_1")
	t.Run("concurrent consumption", func(t *testing.T) {
		h.reset(t)
		clock := newDurableClock()
		m1, l1, s1 := h.open(t, clock)
		defer s1.Close()
		m2, _, s2 := h.open(t, clock)
		defer s2.Close()
		created, err := m1.Create(h.request(0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m1.Approve(created.ID, reviewer); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, mgr := range []*approval.Manager{m1, m2} {
			go func(mgr *approval.Manager) {
				<-start
				_, err := mgr.Consume(created.ID, approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()})
				results <- err
			}(mgr)
		}
		close(start)
		success := 0
		for i := 0; i < 2; i++ {
			err := <-results
			if err == nil {
				success++
			} else if !errors.Is(err, approval.ErrConsumed) {
				t.Fatalf("consumption error = %v", err)
			}
		}
		if success != 1 {
			t.Fatalf("successful consumers = %d, want 1", success)
		}
		var consumedEvents int
		if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type = 'approval.consumed'`).Scan(&consumedEvents); err != nil || consumedEvents != 1 {
			t.Fatalf("consumed events = %d, %v", consumedEvents, err)
		}
		var status string
		var consumedAt sql.NullTime
		var fingerprint string
		if err := h.admin.QueryRow(`SELECT status, consumed_at, fingerprint FROM public.approval_records WHERE id = $1`, created.ID).Scan(&status, &consumedAt, &fingerprint); err != nil {
			t.Fatal(err)
		}
		if status != string(approval.Consumed) || !consumedAt.Valid || fingerprint != string(created.Fingerprint) {
			t.Fatalf("final consumed state = %s/%v/%s", status, consumedAt, fingerprint)
		}
		if _, err := m1.Consume(created.ID, approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()}); !errors.Is(err, approval.ErrConsumed) {
			t.Fatalf("second consume = %v, want ErrConsumed", err)
		}
		if err := l1.VerifyContext(context.Background()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("competing decisions", func(t *testing.T) {
		h.reset(t)
		clock := newDurableClock()
		m1, l1, s1 := h.open(t, clock)
		defer s1.Close()
		m2, _, s2 := h.open(t, clock)
		defer s2.Close()
		created, err := m1.Create(h.request(0))
		if err != nil {
			t.Fatal(err)
		}
		type decision struct {
			approve bool
			err     error
		}
		start := make(chan struct{})
		results := make(chan decision, 2)
		go func() {
			<-start
			_, err := m1.Approve(created.ID, reviewer)
			results <- decision{approve: true, err: err}
		}()
		go func() {
			<-start
			_, err := m2.Reject(created.ID, reviewer)
			results <- decision{approve: false, err: err}
		}()
		close(start)
		success := 0
		winnerApprove := false
		for i := 0; i < 2; i++ {
			result := <-results
			if result.err == nil {
				success++
				winnerApprove = result.approve
			}
		}
		if success != 1 {
			t.Fatalf("successful decisions = %d, want 1", success)
		}
		var status, reviewerID string
		var consumedAt sql.NullTime
		if err := h.admin.QueryRow(`SELECT status, reviewer_id, consumed_at FROM public.approval_records WHERE id = $1`, created.ID).Scan(&status, &reviewerID, &consumedAt); err != nil {
			t.Fatal(err)
		}
		wantStatus := string(approval.Rejected)
		wantEvent := string(audit.EventApprovalRejected)
		if winnerApprove {
			wantStatus = string(approval.Approved)
			wantEvent = string(audit.EventApprovalApproved)
		}
		if status != wantStatus || reviewerID != "reviewer_1" || consumedAt.Valid {
			t.Fatalf("final decision state = %s/%s/%v, want %s/reviewer_1/null", status, reviewerID, consumedAt, wantStatus)
		}
		var decisions, matching int
		if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type IN ('approval.approved','approval.rejected')`).Scan(&decisions); err != nil || decisions != 1 {
			t.Fatalf("decision events = %d, %v", decisions, err)
		}
		if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type = $1`, wantEvent).Scan(&matching); err != nil || matching != 1 {
			t.Fatalf("matching decision events = %d, %v", matching, err)
		}
		if err := l1.VerifyContext(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDurableConcurrentAuditAppends(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	_, l1, s1 := h.open(t, clock)
	defer s1.Close()
	_, l2, s2 := h.open(t, clock)
	defer s2.Close()
	const writers = 24
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ledger := l1
			if i%2 == 1 {
				ledger = l2
			}
			_, err := ledger.AppendContext(context.Background(), audit.Event{
				Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
				ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
				ReasonCode:        audit.ReasonAllowed,
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := l1.VerifyContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	records, err := l1.SnapshotContext(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != writers {
		t.Fatalf("records = %d, want %d", len(records), writers)
	}
	for i, rec := range records {
		if rec.Sequence != uint64(i+1) {
			t.Fatalf("sequence[%d] = %d", i, rec.Sequence)
		}
		if i > 0 && rec.PreviousHash != records[i-1].Hash {
			t.Fatalf("previous hash mismatch at %d", i)
		}
	}
}

func sameApproval(a, b approval.Approval) bool {
	return a.ID == b.ID && a.Status == b.Status && a.AgentID == b.AgentID &&
		a.ToolName == b.ToolName && a.ToolVersion == b.ToolVersion && a.ToolRisk == b.ToolRisk &&
		a.ToolExecutor == b.ToolExecutor && a.Fingerprint == b.Fingerprint && a.BindingFingerprint == b.BindingFingerprint &&
		reflect.DeepEqual(a.ReviewData, b.ReviewData) &&
		a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.ReviewerID == b.ReviewerID && a.ConsumedAt.Equal(b.ConsumedAt)
}

func installDurableFailpoints(t *testing.T, admin *sql.DB) {
	t.Helper()
	t.Cleanup(func() {
		adminExec(t, admin, "cleanup approval trigger", `DROP TRIGGER IF EXISTS m55_approval_guard ON public.approval_records`)
		adminExec(t, admin, "cleanup audit trigger", `DROP TRIGGER IF EXISTS m55_audit_guard ON public.audit_events`)
		adminExec(t, admin, "cleanup head trigger", `DROP TRIGGER IF EXISTS m55_head_guard ON public.audit_chain_head`)
		adminExec(t, admin, "cleanup functions", `DROP FUNCTION IF EXISTS public.m55_approval_guard(), public.m55_audit_guard(), public.m55_head_guard(), public.m55_should_fail(text)`)
		adminExec(t, admin, "cleanup failpoint table", `DROP TABLE IF EXISTS public.m55_failpoints`)
		adminExec(t, admin, "cleanup failpoint hit sequence", `DROP SEQUENCE IF EXISTS public.m55_failpoint_hit_seq`)
	})
	adminExec(t, admin, "drop failpoint trigger", `DROP TRIGGER IF EXISTS m55_approval_guard ON public.approval_records`)
	adminExec(t, admin, "drop audit failpoint trigger", `DROP TRIGGER IF EXISTS m55_audit_guard ON public.audit_events`)
	adminExec(t, admin, "drop head failpoint trigger", `DROP TRIGGER IF EXISTS m55_head_guard ON public.audit_chain_head`)
	adminExec(t, admin, "drop failpoint functions", `DROP FUNCTION IF EXISTS public.m55_approval_guard(), public.m55_audit_guard(), public.m55_head_guard(), public.m55_should_fail(text)`)
	adminExec(t, admin, "drop failpoint table", `DROP TABLE IF EXISTS public.m55_failpoints`)
	adminExec(t, admin, "drop failpoint hit sequence", `DROP SEQUENCE IF EXISTS public.m55_failpoint_hit_seq`)
	adminExec(t, admin, "create failpoint table", `CREATE TABLE public.m55_failpoints (fail_key text PRIMARY KEY)`)
	adminExec(t, admin, "create failpoint hit sequence", `CREATE SEQUENCE public.m55_failpoint_hit_seq`)
	adminExec(t, admin, "create failpoint helper", `CREATE FUNCTION public.m55_should_fail(requested_key text) RETURNS boolean
		LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
		DECLARE matched boolean;
		BEGIN
			SELECT EXISTS (SELECT 1 FROM public.m55_failpoints WHERE fail_key = requested_key) INTO matched;
			IF matched THEN
				PERFORM nextval('public.m55_failpoint_hit_seq');
			END IF;
			RETURN matched;
		END
	$$`)
	adminExec(t, admin, "create approval failpoint guard", `CREATE FUNCTION public.m55_approval_guard() RETURNS trigger
		LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
		BEGIN
			IF TG_OP = 'INSERT' AND public.m55_should_fail('approval_insert') THEN
				RAISE EXCEPTION 'injected approval insert failure';
			END IF;
			IF TG_OP = 'UPDATE' AND public.m55_should_fail('approval_update:' || NEW.id) THEN
				RAISE EXCEPTION 'injected approval update failure';
			END IF;
			RETURN NEW;
		END
	$$`)
	adminExec(t, admin, "create audit failpoint guard", `CREATE FUNCTION public.m55_audit_guard() RETURNS trigger
		LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
		BEGIN
			IF public.m55_should_fail('audit_insert:' || NEW.approval_id || ':' || NEW.type)
				OR public.m55_should_fail('audit_insert:*:' || NEW.type) THEN
				RAISE EXCEPTION 'injected audit insert failure';
			END IF;
			RETURN NEW;
		END
	$$`)
	adminExec(t, admin, "create head failpoint guard", `CREATE FUNCTION public.m55_head_guard() RETURNS trigger
		LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
		BEGIN
			IF public.m55_should_fail('audit_head_update') THEN
				RAISE EXCEPTION 'injected audit head failure';
			END IF;
			RETURN NEW;
		END
	$$`)
	adminExec(t, admin, "create approval failpoint trigger", `CREATE TRIGGER m55_approval_guard BEFORE INSERT OR UPDATE ON public.approval_records FOR EACH ROW EXECUTE FUNCTION public.m55_approval_guard()`)
	adminExec(t, admin, "create audit failpoint trigger", `CREATE TRIGGER m55_audit_guard BEFORE INSERT ON public.audit_events FOR EACH ROW EXECUTE FUNCTION public.m55_audit_guard()`)
	adminExec(t, admin, "create head failpoint trigger", `CREATE TRIGGER m55_head_guard BEFORE UPDATE ON public.audit_chain_head FOR EACH ROW EXECUTE FUNCTION public.m55_head_guard()`)

}

func failpointHitCount(admin *sql.DB) (int64, error) {
	var count int64
	err := admin.QueryRow(`SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public.m55_failpoint_hit_seq`).Scan(&count)
	return count, err
}
func setDurableFailpoint(t *testing.T, admin *sql.DB, key string) func() {
	t.Helper()
	adminExec(t, admin, "enable failpoint", `INSERT INTO public.m55_failpoints (fail_key) VALUES ($1) ON CONFLICT (fail_key) DO NOTHING`, key)
	return func() {
		adminExec(t, admin, "disable failpoint", `DELETE FROM public.m55_failpoints WHERE fail_key = $1`, key)
	}
}

func approvalRowState(t *testing.T, admin *sql.DB, id string) (status, reviewer string, consumed sql.NullTime) {
	t.Helper()
	if err := admin.QueryRow(`SELECT status, reviewer_id, consumed_at FROM public.approval_records WHERE id = $1`, id).Scan(&status, &reviewer, &consumed); err != nil {
		t.Fatal(err)
	}
	return status, reviewer, consumed
}

func TestDurableTransactionFailureRollback(t *testing.T) {
	h := newDurableHarness(t)
	installDurableFailpoints(t, h.admin)
	reviewer, _ := approval.NewReviewer("reviewer_1")

	t.Run("create failures", func(t *testing.T) {
		for _, key := range []string{"approval_insert", "audit_insert:*:approval.requested", "audit_head_update"} {
			t.Run(key, func(t *testing.T) {
				h.reset(t)
				clock := newDurableClock()
				mgr, _, store := h.open(t, clock)
				defer store.Close()
				seq, hash, count := h.auditState(t)
				beforeHits, hitErr := failpointHitCount(h.admin)
				if hitErr != nil {
					t.Fatal(hitErr)
				}
				disable := setDurableFailpoint(t, h.admin, key)
				_, err := mgr.Create(h.request(0))
				afterHits, hitErr := failpointHitCount(h.admin)
				disable()
				if hitErr != nil || afterHits-beforeHits != 1 {
					t.Fatalf("failpoint hits = %d, %v; want 1", afterHits-beforeHits, hitErr)
				}
				if err == nil {
					t.Fatal("create unexpectedly succeeded")
				}
				var approvals int
				if err := h.admin.QueryRow(`SELECT count(*) FROM public.approval_records`).Scan(&approvals); err != nil || approvals != 0 {
					t.Fatalf("approvals = %d, %v", approvals, err)
				}
				seq2, hash2, count2 := h.auditState(t)
				if seq2 != seq || hash2 != hash || count2 != count {
					t.Fatalf("audit changed: %d/%s/%d -> %d/%s/%d", seq, hash, count, seq2, hash2, count2)
				}
			})
		}
	})

	type transition struct {
		name   string
		event  string
		setup  func(t *testing.T, h *durableHarness, clock *durableClock, mgr *approval.Manager) approval.Approval
		op     func(mgr *approval.Manager, a approval.Approval) error
		status approval.Status
	}
	cases := []transition{
		{"approve", string(audit.EventApprovalApproved), func(t *testing.T, h *durableHarness, clock *durableClock, mgr *approval.Manager) approval.Approval {
			a, err := mgr.Create(h.request(0))
			if err != nil {
				t.Fatal(err)
			}
			return a
		}, func(mgr *approval.Manager, a approval.Approval) error {
			_, err := mgr.Approve(a.ID, reviewer)
			return err
		}, approval.Pending},
		{"reject", string(audit.EventApprovalRejected), func(t *testing.T, h *durableHarness, clock *durableClock, mgr *approval.Manager) approval.Approval {
			a, err := mgr.Create(h.request(0))
			if err != nil {
				t.Fatal(err)
			}
			return a
		}, func(mgr *approval.Manager, a approval.Approval) error {
			_, err := mgr.Reject(a.ID, reviewer)
			return err
		}, approval.Pending},
		{"expire", string(audit.EventApprovalExpired), func(t *testing.T, h *durableHarness, clock *durableClock, mgr *approval.Manager) approval.Approval {
			a, err := mgr.Create(h.request(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			clock.Advance(time.Minute)
			return a
		}, func(mgr *approval.Manager, a approval.Approval) error { _, err := mgr.Expire(a.ID); return err }, approval.Pending},
		{"consume", string(audit.EventApprovalConsumed), func(t *testing.T, h *durableHarness, clock *durableClock, mgr *approval.Manager) approval.Approval {
			a, err := mgr.Create(h.request(0))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.Approve(a.ID, reviewer); err != nil {
				t.Fatal(err)
			}
			return a
		}, func(mgr *approval.Manager, a approval.Approval) error {
			action := approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()}
			_, err := mgr.Consume(a.ID, action)
			return err
		}, approval.Approved},
	}
	for _, tc := range cases {
		for _, kind := range []string{"approval_update", "audit_insert", "audit_head_update"} {
			t.Run(tc.name+" "+kind, func(t *testing.T) {
				h.reset(t)
				clock := newDurableClock()
				mgr, _, store := h.open(t, clock)
				defer store.Close()
				a := tc.setup(t, h, clock, mgr)
				wantStatus, wantReviewer, wantConsumed := tc.status, "", sql.NullTime{}
				if tc.status == approval.Approved {
					wantReviewer = "reviewer_1"
				}
				gotStatus, gotReviewer, gotConsumed := approvalRowState(t, h.admin, a.ID)
				if gotStatus != string(wantStatus) || gotReviewer != wantReviewer || gotConsumed.Valid != wantConsumed.Valid {
					t.Fatalf("setup state = %s/%s/%v", gotStatus, gotReviewer, gotConsumed)
				}
				seq, hash, count := h.auditState(t)
				key := kind
				if kind == "approval_update" {
					key += ":" + a.ID
				}
				if kind == "audit_insert" {
					key += ":" + a.ID + ":" + tc.event
				}
				beforeHits, hitErr := failpointHitCount(h.admin)
				if hitErr != nil {
					t.Fatal(hitErr)
				}
				disable := setDurableFailpoint(t, h.admin, key)
				err := tc.op(mgr, a)
				afterHits, hitErr := failpointHitCount(h.admin)
				disable()
				if hitErr != nil || afterHits-beforeHits != 1 {
					t.Fatalf("failpoint hits = %d, %v; want 1", afterHits-beforeHits, hitErr)
				}
				if err == nil {
					t.Fatal("operation unexpectedly succeeded")
				}
				gotStatus, gotReviewer, gotConsumed = approvalRowState(t, h.admin, a.ID)
				if gotStatus != string(wantStatus) || gotReviewer != wantReviewer || gotConsumed.Valid != wantConsumed.Valid {
					t.Fatalf("state after rollback = %s/%s/%v", gotStatus, gotReviewer, gotConsumed)
				}
				seq2, hash2, count2 := h.auditState(t)
				if seq2 != seq || hash2 != hash || count2 != count {
					t.Fatalf("audit changed: %d/%s/%d -> %d/%s/%d", seq, hash, count, seq2, hash2, count2)
				}
			})
		}
	}
}

func seedAuditChain(t *testing.T, h *durableHarness, count int) {
	t.Helper()
	store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ledger, err := audit.New(audit.Config{Backend: store})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < count; i++ {
		if _, err := ledger.AppendContext(context.Background(), audit.Event{
			Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
			ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			ReasonCode:        audit.ReasonAllowed,
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDurableAuditCorruptionPreventsStartup(t *testing.T) {
	h := newDurableHarness(t)
	t.Run("empty chain genesis", func(t *testing.T) {
		h.reset(t)
		store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if _, ok, err := store.HeadContext(context.Background()); err != nil || ok {
			t.Fatalf("empty head = %v, %v", ok, err)
		}
		if err := store.VerifyContext(context.Background()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("empty chain wrong head", func(t *testing.T) {
		h.reset(t)
		if _, err := h.admin.Exec(`UPDATE public.audit_chain_head SET hash = $1 WHERE id = 1`, "sha256:"+strings.Repeat("1", 64)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = h.admin.Exec(`UPDATE public.audit_chain_head SET sequence = 0, hash = $1 WHERE id = 1`, audit.GenesisHash)
		})
		if store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn}); err == nil {
			store.Close()
			t.Fatal("startup accepted an empty chain with the wrong head")
		}
	})
	t.Run("empty chain claims records", func(t *testing.T) {
		h.reset(t)
		if _, err := h.admin.Exec(`UPDATE public.audit_chain_head SET sequence = 1, hash = $1 WHERE id = 1`, "sha256:"+strings.Repeat("2", 64)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = h.admin.Exec(`UPDATE public.audit_chain_head SET sequence = 0, hash = $1 WHERE id = 1`, audit.GenesisHash)
		})
		if store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn}); err == nil {
			store.Close()
			t.Fatal("startup accepted a head claiming records for an empty chain")
		}
	})
	cases := []struct{ name, sql string }{
		{"metadata", `UPDATE public.audit_events SET agent_id = 'other_bot' WHERE sequence = 2`},
		{"previous hash", `UPDATE public.audit_events SET previous_hash = 'sha256:' || repeat('1', 64) WHERE sequence = 2`},
		{"record hash", `UPDATE public.audit_events SET hash = 'sha256:' || repeat('2', 64) WHERE sequence = 2`},
		{"head sequence", `UPDATE public.audit_chain_head SET sequence = sequence + 1 WHERE id = 1`},
		{"head hash", `UPDATE public.audit_chain_head SET hash = 'sha256:' || repeat('3', 64) WHERE id = 1`},
		{"removed event", `DELETE FROM public.audit_events WHERE sequence = 3`},
		{"sequence gap", `UPDATE public.audit_events SET sequence = 5 WHERE sequence = 3`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.reset(t)
			seedAuditChain(t, h, 3)
			backupAuditForCorruption(t, h)
			adminExec(t, h.admin, "inject corruption", tc.sql)
			seq, hash, count := h.auditState(t)
			store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn})
			if err == nil {
				store.Close()
				t.Fatal("corrupt audit chain was accepted")
			}
			if strings.Contains(err.Error(), "postgres://") || strings.Contains(err.Error(), h.dsn) {
				t.Fatalf("startup error exposed the DSN: %v", err)
			}
			seq2, hash2, count2 := h.auditState(t)
			if seq2 != seq || hash2 != hash || count2 != count {
				t.Fatalf("corrupt state was silently repaired: %d/%s/%d -> %d/%s/%d", seq, hash, count, seq2, hash2, count2)
			}
		})
	}
}

func backupAuditForCorruption(t *testing.T, h *durableHarness) {
	t.Helper()
	suffix := time.Now().UnixNano()
	events := fmt.Sprintf("m55_events_backup_%d", suffix)
	head := fmt.Sprintf("m55_head_backup_%d", suffix)
	adminExec(t, h.admin, "backup audit events", `CREATE TABLE public.`+quoteIdent(events)+` AS TABLE public.audit_events`)
	adminExec(t, h.admin, "backup audit head", `CREATE TABLE public.`+quoteIdent(head)+` AS SELECT * FROM public.audit_chain_head WHERE id = 1`)
	t.Cleanup(func() { restoreAuditBackup(t, h.admin, events, head) })
}

func restoreAuditBackup(t *testing.T, admin *sql.DB, events, head string) {
	t.Helper()
	tx, err := admin.Begin()
	if err != nil {
		t.Errorf("cannot begin audit restore: %v", err)
		return
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`TRUNCATE public.audit_events`); err != nil {
		t.Errorf("cannot clear corrupted audit events: %v", err)
		return
	}
	if _, err := tx.Exec(`INSERT INTO public.audit_events SELECT * FROM public.` + quoteIdent(events)); err != nil {
		t.Errorf("cannot restore audit events: %v", err)
		return
	}
	if _, err := tx.Exec(`UPDATE public.audit_chain_head h SET sequence = b.sequence, hash = b.hash, format_version = b.format_version, updated_at = b.updated_at FROM public.` + quoteIdent(head) + ` b WHERE h.id = b.id`); err != nil {
		t.Errorf("cannot restore audit head: %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		t.Errorf("cannot commit audit restore: %v", err)
		return
	}
	if _, err := admin.Exec(`DROP TABLE public.` + quoteIdent(events)); err != nil {
		t.Errorf("cannot drop audit event backup: %v", err)
	}
	if _, err := admin.Exec(`DROP TABLE public.` + quoteIdent(head)); err != nil {
		t.Errorf("cannot drop audit head backup: %v", err)
	}
}
func TestDurableConcurrentIndependentApprovals(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	m1, l1, s1 := h.open(t, clock)
	defer s1.Close()
	m2, _, s2 := h.open(t, clock)
	defer s2.Close()
	reviewer, _ := approval.NewReviewer("reviewer_1")
	a1, err := m1.Create(h.request(0))
	if err != nil {
		t.Fatal(err)
	}
	a2, err := m1.Create(h.request(0))
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	go func() { <-start; _, err := m1.Approve(a1.ID, reviewer); errs <- err }()
	go func() { <-start; _, err := m2.Approve(a2.ID, reviewer); errs <- err }()
	close(start)
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if err := l1.VerifyContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a1.ID, a2.ID} {
		var status string
		if err := h.admin.QueryRow(`SELECT status FROM public.approval_records WHERE id = $1`, id).Scan(&status); err != nil || status != string(approval.Approved) {
			t.Fatalf("approval %s status = %q, %v", id, status, err)
		}
		var matching int
		if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type = 'approval.approved' AND approval_id = $1`, id).Scan(&matching); err != nil || matching != 1 {
			t.Fatalf("approval %s approved events = %d, %v", id, matching, err)
		}
	}
	var events int
	if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type = 'approval.approved'`).Scan(&events); err != nil || events != 2 {
		t.Fatalf("approved events = %d, %v", events, err)
	}
}

func TestDurableApprovalRuntimeRoleIsolation(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	role := h.role
	var super, createdb, createrole, inherit, replication, bypass bool
	if err := h.admin.QueryRow(`SELECT rolsuper, rolcreatedb, rolcreaterole, rolinherit, rolreplication, rolbypassrls FROM pg_roles WHERE rolname = $1`, role).
		Scan(&super, &createdb, &createrole, &inherit, &replication, &bypass); err != nil {
		t.Fatal(err)
	}
	if super || createdb || createrole || !inherit == false && false {
		t.Fatal("unreachable")
	}
	if super || createdb || createrole || inherit || replication || bypass {
		t.Fatal("approval runtime role has elevated attributes")
	}
	rows, err := h.admin.Query(`SELECT 1 FROM pg_auth_members WHERE member = (SELECT oid FROM pg_roles WHERE rolname = $1) LIMIT 1`, role)
	if err != nil {
		t.Fatal(err)
	}
	hasMembership := rows.Next()
	iterErr := rows.Err()
	closeErr := rows.Close()
	if iterErr != nil || closeErr != nil {
		t.Fatal("cannot inspect approval role memberships")
	}
	if hasMembership {
		t.Fatal("approval runtime role has an unexpected membership")
	}
	var dbOwner string
	if err := h.admin.QueryRow(`SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database()`).Scan(&dbOwner); err != nil {
		t.Fatal(err)
	}
	if dbOwner == role {
		t.Fatal("approval runtime role owns the database")
	}
	owners := map[string]string{}
	orows, err := h.admin.Query(`SELECT c.relname, pg_get_userbyid(c.relowner) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relname IN ('approval_records','audit_events','audit_chain_head')`)
	if err != nil {
		t.Fatal(err)
	}
	for orows.Next() {
		var name, owner string
		if err := orows.Scan(&name, &owner); err != nil {
			orows.Close()
			t.Fatal(err)
		}
		owners[name] = owner
	}
	if err := orows.Err(); err != nil {
		orows.Close()
		t.Fatal(err)
	}
	if err := orows.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"approval_records", "audit_events", "audit_chain_head"} {
		if owners[name] == role {
			t.Fatalf("approval runtime role owns %s", name)
		}
		if owners[name] == "" {
			t.Fatalf("missing relation %s", name)
		}
	}

	probe := fmt.Sprintf("m55_approval_probe_%d", time.Now().UnixNano())
	adminExec(t, h.admin, "create approval probe role", `CREATE ROLE `+quoteIdent(probe)+` NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`)
	defer adminExec(t, h.admin, "drop approval probe role", `DROP ROLE IF EXISTS `+quoteIdent(probe))
	defer adminExec(t, h.admin, "cleanup created role", `DROP ROLE IF EXISTS `+quoteIdent(probe+"_created"))
	runtimeDB := openIntegrationDB(t, h.dsn)
	var current string
	if err := runtimeDB.QueryRow(`SELECT current_user`).Scan(&current); err != nil || current != role {
		t.Fatalf("runtime identity = %q, %v", current, err)
	}
	if _, err := runtimeDB.Exec(`SET ROLE ` + quoteIdent(probe)); err == nil {
		_, _ = runtimeDB.Exec(`RESET ROLE`)
		t.Fatal("approval runtime role was able to SET ROLE")
	} else if state := sqlState(err); state != "42501" {
		t.Fatalf("SET ROLE SQLSTATE = %s, want 42501", state)
	}
	if err := runtimeDB.QueryRow(`SELECT current_user`).Scan(&current); err != nil || current != role {
		t.Fatalf("runtime identity changed: %q, %v", current, err)
	}

	clock := newDurableClock()
	mgr, ledger, store := h.open(t, clock)
	defer store.Close()
	a, err := mgr.Create(h.request(0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.AppendContext(context.Background(), audit.Event{
		Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
		ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		ReasonCode:        audit.ReasonAllowed,
	}); err != nil {
		t.Fatal(err)
	}
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := mgr.Approve(a.ID, reviewer); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Get(a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.SnapshotContext(context.Background()); err != nil {
		t.Fatal(err)
	}

	adminExec(t, h.admin, "cleanup forbidden table before test", `DROP TABLE IF EXISTS public.m55_forbidden_table`)
	for name, query := range map[string]string{
		"update audit":       `UPDATE public.audit_events SET agent_id = 'other_bot' WHERE sequence = 1`,
		"delete audit":       `DELETE FROM public.audit_events WHERE sequence = 1`,
		"truncate audit":     `TRUNCATE public.audit_events`,
		"delete approval":    `DELETE FROM public.approval_records WHERE id = '` + a.ID + `'`,
		"update fingerprint": `UPDATE public.approval_records SET fingerprint = 'sha256:` + strings.Repeat("1", 64) + `' WHERE id = '` + a.ID + `'`,
		"create table":       `CREATE TABLE public.m55_forbidden_table (x integer)`,
		"create role":        `CREATE ROLE ` + quoteIdent(probe+"_created"),
		"create database":    `CREATE DATABASE ` + quoteIdent(probe+"_db"),
	} {
		t.Run(name, func(t *testing.T) {
			if name == "create role" {
				adminExec(t, h.admin, "drop created role", `DROP ROLE IF EXISTS `+quoteIdent(probe+"_created"))
			}
			if name == "create database" {
				adminExec(t, h.admin, "drop created database", `DROP DATABASE IF EXISTS `+quoteIdent(probe+"_db"))
			}
			if _, err := runtimeDB.Exec(query); err == nil {
				t.Fatal("forbidden operation succeeded")
			} else if state := sqlState(err); state != "42501" {
				t.Fatalf("SQLSTATE = %s, want 42501", state)
			}
		})
	}
	conn, err := pgx.Connect(context.Background(), h.dsn)
	if err != nil {
		t.Fatal("cannot open a direct runtime connection")
	}
	databaseName := probe + "_db"
	createdDatabase := false
	defer func() {
		if !createdDatabase {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		adminConn, err := pgx.Connect(ctx, h.adminDSN)
		if err != nil {
			t.Errorf("cannot connect to clean up unexpectedly created database")
			return
		}
		defer adminConn.Close(context.Background())
		if _, err := adminConn.PgConn().Exec(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{databaseName}.Sanitize()).ReadAll(); err != nil {
			t.Errorf("cannot clean up unexpectedly created database: SQLSTATE %s", sqlState(err))
		}
	}()
	results := conn.PgConn().Exec(context.Background(), `CREATE DATABASE `+pgx.Identifier{databaseName}.Sanitize())
	_, dbErr := results.ReadAll()
	_ = conn.Close(context.Background())
	if dbErr == nil {
		createdDatabase = true
		t.Fatal("forbidden CREATE DATABASE succeeded")
	}
	if state := sqlState(dbErr); state != "42501" {
		t.Fatalf("CREATE DATABASE SQLSTATE = %s, want 42501", state)
	}
	adminExec(t, h.admin, "cleanup forbidden table", `DROP TABLE IF EXISTS public.m55_forbidden_table`)
}

func insertApprovalState(t *testing.T, db *sql.DB, id string, status approval.Status, reviewer string, consumed any) error {
	t.Helper()
	created := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	expires := created.Add(15 * time.Minute)
	_, err := db.Exec(`INSERT INTO public.approval_records
		(id,status,agent_id,tool_name,tool_version,tool_risk,tool_executor,fingerprint,review_data,created_at,expires_at,reviewer_id,consumed_at)
		VALUES ($1,$2,'support_bot','payments.refund',1,'write','mock.payments',
		        'sha256:0000000000000000000000000000000000000000000000000000000000000000',NULL,$3,$4,$5,$6)`,
		id, string(status), created, expires, reviewer, consumed)
	return err
}

func TestDurableApprovalStateConstraints(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	runtimeDB := openIntegrationDB(t, h.dsn)
	created := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	invalid := []struct {
		name     string
		status   approval.Status
		reviewer string
		consumed any
	}{
		{"consumed without timestamp", approval.Consumed, "reviewer_1", nil},
		{"pending with reviewer", approval.Pending, "reviewer_1", nil},
		{"approved without reviewer", approval.Approved, "", nil},
		{"rejected without reviewer", approval.Rejected, "", nil},
		{"approved with timestamp", approval.Approved, "reviewer_1", created.Add(time.Minute)},
		{"consumed after expiry", approval.Consumed, "reviewer_1", created.Add(16 * time.Minute)},
	}
	for i, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("apr_%016x", 0x2000+i)
			err := insertApprovalState(t, runtimeDB, id, tc.status, tc.reviewer, tc.consumed)
			if err == nil {
				adminExec(t, h.admin, "cleanup invalid approval", `DELETE FROM public.approval_records WHERE id = $1`, id)
				t.Fatal("invalid approval state was accepted")
			}
			if state := sqlState(err); state != "23514" {
				t.Fatalf("SQLSTATE = %s, want 23514", state)
			}
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.ConstraintName != "approval_records_state_ck" {
				t.Fatalf("constraint = %q, want approval_records_state_ck", func() string {
					if pgErr == nil {
						return ""
					}
					return pgErr.ConstraintName
				}())
			}
		})
	}
	valid := []struct {
		name     string
		status   approval.Status
		reviewer string
		consumed any
	}{
		{"pending", approval.Pending, "", nil},
		{"approved", approval.Approved, "reviewer_1", nil},
		{"rejected", approval.Rejected, "reviewer_1", nil},
		{"expired", approval.Expired, "", nil},
		{"consumed", approval.Consumed, "reviewer_1", created.Add(time.Minute)},
	}
	for i, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("apr_%016x", 0x2100+i)
			if err := insertApprovalState(t, runtimeDB, id, tc.status, tc.reviewer, tc.consumed); err != nil {
				t.Fatalf("valid approval rejected: %v", err)
			}
			adminExec(t, h.admin, "cleanup valid approval", `DELETE FROM public.approval_records WHERE id = $1`, id)
		})
	}
}

func TestDurableStartupRejectsBadApprovalConstraint(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	var original string
	var originalValidated bool
	if err := h.admin.QueryRow(`SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint WHERE conrelid = 'public.approval_records'::regclass AND conname = 'approval_records_state_ck'`).Scan(&original, &originalValidated); err != nil {
		t.Fatal("the original approval state constraint is missing")
	}
	if !originalValidated {
		t.Fatal("the original approval state constraint is not validated")
	}
	requireOriginal := func(t *testing.T) {
		t.Helper()
		var definition string
		var validated bool
		if err := h.admin.QueryRow(`SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint WHERE conrelid = 'public.approval_records'::regclass AND conname = 'approval_records_state_ck'`).Scan(&definition, &validated); err != nil {
			t.Fatal("subtest does not start with the original approval state constraint")
		}
		if !validated || definition != original {
			t.Fatal("subtest does not start with the validated original approval state constraint")
		}
	}

	for _, name := range []string{"missing", "unvalidated", "wrong definition"} {
		t.Run(name, func(t *testing.T) {
			requireOriginal(t)
			t.Cleanup(func() {
				if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT IF EXISTS approval_records_state_ck`); err != nil {
					t.Errorf("cannot remove temporary state constraint: SQLSTATE %s", sqlState(err))
					return
				}
				if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_state_ck ` + original); err != nil {
					t.Errorf("cannot restore state constraint: SQLSTATE %s", sqlState(err))
					return
				}
				var definition string
				var validated bool
				if err := h.admin.QueryRow(`SELECT pg_get_constraintdef(oid), convalidated FROM pg_constraint WHERE conrelid = 'public.approval_records'::regclass AND conname = 'approval_records_state_ck'`).Scan(&definition, &validated); err != nil {
					t.Errorf("restored state constraint cannot be inspected")
					return
				}
				if !validated || definition != original {
					t.Errorf("restored state constraint is not the validated original definition")
				}
			})

			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT approval_records_state_ck`); err != nil {
				t.Fatalf("cannot drop original state constraint: SQLSTATE %s", sqlState(err))
			}

			switch name {
			case "missing":
				var count int
				if err := h.admin.QueryRow(`SELECT count(*) FROM pg_constraint WHERE conrelid = 'public.approval_records'::regclass AND conname = 'approval_records_state_ck'`).Scan(&count); err != nil || count != 0 {
					t.Fatalf("missing fixture constraint count = %d, %v", count, err)
				}
			case "unvalidated":
				if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_state_ck ` + original + ` NOT VALID`); err != nil {
					t.Fatalf("cannot install NOT VALID fixture: SQLSTATE %s", sqlState(err))
				}
				var validated bool
				if err := h.admin.QueryRow(`SELECT convalidated FROM pg_constraint WHERE conrelid = 'public.approval_records'::regclass AND conname = 'approval_records_state_ck'`).Scan(&validated); err != nil || validated {
					t.Fatalf("NOT VALID fixture is missing or validated: %v, %v", validated, err)
				}
			case "wrong definition":
				if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_state_ck CHECK (status IS NOT NULL)`); err != nil {
					t.Fatalf("cannot install wrong-definition fixture: SQLSTATE %s", sqlState(err))
				}
				var definition string
				if err := h.admin.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.approval_records'::regclass AND conname = 'approval_records_state_ck'`).Scan(&definition); err != nil || definition == original {
					t.Fatalf("wrong-definition fixture was not installed: %q, %v", definition, err)
				}
			}

			store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn})
			if err == nil {
				store.Close()
				t.Fatal("startup accepted an invalid approval constraint")
			}
		})
	}
}
func TestDurableReviewDataPreservesExactNumbers(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	mgr, _, store := h.open(t, clock)
	custom := registry.ToolInfo{
		Name: "test.numeric", Version: 1, Risk: registry.RiskWrite, Executor: "mock.payments",
		ReviewFields: []string{"big", "max", "nested", "list", "fraction"},
	}
	args := map[string]any{
		"big":               json.Number("9007199254740993"),
		"max":               json.Number("9223372036854775807"),
		"nested":            map[string]any{"n": json.Number("9007199254740993")},
		"list":              []any{json.Number("9223372036854775807")},
		"fraction":          json.Number("1.25"),
		"secret_unreviewed": "do-not-store",
	}
	req := h.request(0)
	req.Action.Tool = custom
	req.Action.Arguments = args
	created, err := mgr.Create(req)
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, _, store2 := h.open(t, clock)
	defer store2.Close()
	restored, err := reopened.Get(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	checkNumber := func(name string, value any, want string) {
		t.Helper()
		number, ok := value.(json.Number)
		if !ok || number.String() != want {
			t.Fatalf("%s = %#v, want json.Number(%s)", name, value, want)
		}
	}
	checkNumber("big", restored.ReviewData["big"], "9007199254740993")
	checkNumber("max", restored.ReviewData["max"], "9223372036854775807")
	checkNumber("nested.n", restored.ReviewData["nested"].(map[string]any)["n"], "9007199254740993")
	checkNumber("list[0]", restored.ReviewData["list"].([]any)[0], "9223372036854775807")
	checkNumber("fraction", restored.ReviewData["fraction"], "1.25")
	encoded, err := json.Marshal(restored.ReviewData)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, want := range []string{`"big":9007199254740993`, `"max":9223372036854775807`, `"fraction":1.25`} {
		if !strings.Contains(text, want) {
			t.Fatalf("serialized review data %s does not contain numeric token %s", text, want)
		}
	}
	if strings.Contains(text, `"9007199254740993"`) || strings.Contains(text, `"9223372036854775807"`) {
		t.Fatalf("large numbers were serialized as strings: %s", text)
	}
	var stored string
	if err := h.admin.QueryRow(`SELECT review_data::text FROM public.approval_records WHERE id = $1`, created.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, "do-not-store") || strings.Contains(stored, "secret_unreviewed") {
		t.Fatalf("unreviewed arguments were persisted: %s", stored)
	}
}

func TestDurableApprovalBindingPersistence(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	mgr, _, store := h.open(t, clock)
	defer store.Close()
	authorizationBinding := approval.AuthorizationBinding{
		ToolName: h.tool.Name, AuthorizedTenant: "t_acme", PolicyTenantField: "tenant_id",
		PolicyOutcome: policy.OutcomeRequireApproval,
		Resource:      approval.ResourceBinding{Mode: approval.ResourceOwned, Type: "order", IDField: "order_id", TenantField: "tenant_id"},
	}
	binding, err := approval.ComputeBindingFingerprint(authorizationBinding)
	if err != nil {
		t.Fatal(err)
	}
	action := approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()}
	fingerprint, err := approval.ComputeFingerprint(action)
	if err != nil {
		t.Fatal(err)
	}
	makeApproval := func(id string, binding approval.BindingFingerprint) approval.Approval {
		return approval.Approval{
			ID: id, Status: approval.Pending, AgentID: h.principal.AgentID(),
			ToolName: h.tool.Name, ToolVersion: h.tool.Version, ToolRisk: h.tool.Risk,
			ToolExecutor: h.tool.Executor, Fingerprint: fingerprint,
			BindingFingerprint: binding, ReviewData: map[string]any{"order_id": "ord_1"},
			CreatedAt: clock.Now(), ExpiresAt: clock.Now().Add(time.Minute),
		}
	}

	valid := makeApproval(fmt.Sprintf("apr_%016x", time.Now().UnixNano()), binding)
	if _, err := store.Create(context.Background(), valid, approval.EventFor(valid, audit.EventApprovalRequested, "")); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(context.Background(), valid.ID)
	if err != nil || got.BindingFingerprint != binding {
		t.Fatalf("valid binding round-trip = %q, %v", got.BindingFingerprint, err)
	}
	reviewer, _ := approval.NewReviewer("reviewer_1")
	if _, err := mgr.Approve(valid.ID, reviewer); err != nil {
		t.Fatal(err)
	}
	changedBinding := authorizationBinding
	changedBinding.AuthorizedTenant = "t_other"
	seqBefore, hashBefore, countBefore := h.auditState(t)
	if _, err := mgr.ConsumeContextBound(context.Background(), valid.ID, action, changedBinding); !errors.Is(err, approval.ErrFingerprintMismatch) {
		t.Fatalf("changed binding error = %v", err)
	}
	if stored, _ := mgr.Get(valid.ID); stored.Status != approval.Approved {
		t.Fatalf("changed binding status = %s", stored.Status)
	}
	seqAfter, hashAfter, countAfter := h.auditState(t)
	if seqAfter != seqBefore || hashAfter != hashBefore || countAfter != countBefore {
		t.Fatalf("binding mismatch changed audit state: %d/%s/%d -> %d/%s/%d", seqBefore, hashBefore, countBefore, seqAfter, hashAfter, countAfter)
	}
	var consumedAfter int
	if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type = 'approval.consumed' AND approval_id = $1`, valid.ID).Scan(&consumedAfter); err != nil || consumedAfter != 0 {
		t.Fatalf("consumed events after mismatch = %d, %v", consumedAfter, err)
	}
	if _, err := mgr.ConsumeContextBound(context.Background(), valid.ID, action, authorizationBinding); err != nil {
		t.Fatalf("matching bound consume: %v", err)
	}

	legacy := makeApproval(fmt.Sprintf("apr_%016x", time.Now().UnixNano()+1), "")
	if _, err := store.Create(context.Background(), legacy, approval.EventFor(legacy, audit.EventApprovalRequested, "")); err != nil {
		t.Fatal(err)
	}
	got, err = store.Get(context.Background(), legacy.ID)
	if err != nil || got.BindingFingerprint != "" {
		t.Fatalf("legacy binding round-trip = %q, %v", got.BindingFingerprint, err)
	}
	if _, err := mgr.Approve(legacy.ID, reviewer); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ConsumeContextBound(context.Background(), legacy.ID, action, authorizationBinding); !errors.Is(err, approval.ErrFingerprintMismatch) {
		t.Fatalf("legacy bound consume error = %v", err)
	}

	malformed := makeApproval(fmt.Sprintf("apr_%016x", time.Now().UnixNano()+2), "sha256:bad")
	if _, err := store.Create(context.Background(), malformed, approval.EventFor(malformed, audit.EventApprovalRequested, "")); err == nil {
		t.Fatal("malformed binding was persisted")
	}
	if _, err := store.Get(context.Background(), malformed.ID); !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("malformed approval lookup = %v, want ErrNotFound", err)
	}
}

func TestDurableStartupRejectsBadBindingSchema(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	var original string
	if err := h.admin.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.approval_records'::regclass AND conname = 'approval_records_binding_fingerprint_ck'`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T)
	}{
		{"missing column", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT approval_records_binding_fingerprint_ck`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP COLUMN binding_fingerprint`); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT approval_records_binding_fingerprint_ck`); err != nil {
				t.Fatal(err)
			}
		}},
		{"unvalidated constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT approval_records_binding_fingerprint_ck`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_binding_fingerprint_ck ` + original + ` NOT VALID`); err != nil {
				t.Fatal(err)
			}
		}},
		{"wrong column", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT approval_records_binding_fingerprint_ck`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_binding_fingerprint_ck CHECK (agent_id IS NULL OR agent_id ~ '^sha256:[0-9a-f]{64}$')`); err != nil {
				t.Fatal(err)
			}
		}},
		{"probe-evading constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT approval_records_binding_fingerprint_ck`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_binding_fingerprint_ck CHECK (binding_fingerprint IS NULL OR binding_fingerprint = 'sha256:' || repeat('0', 64) OR binding_fingerprint = 'sha256:' || repeat('a', 63) || 'A')`); err != nil {
				t.Fatal(err)
			}
		}}, {"incorrect constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT approval_records_binding_fingerprint_ck`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_binding_fingerprint_ck CHECK (binding_fingerprint IS NULL OR (binding_fingerprint LIKE '%sha256:%' AND binding_fingerprint ~ '[0-9a-f]{64}'))`); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() {
				if _, err := h.admin.Exec(`ALTER TABLE public.approval_records DROP CONSTRAINT IF EXISTS approval_records_binding_fingerprint_ck`); err != nil {
					t.Errorf("cannot remove temporary binding constraint: SQLSTATE %s", sqlState(err))
					return
				}
				if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD COLUMN IF NOT EXISTS binding_fingerprint text`); err != nil {
					t.Errorf("cannot restore binding column: SQLSTATE %s", sqlState(err))
					return
				}
				if _, err := h.admin.Exec(`ALTER TABLE public.approval_records ADD CONSTRAINT approval_records_binding_fingerprint_ck ` + original); err != nil {
					t.Errorf("cannot restore binding constraint: SQLSTATE %s", sqlState(err))
					return
				}
			})
			tc.mutate(t)
			store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn})
			if err == nil {
				store.Close()
				t.Fatal("startup accepted invalid binding schema")
			}
		})
	}
}

func durableBindingForTool(t *testing.T, tool registry.ToolInfo, tenant, field string) approval.AuthorizationBinding {
	t.Helper()
	return approval.AuthorizationBinding{
		ToolName: tool.Name, AuthorizedTenant: tenant, PolicyTenantField: field,
		PolicyOutcome: policy.OutcomeRequireApproval,
		Resource: approval.ResourceBinding{
			Mode: approval.ResourceMode(tool.Resource.Mode), Type: tool.Resource.Type,
			IDField: tool.Resource.IDField, TenantField: tool.Resource.TenantField,
		},
	}
}

func TestDurableBoundLifecycleRegressions(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	clock := newDurableClock()
	mgr, _, store := h.open(t, clock)
	defer store.Close()
	reviewer, _ := approval.NewReviewer("reviewer_1")
	binding := durableBindingForTool(t, h.tool, "t_acme", "tenant_id")
	action := approval.Action{Principal: h.principal, Tool: h.tool, Arguments: h.args()}
	createApproved := func(t *testing.T, ttl time.Duration) approval.Approval {
		t.Helper()
		created, err := mgr.Create(approval.Request{
			Decision: policy.Decision{Outcome: policy.OutcomeRequireApproval, Reason: policy.ReasonApprovalRequired},
			Action:   action, TTL: ttl, Binding: &binding,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.Approve(created.ID, reviewer); err != nil {
			t.Fatal(err)
		}
		return created
	}
	assertFailedConsume := func(t *testing.T, id string, before int64, want error) {
		t.Helper()
		stored, err := mgr.Get(id)
		if err != nil || stored.Status != approval.Approved {
			t.Fatalf("status = %s, %v", stored.Status, err)
		}
		after, _, _ := h.auditState(t)
		if after != before {
			t.Fatalf("audit sequence advanced: %d -> %d", before, after)
		}
		var consumed int
		if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events WHERE type = 'approval.consumed' AND approval_id = $1`, id).Scan(&consumed); err != nil || consumed != 0 {
			t.Fatalf("consumed events = %d, %v", consumed, err)
		}
	}

	t.Run("action mismatch", func(t *testing.T) {
		created := createApproved(t, 0)
		before, _, _ := h.auditState(t)
		changed := action
		changed.Arguments = h.args()
		changed.Arguments["reason"] = "different"
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, changed, binding); !errors.Is(err, approval.ErrFingerprintMismatch) {
			t.Fatal(err)
		}
		assertFailedConsume(t, created.ID, before, approval.ErrFingerprintMismatch)
	})

	t.Run("unbound API cannot consume bound approval", func(t *testing.T) {
		created := createApproved(t, 0)
		before, _, _ := h.auditState(t)
		if _, err := mgr.ConsumeContext(context.Background(), created.ID, action); !errors.Is(err, approval.ErrFingerprintMismatch) {
			t.Fatal(err)
		}
		assertFailedConsume(t, created.ID, before, approval.ErrFingerprintMismatch)
	})

	t.Run("second consumption rejected", func(t *testing.T) {
		created := createApproved(t, 0)
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, action, binding); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, action, binding); !errors.Is(err, approval.ErrConsumed) {
			t.Fatalf("error = %v, want ErrConsumed", err)
		}
	})

	t.Run("expired approved approval", func(t *testing.T) {
		created := createApproved(t, time.Minute)
		clock.Advance(time.Minute)
		before, _, _ := h.auditState(t)
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, action, binding); !errors.Is(err, approval.ErrExpired) {
			t.Fatalf("error = %v, want ErrExpired", err)
		}
		assertFailedConsume(t, created.ID, before, approval.ErrExpired)
	})
}

func requireStartupPhase(t *testing.T, err error, phase persistence.StartupPhase, result persistence.StartupResult) {
	t.Helper()
	var startup *persistence.StartupError
	if !errors.As(err, &startup) {
		t.Fatalf("error = %v, want StartupError", err)
	}
	if startup.Phase != phase || startup.Result != result {
		t.Fatalf("startup phase = %s/%s, want %s/%s", startup.Phase, startup.Result, phase, result)
	}
}

func TestDurableStartupTimeoutSeparation(t *testing.T) {
	h := newDurableHarness(t)
	ctx := context.Background()

	t.Run("empty chain reports zero records", func(t *testing.T) {
		h.reset(t)
		store, report, err := persistence.NewPostgresStoreWithStartupTimeouts(ctx,
			ownership.PostgresConfig{DatabaseURL: h.dsn},
			persistence.PostgresStartupTimeouts{SchemaValidation: 5 * time.Second, AuditVerification: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if report.VerifiedRecords != 0 {
			t.Fatalf("verified records = %d, want 0", report.VerifiedRecords)
		}
	})

	t.Run("startup ignores shorter runtime query timeout", func(t *testing.T) {
		h.reset(t)
		seedAuditChain(t, h, 3)
		store, report, err := persistence.NewPostgresStoreWithStartupTimeouts(ctx,
			ownership.PostgresConfig{DatabaseURL: h.dsn, QueryTimeout: time.Millisecond},
			persistence.PostgresStartupTimeouts{SchemaValidation: 5 * time.Second, AuditVerification: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		if report.VerifiedRecords != 3 {
			t.Fatalf("verified records = %d, want 3", report.VerifiedRecords)
		}
	})

	t.Run("schema phase timeout", func(t *testing.T) {
		h.reset(t)
		_, _, err := persistence.NewPostgresStoreWithStartupTimeouts(ctx,
			ownership.PostgresConfig{DatabaseURL: h.dsn},
			persistence.PostgresStartupTimeouts{SchemaValidation: time.Nanosecond, AuditVerification: 30 * time.Second})
		requireStartupPhase(t, err, persistence.StartupPhaseSchema, persistence.StartupResultTimeout)
	})

	t.Run("audit phase timeout", func(t *testing.T) {
		h.reset(t)
		seedAuditChain(t, h, 3)
		_, _, err := persistence.NewPostgresStoreWithStartupTimeouts(ctx,
			ownership.PostgresConfig{DatabaseURL: h.dsn},
			persistence.PostgresStartupTimeouts{SchemaValidation: 5 * time.Second, AuditVerification: time.Nanosecond})
		requireStartupPhase(t, err, persistence.StartupPhaseAudit, persistence.StartupResultTimeout)
	})

	t.Run("runtime query timeout remains effective", func(t *testing.T) {
		h.reset(t)
		store, _, err := persistence.NewPostgresStoreWithStartupTimeouts(ctx,
			ownership.PostgresConfig{DatabaseURL: h.dsn, QueryTimeout: 100 * time.Millisecond},
			persistence.PostgresStartupTimeouts{SchemaValidation: 5 * time.Second, AuditVerification: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		tx, err := h.admin.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		var sequence int64
		if err := tx.QueryRowContext(ctx, `SELECT sequence FROM public.audit_chain_head WHERE id = 1 FOR UPDATE`).Scan(&sequence); err != nil {
			t.Fatal(err)
		}
		event := audit.Event{
			Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
			ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			ReasonCode:        audit.ReasonAllowed,
		}
		appendCtx, cancelAppend := context.WithCancel(ctx)
		defer cancelAppend()
		appendDone := make(chan error, 1)
		go func() {
			_, err := store.AppendContext(appendCtx, event)
			appendDone <- err
		}()
		select {
		case err := <-appendDone:
			if !errors.Is(err, audit.ErrUnavailable) {
				t.Fatalf("append error = %v, want ErrUnavailable", err)
			}
		case <-time.After(5 * time.Second):
			cancelAppend()
			_ = tx.Rollback()
			select {
			case <-appendDone:
			case <-time.After(2 * time.Second):
				t.Error("append goroutine did not stop after cancellation and lock release")
			}
			t.Fatal("append ignored the runtime query timeout and remained blocked")
		}
	})
}

func TestDurableAuditVersionMetadataAndGuard(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	ctx := context.Background()
	_, ledger, store := h.open(t, newDurableClock())
	event := audit.Event{
		Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
		ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		ReasonCode:        audit.ReasonAllowed,
	}
	if _, err := ledger.AppendContext(ctx, event); err != nil {
		t.Fatal(err)
	}
	head, ok, err := ledger.HeadContext(ctx)
	if err != nil || !ok {
		t.Fatalf("head = %+v, %v, %v", head, ok, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	v3 := audit.Record{
		Sequence: head.Sequence + 1, FormatVersion: audit.FormatV3,
		At: time.Now().UTC().Truncate(time.Microsecond), PreviousHash: head.Hash,
		Event: audit.Event{
			Type: audit.EventPolicyAllowed, AgentID: "support_bot", ToolName: "payments.refund",
			TenantID: "t_acme", ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
			ReasonCode: audit.ReasonAllowed,
		},
	}
	v3.Hash, err = audit.HashRecord(v3)
	if err != nil {
		t.Fatal(err)
	}
	adminExec(t, h.admin, "insert v3 audit event", `INSERT INTO public.audit_events
		(sequence, at, type, approval_id, agent_id, tool_name, action_fingerprint,
		 reviewer_id, reason_code, previous_hash, hash, format_version, tenant_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		int64(v3.Sequence), v3.At, string(v3.Event.Type), v3.Event.ApprovalID, v3.Event.AgentID,
		v3.Event.ToolName, v3.Event.ActionFingerprint, v3.Event.ReviewerID, string(v3.Event.ReasonCode),
		v3.PreviousHash, v3.Hash, int64(v3.FormatVersion), v3.Event.TenantID)
	adminExec(t, h.admin, "advance v3 head", `UPDATE public.audit_chain_head SET sequence = $1, hash = $2, format_version = 3 WHERE id = 1`, int64(v3.Sequence), v3.Hash)

	_, reopenedLedger, reopenedStore := h.open(t, newDurableClock())
	defer reopenedStore.Close()
	if err := reopenedLedger.VerifyContext(ctx); err != nil {
		t.Fatalf("mixed chain verification: %v", err)
	}
	var before int
	if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := reopenedLedger.AppendContext(ctx, event); !errors.Is(err, audit.ErrUnavailable) {
		t.Fatalf("v2 append after v3 error = %v, want ErrUnavailable", err)
	}
	var after int
	if err := h.admin.QueryRow(`SELECT count(*) FROM public.audit_events`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("rejected append changed event count: %d -> %d", before, after)
	}
}

func TestDurableStartupRejectsAuditVersionSchema(t *testing.T) {
	h := newDurableHarness(t)
	h.reset(t)
	cases := []struct {
		name   string
		mutate func(t *testing.T)
	}{
		{"missing format constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_format_version_ck`); err != nil {
				t.Fatal(err)
			}
		}},
		{"incorrect format constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_format_version_ck`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.admin.Exec(`ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_format_version_ck CHECK (tenant_id IS NULL)`); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing tenant constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_tenant_id_ck`); err != nil {
				t.Fatal(err)
			}
		}},
		{"incorrect tenant constraint", func(t *testing.T) {
			if _, err := h.admin.Exec(`ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_tenant_id_ck`); err != nil {
				t.Fatal(err)
			}
			if _, err := h.admin.Exec(`ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_tenant_id_ck CHECK (agent_id IS NOT NULL)`); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing event version trigger", func(t *testing.T) {
			if _, err := h.admin.Exec(`DROP TRIGGER audit_event_version_guard ON public.audit_events`); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() {
				_, _ = h.admin.Exec(`ALTER TABLE public.audit_events DROP CONSTRAINT IF EXISTS audit_events_format_version_ck`)
				_, _ = h.admin.Exec(`ALTER TABLE public.audit_events DROP CONSTRAINT IF EXISTS audit_events_tenant_id_ck`)
				_, _ = h.admin.Exec(`DROP TRIGGER IF EXISTS audit_event_version_guard ON public.audit_events`)
				applyDurableMigration(t, h.adminDSN)
			})
			tc.mutate(t)
			store, err := persistence.NewPostgresStore(context.Background(), ownership.PostgresConfig{DatabaseURL: h.dsn})
			if err == nil {
				store.Close()
				t.Fatal("startup accepted invalid audit version schema")
			}
		})
	}
}
