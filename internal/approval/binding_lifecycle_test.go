package approval

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/policy"
)

func lifecycleBinding() AuthorizationBinding {
	return AuthorizationBinding{
		ToolName: "payments.refund", AuthorizedTenant: "t_demo", PolicyTenantField: "tenant_id",
		PolicyOutcome: policy.OutcomeRequireApproval,
		Resource:      ResourceBinding{Mode: ResourceOwned, Type: "order", IDField: "order_id", TenantField: "tenant_id"},
	}
}

func createApprovedBound(t *testing.T, mgr *Manager) Approval {
	t.Helper()
	binding := lifecycleBinding()
	created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t), Binding: &binding})
	if err != nil {
		t.Fatal(err)
	}
	reviewer, _ := NewReviewer("alice_1")
	if _, err := mgr.Approve(created.ID, reviewer); err != nil {
		t.Fatal(err)
	}
	return created
}

func TestBoundConsumptionLifecycle(t *testing.T) {
	changed := map[string]struct {
		mutate func(*AuthorizationBinding)
		want   error
	}{
		"authorized tenant":     {func(b *AuthorizationBinding) { b.AuthorizedTenant = "t_other" }, ErrFingerprintMismatch},
		"policy tenant field":   {func(b *AuthorizationBinding) { b.PolicyTenantField = "account_tenant" }, ErrFingerprintMismatch},
		"policy outcome":        {func(b *AuthorizationBinding) { b.PolicyOutcome = policy.OutcomeAllow }, ErrInvalidBinding},
		"resource mode":         {func(b *AuthorizationBinding) { b.Resource = ResourceBinding{Mode: ResourceNone} }, ErrFingerprintMismatch},
		"resource id field":     {func(b *AuthorizationBinding) { b.Resource.IDField = "account_id" }, ErrFingerprintMismatch},
		"resource tenant field": {func(b *AuthorizationBinding) { b.Resource.TenantField = "owner_tenant" }, ErrFingerprintMismatch},
	}
	for name, tc := range changed {
		t.Run(name, func(t *testing.T) {
			mgr, ledger, _ := newHarness(t)
			created := createApprovedBound(t, mgr)
			headBefore, _ := ledger.Head()
			lenBefore := ledger.Len()
			binding := lifecycleBinding()
			tc.mutate(&binding)
			if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, mustAction(t), binding); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			stored, err := mgr.Get(created.ID)
			if err != nil || stored.Status != Approved {
				t.Fatalf("status = %s, %v", stored.Status, err)
			}
			headAfter, _ := ledger.Head()
			if ledger.Len() != lenBefore || headAfter != headBefore {
				t.Fatal("binding mismatch changed audit state")
			}
		})
	}

	t.Run("matching binding", func(t *testing.T) {
		mgr, _, _ := newHarness(t)
		created := createApprovedBound(t, mgr)
		consumed, err := mgr.ConsumeContextBound(context.Background(), created.ID, mustAction(t), lifecycleBinding())
		if err != nil || consumed.Status != Consumed {
			t.Fatalf("ConsumeContextBound = %+v, %v", consumed, err)
		}
	})

	t.Run("missing binding", func(t *testing.T) {
		mgr, _, _ := newHarness(t)
		created := createApprovedBound(t, mgr)
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, mustAction(t), AuthorizationBinding{}); !errors.Is(err, ErrInvalidBinding) {
			t.Fatalf("error = %v, want ErrInvalidBinding", err)
		}
	})

	t.Run("action mismatch", func(t *testing.T) {
		mgr, _, _ := newHarness(t)
		created := createApprovedBound(t, mgr)
		changed := mustAction(t)
		changed.Arguments["reason"] = "different"
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, changed, lifecycleBinding()); !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("error = %v, want ErrFingerprintMismatch", err)
		}
	})
	t.Run("legacy NULL binding", func(t *testing.T) {
		mgr, _, _ := newHarness(t)
		created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t)})
		if err != nil {
			t.Fatal(err)
		}
		reviewer, _ := NewReviewer("alice_1")
		if _, err := mgr.Approve(created.ID, reviewer); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, mustAction(t), lifecycleBinding()); !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("error = %v, want ErrFingerprintMismatch", err)
		}
	})

	t.Run("unbound API cannot consume bound approval", func(t *testing.T) {
		mgr, _, _ := newHarness(t)
		created := createApprovedBound(t, mgr)
		if _, err := mgr.ConsumeContext(context.Background(), created.ID, mustAction(t)); !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("error = %v, want ErrFingerprintMismatch", err)
		}
		stored, _ := mgr.Get(created.ID)
		if stored.Status != Approved {
			t.Fatalf("status = %s, want APPROVED", stored.Status)
		}
	})

	t.Run("concurrent bound consumers", func(t *testing.T) {
		mgr, _, _ := newHarness(t)
		created := createApprovedBound(t, mgr)
		start := make(chan struct{})
		results := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func() {
				<-start
				_, err := mgr.ConsumeContextBound(context.Background(), created.ID, mustAction(t), lifecycleBinding())
				results <- err
			}()
		}
		close(start)
		success := 0
		for i := 0; i < 2; i++ {
			err := <-results
			if err == nil {
				success++
			} else if !errors.Is(err, ErrConsumed) {
				t.Fatal(err)
			}
		}
		if success != 1 {
			t.Fatalf("successful consumers = %d, want 1", success)
		}
	})

	t.Run("expired approved approval", func(t *testing.T) {
		mgr, _, clock := newHarness(t)
		binding := lifecycleBinding()
		created, err := mgr.Create(Request{Decision: requireApproval(), Action: mustAction(t), TTL: time.Minute, Binding: &binding})
		if err != nil {
			t.Fatal(err)
		}
		reviewer, _ := NewReviewer("alice_1")
		if _, err := mgr.Approve(created.ID, reviewer); err != nil {
			t.Fatal(err)
		}
		clock.Advance(time.Minute)
		if _, err := mgr.ConsumeContextBound(context.Background(), created.ID, mustAction(t), binding); !errors.Is(err, ErrExpired) {
			t.Fatalf("error = %v, want ErrExpired", err)
		}
	})
}
