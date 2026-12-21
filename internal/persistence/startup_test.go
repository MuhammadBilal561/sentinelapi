package persistence

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
)

func TestStartupTimeoutsNormalization(t *testing.T) {
	got, err := (PostgresStartupTimeouts{}).normalized()
	if err != nil || got.SchemaValidation != DefaultSchemaValidationTimeout || got.AuditVerification != DefaultAuditVerificationTimeout {
		t.Fatalf("normalized = %+v, %v", got, err)
	}
	if _, err := (PostgresStartupTimeouts{SchemaValidation: -time.Second}).normalized(); err == nil {
		t.Fatal("negative schema timeout was accepted")
	}
	if _, err := (PostgresStartupTimeouts{AuditVerification: -time.Second}).normalized(); err == nil {
		t.Fatal("negative verification timeout was accepted")
	}
}

func TestStartupPhasesUseIndependentDeadlines(t *testing.T) {
	var schemaDeadline, verifyDeadline time.Time
	duration, result, err := runStartupPhase(context.Background(), 5*time.Millisecond, func(ctx context.Context) error {
		schemaDeadline, _ = ctx.Deadline()
		return nil
	})
	if err != nil || result != "" || duration < 0 {
		t.Fatalf("schema phase = %v/%s/%v", duration, result, err)
	}
	duration, result, err = runStartupPhase(context.Background(), time.Hour, func(ctx context.Context) error {
		verifyDeadline, _ = ctx.Deadline()
		if err := ctx.Err(); err != nil {
			return err
		}
		return nil
	})
	if err != nil || result != "" || duration < 0 {
		t.Fatalf("verify phase = %v/%s/%v", duration, result, err)
	}
	if !verifyDeadline.After(schemaDeadline) {
		t.Fatalf("verification deadline %v was not independent of schema deadline %v", verifyDeadline, schemaDeadline)
	}
}

func TestStartupPhaseFailureClassification(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		parent, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		_, result, err := runStartupPhase(parent, time.Hour, func(ctx context.Context) error { return ctx.Err() })
		if err == nil || result != StartupResultTimeout {
			t.Fatalf("result = %s, err = %v", result, err)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		parent, cancel := context.WithCancel(context.Background())
		cancel()
		_, result, err := runStartupPhase(parent, time.Hour, func(ctx context.Context) error { return ctx.Err() })
		if err == nil || result != StartupResultCanceled {
			t.Fatalf("result = %s, err = %v", result, err)
		}
	})
	t.Run("tampered wins over expired context", func(t *testing.T) {
		parent, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		_, result, err := runStartupPhase(parent, time.Hour, func(context.Context) error { return audit.ErrTampered })
		if err == nil || result != StartupResultTampered {
			t.Fatalf("result = %s, err = %v", result, err)
		}
	})
	t.Run("unavailable", func(t *testing.T) {
		_, result, err := runStartupPhase(context.Background(), time.Second, func(context.Context) error {
			return errors.New("driver detail that must not be logged")
		})
		if err == nil || result != StartupResultUnavailable {
			t.Fatalf("result = %s, err = %v", result, err)
		}
	})
}

func TestStartupErrorIsSanitized(t *testing.T) {
	startup := &StartupError{Phase: StartupPhaseAudit, Result: StartupResultTimeout, Duration: time.Second}
	if startup.Error() != "persistence: approval/audit startup failed" {
		t.Fatalf("error = %q", startup.Error())
	}
	if !errors.Is(startup, ErrUnavailable) || !errors.Is(startup, audit.ErrUnavailable) {
		t.Fatal("timeout does not preserve unavailable sentinels")
	}
	startup.Result = StartupResultTampered
	if !errors.Is(startup, audit.ErrTampered) {
		t.Fatal("tampered does not unwrap to audit.ErrTampered")
	}
}
