package persistence

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
)

const (
	DefaultSchemaValidationTimeout  = 5 * time.Second
	DefaultAuditVerificationTimeout = 30 * time.Second
)

type StartupPhase string

const (
	StartupPhaseSchema StartupPhase = "schema_validation"
	StartupPhaseAudit  StartupPhase = "audit_verification"
)

type StartupResult string

const (
	StartupResultTimeout     StartupResult = "timeout"
	StartupResultUnavailable StartupResult = "unavailable"
	StartupResultTampered    StartupResult = "tampered"
	StartupResultCanceled    StartupResult = "canceled"
)

// StartupError is a sanitized failure from one PostgreSQL startup phase.
type StartupError struct {
	Phase    StartupPhase
	Result   StartupResult
	Duration time.Duration
}

func (e *StartupError) Error() string {
	return "persistence: approval/audit startup failed"
}

func (e *StartupError) Unwrap() error {
	if e != nil && e.Result == StartupResultTampered {
		return audit.ErrTampered
	}
	if e != nil && e.Phase == StartupPhaseAudit {
		return errors.Join(ErrUnavailable, audit.ErrUnavailable)
	}
	return ErrUnavailable
}

// PostgresStartupTimeouts separates schema validation from chain verification.
type PostgresStartupTimeouts struct {
	SchemaValidation  time.Duration
	AuditVerification time.Duration
}

func (t PostgresStartupTimeouts) normalized() (PostgresStartupTimeouts, error) {
	if t.SchemaValidation == 0 {
		t.SchemaValidation = DefaultSchemaValidationTimeout
	}
	if t.AuditVerification == 0 {
		t.AuditVerification = DefaultAuditVerificationTimeout
	}
	if t.SchemaValidation < 0 || t.AuditVerification < 0 {
		return PostgresStartupTimeouts{}, fmt.Errorf("%w: startup timeouts must be positive", ErrUnavailable)
	}
	return t, nil
}

// StartupReport contains sanitized metadata from a successful startup.
type StartupReport struct {
	SchemaDuration  time.Duration
	VerifyDuration  time.Duration
	VerifiedRecords uint64
}

func runStartupPhase(parent context.Context, timeout time.Duration, fn func(context.Context) error) (time.Duration, StartupResult, error) {
	if parent == nil {
		return 0, StartupResultUnavailable, ErrUnavailable
	}
	if timeout <= 0 {
		return 0, StartupResultUnavailable, fmt.Errorf("%w: invalid startup timeout", ErrUnavailable)
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	started := time.Now()
	err := fn(ctx)
	elapsed := time.Since(started)
	if err == nil {
		return elapsed, "", nil
	}
	return elapsed, classifyStartupFailure(ctx, err), err
}

func classifyStartupFailure(ctx context.Context, err error) StartupResult {
	if errors.Is(err, audit.ErrTampered) {
		return StartupResultTampered
	}
	if ctx != nil {
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			return StartupResultCanceled
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return StartupResultTimeout
		}
	}
	switch {
	case errors.Is(err, context.Canceled):
		return StartupResultCanceled
	case errors.Is(err, context.DeadlineExceeded):
		return StartupResultTimeout
	default:
		return StartupResultUnavailable
	}
}
