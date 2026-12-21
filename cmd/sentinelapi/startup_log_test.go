package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/persistence"
)

func decodeLog(t *testing.T, logs *bytes.Buffer) map[string]any {
	t.Helper()
	var entry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &entry); err != nil {
		t.Fatalf("decode log %q: %v", logs.String(), err)
	}
	return entry
}

func TestApprovalAuditStartupLogsAreSafe(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))

	logApprovalAuditStartupSuccess(logger, persistence.StartupReport{
		SchemaDuration: 1500 * time.Millisecond, VerifyDuration: 2500 * time.Millisecond, VerifiedRecords: 44,
	})
	entry := decodeLog(t, &logs)
	if entry["msg"] != "approval/audit storage ready" || entry["backend"] != "postgres" ||
		entry["schema_duration_ms"] != float64(1500) || entry["verify_duration_ms"] != float64(2500) ||
		entry["verified_records"] != float64(44) {
		t.Fatalf("success log = %+v", entry)
	}

	logs.Reset()
	logApprovalAuditStartupFailure(logger, &persistence.StartupError{
		Phase: persistence.StartupPhaseAudit, Result: persistence.StartupResultTimeout, Duration: 1500 * time.Millisecond,
	})
	entry = decodeLog(t, &logs)
	if entry["msg"] != "approval/audit startup phase failed" || entry["phase"] != "audit_verification" ||
		entry["result"] != "timeout" || entry["duration_ms"] != float64(1500) {
		t.Fatalf("failure log = %+v", entry)
	}

	logs.Reset()
	logApprovalAuditStartupFailure(logger, errors.New("postgres://user:secret@host/db"))
	if strings.Contains(logs.String(), "secret") || strings.Contains(logs.String(), "postgres://") {
		t.Fatalf("generic failure leaked details: %s", logs.String())
	}
	entry = decodeLog(t, &logs)
	if entry["msg"] != "approval/audit startup failed" || entry["backend"] != "postgres" {
		t.Fatalf("generic failure log = %+v", entry)
	}
}
