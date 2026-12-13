package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
)

const legacyHashDomain = "sentinelapi.audit.record.v1\x00"

func legacyHashRecord(rec Record) (string, error) {
	payload := map[string]any{
		"sequence":           json.Number(strconv.FormatUint(rec.Sequence, 10)),
		"at":                 rec.At.Format(time.RFC3339Nano),
		"type":               string(rec.Event.Type),
		"approval_id":        rec.Event.ApprovalID,
		"agent_id":           rec.Event.AgentID,
		"tool_name":          rec.Event.ToolName,
		"action_fingerprint": rec.Event.ActionFingerprint,
		"reviewer_id":        rec.Event.ReviewerID,
		"previous_hash":      rec.PreviousHash,
	}
	encoded, err := canonical.Encode(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(legacyHashDomain))
	_, _ = h.Write(encoded)
	return HashPrefix + hex.EncodeToString(h.Sum(nil)), nil
}

func TestCurrentHashVersionVerifies(t *testing.T) {
	if !strings.HasSuffix(hashDomain, ".v2\x00") {
		t.Fatalf("hash domain = %q, want the M4.4 v2 domain", hashDomain)
	}
	l := newLedger(t, 10)
	if _, err := l.Append(validEvent("apr_0000000000000001")); err != nil {
		t.Fatal(err)
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("Verify current records: %v", err)
	}
}

func TestM43VersionOneHashIsRejected(t *testing.T) {
	rec := Record{
		Sequence:     1,
		At:           time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Event:        validEvent("apr_0000000000000001"),
		PreviousHash: GenesisHash,
	}
	legacy, err := legacyHashRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.Hash = legacy
	if err := Verify([]Record{rec}); !errors.Is(err, ErrTampered) {
		t.Fatalf("Verify M4.3 v1 record error = %v, want ErrTampered", err)
	}
}

func TestReasonCodeTamperingIsRejectedByVerify(t *testing.T) {
	l := newLedger(t, 10)
	ev := policyEvent(ReasonAllowed)
	if _, err := l.Append(ev); err != nil {
		t.Fatal(err)
	}
	tampered := l.Snapshot()
	tampered[0].Event.Type = EventExecutionSucceeded
	tampered[0].Event.ReasonCode = ReasonExecutionSucceeded
	if err := Verify(tampered); !errors.Is(err, ErrTampered) {
		t.Fatalf("Verify tampered reason error = %v, want ErrTampered", err)
	}
}
