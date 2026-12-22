package audit

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func validEvent(approvalID string) Event {
	return Event{
		Type:              EventApprovalRequested,
		ApprovalID:        approvalID,
		AgentID:           "support_bot",
		ToolName:          "payments.refund",
		ActionFingerprint: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
	}
}

func approvedEvent(approvalID string) Event {
	ev := validEvent(approvalID)
	ev.Type = EventApprovalApproved
	ev.ReviewerID = "reviewer_1"
	return ev
}

func newLedger(t *testing.T, capacity int) *Ledger {
	t.Helper()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	l, err := New(Config{Capacity: capacity, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return l
}

func TestSequentialNumbering(t *testing.T) {
	l := newLedger(t, 10)
	for i := 1; i <= 5; i++ {
		rec, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", i)))
		if err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		if rec.Sequence != uint64(i) {
			t.Fatalf("sequence %d = %d, want %d", i, rec.Sequence, i)
		}
	}
	snapshot := l.Snapshot()
	if len(snapshot) != 5 {
		t.Fatalf("snapshot length = %d, want 5", len(snapshot))
	}
	for i, rec := range snapshot {
		if rec.Sequence != uint64(i+1) {
			t.Fatalf("record %d sequence = %d, want %d", i, rec.Sequence, i+1)
		}
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestPreviousHashLinkage(t *testing.T) {
	l := newLedger(t, 10)
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	snapshot := l.Snapshot()
	if snapshot[0].PreviousHash != GenesisHash {
		t.Fatalf("first previous hash = %s, want genesis", snapshot[0].PreviousHash)
	}
	for i := 1; i < len(snapshot); i++ {
		if snapshot[i].PreviousHash != snapshot[i-1].Hash {
			t.Fatalf("record %d previous hash does not link to record %d", i, i-1)
		}
	}
}

func TestValidChainVerification(t *testing.T) {
	l := newLedger(t, 10)
	events := []Event{
		validEvent("apr_0000000000000001"),
		approvedEvent("apr_0000000000000002"),
		{Type: EventApprovalRejected, ApprovalID: "apr_0000000000000003", AgentID: "support_bot", ToolName: "payments.refund", ActionFingerprint: validEvent("apr_0000000000000001").ActionFingerprint, ReviewerID: "reviewer_2"},
		{Type: EventApprovalExpired, ApprovalID: "apr_0000000000000004", AgentID: "support_bot", ToolName: "payments.refund", ActionFingerprint: validEvent("apr_0000000000000001").ActionFingerprint},
		{Type: EventApprovalConsumed, ApprovalID: "apr_0000000000000005", AgentID: "support_bot", ToolName: "payments.refund", ActionFingerprint: validEvent("apr_0000000000000001").ActionFingerprint},
	}
	for i, ev := range events {
		if _, err := l.Append(ev); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got := len(l.Snapshot()); got != len(events) {
		t.Fatalf("snapshot length = %d, want %d", got, len(events))
	}
}

func TestModifiedRecordDetection(t *testing.T) {
	l := newLedger(t, 10)
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	tampered := l.Snapshot()
	tampered[1].Event.ToolName = "accounts.close"
	if err := Verify(tampered); !errors.Is(err, ErrTampered) {
		t.Fatalf("Verify modified record error = %v, want ErrTampered", err)
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("original ledger Verify: %v", err)
	}
}

func TestReorderedRecordDetection(t *testing.T) {
	l := newLedger(t, 10)
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	tampered := l.Snapshot()
	tampered[0], tampered[1] = tampered[1], tampered[0]
	if err := Verify(tampered); !errors.Is(err, ErrTampered) {
		t.Fatalf("Verify reordered records error = %v, want ErrTampered", err)
	}
}

func TestMissingRecordDetection(t *testing.T) {
	l := newLedger(t, 10)
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	tampered := l.Snapshot()
	tampered = append(tampered[:1], tampered[2:]...)
	if err := Verify(tampered); !errors.Is(err, ErrTampered) {
		t.Fatalf("Verify missing record error = %v, want ErrTampered", err)
	}
}

func TestAlteredPreviousHash(t *testing.T) {
	l := newLedger(t, 10)
	if _, err := l.Append(validEvent("apr_0000000000000001")); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	if _, err := l.Append(approvedEvent("apr_0000000000000002")); err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	tampered := l.Snapshot()
	tampered[1].PreviousHash = GenesisHash
	if err := Verify(tampered); !errors.Is(err, ErrTampered) {
		t.Fatalf("Verify altered previous hash error = %v, want ErrTampered", err)
	}
}

func TestDefensiveSnapshots(t *testing.T) {
	l := newLedger(t, 10)
	if _, err := l.Append(validEvent("apr_0000000000000001")); err != nil {
		t.Fatalf("Append 1: %v", err)
	}
	snapshot := l.Snapshot()
	if len(snapshot) != 1 {
		t.Fatalf("snapshot length = %d, want 1", len(snapshot))
	}
	snapshot[0].Hash = GenesisHash
	if _, err := l.Append(validEvent("apr_0000000000000002")); err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	fresh := l.Snapshot()
	if len(fresh) != 2 {
		t.Fatalf("fresh snapshot length = %d, want 2", len(fresh))
	}
	if fresh[0].Hash == GenesisHash {
		t.Fatal("mutating a snapshot changed the stored ledger")
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("ledger Verify after snapshot mutation: %v", err)
	}
}

func TestConcurrentAppends(t *testing.T) {
	l := newLedger(t, 100)
	const writers = 50
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", id+1)))
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Append: %v", err)
		}
	}
	if l.Len() != writers {
		t.Fatalf("length = %d, want %d", l.Len(), writers)
	}
	snapshot := l.Snapshot()
	for i, rec := range snapshot {
		if rec.Sequence != uint64(i+1) {
			t.Fatalf("record %d sequence = %d, want %d", i, rec.Sequence, i+1)
		}
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestCapacityExhaustion(t *testing.T) {
	l := newLedger(t, 3)
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if _, err := l.Append(validEvent("apr_0000000000000004")); !errors.Is(err, ErrFull) {
		t.Fatalf("Append beyond capacity error = %v, want ErrFull", err)
	}
	if l.Len() != 3 {
		t.Fatalf("length = %d, want 3", l.Len())
	}
}

func TestInvalidEventRejection(t *testing.T) {
	fingerprint := validEvent("apr_0000000000000001").ActionFingerprint
	cases := []struct {
		name string
		ev   Event
	}{
		{name: "empty approval ID", ev: Event{Type: EventApprovalRequested, AgentID: "support_bot", ToolName: "payments.refund", ActionFingerprint: fingerprint}},
		{name: "uppercase fingerprint", ev: Event{Type: EventApprovalRequested, ApprovalID: "apr_0000000000000001", AgentID: "support_bot", ToolName: "payments.refund", ActionFingerprint: "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
		{name: "reviewer on requested", ev: Event{Type: EventApprovalRequested, ApprovalID: "apr_0000000000000001", AgentID: "support_bot", ToolName: "payments.refund", ActionFingerprint: fingerprint, ReviewerID: "reviewer_1"}},
		{name: "approved without reviewer", ev: Event{Type: EventApprovalApproved, ApprovalID: "apr_0000000000000001", AgentID: "support_bot", ToolName: "payments.refund", ActionFingerprint: fingerprint}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLedger(t, 3)
			if _, err := l.Append(tc.ev); !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("Append invalid event error = %v, want ErrInvalidEvent", err)
			}
			if l.Len() != 0 {
				t.Fatalf("invalid event was stored: length %d", l.Len())
			}
		})
	}
}

func TestNoSensitiveDataInRecords(t *testing.T) {
	wantEventFields := []string{"Type", "ApprovalID", "AgentID", "ToolName", "TenantID", "ActionFingerprint", "ReviewerID", "ReasonCode"}
	eventType := reflect.TypeOf(Event{})
	if eventType.NumField() != len(wantEventFields) {
		t.Fatalf("Event has %d fields, want %d fixed fields", eventType.NumField(), len(wantEventFields))
	}
	for i, want := range wantEventFields {
		if got := eventType.Field(i).Name; got != want {
			t.Fatalf("Event field %d = %s, want %s", i, got, want)
		}
	}

	wantRecordFields := []string{"Sequence", "FormatVersion", "At", "Event", "PreviousHash", "Hash"}
	recordType := reflect.TypeOf(Record{})
	if recordType.NumField() != len(wantRecordFields) {
		t.Fatalf("Record has %d fields, want %d fixed fields", recordType.NumField(), len(wantRecordFields))
	}
	for i, want := range wantRecordFields {
		if got := recordType.Field(i).Name; got != want {
			t.Fatalf("Record field %d = %s, want %s", i, got, want)
		}
	}

	l := newLedger(t, 3)
	if _, err := l.Append(validEvent("apr_0000000000000001")); err != nil {
		t.Fatalf("Append: %v", err)
	}
	rendered := fmt.Sprintf("%#v", l.Snapshot())
	for _, forbidden := range []string{"sapi_", "authorization", "bearer", "customer request", "amount_cents"} {
		if strings.Contains(strings.ToLower(rendered), strings.ToLower(forbidden)) {
			t.Fatalf("audit record contains forbidden sensitive field or value %q", forbidden)
		}
	}
}

func TestValidPrefixDoesNotDetectTruncatedSuffix(t *testing.T) {
	l := newLedger(t, 10)
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(validEvent(fmt.Sprintf("apr_%016x", i))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := l.Verify(); err != nil {
		t.Fatalf("full chain Verify: %v", err)
	}
	prefix := l.Snapshot()[:2]
	if err := Verify(prefix); err != nil {
		t.Fatalf("valid prefix Verify: %v; truncation requires an independently trusted head", err)
	}
}
