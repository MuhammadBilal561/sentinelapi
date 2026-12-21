package audit

import (
	"errors"
	"fmt"
	"math"
	"testing"
	"time"
)

func verifierChain(t testing.TB, n int) []Record {
	t.Helper()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	records := make([]Record, 0, n)
	previous := GenesisHash
	for i := 1; i <= n; i++ {
		rec := Record{
			Sequence:     uint64(i),
			At:           at.Add(time.Duration(i) * time.Second),
			Event:        validEvent(fmt.Sprintf("apr_%016x", i)),
			PreviousHash: previous,
		}
		hash, err := hashRecord(rec)
		if err != nil {
			t.Fatal(err)
		}
		rec.Hash = hash
		previous = hash
		records = append(records, rec)
	}
	return records
}

func addAll(v *Verifier, records []Record) error {
	for _, rec := range records {
		if err := v.Add(rec); err != nil {
			return err
		}
	}
	return v.Finish()
}

func TestVerifierEmptyAndValidChains(t *testing.T) {
	empty := NewVerifier()
	if err := empty.Finish(); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := empty.Head(); ok {
		t.Fatal("empty chain has a head")
	}
	for _, n := range []int{1, 2, 100} {
		records := verifierChain(t, n)
		v := NewVerifier()
		if err := addAll(v, records); err != nil {
			t.Fatalf("chain %d: %v", n, err)
		}
		seq, hash, ok := v.Head()
		if !ok || seq != uint64(n) || hash != records[n-1].Hash {
			t.Fatalf("chain %d head = %d/%s/%v", n, seq, hash, ok)
		}
		if err := Verify(records); err != nil {
			t.Fatalf("batch chain %d: %v", n, err)
		}
	}
}

func TestVerifierFailureIsSticky(t *testing.T) {
	records := verifierChain(t, 3)
	records[1].Sequence = 9
	v := NewVerifier()
	if err := v.Add(records[0]); err != nil {
		t.Fatal(err)
	}
	err := v.Add(records[1])
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("error = %v, want ErrTampered", err)
	}
	if again := v.Add(records[2]); !errors.Is(again, err) {
		t.Fatalf("post-failure Add = %v, want original failure", again)
	}
	if finish := v.Finish(); !errors.Is(finish, err) {
		t.Fatalf("Finish = %v, want original failure", finish)
	}
	if _, _, ok := v.Head(); ok {
		t.Fatal("failed verifier reported a head")
	}
}

func TestVerifierRejectsEveryIntegrityViolation(t *testing.T) {
	base := verifierChain(t, 4)
	cases := map[string]func([]Record){
		"sequence gap":       func(r []Record) { r[2].Sequence = 9 },
		"duplicate sequence": func(r []Record) { r[2].Sequence = r[1].Sequence },
		"reordered":          func(r []Record) { r[0], r[1] = r[1], r[0] },
		"previous hash": func(r []Record) {
			r[2].PreviousHash = GenesisHash
			r[2].Hash, _ = hashRecord(r[2])
		},
		"modified event payload": func(r []Record) { r[1].Event.ToolName = "accounts.close" },
		"incorrect record hash": func(r []Record) {
			r[1].Hash = "sha256:" + fmt.Sprintf("%064x", 1)
		},
		"non-UTC timestamp": func(r []Record) {
			r[1].At = r[1].At.In(time.FixedZone("x", 3600))
			r[1].Hash, _ = hashRecord(r[1])
		},
		"invalid event reason": func(r []Record) {
			r[1].Event.Type = EventPolicyAllowed
			r[1].Event.ReasonCode = ReasonTenantNotAllowed
			r[1].Hash, _ = hashRecord(r[1])
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			records := append([]Record(nil), base...)
			mutate(records)
			batchErr := Verify(records)
			if !errors.Is(batchErr, ErrTampered) {
				t.Fatalf("batch error = %v, want ErrTampered", batchErr)
			}
			incrementalErr := addAll(NewVerifier(), records)
			if !errors.Is(incrementalErr, ErrTampered) {
				t.Fatalf("incremental error = %v, want ErrTampered", incrementalErr)
			}
		})
	}
}

func TestVerifierLegacyHashVersionIsRejected(t *testing.T) {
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
	if err := addAll(NewVerifier(), []Record{rec}); !errors.Is(err, ErrTampered) {
		t.Fatalf("error = %v, want ErrTampered", err)
	}
}

func TestVerifierPrefixAndBatchBoundaries(t *testing.T) {
	records := verifierChain(t, 6)
	prefix := NewVerifier()
	for _, rec := range records[:3] {
		if err := prefix.Add(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := prefix.Finish(); err != nil {
		t.Fatalf("valid prefix Finish: %v", err)
	}
	if seq, hash, ok := prefix.Head(); !ok || seq != 3 || hash != records[2].Hash {
		t.Fatalf("prefix head = %d/%s/%v", seq, hash, ok)
	}

	for _, chunk := range []int{1, 2, 3, 6} {
		v := NewVerifier()
		for start := 0; start < len(records); start += chunk {
			end := start + chunk
			if end > len(records) {
				end = len(records)
			}
			for _, rec := range records[start:end] {
				if err := v.Add(rec); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := v.Finish(); err != nil {
			t.Fatalf("chunk %d: %v", chunk, err)
		}
	}
}

func BenchmarkVerifyBatch(b *testing.B) {
	records := verifierChain(b, 1000)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if err := Verify(records); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifierIncremental(b *testing.B) {
	records := verifierChain(b, 1000)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		v := NewVerifier()
		for _, rec := range records {
			if err := v.Add(rec); err != nil {
				b.Fatal(err)
			}
		}
		if err := v.Finish(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestVerifierRejectsSequenceOverflow(t *testing.T) {
	v := NewVerifier()
	v.count = math.MaxUint64
	err := v.Add(Record{})
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("error = %v, want ErrTampered", err)
	}
	if again := v.Add(Record{}); !errors.Is(again, err) {
		t.Fatalf("post-failure Add = %v, want original failure", again)
	}
	if finish := v.Finish(); !errors.Is(finish, err) {
		t.Fatalf("Finish = %v, want original failure", finish)
	}
	if _, _, ok := v.Head(); ok {
		t.Fatal("overflowed verifier reported a head")
	}
}
