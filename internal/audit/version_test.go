package audit

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func fixedV2Record() Record {
	return Record{
		Sequence: 1, FormatVersion: FormatV2,
		At:           time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Event:        validEvent("apr_0000000000000001"),
		PreviousHash: GenesisHash,
	}
}

func TestV2GoldenHashPreserved(t *testing.T) {
	rec := fixedV2Record()
	h, err := hashRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	const want = "sha256:5a9b6a3dd753b063a6c1d3e5f57784c3082be211d44ee087cef986a88a8b5701"
	if h != want {
		t.Fatalf("v2 hash = %s, want %s", h, want)
	}
}

func appendV3(t *testing.T, records []Record, tenant string) []Record {
	t.Helper()
	previous := GenesisHash
	if len(records) > 0 {
		previous = records[len(records)-1].Hash
	}
	rec := Record{
		Sequence: uint64(len(records)) + 1, FormatVersion: FormatV3,
		At:    time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC),
		Event: validEvent("apr_0000000000000101"), PreviousHash: previous,
	}
	rec.Event.TenantID = tenant
	h, err := hashRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.Hash = h
	return append(records, rec)
}

func TestMixedVersionChain(t *testing.T) {
	records := verifierChain(t, 2)
	records = appendV3(t, records, "t_acme")
	records = appendV3(t, records, "")
	if err := Verify(records); err != nil {
		t.Fatal(err)
	}
	v := NewVerifier()
	for _, rec := range records {
		if err := v.Add(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.Finish(); err != nil {
		t.Fatal(err)
	}
}

func TestV3TenantAttributionIsHashed(t *testing.T) {
	records := verifierChain(t, 1)
	records = appendV3(t, records, "t_acme")
	records[1].Event.TenantID = "t_other"
	if err := Verify(records); !errors.Is(err, ErrTampered) {
		t.Fatalf("error = %v, want ErrTampered", err)
	}
}

func TestVersionAndTenantRejections(t *testing.T) {
	base := verifierChain(t, 1)
	validV3 := appendV3(t, append([]Record(nil), base...), "t_acme")
	cases := map[string][]Record{
		"v2 tenant": func() []Record {
			r := append([]Record(nil), base...)
			r[0].Event.TenantID = "t_acme"
			return r
		}(),
		"malformed tenant": func() []Record {
			r := append([]Record(nil), base...)
			r = appendV3(t, r, "acme")
			return r
		}(),
		"unknown version": func() []Record {
			r := append([]Record(nil), base...)
			next := appendV3(t, r, "t_acme")
			next[1].FormatVersion = FormatVersion(4)
			return next
		}(),
		"v2 after v3": func() []Record {
			r := append([]Record(nil), validV3...)
			next := fixedV2Record()
			next.Sequence = 3
			next.PreviousHash = r[1].Hash
			next.Hash, _ = hashRecord(next)
			return append(r, next)
		}(),
	}
	for name, records := range cases {
		t.Run(name, func(t *testing.T) {
			if err := Verify(records); !errors.Is(err, ErrTampered) {
				t.Fatalf("batch error = %v", err)
			}
			v := NewVerifier()
			for _, rec := range records {
				if err := v.Add(rec); err != nil {
					break
				}
			}
			if err := v.Finish(); !errors.Is(err, ErrTampered) {
				t.Fatalf("incremental error = %v", err)
			}
		})
	}
}

func TestVersionFailureIsSticky(t *testing.T) {
	v := NewVerifier()
	bad := fixedV2Record()
	bad.FormatVersion = FormatVersion(9)
	firstErr := v.Add(bad)
	if !errors.Is(firstErr, ErrTampered) {
		t.Fatal(firstErr)
	}
	if again := v.Add(fixedV2Record()); !errors.Is(again, firstErr) {
		t.Fatalf("second error = %v, want original", again)
	}
	if _, _, ok := v.Head(); ok {
		t.Fatal("failed verifier reported a head")
	}
}

func TestZeroVersionLegacyRecord(t *testing.T) {
	rec := fixedV2Record()
	rec.FormatVersion = 0
	rec.Hash, _ = hashRecord(rec)
	if err := Verify([]Record{rec}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifierRetainsNoCollection(t *testing.T) {
	typ := reflect.TypeOf(Verifier{})
	for i := 0; i < typ.NumField(); i++ {
		switch typ.Field(i).Type.Kind() {
		case reflect.Slice, reflect.Map, reflect.Chan, reflect.Func:
			t.Fatalf("field %s grows with chain length", typ.Field(i).Name)
		}
	}
}
