package persistence

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/audit"
)

type auditRowScanner struct {
	version int64
	tenant  sql.NullString
}

func (s auditRowScanner) Scan(dest ...any) error {
	*(dest[0].(*int64)) = 1
	*(dest[1].(*int64)) = s.version
	*(dest[2].(*time.Time)) = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	*(dest[3].(*string)) = string(audit.EventPolicyAllowed)
	*(dest[4].(*string)) = ""
	*(dest[5].(*string)) = "support_bot"
	*(dest[6].(*string)) = "payments.refund"
	*(dest[7].(*sql.NullString)) = s.tenant
	*(dest[8].(*string)) = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	*(dest[9].(*string)) = ""
	*(dest[10].(*string)) = string(audit.ReasonAllowed)
	*(dest[11].(*string)) = audit.GenesisHash
	*(dest[12].(*string)) = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	return nil
}

func TestScanAuditRecordRejectsInvalidVersionMetadata(t *testing.T) {
	valid := func(version int64, tenant sql.NullString) audit.Record {
		t.Helper()
		rec, err := scanAuditRecord(auditRowScanner{version: version, tenant: tenant})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	if rec := valid(int64(audit.FormatV2), sql.NullString{}); rec.FormatVersion != audit.FormatV2 || rec.Event.TenantID != "" {
		t.Fatalf("v2 record = %+v", rec)
	}
	if rec := valid(int64(audit.FormatV3), sql.NullString{String: "t_acme", Valid: true}); rec.FormatVersion != audit.FormatV3 || rec.Event.TenantID != "t_acme" {
		t.Fatalf("v3 record = %+v", rec)
	}

	cases := map[string]auditRowScanner{
		"zero version":     {version: 0},
		"unknown version":  {version: 4},
		"v2 with tenant":   {version: int64(audit.FormatV2), tenant: sql.NullString{String: "t_acme", Valid: true}},
		"malformed tenant": {version: int64(audit.FormatV3), tenant: sql.NullString{String: "acme", Valid: true}},
	}
	for name, row := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := scanAuditRecord(row); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("error = %v, want ErrUnavailable", err)
			}
		})
	}
}
