package persistence

import (
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/config"
)

func TestStartupDefaultsMatchConfiguration(t *testing.T) {
	defaults := config.Defaults()
	if DefaultSchemaValidationTimeout != defaults.ApprovalAuditSchemaTimeout {
		t.Fatalf("schema default = %s, config = %s", DefaultSchemaValidationTimeout, defaults.ApprovalAuditSchemaTimeout)
	}
	if DefaultAuditVerificationTimeout != defaults.ApprovalAuditVerifyTimeout {
		t.Fatalf("verify default = %s, config = %s", DefaultAuditVerificationTimeout, defaults.ApprovalAuditVerifyTimeout)
	}
	if defaultTimeout != defaults.ApprovalAuditQueryTimeout {
		t.Fatalf("runtime query default = %s, config = %s", defaultTimeout, defaults.ApprovalAuditQueryTimeout)
	}
}
