package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
)

// HashPrefix starts every audit hash and action fingerprint in this service.
const HashPrefix = "sha256:"

// GenesisHash is the previous hash of the first record.
const GenesisHash = HashPrefix +
	"0000000000000000000000000000000000000000000000000000000000000000"

// hashDomain separates audit record hashes from every other SHA-256 use in the
// service. The trailing NUL makes the domain prefix unambiguous.
//
// Version 2 is the M4.4 format, whose payload includes reason_code. Version 1
// was the M4.3 format without that field. The versions are deliberately not
// interchangeable: a record or checkpoint hashed with v1 does not verify under
// this implementation.
const hashDomain = "sentinelapi.audit.record.v2\x00"

// HashRecord exposes the existing deterministic record hash.
func HashRecord(rec Record) (string, error) { return hashRecord(rec) }

func hashRecord(rec Record) (string, error) {
	payload := map[string]any{
		"sequence":           json.Number(strconv.FormatUint(rec.Sequence, 10)),
		"at":                 rec.At.Format(time.RFC3339Nano),
		"type":               string(rec.Event.Type),
		"approval_id":        rec.Event.ApprovalID,
		"agent_id":           rec.Event.AgentID,
		"tool_name":          rec.Event.ToolName,
		"action_fingerprint": rec.Event.ActionFingerprint,
		"reviewer_id":        rec.Event.ReviewerID,
		"reason_code":        string(rec.Event.ReasonCode),
		"previous_hash":      rec.PreviousHash,
	}
	encoded, err := canonical.Encode(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, _ = h.Write([]byte(hashDomain))
	_, _ = h.Write(encoded)
	return HashPrefix + hex.EncodeToString(h.Sum(nil)), nil
}
