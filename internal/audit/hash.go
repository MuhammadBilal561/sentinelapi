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
const hashDomain = "sentinelapi.audit.record.v1\x00"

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
