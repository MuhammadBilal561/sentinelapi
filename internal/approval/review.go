package approval

import (
	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// MaxReviewDataBytes bounds one approval's snapshotted reviewer-visible data.
const MaxReviewDataBytes = 16 << 10

// snapshotReviewData copies only the registry's review fields. Review fields
// are a disclosure allow-list: registry authors must never name credentials or
// other secrets.
func snapshotReviewData(tool registry.ToolInfo, arguments map[string]any) (map[string]any, error) {
	if len(tool.ReviewFields) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(tool.ReviewFields))
	for _, field := range tool.ReviewFields {
		if value, ok := arguments[field]; ok {
			out[field] = cloneReviewValue(value)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	encoded, err := canonical.Encode(out)
	if err != nil {
		return nil, ErrInvalidArguments
	}
	if len(encoded) > MaxReviewDataBytes {
		return nil, ErrReviewDataTooLarge
	}
	return out, nil
}

func cloneReviewData(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = cloneReviewValue(value)
	}
	return out
}

func cloneReviewValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		return cloneReviewData(v)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = cloneReviewValue(item)
		}
		return out
	default:
		return v
	}
}
