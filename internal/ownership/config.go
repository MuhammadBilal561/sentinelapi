package ownership

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
)

const (
	SupportedVersion = 1
	MaxFileBytes     = 256 << 10
	MaxResources     = 1024
	maxStringBytes   = 256
	maxConfigDepth   = 4
)

const (
	fieldVersion      = "ownership_version"
	fieldResources    = "resources"
	fieldResourceType = "resource_type"
	fieldResourceID   = "resource_id"
	fieldTenantID     = "tenant_id"
)

var (
	topFields      = []string{fieldVersion, fieldResources}
	resourceFields = []string{fieldResourceType, fieldResourceID, fieldTenantID}
	utf8BOM        = []byte{0xEF, 0xBB, 0xBF}
	configLimits   = canonical.Limits{
		MaxDepth:       maxConfigDepth,
		MaxStringBytes: maxStringBytes,
		MaxArrayLen:    MaxResources,
		MaxInputBytes:  MaxFileBytes,
	}
)

// LoadError describes invalid ownership configuration without echoing resource
// IDs, tenant IDs or credentials.
type LoadError struct {
	Where string
	Msg   string
	Err   error
}

func (e *LoadError) Error() string {
	where := e.Where
	if where == "" {
		where = "$"
	}
	if e.Err != nil {
		return fmt.Sprintf("ownership: %s: %s: %v", where, e.Msg, e.Err)
	}
	return fmt.Sprintf("ownership: %s: %s", where, e.Msg)
}

func (e *LoadError) Unwrap() error { return e.Err }

func loadErr(where, msg string) *LoadError {
	return &LoadError{Where: where, Msg: msg}
}

// Load reads and validates the ownership configuration file.
func Load(path string) (*StaticProvider, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, &LoadError{Msg: "cannot open the ownership configuration file", Err: fmt.Errorf("%s", oneLine(err))}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, &LoadError{Msg: "cannot inspect the ownership configuration file", Err: fmt.Errorf("%s", oneLine(err))}
	}
	if !info.Mode().IsRegular() {
		return nil, loadErr("", "the ownership configuration path is not a regular file")
	}
	if info.Size() > MaxFileBytes {
		return nil, loadErr("", fmt.Sprintf("the ownership configuration file is larger than %d bytes", MaxFileBytes))
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, &LoadError{Msg: "cannot read the ownership configuration file", Err: fmt.Errorf("%s", oneLine(err))}
	}
	if len(data) > MaxFileBytes {
		return nil, loadErr("", fmt.Sprintf("the ownership configuration file is larger than %d bytes", MaxFileBytes))
	}
	return Parse(data)
}

// Parse validates ownership configuration bytes with the rules of Load.
func Parse(data []byte) (*StaticProvider, error) {
	root, err := canonical.ParseWithLimits(data, configLimits)
	if err != nil {
		if bytes.HasPrefix(data, utf8BOM) {
			return nil, &LoadError{Msg: "the ownership configuration must not start with a UTF-8 byte-order mark", Err: err}
		}
		return nil, &LoadError{Msg: "the ownership configuration is not valid JSON", Err: err}
	}
	doc, ok := root.(map[string]any)
	if !ok {
		return nil, loadErr("", "the configuration must be a JSON object")
	}
	if err := rejectUnknown(doc, topFields, ""); err != nil {
		return nil, err
	}
	if err := requireFields(doc, topFields, ""); err != nil {
		return nil, err
	}
	version, ok := doc[fieldVersion].(json.Number)
	if !ok || version.String() != "1" {
		return nil, loadErr(fieldVersion, "must be the integer 1")
	}
	rawResources, ok := doc[fieldResources].([]any)
	if !ok || len(rawResources) == 0 || len(rawResources) > MaxResources {
		return nil, loadErr(fieldResources, fmt.Sprintf("must contain between 1 and %d resources", MaxResources))
	}
	entries := make([]Entry, 0, len(rawResources))
	for i, raw := range rawResources {
		where := fmt.Sprintf("%s[%d]", fieldResources, i)
		obj, ok := raw.(map[string]any)
		if !ok {
			return nil, loadErr(where, "must be an object")
		}
		if err := rejectUnknown(obj, resourceFields, where); err != nil {
			return nil, err
		}
		if err := requireFields(obj, resourceFields, where); err != nil {
			return nil, err
		}
		resourceType, ok := obj[fieldResourceType].(string)
		if !ok {
			return nil, loadErr(where+"."+fieldResourceType, "must be a string")
		}
		resourceID, ok := obj[fieldResourceID].(string)
		if !ok {
			return nil, loadErr(where+"."+fieldResourceID, "must be a string")
		}
		tenantID, ok := obj[fieldTenantID].(string)
		if !ok {
			return nil, loadErr(where+"."+fieldTenantID, "must be a string")
		}
		entries = append(entries, Entry{ResourceType: resourceType, ResourceID: resourceID, TenantID: tenantID})
	}
	provider, err := NewStaticProvider(entries)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	return provider, nil
}

func rejectUnknown(obj map[string]any, allowed []string, where string) error {
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	set := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		set[name] = struct{}{}
	}
	for _, name := range names {
		if _, ok := set[name]; !ok {
			location := where
			if location == "" {
				location = "$"
			}
			return loadErr(location, "unknown field")
		}
	}
	return nil
}

func requireFields(obj map[string]any, required []string, where string) error {
	for _, name := range required {
		if _, ok := obj[name]; !ok {
			location := name
			if where != "" {
				location = where + "." + name
			}
			return loadErr(location, "required field is missing")
		}
	}
	return nil
}

func oneLine(err error) string {
	b := []byte(err.Error())
	for i, c := range b {
		if c == '\n' || c == '\r' {
			b[i] = ' '
		}
	}
	return string(b)
}
