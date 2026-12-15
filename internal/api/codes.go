package api

import "net/http"

// Stable API error codes. Codes are append-only: removing or renaming one is a
// breaking change for clients, and a golden test (codes_test.go) fails if it
// happens. Adding a code requires updating testdata/error_codes.golden.
const (
	CodeInternalError        = "INTERNAL_ERROR"
	CodeInvalidJSON          = "INVALID_JSON"
	CodeInvalidUTF8          = "INVALID_UTF8"
	CodeDuplicateJSONKey     = "DUPLICATE_JSON_KEY"
	CodeJSONTooDeep          = "JSON_TOO_DEEP"
	CodeJSONLimitExceeded    = "JSON_LIMIT_EXCEEDED"
	CodeRequestTooLarge      = "REQUEST_TOO_LARGE"
	CodeUnsupportedMediaType = "UNSUPPORTED_MEDIA_TYPE"
	CodeInvalidRequest       = "INVALID_REQUEST"
	CodeUnauthenticated      = "UNAUTHENTICATED"
	CodePermissionDenied     = "PERMISSION_DENIED"
	CodeToolUnknown          = "TOOL_UNKNOWN"
	CodeArgsSchemaInvalid    = "ARGS_SCHEMA_INVALID"
	CodeMethodNotAllowed     = "METHOD_NOT_ALLOWED"
	CodeNotFound             = "NOT_FOUND"
	CodeNotImplemented       = "NOT_IMPLEMENTED"
	CodePolicyDenied         = "POLICY_DENIED"
	CodeApprovalNotFound     = "APPROVAL_NOT_FOUND"
	CodeApprovalNotReady     = "APPROVAL_NOT_READY"
	CodeApprovalRejected     = "APPROVAL_REJECTED"
	CodeApprovalExpired      = "APPROVAL_EXPIRED"
	CodeApprovalConsumed     = "APPROVAL_CONSUMED"
	CodeApprovalMismatch     = "APPROVAL_MISMATCH"
	CodeApprovalNotRequired  = "APPROVAL_NOT_REQUIRED"
	CodeApprovalCapacity     = "APPROVAL_CAPACITY_REACHED"
	CodeReviewDataTooLarge   = "REVIEW_DATA_TOO_LARGE"
	CodeAuditUnavailable     = "AUDIT_UNAVAILABLE"
	CodeExecutorUnavailable  = "EXECUTOR_UNAVAILABLE"
	CodeOwnershipDenied      = "OWNERSHIP_DENIED"
	CodeOwnershipUnavailable = "OWNERSHIP_UNAVAILABLE"
	CodeExecutionFailed      = "EXECUTION_FAILED"
	CodeOutcomeUnknown       = "EXECUTION_OUTCOME_UNKNOWN"
	CodeServiceUnavailable   = "SERVICE_UNAVAILABLE"
)

// errorSpec binds a code to its HTTP status and its fixed, client-safe
// message. Messages never contain request content or parser internals.
type errorSpec struct {
	Code    string
	Status  int
	Message string
}

// errorSpecs is the single source of truth for error responses.
//
// Mapping of input problems:
//   - 400 INVALID_JSON: syntax errors, empty body, trailing data.
//   - 400 INVALID_UTF8: invalid UTF-8 or invalid \u surrogate escapes.
//   - 400 DUPLICATE_JSON_KEY: an object repeats a key at any depth.
//   - 400 JSON_TOO_DEEP: nesting beyond the depth limit.
//   - 400 JSON_LIMIT_EXCEEDED: a string or array beyond its length limit.
//   - 413 REQUEST_TOO_LARGE: body beyond the byte limit.
//   - 415 UNSUPPORTED_MEDIA_TYPE: Content-Type is not application/json.
//   - 400 INVALID_REQUEST: valid JSON whose envelope is wrong.
//   - 401 UNAUTHENTICATED: the Authorization header is missing, malformed, or
//     does not hold a valid credential for the route's agent or reviewer
//     namespace. One message for every cause.
//   - 403 PERMISSION_DENIED: the agent is authenticated but has not been
//     granted this tool. It is also the answer for a tool that does not exist,
//     so a caller cannot probe which tools are registered.
//   - 404 TOOL_UNKNOWN: the agent may use the tool name, but it is not
//     registered. Startup validation makes this unreachable over HTTP with a
//     consistent configuration; the check stays as defense in depth.
//   - 400 ARGS_SCHEMA_INVALID: the tool is registered but its arguments do not
//     satisfy the tool's JSON Schema.
//   - 403 POLICY_DENIED: tenant policy denied the call.
//   - 403 OWNERSHIP_DENIED: the resource is missing or does not belong to the
//     policy-authorized tenant. The response does not distinguish the two.
//   - 404, 403 or 409 APPROVAL_*: the supplied approval is missing, does not
//     match, is not ready, expired, consumed or not required.
//   - 413 REVIEW_DATA_TOO_LARGE: the configured review-field snapshot exceeds
//     its bound.
//   - 500 EXECUTION_FAILED or EXECUTION_OUTCOME_UNKNOWN: execution failed, or
//     its result could not be audited.
//   - 503 SERVICE_UNAVAILABLE, OWNERSHIP_UNAVAILABLE, AUDIT_UNAVAILABLE,
//     EXECUTOR_UNAVAILABLE or APPROVAL_CAPACITY_REACHED: a required governance
//     dependency or capacity is unavailable.
var errorSpecs = []errorSpec{
	{CodeInternalError, http.StatusInternalServerError, "An internal error occurred."},
	{CodeInvalidJSON, http.StatusBadRequest, "The request body is not valid JSON."},
	{CodeInvalidUTF8, http.StatusBadRequest, "The request body is not valid UTF-8."},
	{CodeDuplicateJSONKey, http.StatusBadRequest, "The request body contains a duplicate object key."},
	{CodeJSONTooDeep, http.StatusBadRequest, "The request body is nested too deeply."},
	{CodeJSONLimitExceeded, http.StatusBadRequest, "The request body exceeds a JSON structure limit."},
	{CodeRequestTooLarge, http.StatusRequestEntityTooLarge, "The request body is too large."},
	{CodeUnsupportedMediaType, http.StatusUnsupportedMediaType, "Content-Type must be application/json."},
	{CodeInvalidRequest, http.StatusBadRequest, "The request is invalid."},
	{CodeUnauthenticated, http.StatusUnauthorized, "Authentication is required or the credentials are not valid."},
	{CodePermissionDenied, http.StatusForbidden, "The agent is not permitted to use this tool."},
	{CodeToolUnknown, http.StatusNotFound, "The requested tool is not registered."},
	{CodeArgsSchemaInvalid, http.StatusBadRequest, "The tool arguments do not satisfy the tool's schema."},
	{CodeMethodNotAllowed, http.StatusMethodNotAllowed, "The method is not allowed for this endpoint."},
	{CodeNotFound, http.StatusNotFound, "The requested resource was not found."},
	{CodeNotImplemented, http.StatusNotImplemented, "This operation is not implemented."},
	{CodePolicyDenied, http.StatusForbidden, "Policy denied this tool call."},
	{CodeApprovalNotFound, http.StatusNotFound, "The approval was not found."},
	{CodeApprovalNotReady, http.StatusConflict, "The approval is not ready for execution."},
	{CodeApprovalRejected, http.StatusForbidden, "The approval was rejected."},
	{CodeApprovalExpired, http.StatusConflict, "The approval has expired."},
	{CodeApprovalConsumed, http.StatusConflict, "The approval has already been consumed."},
	{CodeApprovalMismatch, http.StatusForbidden, "The approval does not match this action."},
	{CodeApprovalNotRequired, http.StatusConflict, "This tool call does not require an approval."},
	{CodeApprovalCapacity, http.StatusServiceUnavailable, "The approval store is at capacity."},
	{CodeReviewDataTooLarge, http.StatusRequestEntityTooLarge, "The reviewer-visible approval data is too large."},
	{CodeAuditUnavailable, http.StatusServiceUnavailable, "The audit ledger is unavailable."},
	{CodeExecutorUnavailable, http.StatusServiceUnavailable, "No executor is available for this tool."},
	{CodeOwnershipDenied, http.StatusForbidden, "The resource is not accessible."},
	{CodeOwnershipUnavailable, http.StatusServiceUnavailable, "Resource ownership verification is unavailable."},
	{CodeExecutionFailed, http.StatusInternalServerError, "The tool execution failed."},
	{CodeOutcomeUnknown, http.StatusInternalServerError, "The tool execution outcome is unknown."},
	{CodeServiceUnavailable, http.StatusServiceUnavailable, "Governed tool execution is unavailable."},
}

func errorSpecFor(code string) (errorSpec, bool) {
	for _, s := range errorSpecs {
		if s.Code == code {
			return s, true
		}
	}
	return errorSpec{}, false
}
