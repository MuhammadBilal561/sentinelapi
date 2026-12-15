package governance

import (
	"errors"
	"fmt"
	"net/http"
)

var (
	ErrInvalidConfig   = errors.New("governance: invalid configuration")
	ErrUnknownExecutor = errors.New("governance: registered tool has no executor")
	ErrInvalidRequest  = errors.New("governance: invalid request")
)

type ErrorCode string

var errorStatuses = map[ErrorCode]int{
	CodePolicyDenied:            http.StatusForbidden,
	CodeApprovalNotFound:        http.StatusNotFound,
	CodeApprovalNotReady:        http.StatusConflict,
	CodeApprovalRejected:        http.StatusForbidden,
	CodeApprovalExpired:         http.StatusConflict,
	CodeApprovalConsumed:        http.StatusConflict,
	CodeApprovalMismatch:        http.StatusForbidden,
	CodeApprovalNotRequired:     http.StatusConflict,
	CodeApprovalCapacity:        http.StatusServiceUnavailable,
	CodeReviewDataTooLarge:      http.StatusRequestEntityTooLarge,
	CodeAuditUnavailable:        http.StatusServiceUnavailable,
	CodeExecutorUnavailable:     http.StatusServiceUnavailable,
	CodeOwnershipDenied:         http.StatusForbidden,
	CodeOwnershipUnavailable:    http.StatusServiceUnavailable,
	CodeExecutionFailed:         http.StatusInternalServerError,
	CodeExecutionOutcomeUnknown: http.StatusInternalServerError,
	CodeUnavailable:             http.StatusServiceUnavailable,
	CodeInternal:                http.StatusInternalServerError,
}

func (c ErrorCode) HTTPStatus() int {
	if status, ok := errorStatuses[c]; ok {
		return status
	}
	return http.StatusInternalServerError
}

const (
	CodePolicyDenied            ErrorCode = "POLICY_DENIED"
	CodeApprovalNotFound        ErrorCode = "APPROVAL_NOT_FOUND"
	CodeApprovalNotReady        ErrorCode = "APPROVAL_NOT_READY"
	CodeApprovalRejected        ErrorCode = "APPROVAL_REJECTED"
	CodeApprovalExpired         ErrorCode = "APPROVAL_EXPIRED"
	CodeApprovalConsumed        ErrorCode = "APPROVAL_CONSUMED"
	CodeApprovalMismatch        ErrorCode = "APPROVAL_MISMATCH"
	CodeApprovalNotRequired     ErrorCode = "APPROVAL_NOT_REQUIRED"
	CodeApprovalCapacity        ErrorCode = "APPROVAL_CAPACITY_REACHED"
	CodeReviewDataTooLarge      ErrorCode = "REVIEW_DATA_TOO_LARGE"
	CodeAuditUnavailable        ErrorCode = "AUDIT_UNAVAILABLE"
	CodeExecutorUnavailable     ErrorCode = "EXECUTOR_UNAVAILABLE"
	CodeOwnershipDenied         ErrorCode = "OWNERSHIP_DENIED"
	CodeOwnershipUnavailable    ErrorCode = "OWNERSHIP_UNAVAILABLE"
	CodeExecutionFailed         ErrorCode = "EXECUTION_FAILED"
	CodeExecutionOutcomeUnknown ErrorCode = "EXECUTION_OUTCOME_UNKNOWN"
	CodeUnavailable             ErrorCode = "SERVICE_UNAVAILABLE"
	CodeInternal                ErrorCode = "INTERNAL_ERROR"
)

type Error struct {
	Code ErrorCode
	Err  error
}

func (e *Error) Error() string {
	if e == nil {
		return "governance: <nil>"
	}
	if e.Err != nil {
		return fmt.Sprintf("governance: %s: %v", e.Code, e.Err)
	}
	return "governance: " + string(e.Code)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func CodeOf(err error) (ErrorCode, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Code, true
	}
	return "", false
}

func failure(code ErrorCode, err error) *Error {
	return &Error{Code: code, Err: err}
}
