package api

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/MuhammadBilal561/sentinelapi/internal/governance"
)

type evaluationBody struct {
	RequestID  string `json:"request_id"`
	Decision   string `json:"decision"`
	ReasonCode string `json:"reason_code"`
}

type approvalBody struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	ExpiresAt string `json:"expires_at"`
}

type executionBody struct {
	Status string         `json:"status"`
	Output map[string]any `json:"output,omitempty"`
}

type executionResponseBody struct {
	RequestID  string         `json:"request_id"`
	Decision   string         `json:"decision"`
	ReasonCode string         `json:"reason_code"`
	Approval   *approvalBody  `json:"approval,omitempty"`
	Execution  *executionBody `json:"execution,omitempty"`
}

func writeEvaluation(w http.ResponseWriter, r *http.Request, evaluation governance.Evaluation) {
	writeJSON(w, http.StatusOK, evaluationBody{
		RequestID:  RequestIDFromContext(r.Context()),
		Decision:   string(evaluation.Decision),
		ReasonCode: evaluation.Reason,
	})
}

func writeExecution(w http.ResponseWriter, r *http.Request, result governance.ExecuteResult) {
	body := executionResponseBody{
		RequestID:  RequestIDFromContext(r.Context()),
		Decision:   string(result.Decision),
		ReasonCode: result.Reason,
	}
	if result.Approval != nil {
		body.Approval = &approvalBody{
			ID:        result.Approval.ID,
			Status:    result.Approval.Status,
			ExpiresAt: result.Approval.ExpiresAt.UTC().Format(time.RFC3339Nano),
		}
	}
	if !result.Executed {
		writeJSON(w, http.StatusAccepted, body)
		return
	}
	body.Execution = &executionBody{Status: "SUCCEEDED", Output: result.Output}
	writeJSON(w, http.StatusOK, body)
}

func writeGovernanceError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	code, status := codeForGovernanceError(err)
	if status >= 500 {
		logger.Error("tool-call governance failed",
			"request_id", RequestIDFromContext(r.Context()), "code", code)
	}
	writeCode(w, r, code)
}

func codeForGovernanceError(err error) (string, int) {
	code, ok := governance.CodeOf(err)
	if !ok {
		return CodeInternalError, http.StatusInternalServerError
	}
	if _, ok := errorSpecFor(string(code)); !ok {
		return CodeInternalError, http.StatusInternalServerError
	}
	return string(code), code.HTTPStatus()
}
