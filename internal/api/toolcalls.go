package api

import (
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"github.com/MuhammadBilal561/sentinelapi/internal/authz"
	"github.com/MuhammadBilal561/sentinelapi/internal/canonical"
	"github.com/MuhammadBilal561/sentinelapi/internal/governance"
	"github.com/MuhammadBilal561/sentinelapi/internal/registry"
)

// MaxRequestBodyBytes is the largest request body the tool-call endpoints
// read, whitespace included. It equals the parser's default input limit.
const MaxRequestBodyBytes = canonical.DefaultMaxInputBytes

// toolCallHandler returns the handler for one tool-call endpoint.
//
// It establishes the HTTP input boundary and then delegates the governed part
// to the Governor. In order, it requires an authenticated agent (set by
// RequireAgent, which has already run), checks the media type, bounds and reads
// the body, parses it strictly, validates the request envelope, authorizes the
// agent for the named tool, looks the tool up, and validates the arguments
// against the tool's JSON Schema. The Governor then applies policy and, for
// execute, resource ownership, approval, audit and executor dispatch.
//
// Authorization comes before the registry lookup and before argument
// validation on purpose. An agent that may not use a tool is told 403 whether
// or not the tool exists, so it cannot learn which tools are registered, and
// it never sees a schema error for a tool it may not call.
//
// Authorization here is per tool name only. Tenant and resource checks belong
// to the Governor, not this handler.
//
// A nil registry behaves like an empty one, a nil authorizer denies every
// agent, and a nil Governor answers 503: the handler fails closed rather than
// skipping a check.
func toolCallHandler(kind callKind, reg *registry.Registry, authorizer *authz.Authorizer, governor Governor, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 0. An authenticated agent. RequireAgent normally guarantees this; the
		// check makes a route that was wired up without it fail closed.
		principal, ok := PrincipalFromContext(r.Context())
		if !ok {
			writeUnauthenticated(w, r)
			return
		}

		// 1. Media type, before a single body byte is read.
		if !isJSONContentType(r.Header.Values("Content-Type")) {
			writeCode(w, r, CodeUnsupportedMediaType)
			return
		}

		// 2. Refuse a body that declares itself too large without reading it.
		if r.ContentLength > MaxRequestBodyBytes {
			writeCode(w, r, CodeRequestTooLarge)
			return
		}

		// 3. Read at most MaxRequestBodyBytes. MaxBytesReader fails the read
		// as soon as the limit is crossed, which also covers chunked bodies
		// and bodies that lie about their Content-Length.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeCode(w, r, CodeRequestTooLarge)
				return
			}
			writeCode(w, r, CodeInvalidRequest) // the client went away or timed out mid-body
			return
		}

		// 4. Strict parse under the default limits.
		root, err := canonical.ParseWithLimits(body, canonical.DefaultLimits())
		if err != nil {
			writeCode(w, r, codeForParseError(err))
			return
		}

		// 5. Envelope shape.
		env, bad := validateEnvelope(kind, root)
		if bad != nil {
			writeCodeField(w, r, CodeInvalidRequest, bad.Field)
			return
		}

		// 6. The agent must be granted this tool. The name has already passed
		// the envelope's strict ASCII rule. Nothing about the registry has been
		// consulted yet, so a missing tool and a forbidden tool look the same.
		if err := authorizer.Authorize(principal, env.ToolName); err != nil {
			writeCodeField(w, r, CodePermissionDenied, fieldToolName)
			return
		}

		// 7. The tool must be registered. Startup checks every grant against
		// the registry, so an authorized tool is always registered; this stays
		// as defense in depth.
		tool, ok := reg.Tool(env.ToolName)
		if !ok {
			writeCodeField(w, r, CodeToolUnknown, fieldToolName)
			return
		}

		// 8. The arguments must satisfy the tool's JSON Schema. The error is
		// opaque on purpose: nothing about the schema or the argument values
		// goes into the response or the log.
		if err := reg.ValidateArguments(env.ToolName, env.Arguments); err != nil {
			switch {
			case errors.Is(err, registry.ErrInvalidArguments):
				writeCodeField(w, r, CodeArgsSchemaInvalid, fieldArguments)
			case errors.Is(err, registry.ErrUnknownTool):
				writeCodeField(w, r, CodeToolUnknown, fieldToolName)
			default:
				logger.Error("tool argument validation could not be performed",
					"request_id", RequestIDFromContext(r.Context()), "error", err.Error())
				writeCode(w, r, CodeInternalError)
			}
			return
		}

		// 9. Governed processing. The governor receives only the authenticated
		// principal, the registered tool name and schema-validated arguments.
		if governor == nil {
			writeCode(w, r, CodeServiceUnavailable)
			return
		}
		if kind == kindEvaluate {
			evaluation, err := governor.EvaluateContext(r.Context(), governance.EvaluateRequest{
				Principal: principal,
				ToolName:  tool.Name,
				Arguments: env.Arguments,
			})
			if err != nil {
				writeGovernanceError(w, r, logger, err)
				return
			}
			writeEvaluation(w, r, evaluation)
			return
		}
		result, err := governor.Execute(r.Context(), governance.ExecuteRequest{
			Principal:      principal,
			ToolName:       tool.Name,
			Arguments:      env.Arguments,
			RequestID:      RequestIDFromContext(r.Context()),
			IdempotencyKey: env.IdempotencyKey,
			ApprovalID:     env.ApprovalID,
		})
		if err != nil {
			writeGovernanceError(w, r, logger, err)
			return
		}
		writeExecution(w, r, result)
	}
}

// isJSONContentType reports whether the Content-Type header values describe
// application/json. Exactly one header is accepted. The only permitted
// parameter is charset, and only utf-8.
func isJSONContentType(values []string) bool {
	if len(values) != 1 {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(values[0])
	if err != nil || mediaType != "application/json" {
		return false
	}
	for name, value := range params {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return false
		}
	}
	return true
}
