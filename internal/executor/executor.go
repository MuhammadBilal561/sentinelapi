// Package executor defines what it means to execute one tool call and how
// executor IDs map to implementations.
//
// # What an executor is
//
// An Executor performs the operation behind one registered tool. It runs after
// a request has been authenticated, authorized and schema-validated. It never
// sees HTTP, credentials, raw request bytes or an identity merely asserted by
// the caller. Instead it receives an Input whose AgentID and RequestID were
// established by the server, whose ToolName is the registered tool, and whose
// Arguments have already passed the tool's JSON Schema.
//
// # Trust boundaries
//
// AgentID and RequestID are trusted server-generated metadata, and ToolName is
// the registered tool resolved from trusted server-side registry metadata.
// Arguments are caller-controlled values that have passed schema validation;
// they are not trusted identities. In particular, values such as tenant_id or
// account_id inside Arguments do not establish authorization identity.
// Executors must treat Arguments and every nested map, slice and scalar as
// read-only. The governance dispatch boundary snapshots the caller's argument
// tree before policy, approval and execution, so an executor never receives
// the caller-owned map.
//
// # Selection is server-side
//
// A tool's executor ID (for example "mock.orders") is trusted, operator-owned
// metadata in the tool registry. The Registry in this package maps those exact
// IDs to implementations. An HTTP caller cannot select or name an executor: it
// sends only a tool name, and the server resolves that tool's executor ID from
// its own registry metadata. Unknown IDs fail closed with ErrUnknownExecutor.
//
// # Mocks only
//
// The shipped executor registry contains only harmless mocks. They return
// deterministic, synthetic results and perform no network, filesystem, process
// or database operation. The HTTP execute endpoint dispatches through this
// registry, so dispatch is real while every shipped implementation remains a
// mock. Real integrations arrive in a later milestone.
package executor

import "context"

// Executor performs the operation associated with one registered tool.
//
// ctx must be non-nil. Execute must honour it: when it is cancelled or its
// deadline passes, Execute should return promptly with ctx.Err(); a nil
// context should be rejected as ErrInvalidInput rather than causing a panic.
// Execute must treat in.Arguments and every nested value as read-only and must
// preserve json.Number values exactly (never convert them to float64). It must
// return ErrInvalidInput for input it cannot accept and wrap ErrInternal for
// unexpected failures. Implementations must be safe for concurrent calls.
type Executor interface {
	Execute(ctx context.Context, in Input) (Result, error)
}

// Input combines trusted server metadata with caller-controlled arguments that
// passed schema validation. AgentID, RequestID and ToolName are established by
// the server; Arguments never establish identity or authorization.
type Input struct {
	// AgentID is the authenticated agent's identifier. It is trusted server
	// metadata taken from the verified credential, never from request JSON.
	AgentID string
	// RequestID is the server-generated ID of the request being executed.
	RequestID string
	// ToolName is the registered tool whose executor is called. It is resolved
	// from trusted server-side registry metadata, never selected by the caller.
	ToolName string
	// Arguments are caller-controlled data that satisfied the tool's JSON
	// Schema. They use the strict parser's types, including json.Number for
	// numbers, but they are not trusted identity: tenant_id, account_id and
	// similar values do not establish authorization identity. Executors must
	// treat this map and every nested map, slice and scalar as read-only. It is
	// the governance-owned snapshot, not the caller's original map.
	Arguments map[string]any
	// IdempotencyKey is the validated caller-supplied key from an execute
	// request. It is empty when no key applies and never establishes identity.
	IdempotencyKey string
}

// Result is the successful outcome of an execution.
type Result struct {
	// Output is the executor-defined, JSON-compatible payload. It may be nil.
	// Values use the same types the strict parser produces: map[string]any,
	// []any, string, json.Number, bool and nil. Numbers must stay json.Number
	// so exact values survive.
	Output map[string]any
}
