package executor

import "errors"

// Errors returned by execution and by registry construction. Test them with
// errors.Is. Expected execution failures can be told apart from internal
// faults: ErrInvalidInput is caused by the input, ErrInternal is not, and a
// cancellation is reported as context.Canceled or context.DeadlineExceeded.
var (
	// ErrUnknownExecutor means no implementation is registered for the ID.
	ErrUnknownExecutor = errors.New("executor: unknown executor")

	// ErrInvalidInput means the executor cannot accept the input it was given.
	// Errors returned by executors wrap this sentinel with a fixed description;
	// they never include argument values.
	ErrInvalidInput = errors.New("executor: invalid input")

	// ErrInternal means execution failed for a reason other than its input,
	// such as an implementation fault or an unavailable dependency.
	ErrInternal = errors.New("executor: execution failed")

	// ErrInvalidExecutorID means a registration has an invalid ID. IDs use the
	// same lowercase dot-separated grammar as tool names.
	ErrInvalidExecutorID = errors.New("executor: invalid executor ID")

	// ErrDuplicateExecutor means one ID was registered twice.
	ErrDuplicateExecutor = errors.New("executor: duplicate executor")

	// ErrNilExecutor means a registration has no implementation.
	ErrNilExecutor = errors.New("executor: nil executor")
)
