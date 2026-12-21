package approval

import "errors"

// Sentinel errors classify approval failures. Test them with errors.Is. Error
// text is fixed and never contains argument values, review text, credentials or
// other request content.
var (
	// ErrUnavailable means the Manager is nil or was not constructed by New.
	ErrUnavailable = errors.New("approval: manager unavailable")

	// ErrInvalidConfig means a Config field is outside its allowed range or a
	// required dependency is missing.
	ErrInvalidConfig = errors.New("approval: invalid configuration")

	// ErrNotRequired means the supplied policy decision is not
	// REQUIRE_APPROVAL.
	ErrNotRequired = errors.New("approval: policy decision does not require approval")

	// ErrInvalidPrincipal means the authenticated principal is zero or its
	// agent ID is invalid.
	ErrInvalidPrincipal = errors.New("approval: invalid principal")

	// ErrInvalidTool means the trusted tool metadata is missing or malformed.
	ErrInvalidTool = errors.New("approval: invalid tool")

	// ErrInvalidArguments means the arguments are nil or cannot be represented
	// by the canonical encoder.
	ErrInvalidArguments = errors.New("approval: invalid arguments")

	// ErrInvalidBinding means the trusted authorization-binding context is invalid.
	ErrInvalidBinding = errors.New("approval: invalid authorization binding")

	// ErrInvalidScope means a reviewer scope value is malformed.
	ErrInvalidScope = errors.New("approval: invalid reviewer scope")

	// ErrInvalidListOptions means a listing filter, cursor or limit is invalid.
	ErrInvalidListOptions = errors.New("approval: invalid listing options")

	// ErrReviewDataTooLarge means the configured review fields exceed the
	// bounded snapshot size.
	ErrReviewDataTooLarge = errors.New("approval: review data too large")

	// ErrInvalidTTL means the requested lifetime is negative or exceeds MaxTTL.
	ErrInvalidTTL = errors.New("approval: invalid time to live")

	// ErrInvalidReviewer means the reviewer identity is zero or malformed.
	ErrInvalidReviewer = errors.New("approval: invalid reviewer")

	// ErrCapacity means the manager has reached its configured capacity.
	ErrCapacity = errors.New("approval: capacity reached")

	// ErrNotFound means no approval has the supplied ID.
	ErrNotFound = errors.New("approval: not found")

	// ErrExpired means the approval deadline has passed.
	ErrExpired = errors.New("approval: expired")

	// ErrNotExpired means expiration was attempted before the deadline.
	ErrNotExpired = errors.New("approval: not yet expired")

	// ErrNotApproved means a pending approval was offered for consumption.
	ErrNotApproved = errors.New("approval: not approved")

	// ErrNotPending means an approval is no longer pending.
	ErrNotPending = errors.New("approval: not pending")

	// ErrRejected means the approval was rejected.
	ErrRejected = errors.New("approval: rejected")

	// ErrConsumed means the approval was already consumed.
	ErrConsumed = errors.New("approval: already consumed")

	// ErrFingerprintMismatch means the action offered for consumption does not
	// match the authenticated agent, trusted tool metadata or exact arguments
	// bound at creation.
	ErrFingerprintMismatch = errors.New("approval: action fingerprint mismatch")

	// ErrAudit means the audit ledger refused or failed the required append.
	ErrAudit = errors.New("approval: audit append failed")

	// ErrClock means the trusted clock returned the zero time.
	ErrClock = errors.New("approval: clock returned an invalid time")

	// ErrIDGeneration means a random approval ID could not be generated.
	ErrIDGeneration = errors.New("approval: cannot generate approval ID")
)
