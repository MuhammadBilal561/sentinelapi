// Package reviewers implements the reviewer security principal, its
// credentials, configuration and scoped authorization.
//
// Reviewer tokens use the distinct form srev_<key_id>.<secret>. Only the
// SHA-256 hash of the secret is stored. An Authenticator returns a typed
// Principal that no other package can construct from a string.
//
// A reviewer's Scope contains explicit agent IDs and tool names. Both must
// match an approval for the reviewer to inspect or decide it. Reviewer
// authorization is independent from agent tool authorization.
package reviewers
