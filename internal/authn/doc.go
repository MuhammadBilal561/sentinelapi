// Package authn authenticates agents.
//
// An agent presents a bearer token. The Authenticator checks it against the
// SHA-256 hashes of the agents' secrets and, on success, returns a Principal:
// the server-side identity of the caller. This package knows nothing about
// tools or permissions (see internal/authz) and nothing about HTTP routing.
//
// # Token format
//
//	sapi_<key_id>.<secret>
//
// key_id is a public identifier of one key, 8 to 32 characters from a-z and
// 0-9. secret is 43 characters of base64url (A-Z a-z 0-9 - _), the encoding of
// 32 random bytes. A generated token is at most 81 characters.
//
// # Storage
//
// Only "sha256:" followed by 64 lowercase hex digits, the SHA-256 of the
// secret text, is ever stored. The secret is a random 256-bit value, so a
// fast hash is sufficient: there is no low-entropy input to guess, which is
// what slow password hashes exist for. The token itself is shown once when it
// is generated and is never written anywhere by this package.
//
// # Errors
//
// Every authentication failure is the same error, ErrUnauthenticated. The
// package never reports whether a key ID exists, whether the secret was wrong
// or whether the credential was malformed.
package authn
