package authn

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// Token layout constants.
const (
	// TokenPrefix starts every token. It makes a leaked token recognisable to
	// secret scanners.
	TokenPrefix = "sapi_"

	MinKeyIDLen = 8
	MaxKeyIDLen = 32

	// SecretLen is the length of the secret part: 32 random bytes in unpadded
	// base64url.
	SecretLen = 43

	// MaxTokenLen is the longest string treated as a token. Anything longer is
	// refused before it is hashed or compared.
	MaxTokenLen = len(TokenPrefix) + MaxKeyIDLen + 1 + SecretLen

	// HashLen is the size of a stored secret hash.
	HashLen = sha256.Size

	// hashPrefix starts the text form of a stored hash.
	hashPrefix = "sha256:"

	generatedKeyIDBytes = 8 // 16 hex characters
	secretBytes         = 32
)

// ErrUnauthenticated is the only error an authentication attempt returns.
var ErrUnauthenticated = errors.New("authn: unauthenticated")

// ValidKeyID reports whether s is a valid key identifier: 8 to 32 characters
// from a-z and 0-9.
func ValidKeyID(s string) bool {
	if len(s) < MinKeyIDLen || len(s) > MaxKeyIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// validSecret reports whether s has the exact shape of a secret.
func validSecret(s string) bool {
	if len(s) != SecretLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// splitToken splits a token into its key ID and secret. ok is false if the
// token does not have exactly the documented shape.
func splitToken(token string) (keyID, secret string, ok bool) {
	if len(token) > MaxTokenLen || !strings.HasPrefix(token, TokenPrefix) {
		return "", "", false
	}
	rest := token[len(TokenPrefix):]
	dot := strings.IndexByte(rest, '.')
	if dot < 0 {
		return "", "", false
	}
	keyID, secret = rest[:dot], rest[dot+1:]
	if !ValidKeyID(keyID) || !validSecret(secret) {
		return "", "", false
	}
	return keyID, secret, true
}

// HashSecret returns the SHA-256 of the secret text.
func HashSecret(secret string) [HashLen]byte { return sha256.Sum256([]byte(secret)) }

// FormatHash returns the stored text form of h: "sha256:" and 64 lowercase hex
// digits.
func FormatHash(h [HashLen]byte) string { return hashPrefix + hex.EncodeToString(h[:]) }

// ParseHash parses the text form produced by FormatHash. It accepts nothing
// else: no other algorithm, no uppercase digits, no surrounding space.
func ParseHash(s string) ([HashLen]byte, bool) {
	var h [HashLen]byte
	if len(s) != len(hashPrefix)+2*HashLen || !strings.HasPrefix(s, hashPrefix) {
		return h, false
	}
	digits := s[len(hashPrefix):]
	for i := 0; i < len(digits); i++ {
		c := digits[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return h, false
		}
	}
	if _, err := hex.Decode(h[:], []byte(digits)); err != nil {
		return [HashLen]byte{}, false
	}
	return h, true
}

// Key is a freshly generated credential. Token is the only copy of the secret:
// show it to the operator once and store only Hash.
type Key struct {
	ID    string
	Token string
	Hash  [HashLen]byte
}

// GenerateKey creates a new random key from random, which must be a
// cryptographically secure source such as crypto/rand.Reader. A short read or
// an error from random is returned as an error and never papered over.
func GenerateKey(random io.Reader) (Key, error) {
	var idRaw [generatedKeyIDBytes]byte
	var secretRaw [secretBytes]byte
	if _, err := io.ReadFull(random, idRaw[:]); err != nil {
		return Key{}, errors.New("authn: cannot read random bytes")
	}
	if _, err := io.ReadFull(random, secretRaw[:]); err != nil {
		return Key{}, errors.New("authn: cannot read random bytes")
	}
	id := hex.EncodeToString(idRaw[:])
	secret := base64.RawURLEncoding.EncodeToString(secretRaw[:])
	return Key{
		ID:    id,
		Token: TokenPrefix + id + "." + secret,
		Hash:  HashSecret(secret),
	}, nil
}
