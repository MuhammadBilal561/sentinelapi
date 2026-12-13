package reviewers

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

const (
	// TokenPrefix is deliberately different from the agent prefix sapi_.
	TokenPrefix = "srev_"

	MaxTokenLen = len(TokenPrefix) + authn.MaxKeyIDLen + 1 + authn.SecretLen

	generatedKeyIDBytes = 8
	secretBytes         = 32
)

// Key is a freshly generated reviewer credential. Token is the only copy of
// the secret; Hash is what belongs in reviewers.json.
type Key struct {
	ID    string
	Token string
	Hash  [authn.HashLen]byte
}

// GenerateKey creates a reviewer credential from random, which must be a
// cryptographically secure source.
func GenerateKey(random io.Reader) (Key, error) {
	var idRaw [generatedKeyIDBytes]byte
	var secretRaw [secretBytes]byte
	if _, err := io.ReadFull(random, idRaw[:]); err != nil {
		return Key{}, errors.New("reviewers: cannot read random bytes")
	}
	if _, err := io.ReadFull(random, secretRaw[:]); err != nil {
		return Key{}, errors.New("reviewers: cannot read random bytes")
	}
	id := hex.EncodeToString(idRaw[:])
	secret := base64.RawURLEncoding.EncodeToString(secretRaw[:])
	return Key{
		ID:    id,
		Token: TokenPrefix + id + "." + secret,
		Hash:  authn.HashSecret(secret),
	}, nil
}

func validSecret(s string) bool {
	if len(s) != authn.SecretLen {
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
	if !authn.ValidKeyID(keyID) || !validSecret(secret) {
		return "", "", false
	}
	return keyID, secret, true
}
