package reviewers

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

// KeyEntry binds one key to one reviewer. Hash is the SHA-256 of the key's
// secret.
type KeyEntry struct {
	ReviewerID string
	KeyID      string
	Hash       [authn.HashLen]byte
}

type keyRecord struct {
	reviewerID string
	hash       [authn.HashLen]byte
}

// Authenticator verifies reviewer tokens. It is immutable after New and safe
// for concurrent use. The zero value and a nil *Authenticator authenticate no
// one.
type Authenticator struct {
	keys map[string]keyRecord
}

// New builds an Authenticator. It rejects an invalid reviewer or key ID, a key
// ID used twice, and a hash used twice.
func New(entries []KeyEntry) (*Authenticator, error) {
	keys := make(map[string]keyRecord, len(entries))
	seenHash := make(map[[authn.HashLen]byte]struct{}, len(entries))
	for _, e := range entries {
		if !ValidReviewerID(e.ReviewerID) {
			return nil, errors.New("reviewers: invalid reviewer ID")
		}
		if !authn.ValidKeyID(e.KeyID) {
			return nil, errors.New("reviewers: invalid key ID")
		}
		if _, dup := keys[e.KeyID]; dup {
			return nil, fmt.Errorf("reviewers: key ID %s is used twice", e.KeyID)
		}
		if _, dup := seenHash[e.Hash]; dup {
			return nil, errors.New("reviewers: two keys share one secret hash")
		}
		seenHash[e.Hash] = struct{}{}
		keys[e.KeyID] = keyRecord{reviewerID: e.ReviewerID, hash: e.Hash}
	}
	return &Authenticator{keys: keys}, nil
}

// Len returns the number of configured reviewer keys.
func (a *Authenticator) Len() int {
	if a == nil {
		return 0
	}
	return len(a.keys)
}

var decoyHash = [authn.HashLen]byte{0xde, 0xc0, 0x1d}

// Authenticate verifies a reviewer token. Every failure returns the zero
// Principal and ErrUnauthenticated. An agent token has the wrong prefix and is
// never accepted.
func (a *Authenticator) Authenticate(token string) (Principal, error) {
	keyID, secret, ok := splitToken(token)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	sum := authn.HashSecret(secret)

	var rec keyRecord
	found := false
	if a != nil {
		rec, found = a.keys[keyID]
	}
	want := rec.hash
	if !found {
		want = decoyHash
	}
	match := subtle.ConstantTimeCompare(sum[:], want[:]) == 1
	if !found || !match {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{reviewerID: rec.reviewerID}, nil
}
