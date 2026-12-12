package authn

import (
	"crypto/subtle"
	"errors"
	"fmt"
)

// KeyEntry binds one key to one agent. Hash is the SHA-256 of the key's
// secret.
type KeyEntry struct {
	AgentID string
	KeyID   string
	Hash    [HashLen]byte
}

type keyRecord struct {
	agentID string
	hash    [HashLen]byte
}

// Authenticator verifies tokens. It is immutable after New and safe for
// concurrent use. The zero value and a nil *Authenticator authenticate no one.
type Authenticator struct {
	keys map[string]keyRecord // key ID -> record
}

// New builds an Authenticator. It rejects an invalid agent or key ID, a key ID
// used twice, and a hash used twice (one secret must never open two identities).
// An empty entry list is allowed and authenticates no one.
func New(entries []KeyEntry) (*Authenticator, error) {
	keys := make(map[string]keyRecord, len(entries))
	seenHash := make(map[[HashLen]byte]struct{}, len(entries))
	for _, e := range entries {
		if !ValidAgentID(e.AgentID) {
			return nil, errors.New("authn: invalid agent ID")
		}
		if !ValidKeyID(e.KeyID) {
			return nil, errors.New("authn: invalid key ID")
		}
		if _, dup := keys[e.KeyID]; dup {
			return nil, fmt.Errorf("authn: key ID %s is used twice", e.KeyID)
		}
		if _, dup := seenHash[e.Hash]; dup {
			return nil, errors.New("authn: two keys share one secret hash")
		}
		seenHash[e.Hash] = struct{}{}
		keys[e.KeyID] = keyRecord{agentID: e.AgentID, hash: e.Hash}
	}
	return &Authenticator{keys: keys}, nil
}

// Len returns the number of keys.
func (a *Authenticator) Len() int {
	if a == nil {
		return 0
	}
	return len(a.keys)
}

// decoyHash is compared against when the key ID is unknown, so that an unknown
// key does the same hashing and comparing work as a known one. It can never
// authenticate anyone, because the key lookup result is checked separately.
var decoyHash = [HashLen]byte{0xde, 0xc0, 0x1d}

// Authenticate verifies a token and returns the agent's Principal. Every
// failure returns the zero Principal and ErrUnauthenticated.
//
// The secret is hashed and compared in constant time for every well-formed
// token, whether or not the key ID exists, and the result of the key lookup is
// combined only afterwards. A malformed token is refused without hashing; the
// shape check does not depend on any stored value.
func (a *Authenticator) Authenticate(token string) (Principal, error) {
	keyID, secret, ok := splitToken(token)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	sum := HashSecret(secret)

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
	return Principal{agentID: rec.agentID}, nil
}
