package authn

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

// seeded returns a reader of deterministic bytes, so generated keys are stable
// across runs. Real code uses crypto/rand.
func seeded(seed byte) *bytes.Reader {
	b := make([]byte, 256)
	for i := range b {
		b[i] = seed + byte(i*7)
	}
	return bytes.NewReader(b)
}

func mustKey(t testing.TB, seed byte) Key {
	t.Helper()
	k, err := GenerateKey(seeded(seed))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func entry(agent string, k Key) KeyEntry { return KeyEntry{AgentID: agent, KeyID: k.ID, Hash: k.Hash} }

func mustAuthenticator(t testing.TB, entries ...KeyEntry) *Authenticator {
	t.Helper()
	a, err := New(entries)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestAuthenticateAcceptsAGeneratedKey(t *testing.T) {
	k := mustKey(t, 1)
	a := mustAuthenticator(t, entry("support_bot", k))
	p, err := a.Authenticate(k.Token)
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if p.AgentID() != "support_bot" || p.IsZero() {
		t.Fatalf("principal = %q", p.AgentID())
	}
}

func TestEveryFailureIsTheSameErrorAndTheZeroPrincipal(t *testing.T) {
	good := mustKey(t, 1)
	other := mustKey(t, 2)
	a := mustAuthenticator(t, entry("support_bot", good))

	wrongSecret := TokenPrefix + good.ID + "." + strings.Split(other.Token, ".")[1]
	unknownID := other.Token
	flipped := []byte(good.Token)
	flipped[len(flipped)-1] ^= 1
	for name, tok := range map[string]string{
		"empty":                "",
		"prefix only":          TokenPrefix,
		"no dot":               TokenPrefix + good.ID,
		"wrong secret":         wrongSecret,
		"unknown key id":       unknownID,
		"last char changed":    string(flipped),
		"wrong prefix":         "sapx_" + good.Token[len(TokenPrefix):],
		"uppercase key id":     TokenPrefix + strings.ToUpper(good.ID) + "." + strings.Split(good.Token, ".")[1],
		"short secret":         good.Token[:len(good.Token)-1],
		"long secret":          good.Token + "A",
		"secret with padding":  good.Token[:len(good.Token)-1] + "=",
		"two dots":             good.Token + ".x",
		"key id too short":     TokenPrefix + "abc." + strings.Split(good.Token, ".")[1],
		"whitespace":           " " + good.Token,
		"trailing newline":     good.Token + "\n",
		"NUL":                  good.Token + "\x00",
		"non-ASCII":            good.Token[:len(good.Token)-1] + "é",
		"oversized":            strings.Repeat("a", 100000),
		"the bare secret":      strings.Split(good.Token, ".")[1],
		"the hash, not secret": FormatHash(good.Hash),
	} {
		t.Run(name, func(t *testing.T) {
			p, err := a.Authenticate(tok)
			if !errors.Is(err, ErrUnauthenticated) || err != ErrUnauthenticated {
				t.Fatalf("err = %v, want exactly ErrUnauthenticated", err)
			}
			if !p.IsZero() || p.AgentID() != "" {
				t.Fatalf("a failed attempt returned principal %q", p.AgentID())
			}
		})
	}
}

func TestNilAndEmptyAuthenticatorsAuthenticateNoOne(t *testing.T) {
	k := mustKey(t, 1)
	var nilAuth *Authenticator
	var zero Authenticator
	empty := mustAuthenticator(t)
	for name, a := range map[string]*Authenticator{"nil": nilAuth, "zero": &zero, "empty": empty} {
		if _, err := a.Authenticate(k.Token); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: err = %v", name, err)
		}
		if a.Len() != 0 {
			t.Errorf("%s: Len = %d", name, a.Len())
		}
	}
}

func TestEachAgentKeepsItsOwnIdentity(t *testing.T) {
	k1, k2, k3 := mustKey(t, 1), mustKey(t, 2), mustKey(t, 3)
	a := mustAuthenticator(t, entry("agent_one", k1), entry("agent_two", k2), entry("agent_two", k3))
	for tok, want := range map[string]string{k1.Token: "agent_one", k2.Token: "agent_two", k3.Token: "agent_two"} {
		p, err := a.Authenticate(tok)
		if err != nil || p.AgentID() != want {
			t.Errorf("got %q, %v; want %q", p.AgentID(), err, want)
		}
	}
	if a.Len() != 3 {
		t.Errorf("Len = %d", a.Len())
	}
}

func TestNewRejectsBadEntries(t *testing.T) {
	k1, k2 := mustKey(t, 1), mustKey(t, 2)
	for name, entries := range map[string][]KeyEntry{
		"bad agent id":     {{AgentID: "Bad", KeyID: k1.ID, Hash: k1.Hash}},
		"empty agent id":   {{AgentID: "", KeyID: k1.ID, Hash: k1.Hash}},
		"bad key id":       {{AgentID: "agent_one", KeyID: "x", Hash: k1.Hash}},
		"duplicate key id": {entry("agent_one", k1), {AgentID: "agent_two", KeyID: k1.ID, Hash: k2.Hash}},
		"duplicate hash":   {entry("agent_one", k1), {AgentID: "agent_two", KeyID: k2.ID, Hash: k1.Hash}},
	} {
		if a, err := New(entries); err == nil || a != nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNewCopiesItsInput(t *testing.T) {
	k := mustKey(t, 1)
	entries := []KeyEntry{entry("agent_one", k)}
	a := mustAuthenticator(t, entries...)
	entries[0].AgentID = "agent_two"
	p, err := a.Authenticate(k.Token)
	if err != nil || p.AgentID() != "agent_one" {
		t.Fatalf("a later change to the input changed the identity: %q %v", p.AgentID(), err)
	}
}

func TestAnErrorFromNewNeverContainsHashes(t *testing.T) {
	k := mustKey(t, 1)
	_, err := New([]KeyEntry{entry("agent_one", k), {AgentID: "agent_two", KeyID: "otherid12", Hash: k.Hash}})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), FormatHash(k.Hash)) || strings.Contains(err.Error(), fmt.Sprintf("%x", k.Hash)) {
		t.Errorf("error leaks a hash: %v", err)
	}
}

func TestConcurrentAuthentication(t *testing.T) {
	k1, k2 := mustKey(t, 1), mustKey(t, 2)
	a := mustAuthenticator(t, entry("agent_one", k1))
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if p, err := a.Authenticate(k1.Token); err != nil || p.AgentID() != "agent_one" {
					t.Errorf("valid token failed: %v", err)
					return
				}
				if _, err := a.Authenticate(k2.Token); err == nil {
					t.Error("unknown token accepted")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestGenerateKey(t *testing.T) {
	k := mustKey(t, 9)
	if !strings.HasPrefix(k.Token, TokenPrefix+k.ID+".") || len(k.Token) > MaxTokenLen {
		t.Fatalf("unexpected token shape: %d chars", len(k.Token))
	}
	if !ValidKeyID(k.ID) || len(k.ID) != 16 {
		t.Errorf("key id %q", k.ID)
	}
	if _, secret, ok := splitToken(k.Token); !ok || HashSecret(secret) != k.Hash {
		t.Error("the hash is not the hash of the token's secret")
	}
	if again := mustKey(t, 9); again != k {
		t.Error("same random input should give the same key")
	}
	if other := mustKey(t, 10); other.Token == k.Token || other.ID == k.ID || other.Hash == k.Hash {
		t.Error("different random input gave a repeated value")
	}
}

func TestGenerateKeyFailsClosedOnBadRandomness(t *testing.T) {
	for name, r := range map[string]*bytes.Reader{
		"empty":       bytes.NewReader(nil),
		"short ID":    bytes.NewReader(make([]byte, 4)),
		"short total": bytes.NewReader(make([]byte, generatedKeyIDBytes+secretBytes-1)),
	} {
		if k, err := GenerateKey(r); err == nil || k.Token != "" {
			t.Errorf("%s: no error, token %q", name, k.Token)
		}
	}
	if k, err := GenerateKey(iotest.ErrReader(errors.New("boom"))); err == nil || k.Token != "" {
		t.Errorf("reader error ignored")
	}
}

func TestHashFormatRoundTripAndStrictParsing(t *testing.T) {
	k := mustKey(t, 1)
	text := FormatHash(k.Hash)
	if len(text) != len("sha256:")+64 || strings.ToLower(text) != text {
		t.Fatalf("FormatHash = %q", text)
	}
	if h, ok := ParseHash(text); !ok || h != k.Hash {
		t.Fatal("round trip failed")
	}
	digits := text[len("sha256:"):]
	for name, s := range map[string]string{
		"empty":         "",
		"no prefix":     digits,
		"uppercase":     "sha256:" + strings.ToUpper(digits),
		"other algo":    "sha512:" + digits,
		"short":         text[:len(text)-1],
		"long":          text + "0",
		"non-hex":       "sha256:" + digits[:63] + "g",
		"space":         " " + text,
		"newline":       text + "\n",
		"prefix case":   "SHA256:" + digits,
		"the token":     k.Token,
		"0x prefix":     "sha256:0x" + digits[2:],
		"double prefix": "sha256:sha256:" + digits,
	} {
		if _, ok := ParseHash(s); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidAgentID(t *testing.T) {
	for s, want := range map[string]bool{
		"support_bot": true, "abc": true, "agent7": true, "a_1": true, strings.Repeat("a", 64): true,
		"ab": false, "": false, "Support": false, "1abc": false, "_abc": false, "a-b": false, "a b": false,
		"a.b": false, "agént": false, strings.Repeat("a", 65): false, "abc\n": false, "abc\x00": false,
	} {
		if got := ValidAgentID(s); got != want {
			t.Errorf("ValidAgentID(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestZeroPrincipal(t *testing.T) {
	var p Principal
	if !p.IsZero() || p.AgentID() != "" {
		t.Fatal("the zero Principal must not look authenticated")
	}
}
