package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
)

func fixedRandom() *bytes.Reader {
	b := make([]byte, 256)
	for i := range b {
		b[i] = byte(i*13 + 5)
	}
	return bytes.NewReader(b)
}

var (
	tokenRe         = regexp.MustCompile(`sapi_[a-z0-9]+\.[A-Za-z0-9_-]+`)
	reviewerTokenRe = regexp.MustCompile(`srev_[a-z0-9]+\.[A-Za-z0-9_-]+`)
	entryRe         = regexp.MustCompile(`\{ "key_id": "([a-z0-9]+)", "hash": "(sha256:[0-9a-f]{64})" \}`)
)

func TestNewKeyPrintsTokenOnceAndAMatchingHashEntry(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"new-key", "-agent", "support_bot"}, fixedRandom(), &out, &errOut); code != exitOK {
		t.Fatalf("exit %d; stderr %q", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Errorf("unexpected stderr: %q", errOut.String())
	}
	tokens := tokenRe.FindAllString(out.String(), -1)
	if len(tokens) != 1 {
		t.Fatalf("the token must appear exactly once, found %d times in:\n%s", len(tokens), out.String())
	}
	m := entryRe.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no key entry in output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), `agent "support_bot"`) {
		t.Error("output does not name the agent")
	}

	// The printed hash entry must be the one that verifies the printed token.
	hash, ok := authn.ParseHash(m[2])
	if !ok {
		t.Fatal("printed hash does not parse")
	}
	a, err := authn.New([]authn.KeyEntry{{AgentID: "support_bot", KeyID: m[1], Hash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := a.Authenticate(tokens[0]); err != nil || p.AgentID() != "support_bot" {
		t.Fatalf("the printed token does not match the printed entry: %v", err)
	}
	// The entry holds no secret: the token's secret part is not in it.
	secret := strings.Split(tokens[0], ".")[1]
	if strings.Contains(m[0], secret) {
		t.Error("the hash entry contains the secret")
	}
}

func TestNewReviewerKeyPrintsTokenOnceAndAMatchingHashEntry(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"new-reviewer-key", "-reviewer", "reviewer_one"}, fixedRandom(), &out, &errOut); code != exitOK {
		t.Fatalf("exit %d; stderr %q", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Errorf("unexpected stderr: %q", errOut.String())
	}
	tokens := reviewerTokenRe.FindAllString(out.String(), -1)
	if len(tokens) != 1 {
		t.Fatalf("the reviewer token must appear exactly once, found %d times in:\n%s", len(tokens), out.String())
	}
	if tokenRe.MatchString(out.String()) {
		t.Fatal("reviewer output contains an agent-shaped token")
	}
	m := entryRe.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no key entry in output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), `reviewer "reviewer_one"`) {
		t.Error("output does not name the reviewer")
	}
	secret := strings.Split(tokens[0], ".")[1]
	if strings.Contains(m[0], secret) {
		t.Error("the reviewer hash entry contains the secret")
	}
	hash, ok := authn.ParseHash(m[2])
	if !ok {
		t.Fatal("printed hash does not parse")
	}
	a, err := reviewers.New([]reviewers.KeyEntry{{ReviewerID: "reviewer_one", KeyID: m[1], Hash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := a.Authenticate(tokens[0]); err != nil || p.ReviewerID() != "reviewer_one" {
		t.Fatalf("the printed reviewer token does not match the printed entry: %v", err)
	}
}

func TestNewReviewerKeyRejectsInvalidReviewerID(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"new-reviewer-key", "-reviewer", "Bad Reviewer"}, fixedRandom(), &out, &errOut); code != exitUsage {
		t.Fatalf("exit %d, want %d", code, exitUsage)
	}
	if out.Len() != 0 {
		t.Errorf("printed to stdout: %q", out.String())
	}
}
func TestNewKeyWithoutAgentFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"new-key"}, fixedRandom(), &out, &errOut); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "an agent") {
		t.Errorf("output: %s", out.String())
	}
}

func TestRealRandomnessGivesDifferentKeys(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		var out, errOut bytes.Buffer
		if code := run([]string{"new-key"}, rand.Reader, &out, &errOut); code != exitOK {
			t.Fatalf("exit %d", code)
		}
		tok := tokenRe.FindString(out.String())
		if tok == "" || seen[tok] {
			t.Fatalf("missing or repeated token %q", tok)
		}
		seen[tok] = true
	}
}

func TestTheTokenNeverGoesToStderrOrAnywhereElse(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{"new-key", "-agent", "support_bot"}, fixedRandom(), &out, &errOut)
	tok := tokenRe.FindString(out.String())
	if tok == "" || strings.Contains(errOut.String(), tok) {
		t.Fatal("the token must be on stdout only")
	}
}

func TestFailuresPrintNoCredential(t *testing.T) {
	for name, random := range map[string]func() *bytes.Reader{
		"empty random": func() *bytes.Reader { return bytes.NewReader(nil) },
		"truncated":    func() *bytes.Reader { return bytes.NewReader(make([]byte, 20)) },
	} {
		var out, errOut bytes.Buffer
		if code := run([]string{"new-key"}, random(), &out, &errOut); code != exitFailure {
			t.Errorf("%s: exit %d, want %d", name, code, exitFailure)
		}
		if out.Len() != 0 {
			t.Errorf("%s: stdout is not empty: %q", name, out.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"new-key"}, iotest.ErrReader(errors.New("boom")), &out, &errOut); code != exitFailure || out.Len() != 0 {
		t.Errorf("reader error: exit %d, stdout %q", code, out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"new-reviewer-key"}, bytes.NewReader(nil), &out, &errOut); code != exitFailure || out.Len() != 0 {
		t.Errorf("reviewer reader error: exit %d, stdout %q", code, out.String())
	}
}

func TestUsageErrors(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":       nil,
		"unknown command":  {"rotate"},
		"extra argument":   {"new-key", "extra"},
		"unknown flag":     {"new-key", "-bogus"},
		"invalid agent id": {"new-key", "-agent", "Not Valid"},
		"agent too short":  {"new-key", "-agent", "ab"},
	} {
		var out, errOut bytes.Buffer
		if code := run(args, fixedRandom(), &out, &errOut); code != exitUsage {
			t.Errorf("%s: exit %d, want %d", name, code, exitUsage)
		}
		if out.Len() != 0 {
			t.Errorf("%s: printed to stdout: %q", name, out.String())
		}
	}
}

func TestHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"help"}, fixedRandom(), &out, &errOut); code != exitOK || !strings.Contains(out.String(), "usage:") {
		t.Fatalf("exit %d, out %q", code, out.String())
	}
	if tokenRe.MatchString(out.String()) {
		t.Error("help printed a token")
	}
}

func TestUnknownCommandIsNotEchoedUnbounded(t *testing.T) {
	var out, errOut bytes.Buffer
	run([]string{strings.Repeat("x", 10000)}, fixedRandom(), &out, &errOut)
	if errOut.Len() > 600 {
		t.Errorf("stderr is %d bytes", errOut.Len())
	}
}

// sentinelctl must stay an operator tool: no HTTP server or executor. The
// ownership package is allowed for credential validation and administration.
func TestSentinelctlImportsStayNarrow(t *testing.T) {
	allowed := map[string]bool{
		"context": true, "crypto/rand": true, "errors": true, "flag": true, "fmt": true,
		"io": true, "os": true, "strings": true, "time": true,
		"github.com/MuhammadBilal561/sentinelapi/internal/authn":     true,
		"github.com/MuhammadBilal561/sentinelapi/internal/ownership": true,
		"github.com/MuhammadBilal561/sentinelapi/internal/reviewers": true,
	}
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatal("cannot list files")
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !allowed[path] {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}
