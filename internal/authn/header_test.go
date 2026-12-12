package authn

import (
	"strings"
	"testing"
)

func TestBearerToken(t *testing.T) {
	k := mustKey(t, 1)
	long := strings.Repeat("a", MaxTokenLen)
	for name, tc := range map[string]struct {
		values []string
		want   string
		ok     bool
	}{
		"plain":                 {[]string{"Bearer " + k.Token}, k.Token, true},
		"lowercase scheme":      {[]string{"bearer " + k.Token}, k.Token, true},
		"uppercase scheme":      {[]string{"BEARER " + k.Token}, k.Token, true},
		"max length":            {[]string{"Bearer " + long}, long, true},
		"no header":             {nil, "", false},
		"empty list":            {[]string{}, "", false},
		"two headers":           {[]string{"Bearer " + k.Token, "Bearer " + k.Token}, "", false},
		"two headers, one junk": {[]string{"Bearer " + k.Token, "x"}, "", false},
		"empty value":           {[]string{""}, "", false},
		"scheme only":           {[]string{"Bearer"}, "", false},
		"scheme and space":      {[]string{"Bearer "}, "", false},
		"basic":                 {[]string{"Basic " + k.Token}, "", false},
		"token scheme":          {[]string{"Token " + k.Token}, "", false},
		"no scheme":             {[]string{k.Token}, "", false},
		"two spaces":            {[]string{"Bearer  " + k.Token}, "", false},
		"tab":                   {[]string{"Bearer\t" + k.Token}, "", false},
		"leading space":         {[]string{" Bearer " + k.Token}, "", false},
		"trailing space":        {[]string{"Bearer " + k.Token + " "}, "", false},
		"trailing newline":      {[]string{"Bearer " + k.Token + "\n"}, "", false},
		"embedded CR LF":        {[]string{"Bearer " + k.Token + "\r\nX: y"}, "", false},
		"NUL":                   {[]string{"Bearer a\x00b"}, "", false},
		"non-ASCII":             {[]string{"Bearer tökën"}, "", false},
		"comma list":            {[]string{"Bearer a, Bearer b"}, "", false},
		"quoted":                {[]string{`Bearer "abc"`}, "", false},
		"equals padding":        {[]string{"Bearer abc="}, "", false},
		"too long":              {[]string{"Bearer " + long + "a"}, "", false},
		"huge":                  {[]string{"Bearer " + strings.Repeat("a", 1<<20)}, "", false},
		"Bearerx prefix":        {[]string{"Bearerx " + k.Token}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := BearerToken(tc.values)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("BearerToken = %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func FuzzBearerAndAuthenticate(f *testing.F) {
	k, err := GenerateKey(seeded(1))
	if err != nil {
		f.Fatal(err)
	}
	a, err := New([]KeyEntry{entry("agent_one", k)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add("Bearer " + k.Token)
	f.Add("bearer sapi_x.y")
	f.Add("")
	f.Add("Bearer \x00")
	f.Fuzz(func(t *testing.T, header string) {
		tok, ok := BearerToken([]string{header})
		if !ok {
			if tok != "" {
				t.Fatal("a refusal came with a token")
			}
			return
		}
		if len(tok) == 0 || len(tok) > MaxTokenLen || strings.ContainsAny(tok, " \t\r\n\x00") {
			t.Fatalf("accepted an unsafe token %q", tok)
		}
		p, err := a.Authenticate(tok)
		if err != nil {
			if err != ErrUnauthenticated || !p.IsZero() {
				t.Fatalf("a failure must be ErrUnauthenticated and the zero Principal")
			}
			return
		}
		// Only the one real token may authenticate.
		if tok != k.Token || p.AgentID() != "agent_one" {
			t.Fatalf("unexpected success for %q as %q", tok, p.AgentID())
		}
	})
}
