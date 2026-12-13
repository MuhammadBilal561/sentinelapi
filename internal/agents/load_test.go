package agents

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/authz"
)

func TestParseBuildsWorkingAuthenticatorAndAuthorizer(t *testing.T) {
	k1, k2, k3 := genKey(t, 1), genKey(t, 2), genKey(t, 3)
	a2 := agentFor("support_bot", k2, "orders.lookup", "payments.refund")
	a2.Keys = append(a2.Keys, keyDoc{KeyID: k3.ID, Hash: authn.FormatHash(k3.Hash)}) // a rotation overlap
	d, err := Parse(docOf(t, agentFor("reader_bot", k1, "orders.lookup"), a2), exampleTools(t))
	if err != nil {
		t.Fatal(err)
	}
	if d.Agents() != 2 || d.Keys() != 3 {
		t.Fatalf("Agents=%d Keys=%d", d.Agents(), d.Keys())
	}
	if !d.HasAgent("reader_bot") || !d.HasAgent("support_bot") || d.HasAgent("ghost_bot") {
		t.Fatal("HasAgent does not reflect the loaded agent IDs")
	}
	if !d.HasKeyHash(k1.Hash) || !d.HasKeyHash(k2.Hash) || d.HasKeyHash([authn.HashLen]byte{0xff}) {
		t.Fatal("HasKeyHash does not reflect the loaded credential hashes")
	}
	for _, tc := range []struct {
		token, agent, tool string
		allowed            bool
	}{
		{k1.Token, "reader_bot", "orders.lookup", true},
		{k1.Token, "reader_bot", "payments.refund", false},
		{k2.Token, "support_bot", "payments.refund", true},
		{k3.Token, "support_bot", "orders.lookup", true},
		{k3.Token, "support_bot", "accounts.close", false},
	} {
		p, err := d.Authenticator().Authenticate(tc.token)
		if err != nil || p.AgentID() != tc.agent {
			t.Fatalf("authenticate: %q, %v; want %q", p.AgentID(), err, tc.agent)
		}
		if got := d.Authorizer().Authorize(p, tc.tool) == nil; got != tc.allowed {
			t.Errorf("%s -> %s: allowed=%v, want %v", tc.agent, tc.tool, got, tc.allowed)
		}
	}
	if _, err := d.Authenticator().Authenticate(genKey(t, 99).Token); err == nil {
		t.Error("an unlisted key authenticated")
	}
}

// The two halves must stay separate: the Authenticator has no idea what an
// agent may do, and the Authorizer cannot verify a credential.
func TestDirectoryHalvesAreIndependentTypes(t *testing.T) {
	var _ *authn.Authenticator = (&Directory{}).Authenticator()
	var _ *authz.Authorizer = (&Directory{}).Authorizer()
	var nilDirectory *Directory
	if nilDirectory.HasAgent("reader_bot") {
		t.Fatal("a nil Directory must have no agents")
	}
}

func TestExampleConfigurationLoadsAgainstTheExampleRegistry(t *testing.T) {
	d, err := Load(repoFile(t, "examples", "config", "agents.example.json"), exampleTools(t))
	if err != nil {
		t.Fatal(err)
	}
	if d.Agents() != 3 || d.Keys() != 3 {
		t.Fatalf("Agents=%d Keys=%d", d.Agents(), d.Keys())
	}
}

// The example file must hold no usable credential: no token, and only
// placeholder hashes with a long run of zeros, for which nobody knows a secret.
func TestExampleConfigurationHoldsNoUsableCredential(t *testing.T) {
	data, err := os.ReadFile(repoFile(t, "examples", "config", "agents.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, authn.TokenPrefix) {
		t.Error("the example file contains something that looks like a token")
	}
	root, err := Parse(data, exampleTools(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = root
	for _, line := range strings.Split(text, "\n") {
		i := strings.Index(line, `"sha256:`)
		if i < 0 {
			continue
		}
		digits := line[i+len(`"sha256:`):]
		digits = digits[:strings.IndexByte(digits, '"')]
		if !strings.HasPrefix(digits, strings.Repeat("0", 48)) {
			t.Errorf("hash %.20s... is not an obvious placeholder", digits)
		}
	}
	// A freshly generated token must not match any example entry.
	for seed := byte(0); seed < 20; seed++ {
		if _, err := root.Authenticator().Authenticate(genKey(t, seed).Token); err == nil {
			t.Fatalf("a generated token authenticated against the example file (seed %d)", seed)
		}
	}
}

func TestLoadFromFile(t *testing.T) {
	k := genKey(t, 1)
	path := filepath.Join(t.TempDir(), "agents.json")
	if err := os.WriteFile(path, docOf(t, agentFor("reader_bot", k, "orders.lookup")), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := Load(path, exampleTools(t))
	if err != nil || d == nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := d.Authenticator().Authenticate(k.Token); err != nil {
		t.Fatal(err)
	}
}

func TestLoadFileProblems(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, []byte(`{"agents_version":1,"agents":[],"pad":"`+strings.Repeat("x", MaxFileBytes)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	exactly := filepath.Join(dir, "exact.json")
	base := []byte(`{"agents_version":1,"agents":[]}`)
	if err := os.WriteFile(exactly, append(base, []byte(strings.Repeat(" ", MaxFileBytes-len(base)))...), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":   filepath.Join(dir, "absent.json"),
		"directory": dir,
		"too big":   big,
		"empty":     writeTemp(t, ""),
	} {
		d, err := Load(path, anyOf("orders.lookup"))
		if d != nil || err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if le, ok := AsLoadError(err); !ok || (le.Kind != KindFile && le.Kind != KindSyntax) {
			t.Errorf("%s: error %v is not a file or syntax LoadError", name, err)
		}
	}
	// A file of exactly the limit is read in full (and then rejected for its content).
	if _, err := Load(exactly, anyOf("orders.lookup")); err == nil || strings.Contains(err.Error(), "larger than") {
		t.Errorf("a file of exactly %d bytes should not be called too large: %v", MaxFileBytes, err)
	}
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agents.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseRefusesWithoutAToolLookup(t *testing.T) {
	k := genKey(t, 1)
	d, err := Parse(docOf(t, agentFor("reader_bot", k, "orders.lookup")), nil)
	if d != nil || err == nil {
		t.Fatal("Parse accepted a configuration it could not check against a registry")
	}
}

func TestParseRefusals(t *testing.T) {
	k1, k2 := genKey(t, 1), genKey(t, 2)
	h1, h2 := authn.FormatHash(k1.Hash), authn.FormatHash(k2.Hash)
	good := func() string { // a valid single-agent document to mutate
		return fmt.Sprintf(`{"agents_version":1,"agents":[{"agent_id":"reader_bot","keys":[{"key_id":%q,"hash":%q}],"tools":["orders.lookup"]}]}`, k1.ID, h1)
	}
	if _, err := Parse([]byte(good()), anyOf("orders.lookup")); err != nil {
		t.Fatalf("the base document must be valid: %v", err)
	}
	rep := func(old, new string) string {
		if !strings.Contains(good(), old) {
			t.Fatalf("test bug: %q not in the base document", old)
		}
		return strings.Replace(good(), old, new, 1)
	}
	twoAgents := func(second string) string {
		return strings.Replace(good(), `]}]}`, `]},`+second+`]}`, 1)
	}
	agent2 := func(id, keyID, hash, tool string) string {
		return fmt.Sprintf(`{"agent_id":%q,"keys":[{"key_id":%q,"hash":%q}],"tools":[%q]}`, id, keyID, hash, tool)
	}

	for name, tc := range map[string]struct {
		doc  string
		kind LoadKind
		hint string
	}{
		"not an object":         {`[]`, KindStructure, "JSON object"},
		"empty object":          {`{}`, KindStructure, "agents_version"},
		"missing agents":        {`{"agents_version":1}`, KindStructure, `"agents"`},
		"wrong version":         {rep(`"agents_version":1`, `"agents_version":2`), KindStructure, "agents_version"},
		"version as string":     {rep(`"agents_version":1`, `"agents_version":"1"`), KindStructure, "agents_version"},
		"version 1.0":           {rep(`"agents_version":1`, `"agents_version":1.0`), KindStructure, "agents_version"},
		"unknown top field":     {rep(`"agents_version":1`, `"agents_version":1,"extra":1`), KindStructure, "unknown field"},
		"agents not array":      {`{"agents_version":1,"agents":{}}`, KindStructure, "array"},
		"no agents":             {`{"agents_version":1,"agents":[]}`, KindStructure, "at least one"},
		"agent not object":      {`{"agents_version":1,"agents":[1]}`, KindStructure, "object"},
		"unknown agent field":   {rep(`"tools"`, `"roles":[],"tools"`), KindStructure, "unknown field"},
		"unknown key field":     {rep(`"hash"`, `"expires":1,"hash"`), KindStructure, "unknown field"},
		"missing agent_id":      {rep(`"agent_id":"reader_bot",`, ``), KindStructure, "agent_id"},
		"missing keys":          {strings.Replace(good(), `"keys":[{"key_id":"`+k1.ID+`","hash":"`+h1+`"}],`, ``, 1), KindStructure, "keys"},
		"missing tools":         {rep(`,"tools":["orders.lookup"]`, ``), KindStructure, "tools"},
		"missing key_id":        {rep(`"key_id":"`+k1.ID+`",`, ``), KindStructure, "key_id"},
		"missing hash":          {rep(`,"hash":"`+h1+`"`, ``), KindStructure, "hash"},
		"agent_id uppercase":    {rep("reader_bot", "Reader_bot"), KindIdentity, "agent_id"},
		"agent_id too short":    {rep("reader_bot", "ab"), KindIdentity, "agent_id"},
		"agent_id number":       {rep(`"agent_id":"reader_bot"`, `"agent_id":7`), KindIdentity, "agent_id"},
		"agent_id with space":   {rep("reader_bot", "reader bot"), KindIdentity, "agent_id"},
		"key_id too short":      {rep(k1.ID, "abc"), KindIdentity, "key_id"},
		"key_id uppercase":      {rep(k1.ID, strings.ToUpper(k1.ID)), KindIdentity, "key_id"},
		"hash uppercase":        {rep(h1, "sha256:"+strings.ToUpper(h1[7:])), KindIdentity, "hash"},
		"hash wrong algorithm":  {rep(h1, "sha512:"+h1[7:]), KindIdentity, "hash"},
		"hash too short":        {rep(h1, h1[:len(h1)-2]), KindIdentity, "hash"},
		"token instead of hash": {rep(h1, k1.Token), KindIdentity, "hash"},
		"hash empty":            {rep(h1, ""), KindIdentity, "hash"},
		"keys not array":        {rep(`"keys":[{"key_id":"`+k1.ID+`","hash":"`+h1+`"}]`, `"keys":{}`), KindStructure, "array"},
		"no keys":               {rep(`"keys":[{"key_id":"`+k1.ID+`","hash":"`+h1+`"}]`, `"keys":[]`), KindStructure, "keys"},
		"key not object":        {rep(`{"key_id":"`+k1.ID+`","hash":"`+h1+`"}`, `"x"`), KindStructure, "object"},
		"tools not array":       {rep(`"tools":["orders.lookup"]`, `"tools":"orders.lookup"`), KindStructure, "array"},
		"no tools":              {rep(`"tools":["orders.lookup"]`, `"tools":[]`), KindPermission, "tools"},
		"empty tool name":       {rep(`"tools":["orders.lookup"]`, `"tools":[""]`), KindStructure, "non-empty"},
		"tool not string":       {rep(`"tools":["orders.lookup"]`, `"tools":[1]`), KindStructure, "non-empty"},
		"duplicate tool":        {rep(`"tools":["orders.lookup"]`, `"tools":["orders.lookup","orders.lookup"]`), KindPermission, "twice"},
		"unregistered tool":     {rep(`"tools":["orders.lookup"]`, `"tools":["orders.refund"]`), KindPermission, "not registered"},
		"wildcard tool":         {rep(`"tools":["orders.lookup"]`, `"tools":["*"]`), KindPermission, "not registered"},
		"tool case differs":     {rep(`"tools":["orders.lookup"]`, `"tools":["Orders.lookup"]`), KindPermission, "not registered"},
		"duplicate agent id":    {twoAgents(agent2("reader_bot", "otherkey0001", h2, "orders.lookup")), KindIdentity, "duplicate agent ID"},
		"duplicate key id":      {twoAgents(agent2("other_bot", k1.ID, h2, "orders.lookup")), KindIdentity, "duplicate key ID"},
		"same hash, two agents": {twoAgents(agent2("other_bot", "otherkey0001", h1, "orders.lookup")), KindIdentity, "already used"},
		"duplicate JSON key":    {rep(`"agents_version":1`, `"agents_version":1,"agents_version":1`), KindSyntax, "duplicate"},
		"trailing data":         {good() + `{}`, KindSyntax, "valid JSON"},
		"truncated":             {good()[:len(good())-3], KindSyntax, "valid JSON"},
		"BOM":                   {"\xEF\xBB\xBF" + good(), KindSyntax, "byte-order mark"},
		"invalid UTF-8":         {rep("reader_bot", "reader\xffbot"), KindSyntax, "UTF-8"},
		"comment":               {"// hi\n" + good(), KindSyntax, "valid JSON"},
		"too deep":              {`{"agents_version":1,"agents":[{"agent_id":"abc","keys":[{"key_id":[[1]]}]}]}`, KindSyntax, "deeper"},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := Parse([]byte(tc.doc), anyOf("orders.lookup"))
			if d != nil || err == nil {
				t.Fatalf("accepted")
			}
			le, ok := AsLoadError(err)
			if !ok {
				t.Fatalf("error %T is not a *LoadError", err)
			}
			if le.Kind != tc.kind {
				t.Errorf("kind = %v, want %v (%v)", le.Kind, tc.kind, err)
			}
			if !strings.Contains(err.Error(), tc.hint) {
				t.Errorf("error %q does not mention %q", err, tc.hint)
			}
			for _, secret := range []string{k1.Token, strings.Split(k1.Token, ".")[1], h1[7:], h2[7:]} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaks credential material: %q", err)
				}
			}
		})
	}
}

func TestLimits(t *testing.T) {
	k := genKey(t, 1)
	mk := func(n int) []agentDoc {
		var out []agentDoc
		for i := 0; i < n; i++ {
			kk := genKey(t, byte(i+10))
			out = append(out, agentFor(fmt.Sprintf("agent_%03d", i), kk, "orders.lookup"))
		}
		return out
	}
	if _, err := Parse(docOf(t, mk(MaxAgents)...), anyOf("orders.lookup")); err != nil {
		t.Errorf("%d agents must be accepted: %v", MaxAgents, err)
	}
	if _, err := Parse(docOf(t, mk(MaxAgents+1)...), anyOf("orders.lookup")); err == nil {
		t.Errorf("%d agents accepted", MaxAgents+1)
	}

	many := agentFor("reader_bot", k, "orders.lookup")
	for i := 1; i < MaxKeysPerAgent; i++ {
		kk := genKey(t, byte(50+i))
		many.Keys = append(many.Keys, keyDoc{KeyID: kk.ID, Hash: authn.FormatHash(kk.Hash)})
	}
	if _, err := Parse(docOf(t, many), anyOf("orders.lookup")); err != nil {
		t.Errorf("%d keys must be accepted: %v", MaxKeysPerAgent, err)
	}
	kk := genKey(t, 80)
	many.Keys = append(many.Keys, keyDoc{KeyID: kk.ID, Hash: authn.FormatHash(kk.Hash)})
	if _, err := Parse(docOf(t, many), anyOf("orders.lookup")); err == nil {
		t.Errorf("%d keys accepted", MaxKeysPerAgent+1)
	}

	var tools []string
	names := map[string]bool{}
	for i := 0; i <= MaxToolsPerAgent; i++ {
		n := fmt.Sprintf("tool.t%d", i)
		tools = append(tools, n)
		names[n] = true
	}
	known := func(s string) bool { return names[s] }
	if _, err := Parse(docOf(t, agentFor("reader_bot", k, tools[:MaxToolsPerAgent]...)), known); err != nil {
		t.Errorf("%d tools must be accepted: %v", MaxToolsPerAgent, err)
	}
	if _, err := Parse(docOf(t, agentFor("reader_bot", k, tools...)), known); err == nil {
		t.Errorf("%d tools accepted", MaxToolsPerAgent+1)
	}
}

func TestUnknownFieldNamesThatLookLikeSecretsAreNotEchoed(t *testing.T) {
	k := genKey(t, 1)
	doc := strings.Replace(string(docOf(t, agentFor("reader_bot", k, "orders.lookup"))),
		`"agents_version":1`, `"`+k.Token+`":1,"agents_version":1`, 1)
	_, err := Parse([]byte(doc), anyOf("orders.lookup"))
	if err == nil {
		t.Fatal("accepted")
	}
	if strings.Contains(err.Error(), k.Token) || strings.Contains(err.Error(), k.ID) {
		t.Errorf("token echoed: %v", err)
	}
}

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"orders.lookup": `"orders.lookup"`, "a_1": `"a_1"`,
		"": "<not shown>", "Upper": "<not shown>", "has space": "<not shown>", "sha256:ab": "<not shown>",
		"sapi_abcdefgh.AAAA": "<not shown>", strings.Repeat("a", 41): "<not shown>", "new\nline": "<not shown>",
	} {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadErrorAccessors(t *testing.T) {
	cause := errors.New("boom")
	le := &LoadError{Kind: KindFile, Msg: "cannot read", Err: cause}
	if !errors.Is(le, cause) || !strings.Contains(le.Error(), "cannot read: boom") {
		t.Errorf("unexpected: %v", le)
	}
	for k, want := range map[LoadKind]string{KindFile: "file", KindSyntax: "syntax", KindStructure: "structure", KindIdentity: "identity", KindPermission: "permission", 0: "unknown"} {
		if k.String() != want {
			t.Errorf("%d.String() = %q", k, k.String())
		}
	}
}
