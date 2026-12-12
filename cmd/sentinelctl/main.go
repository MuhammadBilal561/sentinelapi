// Command sentinelctl is the operator tool for SentinelAPI agent credentials.
//
// It currently has one command:
//
//	sentinelctl new-key [-agent AGENT_ID]
//
// new-key generates a random credential with crypto/rand and prints it ONCE,
// together with the entry to paste into the "keys" array of agents.json. The
// entry holds only the SHA-256 of the secret: the token cannot be recovered
// from it, and sentinelctl never stores the token anywhere. If it is lost,
// generate a new key and replace the entry.
//
// sentinelctl reads and writes no files, makes no network calls and does not
// touch a running service. It does not import the HTTP server, the registry or
// any package that executes tools.
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
)

const (
	exitOK      = 0
	exitFailure = 1
	exitUsage   = 2
)

func main() {
	os.Exit(run(os.Args[1:], rand.Reader, os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: sentinelctl new-key [-agent AGENT_ID]

new-key  generate a credential; the token is printed once and is never stored.
`)
}

// run executes one command. random must be a cryptographically secure source;
// tests pass a fixed reader.
func run(args []string, random io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "new-key":
		return newKey(args[1:], random, stdout, stderr)
	case "help", "-h", "-help", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "sentinelctl: unknown command %q\n", truncate(args[0], 40))
		usage(stderr)
		return exitUsage
	}
}

func newKey(args []string, random io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("new-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	agent := fs.String("agent", "", "agent ID the key is for (only used to label the output)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sentinelctl: new-key takes no arguments")
		return exitUsage
	}
	if *agent != "" && !authn.ValidAgentID(*agent) {
		fmt.Fprintf(stderr, "sentinelctl: invalid agent ID: use %d-%d characters, a lowercase letter then lowercase letters, digits or underscores\n",
			authn.MinAgentIDLen, authn.MaxAgentIDLen)
		return exitUsage
	}

	key, err := authn.GenerateKey(random)
	if err != nil {
		// Nothing was printed, so no half-made credential can be mistaken for a real one.
		fmt.Fprintln(stderr, "sentinelctl: cannot generate a key: no secure random bytes available")
		return exitFailure
	}

	target := "an agent"
	if *agent != "" {
		target = fmt.Sprintf("agent %q", *agent)
	}
	fmt.Fprintf(stdout, `TOKEN (shown once - give it to the agent through your secret manager; it cannot be recovered):

  %s

Add this entry to the "keys" array of %s in agents.json (it holds only a hash):

  { "key_id": %q, "hash": %q }

Never commit the token or a real agents.json to version control, and send the
token only over HTTPS unless both ends are on the same loopback interface.
`, key.Token, target, key.ID, authn.FormatHash(key.Hash))
	return exitOK
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
