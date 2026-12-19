// Command sentinelctl is the operator tool for SentinelAPI credentials and
// ownership administration.
//
// Key generation:
//
//	sentinelctl new-key [-agent AGENT_ID]
//	sentinelctl new-reviewer-key [-reviewer REVIEWER_ID]
//
// Ownership administration:
//
//	sentinelctl ownership add|get|transfer|delete [flags]
//
// Key commands generate a random credential with crypto/rand and print it ONCE,
// together with the entry to paste into the matching "keys" array. Only the
// SHA-256 of the secret is stored; the token is never stored by sentinelctl.
//
// Ownership commands connect to PostgreSQL using
// SENTINELAPI_OWNERSHIP_WRITER_DATABASE_URL, which is read from the environment
// and never accepted as a flag. sentinelctl does not start or touch the
// SentinelAPI HTTP service and does not import any package that executes tools.
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/MuhammadBilal561/sentinelapi/internal/authn"
	"github.com/MuhammadBilal561/sentinelapi/internal/reviewers"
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
       sentinelctl new-reviewer-key [-reviewer REVIEWER_ID]
       sentinelctl ownership <add|get|transfer|delete> [flags]

new-key           generate an agent credential; the token is printed once.
new-reviewer-key  generate a reviewer credential; the token is printed once.
ownership         provision or maintain PostgreSQL ownership records.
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
	case "new-reviewer-key":
		return newReviewerKey(args[1:], random, stdout, stderr)
	case "ownership":
		return ownershipCommand(args[1:], os.LookupEnv, openOwnershipAdmin, stdout, stderr)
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

func newReviewerKey(args []string, random io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("new-reviewer-key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reviewer := fs.String("reviewer", "", "reviewer ID the key is for (only used to label the output)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "sentinelctl: new-reviewer-key takes no arguments")
		return exitUsage
	}
	if *reviewer != "" && !reviewers.ValidReviewerID(*reviewer) {
		fmt.Fprintf(stderr, "sentinelctl: invalid reviewer ID: use %d-%d characters, a lowercase letter then lowercase letters, digits, underscores or hyphens\n",
			reviewers.MinReviewerIDLen, reviewers.MaxReviewerIDLen)
		return exitUsage
	}

	key, err := reviewers.GenerateKey(random)
	if err != nil {
		fmt.Fprintln(stderr, "sentinelctl: cannot generate a reviewer key: no secure random bytes available")
		return exitFailure
	}

	target := "a reviewer"
	if *reviewer != "" {
		target = fmt.Sprintf("reviewer %q", *reviewer)
	}
	fmt.Fprintf(stdout, `REVIEWER TOKEN (shown once - give it to the reviewer through your secret manager; it cannot be recovered):

  %s

Add this entry to the "keys" array of %s in reviewers.json (it holds only a hash):

  { "key_id": %q, "hash": %q }

Never commit the token or a real reviewers.json to version control, and send the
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
