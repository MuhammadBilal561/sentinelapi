# ADR: Agent authentication and tool permissions (M3)

- Status: accepted (M3)
- Scope: `internal/authn`, `internal/authz`, `internal/agents`, `cmd/sentinelctl`,
  the `RequireAgent` middleware and the authorization step of the tool-call handlers

## Context

Until M2 anyone who could reach the service could submit a tool call. M3 must
establish who is calling, from something the server can verify, and decide
whether that caller may use the named tool, without trusting any identity the
client merely asserts. It must do this without adding a policy engine,
approvals, audit logging or execution, and without growing the dependency list.

## Decisions

1. **Bearer API keys.** An agent sends `Authorization: Bearer sapi_<key_id>.<secret>`.
   The secret is 32 bytes from `crypto/rand`. `key_id` is a public label that
   selects the stored hash.
2. **Only hashes are stored**, as `sha256:<hex>` of the secret text, compared
   with `crypto/subtle`. A fast hash is correct here: the secret is a random
   256-bit value, so there is nothing for a slow password hash to protect
   against. No new dependency.
3. **Identity is established by the server only.** `authn.Authenticator`
   returns an opaque `authn.Principal` that has no exported constructor. The
   API middleware stores it in the request context; the handler reads it from
   there. An agent ID in the JSON body is an unknown envelope field and is
   rejected; headers, cookies and query parameters are never consulted.
4. **Authentication, authorization and schema validation are separate
   packages and separate steps.** `authn` knows no tools, `authz` knows no
   credentials, and the loader (`agents`) is the only code that sees both, to
   build the two immutable halves. Import tests enforce this.
5. **Order of checks:** authenticate (before the body is read), parse and
   validate the envelope, authorize the tool name, look the tool up, validate
   arguments. Authorization precedes the registry lookup so that an agent
   cannot tell a forbidden tool from a nonexistent one, and precedes schema
   validation so a forbidden tool never leaks schema information.
6. **Deny by default.** Permissions are exact, case-sensitive tool names per
   agent. No wildcards, prefixes or roles. Unknown agent, zero identity, nil
   Authenticator or nil Authorizer all deny. One list covers both `evaluate`
   and `execute`.
7. **Generic failures.** Every authentication failure is one error, one HTTP
   response (`401 UNAUTHENTICATED`, `WWW-Authenticate: Bearer`) and one code
   path. Authorization failure is `403 PERMISSION_DENIED` with a fixed message.
8. **Fail closed at startup.** `AGENT_CONFIG_PATH` is required, with no
   default. The agent file is strictly parsed under limits, and every granted
   tool must exist in the registry. Any problem exits with code 2 before the
   service listens; a partial file is never served.
9. **Operator tool.** `sentinelctl new-key` generates a key with `crypto/rand`,
   prints the token once and the hash entry to paste. It stores nothing.
10. **Logging.** No new log lines. The access log already omits headers, bodies
    and query strings, so credentials cannot reach it.

## Why not JWT, OAuth or mTLS

- **JWT/OAuth** solve issuing short-lived tokens to many parties through an
  identity provider. Here there is one gateway and a short, operator-managed
  list of agents. They would add signature-algorithm choices, expiry and clock
  handling, key distribution, and a dependency, each a source of well-known
  vulnerabilities, for no capability M3 needs.
- **mTLS** needs certificate issuance and a TLS listener, which belongs with
  the TLS work, not here.
- The format leaves room to change: `sha256:` is a prefix so another algorithm
  can be added, and `agents_version` versions the file.

## Consequences and limits

- Tool-level permissions only. Nothing constrains tenant or resource; those need
  policy (next milestone).
- No key expiry, hot reload, rate limiting or lockout. A key is revoked by
  deleting its entry and restarting. Lockout was deliberately not added: it
  would let an attacker lock real agents out.
- Plain HTTP. A bearer token must only cross a network behind TLS; the service
  is for loopback until TLS is added in front of it.
- Constant-time comparison and a decoy hash for unknown key IDs keep the work
  done per well-formed token the same, but timing resistance is not asserted or
  measured. Malformed tokens are refused earlier by shape.
- An authenticated agent with no grant, an unknown key and a wrong secret are
  distinguishable only by the 401/403 status, which is intended.
- Anyone who can read `agents.json` learns who the agents are and what they may
  do, but not their tokens.

## Alternatives considered

- Hashing the whole token and looking it up by hash: simpler, but gives no
  public key identifier for rotation and diagnostics.
- A per-endpoint permission (evaluate vs execute): deferred until execution and
  policy exist.
- Putting permissions in the tool registry: rejected; the registry describes
  tools, not who may use them (a registry test refuses such fields).
