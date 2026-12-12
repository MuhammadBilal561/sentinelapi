# SentinelAPI

SentinelAPI is intended to become an open-source security gateway for LLM
agent tool calls, written in Go. An agent proposes a tool name and JSON
arguments; the gateway decides, with deterministic server-side controls,
whether that call is valid, authorized, permitted by policy and eligible to
run. The model is never the authority that grants permission.

> **Status: Milestone M4.2 (tenant policy foundation; not wired to HTTP yet).
> This is not yet a complete or production-ready security gateway.** Callers
> must authenticate as an agent, and each agent may use only the tools it has
> been granted. `internal/policy` can now make deterministic tenant-level
> decisions from a strict configuration, but the HTTP API does not call it.
> There is still no approval workflow, no audit log and no tool execution over
> HTTP; a call that passes every existing check still gets
> `501 NOT_IMPLEMENTED`. The API remains **tool-level only**: policy does not
> yet restrict which tenant or which individual resource a permitted agent
> touches. **The service speaks plain HTTP. Run it on loopback only, and never
> send a credential across a network without TLS.**

## What is implemented

- **M0** HTTP skeleton: config from environment, JSON logs, `/healthz`,
  `/readyz`, request IDs, panic recovery, timeouts, graceful shutdown.
- **M1** Strict JSON parsing (`internal/canonical`): duplicate keys, depth,
  size and string limits, exact numbers, canonical encoding, and the request
  envelope for `POST /v1/tool-calls/evaluate` and `/execute`.
- **M2** A startup-loaded **tool registry** (`internal/registry`) and
  **JSON Schema validation** of tool arguments (Draft 2020-12).
- **M3** **Agent authentication** (`internal/authn`, bearer API keys),
  **per-agent tool permissions** (`internal/authz`), the agent configuration
  loader (`internal/agents`) and the `sentinelctl` key generator
  (`cmd/sentinelctl`).
- **M4.1** An **executor foundation** (`internal/executor`): an `Executor`
  contract, an immutable executor-ID registry and harmless mock
  implementations for `mock.orders`, `mock.payments` and `mock.accounts`. It
  is not wired to the HTTP API yet.
- **M4.2** A **tenant policy foundation** (`internal/policy`): an immutable,
  deterministic, fail-closed decision engine with a strict versioned
  configuration. It returns `ALLOW` for permitted reads, `REQUIRE_APPROVAL` for
  permitted writes, and `DENY` for everything unknown or missing. It is a
  library only and is not wired into the HTTP API or executor.

## Request flow in M3 (unchanged in M4.2)

`POST /v1/tool-calls/evaluate` and `POST /v1/tool-calls/execute` run these
steps in order and stop at the first failure:

1. **Authenticate.** The `Authorization: Bearer <token>` header must hold a
   valid agent credential. This happens **before the request body is read**, so
   an anonymous caller costs the parser nothing and learns nothing about it.
   Every failure gives the same `401 UNAUTHENTICATED`.
2. Content type, body size and strict JSON parse (M1). Errors: 415, 413, 400.
3. Envelope shape (M1): `tool_name`, `arguments`, optional `client_request_id`
   and `approval_id`, and `idempotency_key` (forbidden on evaluate, required on
   execute). Unknown fields, including `agent_id` or `roles`, are rejected.
   Error: 400 `INVALID_REQUEST`.
4. **Authorize.** Has this agent been granted this exact tool name? If not:
   `403 PERMISSION_DENIED`.
5. Is the tool registered? If not: `404 TOOL_UNKNOWN`. (See the note below.)
6. Do the arguments satisfy the tool's schema? If not:
   `400 ARGS_SCHEMA_INVALID`.
7. Otherwise `501 NOT_IMPLEMENTED`. Nothing is approved or run.

The M4.2 policy engine is **not part of this flow yet**: no policy file is
loaded by the server, no policy decision is made over HTTP, and an
authenticated, authorized, schema-valid request still stops at step 7. The
library is documented below.

```json
{"request_id":"req_...","error":{"code":"UNAUTHENTICATED","message":"Authentication is required or the credentials are not valid."}}
{"request_id":"req_...","error":{"code":"PERMISSION_DENIED","message":"The agent is not permitted to use this tool.","field":"tool_name"}}
{"request_id":"req_...","error":{"code":"ARGS_SCHEMA_INVALID","message":"The tool arguments do not satisfy the tool's schema.","field":"arguments"}}
```

A 401 also carries `WWW-Authenticate: Bearer`. The `GET /healthz` and
`GET /readyz` endpoints need no credential, and wrong-method and unknown-path
responses (405, 404) are produced by the router before authentication; they
reveal only the fixed route list.

**Authorization comes before the registry lookup and before schema
validation.** An agent without a grant for a tool gets `403` whether or not the
tool exists, so a caller cannot discover which tools are registered, and it
never sees a schema error for a tool it may not use. Because startup refuses
any grant for an unregistered tool, `404 TOOL_UNKNOWN` cannot be reached over
HTTP with a consistent configuration; the check is kept as defense in depth.
Consequence for developers: a mistyped tool name is a `403`, not a `404`.

**Where the identity comes from.** Only the verified credential. The server
turns it into an identity that no other code can construct, and the
authorization step receives that identity from the request context. An
`agent_id`, role, header such as `X-Agent-ID`, cookie or query parameter sent by
the caller is never consulted, and an `agent_id` in the JSON body is an unknown
field and is rejected.

Responses never echo argument values, schema text or schema paths, and never
say why authentication failed.

**Authentication, authorization and schema validation are three separate
checks.** Passing one says nothing about the others: a valid credential is not
a permission, and a permitted, well-formed call is not yet approved.

## Agents, credentials and permissions

### Credentials

An agent authenticates with an API key presented as a bearer token:

```
Authorization: Bearer sapi_<key_id>.<secret>
```

The secret is 32 random bytes from `crypto/rand`. The server stores only its
SHA-256 hash, never the token, and compares in constant time. A fast hash is
appropriate because the secret is a random 256-bit value, not a password a
person chose. The token is shown once, when generated, and cannot be recovered.

Why not JWT or OAuth? A single gateway with a short list of agents does not need
token issuance, expiry, signature algorithms or key distribution, and each of
those is added attack surface and a new dependency. See
[ADR-agent-authentication](docs/decisions/ADR-agent-authentication.md).

### Generating a key

```powershell
go run ./cmd/sentinelctl new-key -agent support_bot
```

It prints the token once and a `{ "key_id": ..., "hash": ... }` entry. Hand the
token to the agent through a secret manager, and paste the entry into that
agent's `keys` list. `sentinelctl` writes no files and makes no network calls.

### agents.json

Required. Set `AGENT_CONFIG_PATH`; there is **no default** and the service will
not start without it. See `examples/config/agents.example.json`, whose hashes
are placeholders that no token can match:

```json
{
  "agents_version": 1,
  "agents": [
    {
      "agent_id": "support_bot",
      "keys": [
        { "key_id": "examplekey0002", "hash": "sha256:00...00a2" }
      ],
      "tools": ["orders.lookup", "payments.refund"]
    }
  ]
}
```

| Field | Rule |
| --- | --- |
| `agent_id` | Unique. 3-64 characters: a lowercase letter, then lowercase letters, digits or `_` |
| `keys` | 1 to 4 entries. Several keys let you rotate with an overlap |
| `key_id` | Unique across the whole file. 8-32 characters from `a-z0-9`. Public; not a secret |
| `hash` | `sha256:` plus 64 lowercase hex digits. No other algorithm; a hash may belong to one key only |
| `tools` | 1 to 64 exact tool names, each of which must exist in the tool registry. No wildcards, no prefixes, no roles |

The loader uses the same strict JSON parser as everything else: unknown
fields, duplicate keys, a byte-order mark, a file over 256 KiB or more than 64
agents are refused. **Any problem stops startup** (exit code 2) before the
service listens; nothing is served from a partial file. Error messages name the
file and the problem and never repeat a hash or a token.

Permissions are explicit allow-lists, and everything not listed is denied. The
**same list applies to both endpoints**: `evaluate` and `execute` use one set of
grants. Permissions live in `agents.json`, never in the tool registry.

Rotating a key: add a second entry for the agent, deploy, move the agent to the
new token, then delete the old entry and restart. Revoking a key means deleting
its entry and restarting; there is no hot reload.

### Handling agents.json and tokens

- **Never commit a real `agents.json` or any token.** The `.gitignore` ignores
  `agents.json` and `*.agents.json`; keep the real file outside the repository
  anyway, for example under a directory only the service account can read.
- Treat the file as sensitive even though it holds only hashes: it reveals
  which agents exist and what they may do. A hash cannot be turned back into a
  token as long as the secret is random and long, which is why `sentinelctl` is
  the only supported way to make a key; never invent a secret by hand.
- Never put a token in source code, a container image, a ticket, a chat, a
  shell history or a command line that other users can list. Store it in a
  secret manager and inject it at run time.
- The service does not read or write the file after startup, and cannot check
  or change its permissions; set them yourself.
- If a token leaks, remove its key entry and restart, then issue a new key.

### Transport security

**Bearer tokens are only safe on a channel nobody can read.** M3 serves plain
HTTP and has no TLS. `HTTP_ADDR` accepts a literal loopback IP address only:
`127.0.0.1` or `[::1]` (the default is `127.0.0.1:8080`). Empty hosts,
hostnames (including `localhost`), wildcard addresses such as `0.0.0.0` and
`[::]`, and all non-loopback IP addresses are rejected at startup. This M3
server has no option to bind a private network interface.

For any remote connection, terminate TLS in a reverse proxy that runs on the
same host as the service and connects to it through the loopback listener. The
proxy must listen only on HTTPS, and a credential must never cross a network in
the clear.

### What M3 does not provide

- **Tool-level permissions only over HTTP.** There is no tenant-level or
  resource-level authorization in the request path. The M4.2 policy library
  below can evaluate tenant grants, but the API does not call it.
  `tenant_id`, `order_id` and the like remain ordinary arguments. An agent that
  may call `payments.refund` may call it for any tenant and any order that
  satisfies the schema.
- No key expiry, no hot reload and no rate limiting or lockout. Brute-forcing a
  256-bit secret is not feasible, but nothing slows a flood of requests.
- No approvals or audit log, and no tool execution over HTTP. The M4.1 mocks
  are not connected to the endpoints.
- No TLS in the service itself.

## The tool registry

Location: `examples/config/tools.json`, or the file named by
`TOOL_REGISTRY_PATH`. The default is a path relative to the working
directory, so run the service from the repository root or set an absolute path.
Format rationale: [ADR](docs/decisions/ADR-tool-registry-format.md).

```json
{
  "registry_version": 1,
  "tools": [
    {
      "name": "orders.lookup",
      "version": 1,
      "risk": "read",
      "executor": "mock.orders",
      "review_fields": ["order_id"],
      "audit_fields": ["tenant_id", "order_id"],
      "args_schema": { "$schema": "https://json-schema.org/draft/2020-12/schema", "...": "..." }
    }
  ]
}
```

| Field | Rule |
| --- | --- |
| `name` | Unique. Lowercase dot-separated, same rule as the request envelope (`orders.lookup`), at most 64 characters |
| `version` | Positive integer |
| `risk` | `read` or `write` |
| `executor` | Identifier such as `mock.orders`. Trusted metadata: `internal/executor` maps it to an implementation; the HTTP layer does not execute yet |
| `review_fields` | Top-level argument properties a human reviewer should see |
| `audit_fields` | Top-level argument properties meant for the audit log |
| `args_schema` | JSON Schema, rules below |

Unknown fields, duplicate tool names, duplicate JSON keys and malformed
metadata are startup errors. Limits: file 1 MiB (read with a bound), 32 tools,
schema nesting depth 32, strings 8192 bytes, arrays 256 elements.

The example registers three tools: `orders.lookup` (read), `payments.refund`
(write; `amount_cents` is an integer from 1 to 1000000, `reason` at most 200
characters) and `accounts.close` (write).

### Executor foundation (M4.1)

`internal/executor` defines the `Executor` contract, its `Input`, and its
`Result`. `Input` separates trusted server metadata (authenticated agent ID,
server request ID, registered tool name) from caller-controlled arguments that
passed schema validation, plus the optional idempotency key. Argument values
such as `tenant_id` do not establish identity or authorization, and executors
must treat them and any nested values as read-only. Any future dispatch
boundary must deep-copy the argument tree before calling an executor. An
immutable `Registry` maps exact executor IDs to implementations; unknown IDs
fail closed, and IDs come from the trusted tool registry, never from a request
parameter. It is a separate package that the HTTP handlers do not import.

The only implementations are harmless mocks for the example tools:
`mock.orders`, `mock.payments` and `mock.accounts`. They return deterministic
synthetic results, preserve `json.Number` values exactly, and perform no
network, filesystem, process or database operation. Nothing executes over
HTTP yet: both tool-call endpoints still answer `501 NOT_IMPLEMENTED`.

### Tenant policy foundation (M4.2)

`internal/policy` is a standalone, immutable decision engine. It is **not
loaded by the server and not called by the HTTP API or executor**. It answers
one question: may this authenticated agent perform this already-authorized
tool call for the requested tenant, and does the write need human approval?

The ordering is deliberate: **M3 tool authorization comes before policy**. An
`ALLOW` from policy never grants a tool, never bypasses a future approval, and
never authorizes execution. The outcomes are exact:

- `ALLOW`: the authenticated agent has the exact tenant grant and the trusted
  tool risk is `read`. Processing may continue to later controls.
- `REQUIRE_APPROVAL`: the grant is present and the trusted tool risk is
  `write`. A human approval workflow does not exist yet.
- `DENY`: the principal is zero, the agent has no policy entry, the tool has
  no mapping, arguments are missing, the tenant field is missing or not a
  string, the grant does not match exactly, or the risk is unknown. Everything
  unlisted is denied.

Identity comes only from `authn.Principal`. Tool name and risk come only from
the trusted `registry.ToolInfo`. Argument values such as `agent_id`,
`tenant_id`, `risk` or executor IDs cannot override either. The engine reads
the tenant from the configured top-level argument field using exact,
case-sensitive comparison against the agent's explicit allow-list. There are
no wildcards and grants are not inherited between agents. This is
tenant-level policy only: it does not prove that an order or account belongs
to the tenant. A trusted resource-ownership check belongs in a later milestone.

The strict configuration is versioned and is shown in
`examples/config/policy.example.json`:

```json
{
  "policy_version": 1,
  "tool_tenant_fields": [
    { "tool_name": "orders.lookup", "field": "tenant_id" }
  ],
  "agents": [
    { "agent_id": "reader_bot", "allowed_tenants": ["t_demo"] }
  ]
}
```

| Field | Rule |
| --- | --- |
| `policy_version` | Must be the integer `1` |
| `tool_name` | Unique. Must be a registered tool, checked through a trusted registry callback |
| `field` | Required. Top-level argument field: 1-64 characters, starting with a lowercase letter, then lowercase letters, digits or `_` |
| `agent_id` | Unique. Same rule as `agents.json` |
| `allowed_tenants` | 1 to 64 unique exact tenant IDs: `t_` plus 1-32 lowercase letters or digits |

The loader uses the strict JSON parser: unknown fields, duplicate keys, a
byte-order mark, a file over 256 KiB, more than 64 agent policies, more than 64
tool mappings, more than 64 tenants per agent, strings over 256 bytes or
nesting deeper than four levels are refused. Every configured tool must exist
in the registry; the loader is handed a trusted lookup function rather than
reading request data. A nil lookup fails closed. Configuration errors identify
the location and problem without echoing tenant IDs, tool names or argument
values, and decisions contain only fixed reason codes.

There is intentionally **no `POLICY_CONFIG_PATH`** and no startup or HTTP
wiring in M4.2. No policy file is read when the service starts.

### Startup behaviour

The registry is loaded and every schema compiled **before** the listener
opens. If anything fails, the service logs `cannot load tool registry` with the
path and a message, exits with code 2, and never serves. Partial registries are
not served. `/readyz` can only report ready after a successful load.

### Schema rules

Draft 2020-12 is the only dialect (`$schema`, if present, must be that URI and
only at the root). Schemas are compiled by the library; we do not reimplement
validation. Our additional rules, checked by a walker before compiling:

- The root is `"type": "object"` with `"additionalProperties": false`.
- **Every nested object schema** (anything with `type: object`, `properties`,
  `patternProperties`, `additionalProperties` or `unevaluatedProperties`) must
  also set `"additionalProperties": false`. The walker follows real subschema
  positions (`properties`, `patternProperties`, `$defs`, `dependentSchemas`,
  `items`, `prefixItems`, `allOf`, `anyOf`, `oneOf`, `not`, `if`, `then`,
  `else`, `contains`, `propertyNames`) and does not treat `const`, `enum`,
  `default` or `examples` as schemas.
- **`$ref` must be local**: `#` or `#/pointer`, and must point at a schema
  location in the same document (for example `#/$defs/orderIdentifier`).
  `http`, `https`, `file` and every other external reference is rejected.
- `$id`, `$dynamicRef`, `$dynamicAnchor`,
  `$recursiveRef`, `$recursiveAnchor` and `$vocabulary` are rejected, and a
  `$ref` to an anchor name is rejected.
- The compiler gets a loader that **refuses every load**. The Draft 2020-12
  meta-schema is built into the library, so compilation works offline. There is
  no network or filesystem access when compiling or validating.
- `format` is **asserted** (for example `date-time`, `email`). Unknown formats
  are ignored. `contentEncoding`, `contentMediaType` and `contentSchema` stay
  **annotations only**.
- Patterns use Go RE2 syntax (linear time) and are unanchored unless you write
  `^...$`.
- Numbers in schemas and arguments may have at most 256 characters and an
  exponent no larger than 1000 in magnitude; larger ones are refused (the
  schema at startup, arguments as `ARGS_SCHEMA_INVALID`). This guards against a
  library panic and resource abuse.

Known limitations of these rules: a schema inside `if`/`then`/`else` or
`allOf` that uses `properties` must itself be closed (which changes its
meaning); untyped schemas such as `{}` or `true` accept any value, so give
every property a `type`; references by `$id` or anchor name are not supported.

### Validation preserves numbers

Arguments are strictly parsed, canonically encoded and handed to the library
with `jsonschema.UnmarshalJSON`, so integers keep exact precision and are never
converted to `float64`. Tests cover boundaries and 20+ digit integers.

### Adding a tool safely

1. Copy an existing entry and give it a new unique `name`.
2. Set `risk` honestly: anything that changes state is `write`.
3. Write the schema with `"additionalProperties": false` at the root and in
   every nested object. Give every property a `type` and bounds (`pattern`,
   `maxLength`, `minimum`, `maximum`). Mark required properties.
4. List only declared top-level properties in `review_fields` / `audit_fields`.
5. Start the service. A schema mistake stops startup with a message naming the
   tool and the location.
6. Add tests for valid and invalid arguments.

## Configuration

All variables are optional except `AGENT_CONFIG_PATH`, which has no default.
An unset or empty optional variable uses its default.

| Variable | Default | Meaning |
| --- | --- | --- |
| `HTTP_ADDR` | `127.0.0.1:8080` | Listen address; literal loopback IP only: `127.0.0.1` or `[::1]`, as `host:port` (port `0` picks a free port) |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `TOOL_REGISTRY_PATH` | `examples/config/tools.json` | Tool registry file (relative paths resolve against the working directory) |
| `AGENT_CONFIG_PATH` | none, **required** | Agent configuration file: agents, key hashes and tool permissions |
| `HTTP_READ_HEADER_TIMEOUT` | `5s` | Time allowed to read request headers |
| `HTTP_READ_TIMEOUT` | `10s` | Time allowed to read the whole request |
| `HTTP_WRITE_TIMEOUT` | `15s` | Time allowed to write the response |
| `HTTP_IDLE_TIMEOUT` | `60s` | Keep-alive idle timeout |
| `SHUTDOWN_TIMEOUT` | `10s` | Maximum time to drain on shutdown |

Durations use Go syntax such as `500ms`, `5s` or `2m` and must be greater than
zero. `HTTP_ADDR` must be a literal loopback IP address; the default is
`127.0.0.1:8080`. The service has authentication but no TLS, so remote clients
must reach it through a TLS reverse proxy on the same host, which connects
through the loopback listener.

Logs contain request ID, method, path, status and duration. They never contain
request bodies, headers (so never the `Authorization` header), query strings,
tokens, hashes or argument values. M3 adds no extra log line for failed
authentication or denied permission; the access log's status code (401, 403)
is the only trace, and it is not an audit log.

## Run on Windows (PowerShell)

The service needs an agent configuration, so create one first. From the
repository root:

```powershell
# 1. Generate a key. Copy the TOKEN and the key entry it prints.
go run ./cmd/sentinelctl new-key -agent support_bot

# 2. Make a private agents.json OUTSIDE the repository. Start from
#    examples\config\agents.example.json: keep the agent you want, replace its
#    key entry with the one printed above, and keep only tools you intend to grant.
New-Item -ItemType Directory -Force "$HOME\sentinel-private" | Out-Null
Copy-Item examples\config\agents.example.json "$HOME\sentinel-private\agents.json"
notepad "$HOME\sentinel-private\agents.json"

# 3. Point the service at it and run.
$env:AGENT_CONFIG_PATH = "$HOME\sentinel-private\agents.json"
go run ./cmd/sentinelapi
```

Or build both programs and run them:

```powershell
go build -o bin\sentinelapi.exe .\cmd\sentinelapi
go build -o bin\sentinelctl.exe .\cmd\sentinelctl
.\bin\sentinelapi.exe
```

Use another registry for one run:

```powershell
$env:TOOL_REGISTRY_PATH = "C:\path\to\tools.json"
```

If the agent file is missing, malformed, or grants a tool that is not in the
registry, the service logs `cannot load agent configuration`, exits with code 2
and does not listen.

## Try it

With the server running (use `curl.exe`, not the `curl` alias). Put the token in
an environment variable for this session only, rather than typing it into every
command:

```powershell
$env:SENTINEL_TOKEN = "<the token sentinelctl printed>"
$call = '{"tool_name":"orders.lookup","arguments":{"tenant_id":"t_acme","order_id":"ord_1042"}}'

# Authenticated, permitted, valid: 501 NOT_IMPLEMENTED
curl.exe -i -X POST http://127.0.0.1:8080/v1/tool-calls/evaluate -H "Content-Type: application/json" -H "Authorization: Bearer $env:SENTINEL_TOKEN" --data-raw $call

# No credential: 401 UNAUTHENTICATED
curl.exe -i -X POST http://127.0.0.1:8080/v1/tool-calls/evaluate -H "Content-Type: application/json" --data-raw $call

# A tool this agent was not granted, or one that does not exist: 403 PERMISSION_DENIED
curl.exe -i -X POST http://127.0.0.1:8080/v1/tool-calls/evaluate -H "Content-Type: application/json" -H "Authorization: Bearer $env:SENTINEL_TOKEN" --data-raw '{"tool_name":"nope.tool","arguments":{}}'

# Permitted tool, invalid arguments (amount over the maximum): 400 ARGS_SCHEMA_INVALID
curl.exe -i -X POST http://127.0.0.1:8080/v1/tool-calls/evaluate -H "Content-Type: application/json" -H "Authorization: Bearer $env:SENTINEL_TOKEN" --data-raw '{"tool_name":"payments.refund","arguments":{"tenant_id":"t_acme","order_id":"ord_1","amount_cents":1000001,"reason":"x"}}'

Remove-Item Env:SENTINEL_TOKEN
```

On a shared machine, a token passed on a command line can be seen by other
users; use this only for local development.

The examples above pass JSON containing double quotes straight to `curl.exe`.
PowerShell 7.3 and later does this correctly. **Windows PowerShell 5.1 and
older PowerShell 7 versions strip the inner double quotes when calling a native
program**, so the server would receive invalid JSON (a `400 INVALID_JSON`). If
you see that, write the JSON to a file and send the file, which works in every
version:

```powershell
Set-Content -Path call.json -Encoding ascii -Value $call
curl.exe -i -X POST http://127.0.0.1:8080/v1/tool-calls/evaluate -H "Content-Type: application/json" -H "Authorization: Bearer $env:SENTINEL_TOKEN" --data-binary "@call.json"
Remove-Item call.json
```

## Test and check

```powershell
gofmt -l .            # no output means all formatted
go mod tidy
go mod verify
go vet ./...
go test -count=1 ./...
go test -race ./...   # see the note below
go build ./...
```

Optional fuzzing (each runs until stopped or the time elapses):

```powershell
go test ./internal/canonical -run '^$' -fuzz FuzzParseStrict -fuzztime 30s
go test ./internal/registry  -run '^$' -fuzz FuzzParseRegistry -fuzztime 30s
go test ./internal/registry  -run '^$' -fuzz FuzzValidateArguments -fuzztime 30s
go test ./internal/agents    -run '^$' -fuzz FuzzParseAgents -fuzztime 30s
go test ./internal/policy    -run '^$' -fuzz FuzzParsePolicy -fuzztime 30s
go test ./internal/authn     -run '^$' -fuzz FuzzBearerAndAuthenticate -fuzztime 30s
```

The race detector needs cgo and a C compiler. On Windows that means a MinGW-w64
`gcc` and `$env:CGO_ENABLED = "1"`. A very old MinGW gcc can produce
executables that fail with `0xc0000139` (see golang/go#66934); if so, run
`-race` in CI or WSL instead. Tests locate repository files from their own
source path, so they do not depend on the working directory.

## Continuous integration

`.github/workflows/ci.yml` runs gofmt, `go vet`, `go test -race` and
`go build` on push and pull request.

## Roadmap

M4.2 provides the tenant policy foundation, but it is not wired into the
request path. **Next** is connecting that existing engine to authenticated,
authorized requests and exposing deterministic decisions over HTTP. After that:
single-use approvals bound to exact arguments, a tamper-evident audit log, a
trusted resource-ownership check, and wiring the M4.1 executor foundation into
the execute endpoint. Key expiry, hot reload and rate limiting are also open.
These remain deliberately out of scope so far.

## License

MIT. See [LICENSE](LICENSE).
