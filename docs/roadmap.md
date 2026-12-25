# SentinelAPI roadmap

This document is the authoritative record of SentinelAPI's milestone roadmap. It
reconciles the checked-in documentation with the merged implementation, records
known milestone dependencies, and lists the planning decisions that are still
open. The README status section and roadmap summarize this file.

This document separates two kinds of statements:

- **Verified repository facts** are backed by merged code, tests, migrations and
  Git history on `main`. They can be re-checked in the repository.
- **Planning context** is established project planning that is not yet written
  into any checked-in specification. It is authoritative for ordering and
  topic, but detailed scope and acceptance criteria for the milestones it covers
  do not exist yet in the repository.

Where a milestone's official scope or acceptance criteria are not yet defined,
this document says so. It does not invent requirements, and it does not treat
the old README roadmap text as authoritative for anything already implemented.

Baseline: `main` at `02d186047227577d4498a2b2c920e887c831332c`, after PR #18.

## Verified completed milestones

| Milestone | Delivered | Evidence |
| --- | --- | --- |
| **M0** | HTTP skeleton: environment configuration, JSON logs, `/healthz`, `/readyz`, request IDs, panic recovery, timeouts, graceful shutdown | PR #1 |
| **M1** | Strict JSON parser, parser limits, canonical encoding, exact numbers, request envelope validation | PR #1 |
| **M2** | Startup-loaded tool registry, metadata validation, closed Draft 2020-12 schemas, argument validation | PR #1 |
| **M3** | Bearer agent authentication, hashed key storage, per-agent tool authorization, agent configuration loader, `sentinelctl` key generator | PR #2 |
| **M4.1** | Executor contract, immutable executor-ID registry, deterministic mock implementations | PR #3 |
| **M4.2** | Tenant policy engine: `ALLOW`, `REQUIRE_APPROVAL`, `DENY`, strict versioned configuration | PR #4 |
| **M4.3** | Approval manager and audit ledger: lifecycle, TTL, exact-action and executor binding, single-use consumption, hash chain, typed events | PR #5 |
| **M4.4** | Governed execution: policy decision, approval creation/consumption, audit coverage, mock dispatch | PR #6 |
| **M5.1** | Reviewer authentication, scoped approval authorization, review-data snapshots, approval list/detail/approve/reject HTTP API | PR #7 |
| **M5.2** | Registry resource bindings, strict static ownership provider, ownership enforcement and revalidation before approval consumption or execution | PR #8 |
| **M5.3** | Explicit ownership backend selection, uncached PostgreSQL provider, versioned ownership schema, startup database/schema validation and CI PostgreSQL integration | PR #9 |
| **M5.4** | Operator-side ownership provisioning: insert-only add, get, conditional transfer/delete, dedicated writer credentials and operations runbook | PR #10 |
| **M5.5** | Optional PostgreSQL approval and audit persistence with transactional approval/event commits, chain verification, restart and multi-instance support | PR #11 |
| **M5.6** | Authorization-binding fingerprints (memory and durable modes), readiness hardening and bounded approval listing, streaming durable audit verification, independent schema and audit verification timeouts | PRs #12, #13, #14, #15 |
| **M6** | Versioned audit persistence support: format v2/v3 schema, hashing and verification, mixed-version chain verification, database version-regression guards, migration `0004` | PR #16 |
| **M10.1** | Structured startup and shutdown diagnostics: startup duration and summary, shutdown outcomes with fixed reasons, idempotent ordered cleanup, failure-safe logging | PR #17 |
| **M10.2** | Readiness transition logging: aggregate and per-dependency transition-only structured events without changing `/readyz` or `/healthz` behaviour | PR #18 |

### M6 implementation caveat (verified fact)

The v3 audit record format, hashing, schema, migration and verification support
are merged and tested, but the durable writer in `internal/persistence/audit.go`
currently appends **FormatV2** records with a NULL tenant, and governed audit
events in `internal/governance/service.go` do not populate the event tenant ID.
Consequently:

- End-to-end tenant-attributed durable audit writes are **not connected**.
- A durable v2 append after a v3 head is rejected (format version regression),
  which is intended behaviour, not a bug.

M6 is therefore complete as "versioned audit persistence support"; the
tenant-attribution wiring itself remains open work. Which milestone owns that
carry-over is a planning decision listed below.

## Remaining milestones

The following topics are established planning context. Their detailed scopes
and acceptance criteria are not defined in any checked-in specification and
must be approved before implementation.

- **M8** — the prerequisite foundation for the multi-tenant portions of M7.
- **M7** — includes multi-tenant work; those multi-tenant portions must not
  precede the M8 foundation. Any non-multi-tenant M7 scope, if it exists, is not
  defined in the repository.
- **M9** — deployment and disaster recovery.
- **M11** — assurance.
- **M12** — release.

M10.1 and M10.2 are complete. No M10.3 milestone is defined; do not assume one
exists.

## Known milestone dependencies

| Dependency | Status |
| --- | --- |
| M8 before the multi-tenant portions of M7 | Confirmed planning decision |
| Any other ordering between M7, M8, M9, M11 and M12 | Not established; do not assume one |

The M8-before-M7 (multi-tenant) dependency is the only confirmed ordering. In
particular, nothing in the repository establishes that M8 must precede or
follow M9, M11 or M12, or that M7 is otherwise blocked.

## Existing implementation limitations

Verified repository facts about what the current implementation does not do.
These are capabilities, not bugs; each would be new milestone work.

- Executors are deterministic mocks. No real tool integration exists, and
  idempotency keys are forwarded but not deduplicated.
- Reviewer authentication uses operator-issued API keys. There is no proof of a
  human identity and no SSO, MFA or external identity-provider integration.
- There is no TLS in the service itself; the HTTP listener accepts loopback
  addresses only.
- No rate limiting, key expiry, credential lockout or configuration hot reload.
- The durable audit writer appends FormatV2 records; tenant attribution is not
  connected end-to-end (see the M6 caveat).
- No external audit checkpoints, external anchoring, retention or purge in
  either backend; audit storage grows over time.
- The application never runs migrations; they are applied manually by an
  administrator.
- No automatic database failover and no retry of commits with uncertain outcome.
- Ownership administration has no HTTP API; provisioning is operator-side via
  `sentinelctl ownership` with a separate writer credential.
- Ownership verification is a preflight check; it cannot be atomic with a future
  external executor's side effect (time-of-check/time-of-use limitation).
- The in-memory approval/audit backend is non-durable by design and intended
  for development and tests.

## Deferred capabilities

Work that earlier roadmap drafts listed as future items, retained here with
their current status:

- Durable approval and audit storage — **delivered** by M5.5 and M5.6.
  Remaining in this area: independent external checkpoints, retention and
  purge, key expiry, hot reload, rate limiting and operational tooling.
- Real executor integrations with atomic ownership enforcement, idempotency
  and side-effect recovery semantics stronger than the in-memory mocks — still
  deferred.
- External human identity-provider integration, if reviewer API keys prove
  insufficient proof of reviewer identity — still deferred.
- End-to-end tenant-attributed durable audit writes — still open; the v3
  foundation exists (M6) but the runtime write path does not use it yet.

## Planning decisions still required

These decisions block detailed milestone planning and must be resolved and
approved before the corresponding implementation starts:

1. **M8 official scope and acceptance criteria.** M8 is confirmed as the
   prerequisite foundation for the multi-tenant portions of M7, but its
   requirements are not defined anywhere in the repository. They must be
   defined and approved first.
2. **Ownership of the M6 carry-over.** Whether completing end-to-end
   tenant-attributed durable audit writes belongs to M8, to M7, or to a
   separate milestone must be decided.
3. **M7 composition.** Whether M7 contains work that is independent of its
   multi-tenant portions, and if so what may proceed before M8, must be
   decided.
4. **M7 and M8 specifications.** Detailed requirements and acceptance criteria
   for both milestones must be written into a checked-in specification.
5. **M9, M11 and M12 scope.** The deployment and disaster-recovery (M9),
   assurance (M11) and release (M12) milestones need defined scope and
   acceptance criteria; only their topics are established today.
6. **Ordering.** Whether any dependency exists between M8/M7 and M9, M11 or
   M12 must be decided; none is currently established.

## Documentation debt

- The package comment in `cmd/sentinelapi/main.go` still states that there is no
  durable storage. Correcting it requires a Go source change, which is out of
  scope for documentation-only updates, and it remains wrong until a
  code-touching change corrects it.
- This roadmap should be updated whenever a milestone is completed, its scope is
  approved, or a dependency decision is made.
