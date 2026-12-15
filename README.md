<div align="center">

# franken_snowflake

<img src="franken_snowflake_illustration.webp" alt="franken_snowflake - clean-room, Rust-first Snowflake SQL API connector for coding agents">

**A clean-room, Rust-first Snowflake SQL API connector built for coding agents.**

![License](https://img.shields.io/badge/license-MIT%20%2B%20OpenAI%2FAnthropic%20rider-blue)
![Status](https://img.shields.io/badge/status-alpha%20%C2%B7%20live%20reads%20proven%2C%20writes%20pending-orange)
![Language](https://img.shields.io/badge/language-Rust%202024-dea584)
![Runtime](https://img.shields.io/badge/runtime-Asupersync-8A2BE2)
![Forbidden deps](https://img.shields.io/badge/no-Tokio%20%C2%B7%20reqwest%20%C2%B7%20hyper-critical)

</div>

> **A clean-room Snowflake SQL API connector for Rust and coding agents.**
> It authenticates with a programmatic access token, a key-pair JWT, or an OAuth
> bearer token and submits SQL over the [SQL API](https://docs.snowflake.com/en/developer-guide/sql-api/index)
> with no ODBC, no JDBC, and no Tokio. Reads return typed rows (a DATE as
> `"2020-01-01"`, an exact decimal string for NUMBER(38,2), parsed JSON for a
> VARIANT; see [Result cells](#result-cells)), plus catalog discovery and
> a containment graph (database > schema > object > column); `query write` runs
> INSERT, MERGE, UPDATE, DELETE, and COPY INTO once a profile opts in. Results
> come back as deterministic JSON or `toon`. It ships an agent-ergonomic CLI
> (`franken-snowflake` / `fsnow`), an optional MCP server, a TUI, and
> deterministic tests that need no warehouse. The live SQL transport is compiled
> in with the `live` feature; it was last proven against a Snowflake trial
> account at the driver level (a PAT read, 2026-06-26), and an end-to-end live
> run of the CLI, including writes, is still pending.

---

## TL;DR

### The Problem

Snowflake ships official drivers for Go, JDBC, .NET, Node.js, ODBC, PHP, and
Python. It does not ship one for Rust. A Rust service, or a coding agent that
wants to query Snowflake without standing up a Python sidecar, is left with ODBC
bridges, JDBC over JNI, or third-party crates whose dependency graphs pull in
Tokio, `reqwest`, and a transitive forest no one audited.

For an agent the situation is worse. Raw SQL plus scattered secrets is a poor
interface. There is no machine-readable capability list, no way to ask "what
data exists here," no deterministic JSON contract, and no guardrail against
running an expensive unbounded scan by accident.

### The Solution

`franken_snowflake` talks to the [Snowflake SQL API](https://docs.snowflake.com/en/developer-guide/sql-api/index)
directly over HTTPS, with no ODBC, no JDBC, and no third-party Snowflake crate.
It is built on [Asupersync](https://github.com/Dicklesworthstone/asupersync), a
spec-first, cancel-correct, capability-secure async runtime, so networking,
cancellation, retry budgets, and deterministic tests come from one audited
foundation instead of the Tokio ecosystem.

The interface is designed for agents first: a deterministic versioned JSON
envelope on every command, a self-describing capability registry, a
binary-embedded handbook, exact next-command suggestions inside errors, stable
exit codes, and an optional [MCP](https://modelcontextprotocol.io) server that
turns every read verb into a callable tool. A deterministic testkit exercises
the protocol against a mock SQL API server, so the contracts are proven with no
warehouse before any live credential exists.

### Why franken_snowflake?

| Capability | What you get |
|---|---|
| Rust-first, memory-safe | `forbid(unsafe_code)` workspace-wide; lints `deny` `unwrap`/`expect`/`panic`/`todo`/`dbg!` |
| No hidden async runtime | Built on Asupersync; production crates forbid Tokio, reqwest, hyper, axum, tower, sqlx, diesel, sea-orm <!-- claim:no-hidden-runtime --> |
| Agent-ergonomic by default | Deterministic `--json` (or the alternate `--toon` encoding), `capabilities` with per-command JSON Schema inputs <!-- claim:json-schema-registry -->, `agent-handbook`, `onboard`, `did_you_mean`, stable exit codes |
| Callable as a tool | Optional `mcp serve` exposing the same handlers and envelope contract over stdio or HTTP <!-- claim:mcp-same-contract --> |
| Deterministic tests | A mock SQL API server and a codec lane under a lab runtime exercise the contracts with no warehouse |
| Never a fixture posing as live data | `data_source` provenance on every envelope; the live path refuses cleanly when credentials are absent <!-- claim:provenance-and-refusal --> |
| Safe writes | `query write` runs DML and COPY INTO with optional typed parameters once a profile sets `WRITE_ENABLED`; `--dry-run` previews and binds exact SQL, parameter values, profile and target settings to a confirmation token <!-- claim:safe-writes -->, `WRITE_REQUIRE_CONFIRM` re-arms that ceremony, and DDL needs a separate opt-in |
| Secrets stay secret | No secret in config, `Debug`, JSON, or panic text; a compile-time leak gate enforces it <!-- claim:secrets-leak-gate --> |
| Auditable after the fact | Every live execution writes a BLAKE3 content-addressed receipt plus partition evidence and an append-only audit event to a local store; `receipt show <hash>` reads them back <!-- claim:receipts --> |

---

## Quick Example

The commands below cover discovery, self-description, and offline planning, and
they need no credentials. Read commands emit a deterministic JSON envelope on
stdout (`--json`, the default) or the alternate `--toon` encoding (same data,
round-trips exactly <!-- claim:toon-round-trip -->; byte size is comparable, token savings depend on your
tokenizer and payload shape).
Diagnostics go to stderr. An empty-but-valid result is exit 0 with an empty
payload, never a non-zero exit.

```bash
# One call that orients an agent: capabilities, exit codes, first commands, health.
fsnow onboard --json

# The complete machine-readable command registry.
fsnow capabilities --json

# Local readiness checks (no network).
fsnow doctor --json

# Validate a profile's shape and the env-var handles it references (no network).
fsnow profile validate demo-prod --json

# Ask the connector to describe a filter operator as JSON Schema 2020-12.
fsnow dataset describe-operator between --jsonschema

# Validate and explain a query plan without submitting it.
fsnow query plan --profile demo-prod --sql "select * from events limit 10" --json

# Render the catalog graph as Mermaid from the local snapshot (populated by
# `catalog scan`). A scope that was never scanned is never an empty graph: an
# offline build answers a typed error, and a `live` build scans it first.
fsnow catalog graph demo-prod --database ANALYTICS --schema PUBLIC --mermaid

# Dataset mode, planned offline against the local catalog snapshot: pushed-down
# SQL with typed bindings, a time range, an entity filter, and an enforced limit.
fsnow query plan --dataset analytics_public_events_b3_<hash> \
  --entity ENTITY123 --from 2024-01-01 --to 2024-12-31 --select EVENT_DATE,VALUE --json
```

With the `live` feature compiled in and the profile's credential handles
exported, the same binary reads from and writes to the live account:

```bash
# Read: run a single statement against the live account.
fsnow query run --profile demo-prod --sql "select current_version()" --json

# Write: once the profile sets WRITE_ENABLED, a bare `query write` executes the
# mutation directly and returns the live execution receipt.
fsnow query write --profile demo-prod --sql "insert into events (id) select 1" --json

# Optional preview: --dry-run executes nothing and returns the plan plus a
# confirmation token, without running the statement.
fsnow query write --profile demo-prod --sql "insert into events (id) select 1" --dry-run --json
```

`fsnow` is the short alias for the canonical `franken-snowflake` binary. Both
share one entry point and one contract, so every example works under either
name.

---

## Design Philosophy

**Clean-room and Rust-first.** No ODBC, no JDBC bridge, no vendored or
third-party Snowflake crate. The connector speaks the documented SQL API over
HTTPS. Third-party Rust Snowflake crates may be studied as read-only
inspiration, but they are never copied or added as production dependencies. The
authoritative behavioral sources are Snowflake's documentation, live protocol
observations, and the project's own conformance fixtures.

**Asupersync-native.** The connector runs on Asupersync, not Tokio: its
HTTP/TLS client and gzip carry the transport, and the statement driver returns
Asupersync's four-valued `Outcome` (`Ok` / `Err` / `Cancelled` / `Panicked`),
which reaches the CLI envelope intact (a cancellation reads `cancelled` or
`timeout`, never an internal error) <!-- claim:outcome-intact -->. Once a statement handle is known, errors and user, deadline, budget, or
shutdown cancellation attempt a best-effort remote cancel. <!-- claim:remote-cancel-every-path -->
Local cancellation does not confirm remote termination. For writes and reads
without the idempotency contract, an in-flight synchronous submit keeps waiting
for its answer after local cancellation. <!-- claim:masked-submit --> An idempotent
read can instead retry asynchronously with the same request ID to recover its
handle. If recovery fails, its remote status remains unknown; a second Ctrl-C
exits at once. The server-side `STATEMENT_TIMEOUT_IN_SECONDS` (60 s by default)
is sent with every request as the backstop. Each HTTP exchange is bounded
(300 s), so a stalled connection ends as a `timeout` instead of hanging.
With a nonzero statement timeout, the client deadline for a single statement
is its timeout plus 5 s, measured from submission and including queue and resume
time. <!-- claim:client-deadline --> (Outcome `timeout`; remote cancellation is
best-effort and requires a known handle.) With `MAX_CREDITS` set, a statement whose
estimated credits reach the cap is cancelled the same way <!-- claim:credit-cap --> (cancel kind
`CostBudget`). The retry loop is the project's own, built on that
client. While a statement runs, Ctrl-C (SIGINT) or SIGTERM cancels it the same
way: the envelope reads `cancelled` and the exit status is 130 (SIGINT) or 143
(SIGTERM) <!-- claim:signals -->, as for any interrupted command; a second signal exits at once. The
receipt of a run that ended without rows names the statement handle, says
whether Snowflake ever accepted the statement (`accepted_by_snowflake`), and
records whether the remote cancel was acknowledged (`remote_cancel`). A
process killed with SIGKILL still leaves
it to the server timeout. A running statement is also held by a drop guard: if
the driver's future is dropped mid-flight (a library caller abandons it, a panic
unwinds through it), the remote cancel is still sent <!-- claim:drop-guard -->, from a thread and runtime
of its own, and the binary waits up to 10 s for it before exiting. The running
statement is also an Asupersync `Lease` obligation held by the task that drives
it <!-- claim:lease-obligation -->: committed when the statement ends, aborted as cancelled when it is cancelled
or dropped, aborted as an error when a local failure abandons it. A lab-runtime
test checks all four endings under the obligation-leak oracle, and a driver
leaked without being dropped trips the runtime's leak check. Not yet wired:
capability-row narrowing. The testkit explores cancel and retry interleavings
with DPOR, over a model of the driver and over the production driver itself <!-- claim:dpor-production-driver -->: a
cancel raced against a running statement, every request a real HTTP/1 exchange
over virtual TCP, and a lost submit answer recovered by the idempotent
resubmit (one execution).

**Deterministic tests.** The protocol is exercised without a warehouse. Two
lanes carry the proof: a deterministic codec lane over a virtual TCP transport
under the lab runtime, and an integration lane against a mock SQL API server.
Live tests are opt-in and emit a typed skip or refusal when credentials are
absent, rather than silently passing. <!-- claim:live-tests-opt-in -->

**Agent-ergonomic JSON contracts.** Every command returns a versioned envelope
with a typed `outcome_kind`, a `data_source` provenance field, a stable error
code from a central registry that gives each code a default recovery path,
`did_you_mean` suggestions, and a documented exit-code scheme where an
empty-but-valid result is exit 0 <!-- claim:empty-exit-zero -->. The CLI and the MCP server share the exact
same handlers, so the two surfaces cannot drift into two contracts. <!-- claim:cli-mcp-same-handlers -->

**Forbid-unsafe and deny-panic.** The workspace sets `unsafe_code = "forbid"`
and denies `clippy::unwrap_used`, `expect_used`, `panic`, `todo`, and
`dbg_macro`. Every crate inherits the policy through `[lints] workspace = true`,
and the policy is verified to actually fail a build or clippy run <!-- claim:lint-policy-verified -->.

**Safe writes, redaction, guardrails, and budgets.** Secrets never appear in
config, `Debug`, JSON output, or panic text: the auth crate's build fails if one
of its credential-shaped fields derives `Debug`, and a workspace test fails if
any crate's struct or enum would print one through `Debug` (derived, or a
manual impl that prints the field or never redacts). Reads pass the
one-statement read guard <!-- claim:read-guard -->; a write reaches the SQL API only with a
`WriteAuthorization`, which only the core write-intent ladder can mint <!-- claim:write-authorization --> (the
type cannot be built anywhere else, a compile-fail test holds that) and which
covers only the statement it was minted for. Writes are gated behind a per-profile `WRITE_ENABLED` opt-in
and execute directly once enabled; `--dry-run` previews and binds a confirmation
token to the exact statement, and `WRITE_REQUIRE_CONFIRM` makes that ceremony
mandatory for cautious profiles. Cost and safety
guardrails bound work before it is dispatched, and result rows are capped into a
response envelope with an explicit `truncated` flag <!-- claim:truncated-flag --> so an agent never receives
an unbounded payload by surprise.

**Deterministic testkit.** A shared golden framework, a JSON-line logger, a
deterministic clock, and a canary guard back the proof lanes. Goldens are
newline-pinned and CRLF-safe so they compare identically across platforms.

---

## How It Compares

`franken_snowflake` implements the SQL API's read and write paths and ships
deterministic tests that exercise the same contracts offline for fast CI; live
proof so far is a driver-level read (see above). The table below sets it
against the alternatives.

| | franken_snowflake | Official drivers (Python / Go / JDBC / ...) | Third-party Rust crates | ODBC / JDBC bridge |
|---|---|---|---|---|
| Language / runtime | Rust on Asupersync | Per language | Rust on Tokio | Native lib plus bridge |
| Hidden Tokio/reqwest graph | None, by policy | n/a | Usually | n/a |
| Agent JSON contract plus MCP | First-class | No | No | No |
| Deterministic tests, no warehouse | Yes | Varies | Rare | No |
| Safe writes (`WRITE_ENABLED` gate, optional confirm) | Built-in | No | No | No |
| Secret-leak compile gate | Yes | No | No | No |
| Live read and write against a Snowflake account | Implemented (`--features live`); read proven at the driver level, CLI and writes pending | Yes | Varies | Yes |

If you are not working in Rust, an official driver is the natural choice.
`franken_snowflake` exists for the Rust-first, agent-first, Tokio-free niche the
official drivers do not cover.

---

## Installation

Install with the one-liner below, or build from source explicitly. The
installers download prepared GitHub release binaries by default; they do not
fall back to cargo builds when a release asset is missing.

### curl (Linux and macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_snowflake/main/install.sh | bash
```

### PowerShell (Windows)

```powershell
irm https://raw.githubusercontent.com/Dicklesworthstone/franken_snowflake/main/install.ps1 | iex
```

> `v0.0.5` ships Windows assets for both `x86_64-pc-windows-msvc` and
> `aarch64-pc-windows-msvc`; only the older `v0.0.2` release lacked them.

The installer accepts these flags (pass after `bash -s --` for the curl form):

| Flag | Effect |
|---|---|
| `--version <v>` | Install a specific released version instead of the latest |
| `--dest <dir>` | Install into a chosen directory |
| `--system` | Install system-wide rather than per-user |
| `--easy-mode` | Guided, prompt-friendly install for newcomers |
| `--verify` | Run a post-install self-test after checksum verification |
| `--from-source` | Developer-only: build from source instead of downloading a prepared release binary |
| `--live` | Source-build option: compile the `live` feature when combined with `--from-source` |
| `--quiet` | Suppress non-error output |
| `--no-gum` | Plain output with no styled prompts |
| `--force` | Overwrite an existing install |

The `v0.0.6` archives also carry detached Minisign signatures. Verify them with
the [downloaded bundle checker](docs/RELEASE.md#downloaded-published-bundle-verification)
and an independently trusted public key. The installer's signature check uses
Sigstore bundles when available; `--verify` does not verify Minisign signatures.

The `v0.0.6` release binaries are built with `--features live,mcp`: they report
`feature_flags.live=true, mcp=true` in `capabilities`, so downloaded binaries
run live reads and writes out of the box. Credentials are always runtime-gated:
a live-capable binary refuses live operations cleanly (exit 3) when the
selected profile or environment does not provide credential handles, so the
offline surfaces still work with no credentials at all.

This README tracks `main`. Surfaces added after `v0.0.6` need a source build
until the next release.

To build the live-capable binary from source in one shot, pass both
`--from-source` and `--live` through the pipe:

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_snowflake/main/install.sh | bash -s -- --from-source --live
```

> `--from-source` builds from a fresh standalone clone: the FrankenSuite <!-- claim:fresh-clone-source-build -->
> dependencies resolve from crates.io, so no local sibling checkout is required.

On Windows the `irm ... | iex` one-liner cannot forward arguments, so download
the script first and invoke it with the matching source-build switches:

```powershell
irm https://raw.githubusercontent.com/Dicklesworthstone/franken_snowflake/main/install.ps1 -OutFile install.ps1
./install.ps1 -FromSource -Live
```

### From source

```bash
git clone https://github.com/Dicklesworthstone/franken_snowflake
cd franken_snowflake

# Build the agent CLI with the default features (toon output on, live off).
cargo build --release -p franken-snowflake-cli

# Or install the binaries (franken-snowflake and fsnow) onto your PATH.
cargo install --path crates/franken-snowflake-cli
```

The default build compiles the deterministic agent surface with the `toon`
output mode on; the `mcp`, `live`, `frankenpandas`, and `frankensearch` features are off. Turn them on by feature:

```bash
# Add the MCP server surface.
cargo build --release -p franken-snowflake-cli --features mcp

# Add live Snowflake SQL API transport for reads and writes (credential-gated at runtime).
cargo build --release -p franken-snowflake-cli --features live

# Add FrankenPandas columnar frame materialization for result partitions.
cargo build --release -p franken-snowflake-cli --features frankenpandas

# Add Frankensearch hash and lexical text indexing.
cargo build --release -p franken-snowflake-cli --features frankensearch

# Everything.
cargo build --release -p franken-snowflake-cli --features mcp,live,frankenpandas,frankensearch
```

Both binary names install from the same crate: `franken-snowflake` is canonical
and `fsnow` is the short alias. The whole stack requires a nightly Rust
toolchain (edition 2024), inherited from the FrankenSQLite, sqlmodel, and
Asupersync dependency set; the pinned toolchain lives in `rust-toolchain.toml`.
The workspace manifest declares `rust-version = "1.95"` for default/non-MCP
lanes; enabling `--features mcp` (including the prebuilt `--features live,mcp`
release binaries) pulls `fastmcp-rust`/`fastmcp-server 0.13.0`, which require
Rust `>= 1.100` (provided by the pinned `rust-toolchain.toml` toolchain).

---

## Quick Start

1. **Build the CLI.**

   ```bash
   cargo build --release -p franken-snowflake-cli
   ```

2. **Orient yourself in one call.**

   ```bash
   ./target/release/fsnow onboard --json
   ```

3. **Check local readiness (no network).**

   ```bash
   ./target/release/fsnow doctor --json
   ```

4. **Plan a query offline.** The planner validates the statement, refuses
   mutations and multi-statement input, and returns a typed envelope without
   contacting Snowflake.

   ```bash
   ./target/release/fsnow query plan --profile demo-prod \
     --sql "select id, created_at from events limit 100" --json
   ```

5. **Run a live read.** Rebuild with the `live` feature, export the profile's
   credential env handles (see [Configuration](#configuration)), then run a real
   statement against your account.

   ```bash
   cargo build --release -p franken-snowflake-cli --features live
   ./target/release/fsnow query run --profile demo-prod \
     --sql "select current_version()" --json
   ```

6. **Write data.** Enable writes for the profile, then run the mutation. Once
   `WRITE_ENABLED` is set, a bare `query write` executes the statement directly
   and returns the live execution receipt. `--dry-run` stays available as an
   optional preview.

   ```bash
   export FRANKEN_SNOWFLAKE_DEMO_PROD_WRITE_ENABLED=true

   # Execute the mutation directly and return the live receipt.
   ./target/release/fsnow query write --profile demo-prod \
     --sql "insert into events (id) select 1" --json

   # Optional: preview without executing (returns the plan plus a token).
   ./target/release/fsnow query write --profile demo-prod \
     --sql "insert into events (id) select 1" --dry-run --json
   ```

---

## Command Reference

The canonical binary is `franken-snowflake`; `fsnow` is the identical alias.
Read commands default to `--json`. Pass `--toon` for the alternate TOON
encoding (available when the default `toon` feature is compiled in); a payload
holding a control character TOON cannot escape (Snowflake names, comments and
cells are data and can carry terminal escapes) is printed as JSON instead, with
a note on stderr. The same fallback preserves numbers that TOON would round, including large integer identifiers. No output mode writes a raw control character: JSON escapes
them, and `--mermaid`/`--svg` show them as visible symbols. The CLI never
colors its output, so `--no-color` is accepted and ignored. There is no `--version` flag; the compiled version and
feature set are reported inside the `capabilities` and `onboard` envelopes.

Every command that takes `--profile` (or a positional `<profile>`) also reads
`FRANKEN_SNOWFLAKE_DEFAULT_PROFILE`: set that variable once and `--profile`
becomes optional, while an explicit value still wins. See
[Configuration](#configuration).

### Discovery and self-description

| Command | What it does |
|---|---|
| `fsnow onboard --json` | Mega-command: capabilities, exit codes, first commands, and health in one call |
| `fsnow capabilities [--with-exe-hash] --json` | The complete machine-readable command registry, including compiled `feature_flags`, each command's `input_schema` (the exact flags it accepts), and `build` (version, `git_sha`, `dirty`, `source_digest` over the crate sources and Cargo.lock, target, profile, rustc, features; `--with-exe-hash` adds the SHA-256 of the running binary) |
| `fsnow robot-docs guide` | An embedded agent guide for first-contact usage |
| `fsnow agent-handbook --json` | Envelope keys, exit codes, recovery commands, and non-goals |
| `fsnow doctor --json` | Executed local readiness checks: binary/features, contract render+parse, data dir writable, local store opens, default-profile handle presence (names only) |
| `fsnow selftest --json` | Executed offline contract fixtures: envelope round trip, secret-redaction canaries, read-only guard cases, write ladder, operator schemas, local store round trip, export plan hardening |
| `fsnow help` / `fsnow --help` / `fsnow -h` | Top-level help envelope with `did_you_mean` on typos |

```bash
fsnow onboard --json
fsnow capabilities --toon
fsnow agent-handbook --json
```

### Profiles

| Command | What it does |
|---|---|
| `fsnow profile validate <profile> --json` | Validate the profile id and report which env-var handles are set, by name only (exit 1 lists the missing ones with exact `export` repair commands; exit 3 / `FSNOW-2002` when the live path would refuse the profile: an `_ACCOUNT` that does not form a canonical `https://<account>.snowflakecomputing.com` endpoint, an unknown auth lane, or invalid workload identity configuration) |
| `fsnow profile doctor <profile> --json` | Inspect profile readiness offline |
| `fsnow profile doctor <profile> --online --json` | Attempt a minimal live probe (`SELECT CURRENT_VERSION()`) and report the credential's remaining lifetime where knowable (a JWT OAuth bearer's `exp`; the PAT lane's active tokens from `SHOW USER PROGRAMMATIC ACCESS TOKENS`); requires the `live` feature and credentials |

```bash
fsnow profile validate demo-prod --json
fsnow profile doctor demo-prod --json
fsnow profile doctor demo-prod --online --json   # live feature + credentials
```

`profile validate` and `profile doctor` (without `--online`) never read a secret
value and never touch the network; they report the env prefix and the expected
handle sets per auth lane.

### Catalog discovery

| Command | What it does |
|---|---|
| `fsnow catalog databases <profile> [--limit <n>] [--from <name>] --json` | List accessible databases without requiring a warehouse; return bounded pages and exact schema-discovery commands |
| `fsnow catalog schemas <profile> --database <db> [--limit <n>] [--from <name>] --json` | List accessible schemas in one database without a warehouse; return runnable scan commands that preserve exact names |
| `fsnow catalog scan <profile> --database <db> --schema <schema> [--max-view-refs <n>] [--tags] [--require-live] --json` | Discover tables, views, and columns through bound `INFORMATION_SCHEMA` statements, then the relation pass (primary keys, foreign keys, view dependencies, stages, file formats, external-table sources, and with `--tags` tag assignments); build dataset manifests (field roles, row/byte hints, primary keys) and persist the snapshot to the local store; `--require-live` hard-refuses with `FSNOW-3003` unless served by the live transport |
| `fsnow catalog graph <profile> --database <db> [--schema <schema>] [--refresh] [--json\|--toon\|--mermaid\|--svg]` | Render the catalog graph (containment: profile > database > schema > object > column; dataset-to-object and field-to-column edges; view dependencies, foreign keys, stage and file-format use, and tags from the relation pass) from the local snapshot, or from a live scan with `--refresh` |
| `fsnow catalog diff <profile> [--database <db>] [--schema <schema>] [--base <snapshot-id>] [--target <snapshot-id>] --json` | Compare two catalog snapshots or audit schema drift across historical scans from the local store; reports added/removed/modified tables and columns with breaking-change classification and envelope warnings |

Start from credentials alone when the database and schema are not yet known:

```bash
fsnow catalog databases demo-prod --limit 100 --json
fsnow catalog schemas demo-prod --database ANALYTICS --json
fsnow catalog scan demo-prod --database ANALYTICS --schema PUBLIC --json
```

The listing commands use Snowflake's
[SHOW DATABASES](https://docs.snowflake.com/en/sql-reference/sql/show-databases)
and [SHOW SCHEMAS](https://docs.snowflake.com/en/sql-reference/sql/show-schemas)
under the profile's role. They preserve its finite statement timeout and query
tag policy, omit warehouse and default database/schema session settings, and
perform no warehouse credit-rate probe. A listing is an owned, bounded statement:
cancelling it retains the normal remote cleanup obligation.

Pages default to 100 entries and allow 1–1000. One extra metadata row establishes
`has_more`; `next_cursor` is the exact last emitted name. Use the returned
next-page command to continue. Names retain their original case, Unicode,
spaces, and quotes, and generated commands quote them for the shell. Empty
complete listings succeed; malformed, out-of-scope, or incomplete metadata
cannot be presented as a complete page. The MCP tools `catalog_databases` and
`catalog_schemas` use the same handlers and accept integer `limit` parameters.

Both `--database` and `--schema` are required for `catalog scan`. `catalog
graph` requires `--database` and takes `--schema` optionally. `catalog diff`
audits schema drift offline across stored snapshots with the same profile,
account/user/role authority, and exact database/schema/object scan scope.
Provided scope filters also apply to explicit snapshot IDs. Without `--base`,
the baseline is the nearest earlier scan of that scope before any intervening
authority change; with no compatible baseline, the target is an initial scan.
Explicit `--base` and `--target` can compare historical snapshots in either
direction, even after later authority changes. Unknown legacy scope cannot be
mixed with explicitly recorded scope. Inconsistent dataset identities or
provenance produce a typed metadata error instead of a drift report.

Exactly one output format may be chosen for `catalog graph`; mixing `--mermaid`
with `--json` (or two raw formats) is a usage error. Information Schema scope
values are passed to Snowflake as positional bindings, never interpolated.
`catalog scan` requires the `live` feature plus credentials (the default build
returns a typed "live transport required" envelope); `catalog graph`,
`catalog diff`, `dataset inspect`, and `dataset profile` then work offline from
the persisted snapshot.

The relation pass reads `SHOW PRIMARY KEYS IN SCHEMA` and `SHOW IMPORTED KEYS`
(exact, quoted scope identifiers), plus `INFORMATION_SCHEMA` `TABLE_CONSTRAINTS`
and `REFERENTIAL_CONSTRAINTS` as a table-level fallback. Imported keys preserve
the ordered child-to-parent column pairs of composite foreign keys and the
exact referenced table, including references to another database. `dataset
inspect` exposes these mappings; `catalog diff` reports changes to them. A
complete imported-key inventory can establish that a mapping disappeared;
legacy, refused, malformed, or truncated listings cannot. A constraint name
that does not identify one table is reported, not guessed. The pass also reads
`STAGES`, `FILE_FORMATS`,
`EXTERNAL_TABLES` (only when the schema has one), and
`GET_OBJECT_REFERENCES` once per view (the view's whole dependency closure;
`--max-view-refs`, default 25, max 500, 0 skips). `--tags` adds
`SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES`, which needs the `GOVERNANCE_VIEWER`
database role and lags up to two hours. A source Snowflake refuses
(privileges, edition, a view it cannot resolve) makes the scan
`partial_success` (exit 1) with a warning naming the source; the snapshot is
still persisted and records the gap, so a missing relation is never a silent
empty. Transport, auth, and cancel errors still fail the scan.

```bash
fsnow catalog scan demo-prod --database ANALYTICS --schema PUBLIC --json
fsnow catalog diff demo-prod --database ANALYTICS --schema PUBLIC --json
fsnow catalog graph demo-prod --database ANALYTICS --mermaid
fsnow catalog graph demo-prod --database ANALYTICS --schema PUBLIC --svg
```

### Datasets

| Command | What it does |
|---|---|
| `fsnow dataset inspect <dataset-id> --json` | Return the dataset manifest (roles, limits, row/byte hints), its column catalog (with column tags), its primary key and relations, and the operator catalog from the local store |
| `fsnow dataset profile <dataset-id> [--columns <json>] [--execute] --json` | Build the pushed-down distinct-count, null-count and min/max profiling statement. The default profiles the first 50 columns. Use `--columns '["AMOUNT","TAX"]'` to profile up to 50 named columns anywhere in a wide table. `--execute` runs the selection live |
| `fsnow dataset validate-manifest --json` | Parse the dataset manifest overlay and check each entry's fields against the datasets in the local store |
| `fsnow dataset describe-operator <operator> --jsonschema` | Return the catalog entry and JSON Schema 2020-12 for one of the 11 filter operators (`eq neq lt lte gt gte between in is_null is_not_null contains`) |

`dataset describe-operator` is fully offline and deterministic. `dataset
inspect` and `dataset profile` read the snapshot a `catalog scan` persisted; an
unknown dataset is a typed `FSNOW-7002` error naming the scan command. Dataset
ids look like `<db>_<schema>_<object>_b3_<hash>` and are listed by `catalog scan`.
The hash includes the profile and the exact database, schema, and object names.
Rescanning the same profile keeps its dataset ids stable; scanning an identically
named object under another profile creates a separate id. In dataset mode,
`--profile` must match the dataset's recorded profile; omitting it uses that
recorded profile.

Catalog scans also bind metadata to a fingerprint of the configured account,
user, and role. Dataset queries, exports, executed dataset profiles, and TUI
queries check that binding against the connection that will submit the statement.
Changing those settings (including a dataset query's `--role` override) requires
a new scan under the intended profile settings, or removing the conflicting
override; otherwise execution returns `FSNOW-7002` with a rescan command before
submitting SQL. Credential rotation, warehouse changes, database/schema defaults,
and query budgets do not invalidate the binding. Snapshots from before source
binding remain available for offline inspection and planning, but require a
rescan before catalog-derived execution.

Current offline inventory also respects source changes. Only the newest
uninterrupted sequence of scans with the same account/user/role fingerprint
contributes to catalog browsing, search, graphs, overlays, and dataset planning.
An empty or partial scan, including one in another database or schema, still
establishes that the profile's source changed. Returning to an earlier source
requires rediscovery; it does not revive that source's old inventory. Historical
snapshots remain available for explicit inspection and diff. Automatic drift
compares scans only within the current source and the same database/schema scope.

**Upgrading an existing catalog:** older releases generated ids without the
profile. Those ids now return `FSNOW-7002`, because another profile's scan may
already have overwritten their cached source. Run `catalog scan` for the intended
profile and use the newly emitted dataset ids in saved commands and any
id-targeted manifest overlays. Existing custom manifest ids remain supported
when their cache records and snapshots agree on the dataset's identity.

Discovery infers field roles from names and types. A non-secret TOML overlay
(`FRANKEN_SNOWFLAKE_MANIFEST`, or `<data dir>/datasets.toml`) confirms or
corrects them per dataset (by `id`, or `database` + `schema` + `object`):
field roles, `rights_class` (an unknown label fails closed to `restricted`),
`default_limit`, `max_rows_without_export`, and `description`. It applies at
read time to `dataset inspect`, `query plan|run --dataset`, and `dataset
profile`; overlaid fields report `role_confidence: overlay`. A field naming a
column the dataset lacks is a usage error with suggestions, a key that looks
like a credential is refused, and `dataset validate-manifest --json` checks the
file against the local store.

```toml
[[datasets]]
database = "ANALYTICS"
schema = "PUBLIC"
object = "EVENTS"
default_limit = 500

[[datasets.fields]]
column = "ACCOUNT_REF"
role = "entity_key"
```

```bash
fsnow dataset describe-operator between --jsonschema
fsnow dataset inspect events_daily --json
fsnow dataset profile events_daily --json
```

### Queries

| Command | What it does |
|---|---|
| `fsnow query plan --profile <profile> --sql <sql> [--allow-multiple-statements] --json` | Validate and explain a read plan or explicitly allowed read-only batch without submitting it; the same batch safety checks apply to planning and execution |
| `fsnow query plan --dataset <id> [--entity <v>] [--from <t>] [--to <t>] [--as-of <t>] [--select a,b] [--filter <json>] [--limit <n>] --json` | Dataset mode: compile pushed-down SQL with positional typed bindings, Time Travel `AT(TIMESTAMP => ...)` for `--as-of`, and an enforced limit, offline from the local snapshot |
| `fsnow query run --profile <profile> --sql <sql> [--limit <rows>] [--role <r>] [--warehouse <w>] [--statement-timeout <s>] [--require-live] [--raw-cells] [--allow-multiple-statements] --json` | Submit a single read statement (SELECT / WITH / SHOW / DESCRIBE / EXPLAIN); every flag is honored or rejected, never silently ignored. `--allow-multiple-statements` runs a batch of reads as one request (`MULTI_STATEMENT_COUNT` = the batch size) and answers each statement in order under `data.statements[]`; a mutation anywhere in the batch, bindings, or an empty statement is refused before any request. Rows are typed (`row_encoding: typed.v1`, see [Result cells](#result-cells)); `--raw-cells` returns the SQL API jsonv2 wire strings instead. Result partitions are fetched in a concurrent window and the fetch stops once `--limit` rows are assembled (`partitions_fetched` and a warning say so). `--require-live` hard-refuses with `FSNOW-3003` unless the envelope is backed by the live transport |
| `fsnow query run --dataset <id> ... --json` | Dataset mode: plan as above, then execute live with the same bindings |
| `fsnow query submit --profile <profile> --sql <sql> [--allow-multiple-statements] [--statement-timeout <secs>] [--role <r>] [--warehouse <w>] [--bindings-env <env-var>] [--query-tag <tag>] [--progress] --json` | Submit one read asynchronously and return a handle for later status/fetch/cancel. Accepted handoff is exit 0; the response reports running/completed separately and includes no rows. A finite server timeout remains in force. An explicitly allowed read batch returns one parent handle. Client credit caps and result-fetch options are refused |
| `fsnow query submit --dataset <id> [--entity <key>] [--from <date>] [--to <date>] [--select <columns>] [--filter <json>] [--limit <rows>] --json` | Submit a catalog dataset asynchronously with the same bound predicates, source authority, session overrides and SQL row limit as `query run --dataset`. The response and receipt identify the dataset and semantic plan |
| `fsnow query recover <receipt-hash> --profile <profile> --sql <original-sql> [--bindings-env <env-var>] [--role <r>] [--warehouse <w>] [--statement-timeout <secs>] [--allow-multiple-statements] --json` | Recover an uncertain raw read using its verified receipt and original SQL API request ID. Exact SQL, typed bindings, authority, session and timeout must match before credentials or provider I/O; the original query tag is restored. Returns an accepted handle without polling. This may execute a read that was not previously executed; write, dataset, completed and known-handle receipts are refused |
| `fsnow query write --profile <profile> --sql <sql> [--bindings-env <env-var>] [--dry-run \| --confirm <token>] --json` | Execute a mutation with optional typed positional parameters; direct once `WRITE_ENABLED` is set, with `--dry-run` as an optional preview (see [Writes](#writes)) |
| `fsnow query --sql <sql> --profile <profile> --json` | Shorthand that maps to `query run` |
| `fsnow query fetch <statement-handle> --profile <profile> [--wait-timeout <secs>] [--limit <rows>] [--offset <rows>] [--raw-cells] [--progress] --json` | Retrieve an existing statement by GET, with bounded polling, typed rows, partition downloads, and ordered batch children. Explicit `--offset` enables bounded pages of one statement or batch child. No SQL submission or implicit remote cancellation |
| `fsnow query status <statement-handle> --profile <profile> [--wait-timeout <secs>] --json` | Make one status observation (plus at most one credential refresh/retry). Running is `ok:true`, `outcome_kind:partial_success`, `data.status:running`, exit 6; completed returns metadata without downloading further partitions |
| `fsnow query cancel <statement-handle> --profile <profile> --json` | POST to the SQL API cancel endpoint for a statement handle with the profile's credentials (live feature) |

Batch plans preserve the original SQL, count statements with the shared SQL
lexer, and report the exact `MULTI_STATEMENT_COUNT` under
`data.guardrails.multi_statement_count`. `data.statements[]` lists each statement
in execution order. The row cap applies to each statement; the result-byte cap
is shared across the entire batch, including its parent response. A mutation,
side-effecting read, empty statement, or batch with bindings is refused before
credential lookup. Planning stays offline and the suggested run command keeps
the explicit batch opt-in:

```bash
fsnow query plan --profile demo-prod --sql 'SELECT 1; SHOW TABLES' --allow-multiple-statements --limit 100 --json
```

The MCP `query_plan` tool accepts the same `allow_multiple_statements: true`
option and returns the same plan and deterministic plan ID.

### Submitting a read for later collection

Use `query submit` when the caller should return after Snowflake accepts the
statement, while the read continues on the server:

```bash
fsnow query submit --profile demo-prod \
  --sql 'SELECT customer_id, SUM(amount) FROM sales GROUP BY customer_id' \
  --statement-timeout 600 --query-tag nightly-read --json
```

Dataset mode also supports asynchronous submission without writing raw SQL:

```bash
fsnow query submit --dataset '<dataset-id>' \
  --entity customer-17 --from 2025-01-01 --to 2025-02-01 \
  --select ORDER_ID,TOTAL --limit 500 \
  --warehouse BACKGROUND_WH --statement-timeout 600 --json
```

Omitting `--profile` uses the profile recorded by the catalog scan, even if a
different global default is configured. An explicit profile mismatch is refused.
The planner compiles the same typed bindings and SQL row limit used by
`query plan` and `query run`, including Time Travel, projection and filter expressions.
Live submission checks that the account, user and role still match the catalog's
authority before sending SQL. The existing interactive row ceiling still applies.

The response and durable receipt retain dataset identity, semantic plan ID,
session settings, guardrails and provenance without echoing binding values.
Failure and uncertain-acceptance receipts retain that safe dataset context
beside the exact prepared-request identity. The byte cap reported for submission
covers its response; later retrieval has its own `query fetch` or `export fetch`
budget. Generated query tags identify `query.submit`; explicit tags and
disabled-tag policies are preserved.
`--limit` is accepted only for datasets because it is pushed into the submitted
SQL. Raw asynchronous reads can use SQL `LIMIT`, and later `query fetch --limit`
controls how many result rows to retrieve. The MCP `query_submit` tool accepts
the same dataset axes as `query_run` through `dataset_id`, exclusive with `sql`.

The command sends `async=true` with a stable request ID for retry recovery. An
accepted response is `ok:true`, `outcome_kind:success`, exit 0, and carries the
validated `statement_handle`. `data.statement_status` says `running` or
`completed`; successful submission does not claim that execution has finished.
`data.accepted_by_snowflake` is true and `data.rows_included` is false. Even an
immediately completed response returns no rows and downloads no later
partitions. `safe_next_commands` supplies the exact `query status`, `query fetch`,
and `query cancel` commands for that handle and profile.

The acceptance wait is bounded by the smaller of 60 seconds and the configured
server timeout plus its 5-second request margin, also respecting any tighter
caller deadline. `--statement-timeout` sets the finite server execution timeout
(1–86400 seconds, else the profile value, else 60); it continues to apply after
handoff. A successful handoff leaves cancellation to the caller through
`query cancel`. Failure or cancellation before handoff retains bounded
idempotent recovery and cleanup.

### Recovering a submission after losing its response

When a network interruption leaves acceptance unknown and no handle was recovered,
the failure receipt retains the original SQL API request ID and exact prepared
request fingerprint. Use that receipt with `query recover` to continue across
CLI invocations:

```bash
fsnow receipt list --profile demo-prod --command-id query.submit --limit 5 --json
fsnow query recover '<receipt-hash>' --profile demo-prod \
  --sql 'SELECT customer_id, amount FROM events WHERE customer_id = ?' \
  --bindings-env ORIGINAL_BINDINGS --statement-timeout 60 --json
```

Supply the original SQL byte for byte and, when it used bindings, the original
typed binding values. A redacted receipt preview cannot reconstruct either.
The resolved account, user, database, schema, role, warehouse and server timeout
must match the recorded request. Restore any original role/warehouse/timeout
overrides as well. Recovery restores the recorded query tag and rejects a new
`--query-tag`, dataset selectors, and row-fetch options.

The operation uses the same request ID with `retry=true`, following
[Snowflake's documented resubmission protocol](https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests#resubmitting-a-request-to-execute-sql-statements).
It can execute a read that the initial attempt did not execute; it is an
execution/recovery operation. A validated handoff returns exit 0 with the
statement handle, `request_id_reused: true`, and `source_receipt_id`. Both
successful recovery and another uncertain failure produce linked receipts, so
the latter can be used for another bounded recovery attempt. SQL and binding
values are not copied into those receipts beyond the existing redacted preview.

Recovery accepts uncertain raw `query.run`, `query.submit`, and `query.recover`
receipts with exact submitted identity and no known handle. Read batches require
`--allow-multiple-statements` again. For a known handle, continue with
`query status`, `query fetch`, or `export fetch`. The MCP `query_recover` tool
uses the same checks and handler, with `receipt_hash` and `sql` as required inputs.

Submission receipts preserve the SQL/request identity and session settings,
record the observed server state, and leave row counts and result completeness
unknown. A running receipt cannot be reused as a completed cached result.
Budget fields distinguish the local submission duration from subsequent server
execution; no execution-credit estimate is claimed. Profiles with `MAX_CREDITS`
must use waited `query run`, because a client cannot keep enforcing that cap
after handing off execution.

Raw mode accepts one side-effect-free read, including typed bindings through
`--bindings-env`. Dataset mode supplies bindings from the planner and refuses
raw binding options. To detach a batch, use `--allow-multiple-statements`
(or MCP `allow_multiple_statements: true`) with unbound read-only SQL.
Fetch its parent handle for all results in order. When it completes at handoff,
`data.statement_handles` and the receipt list the children for selective fetch
or export. Apply row options to `query fetch`.
To retrieve the latest matching rows, pass ordered catalog columns to dataset
queries or exports. Snowflake sorts the filtered rows before applying the limit.

```bash
fsnow query run --dataset "$DATASET_ID" \
  --select EVENT_DATE,ENTITY_ID,VALUE \
  --order-by '[{"column":"EVENT_DATE","direction":"desc"},{"column":"ENTITY_ID"}]' \
  --limit 10 --json
```

Keys are applied left to right. Direction defaults to `asc` and null placement
to `last`. Pass `"nulls":"first"` to override it. Include a unique final key
when ties must have a reproducible order. A sort column may be outside the
projection. MCP accepts the same JSON string in `order_by`.

To get the largest groups by total value, aggregate the filtered dataset in Snowflake:

```sh
franken-snowflake query run --dataset events_daily \
  --summarize '{"group_by":["ENTITY_ID"],"metrics":[{"op":"sum","column":"VALUE","as":"total"},{"op":"count","as":"rows"}]}' \
  --order-by '[{"column":"total","direction":"desc"},{"column":"ENTITY_ID"}]' --limit 10 --json
```

Omit `group_by` to compute one summary for the whole selection. Metrics support
`count`, `count_distinct`, `sum`, `avg`, `min` and `max`. A columnless `count`
counts rows including NULLs. With a column it counts non-NULL values. Source
filters apply before grouping, and the limit applies to output groups.
Use exact group output names or metric aliases in `order_by`. The same
`summarize` JSON string works for MCP query plan, run, submit, and local export.

To keep only groups with at least ten rows, use a `having` predicate inside
`--summarize`. For example, this returns the five largest qualifying groups
by total value.

```sh
fsnow query run --dataset events_daily \
  --summarize '{"group_by":["ENTITY_ID"],"metrics":[{"op":"sum","column":"VALUE","as":"total"},{"op":"count","as":"rows"}],"having":{"column":"rows","op":"gte","value":10}}' \
  --order-by '[{"column":"total","direction":"desc"},{"column":"ENTITY_ID"}]' --limit 5 --json
```

`--filter` selects source rows. `having` selects groups before ordering and
limiting. It uses the same predicate syntax and typed bindings as `--filter`,
including `and`, `or` and `not`. Refer to exact group column names or metric
aliases. An ungrouped source column, unknown output or invalid predicate is
refused before submission. Without `group_by`, the predicate can filter the
whole-selection summary down to zero rows.

The MCP `query_submit` tool uses the same handler: choose `sql` or `dataset_id`.
Dataset axes and `limit` use string parameters; `statement_timeout` is an integer.
It returns an accepted handle as ordinary content, including when cancellation
arrives just after ownership transfers. Pass the handle to `export_fetch` to
collect an artifact without re-executing the query.

The protocol follows Snowflake's [SQL API submission and asynchronous execution
contract](https://docs.snowflake.com/en/developer-guide/sql-api/submitting-requests).

### Retrieving an existing statement

A SQL API statement handle can be inspected or fetched without its original SQL
or a local receipt:

```bash
fsnow query status 01b2c3d4-0000-abcd-0000-000000000001 --profile demo-prod --json
fsnow query fetch 01b2c3d4-0000-abcd-0000-000000000001 --profile demo-prod --limit 5000 --wait-timeout 120 --json
```

Both commands require a live build and the profile's credentials; a warehouse
setting is unnecessary. `query fetch` waits through running responses and reads
the result partitions. It types numeric, boolean, text, and JSON columns using
their metadata. Without verified source evidence, date, time, timestamp, and binary columns retain the original
wire strings with `json_repr: wire` and a warning, because the original request
may have supplied custom output formats. `--raw-cells` keeps every column as
wire strings. A batch handle returns each child's columns and rows in
order under `data.statements[]`, with the row limit applied to each child.
`query status` returns the first accepted status and never downloads later
partitions. Its exit 6 means the statement was observed still running; the MCP
`query_status` tool returns that observation as ordinary content. The companion
MCP tool is `query_fetch`.

For a statement submitted by this connector, pass its original receipt hash to
retain source evidence across the asynchronous handoff:

```bash
fsnow query fetch <statement-handle> --profile demo-prod \
  --source-receipt <submission-receipt-hash> --limit 5000 --json
fsnow export fetch <statement-handle> --profile demo-prod \
  --source-receipt <submission-receipt-hash> --format parquet --out events.parquet --json
```

`query status`, `query fetch`, and `export fetch` verify that receipt's content
hash, indexed metadata, exact statement handle, profile, and original account/user
authority before any provider request. New submission receipts capture the output
format contract from the actual prepared request. When that contract is known,
fetches and CSV/JSONL/Parquet exports preserve typed temporal and binary values;
`--raw-cells` on query fetch still requests wire strings. A supplied receipt that
does not match, is damaged, or predates the authority evidence is refused. Omit
the option to retrieve an older handle conservatively without this evidence.

The response and observation receipt retain the original dataset selection,
plan identity, session and request ID under `source_submission`. Those are source
facts: the current operation still reports zero submitted statements and does
not acquire cancellation ownership or apply the old session. The selected
profile continues to supply the GET credentials. Submission and pagination
follow-up commands retain the source receipt, and the MCP tools accept the same
optional `source_receipt` field.

For a large result, pass an explicit `--offset` to retrieve a page from one
statement. Offsets are zero-based; start with `--offset 0`. The connector reads
the original metadata and only the later partitions intersecting that page,
without downloading preceding partitions or resubmitting SQL:

```bash
fsnow query fetch 01b2c3d4-0000-abcd-0000-000000000001 \
  --profile demo-prod --offset 0 --limit 1000 --wait-timeout 120 --json
```

`data.page` reports `offset`, `limit`, `returned_rows`, `total_rows`,
`has_more`, and `next_offset`. While `has_more` is true, use `next_offset`
with the same statement handle, or run the exact continuation command in
`safe_next_commands`. The continuation retains the page size, wait timeout,
and raw-cell, progress, and live-data requirements. An offset at or beyond the result end returns an empty
page successfully with `has_more: false` and `next_offset: null`.

`truncated` describes whether this response contains the entire original
result, so a final page can have `truncated: true` and `has_more: false`.
Receipts preserve the page coordinates and distinguish rows returned from rows
downloaded in boundary partitions. The same contract is available through
MCP `query_fetch` using an integer `offset`; omitting it keeps the existing
prefix or batch behavior. Page a batch's individual child handles, as a batch
parent has no single ordered row sequence.

`--wait-timeout` bounds this entire local observation, including batch children
and partition downloads (default 60 seconds, range 1–86400). The profile's poll
quota and aggregate result-byte cap also apply. Original SQL, session, request
ID, execution duration, and historical credit cost are unknown; the response
and receipt keep those distinctions explicit. These commands do not probe a
warehouse rate, submit `RESULT_SCAN`, or change the original statement timeout.

Stopping the wait, cancelling the local request, or encountering an error leaves
the remote statement untouched. Use `query status` or `query fetch` again with
the same handle to continue, or explicitly run `query cancel` to request remote
cancellation. Observation receipts record zero submitted statements. Snowflake
SQL failures report `data.provider_failure` with the statement handle, six-digit
provider code, and SQLSTATE when available. A confirmed failure or server timeout
of the requested handle produces `observed_failed` or `observed_timed_out`.
A local error leaves the remote state unknown and produces `observation_failed`.
A child failure identifies that child separately from its batch parent.
Running and completed observations retain their `running` and
`observed_completed` states. The observation timestamp is when the client
checked the handle, so it cannot establish execution age for `receipt refetch`.

Existing-handle recovery validates the profile's credentials and transport
without depending on execution-only settings such as query tags or credit-rate
configuration. Fetch/status retain their relevant retrieval limits; export fetch
uses its effective export byte cap. Explicit cancellation ignores retrieval
limits as well, so a broken query configuration cannot prevent a cancellation
request.

`query cancel` permits one credential refresh for JWT or workload identity after
HTTP 401. Both authenticated exchanges, including transport retries, share a
ten-second request deadline (or a tighter configured/caller bound); refresh does
not restart it. PAT/OAuth credentials cannot refresh during this request. A
terminal authentication rejection returns `FSNOW-2004` (`CredentialExpired`),
retains the statement handle and cancellation audit, and omits the rejection
body. A timeout or local cancellation reports that remote termination is
unconfirmed and preserves the handle for a later status check.

HTTP 200 counts as acknowledgement only when the response contains a valid
cancellation code and any echoed statement handle matches the requested one.
Malformed or unrelated replies leave cancellation unconfirmed. Cancellation
response bodies are omitted from diagnostics, including successful replies.

Once a valid handle and target profile are resolved, acknowledged and
unconfirmed attempts produce a durable receipt and linked audit event. The
envelope supplies `receipt_hash`, `data.audit_event_id`, and exact follow-up
commands; a local storage failure produces a warning. Receipts use
`cancellation_acknowledged` or `cancellation_unconfirmed`, record zero submitted
statements, and leave the original SQL, session, result, and execution time
unknown. The existing statement's final status stays `unknown`; use
`query status` to observe it. A cancellation receipt cannot authorize
`RESULT_SCAN` reuse.

The protocol follows Snowflake's [SQL API reference](https://docs.snowflake.com/en/developer-guide/sql-api/reference).

### Result cells

`query run` (raw SQL and dataset mode), `query fetch`, their MCP tools, and the
`query write` result carry `row_encoding: "typed.v1"` by default. Existing-handle
fetches preserve format-dependent columns as wire strings as described above.
Each column in
`data.columns` has its `type`, `precision`, `scale`, `nullable` and a
`json_repr` that holds for every cell of the column:

| Snowflake type | `json_repr` | Cell |
|---|---|---|
| NUMBER/FIXED, scale 0, precision up to 15 | `integer` | JSON number |
| other NUMBER/FIXED, DECFLOAT | `decimal_string` | exact decimal string (never a float) |
| FLOAT/REAL | `float` | JSON number; `"NaN"`, `"Infinity"`, `"-Infinity"` |
| BOOLEAN | `bool` | `true` / `false` |
| TEXT | `string` | string |
| BINARY | `hex` | hex string |
| DATE | `date` | `"2020-01-01"` |
| TIME | `time` | `"23:01:59.000000000"` |
| TIMESTAMP_NTZ | `timestamp_ntz` | `"2021-01-28T22:09:37.123456789"` (no offset) |
| TIMESTAMP_LTZ | `timestamp_utc` | `"2021-01-28T22:09:37.123456789Z"` |
| TIMESTAMP_TZ | `timestamp_offset` | `"2021-03-19T18:06:59.000000000+01:00"` |
| VARIANT, OBJECT, ARRAY | `json` | the parsed JSON value |
| anything else (GEOGRAPHY, ...) | `wire` | the SQL API string |

SQL NULL is `null`. A column with a cell that does not follow its type's wire
convention (or a VARIANT holding a number a JSON number cannot carry exactly,
such as an integer beyond 64 bits) keeps the wire strings for all of its cells,
`json_repr: "wire"`, and a warning names the column. `--raw-cells` returns
every cell as the SQL API sent it (`row_encoding: "jsonv2.wire"`). The
conventions follow the SQL API documentation, and a live capture confirmed them
on 2026-09-28 (`crates/franken-snowflake-frame/tests/captured/jsonv2-wire-golden.json`,
checked cell by cell against the literals it selected). Local CSV and JSONL exports write DATE, TIME and TIMESTAMP cells in
the same text forms; other cells keep their wire text (JSONL writes numbers and
booleans as JSON literals and VARIANT verbatim).

`query plan` runs offline: it validates the statement, refuses multiple
statements and mutating statements (UPDATE / DELETE / INSERT / MERGE / DDL), and
redacts secret-shaped SQL in its preview; to plan and execute a mutation, use
`query write`. `query run` is the read path: it accepts a single read statement,
applies the same safety check, then dispatches to the live transport when the
`live` feature is compiled and credentials are present; otherwise it refuses
cleanly with a typed envelope rather than substituting fixture or empty data. To
mutate data, use `query write`. Live read results are capped into the envelope
(with a `truncated` flag and a warning); full extraction uses a Snowflake-side
`LIMIT` or `COPY INTO`.

```bash
fsnow query plan --profile demo-prod --sql "select * from events limit 10" --json
fsnow query run  --profile demo-prod --sql "select current_version()" --json
fsnow query cancel 01b2c3d4-0000-abcd-0000-000000000001 --profile demo-prod --json
```

Every successful live execution stamps the envelope's `receipt_hash` with the
BLAKE3 content address of a query receipt written to the local store, together
with per-partition evidence and an append-only audit event; `receipt show
<hash>` reads it back. `budget_consumed.polls` and `duration_ms` are measured.

### Writes

`query write` executes INSERT, MERGE, UPDATE, DELETE, and COPY INTO against
the live account (the SQL API does not support `PUT`/`GET` file transfer, so
local files reach a stage through another client). Data writes are frictionless by default: once a profile sets
`WRITE_ENABLED`, a bare `query write` executes the statement and returns the live
execution receipt. `write` is a top-level alias for `query write`.

`--bindings-env <name>` reads the same typed positional JSON used by read
queries. Values stay separate from SQL and are submitted through the SQL API
`bindings` object. For example:

```bash
export EVENT_WRITE_BINDINGS='{"1":{"type":"FIXED","value":"42"},"2":{"type":"TEXT","value":"ready"}}'
fsnow query write --profile demo-prod \
  --sql 'insert into events (id, status) values (?, ?)' \
  --bindings-env EVENT_WRITE_BINDINGS --json
```

Positions must be contiguous from `1`, and each entry must contain string
`type` and `value` fields. The command validates the existing SQL API type and
value rules before submission. Dry-run output reports only positions and types;
its confirmation command reuses the environment variable name. Changing any
position, type or exact value after a dry run invalidates its token, even when
the SQL is unchanged. Parameter values are never interpolated into SQL or
stored in plans, confirmation records, or audit events. A statement can still
return its own values as result rows.

1. **Enable writes for the profile.** Data writes are off until you opt in per
   profile:

   ```bash
   export FRANKEN_SNOWFLAKE_DEMO_PROD_WRITE_ENABLED=true
   ```

2. **Run the mutation.** With the `live` feature and credentials present, the
   connector submits the statement directly and returns a `data_source = "live"`
   execution receipt with the statement handle and rows affected. No dry-run or
   confirmation token is required.

   ```bash
   fsnow query write --profile demo-prod \
     --sql "insert into events (id) select 1" --json
   ```

3. **Preview first (optional).** `--dry-run` plans the statement and executes
   nothing (exit 0). The envelope reports `statement_kind`, `safety_class`, and a
   `required_confirmation_token` such as `confirm:insert:<id>`. The id is random
   (it reveals nothing about the SQL) and the dry run is recorded in the local
   store, so `--confirm <token>` executes only the exact statement and typed
   parameters on that profile and resolved account/user/warehouse/database/schema/role,
   within 15 minutes (`<PREFIX>_WRITE_TOKEN_TTL_SECONDS`), and only once: after
   the write completes the token is spent. A confirmed write submits the id as
   the SQL API `requestId` with `retry=true`, so replaying the same `--confirm`
   after a lost response returns the first result instead of writing twice. A
   supplied token is always checked, also in the default mode.

   ```bash
   fsnow query write --profile demo-prod \
     --sql "insert into events (id) select 1" --dry-run --json

   fsnow query write --profile demo-prod \
     --sql "insert into events (id) select 1" \
     --confirm confirm:insert:<id> --json
   ```

**Cautious mode (opt-in).** A profile can require the dry-run to confirm ceremony
on every write by setting `WRITE_REQUIRE_CONFIRM=true`. A bare `query write` then
refuses and tells you to `--dry-run` first, and execution requires the exact
`--confirm <token>`:

```bash
export FRANKEN_SNOWFLAKE_DEMO_PROD_WRITE_REQUIRE_CONFIRM=true
```

DDL (CREATE / ALTER / DROP / TRUNCATE / GRANT / REVOKE) needs a second opt-in on
top of `WRITE_ENABLED`; once set, DDL also executes directly (subject to
`WRITE_REQUIRE_CONFIRM` like everything else):

```bash
export FRANKEN_SNOWFLAKE_DEMO_PROD_WRITE_ALLOW_DDL=true
```

`CALL`, `EXECUTE IMMEDIATE` and `EXECUTE TASK` can run DDL and `GRANT` inside
the procedure, so they need `WRITE_ALLOW_PROCEDURES=true`; `COPY INTO` an
external URL (`'s3://...'`, `'gcs://...'`, `'azure://...'`) moves data outside
Snowflake and needs `WRITE_ALLOW_EXTERNAL=true` (unloads to `@stage` stay
ordinary writes). `WRITE_ALLOWED_KINDS=insert,merge,...` restricts a profile to
the listed statement kinds. Statements the SQL API cannot run as a single
statement (`PUT`, `GET`, `USE`, `ALTER SESSION`, `BEGIN`/`COMMIT`/`ROLLBACK`,
`SET`) are refused. A `COPY` with inline `CREDENTIALS` gets a warning to use a
storage integration instead (the key values are redacted in every output). Every write attempt is recorded on the append-only local
audit log (dry run, refusal, submission, result), and a write does not proceed
when the store cannot take the record.

Typed refusals keep the write path honest:

| Code | Meaning |
|---|---|
| `FSNOW-3007` | Writes are not enabled for the profile; set `<PREFIX>_WRITE_ENABLED=true` |
| `FSNOW-3008` | A confirmation token is missing (with `WRITE_REQUIRE_CONFIRM=true`) or does not match: no recorded dry run, changed SQL/parameters/profile/target settings, expired, or already used; run `--dry-run` again |
| `FSNOW-3009` | The statement is DDL and DDL is not opted in; set `<PREFIX>_WRITE_ALLOW_DDL=true` |
| `FSNOW-3010` | The SQL API cannot run this statement as a single statement (`PUT`/`GET`, `USE`, `ALTER SESSION`, transactions, `SET`) |
| `FSNOW-3011` | A procedure or external unload without its opt-in; set `<PREFIX>_WRITE_ALLOW_PROCEDURES` or `<PREFIX>_WRITE_ALLOW_EXTERNAL` |
| `FSNOW-3001` | The statement kind is not in the profile's `WRITE_ALLOWED_KINDS`, or the local audit log cannot be written |
| `FSNOW-2003` | A required credential handle is missing |

Without the `live` feature or without credentials, `query write` refuses cleanly
with a typed envelope (the write is authorized, but the execution rung reports
that live transport and credentials are required); it never fakes an execution.

### Receipts and export

| Command | What it does |
|---|---|
| `fsnow catalog relates <profile> <object> [--depth <n>] --json` | What relates to a catalog object (a node key, dataset id, or `DB.SCHEMA.OBJECT[.COLUMN]`, case-insensitive) within `--depth` hops, offline from the local snapshot; an unknown object is `FSNOW-7002` with suggestions |
| `fsnow catalog search <profile> "<words>" [--limit <n>] [--database <db>] [--schema <schema>] --json` | Search the current scoped catalog offline. With `--features frankensearch`, rank indexed metadata by BM25 and expose `lexical_score`, `rank`, and a snippet alongside field matches. Other builds use keyword scoring. `search_engine` and `ranked_by` identify the active ranking, and an index failure produces an explicit warning with keyword results from the same current inventory. No matches is an empty success |
| `fsnow catalog lineage <profile> <object> --up\|--down --json` | Dependency lineage, transitively: `--up` follows sources and references, `--down` follows their dependents. Exact foreign-key column mappings work with `DB.SCHEMA.OBJECT.COLUMN` or a stable node key, including composite keys and referenced columns outside the scanned database. Each node carries its depth and the edge kind that reached it. Table-level dependencies remain available; containment is not lineage. A snapshot scanned before the relation pass says so in a warning |
| `fsnow catalog cycles <profile> --json` | Dependency cycles in the catalog graph |
| `fsnow receipt list --profile <p> [--command-id query.submit] [--limit 10] --json` | Recover recent receipt IDs and statement handles from this profile’s local history, even if the original CLI output was lost. |
| `fsnow receipt list --profile <p> --statement-handle <handle> --json` | Recover this statement’s locally recorded submissions and observations, newest first. Each entry links to its own receipt by hash. |
| `fsnow receipt show <receipt-hash> --json` | Look up a content-addressed query receipt, its partition evidence, recorded exports, and audit events. |
| `fsnow receipt show --trace-id=<id> --json` | Recover the receipt from a failure crashpack's replay command, offline. If several receipts share the trace, the response lists their hashes. |
| `fsnow receipt refetch <receipt-hash> [--profile <p>] [--limit <rows>] [--raw-cells] --json` | Re-read a completed statement's rows from Snowflake's result cache (`RESULT_SCAN` on the receipt's query id, kept about 24 hours) without running it again; an older receipt is refused (`FSNOW-7001`), an unknown one is `FSNOW-7002` (live feature) |
| `fsnow export plan [--profile <p>] --dataset <id>\|--sql <select>\|--query-id <id> --location @stage/path [--format csv\|jsonl\|parquet] [--compression none\|gzip\|snappy] [--header false] [--overwrite] [--single] [--max-file-size <bytes>] --json` | Build a content-addressed `COPY INTO <stage>` plan without provider requests. Dataset selections and bound raw queries include their exact source identity and a command that preserves the selection and binding handle |
| `fsnow export copy [--profile <p>] --dataset <id>\|--sql <select>\|--query-id <id> --location @stage/path [--format csv\|jsonl\|parquet] [--dry-run\|--confirm <token>] [--statement-timeout <secs>] --json` | Unload directly to a stage through the existing write policy, confirmation, execution and audit path. Supports semantic dataset selections, typed raw bindings, and session overrides; requires a write-enabled profile and live transport for execution |
| `fsnow export run [--profile <p>] --dataset <id>\|--sql <select>\|--query-id <id> --format csv\|jsonl\|parquet\|frame [--compression none\|snappy\|gzip] --out <path> [--overwrite] [--max-rows <n>] [--progress] --json` | Run a read live and write a content-addressed local CSV/JSONL/Parquet/frame artifact (live feature; frame requires `--features frankenpandas`). CSV, JSONL, and Parquet stream to an atomic temporary file as partitions arrive; a result over `--max-rows` (default 1000000) is refused with no file left. `--progress` (also on `query run`) writes one JSON object per statement event (`submitted`, `polled`, `partition_fetched` with rows and bytes, `completed`) to stderr; stdout stays the single envelope. An existing file is replaced only with `--overwrite` (atomically, via rename); a symlink or non-file target is refused. The envelope reports `resolved_path` and `overwrote` |
| `fsnow export fetch <statement-handle> [--profile <p>] --out <path> [--format csv\|jsonl\|parquet] [--compression none\|snappy\|gzip] [--max-rows <n>] [--wait-timeout <secs>] [--overwrite] [--progress] --json` | Stream an existing handle directly into a verified local artifact using GET requests. Requires no SQL submission or warehouse/session setting. Local timeout, cancellation, or a failed download leaves the remote statement unchanged and does not publish a partial file |

```bash
fsnow export plan --profile demo-prod --sql "select * from events" --location @my_stage/exports/run_001 --format jsonl --json
fsnow export plan --dataset <dataset-id> --from 2024-01-01 --to 2024-12-31 --select EVENT_DATE,VALUE --location @my_stage/exports/year --format parquet --json
fsnow export copy --dataset <dataset-id> --from 2024-01-01 --to 2024-12-31 --select EVENT_DATE,VALUE --location @my_stage/exports/year --format parquet --dry-run --json
fsnow export run --profile demo-prod --sql "select * from events limit 1000" --format csv --out events.csv --json
fsnow export run --profile demo-prod --sql "select * from events" --format jsonl --compression gzip --out events.jsonl.gz --json
fsnow export run --dataset <dataset-id> --from 2024-01-01 --to 2024-12-31 --select EVENT_DATE,VALUE --max-rows 2000000 --format parquet --out events.parquet --json
fsnow export fetch 01b2c3d4-0000-abcd-0000-000000000001 --profile demo-prod --format parquet --out events.parquet --max-rows 2000000 --wait-timeout 300 --json
fsnow receipt show 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 --json
```

`export plan --dataset` and `export copy --dataset` share the semantic query
compiler: entity and date predicates, `--as-of`, projections, `--filter`,
`--summarize` (including HAVING), and `--order-by` retain quoted identifiers and
typed bindings. The recorded catalog profile, database and schema determine the
source, and execution checks the current profile authority before submitting.
An export without `--limit` unloads the full matching selection; it does not
inherit the interactive default limit or the local export's `--max-rows` bound.
An explicit dataset `--limit` is a bound SQL limit on the unloaded rows. The
client row and byte budgets apply separately to COPY's response metadata.

`export copy` follows the same profile policy as `query write`: writes start
disabled, `--dry-run` records an exact preview without provider requests, and
`--confirm` consumes its token only through the authorized execution path.
`WRITE_REQUIRE_CONFIRM=true` requires that preview/confirmation sequence.
The token binds the source plan, exact parameter values, stage destination,
format options and execution settings; changing any of those requires a new
preview. Receipts retain the source identity and binding types without storing
the bound values. `--role`, `--warehouse`, `--statement-timeout` and
`--query-tag` are supported, and raw SQL accepts `--bindings-env`.
The MCP tools `export_plan` and `export_copy` expose the same handlers and
selection fields. A basic unbound SQL-only plan retains its existing
`query write` execution recipe for compatibility.

Server-side JSONL plans construct one object per source row with
[`OBJECT_CONSTRUCT_KEEP_NULL(*)`](https://docs.snowflake.com/en/sql-reference/functions/object_construct_keep_null),
using the result column names as keys and retaining SQL NULL-valued fields.
This works for relational `--sql` queries and `--query-id` results, matching
local JSONL's row structure. A single VARIANT column is now nested under its
column name instead of being emitted as the whole record. Quote column aliases
to preserve their case; Snowflake controls the order of object keys. Source SQL
may include comments and one trailing semicolon; the planner removes surrounding
comments and that terminator before safely nesting the single read query.

[Snowflake-side format options](https://docs.snowflake.com/en/sql-reference/sql/copy-into-location)
differ from local export codecs: CSV/JSONL plans accept `none` (the default) or
`gzip`, while Parquet plans accept `none` (the default) or `snappy`. Unsupported
pairs are refused before producing an execution command. `--header true` (the
default) includes CSV headings and preserves Parquet column names;
`--header false` asks Snowflake for generic Parquet column names. Local Parquet
continues to support gzip compression.

Catalog indexes bind the exact profile, snapshot provenance, and scoped metadata
contents. Changing a comment, switching scopes, or replacing a snapshot rebuilds
the affected index even if its snapshot ID is reused. Builds publish a new
immutable version after it can be queried, so concurrent readers retain their
current files. The v1 hit's original integer `score` remains the keyword match
explanation; use `rank` and `lexical_score` when `ranked_by` is `lexical_score`.

Local dataset exports use the same semantic planner as `query run --dataset`: `--entity`,
`--from`, `--to`, `--as-of`, `--select`, and `--filter` retain typed bindings and
quoted catalog identifiers. The dataset's recorded profile, database, and schema
select the source; an explicit conflicting `--profile` is refused before submission.
The global default profile does not redirect a dataset export.

Without `--limit`, the export requests all matching rows up to an overflow probe
of `--max-rows + 1`. If more than `--max-rows` rows match, it refuses with no
published partial file. It does **not** silently reuse the manifest's small
interactive default. Use `--limit N` to deliberately export a smaller selection;
`N` must not exceed `--max-rows`. CSV, JSONL (including gzip), and Parquet consume
validated raw partitions without retaining an additional owned string for every
cell. Frame output remains a materialized result.

Successful dataset exports include `dataset_id`, `dataset_plan_id`, and
`dataset_limit` (null when the whole matching selection was requested), alongside
the artifact's verified content hash and durable query receipt. The MCP
`export_run` tool accepts `dataset_id` and the same selection fields; its output
remains confined to the server's export directory.


Local CSV and JSONL accept `--compression none` (the default) or `gzip`.
Gzip encoding streams with the rows; `bytes_written` and the BLAKE3 content
address cover the complete compressed file, including its trailer. Export
receipts and the downstream adapter report `content_encoding: "gzip"`, so a
reader can select the decoder without guessing from the filename. Parquet
supports `snappy` (the default), `gzip`, or `none` as its internal page codec;
frame output accepts `none`. Unsupported combinations are refused before a
statement is submitted. Oversized or incomplete text results leave the existing
destination intact, including when `--overwrite` was requested.

Use `export fetch` after `query submit` when results should go straight to a file.
It attaches to the returned handle, waits through running responses, and streams
completed partitions through the same bounded writers as `export run`.
`--wait-timeout` bounds the entire observation and download (default 60 seconds,
range 1–86400); `--max-rows` and the profile's `EXPORT_MAX_BYTES` ceiling reject
oversized results. An expired local wait can be retried with the same handle. Remote
execution stops only through an explicit `query cancel` or its original server
execution timeout. Batch parent handles are refused; export each child separately.

To check a downloaded or moved artifact, use the ID in `data.export_receipt.export_id`:
`fsnow export verify <export-id> --file ./download.csv.gz --json`. Verification
reads the file incrementally and compares its stored bytes, including any gzip
trailer, with the length and BLAKE3 digest in the local export ledger.
The MCP tool `export_verify` accepts a relative file under the exports directory.

Existing handles alone do not reveal the original session's output-format settings.
Without a source receipt proving that contract, passive exports preserve temporal and binary cells as their original
wire strings, including UTF8 columns in Parquet, and report the original and
exported types. They do not guess a timestamp or binary encoding. Their receipts
record the observed handle, retrieved partitions, and artifact hash without
claiming those original facts as properties of the current observation. With
`--source-receipt`, verified original SQL-preview, dataset, session and request
evidence is retained separately under `source_submission`. Historical execution
cost remains unknown. Observation receipts are excluded from execution-result
cache candidates.

Receipts, audit events, catalog snapshots, and dataset manifests live in an
append-only JSONL store under the platform data directory
(`~/.local/share/franken-snowflake`, `~/Library/Application Support/franken-snowflake`,
or `%APPDATA%\franken-snowflake`); `FRANKEN_SNOWFLAKE_DATA_DIR` overrides it.
`doctor` reports the resolved directory.

### Text search

With `--features frankensearch` (and `live` for `text index`), the text of a
query result can be indexed locally and searched offline: filings, transcripts,
notes, support tickets, any column of prose. Retrieval is Frankensearch's hash
and lexical (Tantivy BM25) tiers only; nothing downloads a model. <!-- claim:text-search -->

| Command | What it does |
|---|---|
| `fsnow text index --profile <p> --sql <select> --column <COL> [--column <COL>]... [--id-column <COL>] --name <index> [--max-rows <n>] --json` | Run one read statement live (the same guard, receipt and `--max-rows` bound as `export run`) and index every non-null, non-blank cell of the named columns. Each document keeps its row, column, `--id-column` value, and the statement's receipt hash. An unknown column is a usage error that lists the result's columns and points at `receipt refetch`, so the rows need not be read again. A rebuild of the same name replaces what `text search` reads; the older version stays on disk under `<data dir>/text-indexes/<name>/` and can be retrieved explicitly with `text fetch --version`. Query text carries no rights label, so documents are `restricted` |
| `fsnow text search <index> "<words>" [--limit <n>] --json` | Rank the index's documents by the query, offline. Each hit has its row, column, id, a snippet of at most 240 characters around the first query word, and a rights class; `data.source` names the receipt, statement handle and SQL preview the text came from. Nothing matching is an empty success; a missing index is `FSNOW-7002` naming `text index` |
| `fsnow text fetch <index> <handle> [--version <version>] [--max-chars <n>] --json` | Retrieve the stored text behind a search hit offline, with its complete receipt/query/row/column provenance and rights class. Defaults to the current index version; pass the version from a search result to retrieve that immutable version after a rebuild. Returns at most 65,536 Unicode characters by default (explicit maximum 1,000,000), after shared secret redaction. `text_chars`, `returned_chars`, `truncated`, and `text_redacted` describe the returned text; a bounded prefix is `partial_success`. Missing or foreign handles are typed errors, and older versions are never selected implicitly |

```bash
fsnow text index --profile demo-prod --sql "select ticket_id, body from support.tickets where opened_at > dateadd(day, -30, current_date)" --column BODY --id-column TICKET_ID --name tickets --json
fsnow text search tickets "refund policy" --limit 5 --json
# Use the handle and version returned by search.
fsnow text fetch tickets '<handle>' --version '<version>' --max-chars 200000 --json
```

### MCP and TUI

| Command | What it does |
|---|---|
| `fsnow mcp serve --stdio` | Serve the read verbs as MCP tools over stdio (requires the `mcp` feature) |
| `fsnow mcp serve --http <addr> [--allow-origin <origin>]... [--allow-tool <tool>]... [--allow-remote]` | Serve over HTTP at `/mcp`; requires a bearer token in `FRANKEN_SNOWFLAKE_MCP_TOKEN` (at least 32 characters), checks `Host` and `Origin`, binds loopback only unless `--allow-remote`, and exposes only read-only tools unless `--allow-tool` names more |
| `fsnow tui --profile <profile>` | Interactive catalog browser + query planner (FrankenTUI) over the profile's latest local snapshot; needs a build with `--features tui` and a real terminal (a non-TTY invocation refuses typed instead of hanging). With `--features live`, submitting a planned query executes it through the same live path as `query run` on a background task: the UI stays live, the progress pane follows the statement (handle, partitions, rows), Esc on the progress pane cancels it (SQL API remote cancel included), and results land in the log pane; without `live`, submit logs a typed pointer to `query run` |

```bash
fsnow mcp serve --stdio
FRANKEN_SNOWFLAKE_MCP_TOKEN=<32+ char secret> fsnow mcp serve --http 127.0.0.1:3000
fsnow tui --profile demo-prod
```

`--stdio` and `--http` are mutually exclusive. See the
[MCP surface](#mcp-surface) section for the tool roster and the HTTP security
model.

### Note on shell completions

The CLI does not currently expose a `completions` subcommand. Agents and
installer scripts should discover commands and flags through `fsnow capabilities
--json` rather than a generated completion file.

---

## Configuration

A profile is a stable, lowercase-ish handle (1 to 128 ASCII letters, digits,
dot, dash, or underscore). Profiles carry no secrets. Instead, each profile maps
to a set of environment-variable handles, and the live transport reads those at
request time.

### Env-var naming

A profile name is uppercased and its dots, dashes, and underscores are
normalized to `_`, then prefixed with `FRANKEN_SNOWFLAKE_`. The profile
`demo-prod` therefore uses the prefix `FRANKEN_SNOWFLAKE_DEMO_PROD`.

| Handle | Purpose |
|---|---|
| `<PREFIX>_ACCOUNT` | Snowflake account identifier (`orgname-account_name`, underscores allowed, or a locator such as `xy12345.us-east-2.aws`) or the full account URL; China-region locators (`xy12345.cn-northwest-1.aws`) resolve to `snowflakecomputing.cn` |
| `<PREFIX>_USER` | Snowflake user |
| `<PREFIX>_AUTH` | Auth lane: `pat`, `oauth_bearer`, or `key_pair_jwt` |
| `<PREFIX>_WAREHOUSE` | Warehouse for submitted statements |
| `<PREFIX>_DATABASE` | Optional default database (overridden by `--database`) |
| `<PREFIX>_SCHEMA` | Optional default schema (overridden by `--schema`) |
| `<PREFIX>_ROLE` | Optional role |
| `<PREFIX>_MAX_POLLS` | Optional poll budget (default 120) |
| `<PREFIX>_MAX_RESULT_BYTES` | Aggregate decompressed SQL API result-byte ceiling for a request or batch (default 104857600 / 100 MiB); positive integer, including result JSON metadata and wrappers |
| `<PREFIX>_EXPORT_MAX_BYTES` | Optional independent byte ceiling for local exports; falls back to MAX_RESULT_BYTES, then 100 MiB. Raise explicitly for larger streamed exports |
| `<PREFIX>_STATEMENT_TIMEOUT_SECONDS` | Optional SQL API statement timeout in seconds (default 60; `--statement-timeout` overrides per run). The client also cancels a statement still running 5 s past it (outcome `timeout`, remote cancel sent) |
| `<PREFIX>_MAX_CREDITS` | Optional advisory credit cap per request, e.g. `0.05`. A statement whose estimate reaches it is cancelled (outcome `cancelled`, cancel kind `CostBudget`, remote cancel sent), and a query is refused before it is submitted when resuming a suspended warehouse (billed 60 s at least) would already exceed it. The estimate is the warehouse's rate times execution time; Snowflake's bill (other queries, extra clusters) can differ, and the statement timeout stays the enforceable guard |
| `<PREFIX>_WAREHOUSE_CREDITS_PER_HOUR` | Optional warehouse rate for `MAX_CREDITS`. Without it the rate comes from `SHOW WAREHOUSES` (published Gen1 standard rates: X-Small 1 credit/hour, doubling per size); Gen2 and Snowpark-optimized warehouses have no published per-size rate, so they need this set |
| `<PREFIX>_PARTITION_CONCURRENCY` | Optional partition fetch window, 1-16 (default 4): how many result partitions are downloaded at once; assembly stays in order |
| `<PREFIX>_QUERY_TAG` | Optional. Unset: every live statement carries `QUERY_TAG = fsnow:<command_id>:<request_id>`, so Snowflake's query history ties back to the envelope and its receipt; a value fixes the tag for the profile; `off` sends none. `--query-tag` overrides it per run |
| `<PREFIX>_EXPORT_MAX_ROWS` | Optional row limit for `export run` (default 1000000; `--max-rows` overrides per run): a larger result is refused (`FSNOW-3004`) and leaves no file |
| `<PREFIX>_READ_ONLY_EXPECTED` | Set to `true` on a read profile to make `profile doctor --online` fail (`FSNOW-2002`, exit 3) when the role can write or its grants cannot be fully checked; without it a write-capable role on a read profile is a warning. Give each read profile a read-only role: Snowflake's RBAC is the enforceable guard, the client-side SQL check is a second line |
| `<PREFIX>_CA_BUNDLE` | Optional path to a PEM CA bundle, for a proxy that re-signs TLS traffic: the server certificate must chain to this bundle instead of the OS trust store. An unreadable bundle, or one without a certificate, is `FSNOW-2002`, never a fallback to the OS store. Connections on this path are not pooled |
| `<PREFIX>_WRITE_ENABLED` | Set to `true` to enable data writes (DML, COPY INTO) for the profile; a bare `query write` then executes directly |
| `<PREFIX>_WRITE_REQUIRE_CONFIRM` | Set to `true` to require the dry-run to confirm ceremony on every write (cautious opt-in); a bare `query write` refuses until you `--dry-run`, then `--confirm <token>` |
| `<PREFIX>_WRITE_ALLOW_DDL` | Set to `true` to additionally allow DDL (CREATE/ALTER/DROP/TRUNCATE/GRANT/REVOKE) through `query write` |
| `<PREFIX>_WRITE_ALLOW_PROCEDURES` | Set to `true` to allow `CALL`, `EXECUTE IMMEDIATE`, `EXECUTE TASK` (they can run DDL/GRANT inside) |
| `<PREFIX>_WRITE_ALLOW_EXTERNAL` | Set to `true` to allow `COPY INTO '<scheme>://...'` unloads outside Snowflake |
| `<PREFIX>_WRITE_ALLOWED_KINDS` | Optional comma-separated statement kinds this profile may write (`insert,merge,update,delete,copy_into_table,...`); an unknown kind is a profile error |
| `<PREFIX>_WRITE_TOKEN_TTL_SECONDS` | Lifetime of a dry-run confirmation token (default 900) |

The result-byte allowance counts decompressed successful SQL API response
bodies, including metadata and JSON wrappers, across every partition and every
statement in a batch. Exceeding it returns `FSNOW-3005` before the offending
response reaches a row consumer; failed local exports leave no new artifact.
Receipts report the configured allowance and accepted bytes (the rejected body
is excluded). This is an aggregate result-volume limit, not an exact heap limit:
the current bounded partition window may already have been downloaded. Larger
exports can set `EXPORT_MAX_BYTES` without increasing interactive query limits.

### Global environment variables

These apply across profiles rather than to a single profile prefix.

| Variable | Purpose |
|---|---|
| `FRANKEN_SNOWFLAKE_DEFAULT_PROFILE` | Default profile used when `--profile` (or the positional `<profile>`) is omitted. Set it once to make `--profile` optional on every command; an explicit profile always wins. |
| `FRANKEN_SNOWFLAKE_DATA_DIR` | Override the local store directory (receipts, audit log, catalog snapshots, dataset manifests). |

```bash
# Make --profile optional for the rest of the session.
export FRANKEN_SNOWFLAKE_DEFAULT_PROFILE=demo-prod
fsnow query plan --sql "select 1" --json   # resolves to demo-prod
```

### Secret handles by auth lane

The secret value is referenced by env-var name and resolved at request time; it
is never stored in config and never read into a diagnostic message.

| Auth lane (`<PREFIX>_AUTH`) | Secret handle(s) |
|---|---|
| `pat` (programmatic access token) | Exactly one of `<PREFIX>_PAT` or `<PREFIX>_PAT_FILE` |
| `oauth_bearer` | Exactly one of `<PREFIX>_OAUTH_BEARER` or `<PREFIX>_OAUTH_BEARER_FILE` |
| `key_pair_jwt` | `<PREFIX>_PRIVATE_KEY_PEM`, optional `<PREFIX>_PRIVATE_KEY_PASSPHRASE`, optional `<PREFIX>_JWT_VALIDITY_SECONDS` |
| `workload_identity` | `<PREFIX>_WIF_PROVIDER`, exactly one of `<PREFIX>_WIF_TOKEN` or `<PREFIX>_WIF_TOKEN_FILE`, optional `<PREFIX>_WIF_REFRESH_BEFORE_EXPIRY_SECONDS` |

For a mounted PAT or OAuth bearer, set the `_FILE` handle to a regular UTF-8 file containing one token (up to 64 KiB). A trailing newline is accepted. On a 401, the client reopens the configured path and retries within the existing request budget if the token changed. This supports secret volumes that rotate by replacing a symlink. Offline profile checks inspect the configuration without opening the file.

Authentication supports programmatic access tokens, key-pair JWT, OAuth bearer
tokens, and direct workload identity federation. The workload identity path uses
Snowflake's documented `WIF.<provider>.<token>` SQL API bearer protocol. The
workload supplies the provider attestation; no OAuth token exchange or cloud SDK
is involved. Normal profiles reject legacy exchange URL, scope, and client
settings before reading credentials or opening a socket.

Workload identity rereads its configured environment handle or projected token
file before expiry and once after an unauthorized response, within the driver's
existing retry limit. A missing, malformed, unsigned, oversized, or expired
replacement token is refused. Tokens and token-file paths remain out of
authentication diagnostics and receipts. The implementation has no-account
regression coverage; credentialed provider verification remains outstanding.

The bearer is re-derived before every SQL API request, so a key-pair JWT that
approaches its validity window during a long poll is re-signed before the next
`GET` rather than failing. If the API still answers `401`, the JWT lane re-signs
exactly once and retries the same step; PAT and OAuth cannot re-sign, so a `401`
becomes a typed `credential_expired` error (with a remote cancel of the orphaned
statement when a handle exists). Account identifiers in JWT claims follow the
Snowflake rules: locator forms drop the region/cloud labels
(`xy12345.us-east-1.aws` becomes `XY12345`) while organization forms keep both
halves (`myorg.prod2` becomes `MYORG-PROD2`).

### Example: a live PAT profile with writes enabled

```bash
export FRANKEN_SNOWFLAKE_DEMO_PROD_ACCOUNT="xy12345.us-east-1"
export FRANKEN_SNOWFLAKE_DEMO_PROD_USER="SVC_AGENT"
export FRANKEN_SNOWFLAKE_DEMO_PROD_AUTH="pat"
export FRANKEN_SNOWFLAKE_DEMO_PROD_WAREHOUSE="COMPUTE_WH"
export FRANKEN_SNOWFLAKE_DEMO_PROD_PAT="..."   # resolved at request time, never logged

# Allow data writes (DML/COPY INTO); a bare `query write` then executes directly:
export FRANKEN_SNOWFLAKE_DEMO_PROD_WRITE_ENABLED=true

# Confirm the handles are present (no network, no secret read):
fsnow profile validate demo-prod --json

# With a live build, probe connectivity without emitting any secret:
fsnow profile doctor demo-prod --online --json
```

### Example: a keyless workload with a rotating OIDC token file

Configure the Snowflake service user's workload identity and arrange for the
workload's identity provider to refresh the projected token file. Then use:

```bash
export FRANKEN_SNOWFLAKE_WORKLOAD_ACCOUNT="myorg-myaccount"
export FRANKEN_SNOWFLAKE_WORKLOAD_USER="SVC_WORKLOAD"
export FRANKEN_SNOWFLAKE_WORKLOAD_AUTH="workload_identity"
export FRANKEN_SNOWFLAKE_WORKLOAD_WAREHOUSE="COMPUTE_WH"
export FRANKEN_SNOWFLAKE_WORKLOAD_WIF_PROVIDER="oidc"
export FRANKEN_SNOWFLAKE_WORKLOAD_WIF_TOKEN_FILE="/run/identity/token"
fsnow profile validate workload --json
fsnow query run --profile workload --sql "select current_version()" --json
```

`WIF_PROVIDER` is required and accepts `aws`, `azure`, `gcp`, or `oidc`. Set
exactly one of `<PREFIX>_WIF_TOKEN` or `<PREFIX>_WIF_TOKEN_FILE`; the existing
`OIDC_TOKEN` and `OIDC_TOKEN_FILE` names are accepted as source aliases, with
conflicting sources refused. The optional `WIF_REFRESH_BEFORE_EXPIRY_SECONDS`
window is 0–3600 seconds and defaults to 60. Files must contain one signed JWT
attestation and are limited to 64 KiB. Snowflake verifies the signature and
configured identity; local checks validate token shape and expiration.

The connector consumes tokens supplied by the workload. It does not fetch
credentials from AWS, Azure, GCP, or Kubernetes metadata services. Provider token
requirements and service-user setup are described in the
[official SQL API authentication guide](https://docs.snowflake.com/en/developer-guide/sql-api/authenticating#using-workload-identity-federation)
(consulted 2026-12-01).

### Offline contracts and live data

The default build links no live transport. Discovery, self-description, profile
validation, offline `query plan`, `dataset describe-operator`, and `query write`
previews (`--dry-run`, once a profile sets `WRITE_ENABLED`) all work with no
credentials. The live data-plane verbs (`catalog scan`, `catalog graph` live
source, `query run`, `query write` execution, `profile doctor --online`) require
the `live` feature at build time and the profile's credential handles at run
time. When the feature is present but a handle is missing, the command returns a
typed credential error (exit 3); it never silently returns empty or fixture
data. On success, the envelope carries `data_source = "live"` and the real
statement handle.

---

## Architecture

```text
        agent or human
              |
              v
  franken-snowflake / fsnow CLI  ==  mcp serve  (shared handlers, one contract)
              |
   offline agent surface (no credentials needed)
   onboard · capabilities · robot-docs · agent-handbook · doctor · selftest
   profile validate · profile doctor · dataset describe-operator
   query plan (raw SQL or --dataset) · query write (dry-run) · export plan
   from the local store: catalog graph · dataset inspect · dataset profile · receipt show
              |
              v
   franken-snowflake-core
   envelope · capabilities · outcome/exit · error registry · ids
   guardrails (cost/safety) · budget · cancel · redact · write_intent · adapter
              |
              v
   live transport  (feature = "live", credential-gated at runtime)
   reads:  query run · catalog scan · profile doctor --online
   writes: query write --confirm  (INSERT/MERGE/UPDATE/DELETE/COPY INTO/DDL)
              |
              v
   auth  (PAT · key-pair JWT RS256 · OAuth bearer)   redaction policy + leak gate
   http  (Asupersync HTTP/1.1 + TLS + gzip, retries, Retry-After, submit-retry guard)
   sqlapi (submit · poll · partition stream · cancel · jsonv2 wire codec)
              |
              v
    catalog (info-schema discovery · manifests · operator catalog · dataset planner · predicate AST)
    graph (containment + dataset edges · Mermaid/SVG) · export (COPY INTO plans + local CSV/JSONL/Parquet/frame writers)
    cache (local store: append-only JSONL by default; FrankenSQLite backend opt-in)
    frame (fp-columnar/fp-types via --features frankenpandas) · text-indexing (text index/search: frankensearch via --features frankensearch)
    interactive surface: tui (FrankenTUI via --features tui)
              |
              v
        Snowflake SQL API  (HTTPS)

   testkit  (parallel to all of the above; no warehouse required)
   deterministic codec lane under the lab runtime · mock SQL API server
   replay · DPOR over the driver's cancel/retry races · golden/clock/canary/logger harness
```

Once a statement is submitted, the driver fires a best-effort remote cancel on
every error path, on a deadline, budget, shutdown, or user cancellation, and on
Ctrl-C (SIGINT) or SIGTERM; a process killed outright (SIGKILL) leaves the
statement to the server-side `STATEMENT_TIMEOUT_IN_SECONDS` sent with every
request. A `query write` runs in two rungs: a dry-run plans and emits a confirmation
token, and a confirm submits the authorized mutation through the same live
transport as a read. The dataset planner compiles a named dataset plus entity
and date-range hints into pushed-down SQL with positional typed bindings; raw
SQL mode is the expert path. Both modes share one planner.

---

## MCP surface

With the `mcp` feature compiled in, `fsnow mcp serve` exposes the connector's
read verbs, plus `query_cancel`, `export_run`, `export_fetch` and `text_index`, as MCP tools backed by the same
CLI handlers and the same JSON envelope, so the CLI and the MCP server cannot
diverge into two contracts. The server runs over stdio or HTTP and is
stdio-first by design; data writes go through the CLI `query write` ladder. A
`notifications/cancelled` for a running call, a stdio client closing its input,
or an HTTP client closing its connection mid-call cancels the statement it
started, SQL API remote cancel included.

The exposed tools mirror the CLI read and discovery verbs:

```text
capabilities          onboard               doctor
agent_handbook        robot_docs_guide      selftest
profile_validate      profile_doctor        catalog_databases
catalog_schemas       catalog_scan          catalog_graph
catalog_diff          catalog_search        catalog_relates
catalog_lineage       catalog_cycles        dataset_inspect
dataset_profile       dataset_validate_manifest
dataset_describe_operator                   query_plan
query_run             query_submit          query_fetch
query_status          query_cancel          receipt_show
receipt_refetch       export_plan           export_run
export_fetch          text_index            text_search
```


`query_cancel`, `export_run`, `export_fetch` and `text_index` are not read-only (the first
cancels a remote statement, the others write local files), and their MCP
annotations say so. `text_index` takes its columns comma-separated
(`columns: "BODY,TITLE"`); `text_search` and `text_index` answer with a typed
refusal in a build without `frankensearch`.
`export_run` and `export_fetch` from MCP are confined to the `exports/` directory under the data
directory: its `out` must be a relative path without `..` or symlinked
components, and an existing file is replaced only with `overwrite: true`.

`export_fetch` accepts `statement_handle` and `out`, with optional `profile`,
`format`, `compression`, `max_rows` (a decimal string), `wait_timeout` (an integer
from 1 to 86400), `overwrite`, `require_live`, and `progress`. It uses the same
GET-only streaming handler as the CLI; no SQL, dataset, session, or binding
arguments are accepted. A cancelled download leaves the existing statement
running and the destination intact. Once the complete artifact has been
published, the MCP adapter preserves its successful receipt through its final
cancellation checkpoint.

For example, an agent can pass the handle returned by `query_submit` to
`export_fetch` with these arguments:

```json
{
  "statement_handle": "01b2c3d4-0000-abcd-0000-000000000001",
  "profile": "demo-prod",
  "out": "events.parquet",
  "format": "parquet",
  "max_rows": "2000000",
  "wait_timeout": 300
}
```

Over HTTP the server listens on `/mcp` and refuses, before dispatch, any
request that lacks `Authorization: Bearer $FRANKEN_SNOWFLAKE_MCP_TOKEN` (401),
carries a `Host` other than the bound loopback name (403), or carries an
`Origin` not named by `--allow-origin` (403; CORS headers are sent only for
allowed origins). A web page open in the operator's browser therefore cannot
drive the server. Tools that are not read-only are hidden and refused over HTTP
unless `--allow-tool <name>` enables them, and a non-loopback bind requires
`--allow-remote`. The token is operator-supplied; the server never generates or
prints one. Each request leaves one JSON line on stderr (`method`, `path`,
`host`, `origin`, the JSON-RPC method and tool, `decision`, `status`), so a
refused cross-origin or unauthenticated attempt is on record; the authorization
header and tool arguments are never logged.

```bash
# Build with MCP, then serve over stdio for a local agent.
cargo build --release -p franken-snowflake-cli --features mcp
fsnow mcp serve --stdio
```

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Unknown flag` or `Unknown command` (exit 64) | Typo in a flag or verb | The envelope's `did_you_mean` lists the closest matches; run `fsnow capabilities --json` for the full registry |
| `` `--x` is not a flag of `<command>` `` (exit 64) | The flag exists, but on another command; each command accepts exactly the flags in its `input_schema` | The message lists the flags this command accepts, and `did_you_mean` suggests the closest one |
| `query run` returns a "live transport required" envelope | The binary was built without the `live` feature | Rebuild with `--features live`, then export the profile's credential handles |
| Credential error (exit 3) on a live command | A required `<PREFIX>_*` handle is missing | Run `fsnow profile validate <profile> --json` to see the expected handle set, then export the missing ones |
| `--toon` rejected | The `toon` feature is not compiled in | Use `--json`, or rebuild with the default features (which include `toon`) |
| `FSNOW-7002` (exit 7) from `dataset inspect` / `catalog graph` / `receipt show` | Nothing in the local store for that dataset, scope, or hash (a `live` build's `catalog graph` scans a never-scanned scope instead, so without credentials it answers `FSNOW-2003`) | Run `catalog scan <profile> --database <db> --schema <schema>` (live feature) first; `doctor` shows the store directory |
| `--from`/`--to`/`--entity` refused (exit 64) | Dataset-mode flags need `--dataset <id>` | Get the dataset id from `catalog scan` or `dataset inspect`, then `query run --dataset <id> --from ... --to ...` |
| Safety refusal (exit 2) on `query run` / `query plan` | The SQL is a mutation, DDL, or multiple statements | `query run` and `query plan` take a single read statement (SELECT / WITH / SHOW / DESCRIBE / EXPLAIN); to change data, use `query write` |
| `query write` refuses with `FSNOW-3007` | Writes are not enabled for the profile | `export FRANKEN_SNOWFLAKE_<PROFILE>_WRITE_ENABLED=true`, then run `query write` directly |
| `query write` refuses with `FSNOW-3008` | The profile sets `WRITE_REQUIRE_CONFIRM=true` and no matching token was supplied | Run `query write --dry-run` to get the token, then re-run with `--confirm <token>` (or unset the handle for direct writes) |
| `query write` refuses with `FSNOW-3009` | The statement is DDL and DDL is not opted in | `export FRANKEN_SNOWFLAKE_<PROFILE>_WRITE_ALLOW_DDL=true` |
| `query write` returns a "live transport required" envelope | The binary was built without the `live` feature | Rebuild with `--features live`, then export the profile's credential handles |
| `mcp serve` reports the feature is unavailable | The binary was built without the `mcp` feature | Rebuild with `--features mcp` |
| `export run --format frame` reports format unavailable | The binary was built without the `frankenpandas` feature | Rebuild with `--features frankenpandas` |

Exit codes are stable and coarse: `0` success (including empty results), `1`
findings or warnings, `2` safety refusal, `3` credential or profile error, `4`
upstream Snowflake error, `5` network error or retry budget exhausted, `6` query
still running, `7` local cache error, `64` usage error, `74` I/O error. Each
error also carries a stable `FSNOW-<code>` string (for example `FSNOW-2003`
credential missing, `FSNOW-3001` mutation refused on the read path, `FSNOW-3002`
multi-statement refused, `FSNOW-3007` writes not enabled, `FSNOW-3008`
confirmation required, `FSNOW-3009` DDL not opted in) with an exact next command.

---

## Limitations

- **Live transport is a build feature.** It compiles behind the `live` feature;
  build with `--features live` for real Snowflake access. Even then it is gated
  at runtime by credential availability and never substitutes fixture or empty
  data.
- **Distribution is binary-first; source builds resolve from crates.io.** The
  public installers download prepared GitHub release archives by default. A
  `--from-source` build works from a fresh standalone clone: the FrankenSuite
  dependencies (asupersync, frankensqlite, fastmcp_rust, sqlmodel, and others)
  resolve from crates.io, so no local sibling checkout is required.
- `query run` and `query plan` accept one read statement by default. Explicit
  `--allow-multiple-statements` admits read-only batches, without bindings.
  `query write` accepts exactly one mutating statement.
- Data writes (DML, COPY INTO) execute directly once a profile sets
  `WRITE_ENABLED`; DDL needs the additional `WRITE_ALLOW_DDL` opt-in, and
  `WRITE_REQUIRE_CONFIRM` re-arms the dry-run to confirm ceremony for cautious
  profiles.
- `catalog scan` needs the `live` feature; everything that reads the snapshot
  (`dataset inspect`, `dataset profile` planning, `catalog graph`, dataset-mode
  `query plan`) works offline afterwards.
- Local Parquet exports stream into bounded row groups (8,192 rows or an 8 MiB
  target by default, with a 64 MiB individual-row limit). The file is published
  only after all partitions and row totals have been checked, and the footer
  and content address are complete. Encoder buffers are bounded; the driver retains a fetch
  window, and footer metadata grows with the number of row groups.
- Local Parquet export is supported via a pure safe Rust, Tokio-free writer that
  emits Parquet format v1 files (DataPage v1, Snappy or Gzip). `NUMBER(p,s)` is
  written as an exact DECIMAL, TIME and TIMESTAMP keep their declared unit (micros
  or nanos), and `TIMESTAMP_TZ` becomes a UTC instant column plus a
  `<name>__tz_offset_minutes` column; a value that cannot be written without loss
  is refused, never rounded. Arrow IPC is not implemented locally, and large
  export uses Snowflake-side `COPY INTO`.
- The local store is an append-only JSONL file store; the FrankenSQLite-backed
  store is opt-in: a build with `--features sqlite-store` and
  `FRANKEN_SNOWFLAKE_STORE=sqlite` uses it (built and tested on Linux, macOS and
  Windows), importing the JSONL store in the same directory on first open.
- The TUI is opt-in (`--features tui`): it browses the persisted snapshot and
  plans raw SQL through the shared planner. Submitting a planned query from
  inside the session executes through the live path when `--features live` is
  compiled, on a background task with live progress and Esc-to-cancel; without
  `live` it logs a typed pointer to `query run`. Any
  invocation without a real terminal answers a typed refusal.
- The `--toon` encoding is byte-size-neutral rather than smaller for row
  payloads.
- The CLI has no `completions` subcommand; discover commands via `capabilities`.
- The whole stack requires a nightly Rust toolchain (edition 2024), inherited
  from the FrankenSQLite, sqlmodel, and Asupersync dependency set.

---

## FAQ

**Is this usable today?** For offline contract work, planning, and CI, yes: the
default credential-free build covers them. The live path (`--features live` plus
a profile's credential handles) is implemented for reads and writes. The CLI's
reads ran end to end against a live account on 2026-09-28: the
`scripts/live-proof-cli.sh` battery; a cell-by-cell match with the official
Python connector; a Parquet readback; an in-flight cancel. Writes have not run
live yet. See `docs/live_proof.md`.

**How do I load or write data?** Enable writes for the profile with `export
FRANKEN_SNOWFLAKE_<PROFILE>_WRITE_ENABLED=true`, then run `query write`: with the
`live` feature and credentials present, a bare write executes the statement
directly and returns a `data_source = "live"` receipt with the statement handle
and rows affected. `--dry-run` is an optional preview that returns a confirmation
token bound to (profile, SQL), and `--confirm <token>` then executes that exact
statement. Set `FRANKEN_SNOWFLAKE_<PROFILE>_WRITE_REQUIRE_CONFIRM=true` to require
that ceremony on every write. DDL additionally needs `export
FRANKEN_SNOWFLAKE_<PROFILE>_WRITE_ALLOW_DDL=true`. INSERT, MERGE, UPDATE, DELETE,
and COPY INTO all run through this path. The response and receipt report
`rows_affected` from Snowflake’s DML statistics or named DML summary columns.
The field is `null` when Snowflake does not report a reliable count, including
COPY responses with only per-file details.

**Why not just use an official driver?** Snowflake publishes none for Rust, and
the goal here is a Rust-first, Tokio-free, agent-ergonomic client, a niche the
official drivers do not cover. If you are not in Rust and need production today,
use an official driver.

**Why not a third-party Rust Snowflake crate?** Those may be studied as
read-only inspiration, but the policy forbids vendoring them or adding them as
production dependencies; the dependency graph and the clean-room posture matter
here.

**Why Asupersync instead of Tokio?** Cancellation correctness, capability
security, structured budgets, and deterministic lab and DPOR tests come from one
audited runtime. Production crates forbid Tokio, reqwest, hyper, axum, and tower.

**Can I develop and test offline?** Yes. The deterministic testkit (a codec lane
plus a mock SQL API server) exercises the protocol with no warehouse and no
credentials. Live tests are opt-in and refuse clearly when credentials are
absent.

**How do I turn on live Snowflake access?** Rebuild with `--features live`,
define the profile's `FRANKEN_SNOWFLAKE_<PROFILE>_*` env handles, and run `query
run` for reads or `query write` for writes. Without the feature or the handles,
the command refuses cleanly instead of guessing.

**Can an agent call this as tools instead of shelling out?** Yes. Build with
`--features mcp` and run `fsnow mcp serve --stdio`. Every read verb becomes an
MCP tool with the same envelope contract as the CLI; data writes go through the
CLI `query write` ladder.

**Where are the issues tracked?** In [Beads](https://github.com/Dicklesworthstone/beads_rust)
(`br`), synced to JSONL in this repository, not GitHub issues. Use
`br ready --json` for actionable work and `br dep cycles` for graph health.

---

## About Contributions

Please don't take this the wrong way, but I do not accept outside contributions
for any of my projects. I simply don't have the mental bandwidth to review
anything, and it's my name on the thing, so I'm responsible for any problems it
causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also
have to worry about other "stakeholders," which seems unwise for tools I mostly
make for myself for free. Feel free to submit issues, and even PRs if you want to
illustrate a proposed fix, but know I won't merge them directly. Instead, I'll
have Claude or Codex review submissions via `gh` and independently decide whether
and how to address them. Bug reports in particular are welcome. Sorry if this
offends, but I want to avoid wasted time and hurt feelings. I understand this
isn't in sync with the prevailing open-source ethos that seeks community
contributions, but it's the only way I can move at this velocity and keep my
sanity.

---

## License

MIT License (with OpenAI/Anthropic Rider). See [LICENSE](LICENSE).
