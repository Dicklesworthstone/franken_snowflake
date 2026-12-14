# Dataset Manifest Contract

Date: 2026-06-25

The dataset-manifest model is the headline catalog feature. It lets an agent ask
for rows by entity, time range, and safe filters against a named dataset without
memorizing database names, column conventions, or SQL syntax. This document pins
the design contract for the future `franken-snowflake-catalog` crate while the
implementation beads remain blocked deeper in the DAG.

The implementation target is a no-account-testable discovery pipeline that emits
deterministic, versioned metadata artifacts from `INFORMATION_SCHEMA` fixtures
first, then from live Snowflake profiles when the transport and cache beads
unblock.

## Discovery Flow

Catalog discovery is a read-only pipeline. It never mutates Snowflake state and
never serializes secrets.

1. Resolve a profile and scope.
   The caller supplies a profile plus optional database/schema/object filters.
   Profile values are redacted according to `docs/security_model.md`; secrets are
   referenced only by handle or environment-variable name and are never copied
   into catalog output.

2. Collect raw catalog rows.
   `INFORMATION_SCHEMA.TABLES` and `COLUMNS` give the objects, comments, and
   row/byte hints. The relation pass then reads `SHOW PRIMARY KEYS` and
   `SHOW IMPORTED KEYS` (ordered foreign-key column pairs, including referenced
   tables outside the scanned database), plus `TABLE_CONSTRAINTS` and
   `REFERENTIAL_CONSTRAINTS` as a table-level fallback,
   `STAGES`, `FILE_FORMATS`, `EXTERNAL_TABLES`, and `GET_OBJECT_REFERENCES`
   per view (bounded). Tags come from `SNOWFLAKE.ACCOUNT_USAGE.TAG_REFERENCES`
   only on request (`--tags`), since it needs the `GOVERNANCE_VIEWER` role and
   lags up to two hours. A source the role cannot read is recorded as a gap
   (`failed`, `skipped`, `truncated`, or `unresolved`) in the snapshot, never
   as an empty result.

   `foreign_keys` stores each declaring table, referenced table, constraint,
   and ordered `from_column`/`to_column` pairs. The separate
   `foreign_key_inventory_complete` flag records whether imported-key discovery
   completed for the scanned scope. It does not claim that every incoming key
   in other databases was inspected. Older snapshots omit both fields and
   remain readable, with completeness treated as unknown. Current catalog views
   retain mappings only from the current scan of their declaring table, and
   discard references contradicted by a newer complete table listing.

3. Normalize object identity.
   Every discovered object is assigned a stable, fully-qualified identity:
   `profile.database.schema.object` for datasets and
   `profile.database.schema.object.column` for columns. Snowflake identifiers are
   preserved exactly for SQL compilation and also stored in a normalized
   comparison form for `did_you_mean`.

4. Infer candidate roles without granting authority.
   Column names and types can suggest `entity_key`, `time_index`, `known_at`,
   `feature`, `label`, or `metadata`, but inference is advisory. A generated
   manifest records the confidence and evidence for inferred roles. Downstream
   adapters or user-supplied overlays may confirm or override them.

5. Emit three separate artifacts.
   Discovery produces a dataset manifest, a column catalog, and an operator
   catalog. These are independently queryable so a CLI/MCP caller can inspect an
   object, ask what columns exist, or fetch operator schemas without parsing a
   large manifest blob.

6. Stamp provenance and receipt metadata.
   Every artifact carries a source fingerprint, discovery scope, timestamp,
   data-source class, command/trace identifiers, and redaction summary. Live,
   fixture, and offline-cache outputs are distinguishable at the envelope level
   and inside the artifact provenance block.

The discovery flow is pushdown-first. Column profiling, cardinality estimates,
null-rate checks, and sample previews are separate explicit operations that must
compile to bounded SQL, not local scans of large result sets.

## Artifact Model

Catalog discovery emits a `CatalogSnapshot` envelope containing three logical
collections:

| Artifact | Purpose |
|---|---|
| Dataset manifest | User-facing dataset identity, object location, rights class, row-limit policy, and per-field roles. |
| Column catalog | Snowflake logical type, precision, scale, length, nullability, aliases, tags, and comments for each column. |
| Operator catalog | Predicate operators, input arity, accepted dtype classes, output rule, refusal codes, and JSON Schema projection. |

Keeping operator legality separate from filters is intentional. Filters are a
dumb predicate AST over column names; a validation pass consults the column and
operator catalogs and emits typed refusals.

The same pass checks operand types before constructing SQL for `--filter`,
summary `having`, and the `--entity` / `--from` / `--to` shortcuts. Incompatible
values return `FSNOW_FILTER_VALUE` before authentication or submission. The
diagnostic identifies the column and expected type without echoing the operand.

Numeric columns accept JSON numbers or numeric strings, preserving decimal and
scientific spellings without converting through floating point. Boolean
columns accept JSON booleans or case-insensitive `true`/`false` strings.
Temporal operands must be nonempty strings; Snowflake still validates its AUTO
input formats and calendar values. Binary operands are hexadecimal strings
with two characters per byte, including the empty string. String columns keep
their existing scalar-to-text conversion. Numeric range, scale, and rules for
the concrete Snowflake logical type remain server checks.

## Dataset Manifest Schema

The persisted hand-editable form is TOML. The CLI/MCP wire form is the same
logical model in deterministic JSON.

```toml
schema_version = "franken_snowflake.dataset_manifest.v2"

[[datasets]]
id = "events_daily"
profile = "demo-prod"
database = "ANALYTICS"
schema = "PUBLIC"
object = "EVENTS_DAILY"
kind = "table"
rights_class = "private"
default_limit = 1000
max_rows_without_export = 50000
description = "Daily event facts."

[datasets.provenance]
source = "information_schema"
data_source = "fixture"
snapshot_id = "catalog-snapshot-fixture-events-v1"
discovered_at = "2026-06-25T00:00:00Z"
profile_fingerprint = "profile:demo-prod:redacted"
object_fingerprint = "snowflake-object:ANALYTICS.PUBLIC.EVENTS_DAILY"
command_id = "catalog.scan"
trace_id = "trace-fixture"
redactions_applied = ["profile.account"]

[[datasets.fields]]
column = "EVENT_DATE"
role = "time_index"
dtype = "date"
required = true
role_confidence = "confirmed"

[[datasets.fields]]
column = "ENTITY_ID"
role = "entity_key"
dtype = "string"
required = true
role_confidence = "confirmed"

[[datasets.fields]]
column = "VALUE"
role = "feature"
dtype = "number"
required = false
role_confidence = "inferred"
```

### Dataset Fields

| Field | Required | Meaning |
|---|---:|---|
| `schema_version` | yes | Manifest contract version. |
| `id` | yes | Stable dataset identifier used by `query run --dataset`. |
| `profile` | yes | Non-secret profile identifier. |
| `database` / `schema` / `object` | yes | Exact Snowflake object identifiers. |
| `kind` | yes | `table`, `view`, `materialized_view`, or `external_table`. Unknown values are refused until modeled. |
| `rights_class` | yes | Fail-closed rights label. Unknown labels parse to the most restrictive class. |
| `default_limit` | yes | Limit used when the caller does not request one. |
| `max_rows_without_export` | yes | Result-size ceiling before `--export`, `--max-rows`, or confirmation is required. |
| `description` | no | Human-readable summary from comments, tags, or overlays. |
| `provenance` | yes | Secret-free discovery evidence. |
| `fields` | yes | Per-column role assignments used by planner validation. |

### Field Roles

Field roles are drawn from a fixed enum:

| Role | Meaning |
|---|---|
| `entity_key` | The entity an agent filters by (`--entity`). |
| `time_index` | The primary time axis for range filters (`--from` / `--to`). |
| `known_at` | Point-in-time / as-of axis; enables Time Travel `AT(TIMESTAMP => ...)`. |
| `feature` | A value or feature column. |
| `label` | A target or label column. |
| `metadata` | Non-analytic metadata. |

`role_confidence` is one of `confirmed`, `inferred`, or `overlay`. Inference
never bypasses rights, cost, or dtype validation.

An axis filter must resolve to exactly one field with that role. If discovery
infers multiple `entity_key` fields (such as `ACCOUNT_ID` and `CUSTOMER_ID`) or
multiple `time_index` fields (such as `CREATED_AT` and `UPDATED_AT`), `--entity`
or `--from`/`--to` is refused with `FSNOW_AXIS_AMBIGUOUS` and the exact candidate
columns. Field order never chooses the axis. Confirm one field with an overlay,
or use `--filter` with an exact column name. Queries that do not use an ambiguous
axis remain available.

## Overlay

The hand-edited overlay (`FRANKEN_SNOWFLAKE_MANIFEST`, or
`<data dir>/datasets.toml`) uses the `[[datasets]]` / `[[datasets.fields]]`
shape above. An entry matches a discovered dataset by `id`, or by
`database` + `schema` + `object` (ASCII case-insensitive); it may set
`rights_class`, `default_limit`, `max_rows_without_export`, `description`, and
field roles (`column` + `role` [+ `required`]). The overlay applies at read
time, so no rescan is needed; an overlaid field reports
`role_confidence = "overlay"`, and an inferred field that held a single-valued
role (entity key, time index, known-at) the overlay gives another column
becomes a feature. Unknown keys and roles are refused; a column the dataset
lacks is a usage error with suggestions; an unknown rights label is the most
restrictive class; credential-like keys (`password`, `token`, `secret`,
`*_key`, ...) are refused before the file is read further. `dataset
validate-manifest` reports each entry and the datasets it matches.

Field assignments prefer an exact column name. A case-insensitive shorthand
must identify exactly one field; quoted columns such as `ACCOUNT_REF` and
`Account_Ref` require their exact names. Duplicate assignments, duplicate exact
metadata entries, and overlays leaving multiple explicit fields with the same
single-valued role are errors. Replacing a confirmed or previously overlaid axis
requires explicitly assigning its old field another role. A refused overlay
changes neither field roles nor limits or rights policy.

## Catalog Refresh And Saved Dataset IDs

New discovery snapshots record exact optional database, schema, and object bounds
in `discovery_scope`. Quoted names, periods, case differences, and a literal
`*` object name remain exact identifiers. Scope is never inferred from a display
fingerprint. An omitted database uses the session database and cannot establish
coverage of every database in the account.

`tables_complete` records whether every TABLES partition and row arrived with
unique identity headers and decodable object identities. Only a complete scan
of an explicitly matching database can establish that an older object is gone.
Schema and object filters further narrow that coverage. An empty complete scan
can retire an old dataset ID; an object scan cannot retire its siblings.
Failed optional relation sources do not weaken this independent table inventory.

Dataset resolution consults newer snapshots for the same profile. Removed IDs
are refused by dataset inspection, planning, and execution and omitted from
suggestions and overlay validation. Historical manifests and snapshots remain
available for receipts and catalog diffing. When the dataset is present in a
newer snapshot, its current manifest and columns take precedence over a late
upsert from an older scan, including when persistence stopped between storing
the snapshot and updating the manifest index.

`columns_complete` independently records whether COLUMNS returned every
partition and row with unique required headers, nonempty object and column
identities and types, and valid positive ordinals. An explicit `false` prevents
dataset resolution from using that incomplete schema and returns a metadata
error with a rescan command. It cannot silently remove a competing inferred axis
or fall back to stale columns. This check also applies to new scans that use the
session database. A later complete scan can repair the schema even if the
manifest index still points at the incomplete scan.

Legacy snapshots with no scope cannot establish an object's absence. A missing
`columns_complete` value remains unknown and retains legacy lookup behavior;
it is omitted during serialization rather than relabeled as complete.

## Current Catalog Across Scan Scopes

Catalog search, cached graphs, relationships, lineage, cycles, and adapter
catalog discovery compose the currently known objects across the profile's
stored scans. Scanning a second schema does not hide the first. A database-wide
scan can satisfy a narrower schema view, and a newer complete scan can retire
objects previously seen in a narrower scope. A partial scan cannot establish
that an unobserved object disappeared.

Each object takes its dataset, columns, keys, tags, and owned relations from
its winning source snapshot. The composed view keeps each dataset's original
provenance and reports `source_snapshot_ids`. Its deterministic `inventory-*`
identifier describes the requested scope and contributing payloads; it is not
a newly executed or persisted historical scan. Catalog diff continues to
compare the original stored snapshots. Incomplete column listings remain
visible with an explicit gap, while dataset query planning still requires a
usable column schema.

Stage and file-format inventories record independent
`stage_inventory_complete` and `file_format_inventory_complete` proofs.
These default to false in older snapshots. A true proof requires every reported
partition and row, unique required identity headers, and nonempty, unique object
identities within the declared scope. Missing, failed, truncated, or malformed
sources cannot erase earlier known stages or formats. Older relations to a target
removed by a newer complete inventory are omitted with an explicit catalog gap.

## Relations

Schema v2 snapshots carry the relation pass next to the three artifacts:
`relations_discovered` (false for a snapshot that never ran it, whose missing
relations mean "unknown", not "none"), `relations` (tagged by `kind`:
`view_depends_on` {view, source, source_type}, `foreign_key` {from, to,
constraint}, `uses_stage` {object, stage}, `uses_file_format` {object,
file_format}; every endpoint is an exact `{database, schema, name}`),
`primary_keys` {object, columns in key order, constraint}, `stages`,
`file_formats`, `tags` {tag, value, object, column}, and `gaps` {source, kind,
detail}. Column tags are also copied into the column catalog's `tags` as
`DB.SCHEMA.TAG=value`.

## Column Catalog Schema

The column catalog is keyed by fully-qualified column identity and aliases.

```toml
[[columns]]
dataset_id = "events_daily"
database = "ANALYTICS"
schema = "PUBLIC"
object = "EVENTS_DAILY"
column = "EVENT_DATE"
ordinal = 1
snowflake_type = "DATE"
dtype_class = "date"
nullable = false
precision = 0
scale = 0
length = 0
aliases = ["event_date", "date", "dt"]
comment = "Event date."
tags = []

[columns.provenance]
source = "information_schema.columns"
snapshot_id = "catalog-snapshot-fixture-events-v1"
```

`dtype_class` is the planner-facing class: `string`, `number`, `boolean`,
`date`, `time`, `timestamp`, `binary`, `variant`, or `unknown`. Unknown types are
allowed in the catalog but rejected by operators that do not explicitly support
them.

Aliases power `did_you_mean` for column selection and filters. Aliases are never
used for SQL generation; the planner always compiles exact identifiers from the
manifest and column catalog.

## Operator Catalog Schema

The operator catalog is static for built-in operators and extendable by adapters
that can prove equivalent validation.

```toml
[[operators]]
id = "between"
arity = 2
accepted_dtype_classes = ["number", "date", "time", "timestamp"]
output_dtype_rule = "boolean"
refusal_code = "FSNOW_FILTER_OPERATOR_DTYPE"
json_schema_contract_id = "franken_snowflake.operator.between.v1"
```

Required MVP operators:

| Operator | Arity | Dtype classes | Notes |
|---|---:|---|---|
| `eq` | 1 | all known scalar classes | Equality with one positional binding. |
| `neq` | 1 | all known scalar classes | Inequality with one positional binding. |
| `lt` / `lte` / `gt` / `gte` | 1 | number, date, time, timestamp | Ordered comparison only. |
| `between` | 2 | number, date, time, timestamp | Inclusive range. |
| `in` | n | all known scalar classes | Bounded list; empty list is a typed refusal. |
| `is_null` / `is_not_null` | 0 | all columns | No value binding. |
| `contains` | 1 | string | Compiles to a bounded string predicate, not regex. |

`dataset describe-operator <operator> --jsonschema` projects the operator entry
to JSON Schema 2020-12 so an agent can construct valid predicates before calling
`query plan`.

## Predicate AST

Filters are structural and value-bearing, but not SQL-bearing.

```json
{
  "and": [
    { "column": "ENTITY_ID", "op": "eq", "value": "ENTITY123" },
    { "column": "EVENT_DATE", "op": "between", "value": ["2024-01-01", "2024-12-31"] },
    { "column": "VALUE", "op": "gt", "value": "0" }
  ]
}
```

Validation resolves each column against the column catalog, resolves each
operator against the operator catalog, checks arity and dtype class, and emits
typed refusal codes before the planner can compile SQL.

## Provenance Contract

Every manifest, column, operator, and snapshot carries secret-free provenance.

| Field | Meaning |
|---|---|
| `source` | `information_schema`, `adapter_overlay`, `fixture`, `offline_cache`, or later `account_usage`. |
| `data_source` | Envelope-compatible `live`, `fixture`, or `empty`. |
| `snapshot_id` | Stable ID for the discovery run or fixture bundle. |
| `discovered_at` | Timestamp from the deterministic clock in tests or wall clock in live mode. |
| `profile_fingerprint` | Secret-free profile fingerprint; no host/account unless redaction policy allows it. |
| `object_fingerprint` | Stable object identity hash or redacted fully-qualified name. |
| `command_id` / `trace_id` | CLI/MCP traceability fields. |
| `redactions_applied` | Redaction markers applied while producing the artifact. |

Fixture and offline-cache snapshots must never masquerade as live data.
`--require-live` refuses them. Live snapshots that omit inaccessible metadata
must record warnings rather than silently fabricating fields.

## Query Planner Interface

Dataset mode and raw SQL mode share one planner. Dataset mode supplies a manifest
and predicate AST; raw SQL mode supplies a pre-authored `SELECT`. Both modes
produce:

- normalized SQL text with correctly quoted identifiers;
- Snowflake positional typed bindings (`{"1": {"type": "...", "value": "..."}}`);
- server-side guardrails (`STATEMENT_TIMEOUT_IN_SECONDS`, result row cap,
  `QUERY_TAG`);
- a deterministic plan ID over normalized plan fields, profile fingerprint, and
  time window;
- refusal or warning metadata for unconstrained or large-result plans.

The planner must never interpolate values into SQL strings. It may only embed
identifiers that were validated against the manifest/catalog or were accepted by
the raw-SQL safety checker.

Implementation details for pushdown planning and lineage graph output are in
`docs/catalog_graph_design.md`.

## Dataset Profiling Results

`dataset profile --execute` computes statistics with one aggregate statement in
Snowflake. A shared `ProfileProjection` generates the SELECT expressions and
validates their result, so the accepted metric list cannot drift from the SQL.
The projection contains `ROW_COUNT`, approximate distinct and null counts for
each selected column, and minimum/maximum values for supported scalar types.

A successful profile requires one complete statement result with exactly one
aggregate row, including when the source table is empty. Every planned metric
must appear in projection order with a corresponding cell. Missing, extra,
duplicate, reordered, or ambiguous labels, inconsistent row/partition metadata,
and partial downloads produce a metadata error before a success receipt or
statistics payload is emitted. Upstream execution failures retain their existing
error classification.

Quoted metric aliases normally match exactly. A consistently uppercased result
is also accepted for sessions that ignore quoted identifier case, provided that
uppercasing cannot collapse distinct projected names. Returned labels and
nullable SQL API strings remain unchanged in the v1 statistics payload.

Count metrics must be non-null, nonnegative integers; each null count must not
exceed `ROW_COUNT`. Approximate distinct counts are estimates and are not bounded
by the exact row count. Count validation supports the full 38-digit integer
range without floating-point conversion. Failure diagnostics contain no returned
labels or cell values, and failed profiling attempts record failure receipts.
