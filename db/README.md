# db/ — Supabase ledger schema

Postgres schema for the NeuroSign signing ledger, plus the audit findings that
shaped it. Validated against a real PostgreSQL 17 (see `tests/db_verify.sh`,
13/13 checks) and applied live to the project behind `/web`.

## Why a database at all

The local ledger (`ledger.jsonl`) is a hash chain: each entry commits to the
previous one. That makes it **tamper-evident**, not tamper-**proof** — anyone who
can rewrite the file can recompute the whole chain from scratch and re-sign it.

The database is the separation that closes that: an append-only witness row,
in a table the build host does not own, pins the chain head at a point in time.
If the local ledger is later regenerated with a different algorithm choice, the
witnessed head no longer matches and the discrepancy is visible.

## Files

| file | what |
|---|---|
| `schema.sql` | tables, enums, append-only trigger, `ns_verify_chain()`, views, RLS, grants, seed profile |

Apply with:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f db/schema.sql
# or, on a Supabase project:  supabase db push
```

The schema is idempotent — it uses `if not exists`, `drop … if exists` and
`create or replace`. Re-running it on a populated database is safe and is
exactly what a CI drift check should do.

## Integrity model

`ns_verify_chain()` walks `ns_ledger_entry` in `seq` order and, for each row:

1. checks `prev_hash` equals the predecessor's `hash` (a deleted row leaves a
   hole here);
2. re-hashes the stored `canonical_body` and compares it to `hash` (an edited
   payload fails here);
3. checks the denormalised `artifact` and `verdict` columns still agree with the
   signed payload, so the dashboard cannot display a verdict the signature does
   not cover.

**Do not re-derive the canonical body from `jsonb`.** `jsonb` reorders keys (by
length, then bytewise), normalises numbers and drops duplicate keys, so
`canonical_body::jsonb::text` is *not* the string Python's
`json.dumps(sort_keys=True)` produced. This was verified experimentally: the
Postgres-side recomputation disagreed with the local head on entries the local
ledger considered valid. Any verifier that hashes a re-serialised copy reports
false integrity failures on good data, and the natural "fix" is to weaken the
check. The schema stores the exact signed bytes instead, which makes
verification exact and language-neutral.

## Append-only enforcement

UPDATE and DELETE are blocked by an unconditional `BEFORE … FOR EACH ROW`
trigger, not by RLS alone, because RLS is bypassed by the `service_role` key that
CI and the dashboard backend use. The trigger rejected a migration that tried to
edit a row during development, which is the intended behaviour. `tests/db_verify.sh`
asserts both refusals.

When a genuine correction is needed, insert a new entry that supersedes the old
one. That is the point of a log.

## Audit findings (things that were wrong and are now fixed)

These were found by querying `information_schema.column_privileges` after
applying the first version of the grants, rather than by assuming the grants did
what they looked like they did.

| # | Problem | Why it mattered |
|---|---|---|
| 1 | `anon` held **INSERT, UPDATE, REFERENCES** on `ns_ledger_entry` | Supabase applies default privileges to `anon` on every new table in `public`. The original `REVOKE`s named `authenticated` only. It was survivable *only* because no RLS policy permits a write — one policy added later would have opened the ledger to anonymous writes. |
| 2 | `authenticated` could read `canonical_body` and `envelope` | A column `GRANT` is **additive** to a table-wide default grant, not a replacement. |
| 3 | `security_invoker` views returned zero rows to `anon` | With `security_invoker = true` the view runs as the *caller*, so the caller needs SELECT on the underlying tables. Failing closed is the right direction, but it took three iterations to get the column list right (`profile_id` and `anchor_ref` were also needed). |
| 4 | A view selecting a column the caller cannot read fails entirely | `ns_ledger_summary` selected `anchor_ref`, which is deliberately not public, so the whole view errored. The view now projects only public columns. |

**Lesson for this schema: on Supabase, GRANT is not restrictive.** Revoke the
table-wide default *before* granting columns, and verify with
`information_schema` rather than trusting the intent of the migration.

## Access model

| role | can do |
|---|---|
| `anon` (browser, publishable key) | SELECT on the summary/detail views and a fixed column list; EXECUTE `ns_verify_chain()` |
| `authenticated` | same as `anon`, no more |
| `service_role` (CI only, never shipped) | INSERT; UPDATE/DELETE still blocked by trigger |

Publicly exposed: `seq`, profile slug, `artifact`, `algorithm`, `verdict`,
`evidence_tag`, `dimensions`, `recorded_at`, and 16-character hash prefixes.
Not exposed: `canonical_body`, `envelope`, `anchor_ref`, `recorded_by`, or any
signature material.

This is a deliberate transparency choice — the point of the ledger is that a
third party can confirm a sign-off happened and the chain is intact. To make it
private instead, drop the `anon` grants at the bottom of the privileges section
and require login.

## Testing

```bash
export PATH=/usr/lib/postgresql/17/bin:$PATH
tests/db_verify.sh
```

`db_verify.sh` spins up a throwaway cluster, applies the schema to an empty
database, generates a chain with the Python ledger, witnesses it, and asserts:
chain verifies, witness head matches the local head, UPDATE refused, DELETE
refused, edited body detected, deleted entry detected, duplicate hash rejected,
anonymous read allowed, anonymous write refused.

It is not part of the Python suite because it needs a Postgres server binary
that the main test environment does not guarantee.
