# NeuroSign ledger dashboard

A single static page. No framework, no npm dependencies, no bundler.

## Why static

This is a security product; a `node_modules` tree would be a supply-chain
liability for a page that renders twelve columns of text. The only external
request is to Supabase's REST API, allow-listed in the CSP.

## Build

    SUPABASE_URL=https://<ref>.supabase.co \
    SUPABASE_KEY=sb_publishable_... \
    python3 tools/build.py

`tools/build.py` reads `src/index.html` and writes `index.html`. The built file
is gitignored on purpose: it contains the project URL and publishable key, and
committing build output lets the deployed page drift from its template. Vercel
supplies both values as environment variables; the local preview build above
writes the same file for development.

`tools/build.py` fails rather than emitting a page with unresolved
placeholders, so a misconfigured deploy is a red build instead of a blank screen.

## Why the page has no literal credentials

`src/index.html` carries `__SUPABASE_URL__` and `__SUPABASE_KEY__` placeholders.
The build fails rather than emitting a page with unresolved placeholders, so a
missing environment variable is a red build instead of a blank screen.

The key is Supabase's **publishable** key. It is public by design -- it
identifies the project, it does not authorise writes. What protects the data is
the database: RLS is forced, the ledger is append-only by trigger, and the
`anon` role holds SELECT on an explicit column list and nothing else.

## Security model

The page holds a **publishable** key only. It cannot write:

* `insert`/`update`/`delete` are revoked from `anon` and `authenticated`
* RLS is enabled *and forced* on both tables
* the ledger table is append-only by trigger, so even the service role cannot
  rewrite history
* only `ns_ledger_summary`, `ns_ledger_detail` and `ns_verify_chain()` are
  granted, projecting a fixed column list

Exposed publicly: seq, profile slug, artifact, algorithm, verdict, evidence tag,
dimensions, timestamp, and 16-character hash prefixes.
**Not** exposed: `canonical_body`, `envelope`, `anchor_ref`, `recorded_by`, or
any signature material.

The integrity verdict shown in the banner comes from the database
(`ns_verify_chain()`), not the browser — the browser only holds a public key and
must not be trusted to vouch for the chain.
