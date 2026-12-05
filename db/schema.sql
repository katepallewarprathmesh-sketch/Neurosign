-- NeuroSign signing ledger -- Supabase / Postgres schema.
--
-- Purpose: make the local hash-chained ledger *externally witnessed*. The local
-- file is tamper-EVIDENT (deleting or editing an entry breaks every later
-- hash); it is not tamper-PROOF, because whoever can rewrite the file can
-- recompute the whole chain. The defence is separation: an append-only witness
-- row recorded here, in a table the local operator cannot rewrite, pins the
-- chain head at a point in time.
--
-- Threat model this addresses: an insider or compromised build host regenerates
-- the ledger with a different algorithm choice and re-signs it. Without
-- witnessing, nothing detects it. With it, the previously witnessed head no
-- longer matches and the discrepancy is visible.
--
-- Run with: supabase db push   (or psql -f this file)

-- ---------------------------------------------------------------- extensions
create extension if not exists "pgcrypto";   -- gen_random_uuid, digest

-- ------------------------------------------------------------------- enums
do $$ begin
  create type ns_verdict as enum ('pass', 'fail', 'error');
exception when duplicate_object then null; end $$;

do $$ begin
  create type ns_evidence_tag as enum ('measured', 'emulated', 'modeled', 'vendor');
exception when duplicate_object then null; end $$;

-- --------------------------------------------------------------- firmware
-- One row per device/product family being gated. Kept separate from ledger
-- entries so budgets and policy can be read without scanning the log.
create table if not exists ns_profile (
  id              uuid primary key default gen_random_uuid(),
  slug            text not null unique,           -- e.g. "generic-rv32"
  display_name    text not null,
  -- full neurosign.yaml, verbatim: the exact bytes that were gated
  config          jsonb not null,
  -- sha256 of the canonical YAML, so a gate result can name the profile it used
  config_sha256   text not null check (char_length(config_sha256) = 64),
  policy          text not null default 'strict'
                    check (policy in ('strict', 'warn')),
  created_at      timestamptz not null default now(),
  created_by      uuid references auth.users (id) on delete set null
);

-- --------------------------------------------------------------- ledger
-- Append-only. The primary key is the device-independent sequence number, so a
-- deleted row leaves a hole that `ns_verify_chain()` reports.
create table if not exists ns_ledger_entry (
  seq             bigint primary key check (seq >= 0),
  profile_id      uuid not null references ns_profile (id) on delete restrict,
  -- (seq, hash) pairs of the predecessor, all zeroes for genesis
  prev_hash       text not null check (char_length(prev_hash) = 64),
  hash            text not null check (char_length(hash) = 64),
  -- the DSSE envelope, exactly as signed and exported
  envelope        jsonb not null,
  -- The exact bytes the hash was computed over, stored verbatim.
  --
  -- Do NOT try to re-derive this in SQL by re-serialising JSON. jsonb reorders
  -- keys (by length, then bytewise), normalises numbers, and drops duplicate
  -- keys, so `jsonb::text` is NOT the same string Python's
  -- json.dumps(sort_keys=True) produces -- verified, they differ. Any verifier
  -- that hashes a re-serialised copy will report a false integrity failure on
  -- perfectly good entries, and the natural "fix" is to weaken the check.
  -- Storing the canonical body makes verification exact and language-neutral.
  canonical_body  text not null,
  -- denormalised for querying; must agree with the envelope payload
  artifact        text not null,
  algorithm       text not null,
  verdict         ns_verdict not null,
  -- per-dimension results, each carrying its own evidence tag
  dimensions      jsonb not null default '[]'::jsonb,
  evidence_tag    ns_evidence_tag not null,
  -- witness-side metadata
  recorded_at     timestamptz not null default now(),
  recorded_by     uuid references auth.users (id) on delete set null,
  -- optional external anchor (Rekor, Sigstore timestamp, chain tx)
  anchor_ref      text,
  unique (hash)
);

create index if not exists ns_ledger_entry_profile_idx
  on ns_ledger_entry (profile_id, seq desc);
create index if not exists ns_ledger_entry_artifact_idx
  on ns_ledger_entry (artifact, algorithm, recorded_at desc);

-- --------------------------------------------------- append-only enforcement
-- The table must not accept UPDATE or DELETE from anyone, including the service
-- role. Enforced with a trigger rather than with RLS alone, because RLS
-- policies are bypassed by the service_role key that the dashboard uses.
create or replace function ns_forbid_mutation() returns trigger
language plpgsql as $$
begin
  raise exception 'ns_ledger_entry is append-only (attempted %)', tg_op
    using hint = 'Insert a correcting entry instead of editing history.';
end $$;

drop trigger if exists ns_ledger_entry_no_update on ns_ledger_entry;
create trigger ns_ledger_entry_no_update
  before update or delete on ns_ledger_entry
  for each row execute function ns_forbid_mutation();

-- ------------------------------------------------------- chain verification
-- Recomputes the chain from the envelope payloads and reports the first break.
-- Mirrors neurosign/ledger.py: hash = sha256(canonical{seq,prev,payload,ts}).
create or replace function ns_verify_chain(p_profile uuid default null)
returns table (
  ok            boolean,
  checked       bigint,
  first_bad_seq bigint,
  detail        text
)
language plpgsql
security definer
set search_path = public
as $$
declare
  r          record;
  want_prev  text := repeat('0', 64);
  computed   text;
  payload    jsonb;
  n          bigint := 0;
begin
  for r in
    select * from ns_ledger_entry
    where p_profile is null or profile_id = p_profile
    order by seq
  loop
    if r.prev_hash <> want_prev then
      return query select false, n, r.seq,
        format('prev_hash %s does not match predecessor %s',
               left(r.prev_hash, 16), left(want_prev, 16));
      return;
    end if;

    -- Hash the stored canonical bytes directly. See canonical_body's comment
    -- for why this is not re-derived from the envelope.
    if r.canonical_body is null or length(r.canonical_body) = 0 then
      return query select false, n, r.seq,
        'entry carries no canonical body; witness cannot verify'::text;
      return;
    end if;
    computed := encode(digest(r.canonical_body, 'sha256'), 'hex');

    if computed <> r.hash then
      return query select false, n, r.seq,
        format('hash mismatch at seq %s (stored %s, computed %s)',
               r.seq, left(r.hash, 16), left(computed, 16));
      return;
    end if;

    -- The denormalised columns must agree with the bytes that were actually
    -- signed, or the dashboard would display a verdict the signature does not
    -- cover.
    begin
      payload := r.canonical_body::jsonb -> 'payload';
    exception when others then
      return query select false, n, r.seq,
        'canonical body is not valid JSON'::text;
      return;
    end;
    if payload is null then
      return query select false, n, r.seq,
        'canonical body has no payload key'::text;
      return;
    end if;
    if (payload ->> 'artifact') is distinct from r.artifact
       or (payload ->> 'verdict') is distinct from r.verdict::text then
      return query select false, n, r.seq,
        'denormalised columns disagree with the signed payload'::text;
      return;
    end if;

    want_prev := r.hash;
    n := n + 1;
  end loop;

  return query select true, n, null::bigint,
    format('%s entries intact, head %s', n, left(want_prev, 16));
end $$;

-- ------------------------------------------------------------------- RLS
-- Read: any authenticated member of the org. Write: only through the CLI's
-- service role, never from the browser. The dashboard is strictly read-only,
-- which is what makes it safe to give it an anon key.
alter table ns_profile      enable row level security;
alter table ns_ledger_entry enable row level security;
alter table ns_profile      force  row level security;
alter table ns_ledger_entry force  row level security;

drop policy if exists ns_profile_read on ns_profile;
create policy ns_profile_read on ns_profile
  for select to authenticated using (true);

drop policy if exists ns_ledger_read on ns_ledger_entry;
create policy ns_ledger_read on ns_ledger_entry
  for select to authenticated using (true);

-- Deliberately NO insert/update/delete policies: writes go through the service
-- role (which bypasses RLS) from CI. If a browser key ever reaches the insert
-- path, this is the line that stops it.



-- --------------------------------------------------------------- dashboard
-- A view the web UI reads, so the browser never sees envelope internals.
--
-- `security_invoker = true` matters: with it the view reads as the *calling*
-- role, so the caller's RLS applies and the dashboard cannot become an
-- RLS-bypass. Without it a view runs as its owner and silently exposes rows the
-- role was never granted. The trade-off is that the calling role needs SELECT on
-- both underlying tables (granted below), not just on the view.
create or replace view ns_ledger_summary
with (security_invoker = true) as
select
  e.seq,
  p.slug                         as profile,
  e.artifact,
  e.algorithm,
  e.verdict,
  e.evidence_tag,
  e.recorded_at,
  left(e.hash, 16)               as hash_prefix,
  left(e.prev_hash, 16)          as prev_prefix,
  e.anchor_ref
from ns_ledger_entry e
join ns_profile p on p.id = e.profile_id
order by e.seq desc;

-- --------------------------------------------------------------- privileges
-- Supabase grants table privileges to `anon`/`authenticated` by default, so the
-- browser's key *does* reach the tables; RLS is the only thing that stops a
-- write. That means these grants must be explicit and narrow, and the negative
-- case must be tested -- `set role authenticated; insert into
-- ns_ledger_entry ...` should fail with a policy violation, not a privilege
-- error, otherwise RLS is untested.
grant usage on schema public to authenticated;
grant select on ns_profile, ns_ledger_entry to authenticated;
grant select on ns_ledger_summary to authenticated;
-- no insert/update/delete/truncate grants, and no policy would permit them
revoke insert, update, delete, truncate on ns_profile, ns_ledger_entry
  from authenticated;

-- ------------------------------------------------------------------- seeds
insert into ns_profile (slug, display_name, config, config_sha256, policy)
values (
  'generic-rv32',
  'Generic RV32 (16 MHz, 384 KiB SRAM)',
  '{"device":"generic-rv32","policy":"strict","budgets":{"flash_bytes":2097152,"sram_bytes":393216,"verify_peak_ram_bytes":40960,"verify_latency_ms":2000,"radio_bytes_per_update_extra":4096,"battery_life_impact_pct_max":0.5,"retention_sram_bytes":32768}}'::jsonb,
  encode(digest('generic-rv32-v2', 'sha256'), 'hex'),
  'strict'
)
on conflict (slug) do nothing;

comment on column ns_ledger_entry.canonical_body is
  'Verbatim canonical JSON the hash covers. Never regenerate this from jsonb.';

comment on table ns_ledger_entry is
  'Append-only witness for the NeuroSign signing ledger. UPDATE/DELETE are '
  'blocked by trigger. Verify integrity with: select * from ns_verify_chain();';
