#!/usr/bin/env bash
# Verify the Supabase/Postgres ledger schema against a real Postgres.
#
# Everything here was run for real during development against PostgreSQL 17;
# this script makes it repeatable instead of a claim in a README.
#
# What it proves:
#   1. the schema applies cleanly to an empty database
#   2. the chain verifier reproduces the exact hash the Python ledger computed
#   3. UPDATE and DELETE are refused by trigger (append-only)
#   4. editing a stored canonical body is detected
#   5. deleting a middle entry is detected
#   6. duplicate hashes are rejected
#   7. `authenticated` (the browser role) can read but not write
#
# Requires: postgres server binaries on PATH (initdb, pg_ctl, postgres) and psql.
#   Debian: apt-get install postgresql-17
#
# Usage:  tests/db_verify.sh
set -uo pipefail

PGSOCK=${PGSOCK:-/tmp}
# Pick a free port rather than hard-coding one: a fixed port collides with any
# other cluster on the box and turns a schema test into a confusing start
# failure.
pick_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}
PGPORT=${PGPORT:-$(pick_port)}
DATA=$(mktemp -d)/pgdata
DB=neurosign_verify
ROOT=$(cd "$(dirname "$0")/.." && pwd)
fail=0

say() { printf '%s\n' "$*"; }
check() { # check <ok?0/1> <description>
  if [ "$1" -eq 0 ]; then say "  PASS $2"; else say "  FAIL $2"; fail=$((fail+1)); fi
}

cleanup() {
  pg_ctl -D "$DATA" -m immediate stop >/dev/null 2>&1
  rm -rf "$(dirname "$DATA")"
}
trap cleanup EXIT

say "starting a throwaway cluster in $DATA"
initdb -D "$DATA" -U postgres --auth=trust >/dev/null 2>&1 || {
  say "initdb failed: is postgres installed?"; exit 2; }
pg_ctl -D "$DATA" -o "-p $PGPORT -k $PGSOCK -c listen_addresses=''" \
       -l "$DATA/pg.log" start >/dev/null 2>&1 || {
  say "pg_ctl start failed; see $DATA/pg.log"; exit 2; }
for _ in $(seq 1 40); do
  psql -h "$PGSOCK" -p "$PGPORT" -U postgres -tAc 'select 1' >/dev/null 2>&1 && break
  sleep 0.25
done

PSQL="psql -h $PGSOCK -p $PGPORT -U postgres -tAq"
$PSQL -c "drop database if exists $DB" >/dev/null 2>&1
$PSQL -c "create database $DB" >/dev/null 2>&1

# Minimal Supabase stand-ins: the schema references auth.users and the
# `authenticated` / `service_role` roles, which a bare Postgres does not have.
$PSQL -d "$DB" -c "
  create schema if not exists auth;
  create table if not exists auth.users (id uuid primary key default gen_random_uuid());
  do \$\$ begin create role authenticated; exception when duplicate_object then null; end \$\$;
  do \$\$ begin create role service_role;  exception when duplicate_object then null; end \$\$;
" >/dev/null 2>&1

say "applying db/schema.sql"
if psql -h "$PGSOCK" -p "$PGPORT" -U postgres -d "$DB" -v ON_ERROR_STOP=1 -q \
        -f "$ROOT/db/schema.sql" >/dev/null 2>&1; then
  check 0 "schema applies cleanly to an empty database"
else
  check 1 "schema applies cleanly to an empty database"
  exit 1
fi

say "generating a 3-entry chain with the Python ledger and witnessing it"
WITNESS_JSONL=/tmp/ns_witness_$$.jsonl
python3 - "$ROOT" "$WITNESS_JSONL" <<'PY' > /tmp/ns_witness_$$.sql || exit 1
import json, sys
sys.path.insert(0, sys.argv[1])
from neurosign import ledger, dsse
from pathlib import Path

p = Path(sys.argv[2])
p.unlink(missing_ok=True)
for art, alg in [("ota_firmware", "ML-DSA-44"),
                 ("ota_firmware", "LMS-SHA256-M32-H10"),
                 ("model_graph", "ML-DSA-44")]:
    ledger.append(p, {"artifact": art, "algorithm": alg, "verdict": "pass",
                      "matrix_sha256": "a" * 64})

def q(s):
    return "'" + str(s).replace("'", "''") + "'"

rows = []
for e in ledger.read(p):
    body = ledger.canonical({"seq": e["seq"], "prev": e["prev"],
                             "payload": e["payload"], "ts": e["ts"]}).decode()
    env = {"payloadType": dsse.PAYLOAD_TYPE, "payload": "eyJ4IjoxfQ==",
           "signatures": []}
    rows.append(
        f"({e['seq']},(select id from ns_profile where slug='generic-rv32'),"
        f"{q(e['prev'])},{q(e['hash'])},{q(json.dumps(env))}::jsonb,{q(body)},"
        f"{q(e['payload']['artifact'])},{q(e['payload']['algorithm'])},"
        f"{q(e['payload']['verdict'])}::ns_verdict,'[]'::jsonb,"
        f"'emulated'::ns_evidence_tag)")
print("insert into ns_ledger_entry (seq,profile_id,prev_hash,hash,envelope,"
      "canonical_body,artifact,algorithm,verdict,dimensions,evidence_tag) values\n"
      + ",\n".join(rows) + ";")
PY

if $PSQL -d "$DB" -f /tmp/ns_witness_$$.sql >/dev/null 2>&1; then
  check 0 "witness rows inserted"
else
  check 1 "witness rows inserted"
fi

# 2. the Postgres verifier must reproduce the Python hash exactly
out=$($PSQL -d "$DB" -c "select ok from ns_verify_chain();")
[ "$out" = "t" ] && check 0 "ns_verify_chain() accepts a chain built in Python" \
                 || check 1 "ns_verify_chain() accepts a chain built in Python (got '$out')"
head_pg=$($PSQL -d "$DB" -c "select detail from ns_verify_chain();" | grep -o 'head [0-9a-f]*')
head_py=$(python3 -c "
import sys; sys.path.insert(0,'$ROOT')
from neurosign import ledger
print('head ' + ledger.head('$WITNESS_JSONL')[:16])")
[ "$head_pg" = "$head_py" ] && check 0 "witness head matches local head ($head_pg)" \
                           || check 1 "witness head matches local head ('$head_pg' vs '$head_py')"

# 3. append-only
$PSQL -d "$DB" -c "update ns_ledger_entry set verdict='fail' where seq=1" >/dev/null 2>&1 \
  && check 1 "UPDATE is refused" || check 0 "UPDATE is refused"
$PSQL -d "$DB" -c "delete from ns_ledger_entry where seq=2" >/dev/null 2>&1 \
  && check 1 "DELETE is refused" || check 0 "DELETE is refused"

# 4. tampered body detected (trigger disabled only to *simulate* a disk-level edit)
$PSQL -d "$DB" -c "alter table ns_ledger_entry disable trigger ns_ledger_entry_no_update" >/dev/null 2>&1
$PSQL -d "$DB" -c "update ns_ledger_entry set canonical_body=replace(canonical_body,'\"verdict\":\"pass\"','\"verdict\":\"fail\"') where seq=1" >/dev/null 2>&1
$PSQL -d "$DB" -c "alter table ns_ledger_entry enable trigger ns_ledger_entry_no_update" >/dev/null 2>&1
out=$($PSQL -d "$DB" -c "select ok from ns_verify_chain();")
[ "$out" = "f" ] && check 0 "edited canonical body is detected" \
                 || check 1 "edited canonical body is detected"

# 5. deleted entry leaves a hole
$PSQL -d "$DB" -c "alter table ns_ledger_entry disable trigger ns_ledger_entry_no_update" >/dev/null 2>&1
$PSQL -d "$DB" -c "delete from ns_ledger_entry where seq=1" >/dev/null 2>&1
$PSQL -d "$DB" -c "alter table ns_ledger_entry enable trigger ns_ledger_entry_no_update" >/dev/null 2>&1
out=$($PSQL -d "$DB" -c "select first_bad_seq from ns_verify_chain();")
[ "$out" = "2" ] && check 0 "deleted entry is detected at the next sequence number" \
                 || check 1 "deleted entry is detected (got first_bad_seq='$out', want 2)"

# restore for the RLS section
$PSQL -d "$DB" -c "truncate ns_ledger_entry" >/dev/null 2>&1
$PSQL -d "$DB" -f /tmp/ns_witness_$$.sql >/dev/null 2>&1

# 6. duplicate hash rejected
$PSQL -d "$DB" -c "insert into ns_ledger_entry (seq,profile_id,prev_hash,hash,envelope,canonical_body,artifact,algorithm,verdict,evidence_tag)
  select 99,profile_id,prev_hash,hash,envelope,canonical_body,artifact,algorithm,verdict,evidence_tag
  from ns_ledger_entry where seq=0" >/dev/null 2>&1 \
  && check 1 "duplicate hash rejected" || check 0 "duplicate hash rejected"

# 7. the browser role: read yes, write no
out=$($PSQL -d "$DB" -c "set role authenticated; select count(*) from ns_ledger_summary;" 2>&1 | tail -1)
[ "$out" = "3" ] && check 0 "authenticated can read the summary view ($out rows)" \
                 || check 1 "authenticated can read the summary view (got '$out')"
$PSQL -d "$DB" -c "set role authenticated; insert into ns_ledger_entry (seq,profile_id,prev_hash,hash,envelope,canonical_body,artifact,algorithm,verdict,evidence_tag) values (100,(select id from ns_profile limit 1),'x','y','{}','{}','a','b','pass','emulated');" >/dev/null 2>&1 \
  && check 1 "authenticated cannot INSERT" || check 0 "authenticated cannot INSERT"
$PSQL -d "$DB" -c "set role authenticated; update ns_profile set policy='warn';" >/dev/null 2>&1 \
  && check 1 "authenticated cannot UPDATE the profile" || check 0 "authenticated cannot UPDATE the profile"

rm -f /tmp/ns_witness_$$.sql "$WITNESS_JSONL"

echo
if [ "$fail" -eq 0 ]; then
  say "db schema: ALL CHECKS PASSED"
  exit 0
fi
say "db schema: $fail CHECK(S) FAILED"
exit 1
