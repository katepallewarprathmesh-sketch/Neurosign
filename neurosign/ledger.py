"""Append-only, hash-chained ledger of signing decisions.

Each entry commits to the previous entry's hash, so removing or editing an
entry breaks every subsequent hash. That gives *tamper evidence*, not tamper
proof -- someone who can rewrite the whole file can recompute every hash. Real
assurance comes from exporting the head hash to an external witness (the
Supabase ledger table, or a transparency log). This module is honest about that
distinction and the docs say so too.

Canonicalisation matters: the hash is over a canonical JSON encoding with a
fixed key order and no whitespace, so a re-serialised entry hashes the same.
Naively hashing `json.dumps(entry)` makes the ledger fail to verify whenever a
tool reformats it.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def entry_hash(seq: int, prev: str, payload: dict, ts: float | None = None) -> str:
    body = {"seq": seq, "prev": prev, "payload": payload,
            "ts": (ts if ts is not None else int(time.time()))}
    return hashlib.sha256(canonical(body)).hexdigest()


def read(path: Path) -> list[dict]:
    if not Path(path).exists():
        return []
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def append(path: Path, payload: dict) -> dict:
    entries = read(path)
    prev = entries[-1]["hash"] if entries else GENESIS
    seq = len(entries)
    ts = int(time.time())
    e = {"seq": seq, "prev": prev, "payload": payload, "ts": ts,
         "hash": entry_hash(seq, prev, payload, ts)}
    with open(path, "a") as fh:
        fh.write(json.dumps(e, sort_keys=True) + "\n")
    return e


def verify_file(path: Path) -> tuple[bool, str]:
    """Recompute the chain and report the first inconsistency found."""
    entries = read(path)
    if not entries:
        return False, "ledger is empty"
    prev = GENESIS
    for i, e in enumerate(entries):
        for field in ("seq", "prev", "payload", "ts", "hash"):
            if field not in e:
                return False, f"entry {i} missing field {field!r}"
        if e["seq"] != i:
            return False, f"entry {i} has seq {e['seq']}: entries were reordered or removed"
        if e["prev"] != prev:
            return False, f"entry {i} prev {e['prev'][:16]} != {prev[:16]}: chain broken"
        want = entry_hash(e["seq"], e["prev"], e["payload"], e["ts"])
        if want != e["hash"]:
            return False, f"entry {i} hash mismatch: payload was edited"
        prev = e["hash"]
    return True, f"{len(entries)} entries intact, head {prev[:16]}"


def head(path: Path) -> str:
    entries = read(path)
    return entries[-1]["hash"] if entries else GENESIS


def seqno(path: Path) -> list[dict]:
    """Minimal export for witnesses: (seq, hash) pairs only."""
    return [{"seq": e["seq"], "hash": e["hash"]} for e in read(path)]


class Ledger:
    """The ledger as an object, so callers need not know it is a JSONL file.

    The on-disk format (one canonical-JSON object per line, each committing to
    the previous entry's hash) is an implementation detail. What callers should
    depend on is: append returns the new entry, and verify tells you whether the
    whole chain is intact and where it first broke.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def append(self, payload: dict) -> dict:
        return append(self.path, payload)

    def verify(self) -> tuple[bool, str]:
        return verify_file(self.path)

    @property
    def head(self) -> str:
        return head(self.path)

    def entries(self) -> list[dict]:
        return read(self.path)

    def __len__(self) -> int:
        return len(read(self.path))

    def __iter__(self):
        return iter(read(self.path))

    def __repr__(self) -> str:
        return f"Ledger({self.path!s}, {len(self)} entries)"
