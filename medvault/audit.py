"""Tamper-evident audit trail: each row's hash covers the previous row's hash (a hash chain)."""
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

from . import settings, store

GENESIS = "GENESIS"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _digest(prev: str, user_id, role: str, action: str, stamp: str, details: str) -> str:
    material = "\x1f".join([prev, "" if user_id is None else str(user_id), role, action, stamp, details])
    return hashlib.sha256(material.encode()).hexdigest()


def append(conn, who, action: str, details: str = "") -> None:
    """Write one entry using an open transaction, so the action and its record commit together."""
    row = conn.execute("SELECT chain_hash FROM logs ORDER BY log_id DESC LIMIT 1").fetchone()
    prev = row["chain_hash"] if row else GENESIS
    stamp = utc_now()
    conn.execute(
        "INSERT INTO logs (user_id, role, action, timestamp, details, prev_hash, chain_hash) VALUES (?,?,?,?,?,?,?)",
        (who.user_id, who.role, action, stamp, details, prev, _digest(prev, who.user_id, who.role, action, stamp, details)))


def record(who, action: str, details: str = "") -> None:
    with store.transaction() as conn:
        append(conn, who, action, details)


@dataclass
class ChainReport:
    intact: bool
    entries: int
    broken_at: int | None
    head: str
    anchor_matches: bool | None   # None when no anchor has been sealed yet


def check_chain() -> ChainReport:
    conn = store.open_db()
    try:
        prev, count, bad = GENESIS, 0, None
        for r in conn.execute("SELECT * FROM logs ORDER BY log_id"):
            expected = _digest(prev, r["user_id"], r["role"], r["action"], r["timestamp"], r["details"])
            if r["prev_hash"] != prev or r["chain_hash"] != expected:
                bad = r["log_id"]
                break
            prev, count = r["chain_hash"], count + 1
    finally:
        conn.close()
    anchor = read_anchor()
    matches = None
    if anchor:
        sealed_count, sealed_head = anchor
        conn = store.open_db()
        try:
            row = conn.execute("SELECT chain_hash FROM logs WHERE log_id = ?", (sealed_count,)).fetchone()
        finally:
            conn.close()
        matches = bool(row) and row["chain_hash"] == sealed_head
    return ChainReport(bad is None, count, bad, prev, matches)


def seal_head() -> tuple[int, str]:
    """Write the current head hash to a file kept outside the database (detects tail truncation)."""
    conn = store.open_db()
    try:
        row = conn.execute("SELECT log_id, chain_hash FROM logs ORDER BY log_id DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    settings.ANCHOR_FILE.write_text(f"{row['log_id']} {row['chain_hash']}\n")
    return row["log_id"], row["chain_hash"]


def read_anchor():
    if not settings.ANCHOR_FILE.exists():
        return None
    try:
        count, head = settings.ANCHOR_FILE.read_text().split()
        return int(count), head
    except ValueError:
        return None
