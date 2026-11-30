"""Business logic. Every function taking a Principal is gated by @requires and audited."""
import hashlib
import io
import sqlite3
import time
from datetime import date, datetime, timedelta, timezone

import pandas as pd

from . import audit, crypto, settings, store, validators
from .access import SYSTEM, Principal, requires


class AuthFailed(Exception):
    """Wrong credentials or missing consent."""


class AccountLocked(AuthFailed):
    """Too many recent failures."""


# --------------------------------------------------------------------------- sign-in
def _utc_minus(minutes: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


def authenticate(username: str, password: str, consent: bool) -> Principal:
    """Check credentials with lockout, store the consent, and audit the outcome (success or not)."""
    if not consent:
        raise AuthFailed("You must accept the privacy notice before signing in.")
    handle = validators.clean_note(username, 50).lower()
    outcome, principal = "bad", None
    with store.transaction() as conn:
        last_ok = conn.execute("SELECT COALESCE(MAX(attempt_id),0) FROM login_attempts WHERE handle=? AND success=1",
                               (handle,)).fetchone()[0]
        recent_fails = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE handle=? AND success=0 AND attempt_id>? AND at>=?",
            (handle, last_ok, _utc_minus(settings.LOCK_WINDOW_MIN))).fetchone()[0]
        ghost = Principal(None, handle, "unknown")
        if recent_fails >= settings.LOCK_THRESHOLD:
            outcome = "locked"
            audit.append(conn, ghost, "signin_locked", f"handle={handle}")
        else:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
            ok = crypto.check_secret(password or "", row["password"]) if row else (crypto.burn_time(password or "") or False)
            conn.execute("INSERT INTO login_attempts (handle, at, success) VALUES (?,?,?)",
                         (handle, audit.utc_now(), int(ok)))
            if ok:
                outcome = "ok"
                principal = Principal(row["user_id"], row["username"], row["role"])
                conn.execute("INSERT INTO consents (user_id, notice, given_at) VALUES (?,?,?)",
                             (principal.user_id, settings.NOTICE_VERSION, audit.utc_now()))
                audit.append(conn, principal, "login", f"notice={settings.NOTICE_VERSION} accepted")
            else:
                audit.append(conn, ghost, "signin_failed", f"handle={handle}")
    if outcome == "locked":
        raise AccountLocked(f"Too many failed attempts. Try again in {settings.LOCK_WINDOW_MIN} minutes.")
    if outcome != "ok":
        raise AuthFailed("Invalid username or password.")
    return principal


def note(who: Principal, action: str, details: str = "") -> None:
    """Record a UI-level event such as a page view, an export or a sign-out."""
    audit.record(who, action, validators.clean_note(details))


# --------------------------------------------------------------------------- reading
@requires("overview")
def overview(who) -> dict:
    df = store.frame("SELECT COUNT(*) AS n, COALESCE(SUM(anonymized_name IS NOT NULL),0) AS masked FROM patients")
    n, masked = int(df.loc[0, "n"]), int(df.loc[0, "masked"])
    today = date.today().isoformat()
    due = int(store.frame("SELECT COUNT(*) AS c FROM patients WHERE expires_on < ?", (today,)).loc[0, "c"])
    return {"total": n, "masked": masked, "pending": n - masked, "expired": due}


@requires("see_registry")
def registry(who) -> pd.DataFrame:
    """Identifier-free list: ID, dates and status only."""
    return store.frame(
        "SELECT patient_id AS 'Patient ID', date_added AS 'Registered (UTC)', COALESCE(updated_at,'-') AS 'Last updated (UTC)', "
        "CASE WHEN anonymized_name IS NULL THEN 'Awaiting anonymization' ELSE 'Anonymized' END AS 'Status' "
        "FROM patients ORDER BY patient_id")


@requires("see_masked")
def masked_records(who) -> pd.DataFrame:
    return store.frame(
        "SELECT patient_id AS 'Patient ID', anonymized_name AS 'Pseudonym', anonymized_contact AS 'Contact (masked)', "
        "anonymized_diagnosis AS 'Diagnosis group', date_added AS 'Registered (UTC)' "
        "FROM patients WHERE anonymized_name IS NOT NULL ORDER BY patient_id")


@requires("see_raw")
def raw_records(who, purpose: str) -> pd.DataFrame:
    if purpose not in settings.ACCESS_PURPOSES:
        raise validators.InvalidInput("Choose the purpose of this access first.")
    df = store.frame("SELECT patient_id, name, contact, diagnosis, expires_on FROM patients ORDER BY patient_id")
    try:
        for col in ("name", "contact", "diagnosis"):
            df[col] = df[col].map(crypto.unseal)
    except ValueError as exc:
        raise store.StoreError("A stored record failed its authenticity check.") from exc
    audit.record(who, "view_raw", f"{len(df)} records; purpose={purpose}")
    return df.rename(columns={"patient_id": "Patient ID", "name": "Name", "contact": "Contact",
                              "diagnosis": "Diagnosis", "expires_on": "Retained until"})


@requires("see_raw")
def storage_preview(who) -> pd.DataFrame:
    """What the database file really holds: truncated ciphertext beside the masked columns."""
    df = store.frame("SELECT patient_id, name, contact, diagnosis, anonymized_name, anonymized_contact, "
                     "anonymized_diagnosis FROM patients ORDER BY patient_id")
    for col in ("name", "contact", "diagnosis"):
        df[col] = df[col].str.slice(0, 20) + "..."
    return df.rename(columns={"patient_id": "ID", "name": "name (stored)", "contact": "contact (stored)",
                              "diagnosis": "diagnosis (stored)"})


# --------------------------------------------------------------------------- writing
def _add_patient(conn, who, name, contact, diagnosis, added: datetime | None = None) -> int:
    added = added or datetime.now(timezone.utc)
    expires = (added + timedelta(days=settings.RETENTION_DAYS)).date().isoformat()
    cur = conn.execute(
        "INSERT INTO patients (name, contact, diagnosis, date_added, updated_at, expires_on) VALUES (?,?,?,?,?,?)",
        (crypto.seal(name), crypto.seal(contact), crypto.seal(diagnosis),
         added.strftime("%Y-%m-%d %H:%M:%S"), audit.utc_now(), expires))
    audit.append(conn, who, "create", f"patient_id={cur.lastrowid}")
    return cur.lastrowid


@requires("write_records")
def register_patient(who, name: str, contact: str, diagnosis: str) -> int:
    name, contact, diagnosis = validators.clean_name(name), validators.clean_phone(contact), validators.clean_diagnosis(diagnosis)
    with store.transaction() as conn:
        return _add_patient(conn, who, name, contact, diagnosis)


@requires("write_records")
def amend_patient(who, patient_id: int, name: str = "", contact: str = "", diagnosis: str = "") -> list[str]:
    """Blind edit: empty fields stay as they are, so the editor never has to see existing values."""
    changes = {}
    if name.strip():
        changes["name"] = crypto.seal(validators.clean_name(name))
    if contact.strip():
        changes["contact"] = crypto.seal(validators.clean_phone(contact))
    if diagnosis.strip():
        changes["diagnosis"] = crypto.seal(validators.clean_diagnosis(diagnosis))
    if not changes:
        raise validators.InvalidInput("Fill in at least one field to change.")
    with store.transaction() as conn:
        if not conn.execute("SELECT 1 FROM patients WHERE patient_id=?", (patient_id,)).fetchone():
            raise validators.InvalidInput(f"There is no patient with ID {patient_id}.")
        assignments = ", ".join(f"{column} = ?" for column in changes)   # column names are fixed above
        conn.execute(f"UPDATE patients SET {assignments}, anonymized_name=NULL, anonymized_contact=NULL, "
                     f"anonymized_diagnosis=NULL, updated_at=? WHERE patient_id=?",
                     (*changes.values(), audit.utc_now(), patient_id))
        audit.append(conn, who, "update", f"patient_id={patient_id}; fields={'+'.join(changes)}; masking reset")
    return list(changes)


def _mask_one(conn, patient_id: int) -> None:
    row = conn.execute("SELECT contact, diagnosis FROM patients WHERE patient_id=?", (patient_id,)).fetchone()
    seed = crypto.pseudonym_seed(patient_id)
    while True:
        label = f"ANON_{seed}"
        clash = conn.execute("SELECT 1 FROM patients WHERE anonymized_name=? AND patient_id<>?", (label, patient_id)).fetchone()
        if not clash:
            break
        seed = 1000 + (seed - 1000 + 1) % 9000
    conn.execute("UPDATE patients SET anonymized_name=?, anonymized_contact=?, anonymized_diagnosis=? WHERE patient_id=?",
                 (label, crypto.mask_phone(crypto.unseal(row["contact"])),
                  crypto.generalise_diagnosis(crypto.unseal(row["diagnosis"])), patient_id))


@requires("anonymize")
def run_anonymization(who, redo: bool = False) -> int:
    with store.transaction() as conn:
        clause = "" if redo else "WHERE anonymized_name IS NULL"
        ids = [r[0] for r in conn.execute(f"SELECT patient_id FROM patients {clause} ORDER BY patient_id")]
        try:
            for pid in ids:
                _mask_one(conn, pid)
        except ValueError as exc:
            raise store.StoreError("Anonymization stopped: a record failed its authenticity check.") from exc
        audit.append(conn, who, "anonymization", f"{len(ids)} records; ids={ids[:15]}{'...' if len(ids) > 15 else ''}")
    return len(ids)


# --------------------------------------------------------------------------- privacy centre
@requires("manage_privacy")
def retention_report(who) -> pd.DataFrame:
    df = store.frame("SELECT patient_id AS 'Patient ID', date_added AS 'Registered (UTC)', expires_on AS 'Retained until' "
                     "FROM patients ORDER BY expires_on")
    if df.empty:
        df["Days left"], df["Retention status"] = [], []
        return df
    left = (pd.to_datetime(df["Retained until"]) - pd.Timestamp(date.today())).dt.days
    df["Days left"] = left
    df["Retention status"] = left.map(lambda d: "Expired - delete now" if d < 0 else ("Ends within 30 days" if d <= 30 else "Active"))
    return df


@requires("manage_privacy")
def purge_expired(who) -> int:
    with store.transaction() as conn:
        ids = [r[0] for r in conn.execute("SELECT patient_id FROM patients WHERE expires_on < ?", (date.today().isoformat(),))]
        conn.execute("DELETE FROM patients WHERE expires_on < ?", (date.today().isoformat(),))
        audit.append(conn, who, "retention_purge", f"{len(ids)} expired records removed; ids={ids}")
    return len(ids)


@requires("manage_privacy")
def erase_patient(who, patient_id: int, reason: str) -> None:
    reason = validators.clean_note(reason, 100)
    if len(reason) < 3:
        raise validators.InvalidInput("State why the record is being erased.")
    with store.transaction() as conn:
        if conn.execute("DELETE FROM patients WHERE patient_id=?", (patient_id,)).rowcount == 0:
            raise validators.InvalidInput(f"There is no patient with ID {patient_id}.")
        audit.append(conn, who, "erasure", f"patient_id={patient_id}; reason={reason}")


@requires("manage_privacy")
def consent_log(who) -> pd.DataFrame:
    return store.frame("SELECT u.username AS 'User', c.notice AS 'Notice version', c.given_at AS 'Accepted (UTC)' "
                       "FROM consents c JOIN users u ON u.user_id = c.user_id ORDER BY c.consent_id DESC")


# --------------------------------------------------------------------------- audit access
@requires("read_audit")
def audit_trail(who) -> pd.DataFrame:
    return store.frame("SELECT log_id AS 'Log ID', user_id AS 'User ID', role AS 'Role', action AS 'Action', "
                       "timestamp AS 'Timestamp (UTC)', details AS 'Details', substr(chain_hash,1,12) AS 'Chain hash' "
                       "FROM logs ORDER BY log_id DESC")


@requires("read_audit")
def verify_audit(who) -> audit.ChainReport:
    report = audit.check_chain()
    state = "intact" if report.intact else f"BROKEN at {report.broken_at}"
    audit.record(who, "audit_check", f"{report.entries} entries; chain {state}")
    return report


@requires("read_audit")
def seal_audit(who) -> tuple[int, str]:
    count, head = audit.seal_head()
    audit.record(who, "audit_seal", f"head sealed at log {count}")
    return count, head


@requires("read_audit")
def activity(who) -> pd.DataFrame:
    return store.frame("SELECT substr(timestamp,1,10) AS day, role, action, COALESCE(user_id,0) AS uid FROM logs")


# --------------------------------------------------------------------------- backup & export
BACKUP_COLUMNS = ["patient_id", "name", "contact", "diagnosis", "anonymized_name", "anonymized_contact",
                  "anonymized_diagnosis", "date_added", "updated_at", "expires_on"]


@requires("backup")
def export_backup(who) -> tuple[bytes, str]:
    """Encrypted-at-rest CSV plus its SHA-256 checksum for later verification."""
    data = store.frame(f"SELECT {', '.join(BACKUP_COLUMNS)} FROM patients ORDER BY patient_id").to_csv(index=False).encode()
    return data, hashlib.sha256(data).hexdigest()


@requires("backup")
def import_backup(who, data: bytes, expected_sha256: str = "") -> tuple[int, int]:
    if expected_sha256.strip() and hashlib.sha256(data).hexdigest() != expected_sha256.strip().lower():
        raise validators.InvalidInput("Checksum mismatch: the backup file was altered or is incomplete.")
    try:
        df = pd.read_csv(io.BytesIO(data), dtype=str, keep_default_na=False)
    except Exception as exc:
        raise validators.InvalidInput("That file is not a readable CSV backup.") from exc
    if list(df.columns) != BACKUP_COLUMNS:
        raise validators.InvalidInput("The backup does not have the expected columns.")
    added = skipped = 0
    with store.transaction() as conn:
        for r in df.to_dict("records"):
            if not r["patient_id"].isdigit() or not all(crypto.token_ok(r[c]) for c in ("name", "contact", "diagnosis")):
                raise validators.InvalidInput("The backup contains a record that fails the authenticity check.")
            masked = [r[c] or None for c in ("anonymized_name", "anonymized_contact", "anonymized_diagnosis")]
            if len({m is None for m in masked}) != 1:
                raise validators.InvalidInput("The backup contains a half-anonymized record.")
            cur = conn.execute(
                "INSERT OR IGNORE INTO patients (patient_id, name, contact, diagnosis, anonymized_name, anonymized_contact, "
                "anonymized_diagnosis, date_added, updated_at, expires_on) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (int(r["patient_id"]), r["name"], r["contact"], r["diagnosis"], *masked,
                 r["date_added"], r["updated_at"] or None, r["expires_on"]))
            added += cur.rowcount
            skipped += 1 - cur.rowcount
        audit.append(conn, who, "restore", f"{added} added, {skipped} already present")
    return added, skipped


@requires("export_masked")
def export_masked(who) -> bytes:
    return masked_records.__wrapped__(who).to_csv(index=False).encode()


@requires("read_audit")
def export_audit(who) -> bytes:
    return audit_trail.__wrapped__(who).to_csv(index=False).encode()


# --------------------------------------------------------------------------- health
def health() -> tuple[bool, float]:
    start = time.perf_counter()
    try:
        conn = store.open_db()
        try:
            conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
        finally:
            conn.close()
        return True, (time.perf_counter() - start) * 1000
    except sqlite3.Error:
        return False, (time.perf_counter() - start) * 1000
