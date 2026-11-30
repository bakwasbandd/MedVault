"""SQLite access: schema, transactions and read helpers."""
import sqlite3
from contextlib import contextmanager

import pandas as pd

from . import settings


class StoreError(Exception):
    """Database problem, worded so it is safe to show to a user."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password TEXT NOT NULL,                              -- scrypt hash, never plain text
    role     TEXT NOT NULL CHECK (role IN ('admin','doctor','receptionist'))
);

CREATE TABLE IF NOT EXISTS patients (
    patient_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name                 TEXT NOT NULL,                  -- Fernet token
    contact              TEXT NOT NULL,                  -- Fernet token
    diagnosis            TEXT NOT NULL,                  -- Fernet token
    anonymized_name      TEXT UNIQUE,
    anonymized_contact   TEXT,
    anonymized_diagnosis TEXT,
    date_added           TEXT NOT NULL,
    updated_at           TEXT,
    expires_on           TEXT NOT NULL,                  -- retention timer
    CHECK ((anonymized_name IS NULL AND anonymized_contact IS NULL AND anonymized_diagnosis IS NULL)
        OR (anonymized_name IS NOT NULL AND anonymized_contact IS NOT NULL AND anonymized_diagnosis IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS logs (
    log_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    role       TEXT NOT NULL,
    action     TEXT NOT NULL,
    timestamp  TEXT NOT NULL,
    details    TEXT NOT NULL DEFAULT '',
    prev_hash  TEXT NOT NULL,
    chain_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
    handle     TEXT NOT NULL,
    at         TEXT NOT NULL,
    success    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS consents (
    consent_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(user_id),
    notice     TEXT NOT NULL,
    given_at   TEXT NOT NULL
);

-- The audit trail is append-only at the database level.
CREATE TRIGGER IF NOT EXISTS logs_block_update BEFORE UPDATE ON logs
BEGIN SELECT RAISE(ABORT, 'audit trail is append-only (update refused)'); END;
CREATE TRIGGER IF NOT EXISTS logs_block_delete BEFORE DELETE ON logs
BEGIN SELECT RAISE(ABORT, 'audit trail is append-only (delete refused)'); END;

-- A record's identity and registration time are fixed for life.
CREATE TRIGGER IF NOT EXISTS patients_fixed_identity BEFORE UPDATE OF patient_id, date_added ON patients
BEGIN SELECT RAISE(ABORT, 'patient_id and date_added cannot be changed'); END;
"""


def open_db() -> sqlite3.Connection:
    conn = sqlite3.connect(settings.DB_FILE, timeout=10, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def transaction():
    """BEGIN IMMEDIATE ... COMMIT; rolls back and raises StoreError on any database failure."""
    try:
        conn = open_db()
    except sqlite3.Error as exc:
        raise StoreError("The database cannot be reached right now. Please try again in a moment.") from exc
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except sqlite3.IntegrityError as exc:
        _undo(conn)
        raise StoreError(f"The database rejected that change: {exc}") from exc
    except sqlite3.Error as exc:
        _undo(conn)
        raise StoreError("A database error occurred and nothing was saved.") from exc
    except Exception:
        _undo(conn)
        raise
    finally:
        conn.close()


def _undo(conn) -> None:
    try:
        conn.execute("ROLLBACK")
    except sqlite3.Error:
        pass


def frame(sql: str, params: tuple = ()) -> pd.DataFrame:
    try:
        conn = open_db()
        try:
            return pd.read_sql_query(sql, conn, params=params)
        finally:
            conn.close()
    except (sqlite3.Error, pd.errors.DatabaseError) as exc:
        raise StoreError("Data could not be read from the database.") from exc


def create_schema() -> None:
    try:
        conn = open_db()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise StoreError("The database could not be prepared.") from exc
