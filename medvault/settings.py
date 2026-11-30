"""Central configuration: file locations, limits and the role -> permission table."""
import os
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DB_FILE = Path(os.environ.get("MEDVAULT_DB", BASE / "vault.db"))
KEY_FILE = BASE / "vault.key"
ANCHOR_FILE = BASE / "audit_anchor.txt"

RETENTION_DAYS = 730          # storage limitation: records expire after two years
LOCK_THRESHOLD = 4            # failed sign-ins ...
LOCK_WINDOW_MIN = 10          # ... inside this many minutes lock the account
IDLE_TIMEOUT_MIN = 15         # automatic sign-out after inactivity
NOTICE_VERSION = "2026-11"    # version of the privacy notice users consent to

# Role -> set of capabilities. Everything the services layer does is gated by one of these.
ROLE_PERMS = {
    "admin": {"overview", "see_registry", "see_masked", "see_raw", "write_records", "anonymize",
              "manage_privacy", "read_audit", "backup", "export_masked"},
    "doctor": {"overview", "see_masked", "export_masked"},
    "receptionist": {"overview", "see_registry", "write_records"},
}

ACCESS_PURPOSES = (
    "Clinical care support",
    "Patient access request (GDPR Art. 15)",
    "Record correction (GDPR Art. 16)",
    "Billing or insurance query",
    "Security investigation",
)
