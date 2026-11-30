"""First-run set-up: schema, the three demo accounts and a set of fictional patients."""
from datetime import datetime, timedelta, timezone

from . import audit, crypto, services, store
from .access import SYSTEM

DEMO_ACCOUNTS = [
    ("admin", "admin123", "admin"),
    ("Dr. Muntaha", "doc123", "doctor"),
    ("Roha_recep", "rec123", "receptionist"),
]

# (name, contact, diagnosis, registered N days ago). All fictional.
FICTIONAL_PATIENTS = [
    ("Rabia Anwar", "0312-5550142", "Iron-deficiency anaemia", 35),
    ("Daniyal Mirza", "0333-5550187", "Type 1 diabetes", 150),
    ("Hira Baig", "0300-5550933", "Bronchial asthma", 260),
    ("Saad Lodhi", "0345-5550621", "Typhoid fever", 12),
    ("Komal Rizvi", "0321-5550478", "Migraine with aura", 90),
    ("Faizan Shah", "0302-5550256", "Lower back strain", 400),
    ("Nimra Chaudhry", "0336-5550719", "Generalised anxiety disorder", 55),
    ("Talha Memon", "0311-5550364", "Chronic kidney disease", 720),
    ("Iqra Hashmi", "0344-5550805", "Peptic ulcer", 6),
    ("Adeel Rauf", "0305-5550592", "Hypertension", 3),
    ("Mehwish Soomro", "0322-5550447", "Pneumonia", 760),
]


def populate() -> None:
    store.create_schema()
    with store.transaction() as conn:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        for username, password, role in DEMO_ACCOUNTS:
            conn.execute("INSERT INTO users (username, password, role) VALUES (?,?,?)",
                         (username, crypto.hash_secret(password), role))
        audit.append(conn, SYSTEM, "setup", "schema created; demo accounts added")
        now = datetime.now(timezone.utc)
        for i, (name, contact, diagnosis, age) in enumerate(FICTIONAL_PATIENTS):
            pid = services._add_patient(conn, SYSTEM, name, contact, diagnosis, now - timedelta(days=age))
            if i < 8:
                services._mask_one(conn, pid)      # the three newest stay unmasked for the demo
        audit.append(conn, SYSTEM, "anonymization", "setup: 8 of 11 sample records masked")
