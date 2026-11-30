"""
check_vault.py - self-checks for the MedVault CIA and GDPR requirements.
Run:  python check_vault.py      (uses a temporary database; vault.db is never touched)
"""
import os
import sqlite3
import tempfile

os.environ["MEDVAULT_DB"] = os.path.join(tempfile.mkdtemp(), "check.db")

from pathlib import Path  # noqa: E402

from medvault import access, audit, crypto, seed, services, settings, store, validators  # noqa: E402

settings.ANCHOR_FILE = Path(tempfile.mkdtemp()) / "anchor.txt"   # keep the real anchor file untouched

results = []


def ok(label, condition):
    assert condition, "FAILED: " + label
    results.append(label)
    print("  ok  ", label)


def raises(exc, fn, *a, **k):
    try:
        fn(*a, **k)
    except exc:
        return True
    return False


seed.populate()
admin = services.authenticate("admin", "admin123", True)
doctor = services.authenticate("Dr. Muntaha", "doc123", True)
recep = services.authenticate("Roha_recep", "rec123", True)
raw_bytes = settings.DB_FILE.read_bytes()

print("\nConfidentiality")
ok("passwords are scrypt hashes", all(r[0].startswith("scrypt$") for r in sqlite3.connect(settings.DB_FILE).execute("SELECT password FROM users")))
ok("database file holds no plain-text names, phones or diagnoses",
   not any(s in raw_bytes for s in (b"Rabia", b"Daniyal", b"0312-5550142", b"Type 1 diabetes")))
ok("Fernet round trip", crypto.unseal(crypto.seal("sample")) == "sample")
ok("altered ciphertext is rejected", raises(ValueError, crypto.unseal, crypto.seal("x")[:-3] + "AAA"))
ok("phone mask keeps only the last four digits", crypto.mask_phone("0333-5554592") == "XXX-XXX-4592")
ok("diagnosis is generalised to a chapter", crypto.generalise_diagnosis("Type 2 Diabetes").startswith("Endocrine"))
masked = services.masked_records(doctor)
ok("doctor sees pseudonyms and masked phones only", masked["Pseudonym"].str.match(r"^ANON_\d{4}$").all()
   and masked["Contact (masked)"].str.startswith("XXX-XXX-").all())
ok("pseudonyms are unique", masked["Pseudonym"].is_unique)
ok("doctor cannot read raw data", raises(access.AccessDenied, services.raw_records, doctor, settings.ACCESS_PURPOSES[0]))
ok("receptionist cannot read masked data", raises(access.AccessDenied, services.masked_records, recep))
ok("receptionist cannot read raw data", raises(access.AccessDenied, services.raw_records, recep, settings.ACCESS_PURPOSES[0]))
ok("receptionist registry has no personal columns",
   set(services.registry(recep).columns) == {"Patient ID", "Registered (UTC)", "Last updated (UTC)", "Status"})
ok("admin can decrypt with a stated purpose", "Rabia Anwar" in services.raw_records(admin, settings.ACCESS_PURPOSES[0])["Name"].values)
ok("decryption without a purpose is refused", raises(validators.InvalidInput, services.raw_records, admin, "curiosity"))

print("\nIntegrity")
pid = services.register_patient(recep, "Sana Yousuf", "0301-5559911", "Seasonal influenza")
ok("receptionist can register a patient", pid > 0)
ok("new record is hidden from the doctor until anonymized", pid not in services.masked_records(doctor)["Patient ID"].values)
ok("admin anonymization processes pending records", services.run_anonymization(admin) >= 1)
ok("doctor now sees the record", pid in services.masked_records(doctor)["Patient ID"].values)
services.amend_patient(recep, pid, diagnosis="Hepatitis A")
ok("editing resets the masked copy", pid not in services.masked_records(doctor)["Patient ID"].values)
ok("doctor cannot create or edit", raises(access.AccessDenied, services.register_patient, doctor, "Eve Intruder", "0300-0000000", "None")
   and raises(access.AccessDenied, services.amend_patient, doctor, pid, name="Eve"))
ok("receptionist cannot anonymize or erase", raises(access.AccessDenied, services.run_anonymization, recep)
   and raises(access.AccessDenied, services.erase_patient, recep, pid, "x"))
ok("digits in a name are rejected", raises(validators.InvalidInput, services.register_patient, recep, "B0b'; DROP TABLE patients;--", "0300-1112223", "Flu"))
ok("a bad phone number is rejected", raises(validators.InvalidInput, services.register_patient, recep, "Valid Name", "12ab", "Flu"))
conn = sqlite3.connect(settings.DB_FILE, isolation_level=None)
ok("database refuses to change date_added", raises(sqlite3.DatabaseError, conn.execute, "UPDATE patients SET date_added='2000-01-01' WHERE patient_id=1"))
ok("database refuses to update audit rows", raises(sqlite3.DatabaseError, conn.execute, "UPDATE logs SET role='admin' WHERE log_id=1"))
ok("database refuses to delete audit rows", raises(sqlite3.DatabaseError, conn.execute, "DELETE FROM logs WHERE log_id=1"))
ok("database refuses an invalid role", raises(sqlite3.IntegrityError, conn.execute, "INSERT INTO users(username,password,role) VALUES('x','y','root')"))
ok("database refuses a half-anonymized row", raises(sqlite3.IntegrityError, conn.execute, "UPDATE patients SET anonymized_contact=NULL WHERE patient_id=1"))
report = services.verify_audit(admin)
ok(f"audit chain verifies ({report.entries} entries)", report.intact)
actions = set(services.audit_trail(admin)["Action"])
ok("log captures login, create, update, anonymization and access_denied",
   {"login", "create", "update", "anonymization", "access_denied"} <= actions)
ok("only the admin can read the audit trail", raises(access.AccessDenied, services.audit_trail, doctor)
   and raises(access.AccessDenied, services.audit_trail, recep))
ok("no personal data is written to the log",
   not services.audit_trail(admin)["Details"].str.contains("Sana|Hepatitis|0301-5559911|Rabia", regex=True).any())
head = services.seal_audit(admin)
ok("head hash can be sealed outside the database", settings.ANCHOR_FILE.exists() and audit.check_chain().anchor_matches is True)
conn.execute("DROP TRIGGER logs_block_update")
conn.execute("UPDATE logs SET details='nothing happened' WHERE log_id=4")
bad = audit.check_chain()
ok(f"rewriting a log row is detected (chain breaks at {bad.broken_at})", (not bad.intact) and bad.broken_at == 4)
conn.close()

print("\nAvailability and GDPR")
for _ in range(settings.LOCK_THRESHOLD):
    raises(services.AuthFailed, services.authenticate, "Dr. Muntaha", "wrong", True)
ok("repeated failures lock the account", raises(services.AccountLocked, services.authenticate, "Dr. Muntaha", "doc123", True))
ok("a missing consent tick blocks sign-in", raises(services.AuthFailed, services.authenticate, "admin", "admin123", False))
ok("consent is stored per sign-in", store.frame("SELECT COUNT(*) AS c FROM consents").loc[0, "c"] >= 3)
ok("unknown user gets the same generic error", raises(services.AuthFailed, services.authenticate, "ghost", "x", True))
admin2 = services.authenticate("admin", "admin123", True)
csv_bytes, digest = services.export_backup(admin2)
ok("backup stays encrypted", b"Rabia" not in csv_bytes and b"gAAAA" in csv_bytes)
services.erase_patient(admin2, 1, "erasure request test")
ok("erasure removes the record", 1 not in services.registry(admin2)["Patient ID"].values)
ok("restore rejects a wrong checksum", raises(validators.InvalidInput, services.import_backup, admin2, csv_bytes, "0" * 64))
added, skipped = services.import_backup(admin2, csv_bytes, digest)
ok(f"restore brings the record back ({added} added, {skipped} present)", added == 1 and 1 in services.registry(admin2)["Patient ID"].values)
ok("restore rejects a malformed file", raises(validators.InvalidInput, services.import_backup, admin2, b"a,b\n1,2\n"))
ok("retention report flags expired records", (services.retention_report(admin2)["Retention status"] == "Expired - delete now").any())
ok("purge removes expired records", services.purge_expired(admin2) >= 1)
ok("health check passes", services.health()[0])
real = settings.DB_FILE
settings.DB_FILE = "/nonexistent/none.db"
ok("outage becomes a friendly StoreError", raises(store.StoreError, services.overview, admin2))
ok("health check reports the outage", services.health()[0] is False)
settings.DB_FILE = real

print(f"\nALL {len(results)} CHECKS PASSED")
