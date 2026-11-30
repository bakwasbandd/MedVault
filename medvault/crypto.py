"""Cryptographic helpers: Fernet sealing, scrypt password hashing, masking rules."""
import hashlib
import hmac
import os
import re
import secrets

from cryptography.fernet import Fernet, InvalidToken

from . import settings


def _load_key() -> bytes:
    env = os.environ.get("MEDVAULT_KEY")
    if env:
        return env.encode()
    if settings.KEY_FILE.exists():
        return settings.KEY_FILE.read_bytes().strip()
    key = Fernet.generate_key()
    settings.KEY_FILE.write_bytes(key)
    try:
        os.chmod(settings.KEY_FILE, 0o600)
    except OSError:
        pass
    return key


_KEY = _load_key()
_FERNET = Fernet(_KEY)


# ---- reversible encryption (Confidentiality) ------------------------------------------
def seal(plain: str) -> str:
    return _FERNET.encrypt(plain.encode()).decode()


def unseal(token: str) -> str:
    try:
        return _FERNET.decrypt(token.encode()).decode()
    except (InvalidToken, ValueError, UnicodeError) as exc:
        raise ValueError("stored value failed authentication (wrong key or altered data)") from exc


def token_ok(token: str) -> bool:
    try:
        unseal(token)
        return True
    except ValueError:
        return False


# ---- password hashing with scrypt -----------------------------------------------------
_N, _R, _P = 2 ** 14, 8, 1


def hash_secret(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${digest.hex()}"


def check_secret(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        probe = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(probe.hex(), digest)
    except (ValueError, TypeError):
        return False


_DECOY = hash_secret("decoy-" + secrets.token_hex(4))


def burn_time(password: str) -> None:
    """Spend the same time on unknown usernames as on real ones."""
    check_secret(password, _DECOY)


# ---- masking rules --------------------------------------------------------------------
def pseudonym_seed(patient_id: int) -> int:
    """Keyed, non-sequential 4-digit seed so pseudonyms do not reveal registration order."""
    mac = hmac.new(_KEY, f"pseudonym:{patient_id}".encode(), hashlib.sha256).digest()
    return 1000 + int.from_bytes(mac[:4], "big") % 9000


def mask_phone(contact: str) -> str:
    digits = re.sub(r"\D", "", contact)
    return "XXX-XXX-" + digits[-4:]


# Diagnosis generalisation: free text -> ICD-10 chapter style label (data minimisation).
_CHAPTERS = [
    ("Neoplasms (C00-D48)", ("cancer", "tumor", "tumour", "lymphoma", "leukemia", "carcinoma")),
    ("Blood disorders (D50-D89)", ("anaemia", "anemia", "thalassemia", "haemophilia", "hemophilia")),
    ("Endocrine / metabolic (E00-E90)", ("diabetes", "thyroid", "insulin", "obesity")),
    ("Mental and behavioural (F00-F99)", ("anxiety", "depress", "bipolar", "schizo", "ptsd")),
    ("Nervous system (G00-G99)", ("migraine", "epilepsy", "parkinson", "seizure", "neuropathy")),
    ("Circulatory system (I00-I99)", ("hypertension", "blood pressure", "heart", "cardiac", "stroke", "angina")),
    ("Respiratory system (J00-J99)", ("asthma", "pneumonia", "bronch", "copd", "tuberculosis")),
    ("Digestive system (K00-K93)", ("ulcer", "gastritis", "gerd", "colitis", "appendic", "hepatitis")),
    ("Musculoskeletal (M00-M99)", ("back", "arthritis", "fracture", "sprain", "osteo")),
    ("Genitourinary (N00-N99)", ("kidney", "renal", "ckd", "dialysis")),
    ("Infectious diseases (A00-B99)", ("typhoid", "dengue", "malaria", "cholera", "infection", "covid")),
]


def generalise_diagnosis(text: str) -> str:
    low = text.lower()
    for label, words in _CHAPTERS:
        if any(w in low for w in words):
            return label
    return "Other / unclassified"
