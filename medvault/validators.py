"""Input validation. Anything that fails here never reaches the database."""
import re


class InvalidInput(ValueError):
    """User supplied data that does not meet the rules."""


_NAME = re.compile(r"^[^\W\d_](?:[^\W\d_]|[ .'\-]){1,79}$", re.UNICODE)
_PHONE = re.compile(r"^\+?[0-9][0-9\-\s()]{5,22}$")


def clean_name(value: str) -> str:
    value = (value or "").strip()
    if not _NAME.match(value):
        raise InvalidInput("Name must be 2-80 letters; spaces, dots, apostrophes and hyphens are allowed.")
    return value


def clean_phone(value: str) -> str:
    value = (value or "").strip()
    digits = re.sub(r"\D", "", value)
    if not _PHONE.match(value) or not 7 <= len(digits) <= 15:
        raise InvalidInput("Contact must be a phone number with 7 to 15 digits, for example 0312-5550142.")
    return value


def clean_diagnosis(value: str) -> str:
    value = (value or "").strip()
    if not 2 <= len(value) <= 160 or any(ord(c) < 32 for c in value):
        raise InvalidInput("Diagnosis must be 2-160 printable characters.")
    return value


def clean_note(value: str, limit: int = 160) -> str:
    return "".join(c if ord(c) >= 32 else " " for c in str(value))[:limit].strip()
