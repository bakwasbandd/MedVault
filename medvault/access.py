"""Who is asking (Principal) and the decorator that enforces role-based access control."""
import functools
from dataclasses import dataclass

from . import audit, settings


class AccessDenied(Exception):
    """The signed-in role does not hold the required capability."""


@dataclass(frozen=True)
class Principal:
    user_id: int | None
    username: str
    role: str


SYSTEM = Principal(None, "system", "system")


def requires(capability: str):
    """Decorator: the first argument of the wrapped service must be a Principal holding `capability`."""
    def decorate(func):
        @functools.wraps(func)
        def guarded(who, *args, **kwargs):
            if not isinstance(who, Principal) or capability not in settings.ROLE_PERMS.get(who.role, ()):
                actor = who if isinstance(who, Principal) else Principal(None, "anonymous", "anonymous")
                try:
                    audit.record(actor, "access_denied", f"{func.__name__} requires '{capability}'")
                except Exception:
                    pass
                raise AccessDenied(f"The {actor.role} role is not allowed to do this ({capability}).")
            return func(who, *args, **kwargs)
        return guarded
    return decorate
