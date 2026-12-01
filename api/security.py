"""Password hashing for dashboard users (Argon2id). Real accounts, so a real KDF (ADR-0002
covers attacker passwords, which are never stored; these are the defenders' own)."""

import asyncio

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError

# Every parameter is explicit, not left to the library default. Verification reads the
# parameters from the stored hash, so raising these later does not lock anyone out.
_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # KiB (64 MiB)
    parallelism=4,
    hash_len=32,
    salt_len=16,
    encoding="utf-8",
    type=Type.ID,
)

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256


def hash_password(password: str) -> str:
    """Return an Argon2id hash string (includes its own random salt and parameters)."""
    return _HASHER.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """True only if ``password`` matches ``stored_hash``. A malformed hash is a mismatch."""
    try:
        return _HASHER.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


class PasswordVerifier:
    """Async, concurrency-bounded password checks.

    Argon2 needs 64 MiB and noticeable CPU per check, so checks run in worker threads (they
    must not block the event loop) and at most ``concurrency`` run at once. Without the
    bound, many parallel logins could exhaust memory before the rate limiter has recorded a
    single failure.
    """

    def __init__(self, concurrency: int = 2) -> None:
        self._gate = asyncio.Semaphore(concurrency)
        self._dummy_hash: str | None = None

    async def warm_up(self) -> None:
        """Compute the hash used to equalize timing for unknown usernames."""
        self._dummy_hash = await asyncio.to_thread(hash_password, "unknown-user-timing-pad")

    async def verify(self, stored_hash: str | None, password: str) -> bool:
        """Check ``password``. With ``stored_hash=None`` (unknown user) do the same work
        against a dummy hash and return False, so response time does not reveal which
        usernames exist."""
        if self._dummy_hash is None:
            await self.warm_up()
        assert self._dummy_hash is not None
        target = stored_hash if stored_hash is not None else self._dummy_hash
        async with self._gate:
            matched = await asyncio.to_thread(verify_password, target, password)
        return matched and stored_hash is not None
