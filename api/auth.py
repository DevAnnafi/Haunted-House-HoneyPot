"""Login sessions, CSRF checks, login rate limiting, and the FastAPI auth dependencies.

Login sessions live in memory: the dashboard database roles cannot create tables, the
service is a single process (no distributed deployment), and a restart only forces a new
login. The cookie holds a random token; the store keeps only its SHA-256, so a memory dump
does not yield usable cookies.
"""

import hashlib
import hmac
import ipaddress
import math
import secrets
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Request

from api.config import Network

COOKIE_NAME = "hp_session"
COOKIE_PATH = "/api"
CSRF_HEADER = "X-CSRF-Token"

Role = Literal["admin", "judge"]
ROLES: tuple[Role, ...] = ("admin", "judge")


@dataclass
class AuthSession:
    """One logged-in dashboard user."""

    key: str  # SHA-256 of the cookie token
    username: str
    role: Role
    csrf_token: str
    expires_at: float  # time.monotonic() deadline


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SessionStore:
    """Bounded in-memory store of login sessions with an absolute lifetime."""

    def __init__(
        self,
        ttl_seconds: int,
        max_sessions: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl_seconds
        self._max = max_sessions
        self._clock = clock
        self._sessions: dict[str, AuthSession] = {}

    def create(self, username: str, role: Role) -> tuple[str, AuthSession]:
        """Start a session. Returns the cookie token (shown once) and the session."""
        self._purge_expired()
        while len(self._sessions) >= self._max:
            # Full of live sessions: drop the oldest (dicts keep insertion order).
            del self._sessions[next(iter(self._sessions))]
        token = secrets.token_urlsafe(32)
        session = AuthSession(
            key=_digest(token),
            username=username,
            role=role,
            csrf_token=secrets.token_urlsafe(32),
            expires_at=self._clock() + self._ttl,
        )
        self._sessions[session.key] = session
        return token, session

    def get(self, token: str | None) -> AuthSession | None:
        if not token:
            return None
        session = self._sessions.get(_digest(token))
        if session is None:
            return None
        if session.expires_at <= self._clock():
            del self._sessions[session.key]
            return None
        return session

    def is_active(self, session: AuthSession) -> bool:
        """True while ``session`` has not expired and has not been logged out."""
        current = self._sessions.get(session.key)
        return current is not None and current.expires_at > self._clock()

    def delete(self, session: AuthSession) -> None:
        self._sessions.pop(session.key, None)

    def _purge_expired(self) -> None:
        now = self._clock()
        for key in [k for k, s in self._sessions.items() if s.expires_at <= now]:
            del self._sessions[key]

    def __len__(self) -> int:
        return len(self._sessions)


class LoginRateLimiter:
    """Counts failed logins per source IP and per username in a sliding window.

    A per-username limit lets someone lock a real account out by failing against it. That
    is accepted: the dashboard is reachable only over an internal network or VPN
    (ADR-0005), and the lock expires with the window. The per-IP limit alone would not stop
    a slow guess spread over many addresses.

    The source IP is the socket peer, or the ``X-Forwarded-For`` client address when the peer
    is a configured trusted proxy (``resolve_client_ip``). A client can forge the header.
    """

    def __init__(
        self,
        window_seconds: int,
        max_per_ip: int,
        max_per_user: int,
        max_keys: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._window = window_seconds
        self._max_per_ip = max_per_ip
        self._max_per_user = max_per_user
        self._max_keys = max_keys
        self._clock = clock
        self._failures: dict[tuple[str, str], deque[float]] = {}

    def retry_after(self, ip: str, username: str) -> int:
        """Seconds until a login attempt is allowed again; 0 means allowed now."""
        wait = 0
        checks = ((("ip", ip), self._max_per_ip), (("user", username), self._max_per_user))
        for key, limit in checks:
            hits = self._live(key, create=False)
            if hits is not None and len(hits) >= limit:
                # The oldest failure still inside the window leaves it at hits[0] + window.
                wait = max(wait, math.ceil(hits[0] + self._window - self._clock()))
        return wait

    def record_failure(self, ip: str, username: str) -> None:
        now = self._clock()
        for key in (("ip", ip), ("user", username)):
            hits = self._live(key, create=True)
            assert hits is not None
            hits.append(now)
        self._enforce_key_cap()

    def record_success(self, username: str) -> None:
        """A correct password clears that username's counter (not the IP's)."""
        self._failures.pop(("user", username), None)

    def _live(self, key: tuple[str, str], *, create: bool) -> deque[float] | None:
        """The failures for ``key`` inside the window. Only writes create entries, so
        reads with attacker-chosen usernames cannot grow the table."""
        if create:
            hits = self._failures.setdefault(key, deque())
        else:
            maybe = self._failures.get(key)
            if maybe is None:
                return None
            hits = maybe
        cutoff = self._clock() - self._window
        while hits and hits[0] <= cutoff:
            hits.popleft()
        return hits

    def _enforce_key_cap(self) -> None:
        if len(self._failures) <= self._max_keys:
            return
        cutoff = self._clock() - self._window
        for key in [k for k, v in self._failures.items() if not v or v[-1] <= cutoff]:
            del self._failures[key]
        while len(self._failures) > self._max_keys:
            del self._failures[next(iter(self._failures))]


def _parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def resolve_client_ip(
    peer: str | None, forwarded_for: str | None, trusted_proxies: tuple[Network, ...]
) -> str:
    """The address login rate limiting counts against.

    ``X-Forwarded-For`` is a header any client can write, so it is read only when the direct
    peer is in ``trusted_proxies``. Then the list is read from the right, skipping trusted
    proxies: the first address that is not a trusted proxy is the client. A proxy appends the
    address it saw, so entries to the left of that point are whatever the client claimed and
    are never used. A malformed entry stops the walk and the peer address is used instead.
    """
    if peer is None:
        return "unknown"
    peer_ip = _parse_ip(peer)
    if peer_ip is None:
        return peer
    if not forwarded_for or not any(peer_ip in net for net in trusted_proxies):
        return str(peer_ip)
    for entry in reversed(forwarded_for.split(",")):
        hop = _parse_ip(entry)
        if hop is None:
            return str(peer_ip)
        if not any(hop in net for net in trusted_proxies):
            return str(hop)
    return str(peer_ip)  # every hop was a trusted proxy


def client_ip(request: Request) -> str:
    """The client address for rate limiting (see ``resolve_client_ip``)."""
    peer = request.client.host if request.client else None
    forwarded = ",".join(request.headers.getlist("x-forwarded-for"))
    return resolve_client_ip(peer, forwarded, request.app.state.settings.trusted_proxies)


# --- FastAPI dependencies ---------------------------------------------------------------


def current_session(request: Request) -> AuthSession:
    """401 unless the request carries a valid, unexpired session cookie."""
    store: SessionStore = request.app.state.sessions
    session = store.get(request.cookies.get(COOKIE_NAME))
    if session is None:
        raise HTTPException(status_code=401, detail="authentication required")
    return session


def require_admin(session: Annotated[AuthSession, Depends(current_session)]) -> AuthSession:
    """403 unless the logged-in user is an admin (R6.16)."""
    if session.role != "admin":
        raise HTTPException(status_code=403, detail="administrator role required")
    return session


def check_csrf(request: Request, session: AuthSession) -> None:
    """403 unless the CSRF header matches the session's token (constant-time compare)."""
    supplied = request.headers.get(CSRF_HEADER, "")
    if not hmac.compare_digest(supplied.encode("utf-8"), session.csrf_token.encode("utf-8")):
        raise HTTPException(status_code=403, detail="invalid CSRF token")


def require_admin_csrf(
    request: Request, session: Annotated[AuthSession, Depends(require_admin)]
) -> AuthSession:
    """Admin only, and the CSRF token must match. Role is checked first, so a judge gets 403
    for the role regardless of the token."""
    check_csrf(request, session)
    return session


CurrentSession = Annotated[AuthSession, Depends(current_session)]
AdminCsrfSession = Annotated[AuthSession, Depends(require_admin_csrf)]
