"""Dashboard API configuration, read from environment variables (never from code).

Variables:
  DASHBOARD_ADMIN_DATABASE_URL   required. Login URL for the ``dashboard_admin`` role.
  DASHBOARD_JUDGE_DATABASE_URL   required. Login URL for the ``dashboard_judge`` role.
  DASHBOARD_HONEYPOT_SESSION_LIFETIME
                                 optional, seconds, default 1800. Must match the honeypot's
                                 HONEYPOT_SESSION_LIFETIME (R8.5). A session with no
                                 ``ended_at`` older than this is shown as ended (design 3.12).
  DASHBOARD_TRUSTED_PROXIES      optional, comma-separated IPs or CIDRs, default empty. Only a
                                 connection from one of these may set the client address with
                                 ``X-Forwarded-For`` (used for login rate limiting).

``DASHBOARD_BOOTSTRAP_DATABASE_URL`` (used only by ``python -m api create-user``) is read in
``api/cli.py``, not here, so the running service never holds a privileged URL.
"""

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_SESSION_LIFETIME_SECONDS = 1800


class ConfigError(ValueError):
    """The environment is missing a setting or holds an invalid one."""


@dataclass(frozen=True)
class Settings:
    admin_database_url: str
    judge_database_url: str
    # Seconds after which an unclosed honeypot session is shown as ended.
    honeypot_session_lifetime: int = DEFAULT_SESSION_LIFETIME_SECONDS
    # Peers allowed to set the client address through X-Forwarded-For. Empty: never trust it.
    trusted_proxies: tuple[Network, ...] = ()
    # Dashboard login sessions (in memory; a restart logs everyone out).
    login_session_ttl_seconds: int = 8 * 3600
    max_login_sessions: int = 1000
    # Login rate limiting (failures inside the window).
    login_window_seconds: int = 900
    login_max_failures_per_ip: int = 10
    login_max_failures_per_user: int = 5
    # SSE (ADR-0005: per-user stream cap).
    max_streams_per_user: int = 5
    stream_queue_size: int = 1000
    stream_keepalive_seconds: float = 15.0


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is required")
    return value


def parse_trusted_proxies(raw: str) -> tuple[Network, ...]:
    """Parse a comma-separated list of IP addresses and CIDR ranges."""
    networks: list[Network] = []
    for item in raw.split(","):
        text = item.strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            raise ConfigError(f"DASHBOARD_TRUSTED_PROXIES: {text!r} is not an IP or CIDR") from None
    return tuple(networks)


def load_settings(env: Mapping[str, str] | None = None) -> Settings:
    """Build Settings from ``env`` (defaults to ``os.environ``)."""
    source = os.environ if env is None else env
    lifetime_raw = source.get("DASHBOARD_HONEYPOT_SESSION_LIFETIME", "").strip()
    lifetime = DEFAULT_SESSION_LIFETIME_SECONDS
    if lifetime_raw:
        try:
            lifetime = int(lifetime_raw)
        except ValueError:
            raise ConfigError("DASHBOARD_HONEYPOT_SESSION_LIFETIME must be an integer") from None
        if not 1 <= lifetime <= 31 * 86400:
            raise ConfigError("DASHBOARD_HONEYPOT_SESSION_LIFETIME must be 1..2678400 seconds")
    return Settings(
        admin_database_url=_required(source, "DASHBOARD_ADMIN_DATABASE_URL"),
        judge_database_url=_required(source, "DASHBOARD_JUDGE_DATABASE_URL"),
        honeypot_session_lifetime=lifetime,
        trusted_proxies=parse_trusted_proxies(source.get("DASHBOARD_TRUSTED_PROXIES", "")),
    )
