"""Command-line tools for the dashboard API: ``serve`` and ``create-user`` (T6.13).

``create-user`` never takes the password as an argument, so it cannot end up in shell
history or the process list. It prompts for it (no echo) and asks twice.

Creating a user needs INSERT on ``dashboard_users``. No dashboard role has it (ADR-0004), and
``schema_owner`` is NOLOGIN, so the command connects as a PostgreSQL superuser, like the
migrations do, and uses ``SET LOCAL ROLE schema_owner`` for the insert. Provide that URL in
the ``DASHBOARD_BOOTSTRAP_DATABASE_URL`` environment variable. The running service never
sees it.
"""

import argparse
import getpass
import os
import re
import sys
from collections.abc import Callable, Sequence

from psycopg import Connection
from psycopg.errors import UniqueViolation

from api.auth import ROLES
from api.security import MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, hash_password

USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,64}")
BOOTSTRAP_ENV = "DASHBOARD_BOOTSTRAP_DATABASE_URL"


class CliError(Exception):
    """A user-facing failure; the message is printed without a traceback."""


def validate_username(username: str) -> str:
    if not USERNAME_PATTERN.fullmatch(username):
        raise CliError("username must be 1-64 characters from A-Z a-z 0-9 . _ -")
    return username


def validate_password(password: str) -> str:
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise CliError(
            f"password must be {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters"
        )
    return password


def insert_user(conninfo: str, username: str, password_hash: str, role: str) -> None:
    """Insert one dashboard user as ``schema_owner``. Raises CliError if it already exists."""
    try:
        with Connection.connect(conninfo, autocommit=True) as conn, conn.transaction():
            conn.execute("SET LOCAL ROLE schema_owner")
            conn.execute(
                "INSERT INTO dashboard_users (username, password_hash, role) VALUES (%s, %s, %s)",
                (username, password_hash, role),
            )
    except UniqueViolation:
        raise CliError(f"user {username!r} already exists") from None


def create_user(
    username: str,
    role: str,
    prompt: Callable[[str], str] = getpass.getpass,
    env: dict[str, str] | None = None,
) -> None:
    source = os.environ if env is None else env
    conninfo = source.get(BOOTSTRAP_ENV, "").strip()
    if not conninfo:
        raise CliError(f"{BOOTSTRAP_ENV} is not set (a superuser connection URL)")
    validate_username(username)
    password = prompt("Password: ")
    validate_password(password)
    if prompt("Repeat password: ") != password:
        raise CliError("passwords do not match")
    insert_user(conninfo, username, hash_password(password), role)
    print(f"created {role} user {username!r}")


def build_parser() -> argparse.ArgumentParser:
    # allow_abbrev=False so a typo can never silently match another option.
    parser = argparse.ArgumentParser(prog="python -m api", allow_abbrev=False)
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create-user", help="create a dashboard user (prompts for password)")
    create.add_argument("--username", required=True)
    create.add_argument("--role", required=True, choices=ROLES)

    serve = sub.add_parser("serve", help="run the dashboard API")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "create-user":
            create_user(args.username, args.role)
        else:
            serve(args.host, args.port)
    except CliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


def serve(host: str, port: int) -> None:
    import uvicorn  # imported here so create-user does not load the web stack

    from api.app import create_app
    from api.config import ConfigError, load_settings

    try:
        settings = load_settings()
    except ConfigError as exc:
        raise CliError(str(exc)) from None
    uvicorn.run(
        create_app(settings),
        host=host,
        port=port,
        # uvicorn must not rewrite the peer address; api.auth.resolve_client_ip reads
        # X-Forwarded-For itself, and only from DASHBOARD_TRUSTED_PROXIES.
        proxy_headers=False,
        server_header=False,
        timeout_graceful_shutdown=5,  # SSE streams stay open; do not wait for them forever
    )
