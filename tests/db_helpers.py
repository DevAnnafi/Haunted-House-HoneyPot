"""A disposable PostgreSQL scratch database for the dashboard API tests.

Same approach as tests/test_writer.py: DATABASE_URL must point at a DISPOSABLE PostgreSQL
server as a superuser, because the migration creates cluster-wide roles. The helper creates a
scratch database, applies migrations/001_initial.sql with psql, and on exit drops the database
and the four roles. If any of the roles already exists it fails instead of touching them.

All passwords are obviously fake and live only for the test run.
"""

import os
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
from psycopg import Connection, sql
from psycopg.conninfo import make_conninfo

DATABASE_URL = os.environ.get("DATABASE_URL")

requires_database = pytest.mark.skipif(
    not DATABASE_URL,
    reason="DATABASE_URL is not set; these tests need a disposable PostgreSQL server "
    "(superuser URL) and the psql client",
)

MIGRATION = Path(__file__).resolve().parent.parent / "migrations" / "001_initial.sql"
ROLES = ("honeypot_writer", "dashboard_admin", "dashboard_judge", "schema_owner")
PASSWORDS = {
    "honeypot_writer": "test-only-writer-pw",
    "dashboard_admin": "test-only-admin-pw",
    "dashboard_judge": "test-only-judge-pw",
}


@dataclass(frozen=True)
class ScratchDatabase:
    """Connection strings for the scratch database, one per role."""

    superuser: str
    writer: str
    admin: str
    judge: str


def _drop_roles(admin_conninfo: str) -> None:
    with Connection.connect(admin_conninfo, autocommit=True) as conn:
        for role in ROLES:
            conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


@contextmanager
def scratch_database(prefix: str) -> Iterator[ScratchDatabase]:
    """Create and migrate a scratch database; drop it and the roles on exit."""
    assert DATABASE_URL is not None
    psql = shutil.which("psql")
    if psql is None:
        pytest.fail("DATABASE_URL is set but the psql client is not on PATH")

    admin_conninfo = make_conninfo(DATABASE_URL)
    scratch_db = f"{prefix}_{uuid.uuid4().hex[:12]}"

    with Connection.connect(admin_conninfo, autocommit=True) as conn:
        existing = conn.execute(
            "SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (list(ROLES),)
        ).fetchall()
        if existing:
            pytest.fail(
                f"roles already exist on this server: {sorted(r[0] for r in existing)}. "
                "Point DATABASE_URL at a disposable server; these tests drop the roles."
            )
        conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(scratch_db)))

    scratch_conninfo = make_conninfo(admin_conninfo, dbname=scratch_db)
    try:
        result = subprocess.run(
            [
                psql,
                "--no-psqlrc",
                "-v",
                "ON_ERROR_STOP=1",
                "-v",
                f"honeypot_writer_password={PASSWORDS['honeypot_writer']}",
                "-v",
                f"dashboard_admin_password={PASSWORDS['dashboard_admin']}",
                "-v",
                f"dashboard_judge_password={PASSWORDS['dashboard_judge']}",
                "-d",
                scratch_conninfo,
                "-f",
                str(MIGRATION),
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert result.returncode == 0, (
            f"psql failed ({result.returncode}):\n{result.stdout}\n{result.stderr}"
        )
        yield ScratchDatabase(
            superuser=scratch_conninfo,
            writer=make_conninfo(
                scratch_conninfo, user="honeypot_writer", password=PASSWORDS["honeypot_writer"]
            ),
            admin=make_conninfo(
                scratch_conninfo, user="dashboard_admin", password=PASSWORDS["dashboard_admin"]
            ),
            judge=make_conninfo(
                scratch_conninfo, user="dashboard_judge", password=PASSWORDS["dashboard_judge"]
            ),
        )
    finally:
        with Connection.connect(admin_conninfo, autocommit=True) as conn:
            conn.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    sql.Identifier(scratch_db)
                )
            )
        _drop_roles(admin_conninfo)
