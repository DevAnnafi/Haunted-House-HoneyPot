"""Database access for the dashboard API (ADR-0004).

Two pools, one per database role. A request runs on the pool matching the logged-in user's
role, so PostgreSQL enforces the same permissions as the API (a judge's connection cannot
DELETE even if a handler has a bug).
"""

from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from api.auth import Role

POOL_MAX_SIZE = 5
POOL_WAIT_SECONDS = 5.0
STATEMENT_TIMEOUT_MS = 5000


def make_pool(conninfo: str, *, read_only: bool) -> AsyncConnectionPool:
    """A closed pool; the caller opens it. Session options are set explicitly:
    UTC timestamps, a statement timeout so a slow query cannot pin a connection, and
    read-only transactions for the judge pool as a second layer behind its SELECT-only role.
    """
    options = f"-c timezone=UTC -c statement_timeout={STATEMENT_TIMEOUT_MS}"
    if read_only:
        options += " -c default_transaction_read_only=on"
    return AsyncConnectionPool(
        conninfo,
        min_size=1,
        max_size=POOL_MAX_SIZE,
        timeout=POOL_WAIT_SECONDS,
        # Test each connection when it is handed out, so a database restart does not make
        # the next request fail on a dead connection.
        check=AsyncConnectionPool.check_connection,
        open=False,
        kwargs={"autocommit": True, "row_factory": dict_row, "options": options},
    )


async def open_pool(pool: AsyncConnectionPool) -> None:
    """Open ``pool`` and wait for a first connection; close it again if that fails."""
    try:
        await pool.open(wait=True, timeout=10)
    except Exception:
        await pool.close()
        raise


class Pools:
    """The two role pools."""

    def __init__(self, admin: AsyncConnectionPool, judge: AsyncConnectionPool) -> None:
        self.admin = admin
        self.judge = judge

    def for_role(self, role: Role) -> AsyncConnectionPool:
        return self.admin if role == "admin" else self.judge
