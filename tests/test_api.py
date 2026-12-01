"""Dashboard API integration tests (T6.10, T5.6, T6.13) against a disposable PostgreSQL.

Run only when DATABASE_URL is set; see tests/db_helpers.py (same rules as test_writer.py).
Each test starts the real app under uvicorn on port 0 and talks to it with httpx, because SSE
needs a real socket (ASGI test transports buffer the whole response).

The session cookie is ``Secure``, so httpx will not send it back over plain http. The tests
read it from ``Set-Cookie`` and send it as an explicit ``Cookie`` header instead.
"""

import asyncio
import contextlib
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http.cookies import SimpleCookie
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import psycopg
import pytest
import uvicorn
from fastapi import FastAPI
from psycopg import AsyncConnection, Connection
from psycopg.types.json import Jsonb

from api.app import create_app
from api.cli import CliError, create_user, insert_user
from api.config import Settings, parse_trusted_proxies
from api.security import hash_password
from api.stream import StreamEvent, _event_stream
from tests.db_helpers import ScratchDatabase, requires_database, scratch_database

pytestmark = requires_database

ADMIN = ("ada", "admin-test-password-1")
JUDGE = ("jules", "judge-test-password-1")
SEPARATE_ADMIN = ("grace", "admin-test-password-2")


# --- database fixtures and seeding ------------------------------------------------------


@pytest.fixture(scope="module")
def database() -> Iterator[ScratchDatabase]:
    with scratch_database("hp_api_test") as db:
        for (name, password), role in (
            (ADMIN, "admin"),
            (JUDGE, "judge"),
            (SEPARATE_ADMIN, "admin"),
        ):
            insert_user(db.superuser, name, hash_password(password), role)
        yield db


@pytest.fixture(autouse=True)
def clean_recordings(database: ScratchDatabase) -> None:
    with Connection.connect(database.superuser, autocommit=True) as conn:
        conn.execute("TRUNCATE sessions CASCADE")


async def add_session(
    db: ScratchDatabase,
    *,
    started_ago: float = 60.0,
    ended: bool = False,
    username: str | None = "root",
    client_version: str | None = "SSH-2.0-libssh_0.9",
    final_haunt_level: int = 0,
    end_reason: str = "disconnect",
    started_at: datetime | None = None,
) -> UUID:
    """Insert a session the way the honeypot does (as honeypot_writer)."""
    session_id = uuid4()
    started = started_at or datetime.now(UTC) - timedelta(seconds=started_ago)
    async with await AsyncConnection.connect(db.writer, autocommit=True) as conn:
        await conn.execute(
            "INSERT INTO sessions (session_id, client_ip, client_port, client_version,"
            " started_at, username, auth_succeeded) VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (session_id, "203.0.113.7", 40022, client_version, started, username, True),
        )
        if ended:
            await conn.execute(
                "UPDATE sessions SET ended_at = %s, final_haunt_level = %s, end_reason = %s"
                " WHERE session_id = %s",
                (started + timedelta(seconds=30), final_haunt_level, end_reason, session_id),
            )
    return session_id


async def add_events(
    db: ScratchDatabase,
    session_id: UUID,
    events: list[tuple[int, str, dict[str, Any]]],
    *,
    notify: bool = True,
    pause: float = 0.0,
) -> None:
    """Insert events as honeypot_writer, with the writer's NOTIFY, one transaction each.

    A ``detection`` event also gets its ``detections`` row, like honeypot/writer.py.
    """
    async with await AsyncConnection.connect(db.writer, autocommit=True) as conn:
        for seq, event_type, payload in events:
            async with conn.transaction():
                await conn.execute(
                    "INSERT INTO events (session_id, seq, occurred_at, event_type, payload)"
                    " VALUES (%s, %s, %s, %s, %s)",
                    (session_id, seq, datetime.now(UTC), event_type, Jsonb(payload)),
                )
                if event_type == "detection":
                    await conn.execute(
                        "INSERT INTO detections (session_id, event_seq, rule_id, technique_id)"
                        " VALUES (%s, %s, %s, %s)",
                        (
                            session_id,
                            payload["event_seq"],
                            payload["rule_id"],
                            payload["technique_id"],
                        ),
                    )
                if notify:
                    await conn.execute(
                        "SELECT pg_notify('honeypot_events', %s)",
                        (json.dumps({"session_id": str(session_id), "seq": seq}),),
                    )
            if pause:
                await asyncio.sleep(pause)


def command(seq: int, line: str) -> tuple[int, str, dict[str, Any]]:
    return seq, "command", {"line": line}


async def scalar(db: ScratchDatabase, query: str, *params: Any) -> Any:
    async with await AsyncConnection.connect(db.superuser, autocommit=True) as conn:
        cur = await conn.execute(query, params)
        row = await cur.fetchone()
    return row[0] if row else None


# --- running the app --------------------------------------------------------------------


@dataclass
class Live:
    app: FastAPI
    base_url: str


ServerFactory = Callable[..., Awaitable[Live]]


@pytest.fixture
async def make_server(database: ScratchDatabase) -> AsyncIterator[ServerFactory]:
    running: list[tuple[uvicorn.Server, asyncio.Task[None]]] = []

    async def factory(**overrides: Any) -> Live:
        settings = Settings(
            admin_database_url=database.admin,
            judge_database_url=database.judge,
            **overrides,
        )
        app = create_app(settings)
        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_level="warning",
            proxy_headers=False,
            timeout_graceful_shutdown=2,
        )
        server = uvicorn.Server(config)
        task = asyncio.create_task(server.serve())
        running.append((server, task))
        async with asyncio.timeout(20):
            while not server.started:
                if task.done():
                    task.result()
                    raise AssertionError("server stopped before it started")
                await asyncio.sleep(0.02)
        port = server.servers[0].sockets[0].getsockname()[1]
        return Live(app=app, base_url=f"http://127.0.0.1:{port}")

    try:
        yield factory
    finally:
        for server, _ in running:
            server.should_exit = True
        for server, task in running:
            try:
                await asyncio.wait_for(task, timeout=15)
            except TimeoutError:
                server.force_exit = True
                await task


@pytest.fixture
async def server(make_server: ServerFactory) -> Live:
    return await make_server()


@pytest.fixture
async def client(server: Live) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(base_url=server.base_url, timeout=10) as http:
        yield http


@dataclass
class LoggedIn:
    headers: dict[str, str]
    csrf: str
    username: str
    role: str

    @property
    def with_csrf(self) -> dict[str, str]:
        return {**self.headers, "X-CSRF-Token": self.csrf}


async def login(http: httpx.AsyncClient, user: tuple[str, str]) -> LoggedIn:
    response = await http.post("/api/login", json={"username": user[0], "password": user[1]})
    assert response.status_code == 200, response.text
    cookie: SimpleCookie = SimpleCookie()
    cookie.load(response.headers["set-cookie"])
    body = response.json()
    return LoggedIn(
        headers={"Cookie": f"hp_session={cookie['hp_session'].value}"},
        csrf=body["csrf_token"],
        username=body["username"],
        role=body["role"],
    )


# --- SSE reader -------------------------------------------------------------------------


class SseReader:
    """Reads an SSE response in a background task so waiting with a timeout is cancel-safe."""

    def __init__(self, response: httpx.Response) -> None:
        self._response = response
        self._messages: asyncio.Queue[dict[str, str] | None] = asyncio.Queue()
        self._task = asyncio.create_task(self._pump())

    async def _pump(self) -> None:
        fields: dict[str, str] = {}
        try:
            async for line in self._response.aiter_lines():
                if line == "":
                    if "data" in fields:
                        self._messages.put_nowait(fields)
                    fields = {}
                elif not line.startswith(":"):
                    name, _, value = line.partition(":")
                    fields[name] = value.removeprefix(" ")
        except httpx.HTTPError:
            pass
        finally:
            self._messages.put_nowait(None)  # the stream ended

    async def next(self, timeout: float = 5.0) -> dict[str, str] | None:
        """The next message, or None if the server ended the stream."""
        return await asyncio.wait_for(self._messages.get(), timeout)

    async def next_event(self, timeout: float = 5.0) -> dict[str, Any]:
        message = await self.next(timeout)
        assert message is not None, "stream ended"
        event: dict[str, Any] = json.loads(message["data"])
        assert message["id"] == str(event["seq"])
        return event

    async def expect_silence(self, seconds: float = 0.6) -> None:
        with pytest.raises(TimeoutError):
            await self.next(seconds)

    async def stop(self) -> None:
        self._task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await self._task


@contextlib.asynccontextmanager
async def open_stream(
    http: httpx.AsyncClient,
    who: LoggedIn,
    *,
    session_id: UUID | None = None,
    last_event_id: int | None = None,
) -> AsyncIterator[SseReader]:
    headers = dict(who.headers)
    if last_event_id is not None:
        headers["Last-Event-ID"] = str(last_event_id)
    params = {"session_id": str(session_id)} if session_id else None
    async with http.stream("GET", "/api/stream", headers=headers, params=params, timeout=None) as r:
        assert r.status_code == 200, r.status_code
        assert r.headers["content-type"].startswith("text/event-stream")
        reader = SseReader(r)
        try:
            yield reader
        finally:
            await reader.stop()


# --- R6.1, R6.11: authentication --------------------------------------------------------

SOME_ID = "11111111-1111-1111-1111-111111111111"
PROTECTED = [
    ("GET", "/api/me"),
    ("GET", "/api/sessions"),
    ("GET", f"/api/sessions/{SOME_ID}"),
    ("GET", f"/api/sessions/{SOME_ID}/events"),
    ("GET", "/api/detections"),
    ("GET", "/api/stream"),
    ("DELETE", f"/api/sessions/{SOME_ID}"),
]


@pytest.mark.parametrize(("method", "path"), PROTECTED)
async def test_r6_11_unauthenticated_requests_are_rejected_without_data(
    client: httpx.AsyncClient, database: ScratchDatabase, method: str, path: str
) -> None:
    await add_session(database)
    for headers in ({}, {"Cookie": "hp_session=not-a-real-token"}):
        response = await client.request(method, path, headers=headers)
        assert response.status_code == 401
        assert response.json() == {"detail": "authentication required"}


async def test_r6_1_login_sets_a_strict_httponly_secure_cookie(client: httpx.AsyncClient) -> None:
    response = await client.post("/api/login", json={"username": ADMIN[0], "password": ADMIN[1]})
    assert response.status_code == 200
    cookie: SimpleCookie = SimpleCookie()
    cookie.load(response.headers["set-cookie"])
    morsel = cookie["hp_session"]
    assert morsel["httponly"] is True
    assert morsel["secure"] is True
    assert morsel["samesite"].lower() == "strict"
    assert morsel["path"] == "/api"
    assert int(morsel["max-age"]) > 0
    assert len(morsel.value) >= 43
    body = response.json()
    assert set(body) == {"username", "role", "csrf_token"}
    assert body["username"] == ADMIN[0] and body["role"] == "admin"
    assert body["csrf_token"] != morsel.value
    assert ADMIN[1] not in response.text


async def test_login_failures_are_indistinguishable(client: httpx.AsyncClient) -> None:
    wrong_password = await client.post("/api/login", json={"username": ADMIN[0], "password": "x"})
    unknown_user = await client.post("/api/login", json={"username": "nobody", "password": "x"})
    assert wrong_password.status_code == unknown_user.status_code == 401
    assert wrong_password.json() == unknown_user.json()
    assert "set-cookie" not in wrong_password.headers
    assert "set-cookie" not in unknown_user.headers


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"username": "ada"},
        {"username": "", "password": "x"},
        {"username": "a" * 65, "password": "x"},
        {"username": "ada", "password": ""},
        {"username": "ada", "password": "x" * 257},
        {"username": "ada", "password": "x", "role": "admin"},
        {"username": ["ada"], "password": "x"},
    ],
)
async def test_login_rejects_malformed_bodies(
    client: httpx.AsyncClient, body: dict[str, Any]
) -> None:
    assert (await client.post("/api/login", json=body)).status_code == 422


async def test_login_sql_injection_attempt_is_just_a_wrong_username(
    client: httpx.AsyncClient,
) -> None:
    response = await client.post(
        "/api/login", json={"username": "ada' OR '1'='1", "password": ADMIN[1]}
    )
    assert response.status_code == 401


async def test_r6_1_login_rate_limit_blocks_after_repeated_failures(
    client: httpx.AsyncClient,
) -> None:
    for _ in range(5):
        r = await client.post("/api/login", json={"username": ADMIN[0], "password": "wrong"})
        assert r.status_code == 401
    blocked = await client.post("/api/login", json={"username": ADMIN[0], "password": ADMIN[1]})
    assert blocked.status_code == 429  # even the right password, until the window passes
    assert 0 < int(blocked.headers["retry-after"]) <= 900
    assert "set-cookie" not in blocked.headers
    # Failures against one account do not lock other accounts from the same address.
    other = await client.post("/api/login", json={"username": JUDGE[0], "password": JUDGE[1]})
    assert other.status_code == 200


async def test_login_rate_limit_per_ip_across_usernames(make_server: ServerFactory) -> None:
    live = await make_server(login_max_failures_per_ip=3)
    async with httpx.AsyncClient(base_url=live.base_url, timeout=10) as http:
        for i in range(3):
            r = await http.post("/api/login", json={"username": f"guess{i}", "password": "x"})
            assert r.status_code == 401
        r = await http.post("/api/login", json={"username": JUDGE[0], "password": JUDGE[1]})
        assert r.status_code == 429


async def test_rate_limit_ignores_a_spoofed_forwarded_for_from_an_untrusted_peer(
    make_server: ServerFactory,
) -> None:
    live = await make_server(login_max_failures_per_ip=3)  # no trusted proxies
    async with httpx.AsyncClient(base_url=live.base_url, timeout=10) as http:
        for i in range(3):
            r = await http.post(
                "/api/login",
                json={"username": f"guess{i}", "password": "x"},
                headers={"X-Forwarded-For": f"198.51.100.{i}"},  # a new "client" each time
            )
            assert r.status_code == 401
        blocked = await http.post(
            "/api/login",
            json={"username": JUDGE[0], "password": JUDGE[1]},
            headers={"X-Forwarded-For": "198.51.100.200"},
        )
        assert blocked.status_code == 429


async def test_rate_limit_uses_forwarded_for_from_a_trusted_proxy(
    make_server: ServerFactory,
) -> None:
    # The test client connects from 127.0.0.1, so that address is the trusted proxy here.
    live = await make_server(
        login_max_failures_per_ip=3, trusted_proxies=parse_trusted_proxies("127.0.0.1")
    )

    def via_proxy(client: str) -> dict[str, str]:
        # The forged leftmost entry is what the attacker sent; the proxy appended the real one.
        return {"X-Forwarded-For": f"6.6.6.6, {client}"}

    async with httpx.AsyncClient(base_url=live.base_url, timeout=10) as http:
        for i in range(3):
            r = await http.post(
                "/api/login",
                json={"username": f"guess{i}", "password": "x"},
                headers=via_proxy("198.51.100.1"),
            )
            assert r.status_code == 401
        blocked = await http.post(
            "/api/login",
            json={"username": JUDGE[0], "password": JUDGE[1]},
            headers=via_proxy("198.51.100.1"),
        )
        assert blocked.status_code == 429
        # A different client behind the same proxy is counted separately.
        other = await http.post(
            "/api/login",
            json={"username": JUDGE[0], "password": JUDGE[1]},
            headers=via_proxy("198.51.100.2"),
        )
        assert other.status_code == 200
        # Without the header the proxy's own address is used, which has no failures.
        direct = await http.post("/api/login", json={"username": JUDGE[0], "password": JUDGE[1]})
        assert direct.status_code == 200


async def test_logout_requires_csrf_then_ends_the_session_and_clears_the_cookie(
    client: httpx.AsyncClient,
) -> None:
    who = await login(client, ADMIN)
    refused = await client.post("/api/logout", headers=who.headers)
    assert refused.status_code == 403
    assert (await client.get("/api/me", headers=who.headers)).status_code == 200

    done = await client.post("/api/logout", headers=who.with_csrf)
    assert done.status_code == 204
    cleared: SimpleCookie = SimpleCookie()
    cleared.load(done.headers["set-cookie"])
    assert cleared["hp_session"].value == ""
    assert cleared["hp_session"]["max-age"] == "0"
    assert (await client.get("/api/me", headers=who.headers)).status_code == 401
    assert (await client.get("/api/sessions", headers=who.headers)).status_code == 401


async def test_logout_without_a_session_is_a_harmless_204(client: httpx.AsyncClient) -> None:
    assert (await client.post("/api/logout")).status_code == 204


async def test_me_returns_the_csrf_token_again_after_a_reload(client: httpx.AsyncClient) -> None:
    who = await login(client, JUDGE)
    me = (await client.get("/api/me", headers=who.headers)).json()
    assert me == {"username": JUDGE[0], "role": "judge", "csrf_token": who.csrf}


async def test_responses_are_not_cacheable_and_docs_are_off(client: httpx.AsyncClient) -> None:
    response = await client.get("/api/me")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert (await client.get(path)).status_code == 404


# --- database roles ---------------------------------------------------------------------


async def test_requests_run_as_the_database_role_matching_the_user(server: Live) -> None:
    pools = server.app.state.pools
    for role, expected in (("judge", "dashboard_judge"), ("admin", "dashboard_admin")):
        async with pools.for_role(role).connection() as conn:
            cur = await conn.execute("SELECT current_user AS who")
            row = await cur.fetchone()
        assert row["who"] == expected

    # Second layer: even if a handler ran a write on the judge pool, the database refuses.
    async with pools.for_role("judge").connection() as conn:
        with pytest.raises(psycopg.Error):
            await conn.execute("DELETE FROM sessions")
        with pytest.raises(psycopg.Error):
            await conn.execute("SELECT password_hash FROM dashboard_users")


# --- R6.2, R6.6, R6.16: reading sessions ------------------------------------------------


async def test_r6_16_judge_can_read_sessions_events_and_detections(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database, ended=True, final_haunt_level=2)
    await add_events(
        database,
        sid,
        [
            command(0, "cat /etc/shadow"),
            (1, "detection", {"rule_id": "CRED-1", "technique_id": "T1003", "event_seq": 0}),
        ],
    )
    who = await login(client, JUDGE)

    listed = (await client.get("/api/sessions", headers=who.headers)).json()
    assert [s["session_id"] for s in listed["items"]] == [str(sid)]
    assert listed["next_cursor"] is None
    item = listed["items"][0]
    assert item["status"] == "ended"
    assert item["final_haunt_level"] == 2
    assert item["detection_count"] == 1
    assert item["client_ip"] == "203.0.113.7"
    assert item["end_reason"] == "disconnect"

    one = await client.get(f"/api/sessions/{sid}", headers=who.headers)
    assert one.json() == item

    events = (await client.get(f"/api/sessions/{sid}/events", headers=who.headers)).json()
    assert [e["seq"] for e in events["items"]] == [0, 1]
    assert events["items"][0]["payload"] == {"line": "cat /etc/shadow"}
    assert events["next_after_seq"] is None

    detections = (await client.get("/api/detections", headers=who.headers)).json()
    assert [(d["technique_id"], d["trigger_line"]) for d in detections["items"]] == [
        ("T1003", "cat /etc/shadow")
    ]


async def test_r6_2_sessions_report_command_count_and_current_haunt_level(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    active = await add_session(database, started_ago=30)  # still running: no close-out
    quiet = await add_session(database, started_ago=20)
    other = await add_session(database, started_ago=10)
    await add_events(
        database,
        active,
        [
            (0, "connect", {}),
            command(1, "ls"),
            (2, "output", {"text": "a b"}),
            (3, "haunt_level", {"level": 1, "previous": 0}),
            command(4, "cat /etc/passwd"),
            (5, "haunt_level", {"level": 3, "previous": 1}),
            command(6, "id"),
            (7, "haunt_event", {"level": 99}),  # not a haunt_level event: ignored
        ],
        notify=False,
    )
    await add_events(
        database, quiet, [(0, "connect", {}), (1, "output", {"text": "x"})], notify=False
    )
    # Hostile or broken level values must not break the list or count as a level.
    await add_events(
        database,
        other,
        [
            (0, "haunt_level", {"level": "2; DROP TABLE sessions"}),
            (1, "haunt_level", {"level": 1.5}),
            (2, "haunt_level", {"level": -4}),
            (3, "haunt_level", {"level": {"x": 1}}),
            (4, "haunt_level", {"level": 2}),
            (5, "haunt_level", {}),
            command(6, "whoami"),
        ],
        notify=False,
    )
    who = await login(client, JUDGE)
    items = (await client.get("/api/sessions", headers=who.headers)).json()["items"]
    by_id = {s["session_id"]: s for s in items}

    assert by_id[str(active)]["status"] == "active"
    assert by_id[str(active)]["command_count"] == 3
    assert by_id[str(active)]["current_haunt_level"] == 3
    assert by_id[str(active)]["final_haunt_level"] == 0  # only set at close-out
    assert by_id[str(quiet)]["command_count"] == 0
    assert by_id[str(quiet)]["current_haunt_level"] == 0
    assert by_id[str(other)]["command_count"] == 1
    assert by_id[str(other)]["current_haunt_level"] == 2

    detail = (await client.get(f"/api/sessions/{active}", headers=who.headers)).json()
    assert detail == by_id[str(active)]


async def test_session_not_found_and_bad_ids(client: httpx.AsyncClient) -> None:
    who = await login(client, JUDGE)
    missing = f"/api/sessions/{uuid4()}"
    assert (await client.get(missing, headers=who.headers)).status_code == 404
    assert (await client.get(f"{missing}/events", headers=who.headers)).status_code == 404
    assert (await client.get("/api/sessions/not-a-uuid", headers=who.headers)).status_code == 422


async def test_session_list_is_paginated_newest_first_without_repeats(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    now = datetime.now(UTC)
    ids = [
        await add_session(database, ended=True, started_at=now - timedelta(minutes=i))
        for i in range(5)
    ]
    # Two sessions started in the same instant: the tie must still page cleanly.
    twin_time = now - timedelta(hours=1)
    twins = [
        await add_session(database, ended=True, started_at=twin_time),
        await add_session(database, ended=True, started_at=twin_time),
    ]
    who = await login(client, JUDGE)

    seen: list[str] = []
    cursor: str | None = None
    for _ in range(10):
        params: dict[str, Any] = {"limit": 2}
        if cursor:
            params["cursor"] = cursor
        page = (await client.get("/api/sessions", params=params, headers=who.headers)).json()
        assert len(page["items"]) <= 2
        seen += [s["session_id"] for s in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert cursor is None
    assert len(seen) == len(set(seen)) == 7
    assert seen[:5] == [str(i) for i in ids]  # newest first
    assert set(seen[5:]) == {str(t) for t in twins}


async def test_session_list_a_new_session_does_not_shift_the_next_page(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    now = datetime.now(UTC)
    for i in range(4):
        await add_session(database, ended=True, started_at=now - timedelta(minutes=10 + i))
    who = await login(client, JUDGE)
    first = (await client.get("/api/sessions", params={"limit": 2}, headers=who.headers)).json()
    await add_session(database)  # arrives at the top between page requests
    second = (
        await client.get(
            "/api/sessions",
            params={"limit": 2, "cursor": first["next_cursor"]},
            headers=who.headers,
        )
    ).json()
    first_ids = {s["session_id"] for s in first["items"]}
    assert first_ids.isdisjoint(s["session_id"] for s in second["items"])
    assert len(second["items"]) == 2


@pytest.mark.parametrize("cursor", ["!!!", "bm9wZQ==", "x" * 201])
async def test_bad_cursor_is_422(client: httpx.AsyncClient, cursor: str) -> None:
    who = await login(client, JUDGE)
    for path in ("/api/sessions", "/api/detections"):
        r = await client.get(path, params={"cursor": cursor}, headers=who.headers)
        assert r.status_code == 422


@pytest.mark.parametrize("limit", [0, -1, 101, "abc"])
async def test_page_size_is_bounded(client: httpx.AsyncClient, limit: Any) -> None:
    who = await login(client, JUDGE)
    for path in ("/api/sessions", "/api/detections"):
        r = await client.get(path, params={"limit": limit}, headers=who.headers)
        assert r.status_code == 422


async def test_unclosed_old_sessions_are_shown_as_ended_with_unknown_reason(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    stale = await add_session(database, started_ago=1801 + 5)
    recent = await add_session(database, started_ago=1800 - 60)
    who = await login(client, JUDGE)
    by_id = {
        s["session_id"]: s
        for s in (await client.get("/api/sessions", headers=who.headers)).json()["items"]
    }
    assert by_id[str(stale)]["status"] == "ended"
    assert by_id[str(stale)]["ended_at"] is None
    assert by_id[str(stale)]["end_reason"] == "unknown"
    assert by_id[str(recent)]["status"] == "active"
    assert by_id[str(recent)]["end_reason"] is None
    detail = (await client.get(f"/api/sessions/{stale}", headers=who.headers)).json()
    assert detail["status"] == "ended"


async def test_stale_threshold_follows_the_configured_honeypot_lifetime(
    make_server: ServerFactory, database: ScratchDatabase
) -> None:
    live = await make_server(honeypot_session_lifetime=60)
    sid = await add_session(database, started_ago=120)
    async with httpx.AsyncClient(base_url=live.base_url, timeout=10) as http:
        who = await login(http, JUDGE)
        assert (await http.get(f"/api/sessions/{sid}", headers=who.headers)).json()[
            "status"
        ] == "ended"


async def test_r6_14_events_are_paginated_at_100_in_sequence_order(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database, ended=True)
    # Insert out of order on purpose: the API must sort by seq.
    await add_events(
        database, sid, [command(seq, f"echo {seq}") for seq in reversed(range(250))], notify=False
    )
    who = await login(client, JUDGE)

    collected: list[int] = []
    after = -1
    sizes: list[int] = []
    for _ in range(5):
        page = (
            await client.get(
                f"/api/sessions/{sid}/events", params={"after_seq": after}, headers=who.headers
            )
        ).json()
        sizes.append(len(page["items"]))
        collected += [e["seq"] for e in page["items"]]
        if page["next_after_seq"] is None:
            break
        assert page["next_after_seq"] == page["items"][-1]["seq"]
        after = page["next_after_seq"]
    assert sizes == [100, 100, 50]
    assert collected == list(range(250))


async def test_exactly_100_events_is_a_single_page(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database, ended=True)
    await add_events(database, sid, [command(s, "ls") for s in range(100)], notify=False)
    who = await login(client, JUDGE)
    page = (await client.get(f"/api/sessions/{sid}/events", headers=who.headers)).json()
    assert len(page["items"]) == 100
    assert page["next_after_seq"] is None


async def test_event_paging_rejects_bad_after_seq(client: httpx.AsyncClient) -> None:
    who = await login(client, JUDGE)
    for bad in ("-2", "2147483648", "x"):
        r = await client.get(
            f"/api/sessions/{uuid4()}/events", params={"after_seq": bad}, headers=who.headers
        )
        assert r.status_code == 422


async def test_r6_9_hostile_text_comes_back_as_exact_json_strings(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    script = "<script>alert(document.cookie)</script>"
    escape = "\x1b]0;pwned\x07\x1b[31mred\x1b[0m"
    sid = await add_session(
        database, ended=True, username="<img src=x onerror=alert(1)>", client_version=script
    )
    await add_events(
        database, sid, [command(0, script + escape), command(1, "a\r\nb\u2028c")], notify=False
    )
    who = await login(client, JUDGE)

    detail = await client.get(f"/api/sessions/{sid}", headers=who.headers)
    assert detail.headers["content-type"] == "application/json"
    assert detail.json()["username"] == "<img src=x onerror=alert(1)>"
    assert detail.json()["client_version"] == script

    events = await client.get(f"/api/sessions/{sid}/events", headers=who.headers)
    assert events.headers["content-type"] == "application/json"
    assert [e["payload"]["line"] for e in events.json()["items"]] == [
        script + escape,
        "a\r\nb\u2028c",
    ]
    # JSON escapes control characters, so no raw ESC or BEL byte reaches the wire.
    assert b"\x1b" not in events.content
    assert b"\x07" not in events.content


async def test_r6_4_detections_show_the_trigger_and_paginate(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database, ended=True)
    long_line = "x" * 600
    await add_events(
        database,
        sid,
        [
            command(0, "cat /etc/shadow"),
            (1, "detection", {"rule_id": "CRED-1", "technique_id": "T1003", "event_seq": 0}),
            (2, "auth_attempt", {"username": "root", "result": "success"}),
            (3, "detection", {"rule_id": "AUTH-VALID", "technique_id": "T1078", "event_seq": 2}),
            command(4, long_line),
            (5, "detection", {"rule_id": "LONG", "technique_id": "T1059", "event_seq": 4}),
        ],
        notify=False,
    )
    who = await login(client, JUDGE)

    pages: list[list[dict[str, Any]]] = []
    cursor: str | None = None
    while True:
        params: dict[str, Any] = {"limit": 2}
        if cursor:
            params["cursor"] = cursor
        page = (await client.get("/api/detections", params=params, headers=who.headers)).json()
        pages.append(page["items"])
        cursor = page["next_cursor"]
        if cursor is None:
            break
    flat = [d for page in pages for d in page]
    assert [len(p) for p in pages] == [2, 1]
    assert [d["technique_id"] for d in flat] == ["T1059", "T1078", "T1003"]  # newest first
    assert flat[0]["trigger_line"] == "x" * 512
    assert flat[1]["trigger_event_type"] == "auth_attempt" and flat[1]["trigger_line"] is None
    assert flat[2]["trigger_line"] == "cat /etc/shadow"
    assert all(d["session_id"] == str(sid) for d in flat)


# --- R5.9, R6.16: deleting recordings ---------------------------------------------------


async def _seed_recording(db: ScratchDatabase) -> UUID:
    sid = await add_session(db, ended=True)
    await add_events(
        db,
        sid,
        [
            command(0, "id"),
            (1, "detection", {"rule_id": "R", "technique_id": "T1033", "event_seq": 0}),
        ],
        notify=False,
    )
    return sid


async def test_t5_6_admin_deletes_a_recording_and_the_cascade_removes_its_data(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    keep = await _seed_recording(database)
    gone = await _seed_recording(database)
    who = await login(client, ADMIN)
    response = await client.delete(f"/api/sessions/{gone}", headers=who.with_csrf)
    assert response.status_code == 204
    assert response.content == b""
    counts = (
        "SELECT count(*) FROM sessions WHERE session_id = %s",
        "SELECT count(*) FROM events WHERE session_id = %s",
        "SELECT count(*) FROM detections WHERE session_id = %s",
    )
    for query in counts:
        assert await scalar(database, query, gone) == 0
        assert await scalar(database, query, keep) >= 1
    assert (await client.get(f"/api/sessions/{gone}", headers=who.headers)).status_code == 404


async def test_t5_6_delete_requires_the_csrf_token(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await _seed_recording(database)
    who = await login(client, ADMIN)
    for headers in (
        who.headers,
        {**who.headers, "X-CSRF-Token": ""},
        {**who.headers, "X-CSRF-Token": "wrong"},
        {**who.headers, "X-CSRF-Token": who.csrf + "x"},
        {**who.headers, "X-CSRF-Token": who.csrf[:-1]},
    ):
        response = await client.delete(f"/api/sessions/{sid}", headers=headers)
        assert response.status_code == 403
        assert response.json() == {"detail": "invalid CSRF token"}
    assert await scalar(database, "SELECT count(*) FROM sessions WHERE session_id = %s", sid) == 1


async def test_csrf_token_of_another_login_does_not_work(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await _seed_recording(database)
    first = await login(client, ADMIN)
    second = await login(client, SEPARATE_ADMIN)
    response = await client.delete(
        f"/api/sessions/{sid}", headers={**first.headers, "X-CSRF-Token": second.csrf}
    )
    assert response.status_code == 403
    assert await scalar(database, "SELECT count(*) FROM sessions WHERE session_id = %s", sid) == 1


async def test_r6_16_judge_cannot_delete_even_with_a_valid_csrf_token(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await _seed_recording(database)
    who = await login(client, JUDGE)
    response = await client.delete(f"/api/sessions/{sid}", headers=who.with_csrf)
    assert response.status_code == 403
    assert response.json() == {"detail": "administrator role required"}
    assert await scalar(database, "SELECT count(*) FROM sessions WHERE session_id = %s", sid) == 1
    assert await scalar(database, "SELECT count(*) FROM events WHERE session_id = %s", sid) == 2


async def test_delete_refuses_an_active_session_and_reports_missing_ones(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    active = await add_session(database, started_ago=30)
    who = await login(client, ADMIN)
    refused = await client.delete(f"/api/sessions/{active}", headers=who.with_csrf)
    assert refused.status_code == 409
    assert (
        await scalar(database, "SELECT count(*) FROM sessions WHERE session_id = %s", active) == 1
    )

    stale = await add_session(database, started_ago=5000)  # close-out lost: counts as ended
    assert (await client.delete(f"/api/sessions/{stale}", headers=who.with_csrf)).status_code == 204

    missing = await client.delete(f"/api/sessions/{uuid4()}", headers=who.with_csrf)
    assert missing.status_code == 404
    bad = await client.delete("/api/sessions/not-a-uuid", headers=who.with_csrf)
    assert bad.status_code == 422


# --- R6.3, R6.13: live stream -----------------------------------------------------------


async def test_r6_3_stream_delivers_a_new_event_within_two_seconds(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database)
    who = await login(client, JUDGE)
    async with open_stream(client, who) as stream:
        started = time.monotonic()
        await add_events(database, sid, [command(0, "whoami")])
        event = await stream.next_event(timeout=2.0)
        assert time.monotonic() - started < 2.0
    assert event["session_id"] == str(sid)
    assert event["seq"] == 0
    assert event["event_type"] == "command"
    assert event["payload"] == {"line": "whoami"}


async def test_stream_only_carries_the_requested_session(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    mine = await add_session(database)
    other = await add_session(database)
    who = await login(client, JUDGE)
    async with (
        open_stream(client, who, session_id=mine) as filtered,
        open_stream(client, who) as everything,
    ):
        await add_events(database, other, [command(0, "other-1")])
        await add_events(database, mine, [command(0, "mine-1")])
        assert (await filtered.next_event())["payload"] == {"line": "mine-1"}
        assert (await everything.next_event())["payload"] == {"line": "other-1"}
        assert (await everything.next_event())["payload"] == {"line": "mine-1"}
        await filtered.expect_silence()


async def test_r6_13_reconnect_with_last_event_id_replays_exactly_the_missed_events(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database)
    who = await login(client, JUDGE)
    async with open_stream(client, who, session_id=sid) as stream:
        await add_events(database, sid, [command(s, f"c{s}") for s in range(3)])
        assert [(await stream.next_event())["seq"] for _ in range(3)] == [0, 1, 2]

    # Connection dropped. Two events happen while nobody is listening.
    await add_events(database, sid, [command(3, "c3"), command(4, "c4")])

    async with open_stream(client, who, session_id=sid, last_event_id=2) as stream:
        replayed = [await stream.next_event(), await stream.next_event()]
        assert [(e["seq"], e["payload"]["line"]) for e in replayed] == [(3, "c3"), (4, "c4")]
        await add_events(database, sid, [command(5, "c5")])
        assert (await stream.next_event())["seq"] == 5
        await stream.expect_silence()  # nothing repeated


async def test_r6_13_resume_while_events_keep_arriving_has_no_gap_and_no_repeat(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database)
    await add_events(database, sid, [command(s, f"c{s}") for s in range(10)])
    who = await login(client, JUDGE)
    writer = asyncio.create_task(
        add_events(database, sid, [command(s, f"c{s}") for s in range(10, 60)], pause=0.004)
    )
    try:
        async with open_stream(client, who, session_id=sid, last_event_id=4) as stream:
            seqs = [(await stream.next_event(timeout=10))["seq"] for _ in range(55)]
            await stream.expect_silence()
    finally:
        await writer
    assert seqs == list(range(5, 60))


async def test_r6_13_events_queued_during_replay_are_not_sent_twice(
    server: Live, database: ScratchDatabase
) -> None:
    """Force the overlap: the subscriber is registered before the replay query runs, so an
    event stored a moment earlier arrives both from the database and from the live queue."""
    sid = await add_session(database)
    await add_events(database, sid, [command(s, f"c{s}") for s in range(10)], notify=False)
    state = server.app.state
    _, login_session = state.sessions.create("jules", "judge")
    sub = state.broadcaster.subscribe("jules", sid)
    assert sub is not None

    def live(seq: int) -> StreamEvent:
        return StreamEvent(sid, seq, datetime.now(UTC), "command", {"line": f"c{seq}"})

    # Seqs 7-9 are already in the database (so the replay returns them); 10 is newer.
    for seq in (7, 8, 9, 10):
        state.broadcaster.deliver(live(seq))

    request = SimpleNamespace(app=server.app)
    messages = _event_stream(request, login_session, sub, resume_after=4)
    seen: list[int] = []
    try:
        async with asyncio.timeout(5):
            async for chunk in messages:
                if chunk.startswith("id: "):
                    seen.append(int(chunk.split("\n", 1)[0].removeprefix("id: ")))
                    if seen[-1] == 10:
                        break
    finally:
        await messages.aclose()
    assert seen == [5, 6, 7, 8, 9, 10]
    assert state.broadcaster.stream_count("jules") == 0


@pytest.mark.parametrize("header", ["abc", "-1", "99999999999", "1 2", "٣"])
async def test_a_malformed_last_event_id_is_ignored(
    client: httpx.AsyncClient, database: ScratchDatabase, header: str
) -> None:
    sid = await add_session(database)
    await add_events(database, sid, [command(0, "old")], notify=False)
    who = await login(client, JUDGE)
    headers = {**who.headers, "Last-Event-ID": header.encode("utf-8")}
    async with client.stream(
        "GET", "/api/stream", headers=headers, params={"session_id": str(sid)}, timeout=None
    ) as response:
        assert response.status_code == 200
        reader = SseReader(response)
        try:
            await reader.expect_silence()  # no replay of seq 0
            await add_events(database, sid, [command(1, "new")])
            assert (await reader.next_event())["seq"] == 1
        finally:
            await reader.stop()


async def test_r6_9_a_hostile_command_cannot_forge_or_split_sse_messages(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database)
    who = await login(client, JUDGE)
    evil = 'x\n\nid: 999\ndata: {"seq": 999}\n\r\nevent: close\r\u2028retry: 1\n'
    async with open_stream(client, who, session_id=sid) as stream:
        await add_events(database, sid, [command(0, evil), command(1, "after")])
        first = await stream.next()
        second = await stream.next()
        assert first is not None and second is not None
        assert set(first) == {"id", "data"} and first["id"] == "0"
        assert json.loads(first["data"])["payload"] == {"line": evil}
        assert second["id"] == "1"
        await stream.expect_silence()


async def test_stream_cap_per_user(make_server: ServerFactory) -> None:
    live = await make_server(max_streams_per_user=2)
    async with httpx.AsyncClient(base_url=live.base_url, timeout=10) as http:
        who = await login(http, JUDGE)
        other = await login(http, ADMIN)
        async with contextlib.AsyncExitStack() as stack:
            await stack.enter_async_context(open_stream(http, who))
            await stack.enter_async_context(open_stream(http, who))
            refused = await http.get("/api/stream", headers=who.headers)
            assert refused.status_code == 429
            # Another user is not affected.
            await stack.enter_async_context(open_stream(http, other))
        # All three closed: the slots are free again.
        async with asyncio.timeout(5):
            while True:
                async with http.stream(
                    "GET", "/api/stream", headers=who.headers, timeout=None
                ) as again:
                    if again.status_code == 200:
                        break
                    assert again.status_code == 429
                await asyncio.sleep(0.1)


async def test_stream_ends_after_logout(make_server: ServerFactory) -> None:
    live = await make_server(stream_keepalive_seconds=0.2)
    async with httpx.AsyncClient(base_url=live.base_url, timeout=10) as http:
        who = await login(http, JUDGE)
        async with open_stream(http, who) as stream:
            assert (await http.post("/api/logout", headers=who.with_csrf)).status_code == 204
            assert await stream.next(timeout=3) is None  # the server closed it


async def test_stream_ends_when_the_login_expires(make_server: ServerFactory) -> None:
    live = await make_server(stream_keepalive_seconds=0.2, login_session_ttl_seconds=2)
    async with httpx.AsyncClient(base_url=live.base_url, timeout=10) as http:
        who = await login(http, JUDGE)
        async with open_stream(http, who) as stream:
            assert await stream.next(timeout=6) is None


async def test_deleted_session_events_are_not_streamed_and_do_not_break_the_listener(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    gone = await add_session(database, ended=True)
    alive = await add_session(database)
    who = await login(client, JUDGE)
    async with open_stream(client, who) as stream:
        # NOTIFY for a row that no longer exists (deleted before the API fetched it).
        async with await AsyncConnection.connect(database.writer, autocommit=True) as conn:
            await conn.execute(
                "SELECT pg_notify('honeypot_events', %s)",
                (json.dumps({"session_id": str(gone), "seq": 0}),),
            )
            await conn.execute("SELECT pg_notify('honeypot_events', 'garbage')")
        await add_events(database, alive, [command(0, "still works")])
        assert (await stream.next_event())["payload"] == {"line": "still works"}


async def test_the_listener_reconnects_after_its_connection_is_killed(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database)
    who = await login(client, JUDGE)
    async with open_stream(client, who, session_id=sid) as stream:
        await add_events(database, sid, [command(0, "before")])
        assert (await stream.next_event())["seq"] == 0
        killed = await scalar(
            database,
            "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
            " WHERE application_name = 'dashboard-listener') t",
        )
        assert killed == 1
        assert await stream.next(timeout=5) is None  # server ended the stream on purpose

    await add_events(database, sid, [command(1, "during outage")], notify=False)
    async with asyncio.timeout(10):  # the listener comes back within its first backoff
        while not await scalar(
            database,
            "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'dashboard-listener'"
            " AND query = 'LISTEN honeypot_events' AND state = 'idle'",
        ):
            await asyncio.sleep(0.1)

    async with open_stream(client, who, session_id=sid, last_event_id=0) as stream:
        assert (await stream.next_event())["payload"] == {"line": "during outage"}
        await add_events(database, sid, [command(2, "after")])
        assert (await stream.next_event())["seq"] == 2


# --- unavailable database ---------------------------------------------------------------


async def test_database_errors_become_503_without_details(
    server: Live, client: httpx.AsyncClient
) -> None:
    async def boom() -> None:
        raise psycopg.OperationalError("connection to host=10.0.0.5 user=dashboard_admin failed")

    # Routes added after startup land behind the /api catch-all and the static mount, so put
    # the probe first. Everything else about the request path is unchanged.
    server.app.add_api_route("/api/_boom", boom)
    server.app.router.routes.insert(0, server.app.router.routes.pop())
    response = await client.get("/api/_boom")
    assert response.status_code == 503
    assert response.json() == {"detail": "database unavailable"}
    assert "10.0.0.5" not in response.text


async def test_pools_replace_connections_the_server_closed(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    who = await login(client, JUDGE)
    assert (await client.get("/api/sessions", headers=who.headers)).status_code == 200
    await scalar(
        database,
        "SELECT count(*) FROM (SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
        " WHERE usename IN ('dashboard_judge', 'dashboard_admin')"
        " AND application_name <> 'dashboard-listener') t",
    )
    assert (await client.get("/api/sessions", headers=who.headers)).status_code == 200


# --- T6.13: create-user -----------------------------------------------------------------


async def test_t6_13_create_user_stores_an_argon2_hash_and_the_new_user_can_log_in(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    answers = iter(["a-brand-new-password", "a-brand-new-password"])
    prompts: list[str] = []

    def prompt(text: str) -> str:
        prompts.append(text)
        return next(answers)

    create_user(
        "newjudge",
        "judge",
        prompt=prompt,
        env={"DASHBOARD_BOOTSTRAP_DATABASE_URL": database.superuser},
    )
    assert prompts == ["Password: ", "Repeat password: "]

    stored = await scalar(
        database, "SELECT password_hash FROM dashboard_users WHERE username = 'newjudge'"
    )
    assert stored.startswith("$argon2id$")
    assert "a-brand-new-password" not in stored
    assert (
        await scalar(database, "SELECT role FROM dashboard_users WHERE username = 'newjudge'")
        == "judge"
    )

    who = await login(client, ("newjudge", "a-brand-new-password"))
    assert who.role == "judge"


def test_t6_13_create_user_refuses_to_overwrite_an_existing_user(
    database: ScratchDatabase,
) -> None:
    answers = iter(["another-long-password", "another-long-password"])
    with pytest.raises(CliError, match="already exists"):
        create_user(
            ADMIN[0],
            "judge",
            prompt=lambda _: next(answers),
            env={"DASHBOARD_BOOTSTRAP_DATABASE_URL": database.superuser},
        )
    with Connection.connect(database.superuser, autocommit=True) as conn:
        row = conn.execute(
            "SELECT role FROM dashboard_users WHERE username = %s", (ADMIN[0],)
        ).fetchone()
    assert row == ("admin",)


def test_t6_13_dashboard_roles_cannot_create_users_themselves(database: ScratchDatabase) -> None:
    # Why the command needs a bootstrap connection: ADR-0004 gives dashboard_admin SELECT only.
    with (
        Connection.connect(database.admin, autocommit=True) as conn,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        conn.execute(
            "INSERT INTO dashboard_users (username, password_hash, role) VALUES ('x', 'y', 'admin')"
        )


# --- R6.14: bounded previews --------------------------------------------------------------


async def test_r6_14_long_output_is_a_preview_until_the_full_event_is_requested(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database, ended=True)
    long_text = "A" * 2500 + "<script>alert(1)</script>"
    await add_events(
        database,
        sid,
        [command(0, "cat big"), (1, "output", {"stdout": long_text, "exit_status": 0})],
        notify=False,
    )
    who = await login(client, JUDGE)
    page = (await client.get(f"/api/sessions/{sid}/events", headers=who.headers)).json()
    first, second = page["items"]
    assert first["truncated_fields"] == []
    assert second["payload"] == {"stdout": "A" * 2000, "exit_status": 0}
    assert second["truncated_fields"] == ["stdout"]
    full = await client.get(f"/api/sessions/{sid}/events/1", headers=who.headers)
    assert full.status_code == 200
    assert full.json()["payload"] == {"stdout": long_text, "exit_status": 0}
    assert full.json()["truncated_fields"] == []


async def test_r6_14_full_event_needs_a_login_and_reports_missing_events(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database, ended=True)
    assert (await client.get(f"/api/sessions/{sid}/events/0")).status_code == 401
    who = await login(client, JUDGE)
    assert (
        await client.get(f"/api/sessions/{sid}/events/0", headers=who.headers)
    ).status_code == 404
    for bad in ("-1", "2147483648", "x"):
        r = await client.get(f"/api/sessions/{sid}/events/{bad}", headers=who.headers)
        assert r.status_code == 422


async def test_r6_14_stream_sends_the_same_preview(
    client: httpx.AsyncClient, database: ScratchDatabase
) -> None:
    sid = await add_session(database)
    who = await login(client, JUDGE)
    async with open_stream(client, who) as stream:
        await add_events(database, sid, [(0, "output", {"stdout": "B" * 3000, "exit_status": 0})])
        event = await stream.next_event(timeout=2.0)
    assert event["payload"] == {"stdout": "B" * 2000, "exit_status": 0}
    assert event["truncated_fields"] == ["stdout"]
