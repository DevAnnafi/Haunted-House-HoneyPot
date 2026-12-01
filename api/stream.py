"""Live updates: one LISTEN connection, fanned out to SSE clients (R6.3, R6.13, ADR-0005).

Flow (design 5.2): the honeypot's writer sends ``NOTIFY honeypot_events`` with
``{"session_id", "seq"}`` after each event insert. The broadcaster reads that pair, fetches
the event row, and queues it for every matching subscriber.

SSE event IDs are the event's ``seq``. ``seq`` counts per session, so it orders events only
inside one session. Therefore:
  * ``GET /api/stream?session_id=<uuid>`` is resumable. The browser's EventSource keeps the
    query string on reconnect and sends ``Last-Event-ID: <seq>``; the server replays
    ``seq > Last-Event-ID`` from the database, then continues live with no gap or repeat.
  * ``GET /api/stream`` (all sessions) still sends ``id: <seq>``, but ``Last-Event-ID`` cannot
    say which session it belongs to, so it is ignored. After a reconnect the client should
    reload ``GET /api/sessions``. Each message carries ``session_id`` and ``seq`` for dedup.
"""

import asyncio
import contextlib
import json
import logging
import re
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool
from starlette.background import BackgroundTask

from api.auth import AuthSession, CurrentSession, SessionStore
from api.preview import bound_payload

log = logging.getLogger(__name__)

MAX_SEQ = 2**31 - 1
REPLAY_BATCH = 100
LISTEN_PING_SECONDS = 30
RECONNECT_MIN_SECONDS = 1.0
RECONNECT_MAX_SECONDS = 30.0
_LAST_EVENT_ID = re.compile(r"[0-9]{1,10}")


@dataclass(frozen=True)
class StreamEvent:
    session_id: UUID
    seq: int
    occurred_at: datetime
    event_type: str
    payload: dict[str, Any]

    def to_sse(self) -> str:
        """One SSE message. ``json.dumps`` escapes newlines and every non-ASCII character,
        so attacker text cannot add a field or end the message early. Long strings are cut
        to a preview and named in ``truncated_fields`` (R6.14); the client asks for the full
        event through ``GET /api/sessions/{id}/events/{seq}``."""
        payload, truncated = bound_payload(self.payload)
        data = json.dumps(
            {
                "session_id": str(self.session_id),
                "seq": self.seq,
                "occurred_at": self.occurred_at.isoformat(),
                "event_type": self.event_type,
                "payload": payload,
                "truncated_fields": truncated,
            },
            separators=(",", ":"),
        )
        return f"id: {self.seq}\ndata: {data}\n\n"


def parse_notification(raw: str) -> tuple[UUID, int] | None:
    """Parse and validate a NOTIFY payload; None if it is not exactly what the writer sends."""
    try:
        body = json.loads(raw)
        if not isinstance(body, dict):
            return None
        session_id = UUID(str(body["session_id"]))
        seq = body["seq"]
    except (ValueError, KeyError, TypeError):
        return None
    if isinstance(seq, bool) or not isinstance(seq, int) or not 0 <= seq <= MAX_SEQ:
        return None
    return session_id, seq


def parse_last_event_id(value: str | None) -> int | None:
    """The Last-Event-ID header as a sequence number; None if absent or malformed."""
    if value is None or not _LAST_EVENT_ID.fullmatch(value):
        return None
    seq = int(value)
    return seq if seq <= MAX_SEQ else None


def _event_from_row(session_id: UUID, row: dict[str, Any]) -> StreamEvent:
    return StreamEvent(
        session_id=session_id,
        seq=row["seq"],
        occurred_at=row["occurred_at"],
        event_type=row["event_type"],
        payload=row["payload"],
    )


async def fetch_event(pool: AsyncConnectionPool, session_id: UUID, seq: int) -> StreamEvent | None:
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT seq, occurred_at, event_type, payload FROM events"
            " WHERE session_id = %s AND seq = %s",
            (session_id, seq),
        )
        row = await cur.fetchone()
    return _event_from_row(session_id, row) if row else None


async def fetch_events_after(
    pool: AsyncConnectionPool, session_id: UUID, after_seq: int, limit: int
) -> list[StreamEvent]:
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT seq, occurred_at, event_type, payload FROM events"
            " WHERE session_id = %s AND seq > %s ORDER BY seq LIMIT %s",
            (session_id, after_seq, limit),
        )
        rows = await cur.fetchall()
    return [_event_from_row(session_id, r) for r in rows]


@dataclass(eq=False)
class Subscriber:
    username: str
    session_filter: UUID | None
    queue: asyncio.Queue[StreamEvent | None]
    # None in the queue means "stream ended; the client should reconnect".


@dataclass
class Broadcaster:
    """Owns the LISTEN connection and the set of subscribers."""

    listen_url: str
    pool: AsyncConnectionPool  # reads event rows; the judge role is enough (SELECT only)
    max_per_user: int
    queue_size: int
    _subscribers: set[Subscriber] = field(default_factory=set)
    _task: asyncio.Task[None] | None = None
    # Set once LISTEN is registered; notifications sent before that are not delivered.
    ready: asyncio.Event = field(default_factory=asyncio.Event)

    def start(self) -> None:
        self._task = asyncio.create_task(self._run(), name="honeypot-listener")

    async def wait_ready(self, timeout: float) -> None:
        """Wait for the first LISTEN. Raises TimeoutError, so a service that cannot deliver
        live events fails at startup instead of looking healthy."""
        await asyncio.wait_for(self.ready.wait(), timeout)

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        self._end_all()

    def stream_count(self, username: str) -> int:
        return sum(1 for s in self._subscribers if s.username == username)

    def subscribe(self, username: str, session_filter: UUID | None) -> Subscriber | None:
        """Register a subscriber, or None if the user is at the stream cap."""
        if self.stream_count(username) >= self.max_per_user:
            return None
        sub = Subscriber(username, session_filter, asyncio.Queue(self.queue_size))
        self._subscribers.add(sub)
        return sub

    def unsubscribe(self, sub: Subscriber) -> None:
        self._subscribers.discard(sub)

    def deliver(self, event: StreamEvent) -> None:
        for sub in list(self._subscribers):
            if sub.session_filter is not None and sub.session_filter != event.session_id:
                continue
            try:
                sub.queue.put_nowait(event)
            except asyncio.QueueFull:
                # A client that cannot keep up is cut off. It reconnects and, on a
                # per-session stream, resumes from Last-Event-ID, so nothing is lost.
                log.warning("SSE subscriber too slow, closing: user=%r", sub.username)
                self._end(sub)

    def _end(self, sub: Subscriber) -> None:
        self._subscribers.discard(sub)
        while not sub.queue.empty():
            sub.queue.get_nowait()
        sub.queue.put_nowait(None)

    def _end_all(self) -> None:
        for sub in list(self._subscribers):
            self._end(sub)

    async def _run(self) -> None:
        """Keep a LISTEN connection alive. When it drops, end every stream so clients
        reconnect and resume; events sent while we were away are then replayed from the
        database (per-session streams)."""
        backoff = RECONNECT_MIN_SECONDS
        while True:
            try:
                async with await AsyncConnection.connect(
                    self.listen_url, autocommit=True, application_name="dashboard-listener"
                ) as conn:
                    await conn.execute("LISTEN honeypot_events")
                    self.ready.set()
                    backoff = RECONNECT_MIN_SECONDS
                    while True:
                        async for notice in conn.notifies(timeout=LISTEN_PING_SECONDS):
                            await self._handle(notice.payload)
                        await conn.execute("SELECT 1")  # raises if the link died silently
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("LISTEN connection lost: %r (retry in %.0fs)", exc, backoff)
            self._end_all()
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, RECONNECT_MAX_SECONDS)

    async def _handle(self, raw: str) -> None:
        parsed = parse_notification(raw)
        if parsed is None:
            log.warning("ignoring malformed notification: %r", raw[:200])
            return
        session_id, seq = parsed
        try:
            event = await fetch_event(self.pool, session_id, seq)
        except Exception:
            # Cannot read the row, so this event would be silently missing for connected
            # clients. End the streams so they reconnect and resync.
            log.exception("could not fetch event %s/%s", session_id, seq)
            self._end_all()
            return
        if event is not None:  # None: the session was deleted in the meantime
            self.deliver(event)


router = APIRouter(prefix="/api")


async def _event_stream(
    request: Request,
    session: AuthSession,
    sub: Subscriber,
    resume_after: int | None,
) -> AsyncIterator[str]:
    state = request.app.state
    store: SessionStore = state.sessions
    keepalive = state.settings.stream_keepalive_seconds
    try:
        yield "retry: 3000\n\n"

        # The subscriber is already registered, so events arriving during the replay wait in
        # its queue. Skipping queued events at or below the replayed position removes the
        # overlap.
        last_sent = -1
        if sub.session_filter is not None and resume_after is not None:
            last_sent = resume_after
            while True:
                batch = await fetch_events_after(
                    state.pools.judge, sub.session_filter, last_sent, REPLAY_BATCH
                )
                for event in batch:
                    yield event.to_sse()
                    last_sent = event.seq
                if len(batch) < REPLAY_BATCH:
                    break

        while True:
            try:
                item = await asyncio.wait_for(sub.queue.get(), timeout=keepalive)
            except TimeoutError:
                if not store.is_active(session):  # logged out or expired: stop streaming
                    return
                yield ": keepalive\n\n"
                continue
            if item is None:
                return
            if sub.session_filter is not None:
                if item.seq <= last_sent:
                    continue
                last_sent = item.seq
            yield item.to_sse()
    finally:
        state.broadcaster.unsubscribe(sub)


@router.get("/stream")
async def stream(
    request: Request,
    session: CurrentSession,
    session_id: Annotated[UUID | None, Query()] = None,
) -> StreamingResponse:
    broadcaster: Broadcaster = request.app.state.broadcaster
    # Registered here, before any replay query, so no event can fall between the replay and
    # the live feed.
    sub = broadcaster.subscribe(session.username, session_id)
    if sub is None:
        raise HTTPException(status_code=429, detail="too many open streams")

    resume_after = parse_last_event_id(request.headers.get("last-event-id"))
    return StreamingResponse(
        _event_stream(request, session, sub, resume_after),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        # Also runs if the client leaves before the generator ever starts (its ``finally``
        # would not run then). Unsubscribing twice is harmless.
        background=BackgroundTask(broadcaster.unsubscribe, sub),
    )
