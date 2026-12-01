"""HTTP endpoints (design 3.12). Every query is parameterized; no SQL is built from input."""

import logging
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Path, Query, Request, Response

from api.auth import (
    COOKIE_NAME,
    COOKIE_PATH,
    AdminCsrfSession,
    CurrentSession,
    check_csrf,
    client_ip,
)
from api.db import Pools
from api.models import (
    DetectionOut,
    DetectionPage,
    EventOut,
    EventPage,
    LoginRequest,
    SessionOut,
    SessionPage,
    UserInfo,
)
from api.pagination import (
    DEFAULT_PAGE_SIZE,
    EVENTS_PAGE_SIZE,
    MAX_PAGE_SIZE,
    decode_detection_cursor,
    decode_session_cursor,
    encode_detection_cursor,
    encode_session_cursor,
)
from api.preview import bound_payload

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api")

_SESSION_SELECT = """
SELECT s.session_id,
       host(s.client_ip) AS client_ip,
       s.client_port,
       s.client_version,
       s.started_at,
       s.ended_at,
       CASE WHEN s.ended_at IS NOT NULL OR x.stale THEN 'ended' ELSE 'active' END AS status,
       s.username,
       s.auth_succeeded,
       s.final_haunt_level,
       CASE WHEN x.stale THEN 'unknown' ELSE s.end_reason END AS end_reason,
       (SELECT count(*) FROM detections d WHERE d.session_id = s.session_id) AS detection_count,
       (SELECT count(*) FROM events c
         WHERE c.session_id = s.session_id AND c.event_type = %(command_type)s) AS command_count,
       -- The level is only read from payloads holding a small whole number; anything else
       -- is ignored instead of failing the query. No haunt_level event yet means level 0.
       COALESCE((SELECT max((h.payload ->> 'level')::int) FROM events h
                  WHERE h.session_id = s.session_id AND h.event_type = %(haunt_type)s
                    AND h.payload ->> 'level' ~ '^[0-9]{1,3}$'), 0) AS current_haunt_level
FROM sessions s
CROSS JOIN LATERAL (
    SELECT (s.ended_at IS NULL
            AND s.started_at < now() - make_interval(secs => %(lifetime)s::double precision))
           AS stale
) x
"""

_LIST_SESSIONS = (
    _SESSION_SELECT
    + """
WHERE (%(cursor_ts)s::timestamptz IS NULL
       OR (s.started_at, s.session_id) < (%(cursor_ts)s::timestamptz, %(cursor_id)s::uuid))
ORDER BY s.started_at DESC, s.session_id DESC
LIMIT %(limit)s
"""
)

_EVENT_TYPE_PARAMS = {"command_type": "command", "haunt_type": "haunt_level"}

_ONE_SESSION = _SESSION_SELECT + "WHERE s.session_id = %(session_id)s\n"


def _pools(request: Request) -> Pools:
    pools: Pools = request.app.state.pools
    return pools


# --- auth -------------------------------------------------------------------------------


@router.post("/login", response_model=UserInfo)
async def login(body: LoginRequest, request: Request, response: Response) -> UserInfo:
    state = request.app.state
    ip = client_ip(request)

    wait = state.limiter.retry_after(ip, body.username)
    if wait > 0:
        raise HTTPException(
            status_code=429,
            detail="too many failed logins",
            headers={"Retry-After": str(wait)},
        )

    # dashboard_users is readable only by dashboard_admin (ADR-0004), so the lookup uses the
    # admin pool even though the caller is not yet authenticated. The query is fixed and
    # parameterized, and returns only the hash and role.
    async with state.pools.admin.connection() as conn:
        cur = await conn.execute(
            "SELECT password_hash, role FROM dashboard_users WHERE username = %s",
            (body.username,),
        )
        user = await cur.fetchone()

    matched = await state.verifier.verify(user["password_hash"] if user else None, body.password)
    if user is None or not matched:
        state.limiter.record_failure(ip, body.username)
        log.warning("dashboard login failed: user=%r ip=%s", body.username, ip)
        raise HTTPException(status_code=401, detail="invalid username or password")

    state.limiter.record_success(body.username)
    token, session = state.sessions.create(body.username, user["role"])
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=state.settings.login_session_ttl_seconds,
        path=COOKIE_PATH,
        secure=True,
        httponly=True,
        samesite="strict",
    )
    log.info("dashboard login: user=%r role=%s", session.username, session.role)
    return UserInfo(username=session.username, role=session.role, csrf_token=session.csrf_token)


@router.post("/logout", status_code=204)
async def logout(request: Request) -> Response:
    """End the session. Without a valid session there is nothing to end, so the answer is
    still 204 and the cookie is cleared. With one, the CSRF token is required."""
    state = request.app.state
    session = state.sessions.get(request.cookies.get(COOKIE_NAME))
    if session is not None:
        check_csrf(request, session)
        state.sessions.delete(session)
    response = Response(status_code=204)
    response.delete_cookie(
        key=COOKIE_NAME, path=COOKIE_PATH, secure=True, httponly=True, samesite="strict"
    )
    return response


@router.get("/me", response_model=UserInfo)
async def me(session: CurrentSession) -> UserInfo:
    """Who is logged in, plus the CSRF token (a page reload loses the login response)."""
    return UserInfo(username=session.username, role=session.role, csrf_token=session.csrf_token)


# --- sessions ---------------------------------------------------------------------------


@router.get("/sessions", response_model=SessionPage)
async def list_sessions(
    request: Request,
    session: CurrentSession,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> SessionPage:
    cursor_ts, cursor_id = decode_session_cursor(cursor) if cursor else (None, None)
    pool = _pools(request).for_role(session.role)
    async with pool.connection() as conn:
        cur = await conn.execute(
            _LIST_SESSIONS,
            {
                **_EVENT_TYPE_PARAMS,
                "lifetime": request.app.state.settings.honeypot_session_lifetime,
                "cursor_ts": cursor_ts,
                "cursor_id": cursor_id,
                "limit": limit + 1,
            },
        )
        rows = await cur.fetchall()

    page = rows[:limit]
    next_cursor = None
    if len(rows) > limit:
        last = page[-1]
        next_cursor = encode_session_cursor(last["started_at"], last["session_id"])
    return SessionPage(items=[SessionOut(**r) for r in page], next_cursor=next_cursor)


@router.get("/sessions/{session_id}", response_model=SessionOut)
async def get_session(session_id: UUID, request: Request, session: CurrentSession) -> SessionOut:
    pool = _pools(request).for_role(session.role)
    async with pool.connection() as conn:
        cur = await conn.execute(
            _ONE_SESSION,
            {
                **_EVENT_TYPE_PARAMS,
                "lifetime": request.app.state.settings.honeypot_session_lifetime,
                "session_id": session_id,
            },
        )
        row = await cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="session not found")
    return SessionOut(**row)


@router.get("/sessions/{session_id}/events", response_model=EventPage)
async def list_events(
    session_id: UUID,
    request: Request,
    session: CurrentSession,
    after_seq: Annotated[int, Query(ge=-1, le=2**31 - 1)] = -1,
) -> EventPage:
    """Events with ``seq > after_seq`` in sequence order, at most 100, with long text cut to a
    preview (R6.14, R5.13). ``GET .../events/{seq}`` returns one event in full."""
    pool = _pools(request).for_role(session.role)
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT 1 AS present FROM sessions WHERE session_id = %s", (session_id,)
        )
        if await cur.fetchone() is None:
            raise HTTPException(status_code=404, detail="session not found")
        cur = await conn.execute(
            "SELECT seq, occurred_at, event_type, payload FROM events"
            " WHERE session_id = %s AND seq > %s ORDER BY seq LIMIT %s",
            (session_id, after_seq, EVENTS_PAGE_SIZE + 1),
        )
        rows = await cur.fetchall()

    page = rows[:EVENTS_PAGE_SIZE]
    next_after = page[-1]["seq"] if len(rows) > EVENTS_PAGE_SIZE else None
    items = []
    for r in page:
        payload, cut = bound_payload(r["payload"])
        items.append(EventOut(**{**r, "payload": payload, "truncated_fields": cut}))
    return EventPage(items=items, next_after_seq=next_after)


@router.get("/sessions/{session_id}/events/{seq}", response_model=EventOut)
async def get_event(
    session_id: UUID,
    seq: Annotated[int, Path(ge=0, le=2**31 - 1)],
    request: Request,
    session: CurrentSession,
) -> EventOut:
    """One event with its full text: the explicit request that R6.14 requires before more
    than the preview is sent. The size is bounded by the honeypot's per-session recording
    cap."""
    pool = _pools(request).for_role(session.role)
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT seq, occurred_at, event_type, payload FROM events"
            " WHERE session_id = %s AND seq = %s",
            (session_id, seq),
        )
        row = await cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="event not found")
    return EventOut(**row)


@router.delete("/sessions/{session_id}", status_code=204)
async def delete_session(session_id: UUID, request: Request, session: AdminCsrfSession) -> None:
    """Delete a completed recording; events and detections go with it (FK cascade, R5.9).

    An active session is refused with 409: deleting its row would make the honeypot's next
    event insert fail on the foreign key and end the attacker's session as a recording
    failure.
    """
    async with request.app.state.pools.admin.connection() as conn:
        cur = await conn.execute(
            "DELETE FROM sessions WHERE session_id = %(session_id)s"
            " AND (ended_at IS NOT NULL"
            "      OR started_at < now() - make_interval(secs => %(lifetime)s::double precision))"
            " RETURNING session_id",
            {
                "session_id": session_id,
                "lifetime": request.app.state.settings.honeypot_session_lifetime,
            },
        )
        deleted = await cur.fetchone()
        if deleted is None:
            cur = await conn.execute(
                "SELECT 1 AS present FROM sessions WHERE session_id = %s", (session_id,)
            )
            if await cur.fetchone() is None:
                raise HTTPException(status_code=404, detail="session not found")
            raise HTTPException(status_code=409, detail="session is still active")
    log.info("session deleted: id=%s by=%r", session_id, session.username)


# --- detections -------------------------------------------------------------------------


@router.get("/detections", response_model=DetectionPage)
async def list_detections(
    request: Request,
    session: CurrentSession,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = DEFAULT_PAGE_SIZE,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> DetectionPage:
    """ATT&CK detections, newest first, each with its triggering command (R6.4)."""
    before = decode_detection_cursor(cursor) if cursor else None
    pool = _pools(request).for_role(session.role)
    async with pool.connection() as conn:
        cur = await conn.execute(
            "SELECT d.detection_id, d.session_id, d.event_seq, d.rule_id, d.technique_id,"
            "       d.detected_at, e.event_type AS trigger_event_type,"
            "       left(e.payload ->> 'line', 512) AS trigger_line"
            " FROM detections d"
            " LEFT JOIN events e ON e.session_id = d.session_id AND e.seq = d.event_seq"
            " WHERE (%(before)s::bigint IS NULL OR d.detection_id < %(before)s::bigint)"
            " ORDER BY d.detection_id DESC LIMIT %(limit)s",
            {"before": before, "limit": limit + 1},
        )
        rows = await cur.fetchall()

    page = rows[:limit]
    next_cursor = encode_detection_cursor(page[-1]["detection_id"]) if len(rows) > limit else None
    return DetectionPage(items=[DetectionOut(**r) for r in page], next_cursor=next_cursor)
