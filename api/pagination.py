"""Opaque pagination cursors.

Lists use keyset pagination ("rows after this one"), not OFFSET. The honeypot keeps adding
rows at the top of the newest-first lists, and with OFFSET each insert would shift the next
page and repeat rows.
"""

import base64
import binascii
from datetime import datetime
from uuid import UUID

from fastapi import HTTPException

MAX_CURSOR_LENGTH = 200
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 100
EVENTS_PAGE_SIZE = 100  # R6.14


def _bad_cursor() -> HTTPException:
    return HTTPException(status_code=422, detail="invalid cursor")


def _encode(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("ascii")).decode("ascii")


def _decode(cursor: str) -> str:
    if not cursor or len(cursor) > MAX_CURSOR_LENGTH:
        raise _bad_cursor()
    try:
        return base64.b64decode(cursor.encode("ascii"), altchars=b"-_", validate=True).decode(
            "ascii"
        )
    except (binascii.Error, UnicodeError):
        raise _bad_cursor() from None


def encode_session_cursor(started_at: datetime, session_id: UUID) -> str:
    return _encode(f"{started_at.isoformat()}|{session_id}")


def decode_session_cursor(cursor: str) -> tuple[datetime, UUID]:
    """Parse a session cursor strictly; any malformed value is a 422."""
    try:
        started_raw, id_raw = _decode(cursor).split("|")
        started_at = datetime.fromisoformat(started_raw)
        session_id = UUID(id_raw)
    except ValueError:
        raise _bad_cursor() from None
    if started_at.tzinfo is None:
        raise _bad_cursor()
    return started_at, session_id


def encode_detection_cursor(detection_id: int) -> str:
    return _encode(str(detection_id))


def decode_detection_cursor(cursor: str) -> int:
    text = _decode(cursor)
    if not text.isascii() or not text.isdigit() or len(text) > 18:
        raise _bad_cursor()
    return int(text)
