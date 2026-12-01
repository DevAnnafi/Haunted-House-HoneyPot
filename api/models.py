"""Request and response models for the dashboard API.

Attacker-controlled strings (usernames, client versions, commands, payloads) pass through
these models as plain JSON strings. The API never builds HTML from them (R6.9); the frontend
must render them as text.
"""

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from api.auth import Role
from api.security import MAX_PASSWORD_LENGTH


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=1, max_length=64)]
    password: Annotated[str, Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)]


class UserInfo(BaseModel):
    username: str
    role: Role
    csrf_token: str


class SessionOut(BaseModel):
    session_id: UUID
    client_ip: str
    client_port: int
    client_version: str | None
    started_at: datetime
    ended_at: datetime | None
    # "ended" also covers a session whose close-out was lost (design 3.12): then
    # ended_at is null and end_reason is "unknown".
    status: Literal["active", "ended"]
    username: str | None
    auth_succeeded: bool
    final_haunt_level: int
    end_reason: str | None
    detection_count: int
    # From the recorded events, so they are live for active sessions (R6.2).
    command_count: int
    current_haunt_level: int


class SessionPage(BaseModel):
    items: list[SessionOut]
    next_cursor: str | None


class EventOut(BaseModel):
    seq: int
    occurred_at: datetime
    event_type: str
    # In lists, long strings are cut to a preview (R6.14) and named in ``truncated_fields``.
    # ``GET /sessions/{id}/events/{seq}`` returns the full text with an empty list.
    payload: dict[str, Any]
    truncated_fields: list[str] = Field(default_factory=list)


class EventPage(BaseModel):
    items: list[EventOut]
    # Pass as ``after_seq`` to get the next page; null on the last page.
    next_after_seq: int | None


class DetectionOut(BaseModel):
    detection_id: int
    session_id: UUID
    event_seq: int
    rule_id: str
    technique_id: str
    detected_at: datetime
    # The triggering event (R6.4). ``trigger_line`` is the command text, cut to 512
    # characters, and is null when the trigger was not a command (e.g. an auth attempt).
    trigger_event_type: str | None
    trigger_line: str | None


class DetectionPage(BaseModel):
    items: list[DetectionOut]
    next_cursor: str | None
