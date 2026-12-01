"""Bounded previews of oversized event text (R6.14).

A recorded event can hold a lot of text (command output is capped per session, not per
event). Lists and the live stream send only the first ``PREVIEW_CHARS`` characters of each
long string and name the cut fields in ``truncated_fields``. The full event is returned only
on an explicit request: ``GET /api/sessions/{id}/events/{seq}``.

Pure functions, no I/O, so the rule is easy to test.
"""

from typing import Any

PREVIEW_CHARS = 2000


def bound_payload(
    payload: dict[str, Any], limit: int = PREVIEW_CHARS
) -> tuple[dict[str, Any], list[str]]:
    """Return a copy of ``payload`` with every top-level string cut to ``limit`` characters,
    and the sorted names of the fields that were cut. Other values are passed through
    unchanged. The input is not modified."""
    bounded: dict[str, Any] = {}
    cut: list[str] = []
    for key, value in payload.items():
        if isinstance(value, str) and len(value) > limit:
            bounded[key] = value[:limit]
            cut.append(key)
        else:
            bounded[key] = value
    return bounded, sorted(cut)
