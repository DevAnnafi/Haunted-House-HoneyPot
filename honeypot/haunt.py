import re
from dataclasses import dataclass, field

SENSITIVE_MARKERS = (
    "/etc/shadow",
    "id_rsa",
    "id_ed25519",
    ".ssh/",
    ".env",
    "backup_db",
)
ENUM_MARKERS = ("/etc/passwd", "/etc/group")
ENUM_COMMANDS = {"ps", "who", "w", "last", "netstat", "ss", "ifconfig"}
GREP_TARGETS = ("pass", "secret", "key")
FIND_TARGETS = (".pem", ".key", "id_rsa")
PRIVESC_COMMANDS = {"sudo", "su"}
DOWNLOAD_COMMANDS = {"wget", "curl", "tftp", "ftp"}

TIME_THRESHOLDS = (60, 120, 240)
COUNT_THRESHOLDS = (5, 10, 20)
SCORE_THRESHOLDS = (3, 6, 10)

_SPLIT = re.compile(r"[\s;|&<>()`$]+")


@dataclass
class HauntState:
    level: int = 0
    score: int = 0
    last_event_at: float | None = None
    fired: set[str] = field(default_factory=set)


def _contains(words: list[str], markers: tuple[str, ...]) -> bool:
    return any(marker in word for word in words for marker in markers)


def score_command(line: str) -> int:
    lowered = line.lower()
    words = [word for word in _SPLIT.split(lowered) if word]
    score = 0

    if _contains(words, SENSITIVE_MARKERS):
        score += 3
    if _contains(words, ENUM_MARKERS) or any(w in ENUM_COMMANDS for w in words):
        score += 1
    if ("grep" in words and _contains(words, GREP_TARGETS)) or (
        "find" in words and _contains(words, FIND_TARGETS)
    ):
        score += 2
    if any(w in PRIVESC_COMMANDS for w in words):
        score += 3
    if (
        any(w in DOWNLOAD_COMMANDS for w in words)
        or "chmod +x" in lowered
        or any(w.startswith("./") for w in words)
    ):
        score += 2

    return score


def _level_for(value: float, thresholds: tuple[int, ...]) -> int:
    return sum(1 for threshold in thresholds if value >= threshold)


def update(state: HauntState, line: str, elapsed_seconds: float, command_count: int) -> HauntState:
    state.score += score_command(line)
    level = max(
        _level_for(elapsed_seconds, TIME_THRESHOLDS),
        _level_for(command_count, COUNT_THRESHOLDS),
        _level_for(state.score, SCORE_THRESHOLDS),
    )
    # The haunting only ever gets worse (R3.5).
    state.level = max(state.level, level)
    return state
