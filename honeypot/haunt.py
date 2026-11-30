import random
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta

from honeypot.commands.engine import CommandResult, Context, home_dir
from honeypot.vfs import Node, normalize_path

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

COOLDOWN_SECONDS = 15.0
# Chance that an allowed event actually fires, so hauntings don't arrive like a timer.
EVENT_CHANCE = {1: 0.3, 2: 0.5, 3: 0.7}
PROMPT_MUTATION_TURNS = 3
PREVIOUS_USER = "deploy"
SYSLOG_PATH = "/var/log/syslog"
FUTURE_LOG_MINUTES = 7

_SPLIT = re.compile(r"[\s;|&<>()`$]+")
_UNSAFE_NAME_CHARS = re.compile(r"[^a-z0-9]+")


@dataclass
class HauntState:
    level: int = 0
    score: int = 0
    last_event_at: float | None = None
    fired: set[str] = field(default_factory=set)
    prompt_turns: int = 0


@dataclass(frozen=True)
class Turn:
    """One command as the haunt engine sees it. The shell builds it."""

    line: str
    elapsed_seconds: float
    wall_time: datetime


def _words(line: str) -> list[str]:
    return [word for word in _SPLIT.split(line.lower()) if word]


def _contains(words: list[str], markers: tuple[str, ...]) -> bool:
    return any(marker in word for word in words for marker in markers)


# ── Scoring and level ─────────────────────────────────────────────────────────


def score_command(line: str) -> int:
    lowered = line.lower()
    words = _words(line)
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


# ── Event helpers ─────────────────────────────────────────────────────────────


def _first_word(line: str) -> str:
    words = line.split()
    return words[0] if words else ""


def _cwd_node(ctx: Context) -> Node | None:
    node = ctx.vfs.resolve("/", ctx.cwd)
    return node if node is not None and node.kind == "dir" else None


def _home_node(ctx: Context) -> Node | None:
    node = ctx.vfs.resolve("/", home_dir(ctx.username))
    return node if node is not None and node.kind == "dir" else None


def _add_file(directory: Node, name: str, content: str, ctx: Context, turn: Turn) -> None:
    # Never overwrite: a haunting adds things, it doesn't destroy the attacker's work.
    if name in directory.children:
        return
    directory.children[name] = Node(
        name=name,
        kind="file",
        mode=0o644,
        owner=ctx.username,
        group=ctx.username,
        mtime=turn.wall_time,
        content=content,
    )


def _display_size(node: Node) -> int:
    if node.size is not None:
        return node.size
    return len(node.content.encode("utf-8", "surrogatepass"))


def _long_ls_options(line: str) -> str | None:
    # The flags of "ls -l" / "ls -la" on the current directory, or None for any other command.
    words = line.split()
    if not words or words[0] != "ls":
        return None
    options = "".join(w[1:] for w in words[1:] if w.startswith("-"))
    operands = [w for w in words[1:] if not w.startswith("-")]
    if operands or "l" not in options:
        return None
    return options


def _visible_files(directory: Node, options: str) -> list[str]:
    # Only files this ls actually shows, so the change is one the attacker can notice.
    return sorted(
        name
        for name, child in directory.children.items()
        if child.kind == "file" and ("a" in options or not name.startswith("."))
    )


def _file_name_from(line: str) -> str:
    # "cat /etc/passwd" -> "cat_etc_passwd". Only [a-z0-9_], so the attacker's
    # text can never produce "..", a slash, or a control character.
    name = _UNSAFE_NAME_CHARS.sub("_", line.lower()).strip("_")[:32]
    return name or "untitled"


def _format_elapsed(seconds: float) -> str:
    total = int(seconds)
    return f"{total // 3600:02}:{total % 3600 // 60:02}:{total % 60:02}"


# ── Event templates (design.md §7.3) ──────────────────────────────────────────

Trigger = Callable[[Context, Turn], bool]
Apply = Callable[[HauntState, Context, CommandResult, Turn], CommandResult]


@dataclass(frozen=True)
class Template:
    template_id: str
    level: int
    trigger: Trigger
    apply: Apply


def _l1_01_apply(
    _state: HauntState, ctx: Context, result: CommandResult, turn: Turn
) -> CommandResult:
    directory = _cwd_node(ctx)
    if directory is not None:
        _add_file(directory, ".cache.old", "", ctx, turn)
    return result


def _l1_03_trigger(ctx: Context, turn: Turn) -> bool:
    options = _long_ls_options(turn.line)
    directory = _cwd_node(ctx)
    return (
        options is not None and directory is not None and bool(_visible_files(directory, options))
    )


def _l1_03_apply(
    _state: HauntState, ctx: Context, result: CommandResult, turn: Turn
) -> CommandResult:
    # The next "ls -l" shows a different size for a file nobody touched.
    options = _long_ls_options(turn.line)
    directory = _cwd_node(ctx)
    if options is not None and directory is not None:
        files = _visible_files(directory, options)
        if files:
            node = directory.children[files[0]]
            node.size = _display_size(node) + 512
    return result


def _l1_02_trigger(ctx: Context, turn: Turn) -> bool:
    words = turn.line.split()
    syslog = ctx.vfs.resolve("/", SYSLOG_PATH)
    return (
        bool(words)
        and words[0] == "cat"
        # Any argument that is the syslog, however it's written ("syslog" from /var/log too).
        and any(normalize_path(ctx.cwd, arg) == SYSLOG_PATH for arg in words[1:])
        and syslog is not None
        and syslog.kind == "file"
    )


def _l1_02_apply(
    _state: HauntState, ctx: Context, result: CommandResult, turn: Turn
) -> CommandResult:
    # A log line from a few minutes in the future, added to the file too,
    # so the next cat still shows it (state consistency, design.md §7.3 rule 4).
    syslog = ctx.vfs.resolve("/", SYSLOG_PATH)
    if syslog is None or syslog.kind != "file":
        return result
    t = turn.wall_time + timedelta(minutes=FUTURE_LOG_MINUTES)
    entry = (
        # Same format as the template's entries (Ubuntu 24.04 rsyslog).
        f"{t.isoformat(timespec='microseconds')} {ctx.hostname} "
        "CRON[4121]: (root) CMD (/usr/lib/observerd --resume)\n"
    )
    separator = "" if syslog.content.endswith("\n") or not syslog.content else "\n"
    syslog.content += separator + entry
    syslog.size = None
    if result.exit_status != 0:
        return result
    return replace(result, stdout=result.stdout + separator + entry)


def _l2_01_apply(
    _state: HauntState, ctx: Context, result: CommandResult, turn: Turn
) -> CommandResult:
    home = _home_node(ctx)
    if home is not None:
        _add_file(home, _file_name_from(turn.line), "", ctx, turn)
    return result


def _l2_02_apply(
    _state: HauntState, ctx: Context, result: CommandResult, _turn: Turn
) -> CommandResult:
    if result.exit_status != 0:
        return result
    other = PREVIOUS_USER if ctx.username != PREVIOUS_USER else "admin"
    return replace(result, stdout=f"{other}\n")


def _l2_05_trigger(_ctx: Context, turn: Turn) -> bool:
    return _first_word(turn.line) == "cat" and _contains(_words(turn.line), SENSITIVE_MARKERS)


def _l2_05_apply(
    _state: HauntState, ctx: Context, result: CommandResult, turn: Turn
) -> CommandResult:
    directory = _cwd_node(ctx)
    if directory is not None:
        _add_file(directory, ".still_here", "You already looked here.\n", ctx, turn)
    return result


def _l3_01_apply(
    state: HauntState, _ctx: Context, result: CommandResult, _turn: Turn
) -> CommandResult:
    state.prompt_turns = PROMPT_MUTATION_TURNS
    return result


def _l3_03_trigger(ctx: Context, turn: Turn) -> bool:
    log_dir = ctx.vfs.resolve("/", "/var/log")
    return "/var/log" in turn.line and log_dir is not None and log_dir.kind == "dir"


def _l3_03_apply(
    _state: HauntState, ctx: Context, result: CommandResult, turn: Turn
) -> CommandResult:
    log_dir = ctx.vfs.resolve("/", "/var/log")
    if log_dir is not None and log_dir.kind == "dir":
        message = (
            f"SESSION ACTIVE: You have been here for {_format_elapsed(turn.elapsed_seconds)}.\n"
        )
        _add_file(log_dir, "session.log", message, ctx, turn)
    return result


def _l3_05_apply(
    _state: HauntState, ctx: Context, result: CommandResult, turn: Turn
) -> CommandResult:
    directory = _cwd_node(ctx)
    if directory is not None:
        message = (
            "The terminal remembers what you typed. It has been waiting for the next command.\n"
        )
        _add_file(directory, "README.last", message, ctx, turn)
    return result


def _always(_ctx: Context, _turn: Turn) -> bool:
    return True


TEMPLATES: tuple[Template, ...] = (
    Template("L1-01", 1, lambda _ctx, turn: _first_word(turn.line) == "ls", _l1_01_apply),
    Template("L1-02", 1, _l1_02_trigger, _l1_02_apply),
    Template("L1-03", 1, _l1_03_trigger, _l1_03_apply),
    Template("L2-01", 2, lambda ctx, _turn: _home_node(ctx) is not None, _l2_01_apply),
    Template("L2-02", 2, lambda _ctx, turn: _first_word(turn.line) == "whoami", _l2_02_apply),
    Template("L2-05", 2, _l2_05_trigger, _l2_05_apply),
    Template("L3-01", 3, _always, _l3_01_apply),
    Template("L3-03", 3, _l3_03_trigger, _l3_03_apply),
    Template("L3-05", 3, _always, _l3_05_apply),
)


# ── Choosing an event ─────────────────────────────────────────────────────────


def maybe_event(state: HauntState, ctx: Context, turn: Turn, rng: random.Random) -> Template | None:
    """At most one event per command (design.md §7.3, rule 7)."""
    if state.level == 0:
        return None
    # Cooldown (R3.10). elapsed_seconds comes from a monotonic clock.
    if (
        state.last_event_at is not None
        and turn.elapsed_seconds - state.last_event_at < COOLDOWN_SECONDS
    ):
        return None

    candidates = [
        template
        for template in TEMPLATES
        if template.level <= state.level
        and template.template_id not in state.fired
        and template.trigger(ctx, turn)
    ]
    if not candidates:
        return None
    if rng.random() >= EVENT_CHANCE[state.level]:
        return None

    template = rng.choice(candidates)
    state.fired.add(template.template_id)
    state.last_event_at = turn.elapsed_seconds
    return template


def prompt_cwd(state: HauntState, normal: str) -> str:
    """The directory part of the prompt, changed by L3-01 for a few prompts."""
    if state.prompt_turns > 0:
        state.prompt_turns -= 1
        return "still_here"
    return normal
