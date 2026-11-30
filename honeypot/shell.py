import copy
import logging
import random
import time
import unicodedata
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import asyncssh

from honeypot import attack, haunt
from honeypot.commands.engine import CommandResult, Context, execute, home_dir
from honeypot.recorder import Recorder
from honeypot.vfs import Node, VirtualFS
from shared.events import EventType

log = logging.getLogger(__name__)
MAX_COMMAND_BYTES = 4096
HOSTNAME = "web-prod-01"


def sanitize_for_terminal(text: str) -> str:
    kept = []

    for ch in text:
        category = unicodedata.category(ch)

        if ch == "\n" or ch == "\t":
            kept.append(ch)
        elif category == "Cc":
            continue
        else:
            kept.append(ch)

    return "".join(kept)


def _is_too_long(command: str) -> bool:
    byte_count = len(command.encode("utf-8", "surrogatepass"))
    return byte_count > MAX_COMMAND_BYTES


def _make_context(process: asyncssh.SSHServerProcess, base_root: Node) -> Context:
    username = process.get_extra_info("username") or "user"
    # Each session gets its own copy of the filesystem (R2.10).
    vfs = VirtualFS(copy.deepcopy(base_root))
    home = home_dir(username)
    node = vfs.resolve("/", home)
    cwd = home if node is not None and node.kind == "dir" else "/"
    return Context(vfs=vfs, cwd=cwd, username=username, hostname=HOSTNAME)


def _display_cwd(cwd: str, home: str) -> str:
    if cwd == home:
        return "~"
    if cwd.startswith(home + "/"):
        return "~" + cwd[len(home) :]
    return cwd


class _SessionRecording:
    """Records one session's shell events; ends the session if recording fails."""

    def __init__(
        self,
        process: asyncssh.SSHServerProcess,
        recorder: Recorder,
        session_id: UUID | None,
    ) -> None:
        self._process = process
        self._recorder = recorder
        self._session_id = session_id
        # The server owns the haunt state, so the final level reaches the session row.
        self.haunt: haunt.HauntState = process.get_extra_info("haunt") or haunt.HauntState()
        self._started = time.monotonic()
        self._command_count = 0
        self._rng = random.Random()  # noqa: S311 (haunt variety, not security)

    def record(self, event_type: EventType, payload: dict[str, Any]) -> bool:
        # Fail closed (R5.11): if the event can't be recorded, end the session.
        if self._session_id is not None and self._recorder.record(
            self._session_id, event_type, payload
        ):
            return True
        self._process.exit(1)
        conn = self._process.get_extra_info("connection")
        if conn is not None:
            conn.close()
        return False

    def elapsed(self) -> float:
        return time.monotonic() - self._started

    def update_haunt(self, line: str) -> bool:
        # Counts this command, then records the new level if it went up (R3).
        self._command_count += 1
        previous = self.haunt.level
        haunt.update(self.haunt, line, self.elapsed(), self._command_count)
        if self.haunt.level > previous:
            return self.record(
                EventType.HAUNT_LEVEL, {"level": self.haunt.level, "previous": previous}
            )
        return True

    def maybe_haunt(self, ctx: Context, line: str, result: CommandResult) -> CommandResult | None:
        # Returns the result the attacker sees, or None if recording failed.
        turn = haunt.Turn(line=line, elapsed_seconds=self.elapsed(), wall_time=datetime.now(UTC))
        template = haunt.maybe_event(self.haunt, ctx, turn, self._rng)
        if template is None:
            return result
        if not self.record(
            EventType.HAUNT_EVENT, {"template_id": template.template_id, "level": template.level}
        ):
            return None
        return template.apply(self.haunt, ctx, result, turn)

    def command(self, line: str) -> bool:
        # Records the command, then a detection for each ATT&CK rule it matches (R5.5).
        if not self.record(EventType.COMMAND, {"line": line}):
            return False
        if self._session_id is None:
            return True
        event_seq = self._recorder.last_seq(self._session_id)
        if event_seq is None:
            return True
        for rule in attack.tag_command(line):
            if not self.record(EventType.DETECTION, attack.detection_payload(rule, event_seq)):
                return False
        return True

    def output(self, result: CommandResult) -> bool:
        # The raw output is the evidence; safe_text makes it safe to store.
        return self.record(
            EventType.OUTPUT,
            {
                "stdout": result.stdout,
                "stderr": result.stderr,
                "exit_status": result.exit_status,
            },
        )


async def run_exec(
    process: asyncssh.SSHServerProcess, ctx: Context, rec: _SessionRecording
) -> None:
    command = process.command
    client_ip = process.get_extra_info("peername")[0]

    if _is_too_long(command):
        byte_count = len(command.encode("utf-8", "surrogatepass"))
        # Record the size only, never the oversized command itself.
        if not rec.record(EventType.LIMIT_REJECTED, {"bytes": byte_count}):
            return
        process.stderr.write("-bash: command too long\n")
        log.warning("BYTE LENGTH TOO LONG client_ip=%s byte_count=%d", client_ip, byte_count)
        process.exit(1)
        return

    if not rec.command(command):
        return
    # Exec runs one command, so it can raise the level but never gets an event.
    if not rec.update_haunt(command):
        return
    result = execute(ctx, command)
    if not rec.output(result):
        return
    process.stdout.write(sanitize_for_terminal(result.stdout))
    process.stderr.write(sanitize_for_terminal(result.stderr))
    process.exit(result.exit_status)


async def run_interactive(
    process: asyncssh.SSHServerProcess, ctx: Context, rec: _SessionRecording
) -> None:
    prompt_char = "#" if ctx.username == "root" else "$"
    home = home_dir(ctx.username)
    client_ip = process.get_extra_info("peername")[0]
    # Reports activity to the server's idle timer (R8.4).
    touch = process.get_extra_info("touch") or (lambda: None)

    show_prompt = True

    while True:
        if show_prompt:
            # Rebuilt every time, because cd changes ctx.cwd.
            cwd_display = haunt.prompt_cwd(rec.haunt, _display_cwd(ctx.cwd, home))
            prompt = f"{ctx.username}@{ctx.hostname}:{cwd_display}{prompt_char} "
            process.stdout.write(prompt)

        try:
            line = await process.stdin.readline()
            touch()
            show_prompt = True

            # End the session at EOF
            if not line:
                process.stdout.write("logout\n")
                break

            cmd = line.strip()

            if not cmd:
                continue

            if _is_too_long(cmd):
                byte_count = len(cmd.encode("utf-8", "surrogatepass"))
                if not rec.record(EventType.LIMIT_REJECTED, {"bytes": byte_count}):
                    return
                process.stdout.write("-bash: command too long\n")
                log.warning(
                    "BYTE LENGTH TOO LONG client_ip=%s byte_count=%d",
                    client_ip,
                    byte_count,
                )
                continue

            if not rec.command(cmd):
                return

            if cmd == "exit":
                process.stdout.write("logout\n")
                break

            if not rec.update_haunt(cmd):
                return
            result = rec.maybe_haunt(ctx, cmd, execute(ctx, cmd))
            if result is None or not rec.output(result):
                return
            process.stdout.write(sanitize_for_terminal(result.stdout))
            # With a terminal, stdout and stderr both go to the same screen.
            process.stdout.write(sanitize_for_terminal(result.stderr))

        except asyncssh.TerminalSizeChanged:
            touch()
            show_prompt = False
            continue

        except asyncssh.BreakReceived:
            touch()
            show_prompt = True
            process.stdout.write("^C\n")
            continue

    process.exit(0)


async def handle_process(
    process: asyncssh.SSHServerProcess, base_root: Node, recorder: Recorder
) -> None:
    # One context per connection: cd carries over between commands, but two
    # attackers never share a filesystem.
    ctx = _make_context(process, base_root)
    rec = _SessionRecording(process, recorder, process.get_extra_info("session_id"))
    if process.command is None:
        await run_interactive(process, ctx, rec)
    else:
        await run_exec(process, ctx, rec)
