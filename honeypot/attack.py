import re
from collections.abc import Callable
from dataclasses import dataclass

# MITRE ATT&CK rules from design.md §3.10. Deterministic string checks only:
# a command that matches no rule gets no technique (R5.7).

_SPLIT = re.compile(r"[\s;|&<>()`$]+")
# The target of each > or >> in the line: "echo x >> ~/.ssh/authorized_keys"
_REDIRECT_TARGET = re.compile(r">>?\s*([^\s;|&<>]+)")

BRUTE_FORCE_FAILURES = 3


@dataclass(frozen=True)
class Command:
    """One command line, split once for all the rules."""

    line: str
    lowered: str
    words: list[str]
    redirect_targets: list[str]

    @classmethod
    def parse(cls, line: str) -> "Command":
        lowered = line.lower()
        return cls(
            line=line,
            lowered=lowered,
            words=[word for word in _SPLIT.split(lowered) if word],
            redirect_targets=_REDIRECT_TARGET.findall(lowered),
        )

    def has_word(self, *names: str) -> bool:
        return any(word in names for word in self.words)

    def mentions(self, *markers: str) -> bool:
        return any(marker in word for word in self.words for marker in markers)

    def writes_to(self, *markers: str) -> bool:
        return any(marker in target for target in self.redirect_targets for marker in markers)


@dataclass(frozen=True)
class Rule:
    rule_id: str
    technique_id: str
    technique_name: str
    matches: Callable[[Command], bool]


def _net_config(cmd: Command) -> bool:
    # "ip a", "ip addr", "ip address"
    if cmd.has_word("ifconfig"):
        return True
    words = cmd.words
    return any(
        word == "ip" and i + 1 < len(words) and words[i + 1] in ("a", "addr", "address")
        for i, word in enumerate(words)
    )


def _clears_logs(cmd: Command) -> bool:
    deletes = cmd.has_word("rm", "truncate", "shred") and cmd.mentions("/var/log/")
    return deletes or cmd.writes_to("/var/log/")


def _clears_history(cmd: Command) -> bool:
    return (
        "history -c" in cmd.lowered
        or "unset histfile" in cmd.lowered
        or "histfile=/dev/null" in cmd.lowered
    )


COMMAND_RULES: tuple[Rule, ...] = (
    Rule(
        "DISC-SYS",
        "T1082",
        "System Information Discovery",
        lambda c: c.has_word("uname", "hostname") or c.mentions("/etc/os-release"),
    ),
    Rule(
        "DISC-USER",
        "T1033",
        "System Owner/User Discovery",
        lambda c: c.has_word("whoami", "id"),
    ),
    Rule(
        "DISC-ACCT",
        "T1087.001",
        "Account Discovery: Local Account",
        lambda c: c.mentions("/etc/passwd") or (c.has_word("getent") and c.has_word("passwd")),
    ),
    Rule("DISC-PROC", "T1057", "Process Discovery", lambda c: c.has_word("ps")),
    Rule(
        "DISC-FILE",
        "T1083",
        "File and Directory Discovery",
        lambda c: c.has_word("ls", "find"),
    ),
    Rule("DISC-NET-CFG", "T1016", "System Network Configuration Discovery", _net_config),
    Rule(
        "DISC-NET-CONN",
        "T1049",
        "System Network Connections Discovery",
        lambda c: c.has_word("netstat", "ss"),
    ),
    Rule(
        "CRED-DUMP",
        "T1003.008",
        "OS Credential Dumping: /etc/passwd and /etc/shadow",
        lambda c: c.mentions("/etc/shadow"),
    ),
    Rule(
        "CRED-FILE",
        "T1552.003",
        "Unsecured Credentials: Bash History",
        lambda c: c.mentions(".bash_history"),
    ),
    Rule(
        "CRED-FILE",
        "T1552.004",
        "Unsecured Credentials: Private Keys",
        lambda c: c.mentions("id_rsa", "id_ed25519", "id_ecdsa", ".pem"),
    ),
    Rule(
        "TOOL-XFER",
        "T1105",
        "Ingress Tool Transfer",
        lambda c: c.has_word("wget", "curl", "tftp"),
    ),
    Rule(
        "PERSIST-CRON",
        "T1053.003",
        "Scheduled Task/Job: Cron",
        lambda c: c.has_word("crontab") or c.writes_to("/etc/cron"),
    ),
    Rule(
        "PERSIST-KEYS",
        "T1098.004",
        "Account Manipulation: SSH Authorized Keys",
        lambda c: c.writes_to("authorized_keys"),
    ),
    Rule(
        "PRIV-SUDO",
        "T1548.003",
        "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        lambda c: c.has_word("sudo", "su"),
    ),
    Rule("DEFENSE-HIST", "T1070.003", "Indicator Removal: Clear Command History", _clears_history),
    Rule(
        "DEFENSE-LOGS",
        "T1070.002",
        "Indicator Removal: Clear Linux or Mac System Logs",
        _clears_logs,
    ),
)

# Authentication rules, decided in the SSH server rather than from a command line.
AUTH_BRUTE = Rule("AUTH-BRUTE", "T1110.001", "Brute Force: Password Guessing", lambda _c: False)
AUTH_VALID = Rule("AUTH-VALID", "T1078.003", "Valid Accounts: Local Accounts", lambda _c: False)


def tag_command(line: str) -> list[Rule]:
    """Every rule the command line matches, in table order. Empty means untagged (R5.7)."""
    cmd = Command.parse(line)
    return [rule for rule in COMMAND_RULES if rule.matches(cmd)]


def detection_payload(rule: Rule, event_seq: int) -> dict[str, str | int]:
    # R5.6: rule, technique, and the event that triggered it. The recorder adds
    # the timestamp and session ID.
    return {
        "rule_id": rule.rule_id,
        "technique_id": rule.technique_id,
        "technique_name": rule.technique_name,
        "event_seq": event_seq,
    }
