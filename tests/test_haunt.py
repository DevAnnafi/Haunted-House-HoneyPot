"""Tests for score_command and update in honeypot/haunt.py (R3.4, R3.5).

Scores follow design.md section 7.2: sensitive files +3, user or process enumeration +1,
credential search +2, privilege escalation +3, download or execute +2. A category counts
once per command, and the categories add up.
"""

from itertools import combinations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from honeypot.haunt import HauntState, score_command, update

SENSITIVE = 3
ENUMERATION = 1
CREDENTIAL_SEARCH = 2
PRIVESC = 3
DOWNLOAD = 2

# One command per category that triggers that category and no other.
CATEGORY_COMMANDS = {
    "sensitive": ("cat /etc/shadow", SENSITIVE),
    "enumeration": ("ps aux", ENUMERATION),
    "credential_search": ("grep -r secret /var/log", CREDENTIAL_SEARCH),
    "privesc": ("sudo -l", PRIVESC),
    "download": ("wget http://example.com/a.txt", DOWNLOAD),
}


# ---------------------------------------------------------------------------
# Each category
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("line", ["", "ls -la", "pwd", "cd /tmp", "echo hello", "whoami"])
def test_r3_4_ordinary_commands_score_zero(line):
    assert score_command(line) == 0


@pytest.mark.parametrize(
    "line",
    [
        "cat /etc/shadow",
        "cat ~/.ssh/id_rsa",
        "cat id_ed25519",
        "ls ~/.ssh/",
        "cat .env",
        "cat backup_db.sql",
    ],
)
def test_r3_4_sensitive_file_scores_3(line):
    assert score_command(line) == SENSITIVE


@pytest.mark.parametrize(
    "line",
    [
        "cat /etc/passwd",
        "cat /etc/group",
        "ps aux",
        "who",
        "w",
        "last",
        "netstat -an",
        "ss -tlnp",
        "ifconfig",
    ],
)
def test_r3_4_user_or_process_enumeration_scores_1(line):
    assert score_command(line) == ENUMERATION


@pytest.mark.parametrize(
    "line",
    [
        "grep -r secret /var/log",
        "grep -ri pass .",
        "grep key notes.txt",
        "find / -name *.pem",
        "find / -name *.key",
    ],
)
def test_r3_4_credential_search_scores_2(line):
    assert score_command(line) == CREDENTIAL_SEARCH


@pytest.mark.parametrize(
    "line",
    [
        "grep foo notes.txt",
        "find / -name notes",
        "cat secret",
        "echo password",
        "ls *.pem",
    ],
)
def test_r3_4_credential_search_needs_both_the_tool_and_the_target(line):
    assert score_command(line) == 0


@pytest.mark.parametrize("line", ["sudo -l", "sudo cat notes", "su root", "su -"])
def test_r3_4_privilege_escalation_scores_3(line):
    assert score_command(line) == PRIVESC


@pytest.mark.parametrize(
    "line",
    [
        "wget http://example.com/a.txt",
        "curl http://example.com/a.txt",
        "tftp 10.0.0.1",
        "ftp example.com",
        "chmod +x run",
        "bash ./run",
    ],
)
def test_r3_4_download_or_execute_scores_2(line):
    assert score_command(line) == DOWNLOAD


def test_r3_4_chmod_without_execute_bit_scores_0():
    assert score_command("chmod 644 notes") == 0


# ---------------------------------------------------------------------------
# Categories add up
# ---------------------------------------------------------------------------


def test_r3_4_two_categories_add():
    assert score_command("sudo cat /etc/shadow") == SENSITIVE + PRIVESC


def test_r3_4_all_five_categories_add():
    line = "sudo cat /etc/shadow /etc/passwd; grep pass notes; wget http://example.com/a.txt"
    assert score_command(line) == SENSITIVE + ENUMERATION + CREDENTIAL_SEARCH + PRIVESC + DOWNLOAD
    assert score_command(line) == 11


def _subsets():
    names = list(CATEGORY_COMMANDS)
    for size in range(1, len(names) + 1):
        yield from combinations(names, size)


@pytest.mark.parametrize("names", list(_subsets()), ids=lambda names: "+".join(names))
def test_r3_4_any_combination_of_categories_scores_the_sum(names):
    line = " ; ".join(CATEGORY_COMMANDS[name][0] for name in names)
    assert score_command(line) == sum(CATEGORY_COMMANDS[name][1] for name in names)


# ---------------------------------------------------------------------------
# Each category counts once per command
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("cat /etc/shadow /home/u/.ssh/id_rsa .env backup_db", SENSITIVE),
        ("cat /etc/passwd /etc/group; ps; who; w; last", ENUMERATION),
        ("grep pass secret key notes; find / -name x.pem -name y.key", CREDENTIAL_SEARCH),
        ("sudo su; sudo -l; su -", PRIVESC),
        ("wget http://a; curl http://b; ./c; chmod +x d", DOWNLOAD),
    ],
)
def test_r3_4_a_category_counts_once_per_command(line, expected):
    assert score_command(line) == expected


def test_r3_4_the_same_trigger_repeated_counts_once():
    assert score_command("sudo; sudo; sudo; sudo") == PRIVESC


# ---------------------------------------------------------------------------
# Case-insensitivity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(CATEGORY_COMMANDS))
def test_r3_4_scoring_ignores_case(name):
    line, expected = CATEGORY_COMMANDS[name]
    assert score_command(line.upper()) == expected
    assert score_command(line.swapcase()) == expected
    assert score_command(line.title()) == expected


def test_r3_4_chmod_plus_x_ignores_case():
    assert score_command("CHMOD +X run") == DOWNLOAD


# ---------------------------------------------------------------------------
# Whole words, not substrings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("line", ["echo https", "cat https.txt", "echo https://example.com"])
def test_r3_4_https_does_not_match_ps(line):
    assert score_command(line) == 0


def test_r3_4_ps_alone_still_matches():
    assert score_command("ps") == ENUMERATION


# ---------------------------------------------------------------------------
# R3.5: the level never decreases and never leaves 0..3
# ---------------------------------------------------------------------------

INTERESTING_LINES = [line for line, _score in CATEGORY_COMMANDS.values()]

# Independent draws, so elapsed time and command count may go down between updates. That is
# harsher than a real session, where both only grow, and the level must still hold.
updates = st.lists(
    st.tuples(
        st.one_of(st.text(max_size=200), st.sampled_from(INTERESTING_LINES)),
        st.floats(min_value=0, max_value=10_000, allow_nan=False, allow_infinity=False),
        st.integers(min_value=0, max_value=200),
    ),
    max_size=60,
)


@given(updates)
def test_r3_5_level_never_decreases_and_stays_between_0_and_3(sequence):
    state = HauntState()
    previous = state.level
    assert previous == 0
    for line, elapsed, count in sequence:
        update(state, line, elapsed, count)
        assert 0 <= state.level <= 3
        assert state.level >= previous
        previous = state.level
