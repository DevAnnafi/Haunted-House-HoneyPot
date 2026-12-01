"""Dashboard API pieces that need no database (T6.10): sessions, rate limiting, cursors,
SSE framing, configuration, and the create-user command line."""

import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from hypothesis import given
from hypothesis import strategies as st

from api.auth import LoginRateLimiter, SessionStore, resolve_client_ip
from api.cli import CliError, build_parser, create_user, validate_password, validate_username
from api.config import ConfigError, load_settings, parse_trusted_proxies
from api.pagination import (
    decode_detection_cursor,
    decode_session_cursor,
    encode_detection_cursor,
    encode_session_cursor,
)
from api.preview import bound_payload
from api.security import PasswordVerifier, hash_password, verify_password
from api.stream import StreamEvent, parse_last_event_id, parse_notification


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# --- login sessions ---------------------------------------------------------------------


def test_session_store_expires_after_ttl() -> None:
    clock = FakeClock()
    store = SessionStore(ttl_seconds=60, max_sessions=10, clock=clock)
    token, session = store.create("ada", "admin")
    assert store.get(token) is session
    clock.now += 59
    assert store.get(token) is session
    clock.now += 1
    assert store.get(token) is None
    assert len(store) == 0


def test_session_store_keeps_only_a_digest_of_the_token() -> None:
    store = SessionStore(ttl_seconds=60, max_sessions=10)
    token, session = store.create("ada", "admin")
    assert token not in session.key
    assert len(session.key) == 64
    assert store.get(token + "x") is None
    assert store.get(None) is None
    assert store.get("") is None


def test_session_store_bounded_drops_oldest() -> None:
    store = SessionStore(ttl_seconds=60, max_sessions=2)
    t1, _ = store.create("a", "judge")
    t2, _ = store.create("b", "judge")
    t3, _ = store.create("c", "judge")
    assert len(store) == 2
    assert store.get(t1) is None
    assert store.get(t2) is not None
    assert store.get(t3) is not None


def test_session_store_delete_ends_session() -> None:
    store = SessionStore(ttl_seconds=60, max_sessions=10)
    token, session = store.create("ada", "admin")
    assert store.is_active(session)
    store.delete(session)
    assert store.get(token) is None
    assert not store.is_active(session)


def test_session_tokens_and_csrf_tokens_are_unique_and_long() -> None:
    store = SessionStore(ttl_seconds=60, max_sessions=100)
    pairs = [store.create("u", "judge") for _ in range(20)]
    assert len({t for t, _ in pairs}) == 20
    assert len({s.csrf_token for _, s in pairs}) == 20
    assert all(len(t) >= 43 and len(s.csrf_token) >= 43 for t, s in pairs)
    assert all(t != s.csrf_token for t, s in pairs)


# --- login rate limiting ----------------------------------------------------------------


def _limiter(clock: FakeClock, max_keys: int = 10_000) -> LoginRateLimiter:
    return LoginRateLimiter(
        window_seconds=100, max_per_ip=4, max_per_user=2, max_keys=max_keys, clock=clock
    )


def test_limiter_blocks_a_username_after_its_limit_and_reports_wait() -> None:
    clock = FakeClock()
    limiter = _limiter(clock)
    assert limiter.retry_after("1.1.1.1", "ada") == 0
    limiter.record_failure("1.1.1.1", "ada")
    assert limiter.retry_after("1.1.1.1", "ada") == 0
    clock.now += 10
    limiter.record_failure("2.2.2.2", "ada")  # a different IP, same account
    assert limiter.retry_after("3.3.3.3", "ada") == 90  # first failure leaves at t+100
    assert limiter.retry_after("3.3.3.3", "someone-else") == 0


def test_limiter_blocks_an_ip_across_usernames() -> None:
    clock = FakeClock()
    limiter = _limiter(clock)
    for name in ("a", "b", "c", "d"):
        limiter.record_failure("9.9.9.9", name)
    assert limiter.retry_after("9.9.9.9", "fresh-name") == 100
    assert limiter.retry_after("8.8.8.8", "fresh-name") == 0


def test_limiter_window_expires() -> None:
    clock = FakeClock()
    limiter = _limiter(clock)
    limiter.record_failure("1.1.1.1", "ada")
    limiter.record_failure("1.1.1.1", "ada")
    assert limiter.retry_after("1.1.1.1", "ada") > 0
    clock.now += 100
    assert limiter.retry_after("1.1.1.1", "ada") == 0


def test_limiter_success_clears_the_username_counter() -> None:
    clock = FakeClock()
    limiter = _limiter(clock)
    limiter.record_failure("1.1.1.1", "ada")
    limiter.record_failure("1.1.1.1", "ada")
    limiter.record_success("ada")
    assert limiter.retry_after("2.2.2.2", "ada") == 0


def test_limiter_reads_never_create_entries_and_writes_are_capped() -> None:
    clock = FakeClock()
    limiter = _limiter(clock, max_keys=50)
    for i in range(500):
        assert limiter.retry_after("1.1.1.1", f"probe-{i}") == 0
    assert len(limiter._failures) == 0
    for i in range(500):
        limiter.record_failure(f"10.0.{i // 250}.{i % 250}", f"user-{i}")
    assert len(limiter._failures) <= 50


# --- password hashing -------------------------------------------------------------------


def test_hash_is_argon2id_and_verifies_only_the_right_password() -> None:
    stored = hash_password("correct horse battery staple")
    assert stored.startswith("$argon2id$")
    assert "correct horse" not in stored
    assert verify_password(stored, "correct horse battery staple")
    assert not verify_password(stored, "wrong")
    assert not verify_password("not-a-hash", "anything")
    assert not verify_password("", "anything")


async def test_verifier_unknown_user_is_false_and_does_the_same_work() -> None:
    verifier = PasswordVerifier(concurrency=1)
    stored = hash_password("a-long-enough-password")
    assert await verifier.verify(stored, "a-long-enough-password") is True
    assert await verifier.verify(stored, "nope") is False
    assert await verifier.verify(None, "a-long-enough-password") is False
    assert await verifier.verify(None, "unknown-user-timing-pad") is False


# --- pagination cursors -----------------------------------------------------------------


@given(
    st.datetimes(
        min_value=datetime(2000, 1, 1), max_value=datetime(2100, 1, 1), timezones=st.just(UTC)
    ),
    st.uuids(),
)
def test_session_cursor_round_trips(started_at: datetime, session_id: UUID) -> None:
    assert decode_session_cursor(encode_session_cursor(started_at, session_id)) == (
        started_at,
        session_id,
    )


@given(st.integers(min_value=0, max_value=10**18 - 1))
def test_detection_cursor_round_trips(detection_id: int) -> None:
    assert decode_detection_cursor(encode_detection_cursor(detection_id)) == detection_id


@given(st.text(max_size=300))
def test_garbage_cursors_are_422_never_other_errors(text: str) -> None:
    for decode in (decode_session_cursor, decode_detection_cursor):
        try:
            decode(text)
        except HTTPException as exc:
            assert exc.status_code == 422


def test_cursor_without_timezone_is_rejected() -> None:
    naive = encode_session_cursor(datetime(2026, 1, 1), uuid4())  # no tzinfo
    with pytest.raises(HTTPException) as info:
        decode_session_cursor(naive)
    assert info.value.status_code == 422


# --- SSE framing and parsing ------------------------------------------------------------


@given(st.text(max_size=200), st.sampled_from(["command", "output", "auth_attempt"]))
def test_r6_9_sse_message_framing_survives_hostile_text(text: str, event_type: str) -> None:
    """Whatever the attacker typed, a message is exactly: id line, one data line, blank line."""
    event = StreamEvent(
        session_id=uuid4(),
        seq=7,
        occurred_at=datetime.now(UTC),
        event_type=event_type,
        payload={"line": text},
    )
    message = event.to_sse()
    lines = message.split("\n")
    assert len(lines) == 4  # "id: 7", "data: ...", "", and the empty tail after the last \n
    assert lines[0] == "id: 7"
    assert lines[1].startswith("data: ")
    assert lines[2] == "" and lines[3] == ""
    assert "\r" not in message and "\u2028" not in message and "\u2029" not in message
    assert json.loads(lines[1][len("data: ") :])["payload"] == {"line": text}


@given(st.text(max_size=100))
def test_parse_last_event_id_accepts_only_plain_numbers(value: str) -> None:
    parsed = parse_last_event_id(value)
    if parsed is not None:
        assert value.isascii() and value.isdigit()
        assert 0 <= parsed <= 2**31 - 1


def test_parse_last_event_id_cases() -> None:
    assert parse_last_event_id(None) is None
    assert parse_last_event_id("0") == 0
    assert parse_last_event_id("41") == 41
    assert parse_last_event_id("2147483647") == 2**31 - 1
    assert parse_last_event_id("2147483648") is None
    assert parse_last_event_id("-1") is None
    assert parse_last_event_id("4 1") is None
    assert parse_last_event_id("٣") is None  # a non-ASCII digit


def test_parse_notification_accepts_exactly_what_the_writer_sends() -> None:
    sid = uuid4()
    assert parse_notification(json.dumps({"session_id": str(sid), "seq": 5})) == (sid, 5)
    for bad in (
        "",
        "not json",
        "[]",
        "null",
        json.dumps({"session_id": str(sid)}),
        json.dumps({"seq": 1}),
        json.dumps({"session_id": "nope", "seq": 1}),
        json.dumps({"session_id": str(sid), "seq": -1}),
        json.dumps({"session_id": str(sid), "seq": True}),
        json.dumps({"session_id": str(sid), "seq": "5"}),
        json.dumps({"session_id": str(sid), "seq": 2**31}),
    ):
        assert parse_notification(bad) is None


@given(st.text(max_size=200))
def test_parse_notification_never_raises(raw: str) -> None:
    parse_notification(raw)


# --- configuration ----------------------------------------------------------------------


def test_settings_require_both_database_urls() -> None:
    with pytest.raises(ConfigError, match="DASHBOARD_ADMIN_DATABASE_URL"):
        load_settings({"DASHBOARD_JUDGE_DATABASE_URL": "postgresql://j"})
    with pytest.raises(ConfigError, match="DASHBOARD_JUDGE_DATABASE_URL"):
        load_settings({"DASHBOARD_ADMIN_DATABASE_URL": "postgresql://a"})


def test_settings_defaults_and_lifetime_override() -> None:
    env = {"DASHBOARD_ADMIN_DATABASE_URL": "postgresql://a", "DASHBOARD_JUDGE_DATABASE_URL": "x"}
    assert load_settings(env).honeypot_session_lifetime == 1800
    assert (
        load_settings(
            {**env, "DASHBOARD_HONEYPOT_SESSION_LIFETIME": "900"}
        ).honeypot_session_lifetime
        == 900
    )
    for bad in ("0", "-5", "abc", "99999999999"):
        with pytest.raises(ConfigError):
            load_settings({**env, "DASHBOARD_HONEYPOT_SESSION_LIFETIME": bad})


# --- create-user command line -----------------------------------------------------------


def test_cli_has_no_password_option() -> None:
    parser = build_parser()
    for flag in ("--password", "--pass", "--pw"):
        with pytest.raises(SystemExit) as info:
            parser.parse_args(["create-user", "--username", "ada", "--role", "admin", flag, "x"])
        assert info.value.code == 2


def test_cli_rejects_unknown_roles() -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["create-user", "--username", "ada", "--role", "root"])


def test_cli_validation() -> None:
    assert validate_username("ada.lovelace-1_x") == "ada.lovelace-1_x"
    for bad_name in ("", "a b", "a;b", "x" * 65, "ädä", "a\nb"):
        with pytest.raises(CliError):
            validate_username(bad_name)
    assert validate_password("x" * 12)
    for bad_pw in ("", "short", "x" * 257):
        with pytest.raises(CliError):
            validate_password(bad_pw)


def test_cli_requires_bootstrap_url_before_prompting() -> None:
    def prompt(_: str) -> str:
        raise AssertionError("must not prompt when the database URL is missing")

    with pytest.raises(CliError, match="DASHBOARD_BOOTSTRAP_DATABASE_URL"):
        create_user("ada", "admin", prompt=prompt, env={})


def test_cli_mismatched_passwords_do_not_touch_the_database() -> None:
    answers = iter(["first-password-ok", "second-password-ok"])
    with pytest.raises(CliError, match="do not match"):
        create_user(
            "ada",
            "admin",
            prompt=lambda _: next(answers),
            env={"DASHBOARD_BOOTSTRAP_DATABASE_URL": "postgresql://unreachable.invalid/db"},
        )


# --- client address and trusted proxies -------------------------------------------------

PROXIES = parse_trusted_proxies("10.0.0.5, 172.16.0.0/12, fd00::/8")


def test_trusted_proxies_parse_and_reject_garbage() -> None:
    assert parse_trusted_proxies("") == ()
    assert parse_trusted_proxies(" , ") == ()
    assert len(PROXIES) == 3
    for bad in ("nope", "10.0.0.5/99", "10.0.0.5;10.0.0.6", "10.0.0.5 10.0.0.6"):
        with pytest.raises(ConfigError, match="DASHBOARD_TRUSTED_PROXIES"):
            parse_trusted_proxies(bad)


def test_settings_default_trusts_no_proxy() -> None:
    env = {"DASHBOARD_ADMIN_DATABASE_URL": "postgresql://a", "DASHBOARD_JUDGE_DATABASE_URL": "x"}
    assert load_settings(env).trusted_proxies == ()
    loaded = load_settings({**env, "DASHBOARD_TRUSTED_PROXIES": "10.0.0.5"})
    assert [str(n) for n in loaded.trusted_proxies] == ["10.0.0.5/32"]


def test_forwarded_for_is_ignored_when_no_proxy_is_configured() -> None:
    assert resolve_client_ip("203.0.113.9", "1.2.3.4", ()) == "203.0.113.9"
    assert resolve_client_ip("10.0.0.5", "1.2.3.4", ()) == "10.0.0.5"


def test_forwarded_for_from_an_untrusted_peer_is_ignored() -> None:
    # A spoofed header from a direct client must not change the address that is counted.
    assert resolve_client_ip("203.0.113.9", "10.0.0.5", PROXIES) == "203.0.113.9"
    assert resolve_client_ip("203.0.113.9", "1.2.3.4, 10.0.0.5", PROXIES) == "203.0.113.9"
    assert resolve_client_ip("2001:db8::1", "1.2.3.4", PROXIES) == "2001:db8::1"


def test_forwarded_for_from_a_trusted_peer_gives_the_client() -> None:
    assert resolve_client_ip("10.0.0.5", "198.51.100.7", PROXIES) == "198.51.100.7"
    assert resolve_client_ip("172.20.1.1", " 198.51.100.7 ", PROXIES) == "198.51.100.7"
    assert resolve_client_ip("fd00::2", "2001:db8::77", PROXIES) == "2001:db8::77"
    assert resolve_client_ip("::ffff:10.0.0.5", "198.51.100.7", PROXIES) == "198.51.100.7"


def test_forwarded_for_walks_from_the_right_past_trusted_hops() -> None:
    # The client forged the leftmost entries; only what trusted proxies appended counts.
    forged = "6.6.6.6, 7.7.7.7, 198.51.100.7, 172.16.0.9"
    assert resolve_client_ip("10.0.0.5", forged, PROXIES) == "198.51.100.7"
    assert resolve_client_ip("10.0.0.5", "198.51.100.7, 7.7.7.7", PROXIES) == "7.7.7.7"


def test_forwarded_for_falls_back_to_the_peer_when_unusable() -> None:
    for header in (None, "", "garbage", "198.51.100.7, garbage", "10.0.0.5, 172.16.0.9", ",,"):
        assert resolve_client_ip("10.0.0.5", header, PROXIES) == "10.0.0.5"


def test_no_peer_is_unknown() -> None:
    assert resolve_client_ip(None, "1.2.3.4", PROXIES) == "unknown"


@given(st.text(max_size=120), st.ip_addresses(v=4))
def test_untrusted_peer_always_wins_over_any_header(header: str, peer) -> None:
    if any(peer in net for net in PROXIES):
        return
    assert resolve_client_ip(str(peer), header, PROXIES) == str(peer)


@given(st.text(max_size=120))
def test_resolve_client_ip_never_raises(header: str) -> None:
    resolve_client_ip("10.0.0.5", header, PROXIES)


# --- bounded previews (R6.14) -----------------------------------------------------------


@given(
    st.dictionaries(
        st.text(max_size=8), st.one_of(st.text(max_size=5000), st.integers()), max_size=6
    ),
    st.integers(min_value=1, max_value=3000),
)
def test_r6_14_bound_payload_cuts_only_long_strings(payload: dict[str, object], limit: int) -> None:
    before = dict(payload)
    bounded, cut = bound_payload(payload, limit)
    assert payload == before  # the input is not modified
    assert list(bounded) == list(payload)
    assert cut == sorted(k for k, v in payload.items() if isinstance(v, str) and len(v) > limit)
    for key, value in payload.items():
        if key in cut:
            assert bounded[key] == value[:limit]  # type: ignore[index]
        else:
            assert bounded[key] == value


def test_r6_14_default_preview_is_2000_characters() -> None:
    bounded, cut = bound_payload({"stdout": "x" * 2001, "stderr": "y" * 2000, "exit_status": 0})
    assert bounded["stdout"] == "x" * 2000
    assert bounded["stderr"] == "y" * 2000
    assert cut == ["stdout"]


def test_r6_14_stream_message_carries_a_preview_and_names_the_cut_fields() -> None:
    event = StreamEvent(
        session_id=uuid4(),
        seq=3,
        occurred_at=datetime(2026, 1, 1, tzinfo=UTC),
        event_type="output",
        payload={"stdout": "a" * 5000, "exit_status": 0},
    )
    message = json.loads(event.to_sse().split("data: ", 1)[1])
    assert message["payload"] == {"stdout": "a" * 2000, "exit_status": 0}
    assert message["truncated_fields"] == ["stdout"]
    assert event.payload["stdout"] == "a" * 5000  # the event itself is untouched
