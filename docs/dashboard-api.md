# Dashboard API

FastAPI service in `api/` (ADR-0005, design.md 3.12). It reads what the honeypot recorded in
PostgreSQL and streams new events to the browser. It never talks to the honeypot.

## Configuration

All settings come from environment variables. The URLs hold database passwords, so keep them
in `.env` (gitignored) or the container environment, never in code.

| Variable | Required | Meaning |
|---|---|---|
| `DASHBOARD_ADMIN_DATABASE_URL` | yes | Login URL for the `dashboard_admin` role |
| `DASHBOARD_JUDGE_DATABASE_URL` | yes | Login URL for the `dashboard_judge` role |
| `DASHBOARD_HONEYPOT_SESSION_LIFETIME` | no | Seconds, default 1800. Keep equal to the honeypot's `HONEYPOT_SESSION_LIFETIME`. A session with no `ended_at` older than this is shown as ended |
| `DASHBOARD_TRUSTED_PROXIES` | no | Comma-separated IPs or CIDRs, default empty. See "Client address" below |
| `DASHBOARD_BOOTSTRAP_DATABASE_URL` | `create-user` only | Superuser URL. Set it only in the administrator's own shell while running `create-user`. Never put it in `.env`, `docker-compose.yml` or the container environment |

Each request runs on the pool of the logged-in user's role, so PostgreSQL enforces the judge's
read-only access as well as the API does.

## Deployment constraints

**Run exactly one API process.** Login sessions and the login rate-limit counters are kept in
that process's memory. With two workers or two containers, a login on one is unknown to the
other (users are logged out at random), and each process counts failures separately, which
multiplies the real limit. Do not start uvicorn with `--workers` above 1. A restart logs
everyone out and clears the counters.

**The bootstrap URL stays out of the container.** `DASHBOARD_BOOTSTRAP_DATABASE_URL` holds a
superuser login. The running service never reads it. Set it only in your own shell for the
`create-user` run (for example `$env:DASHBOARD_BOOTSTRAP_DATABASE_URL = ...`), reach the
database from your machine, and clear it afterwards. If it is in the container, a bug in the
API could expose a superuser.

### Client address

Login rate limiting counts failures per client address. By default that is the TCP peer, and
`X-Forwarded-For` is ignored, because any client can write that header. If the API sits behind
a reverse proxy, every request would otherwise appear to come from the proxy, so list it:

```
DASHBOARD_TRUSTED_PROXIES=10.0.0.5,172.18.0.0/16
```

Only when the peer is in that list is the header read. It is read from the right, skipping
trusted proxies, and the first other address is the client. Entries further left are what the
client claimed and are never used. An unparsable header falls back to the peer address. Make
sure the proxy appends to (or replaces) `X-Forwarded-For` and is the only way to reach the API.

## Run

In production the API runs in a container behind Caddy (`Dockerfile.api`, `docker-compose.yml`,
`docs/deployment.md` steps 14 to 19). The commands below are for local development.

```powershell
python -m api serve --host 127.0.0.1 --port 8000
```

The cookie is `Secure`. Browsers accept it on `http://localhost`, but not on other plain-http
hosts. Put the API behind HTTPS or reach it over `localhost`.

## Create a dashboard user

```powershell
$env:DASHBOARD_BOOTSTRAP_DATABASE_URL = "postgresql://<superuser>@<host>:5432/honeypot"
python -m api create-user --username ada --role admin
```

The command prompts for the password twice, without echo. There is no password option, so it
cannot land in shell history or the process list. Passwords must be 12 to 256 characters. It
refuses to overwrite an existing user. It needs a superuser URL because no dashboard role may
insert into `dashboard_users` and `schema_owner` cannot log in (ADR-0004); the insert runs as
`schema_owner` through `SET LOCAL ROLE`, the same way the migration does.

## Endpoints

All paths are under `/api`. Every response is `Cache-Control: no-store`.

| Method | Path | Who | Notes |
|---|---|---|---|
| POST | `/login` | public | JSON `{username, password}`. Sets the `hp_session` cookie (`HttpOnly`, `Secure`, `SameSite=Strict`, path `/api`, 8 hours). Returns `{username, role, csrf_token}`. 429 with `Retry-After` after 5 failures for a username or 10 for an address in 15 minutes |
| POST | `/logout` | any | Needs `X-CSRF-Token`. 204 |
| GET | `/me` | any | Same body as login, for recovering the CSRF token |
| GET | `/sessions` | admin, judge | `?limit=1..100` (default 50), `?cursor=` from `next_cursor`. Newest first. Each item has `final_haunt_level` (set when the session closes), `detection_count`, `command_count` (command events) and `current_haunt_level` (highest level in the session's `haunt_level` events, 0 if none), so active sessions are live |
| GET | `/sessions/{id}` | admin, judge | One session |
| GET | `/sessions/{id}/events` | admin, judge | 100 per page by `seq`. `?after_seq=` from `next_after_seq` |
| GET | `/detections` | admin, judge | Newest first, with the triggering command (cut to 512 characters). Same paging as sessions |
| GET | `/stream` | admin, judge | Server-Sent Events. See below |
| DELETE | `/sessions/{id}` | admin | Needs `X-CSRF-Token`. 204. 409 for an active session |

Unauthenticated requests get 401, a judge on an admin endpoint gets 403, and a wrong or missing
CSRF token gets 403.

### Live stream

Each message has `id: <seq>` and a JSON `data:` line with `session_id`, `seq`, `occurred_at`,
`event_type` and `payload`. `seq` counts per session, so:

- `GET /api/stream?session_id=<uuid>` can resume. After a drop, the browser reconnects to the
  same URL with `Last-Event-ID`, and the server replays everything after that `seq`, then goes
  live without gaps or repeats.
- `GET /api/stream` carries all sessions but cannot resume, because one `seq` does not say which
  session it belongs to. After a reconnect, reload `/api/sessions`. Use `session_id` and `seq`
  to drop repeats.

A user may hold 5 streams open. The server ends a stream when the user logs out or the login
expires.

## Attacker text

Usernames, SSH client strings, commands and event payloads are attacker-controlled. The API
returns them only as JSON strings, which escape control characters, and never builds HTML.
Terminal escape handling for display (R6.10) belongs to the frontend (T6.7, T6.11).

## Tests

```powershell
pytest tests/test_api_units.py              # no database
$env:DATABASE_URL = "postgresql://postgres:<pw>@127.0.0.1:5432/postgres"
pytest tests/test_api.py                    # needs psql on PATH
```

`DATABASE_URL` must point at a disposable PostgreSQL server as a superuser, the same rule as
`tests/test_writer.py`: the tests create a scratch database and the four roles, and drop them
afterwards. They fail rather than touch roles that already exist. The server should use the UTC
time zone (as the Postgres Docker image does) or `tests/test_writer.py` fails on its timestamp
checks. The API tests set their own session time zone.
