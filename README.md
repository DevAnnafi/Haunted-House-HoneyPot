# Haunted House Honeypot

**An SSH honeypot that gets haunted the longer an attacker stays.**

It looks like an ordinary Ubuntu web server. Bots and attackers log in with weak passwords, look around, and try to steal credentials. Every keystroke is recorded and tagged with the MITRE ATT&CK technique it represents. And the more suspicious they get, the stranger the machine becomes: files appear that weren't there a moment ago, the logs contain entries from the future, and eventually the terminal starts talking back.

Built for **Kiroween 2026**. Live at **https://kiroween.annafiislam.com** (login required; judges' credentials are in the Devpost submission).

## What it does

**A believable fake server.** A real SSH server (AsyncSSH) with an emulated bash shell, an in-memory Linux filesystem (Ubuntu 24.04, host `web-prod-01`), and commands that behave like the real ones: `ls -la`, `cat`, `cd`, `id`, `uname -a`, pipes, and bash's own error messages. Nothing an attacker types ever reaches a real shell.

**It records everything.** Every connection, login attempt, command and output is stored in PostgreSQL, in order, with millisecond timestamps. Passwords are never stored: only an HMAC fingerprint, so repeated passwords can be counted without keeping them. If an event can't be recorded, the session is ended: an attacker should never be able to act unrecorded.

**It maps behavior to MITRE ATT&CK.** Deterministic rules tag commands as they happen: `cat /etc/shadow` is T1003.008 (credential dumping), `wget` is T1105 (ingress tool transfer), writing to `authorized_keys` is T1098.004 (persistence), `history -c` is T1070.003 (indicator removal), and 13 more.

**It gets haunted.** Each session has a haunt level from 0 to 3, raised by time, by command count, and by how suspicious the commands are. Reading `/etc/shadow` or trying `sudo` pushes it up fast. The level never goes down. As it rises, the house responds:

| Level | Feel | Examples |
|---|---|---|
| 1 | Subtle anomalies | A file `.cache.old` appears after `ls`. A file's size changes between two `ls -l`. The syslog has an entry seven minutes in the future. |
| 2 | Disturbing | A file named after your last command appears in your home directory. `whoami` answers with a different user. After reading a secret, `.still_here` appears: *"You already looked here."* |
| 3 | The machine is aware | The prompt changes to `still_here`. A log tells you exactly how long you've been connected. `README.last` appears: *"The terminal remembers what you typed. It has been waiting for the next command."* |

Hauntings are random, rate-limited (at most one per command, with a cooldown), and never repeat, so they don't arrive like a timer that a bot could detect. They are entirely fictional: no event ever mentions the attacker's real IP address or location, or threatens any real-world action, and a test checks this.

**A live dashboard.** Defenders and judges watch sessions arrive in real time, replay any session as a terminal timeline with detections and hauntings marked at the commands that caused them, and browse detections by technique.

## Architecture

```
                 internet
        ┌───────────┴────────────┐
   SSH :22                  HTTPS :443
        │                        │
 ┌──────▼──────┐          ┌──────▼──────┐
 │  honeypot   │          │    Caddy    │  TLS (Let's Encrypt), security headers
 │ (AsyncSSH)  │          └──────┬──────┘
 └──────┬──────┘                 │ web_net (internal)
        │ db_net (internal)┌─────▼──────┐
        │                  │ dashboard  │  FastAPI + Next.js static export
        │                  │    API     │  Server-Sent Events for live updates
        │                  └─────┬──────┘
        │                        │ dashboard_net (internal)
        │       ┌────────────┐   │
        └──────►│ PostgreSQL │◄──┘
                └────────────┘
```

- **The honeypot and the dashboard share nothing** but the database: no memory, no secrets, no network (ADR-0003). A compromised honeypot has no route to the dashboard.
- **Least-privilege database roles** (ADR-0004): the honeypot can insert events but never read, change or delete them. Judges get a read-only role.
- **Live updates** go from a `pg_notify` in the same transaction as each event, through a single `LISTEN` connection, to the browser over Server-Sent Events, with `Last-Event-ID` so a reconnecting browser misses nothing.

## Security design

A honeypot is built to be attacked, so containment is the core of the design, not an afterthought.

- **No way out.** The honeypot container can reach PostgreSQL and nothing else: no internet, no DNS, no cloud metadata service, no host services, over IPv4 or IPv6. This is enforced on the host with iptables rules applied **before Docker starts at boot**, and the firewall unit **fails closed**: if it can't apply its rules, Docker doesn't start (ADR-0007).
- **The dashboard API has no way out either.** It sits only on internal networks, and a second boot-time firewall stops it from reaching the host.
- **Locked-down containers.** Every container runs as a non-root user with a read-only filesystem, all Linux capabilities dropped, and `no-new-privileges`. No Docker socket, no host namespaces.
- **No dangerous SSH features.** SFTP, SCP, port forwarding, agent forwarding and X11 are refused, and every refused forwarding attempt is recorded.
- **Abuse limits.** Caps on total and per-IP connections, a per-IP connection rate, 5 password tries per connection, a 4 KiB command limit, idle and lifetime timeouts, and a 10 MiB recording cap per session.
- **Attacker text is never trusted.** It's stored safely, stripped of terminal escape sequences, and always rendered as plain text in the dashboard, never as HTML. A Playwright test injects an XSS payload into a recorded command and checks that it shows up as literal text.
- **The dashboard login** uses Argon2id password hashes, rate limits per username and per real client IP (`X-Forwarded-For` is trusted only from Caddy), an `HttpOnly` `Secure` `SameSite=Strict` cookie, CSRF tokens on state-changing requests, HSTS and a Content Security Policy.

Every deployment is verified on the real server with scripted checks (egress, container privileges, API isolation, and the boot order of both firewall units) in `docs/deployment.md`.

## Running it responsibly

The honeypot runs on a DigitalOcean Droplet that is dedicated to it, with the provider's written consent for security research. The conditions of that consent are part of the design: no outbound traffic from the honeypot, no malware collection or redistribution, no plaintext passwords, an abuse contact that answers within 24 hours, and a fixed end date. **The project ends by January 31, 2027**, after which the raw data is deleted and the server destroyed.

## Repository layout

| Path | What's there |
|---|---|
| `honeypot/` | SSH server, shell, virtual filesystem, command engine, recorder, haunt engine, ATT&CK tagger |
| `api/` | Dashboard API (FastAPI) |
| `dashboard/` | Dashboard frontend (Next.js, static export) |
| `shared/` | Event types shared by the honeypot and the recorder |
| `migrations/` | PostgreSQL schema and roles |
| `config/` | Fake filesystem template and decoy credentials |
| `scripts/` | Firewall scripts, dev database setup, Kiro hook scripts |
| `docs/` | ADRs, deployment guide, dashboard API docs, devlog, Kiro usage |
| `.kiro/` | Specs (requirements, design, tasks), steering, hooks |

## Development

Requirements: Python 3.15, Docker, and Node.js (for the dashboard).

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
ruff check . && ruff format --check .
python -m pytest -q
```

The database tests run only when `DATABASE_URL` points at a **disposable** PostgreSQL server (they create and drop roles). See `docs/dev-database.md` for a local development database, `docs/dashboard-api.md` for running the dashboard, and `docs/deployment.md` for a full server deployment.

## Known limitations

- **Brute-force detection counts failures per connection,** so bots that reconnect for every password guess don't trigger AUTH-BRUTE. Counting per source IP is the next step.
- **The shell doesn't expand `~` yet,** and there's no `sudo` command, both of which a careful human attacker could notice.
- **Six of the fifteen designed hauntings** wait for features the shell doesn't have yet (`ps`, filesystem writes, command history). Nine are live, three per level.
- **The dashboard's CSP allows inline scripts,** because Next.js's static export uses them. Hash-based script allowlisting is the planned fix.
- **The LLM fallback** for unknown commands (R4) is designed but not deployed.

## How it was built

Specs, steering and hooks in Kiro; the attacker-facing code by hand. See [`docs/kiro-usage.md`](docs/kiro-usage.md) for how, and [`docs/devlog.md`](docs/devlog.md) for the day-by-day story.

Built by **Annafi Islam** for Kiroween 2026.