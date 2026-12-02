# Dashboard frontend

Next.js + TypeScript + Tailwind CSS, built as a static export (ADR-0005). The FastAPI app
serves the compiled output from `dashboard/out/`, so `python -m api serve` starts both the
API and the frontend. If `out/` is missing, the API starts without the frontend.

Pages: login, overview (`/`), session replay (`/session/?session_id=<uuid>`), detections.

## Development

```bash
cd dashboard
npm install
npm run build      # static export -> out/ (served by the API)
npm run dev        # dev server on :3000; /api is proxied to http://127.0.0.1:8000
npm run typecheck
```

## Tests

```bash
npm run test:install   # once: downloads Chromium
npm test               # builds, then runs the Playwright suite
```

The e2e tests run the real static export against a mocked API (`e2e/mock-api.ts`), so they
need no database. The real API is tested by `tests/test_api.py`.

## Rules

- All attacker-supplied and LLM-generated text is rendered as plain text (R6.9): React text
  children only, never `dangerouslySetInnerHTML` or Markdown. `e2e/sanitize.spec.ts` scans
  the sources for banned patterns.
- Text passes through `lib/sanitize.ts` first, which strips terminal escapes (R6.10).
- Long text is a bounded preview with an expand control (R6.14). The API cuts strings to
  2000 characters and `GET /api/sessions/{id}/events/{seq}` returns the full event.
- Passwords and password fingerprints are never displayed.
- The CSRF token is read from `GET /api/me` and kept in memory only.

## Content-Security-Policy

Caddy sends the policy (Caddyfile, the only place it is defined). `scripts/serve-static.mjs`
reads it from there, so every Playwright test runs under the production policy, and
`e2e/csp.spec.ts` fails if a page raises a violation. `script-src` needs `'unsafe-inline'`
because Next.js's static export puts its bootstrap in inline `<script>` tags and a static file
cannot carry a per-request nonce. Everything else is limited to this origin.

## Container

`Dockerfile.api` compiles this project with Node in a first stage and copies only `out/` into
the Python runtime image, which has no Node. See `docs/deployment.md` steps 14 to 19.
