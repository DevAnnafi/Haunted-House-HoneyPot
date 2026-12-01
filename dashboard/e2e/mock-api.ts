// A stand-in for the dashboard API, installed in the browser with page.route, so the e2e
// tests run the real static export without PostgreSQL. The real API is covered by
// tests/test_api.py. This mock follows docs/dashboard-api.md.
import type { Page, Request } from "@playwright/test";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { Detection, Role, SessionEvent, SessionSummary } from "../lib/types";

export const SESSION_A = "11111111-1111-4111-8111-111111111111";
export const SESSION_B = "22222222-2222-4222-8222-222222222222";
export const CSRF = "csrf-token-from-me";
export const PASSWORD = "correct-horse-battery";

export interface RecordedRequest {
  method: string;
  path: string;
  headers: Record<string, string>;
}

export interface MockState {
  role: Role;
  username: string;
  loggedIn: boolean;
  sessions: SessionSummary[];
  events: Record<string, SessionEvent[]>;
  detections: Detection[];
  /** Bodies for successive GET /api/stream requests. When empty, the stream stays quiet. */
  streams: string[];
  /** Complete versions of events whose list entry is a preview, keyed "<session>:<seq>". */
  fullEvents?: Record<string, SessionEvent>;
  requests: RecordedRequest[];
  deleted: string[];
}

const BASE_TIME = Date.parse("2026-12-01T14:00:00.000Z");

export function session(overrides: Partial<SessionSummary> = {}): SessionSummary {
  return {
    session_id: SESSION_A,
    client_ip: "203.0.113.7",
    client_port: 51234,
    client_version: "SSH-2.0-libssh_0.9",
    started_at: new Date(BASE_TIME).toISOString(),
    ended_at: null,
    status: "active",
    username: "root",
    auth_succeeded: true,
    final_haunt_level: 0,
    end_reason: null,
    detection_count: 0,
    command_count: 0,
    current_haunt_level: 0,
    ...overrides,
  };
}

export function event(
  seq: number,
  event_type: string,
  payload: Record<string, unknown>,
  truncated_fields: string[] = [],
): SessionEvent {
  return {
    seq,
    occurred_at: new Date(BASE_TIME + seq * 1000).toISOString(),
    event_type,
    payload,
    truncated_fields,
  };
}

export function detection(overrides: Partial<Detection> = {}): Detection {
  return {
    detection_id: 1,
    session_id: SESSION_A,
    event_seq: 1,
    rule_id: "DISC-1",
    technique_id: "T1083",
    detected_at: new Date(BASE_TIME + 1000).toISOString(),
    trigger_event_type: "command",
    trigger_line: "ls -la /etc",
    ...overrides,
  };
}

/** One SSE message as api/stream.py sends it. `retry` keeps the browser from reconnecting
 * quickly unless a test wants that. */
export function sse(sessionId: string, ev: SessionEvent, options: { retry?: number } = {}): string {
  const data = JSON.stringify({ session_id: sessionId, ...ev });
  return `retry: ${options.retry ?? 60000}\nid: ${ev.seq}\ndata: ${data}\n\n`;
}

/** A stream that opens, says nothing, and closes, so the browser reconnects after `retry` ms. */
export function dropAfter(retry: number): string {
  return `retry: ${retry}\n\n`;
}

export function newState(overrides: Partial<MockState> = {}): MockState {
  return {
    role: "admin",
    username: "ada",
    loggedIn: true,
    sessions: [],
    events: {},
    detections: [],
    streams: [],
    requests: [],
    deleted: [],
    ...overrides,
  };
}

export function count(state: MockState, method: string, pathPrefix: string): number {
  return state.requests.filter((r) => r.method === method && r.path.startsWith(pathPrefix))
    .length;
}

export async function installMockApi(page: Page, state: MockState): Promise<void> {
  await page.route("**/api/**", async (route) => {
    const req: Request = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();
    // allHeaders() includes headers the browser adds itself, such as Last-Event-ID.
    const headers = await req.allHeaders();
    state.requests.push({ method, path: path + url.search, headers });

    const json = (body: unknown, status = 200) =>
      route.fulfill({
        status,
        contentType: "application/json",
        headers: { "cache-control": "no-store" },
        body: JSON.stringify(body),
      });
    const me = { username: state.username, role: state.role, csrf_token: CSRF };

    if (path === "/api/login" && method === "POST") {
      const body = req.postDataJSON() as { username: string; password: string };
      if (body.password !== PASSWORD) return json({ detail: "invalid username or password" }, 401);
      state.loggedIn = true;
      // The login response has no CSRF token the UI may rely on: it must read /api/me.
      return json({ ...me, csrf_token: "token-from-login-response" });
    }
    if (path === "/api/me") {
      return state.loggedIn ? json(me) : json({ detail: "not authenticated" }, 401);
    }
    if (path === "/api/logout" && method === "POST") {
      if (headers["x-csrf-token"] !== CSRF) return json({ detail: "bad csrf" }, 403);
      state.loggedIn = false;
      return route.fulfill({ status: 204 });
    }
    if (!state.loggedIn) return json({ detail: "not authenticated" }, 401);

    if (path === "/api/sessions" && method === "GET") {
      return json({ items: state.sessions, next_cursor: null });
    }
    if (path === "/api/detections" && method === "GET") {
      return json({ items: state.detections, next_cursor: null });
    }
    if (path === "/api/stream") {
      const body = state.streams.shift() ?? "retry: 60000\n\n";
      return route.fulfill({
        status: 200,
        headers: { "content-type": "text/event-stream", "cache-control": "no-store" },
        body,
      });
    }

    const eventOne = path.match(/^\/api\/sessions\/([^/]+)\/events\/(\d+)$/);
    if (eventOne && method === "GET") {
      const [, id, seq] = eventOne;
      const hit = (state.events[id ?? ""] ?? []).find((e) => e.seq === Number(seq));
      if (!hit) return json({ detail: "event not found" }, 404);
      const full = state.fullEvents?.[`${id}:${seq}`] ?? hit;
      return json({ ...full, truncated_fields: [] });
    }
    const eventList = path.match(/^\/api\/sessions\/([^/]+)\/events$/);
    if (eventList && method === "GET") {
      const id = eventList[1] ?? "";
      if (!state.sessions.some((s) => s.session_id === id)) {
        return json({ detail: "session not found" }, 404);
      }
      const after = Number(url.searchParams.get("after_seq") ?? "-1");
      const rows = (state.events[id] ?? [])
        .filter((e) => e.seq > after)
        .sort((a, b) => a.seq - b.seq);
      const page = rows.slice(0, 100);
      return json({
        items: page,
        next_after_seq: rows.length > 100 ? (page[page.length - 1]?.seq ?? null) : null,
      });
    }
    const one = path.match(/^\/api\/sessions\/([^/]+)$/);
    if (one) {
      const id = one[1] ?? "";
      const hit = state.sessions.find((s) => s.session_id === id);
      if (!hit) return json({ detail: "session not found" }, 404);
      if (method === "GET") return json(hit);
      if (method === "DELETE") {
        if (state.role !== "admin" || headers["x-csrf-token"] !== CSRF) {
          return json({ detail: "forbidden" }, 403);
        }
        state.deleted.push(id);
        state.sessions = state.sessions.filter((s) => s.session_id !== id);
        return route.fulfill({ status: 204 });
      }
    }
    return json({ detail: "not found" }, 404);
  });
}

/**
 * A real SSE server on a free port, for what route.fulfill cannot show: the headers the
 * browser itself adds when EventSource reconnects. Each connection gets the next body and
 * is then closed, so the browser reconnects after the body's `retry:` delay.
 */
export async function startSseServer(bodies: string[]): Promise<{
  origin: string;
  lastEventIds: (string | undefined)[];
  close: () => void;
}> {
  const lastEventIds: (string | undefined)[] = [];
  const queue = [...bodies];
  const server: Server = createServer((req, res) => {
    lastEventIds.push(req.headers["last-event-id"] as string | undefined);
    res.writeHead(200, {
      "content-type": "text/event-stream",
      "cache-control": "no-store",
      "access-control-allow-origin": "*",
    });
    res.end(queue.shift() ?? "retry: 60000\n\n");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return { origin: `http://127.0.0.1:${port}`, lastEventIds, close: () => server.close() };
}