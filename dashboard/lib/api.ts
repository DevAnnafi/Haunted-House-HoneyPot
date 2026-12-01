// Thin fetch wrapper for the dashboard API. Same-origin only: the session cookie is HttpOnly
// (the page cannot read it) and is sent by the browser. State-changing requests also send the
// CSRF token, which is read from GET /api/me and kept in memory only (ADR-0005).

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
    /** Seconds from a Retry-After header (429), if present. */
    readonly retryAfter: number | null = null,
  ) {
    super(`${status} ${detail}`);
    this.name = "ApiError";
  }
}

let csrfToken: string | null = null;
let onUnauthorized: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

/** Called when any request other than login is answered with 401 (login expired). */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorized = handler;
}

async function errorFrom(res: Response): Promise<ApiError> {
  let detail = res.statusText || "request failed";
  try {
    const body: unknown = await res.json();
    if (typeof body === "object" && body !== null && "detail" in body) {
      const d = (body as { detail: unknown }).detail;
      if (typeof d === "string") detail = d;
    }
  } catch {
    // Not JSON; keep the status text.
  }
  const retry = Number.parseInt(res.headers.get("Retry-After") ?? "", 10);
  return new ApiError(res.status, detail, Number.isFinite(retry) ? retry : null);
}

async function request(
  method: "GET" | "POST" | "DELETE",
  path: string,
  body?: unknown,
  opts: { auth?: boolean } = {},
): Promise<Response> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
    cache: "no-store",
  });
  if (!res.ok) {
    if (res.status === 401 && opts.auth !== false) onUnauthorized?.();
    throw await errorFrom(res);
  }
  return res;
}

export async function getJson<T>(path: string): Promise<T> {
  return (await request("GET", path)).json() as Promise<T>;
}

/** Login is the one request where 401 means "wrong password", not "session expired". */
export async function postLogin(username: string, password: string): Promise<void> {
  await request("POST", "/api/login", { username, password }, { auth: false });
}

export async function postLogout(): Promise<void> {
  await request("POST", "/api/logout");
}

export async function deleteJson(path: string): Promise<void> {
  await request("DELETE", path);
}

/** Path segment for a value taken from the wire. */
export function seg(value: string | number): string {
  return encodeURIComponent(String(value));
}
