// Small display helpers. None of them interprets text; they only shape values for display.

export const MAX_HAUNT_LEVEL = 3;

/** Clamp any number from the API to the 0 to 3 haunt scale. */
export function clampHaunt(level: unknown): number {
  const n = typeof level === "number" && Number.isFinite(level) ? Math.trunc(level) : 0;
  return Math.min(MAX_HAUNT_LEVEL, Math.max(0, n));
}

/** "2026-12-01 14:03:22" in UTC, or an em dash for a missing or invalid time. */
export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "-";
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return "-";
  return t.toISOString().slice(0, 19).replace("T", " ");
}

/** "14:03:22" in UTC. */
export function formatClock(iso: string | null | undefined): string {
  const full = formatTime(iso);
  return full === "-" ? full : full.slice(11);
}

/** Short form of a session id for tables; the full id stays in the link and the title. */
export function shortId(id: string): string {
  return id.slice(0, 8);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Elapsed time as "9s", "4m 12s" or "1h 02m 03s". A null end means "until now".
 * Returns "-" when the start is missing or invalid, or the end is before the start.
 */
export function formatDuration(
  startIso: string | null | undefined,
  endIso: string | null | undefined,
  nowMs: number = Date.now(),
): string {
  const start = startIso ? Date.parse(startIso) : Number.NaN;
  const end = endIso ? Date.parse(endIso) : nowMs;
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return "-";
  const total = Math.floor((end - start) / 1000);
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const two = (n: number) => String(n).padStart(2, "0");
  if (h > 0) return `${h}h ${two(m)}m ${two(s)}s`;
  if (m > 0) return `${m}m ${two(s)}s`;
  return `${s}s`;
}

/** True for a canonical UUID; used before an id from the URL goes into an API path. */
export function isUuid(value: string | null | undefined): value is string {
  return typeof value === "string" && UUID.test(value);
}
