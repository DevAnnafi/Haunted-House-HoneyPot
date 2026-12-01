"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { HauntMeter } from "@/components/HauntMeter";
import { LiveBadge, Shell } from "@/components/Shell";
import { ApiError, getJson, seg } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { clampHaunt, formatDuration, formatTime, shortId } from "@/lib/format";
import { clean } from "@/lib/sanitize";
import { applyEvent, type SessionMap } from "@/lib/sessions";
import { useEventSource } from "@/lib/stream";
import type { SessionPage, SessionSummary, StreamMessage } from "@/lib/types";

const PAGE_SIZE = 50;
/** Live changes are applied at once; a full reload then corrects any drift. */
const RECONCILE_MS = 3000;
const MAX_SEEN = 20_000;

export default function OverviewPage() {
  const { state } = useAuth();
  const router = useRouter();
  const [sessions, setSessions] = useState<SessionMap>(new Map());
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  const loadedIds = useRef<SessionMap>(sessions);
  loadedIds.current = sessions;
  const seen = useRef(new Set<string>());
  const fetching = useRef(new Set<string>());
  const reconcileTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  /** Reload the newest page and merge it in. `first` also sets the paging cursor. */
  const reload = useCallback(async (first = false) => {
    try {
      const page = await getJson<SessionPage>(`/api/sessions?limit=${PAGE_SIZE}`);
      setSessions((prev) => {
        const next = new Map(prev);
        for (const s of page.items) next.set(s.session_id, s);
        return next;
      });
      if (first) setNextCursor(page.next_cursor);
      setError(null);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) setError("Could not load sessions.");
    } finally {
      setLoaded(true);
    }
  }, []);

  const scheduleReconcile = useCallback(() => {
    clearTimeout(reconcileTimer.current);
    reconcileTimer.current = setTimeout(() => void reload(), RECONCILE_MS);
  }, [reload]);

  useEffect(() => {
    if (state.status !== "authenticated") return;
    void reload(true);
    return () => clearTimeout(reconcileTimer.current);
  }, [state.status, reload]);

  const addUnknownSession = useCallback(async (sessionId: string) => {
    if (fetching.current.has(sessionId)) return;
    fetching.current.add(sessionId);
    try {
      const row = await getJson<SessionSummary>(`/api/sessions/${seg(sessionId)}`);
      setSessions((prev) => new Map(prev).set(row.session_id, row));
    } catch {
      // The next reconcile reload will pick it up.
    } finally {
      fetching.current.delete(sessionId);
    }
  }, []);

  const onEvent = useCallback(
    (message: StreamMessage) => {
      const key = `${message.session_id}:${message.seq}`;
      if (seen.current.has(key)) return; // repeat after a reconnect
      if (seen.current.size >= MAX_SEEN) seen.current.clear();
      seen.current.add(key);
      if (!loadedIds.current.has(message.session_id)) {
        void addUnknownSession(message.session_id);
      } else {
        setSessions((prev) => applyEvent(prev, message));
      }
      scheduleReconcile();
    },
    [addUnknownSession, scheduleReconcile],
  );

  // Snapshot first, then the stream: it only opens once the first load has finished.
  const status = useEventSource(state.status === "authenticated" && loaded ? "/api/stream" : null, {
    onEvent,
    // The all-sessions stream cannot resume (one seq does not name its session), so after a
    // reconnect the list is reloaded instead.
    onOpen: (reconnect) => {
      if (reconnect) void reload();
    },
  });

  const loadMore = async () => {
    if (!nextCursor) return;
    setLoadingMore(true);
    try {
      const page = await getJson<SessionPage>(
        `/api/sessions?limit=${PAGE_SIZE}&cursor=${encodeURIComponent(nextCursor)}`,
      );
      setSessions((prev) => {
        const next = new Map(prev);
        for (const s of page.items) next.set(s.session_id, s);
        return next;
      });
      setNextCursor(page.next_cursor);
    } catch {
      setError("Could not load more sessions.");
    } finally {
      setLoadingMore(false);
    }
  };

  // Active sessions show a running duration, so tick once a second while any is open.
  const anyActive = useMemo(
    () => [...sessions.values()].some((s) => s.status === "active"),
    [sessions],
  );
  useEffect(() => {
    if (!anyActive) return;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [anyActive]);

  const rows = useMemo(
    () =>
      [...sessions.values()].sort(
        (a, b) =>
          b.started_at.localeCompare(a.started_at) || b.session_id.localeCompare(a.session_id),
      ),
    [sessions],
  );
  const activeCount = rows.filter((s) => s.status === "active").length;

  return (
    <Shell right={<LiveBadge status={status} />}>
      <div className="mb-6 flex items-baseline justify-between">
        <h1 className="text-lg font-medium">Sessions</h1>
        <p className="font-mono text-xs text-mute" data-testid="session-summary">
          {activeCount} active · {rows.length} shown
        </p>
      </div>

      {error && (
        <p role="alert" className="mb-4 rounded border border-line bg-panel px-3 py-2 text-sm">
          {error}
        </p>
      )}

      {loaded && rows.length === 0 && !error ? (
        <p className="rounded border border-dashed border-line px-4 py-10 text-center text-sm text-mute">
          Nothing yet. Sessions appear here the moment someone connects.
        </p>
      ) : (
        <div className="overflow-x-auto rounded border border-line">
          <table className="w-full min-w-[56rem] text-left text-sm" data-testid="sessions-table">
            <thead className="border-b border-line bg-panel text-xs text-mute">
              <tr>
                <th className="px-3 py-2 font-normal">Session</th>
                <th className="px-3 py-2 font-normal">Source IP</th>
                <th className="px-3 py-2 font-normal">Username</th>
                <th className="px-3 py-2 font-normal">Started (UTC)</th>
                <th className="px-3 py-2 font-normal">Duration</th>
                <th className="px-3 py-2 font-normal">Ended</th>
                <th className="px-3 py-2 text-right font-normal">Commands</th>
                <th className="px-3 py-2 font-normal">Haunt</th>
                <th className="px-3 py-2 text-right font-normal">Detections</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr
                  key={s.session_id}
                  data-testid="session-row"
                  data-session-id={s.session_id}
                  data-status={s.status}
                  onClick={() => router.push(`/session/?session_id=${seg(s.session_id)}`)}
                  className="cursor-pointer border-b border-line last:border-0 hover:bg-panel"
                >
                  <td className="px-3 py-2 font-mono">
                    <Link
                      href={`/session/?session_id=${seg(s.session_id)}`}
                      onClick={(e) => e.stopPropagation()}
                      className="inline-flex items-center gap-2 text-accent hover:underline"
                      title={s.session_id}
                    >
                      <span
                        aria-label={s.status}
                        className={`h-2 w-2 rounded-full ${
                          s.status === "active" ? "pulse bg-accent" : "bg-line"
                        }`}
                      />
                      {shortId(s.session_id)}
                    </Link>
                  </td>
                  <td className="px-3 py-2 font-mono">{clean(s.client_ip)}</td>
                  <td className="px-3 py-2 font-mono">{clean(s.username) || "-"}</td>
                  <td className="px-3 py-2 font-mono text-mute">{formatTime(s.started_at)}</td>
                  <td className="px-3 py-2 font-mono" data-testid="duration">
                    {formatDuration(s.started_at, s.status === "active" ? null : s.ended_at, now)}
                  </td>
                  <td className="px-3 py-2 font-mono" data-testid="ended">
                    {s.status === "active" ? "active" : clean(s.end_reason) || "ended"}
                  </td>
                  <td className="px-3 py-2 text-right font-mono" data-testid="command-count">
                    {s.command_count}
                  </td>
                  <td className="px-3 py-2">
                    <HauntMeter level={clampHaunt(s.current_haunt_level)} />
                  </td>
                  <td className="px-3 py-2 text-right font-mono" data-testid="detection-count">
                    {s.detection_count}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {nextCursor && (
        <div className="mt-4">
          <button
            type="button"
            onClick={loadMore}
            disabled={loadingMore}
            className="rounded border border-line px-3 py-1.5 text-sm text-mute hover:border-mute hover:text-text disabled:opacity-50"
          >
            {loadingMore ? "Loading…" : "Load older sessions"}
          </button>
        </div>
      )}
    </Shell>
  );
}
