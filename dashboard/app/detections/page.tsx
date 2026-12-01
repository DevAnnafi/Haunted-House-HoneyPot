"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { LiveBadge, Shell } from "@/components/Shell";
import { ApiError, getJson, seg } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { formatTime, shortId } from "@/lib/format";
import { groupByTechnique } from "@/lib/detections";
import { clean } from "@/lib/sanitize";
import { useEventSource } from "@/lib/stream";
import type { Detection, DetectionPage, StreamMessage } from "@/lib/types";

const PAGE_SIZE = 100;
const REFRESH_MS = 1000;

export default function DetectionsPage() {
  const { state } = useAuth();
  const [items, setItems] = useState<Detection[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  const reload = useCallback(async () => {
    try {
      const page = await getJson<DetectionPage>(`/api/detections?limit=${PAGE_SIZE}`);
      setItems((prev) => {
        const byId = new Map(prev.map((d) => [d.detection_id, d]));
        for (const d of page.items) byId.set(d.detection_id, d);
        return [...byId.values()];
      });
      setNextCursor((prev) => prev ?? page.next_cursor);
      setError(null);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) setError("Could not load detections.");
    } finally {
      setLoaded(true);
    }
  }, []);

  useEffect(() => {
    if (state.status !== "authenticated") return;
    void reload();
    return () => clearTimeout(refreshTimer.current);
  }, [state.status, reload]);

  const status = useEventSource(state.status === "authenticated" ? "/api/stream" : null, {
    onEvent: (message: StreamMessage) => {
      if (message.event_type !== "detection") return;
      clearTimeout(refreshTimer.current);
      refreshTimer.current = setTimeout(() => void reload(), REFRESH_MS);
    },
    onOpen: (reconnect) => {
      if (reconnect) void reload();
    },
  });

  const loadMore = async () => {
    if (!nextCursor) return;
    setLoadingMore(true);
    try {
      const page = await getJson<DetectionPage>(
        `/api/detections?limit=${PAGE_SIZE}&cursor=${encodeURIComponent(nextCursor)}`,
      );
      setItems((prev) => {
        const byId = new Map(prev.map((d) => [d.detection_id, d]));
        for (const d of page.items) byId.set(d.detection_id, d);
        return [...byId.values()];
      });
      setNextCursor(page.next_cursor);
    } catch {
      setError("Could not load more detections.");
    } finally {
      setLoadingMore(false);
    }
  };

  const groups = useMemo(() => groupByTechnique(items), [items]);

  return (
    <Shell right={<LiveBadge status={status} />}>
      <div className="mb-6 flex items-baseline justify-between">
        <h1 className="text-lg font-medium">ATT&amp;CK detections</h1>
        <p className="font-mono text-xs text-mute" data-testid="detection-summary">
          {items.length} detections · {groups.length} techniques
        </p>
      </div>

      {error && (
        <p role="alert" className="mb-4 rounded border border-line bg-panel px-3 py-2 text-sm">
          {error}
        </p>
      )}

      {loaded && items.length === 0 && !error ? (
        <p className="rounded border border-dashed border-line px-4 py-10 text-center text-sm text-mute">
          No detections yet.
        </p>
      ) : (
        <div className="space-y-6">
          {groups.map((group) => (
            <section
              key={group.technique}
              aria-label={`Technique ${clean(group.technique)}`}
              data-testid="technique-group"
              data-technique={clean(group.technique)}
            >
              <h2 className="mb-2 flex items-baseline gap-3">
                <span className="font-mono text-accent">{clean(group.technique)}</span>
                <span className="font-mono text-xs text-mute">
                  {group.items.length} {group.items.length === 1 ? "detection" : "detections"} ·{" "}
                  {group.sessions} {group.sessions === 1 ? "session" : "sessions"}
                </span>
              </h2>
              <div className="overflow-x-auto rounded border border-line">
                <table className="w-full min-w-[40rem] text-left text-sm">
                  <thead className="border-b border-line bg-panel text-xs text-mute">
                    <tr>
                      <th className="px-3 py-2 font-normal">Time (UTC)</th>
                      <th className="px-3 py-2 font-normal">Session</th>
                      <th className="px-3 py-2 font-normal">Rule</th>
                      <th className="px-3 py-2 font-normal">Triggering command</th>
                    </tr>
                  </thead>
                  <tbody>
                    {group.items.map((d) => (
                      <tr
                        key={d.detection_id}
                        data-testid="detection-row"
                        className="border-b border-line align-top last:border-0"
                      >
                        <td className="whitespace-nowrap px-3 py-2 font-mono text-mute">
                          {formatTime(d.detected_at)}
                        </td>
                        <td className="px-3 py-2 font-mono">
                          <Link
                            href={`/session/?session_id=${seg(d.session_id)}`}
                            className="text-accent hover:underline"
                            title={d.session_id}
                          >
                            {shortId(d.session_id)}
                          </Link>
                          <span className="text-mute"> #{d.event_seq}</span>
                        </td>
                        <td className="px-3 py-2 font-mono">{clean(d.rule_id)}</td>
                        <td className="max-w-[28rem] px-3 py-2 font-mono">
                          <span className="block whitespace-pre-wrap break-words">
                            {d.trigger_line === null
                              ? `(${clean(d.trigger_event_type) || "event"})`
                              : clean(d.trigger_line)}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ))}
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
            {loadingMore ? "Loading…" : "Load older detections"}
          </button>
        </div>
      )}
    </Shell>
  );
}
