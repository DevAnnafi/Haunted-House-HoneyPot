"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { HauntMeter } from "@/components/HauntMeter";
import { LiveBadge, Shell } from "@/components/Shell";
import { Timeline } from "@/components/Timeline";
import { ApiError, deleteJson, getJson, seg } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { clampHaunt, formatTime, isUuid } from "@/lib/format";
import { clean } from "@/lib/sanitize";
import { useEventSource } from "@/lib/stream";
import { mergeEvents } from "@/lib/timeline";
import type { EventPage, SessionEvent, SessionSummary, StreamMessage } from "@/lib/types";

/** Stop loading history after this many events; the page would be too heavy to use. */
const MAX_EVENTS = 5000;
const META_REFRESH_MS = 2000;

function NotFound() {
  return (
    <div className="font-mono text-sm text-mute">
      <p className="mb-3">Session not found.</p>
      <Link href="/" className="text-accent hover:underline">
        ← Back to sessions
      </Link>
    </div>
  );
}

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-mute">{label}</dt>
      <dd className="mt-0.5 font-mono text-sm">{children}</dd>
    </div>
  );
}

function SessionDetail({ sessionId }: { sessionId: string }) {
  const { state } = useAuth();
  const router = useRouter();
  const user = state.user;
  const [meta, setMeta] = useState<SessionSummary | null>(null);
  const [missing, setMissing] = useState(false);
  const [events, setEvents] = useState<Map<number, SessionEvent>>(new Map());
  const [capped, setCapped] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const highestSeq = useRef(-1);
  const metaTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  const loadMeta = useCallback(async () => {
    try {
      setMeta(await getJson<SessionSummary>(`/api/sessions/${seg(sessionId)}`));
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 422)) setMissing(true);
    }
  }, [sessionId]);

  const addEvents = useCallback((incoming: SessionEvent[]) => {
    if (incoming.length === 0) return;
    for (const e of incoming) highestSeq.current = Math.max(highestSeq.current, e.seq);
    setEvents((prev) => mergeEvents(prev, incoming));
  }, []);

  /** Load every event after `highestSeq`, 100 per request (R6.14). Safe to run twice. */
  const loadHistory = useCallback(async () => {
    try {
      for (;;) {
        const page = await getJson<EventPage>(
          `/api/sessions/${seg(sessionId)}/events?after_seq=${highestSeq.current}`,
        );
        addEvents(page.items);
        if (page.next_after_seq === null) break;
        if (highestSeq.current >= MAX_EVENTS) {
          setCapped(true);
          break;
        }
      }
      setLoadError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) setMissing(true);
      else if (!(err instanceof ApiError && err.status === 401)) {
        setLoadError("Could not load the recorded events.");
      }
    }
  }, [sessionId, addEvents]);

  useEffect(() => {
    if (!user) return;
    void loadMeta();
    void loadHistory();
    return () => clearTimeout(metaTimer.current);
  }, [user, loadMeta, loadHistory]);

  const onEvent = useCallback(
    (message: StreamMessage) => {
      if (message.session_id !== sessionId) return;
      addEvents([message]);
      clearTimeout(metaTimer.current);
      metaTimer.current = setTimeout(() => void loadMeta(), META_REFRESH_MS);
    },
    [sessionId, addEvents, loadMeta],
  );

  // The stream is per session, so the browser resumes it by itself after a drop: it
  // reconnects to this same URL and sends Last-Event-ID (R6.13). Opening it before the
  // history load finishes leaves no gap; events are merged by seq, so repeats are harmless.
  const status = useEventSource(
    user && !missing ? `/api/stream?session_id=${seg(sessionId)}` : null,
    {
      onEvent,
      onOpen: () => void loadHistory(),
    },
  );

  const onDelete = async () => {
    setDeleting(true);
    setDeleteError(null);
    try {
      await deleteJson(`/api/sessions/${seg(sessionId)}`);
      router.replace("/");
    } catch (err) {
      setDeleting(false);
      if (err instanceof ApiError && err.status === 409) {
        setDeleteError("This session is still active. Delete it after it ends.");
      } else if (err instanceof ApiError && err.status === 403) {
        setDeleteError("Not allowed. Only admins can delete recordings.");
      } else {
        setDeleteError("Could not delete the recording.");
      }
    }
  };

  const ordered = [...events.values()].sort((a, b) => a.seq - b.seq);
  const isAdmin = user?.role === "admin";

  return (
    <Shell right={<LiveBadge status={status} />}>
      <Link href="/" className="mb-5 inline-block font-mono text-xs text-mute hover:text-text">
        ← Sessions
      </Link>

      {missing ? (
        <NotFound />
      ) : (
        <>
          <section aria-label="Session" className="mb-6">
            <h1 className="mb-4 font-mono text-lg" data-testid="session-title">
              {sessionId}
            </h1>
            {meta && (
              <dl className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-4 lg:grid-cols-6">
                <Meta label="Source">
                  {clean(meta.client_ip)}:{meta.client_port}
                </Meta>
                <Meta label="Username">{clean(meta.username) || "-"}</Meta>
                <Meta label="Started (UTC)">{formatTime(meta.started_at)}</Meta>
                <Meta label="Status">
                  <span data-testid="session-status">
                    {meta.status}
                    {meta.status === "ended" && meta.end_reason ? ` · ${clean(meta.end_reason)}` : ""}
                  </span>
                </Meta>
                <Meta label="Commands">{meta.command_count}</Meta>
                <Meta label="Haunt">
                  <HauntMeter level={clampHaunt(meta.current_haunt_level)} />
                </Meta>
                <Meta label="Detections">{meta.detection_count}</Meta>
                <Meta label="SSH client">{clean(meta.client_version) || "-"}</Meta>
              </dl>
            )}
          </section>

          {isAdmin && (
            <section aria-label="Admin" className="mb-6">
              {!confirming ? (
                <button
                  type="button"
                  onClick={() => setConfirming(true)}
                  className="rounded border border-line px-3 py-1.5 text-sm text-mute hover:border-mute hover:text-text"
                >
                  Delete recording…
                </button>
              ) : (
                <div
                  role="alertdialog"
                  aria-label="Confirm delete"
                  className="rounded border border-accent/60 bg-panel p-4"
                >
                  <p className="mb-3 text-sm">
                    Delete this recording and all its events and detections? This cannot be
                    undone.
                  </p>
                  <div className="flex gap-3">
                    <button
                      type="button"
                      onClick={() => {
                        setConfirming(false);
                        setDeleteError(null);
                      }}
                      disabled={deleting}
                      className="rounded border border-line px-3 py-1.5 text-sm text-mute hover:text-text"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={onDelete}
                      disabled={deleting}
                      className="rounded bg-accent px-3 py-1.5 text-sm font-medium text-ink hover:brightness-110 disabled:opacity-50"
                    >
                      {deleting ? "Deleting…" : "Delete permanently"}
                    </button>
                  </div>
                </div>
              )}
              {deleteError && (
                <p role="alert" className="mt-3 border-l-2 border-accent pl-3 text-sm">
                  {deleteError}
                </p>
              )}
            </section>
          )}

          {loadError && (
            <p role="alert" className="mb-4 rounded border border-line bg-panel px-3 py-2 text-sm">
              {loadError}
            </p>
          )}

          <section
            aria-label="Replay"
            className="rounded border border-line bg-panel p-4 sm:p-5"
            data-testid="replay"
          >
            <Timeline events={ordered} sessionId={sessionId} />
            {capped && (
              <p className="mt-4 font-mono text-xs text-mute">
                Showing the first {MAX_EVENTS} events only.
              </p>
            )}
          </section>
        </>
      )}
    </Shell>
  );
}

function SessionPageInner() {
  const params = useSearchParams();
  const id = params.get("session_id");
  if (!isUuid(id)) {
    return (
      <Shell>
        <NotFound />
      </Shell>
    );
  }
  return <SessionDetail sessionId={id.toLowerCase()} />;
}

export default function SessionPage() {
  return (
    <Suspense fallback={null}>
      <SessionPageInner />
    </Suspense>
  );
}
