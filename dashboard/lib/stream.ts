"use client";

import { useEffect, useRef, useState } from "react";
import { useAuth } from "./auth";
import type { StreamMessage } from "./types";

export type StreamStatus = "connecting" | "live" | "reconnecting";

interface Handlers {
  onEvent: (message: StreamMessage) => void;
  /**
   * Called each time the stream opens. `reconnect` is true after the first open, so the page
   * can reload what it may have missed (all-sessions stream: GET /api/sessions; per-session
   * stream: the browser has already sent Last-Event-ID, this is only a safety net).
   */
  onOpen?: (reconnect: boolean) => void;
}

const MANUAL_RETRY_MS = 5000;

/** Parse one SSE data line; null if it is not the shape api/stream.py sends. */
export function parseStreamMessage(raw: string): StreamMessage | null {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null) return null;
  const m = value as Record<string, unknown>;
  const payload = m.payload;
  if (
    typeof m.session_id !== "string" ||
    typeof m.seq !== "number" ||
    typeof m.occurred_at !== "string" ||
    typeof m.event_type !== "string" ||
    typeof payload !== "object" ||
    payload === null ||
    Array.isArray(payload)
  ) {
    return null;
  }
  const cut = Array.isArray(m.truncated_fields)
    ? m.truncated_fields.filter((f): f is string => typeof f === "string")
    : [];
  return {
    session_id: m.session_id,
    seq: m.seq,
    occurred_at: m.occurred_at,
    event_type: m.event_type,
    payload: payload as Record<string, unknown>,
    truncated_fields: cut,
  };
}

/**
 * Subscribe to /api/stream. The browser's EventSource reconnects by itself after a dropped
 * connection and sends Last-Event-ID (R6.13). If the server answers with an error status
 * (429 too many streams, 401 login expired), EventSource gives up; this hook then re-checks
 * the login and tries again every few seconds.
 *
 * `url` null means "do not connect".
 */
export function useEventSource(url: string | null, handlers: Handlers): StreamStatus {
  const [status, setStatus] = useState<StreamStatus>("connecting");
  const latest = useRef(handlers);
  latest.current = handlers;
  const { refresh } = useAuth();
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;

  useEffect(() => {
    if (!url) return;
    let source: EventSource | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let stopped = false;
    let opened = false;

    const connect = () => {
      source = new EventSource(url, { withCredentials: false });
      source.onopen = () => {
        setStatus("live");
        const reconnect = opened;
        opened = true;
        latest.current.onOpen?.(reconnect);
      };
      source.onmessage = (event: MessageEvent<string>) => {
        const message = parseStreamMessage(event.data);
        if (message) latest.current.onEvent(message);
      };
      source.onerror = () => {
        if (stopped) return;
        setStatus("reconnecting");
        if (source && source.readyState === EventSource.CLOSED) {
          source.close();
          void refreshRef.current();
          timer = setTimeout(connect, MANUAL_RETRY_MS);
        }
      };
    };
    setStatus("connecting");
    connect();
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      source?.close();
    };
  }, [url]);

  return status;
}
