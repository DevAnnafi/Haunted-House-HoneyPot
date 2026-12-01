// Turns the flat, sequence-ordered event list into the terminal-style timeline (R6.6, R6.7).
// Pure functions, no React, so they are easy to test.
//
// The honeypot records, per command: command, detection(s), haunt_level (if it rose),
// haunt_event (if one fired), output. So everything between one command and the next belongs
// to that command. A detection names its trigger by event_seq, which wins over position.

import type { SessionEvent } from "./types";

export interface Turn {
  kind: "turn";
  command: SessionEvent;
  detections: SessionEvent[];
  hauntLevels: SessionEvent[];
  hauntEvents: SessionEvent[];
  outputs: SessionEvent[];
}

/** An event shown on its own line: connect, auth, forwarding refusals, and so on. */
export interface Note {
  kind: "note";
  event: SessionEvent;
}

export type TimelineEntry = Turn | Note;

const MARKER_TYPES = new Set(["detection", "haunt_level", "haunt_event", "output"]);

export function str(payload: Record<string, unknown>, key: string): string {
  const v = payload[key];
  return typeof v === "string" ? v : "";
}

export function num(payload: Record<string, unknown>, key: string): number | null {
  const v = payload[key];
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

export function buildTimeline(events: readonly SessionEvent[]): TimelineEntry[] {
  const ordered = [...events].sort((a, b) => a.seq - b.seq);
  const entries: TimelineEntry[] = [];
  const turnBySeq = new Map<number, Turn>();
  let current: Turn | null = null;

  for (const event of ordered) {
    if (event.event_type === "command") {
      current = {
        kind: "turn",
        command: event,
        detections: [],
        hauntLevels: [],
        hauntEvents: [],
        outputs: [],
      };
      turnBySeq.set(event.seq, current);
      entries.push(current);
      continue;
    }
    if (!MARKER_TYPES.has(event.event_type)) {
      entries.push({ kind: "note", event });
      current = event.event_type === "connect" ? null : current;
      continue;
    }
    // Detections point at their trigger; the rest follow the latest command.
    let target = current;
    if (event.event_type === "detection") {
      const trigger = num(event.payload, "event_seq");
      if (trigger !== null) target = turnBySeq.get(trigger) ?? target;
    }
    if (!target) {
      entries.push({ kind: "note", event }); // before any command: show it where it happened
      continue;
    }
    if (event.event_type === "detection") target.detections.push(event);
    else if (event.event_type === "haunt_level") target.hauntLevels.push(event);
    else if (event.event_type === "haunt_event") target.hauntEvents.push(event);
    else target.outputs.push(event);
  }
  return entries;
}

/**
 * Insert or replace events by seq. Order of arrival does not matter, so history loaded over
 * REST and events pushed by the stream merge without gaps or repeats (R6.13).
 */
export function mergeEvents(
  existing: ReadonlyMap<number, SessionEvent>,
  incoming: readonly SessionEvent[],
): Map<number, SessionEvent> {
  const next = new Map(existing);
  for (const event of incoming) {
    const have = next.get(event.seq);
    // Never replace a complete event with a preview of it.
    if (have && have.truncated_fields.length === 0 && event.truncated_fields.length > 0) continue;
    next.set(event.seq, event);
  }
  return next;
}
