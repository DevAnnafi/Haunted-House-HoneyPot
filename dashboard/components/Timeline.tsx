"use client";

import type { ReactNode } from "react";
import { getJson, seg } from "@/lib/api";
import { formatClock } from "@/lib/format";
import { hauntTemplate } from "@/lib/haunt";
import { clean } from "@/lib/sanitize";
import { buildTimeline, num, str, type Note, type Turn } from "@/lib/timeline";
import type { SessionEvent } from "@/lib/types";
import { TextBlock } from "./TextBlock";

/** Request the full text of one field of one event (R6.14: an explicit request). */
function fullFieldLoader(sessionId: string, event: SessionEvent, field: string) {
  return async () => {
    const full = await getJson<SessionEvent>(
      `/api/sessions/${seg(sessionId)}/events/${seg(event.seq)}`,
    );
    const value = full.payload[field];
    return typeof value === "string" ? value : "";
  };
}

function Row({
  time,
  children,
  testId,
}: {
  time: string;
  children: ReactNode;
  testId?: string;
}) {
  return (
    <div className="grid grid-cols-[4.5rem_1fr] gap-3" data-testid={testId}>
      <span className="select-none pt-px font-mono text-xs leading-5 text-mute">{time}</span>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

/** A mark on a command: an ATT&CK detection or a haunting. Plain text only. */
function Mark({ kind, children }: { kind: "attack" | "haunt"; children: ReactNode }) {
  return (
    <p
      data-testid={`mark-${kind}`}
      className="my-0.5 border-l-2 border-accent pl-3 font-mono text-xs leading-5 text-accent"
    >
      {children}
    </p>
  );
}

/** A haunt event in plain words: the template name and one line, with the ID in small text. */
function HauntEventText({ event }: { event: SessionEvent }) {
  const id = clean(str(event.payload, "template_id"));
  const info = hauntTemplate(id);
  const level = num(event.payload, "level");
  return (
    <>
      {info ? (
        <>
          <span data-testid="haunt-name" className="font-medium">
            {info.name}
          </span>
          <span data-testid="haunt-description">: {info.description}</span>
        </>
      ) : (
        <span data-testid="haunt-name">Haunt event</span>
      )}{" "}
      <small data-testid="haunt-id" className="text-[10px] text-mute">
        {id || "unknown"}
        {level !== null && ` · level ${level}`}
      </small>
    </>
  );
}

function PlainMarks({ turn }: { turn: Turn }) {
  return (
    <>
      {turn.detections.map((d) => (
        <Mark key={d.seq} kind="attack">
          ATT&amp;CK {clean(str(d.payload, "technique_id"))}
          {str(d.payload, "technique_name") && ` · ${clean(str(d.payload, "technique_name"))}`}
          {` · rule ${clean(str(d.payload, "rule_id"))}`}
        </Mark>
      ))}
      {turn.hauntLevels.map((h) => (
        <Mark key={h.seq} kind="haunt">
          haunt level {num(h.payload, "previous") ?? "?"} → {num(h.payload, "level") ?? "?"}
        </Mark>
      ))}
      {turn.hauntEvents.map((h) => (
        <Mark key={h.seq} kind="haunt">
          <HauntEventText event={h} />
        </Mark>
      ))}
    </>
  );
}

function TurnView({ turn, sessionId }: { turn: Turn; sessionId: string }) {
  const { command } = turn;
  return (
    <Row time={formatClock(command.occurred_at)} testId="turn">
      <div className="flex gap-2">
        <span className="select-none font-mono text-[13px] leading-5 text-accent">$</span>
        <div className="min-w-0 flex-1" data-testid="command-line">
          <TextBlock
            label="command"
            text={str(command.payload, "line")}
            serverCut={command.truncated_fields.includes("line")}
            loadFull={fullFieldLoader(sessionId, command, "line")}
          />
        </div>
      </div>
      <PlainMarks turn={turn} />
      {turn.outputs.map((out) => {
        const status = num(out.payload, "exit_status");
        return (
          <div key={out.seq} className="mt-1" data-testid="output">
            {str(out.payload, "stdout") !== "" && (
              <TextBlock
                label="output"
                text={str(out.payload, "stdout")}
                serverCut={out.truncated_fields.includes("stdout")}
                loadFull={fullFieldLoader(sessionId, out, "stdout")}
              />
            )}
            {str(out.payload, "stderr") !== "" && (
              <TextBlock
                label="error output"
                tone="err"
                text={str(out.payload, "stderr")}
                serverCut={out.truncated_fields.includes("stderr")}
                loadFull={fullFieldLoader(sessionId, out, "stderr")}
              />
            )}
            {status !== null && status !== 0 && (
              <p className="font-mono text-xs text-mute">exit {status}</p>
            )}
          </div>
        );
      })}
    </Row>
  );
}

/** One line for events that are not part of a command turn. Never shows a password or
 * its fingerprint: auth events show the username, method and result only. */
function describeNote(event: SessionEvent): string {
  const p = event.payload;
  switch (event.event_type) {
    case "connect":
      return "connection opened";
    case "auth_attempt": {
      const method = clean(str(p, "method"));
      return `login ${clean(str(p, "result")) || "attempt"} · user "${clean(str(p, "username"))}"${
        method ? ` · ${method}` : ""
      }`;
    }
    case "disconnect":
      return `disconnected${str(p, "reason") ? ` · ${clean(str(p, "reason"))}` : ""}`;
    case "forward_denied":
      return `port forwarding refused · ${clean(str(p, "type"))}`;
    case "limit_rejected":
      return `input rejected as too large${num(p, "bytes") !== null ? ` · ${num(p, "bytes")} bytes` : ""}`;
    case "truncated":
      return "recording truncated";
    case "llm_request":
      return "fallback response generated";
    case "detection":
      return `ATT&CK ${clean(str(p, "technique_id"))} · rule ${clean(str(p, "rule_id"))}`;
    case "haunt_level":
      return `haunt level ${num(p, "previous") ?? "?"} → ${num(p, "level") ?? "?"}`;
    case "haunt_event": {
      const id = clean(str(p, "template_id"));
      const info = hauntTemplate(id);
      return info ? `${info.name}: ${info.description} (${id})` : `haunt event · ${id}`;
    }
    default:
      return clean(event.event_type);
  }
}

function NoteView({ note }: { note: Note }) {
  const { event } = note;
  const marked = ["detection", "haunt_level", "haunt_event"].includes(event.event_type);
  return (
    <Row time={formatClock(event.occurred_at)} testId="note">
      <p
        data-testid="note-text"
        className={`font-mono text-xs leading-5 ${
          marked ? "border-l-2 border-accent pl-3 text-accent" : "text-mute"
        }`}
      >
        {describeNote(event)}
      </p>
    </Row>
  );
}

/** Terminal-style replay of a session: commands and output in order, with haunt events and
 * ATT&CK detections marked at the command that triggered them (R6.6, R6.7). */
export function Timeline({
  events,
  sessionId,
}: {
  events: readonly SessionEvent[];
  sessionId: string;
}) {
  const entries = buildTimeline(events);
  if (entries.length === 0) {
    return <p className="font-mono text-sm text-mute">No events recorded yet.</p>;
  }
  return (
    <div className="space-y-3" data-testid="timeline">
      {entries.map((entry) =>
        entry.kind === "turn" ? (
          <TurnView key={`t${entry.command.seq}`} turn={entry} sessionId={sessionId} />
        ) : (
          <NoteView key={`n${entry.event.seq}`} note={entry} />
        ),
      )}
    </div>
  );
}
