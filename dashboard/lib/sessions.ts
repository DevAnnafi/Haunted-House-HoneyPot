import { num } from "./timeline";
import type { SessionSummary, StreamMessage } from "./types";

export type SessionMap = Map<string, SessionSummary>;

/**
 * Apply one stream event to the session it belongs to, so the overview changes at once.
 * Pure: returns the same map when the event changes nothing or the session is not loaded.
 * Counts are approximate until the next reload from /api/sessions corrects them.
 */
export function applyEvent(sessions: SessionMap, message: StreamMessage): SessionMap {
  const current = sessions.get(message.session_id);
  if (!current) return sessions;
  const next: SessionSummary = { ...current };
  switch (message.event_type) {
    case "command":
      next.command_count += 1;
      break;
    case "detection":
      next.detection_count += 1;
      break;
    case "haunt_level": {
      const level = num(message.payload, "level");
      if (level !== null) next.current_haunt_level = Math.max(next.current_haunt_level, level);
      break;
    }
    case "disconnect":
      next.status = "ended";
      next.ended_at = message.occurred_at;
      if (typeof message.payload.reason === "string") next.end_reason = message.payload.reason;
      break;
    default:
      return sessions;
  }
  return new Map(sessions).set(message.session_id, next);
}
