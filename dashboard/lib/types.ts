// Shapes returned by the dashboard API (api/models.py, api/stream.py).
// Every string here may be attacker-controlled: usernames, client versions, commands, and all
// event payload text. Show it only through lib/sanitize.ts and as React text (R6.9, R6.10).

export type Role = "admin" | "judge";

export interface UserInfo {
  username: string;
  role: Role;
  csrf_token: string;
}

export interface SessionSummary {
  session_id: string;
  client_ip: string;
  client_port: number;
  client_version: string | null;
  started_at: string;
  ended_at: string | null;
  status: "active" | "ended";
  username: string | null;
  auth_succeeded: boolean;
  final_haunt_level: number;
  end_reason: string | null;
  detection_count: number;
  command_count: number;
  current_haunt_level: number;
}

export interface SessionPage {
  items: SessionSummary[];
  next_cursor: string | null;
}

export interface SessionEvent {
  seq: number;
  occurred_at: string;
  event_type: string;
  payload: Record<string, unknown>;
  /** Payload fields cut to a preview (R6.14). Empty when the event is complete. */
  truncated_fields: string[];
}

export interface EventPage {
  items: SessionEvent[];
  next_after_seq: number | null;
}

export interface Detection {
  detection_id: number;
  session_id: string;
  event_seq: number;
  rule_id: string;
  technique_id: string;
  detected_at: string;
  trigger_event_type: string | null;
  trigger_line: string | null;
}

export interface DetectionPage {
  items: Detection[];
  next_cursor: string | null;
}

/** One SSE message: a session event plus the session it belongs to. */
export interface StreamMessage extends SessionEvent {
  session_id: string;
}
