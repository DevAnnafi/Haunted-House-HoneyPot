// Pure tests (no browser): terminal escape stripping (R6.10), the timeline builder, and a
// source scan that keeps raw-HTML rendering out of the dashboard (R6.9).
import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { formatDuration } from "../lib/format";
import { HAUNT_TEMPLATE_IDS, hauntTemplate } from "../lib/haunt";
import { applyEvent } from "../lib/sessions";
import { sanitizeForTerminal } from "../lib/sanitize";
import { buildTimeline, mergeEvents } from "../lib/timeline";
import type { SessionEvent, SessionSummary, StreamMessage } from "../lib/types";

const ESC = "\u001b";

test.describe("sanitizeForTerminal (R6.10)", () => {
  const cases: [string, string, string][] = [
    ["colors", `${ESC}[31mred${ESC}[0m`, "red"],
    ["cursor and clear", `a${ESC}[2J${ESC}[1;1Hb`, "ab"],
    ["OSC title ended by BEL", `x${ESC}]0;pwned\u0007y`, "xy"],
    ["OSC title ended by ST", `x${ESC}]0;pwned${ESC}\\y`, "xy"],
    ["OSC 8 hyperlink", `${ESC}]8;;http://evil\u0007link${ESC}]8;;\u0007`, "link"],
    ["unterminated OSC", `ok${ESC}]0;never ends`, "ok"],
    ["DCS string", `a${ESC}Pq#0;2;0;0;0${ESC}\\b`, "ab"],
    ["two-character escape", `a${ESC}7b${ESC}8c`, "abc"],
    ["8-bit CSI", "a\u009b31mb", "ab"],
    ["bell and backspace", "a\u0007\u0008b", "ab"],
    ["NUL and DEL", "a\u0000b\u007fc", "abc"],
    ["CRLF and lone CR", "a\r\nb\rc", "a\nb\nc"],
    ["line separators", "a\u2028b\u2029c", "a\nb\nc"],
    ["bidi override", "a\u202Eb\u2066c\u200Fd", "abcd"],
    ["tab and newline kept", "a\tb\nc", "a\tb\nc"],
    ["plain text kept", "ls -la /etc <b>&amp;</b> é ✓", "ls -la /etc <b>&amp;</b> é ✓"],
  ];
  for (const [name, input, expected] of cases) {
    test(name, () => {
      expect(sanitizeForTerminal(input)).toBe(expected);
    });
  }

  test("random strings never keep a control character (property)", () => {
    const alphabet = [
      ESC, "[", "]", "\\", "P", "X", "^", "_", "\u0007", "\u0000", "\u0008", "\r", "\n", "\t",
      "\u009b", "\u009d", "\u009c", "\u007f", "\u202e", "\u2066", "\u2028", ";", "?", "0", "1",
      "m", "J", "H", " ", "a", "Z", "é", "<", ">",
    ];
    let seed = 12345;
    const next = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff);
    // eslint-disable-next-line no-control-regex
    const forbidden = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\u2028\u2029]/;
    for (let i = 0; i < 5000; i++) {
      let s = "";
      const length = next() % 40;
      for (let j = 0; j < length; j++) s += alphabet[next() % alphabet.length];
      const out = sanitizeForTerminal(s);
      expect(forbidden.test(out), JSON.stringify(s)).toBe(false);
      expect(sanitizeForTerminal(out)).toBe(out); // idempotent
    }
  });
});

function ev(seq: number, event_type: string, payload: Record<string, unknown> = {}): SessionEvent {
  return { seq, occurred_at: "2026-12-01T14:00:00.000Z", event_type, payload, truncated_fields: [] };
}

test.describe("timeline", () => {
  test("groups everything after a command under it", () => {
    const entries = buildTimeline([
      ev(3, "output"),
      ev(1, "command", { line: "a" }),
      ev(2, "detection", { event_seq: 1 }),
      ev(4, "command", { line: "b" }),
      ev(5, "haunt_level", { level: 1, previous: 0 }),
    ]);
    expect(entries.map((e) => e.kind)).toEqual(["turn", "turn"]);
    const [a, b] = entries;
    if (a?.kind !== "turn" || b?.kind !== "turn") throw new Error("expected turns");
    expect(a.detections.map((d) => d.seq)).toEqual([2]);
    expect(a.outputs.map((o) => o.seq)).toEqual([3]);
    expect(b.hauntLevels.map((h) => h.seq)).toEqual([5]);
  });

  test("events before any command stand alone", () => {
    const entries = buildTimeline([ev(0, "connect"), ev(1, "haunt_level", { level: 1 })]);
    expect(entries.map((e) => e.kind)).toEqual(["note", "note"]);
  });

  test("merging by seq ignores arrival order and repeats", () => {
    const first = mergeEvents(new Map(), [ev(2, "command"), ev(0, "connect")]);
    const second = mergeEvents(first, [ev(1, "command"), ev(2, "command"), ev(0, "connect")]);
    expect([...second.keys()].sort()).toEqual([0, 1, 2]);
  });

  test("a preview never replaces the complete event", () => {
    const full = ev(1, "output", { stdout: "full text" });
    const preview = { ...ev(1, "output", { stdout: "full" }), truncated_fields: ["stdout"] };
    expect(mergeEvents(new Map([[1, full]]), [preview]).get(1)).toBe(full);
  });
});

test.describe("formatDuration", () => {
  const t = (s: string) => `2026-12-01T${s}.000Z`;
  test("formats seconds, minutes and hours", () => {
    expect(formatDuration(t("14:00:00"), t("14:00:09"))).toBe("9s");
    expect(formatDuration(t("14:00:00"), t("14:04:12"))).toBe("4m 12s");
    expect(formatDuration(t("14:00:00"), t("15:02:03"))).toBe("1h 02m 03s");
  });
  test("an open session runs until now", () => {
    expect(formatDuration(t("14:00:00"), null, Date.parse(t("14:00:30")))).toBe("30s");
  });
  test("missing, invalid or reversed times give a dash", () => {
    expect(formatDuration(null, null)).toBe("-");
    expect(formatDuration("nonsense", null)).toBe("-");
    expect(formatDuration(t("14:00:10"), t("14:00:00"))).toBe("-");
  });
});

test("every v1 haunt template has a name and a description", () => {
  expect(HAUNT_TEMPLATE_IDS).toEqual([
    "L1-01", "L1-02", "L1-03", "L2-01", "L2-02", "L2-05", "L3-01", "L3-03", "L3-05",
  ]);
  for (const id of HAUNT_TEMPLATE_IDS) {
    const info = hauntTemplate(id);
    expect(info?.name, id).toBeTruthy();
    expect(info?.description.length ?? 0, id).toBeGreaterThan(20);
  }
  expect(hauntTemplate("__proto__")).toBeNull();
  expect(hauntTemplate("constructor")).toBeNull();
});

test.describe("applyEvent", () => {
  const base: SessionSummary = {
    session_id: "s1",
    client_ip: "203.0.113.7",
    client_port: 1,
    client_version: null,
    started_at: "2026-12-01T14:00:00.000Z",
    ended_at: null,
    status: "active",
    username: "root",
    auth_succeeded: true,
    final_haunt_level: 0,
    end_reason: null,
    detection_count: 0,
    command_count: 0,
    current_haunt_level: 2,
  };
  const msg = (event_type: string, payload: Record<string, unknown> = {}): StreamMessage => ({
    ...ev(1, event_type, payload),
    session_id: "s1",
  });

  test("counts commands and detections, and never lowers the haunt level", () => {
    let map = new Map([["s1", base]]);
    map = applyEvent(map, msg("command"));
    map = applyEvent(map, msg("detection"));
    map = applyEvent(map, msg("haunt_level", { level: 1 }));
    expect(map.get("s1")).toMatchObject({
      command_count: 1,
      detection_count: 1,
      current_haunt_level: 2,
    });
    map = applyEvent(map, msg("haunt_level", { level: 3 }));
    expect(map.get("s1")?.current_haunt_level).toBe(3);
  });

  test("ignores sessions it does not know and event types that change nothing", () => {
    const map = new Map([["s1", base]]);
    expect(applyEvent(map, { ...msg("command"), session_id: "other" })).toBe(map);
    expect(applyEvent(map, msg("output"))).toBe(map);
  });
});

test("no source file renders raw HTML or Markdown (R6.9)", () => {
  const root = join(__dirname, "..");
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (/\.(ts|tsx)$/.test(name)) files.push(full);
    }
  };
  for (const dir of ["app", "components", "lib"]) walk(join(root, dir));
  expect(files.length).toBeGreaterThan(5);
  const banned = /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new Function|react-markdown|markdown-it|rehype|dompurify/i;
  for (const file of files) {
    expect(banned.test(readFileSync(file, "utf8")), file).toBe(false);
  }
});
