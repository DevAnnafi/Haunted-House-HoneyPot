// Terminal escape safety for recorded text (R6.10).
//
// Attacker text is shown as React text, which is already inert HTML-wise (R6.9). This removes
// what a terminal would act on, so replayed output cannot repaint the page, hide earlier
// lines, or spoof direction: ANSI/VT escape sequences, other control characters, and bidi
// overrides. Newline and tab are kept.

const ESC = "\u001b";

// Order matters: strings (OSC, DCS, ...) first so their contents are removed with them.
const STRING_SEQUENCES = new RegExp(
  `(?:${ESC}[\\]PX^_]|[\\u009d\\u0090\\u0098\\u009e\\u009f])[^\\u0007${ESC}\\u009c]*(?:\\u0007|${ESC}\\\\|\\u009c)?`,
  "g",
);
const CSI_SEQUENCES = new RegExp(`(?:${ESC}\\[|\\u009b)[0-?]*[ -/]*[@-~]?`, "g");
const SHORT_ESCAPES = new RegExp(`${ESC}[ -/]*[0-~]?`, "g");
// C0 controls except \t (09) and \n (0A); DEL; C1 controls.
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
// Bidi embeddings, overrides and isolates, plus the implicit LRM/RLM/ALM marks.
const BIDI_CONTROLS = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
const LINE_SEPARATORS = /[\u2028\u2029]/g;

export function sanitizeForTerminal(text: string): string {
  return text
    .replace(STRING_SEQUENCES, "")
    .replace(CSI_SEQUENCES, "")
    .replace(SHORT_ESCAPES, "")
    .replace(/\r\n?/g, "\n")
    .replace(LINE_SEPARATORS, "\n")
    .replace(CONTROL_CHARS, "")
    .replace(BIDI_CONTROLS, "");
}

/** Anything the UI shows that came from the wire: coerces to a string, then sanitizes. */
export function clean(value: unknown): string {
  if (value === null || value === undefined) return "";
  return sanitizeForTerminal(typeof value === "string" ? value : String(value));
}
