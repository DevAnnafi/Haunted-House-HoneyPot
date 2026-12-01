"use client";

import { useState } from "react";
import { ApiError } from "@/lib/api";
import { clean } from "@/lib/sanitize";

/** Longest preview shown before the "show more" control (R6.14), in lines and characters. */
export const PREVIEW_LINES = 20;
export const PREVIEW_CHARS = 2000;

/**
 * Terminal output as plain text in a monospace block, with a bounded preview (R6.14).
 *
 * `serverCut` is true when the API already cut this field to its own preview; the rest of the
 * text then has to be requested with `loadFull`. Text that arrived whole but is long is
 * previewed here too, so one command cannot push everything else off the screen.
 *
 * The text is rendered as a React text child inside <pre>: never as HTML or Markdown (R6.9).
 */
export function TextBlock({
  text,
  serverCut = false,
  loadFull,
  tone = "out",
  label,
}: {
  text: string;
  serverCut?: boolean;
  loadFull?: () => Promise<string>;
  tone?: "out" | "err";
  label: string;
}) {
  const [full, setFull] = useState<string | null>(null);
  const [expanded, setExpanded] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const shown = clean(full ?? text);
  const lines = shown.split("\n");
  const longByLines = lines.length > PREVIEW_LINES;
  const longByChars = shown.length > PREVIEW_CHARS;
  const overLimit = longByLines || longByChars;
  const needsFetch = serverCut && full === null;

  let preview = shown;
  if (!expanded && overLimit) {
    preview = lines.slice(0, PREVIEW_LINES).join("\n").slice(0, PREVIEW_CHARS);
  }
  const bounded = !expanded && (overLimit || needsFetch);

  const onShowMore = async () => {
    setError(null);
    if (needsFetch) {
      if (!loadFull) return;
      setLoading(true);
      try {
        setFull(await loadFull());
        setExpanded(true);
      } catch (err) {
        setError(err instanceof ApiError ? `Could not load (${err.status})` : "Could not load");
      } finally {
        setLoading(false);
      }
    } else {
      setExpanded(true);
    }
  };

  return (
    <div data-testid={`text-${label}`}>
      <pre
        className={`whitespace-pre-wrap break-words font-mono text-[13px] leading-5 ${
          tone === "err" ? "text-text/70" : "text-text"
        } ${expanded ? "max-h-[32rem] overflow-auto" : ""}`}
      >
        {preview}
        {bounded ? "\n…" : ""}
      </pre>
      {bounded && (
        <button
          type="button"
          onClick={onShowMore}
          disabled={loading}
          className="mt-1 font-mono text-xs text-accent hover:underline disabled:opacity-50"
        >
          {loading ? "Loading…" : needsFetch ? `Show full ${label}` : `Show all ${lines.length} lines`}
        </button>
      )}
      {expanded && overLimit && (
        <button
          type="button"
          onClick={() => setExpanded(false)}
          className="mt-1 font-mono text-xs text-mute hover:underline"
        >
          Collapse
        </button>
      )}
      {error && (
        <p role="alert" className="mt-1 font-mono text-xs text-mute">
          {error}
        </p>
      )}
    </div>
  );
}
