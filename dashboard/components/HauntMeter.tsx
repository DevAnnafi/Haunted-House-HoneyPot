import { clampHaunt, MAX_HAUNT_LEVEL } from "@/lib/format";

/** Haunt level as three segments, filled up to the level (0 to 3). */
export function HauntMeter({ level }: { level: number }) {
  const value = clampHaunt(level);
  return (
    <span
      role="img"
      aria-label={`Haunt level ${value} of ${MAX_HAUNT_LEVEL}`}
      data-testid="haunt-meter"
      data-level={value}
      className="inline-flex items-center gap-2"
    >
      <span className="inline-flex gap-1" aria-hidden>
        {Array.from({ length: MAX_HAUNT_LEVEL }, (_, i) => (
          <span
            key={i}
            className={`h-2 w-4 rounded-sm ${i < value ? "bg-accent" : "bg-line"}`}
          />
        ))}
      </span>
      <span aria-hidden className="font-mono text-xs text-mute">
        {value}
      </span>
    </span>
  );
}
