import type { Detection } from "./types";

export interface Group {
  technique: string;
  items: Detection[];
  sessions: number;
}

/** Group detections by technique, most frequent first. Newest first inside each group. */
export function groupByTechnique(items: readonly Detection[]): Group[] {
  const byTechnique = new Map<string, Detection[]>();
  for (const d of items) {
    const list = byTechnique.get(d.technique_id) ?? [];
    list.push(d);
    byTechnique.set(d.technique_id, list);
  }
  return [...byTechnique.entries()]
    .map(([technique, list]) => ({
      technique,
      items: list.sort((a, b) => b.detection_id - a.detection_id),
      sessions: new Set(list.map((d) => d.session_id)).size,
    }))
    .sort((a, b) => b.items.length - a.items.length || a.technique.localeCompare(b.technique));
}
