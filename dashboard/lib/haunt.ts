// Plain-words names for the haunt event templates (design.md section 7.3, v1 scope).
// Static text written here, never taken from the wire. An ID that is not in this table is
// shown as its ID only.

export interface HauntTemplateInfo {
  name: string;
  description: string;
}

const TEMPLATES = new Map<string, HauntTemplateInfo>([
  ["L1-01", { name: "Unexpected File", description: "A file named .cache.old appeared in the current directory." }],
  ["L1-02", { name: "Timestamp Anomaly", description: "A syslog entry dated minutes in the future showed up." }],
  ["L1-03", { name: "Changing File Size", description: "A file's size changed between two listings although nobody touched it." }],
  ["L2-01", { name: "Command Echo", description: "A file named after the attacker's last command appeared in their home directory." }],
  ["L2-02", { name: "Identity Confusion", description: "whoami answered with a different username." }],
  ["L2-05", { name: "Unexplained Response", description: "A file named .still_here appeared, saying \"You already looked here.\"" }],
  ["L3-01", { name: "Prompt Mutation", description: "The shell prompt showed still_here in place of the directory for a few commands." }],
  ["L3-03", { name: "Session Awareness", description: "A log file reported how long the attacker had been connected." }],
  ["L3-05", { name: "Final Message", description: "A README.last file appeared with the system's final message." }],
]);

export function hauntTemplate(id: string): HauntTemplateInfo | null {
  return TEMPLATES.get(id) ?? null;
}

export const HAUNT_TEMPLATE_IDS: readonly string[] = [...TEMPLATES.keys()];
