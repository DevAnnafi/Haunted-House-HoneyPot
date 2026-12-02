// The dashboard must work under the Content-Security-Policy that Caddy sends in production.
// scripts/serve-static.mjs reads that policy from the Caddyfile and sends it on every file,
// so every other spec runs under it too; this one fails loudly if a page breaks it.
import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  SESSION_A,
  detection,
  event,
  installMockApi,
  newState,
  session,
  sse,
} from "./mock-api";

declare global {
  interface Window {
    __cspViolations?: string[];
  }
}

const caddyfile = readFileSync(join(__dirname, "..", "..", "Caddyfile"), "utf8");
const POLICY = caddyfile.match(/^\s*Content-Security-Policy\s+"([^"]+)"/m)?.[1] ?? "";

async function recordViolations(page: Page): Promise<void> {
  await page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      window.__cspViolations?.push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
}

async function violations(page: Page): Promise<string[]> {
  return page.evaluate(() => window.__cspViolations ?? []);
}

test("the policy is read from the Caddyfile and sent on pages", async ({ page }) => {
  expect(POLICY).toContain("default-src 'none'");
  expect(POLICY).toContain("frame-ancestors 'none'");
  expect(POLICY).toContain("object-src 'none'");
  expect(POLICY).not.toContain("unsafe-eval");
  // Only script-src may allow inline code, and nothing may allow remote origins.
  expect(POLICY).not.toMatch(/https?:|\*/);
  expect(POLICY).toMatch(/style-src 'self'(;|$)/);
  const res = await page.request.get("/login/");
  expect(res.headers()["content-security-policy"]).toBe(POLICY);
});

test("the policy is enforced by the browser", async ({ page }) => {
  await recordViolations(page);
  await page.goto("/login/");
  // A request to another origin must be refused by connect-src 'self'.
  const outcome = await page.evaluate(() =>
    fetch("https://example.com/").then(
      () => "allowed",
      () => "blocked",
    ),
  );
  expect(outcome).toBe("blocked");
  expect((await violations(page)).some((v) => v.startsWith("connect-src"))).toBe(true);
});

test("login, overview, replay and detections raise no violations under the policy", async ({
  page,
}) => {
  const errors: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error" && /content security policy|refused to/i.test(m.text())) {
      errors.push(m.text());
    }
  });
  const state = newState({
    loggedIn: false,
    sessions: [session({ status: "ended", command_count: 2 })],
    events: {
      [SESSION_A]: [
        event(0, "command", { line: "cat big" }),
        event(1, "detection", { rule_id: "DISC-1", technique_id: "T1083", event_seq: 0 }),
        event(2, "haunt_event", { template_id: "L2-01", level: 2 }),
        event(3, "output", { stdout: "x".repeat(2000), stderr: "", exit_status: 0 }, ["stdout"]),
      ],
    },
    detections: [detection()],
  });
  state.streams = [sse(SESSION_A, event(4, "command", { line: "id" }))];
  await installMockApi(page, state);
  await recordViolations(page);

  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill("correct-horse-battery");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByTestId("sessions-table")).toBeVisible();
  expect(await violations(page)).toEqual([]);

  // Full page loads of each page, so the inline bootstrap scripts run under the policy.
  for (const path of [`/session/?session_id=${SESSION_A}`, "/detections/", "/"]) {
    await page.goto(path);
    await expect(page.getByTestId("whoami")).toBeVisible();
    expect(await violations(page), path).toEqual([]);
  }

  await page.goto(`/session/?session_id=${SESSION_A}`);
  await expect(page.getByTestId("timeline")).toBeVisible();
  await page.getByRole("button", { name: "Show full output" }).click();
  await page.getByRole("button", { name: "Delete recording…" }).click();
  await expect(page.getByRole("alertdialog")).toBeVisible();

  expect(await violations(page)).toEqual([]);
  expect(errors).toEqual([]);
});
