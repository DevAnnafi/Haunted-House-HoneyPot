import { expect, test } from "@playwright/test";
import {
  SESSION_A,
  SESSION_B,
  count,
  dropAfter,
  event,
  installMockApi,
  newState,
  session,
  sse,
} from "./mock-api";

const ROW_A = `[data-session-id="${SESSION_A}"]`;
const ROW_B = `[data-session-id="${SESSION_B}"]`;

function twoSessions() {
  return [
    session({
      session_id: SESSION_A,
      client_ip: "203.0.113.7",
      username: "root",
      command_count: 5,
      current_haunt_level: 2,
      detection_count: 3,
      started_at: "2026-12-01T14:00:00.000Z",
    }),
    session({
      session_id: SESSION_B,
      client_ip: "198.51.100.23",
      username: "admin",
      status: "ended",
      ended_at: "2026-12-01T13:30:00.000Z",
      end_reason: "idle",
      command_count: 12,
      current_haunt_level: 0,
      detection_count: 0,
      started_at: "2026-12-01T13:00:00.000Z",
    }),
  ];
}

test("the overview lists sessions with IP, user, commands, haunt level and detections (R6.2)", async ({
  page,
}) => {
  await installMockApi(page, newState({ sessions: twoSessions() }));
  await page.goto("/");

  const rows = page.getByTestId("session-row");
  await expect(rows).toHaveCount(2);
  // Newest first.
  await expect(rows.nth(0)).toHaveAttribute("data-session-id", SESSION_A);

  const a = page.locator(ROW_A);
  await expect(a).toContainText("203.0.113.7");
  await expect(a).toContainText("root");
  await expect(a).toContainText("2026-12-01 14:00:00");
  await expect(a.getByTestId("command-count")).toHaveText("5");
  await expect(a.getByTestId("detection-count")).toHaveText("3");
  await expect(a.getByTestId("haunt-meter")).toHaveAttribute("data-level", "2");
  await expect(a).toHaveAttribute("data-status", "active");

  const b = page.locator(ROW_B);
  await expect(b.getByTestId("haunt-meter")).toHaveAttribute("data-level", "0");
  await expect(b).toHaveAttribute("data-status", "ended");

  // Ended: the end reason and the fixed duration between start and end.
  await expect(b.getByTestId("ended")).toHaveText("idle");
  await expect(b.getByTestId("duration")).toHaveText("30m 00s");
  // Active: "active" and a running duration (it depends on the clock, so check the shape).
  await expect(a.getByTestId("ended")).toHaveText("active");
  await expect(a.getByTestId("duration")).toHaveText(/^(\d+h \d{2}m \d{2}s|\d+m \d{2}s|\d+s)$/);
  await expect(page.getByRole("columnheader", { name: "Duration" })).toBeVisible();
  await expect(page.getByRole("columnheader", { name: "Ended" })).toBeVisible();
  await expect(page.getByTestId("session-summary")).toHaveText("1 active · 2 shown");
});

test("the haunt indicator is clamped to 0-3", async ({ page }) => {
  await installMockApi(
    page,
    newState({ sessions: [session({ current_haunt_level: 9 })] }),
  );
  await page.goto("/");
  await expect(page.getByTestId("haunt-meter")).toHaveAttribute("data-level", "3");
});

test("an empty overview says so", async ({ page }) => {
  await installMockApi(page, newState());
  await page.goto("/");
  await expect(page.getByText("Nothing yet.")).toBeVisible();
});

test("a stream event updates the row without a reload (R6.3, R6.5)", async ({ page }) => {
  const state = newState({ sessions: twoSessions() });
  state.streams = [
    sse(SESSION_A, event(6, "command", { line: "id" })) +
      sse(SESSION_A, event(7, "haunt_level", { level: 3, previous: 2 })) +
      sse(SESSION_A, event(8, "detection", { rule_id: "DISC-1", technique_id: "T1033" })),
  ];
  await installMockApi(page, state);
  await page.goto("/");

  const a = page.locator(ROW_A);
  await expect(a.getByTestId("command-count")).toHaveText("6");
  await expect(a.getByTestId("haunt-meter")).toHaveAttribute("data-level", "3");
  await expect(a.getByTestId("detection-count")).toHaveText("4");
});

test("the same event delivered twice is counted once", async ({ page }) => {
  const state = newState({ sessions: twoSessions() });
  const same = sse(SESSION_A, event(6, "command", { line: "id" }));
  state.streams = [same + same];
  await installMockApi(page, state);
  await page.goto("/");
  await expect(page.locator(ROW_A).getByTestId("command-count")).toHaveText("6");
  await page.waitForTimeout(300);
  await expect(page.locator(ROW_A).getByTestId("command-count")).toHaveText("6");
});

test("a session that appears on the stream is added to the table", async ({ page }) => {
  const state = newState({ sessions: [twoSessions()[0]!] });
  state.streams = [sse(SESSION_B, event(0, "connect", {}))];
  await installMockApi(page, state);
  // The overview does not know B yet; the stream event makes it fetch B by id.
  const b = twoSessions()[1]!;
  await page.route(`**/api/sessions/${SESSION_B}`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ ...b, status: "active", ended_at: null }),
    }),
  );
  await page.goto("/");
  await expect(page.locator(ROW_B)).toBeVisible();
  await expect(page.locator(ROW_B)).toContainText("198.51.100.23");
});

test("an ended session is marked ended when its disconnect arrives", async ({ page }) => {
  const state = newState({ sessions: twoSessions() });
  state.streams = [sse(SESSION_A, event(9, "disconnect", {}))];
  await installMockApi(page, state);
  await page.goto("/");
  await expect(page.locator(ROW_A)).toHaveAttribute("data-status", "ended");
});

test("after the stream reconnects, the page reloads /api/sessions (R6.13)", async ({ page }) => {
  const state = newState({ sessions: twoSessions() });
  state.streams = [dropAfter(1000)]; // opens, closes at once, the browser retries after 1 s
  await installMockApi(page, state);
  await page.goto("/");
  await expect(page.getByTestId("session-row")).toHaveCount(2);

  // Something changed while the connection was down.
  state.sessions = [{ ...state.sessions[0]!, command_count: 9 }, state.sessions[1]!];
  await expect(page.locator(ROW_A).getByTestId("command-count")).toHaveText("9");
  expect(count(state, "GET", "/api/sessions?")).toBeGreaterThanOrEqual(2);
  expect(count(state, "GET", "/api/stream")).toBeGreaterThanOrEqual(2);
});

test("clicking a session opens its replay", async ({ page }) => {
  const state = newState({
    sessions: twoSessions(),
    events: { [SESSION_A]: [event(0, "connect", {}), event(1, "command", { line: "whoami" })] },
  });
  await installMockApi(page, state);
  await page.goto("/");
  await page.locator(ROW_A).getByRole("link").click();
  await expect(page).toHaveURL(new RegExp(`/session/\\?session_id=${SESSION_A}$`));
  await expect(page.getByTestId("command-line")).toHaveText("whoami");
});

test("detections are grouped by technique (R6.4)", async ({ page }) => {
  const state = newState({
    sessions: twoSessions(),
    detections: [
      {
        detection_id: 3,
        session_id: SESSION_A,
        event_seq: 4,
        rule_id: "DISC-2",
        technique_id: "T1083",
        detected_at: "2026-12-01T14:00:30.000Z",
        trigger_event_type: "command",
        trigger_line: "find / -name '*.pem'",
      },
      {
        detection_id: 2,
        session_id: SESSION_A,
        event_seq: 2,
        rule_id: "CRED-1",
        technique_id: "T1003",
        detected_at: "2026-12-01T14:00:20.000Z",
        trigger_event_type: "command",
        trigger_line: "cat /etc/shadow",
      },
      {
        detection_id: 1,
        session_id: SESSION_B,
        event_seq: 1,
        rule_id: "DISC-1",
        technique_id: "T1083",
        detected_at: "2026-12-01T13:05:00.000Z",
        trigger_event_type: "command",
        trigger_line: "ls -la /etc",
      },
    ],
  });
  await installMockApi(page, state);
  await page.goto("/detections/");

  const groups = page.getByTestId("technique-group");
  await expect(groups).toHaveCount(2);
  // The most frequent technique comes first.
  await expect(groups.nth(0)).toHaveAttribute("data-technique", "T1083");
  await expect(groups.nth(0).getByTestId("detection-row")).toHaveCount(2);
  await expect(groups.nth(0)).toContainText("2 detections · 2 sessions");
  // Newest first inside a group.
  await expect(groups.nth(0).getByTestId("detection-row").nth(0)).toContainText(
    "find / -name '*.pem'",
  );
  await expect(groups.nth(1)).toHaveAttribute("data-technique", "T1003");
  await expect(groups.nth(1)).toContainText("cat /etc/shadow");
  await expect(page.getByTestId("detection-summary")).toHaveText("3 detections · 2 techniques");
});
