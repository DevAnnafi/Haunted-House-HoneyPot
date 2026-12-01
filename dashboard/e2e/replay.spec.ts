import { expect, test } from "@playwright/test";
import {
  CSRF,
  SESSION_A,
  count,
  dropAfter,
  event,
  installMockApi,
  newState,
  session,
  sse,
  startSseServer,
} from "./mock-api";

const URL_A = `/session/?session_id=${SESSION_A}`;

function recordedSession() {
  return [
    event(0, "connect", {}),
    event(1, "auth_attempt", {
      username: "root",
      result: "success",
      method: "password",
      fingerprint: "FINGERPRINT-SHOULD-NOT-SHOW",
      password: "PASSWORD-SHOULD-NOT-SHOW",
    }),
    event(2, "command", { line: "ls -la /etc" }),
    event(3, "detection", {
      rule_id: "DISC-1",
      technique_id: "T1083",
      technique_name: "File and Directory Discovery",
      event_seq: 2,
    }),
    event(4, "output", { stdout: "passwd\nshadow\n", stderr: "", exit_status: 0 }),
    event(5, "command", { line: "cat /etc/shadow" }),
    event(6, "detection", { rule_id: "CRED-1", technique_id: "T1003", event_seq: 5 }),
    event(7, "haunt_level", { level: 1, previous: 0 }),
    event(8, "haunt_event", { template_id: "L2-01", level: 2 }),
    event(9, "output", { stdout: "", stderr: "cat: /etc/shadow: Permission denied\n", exit_status: 1 }),
    event(10, "disconnect", { reason: "disconnect" }),
  ];
}

function setup(overrides = {}) {
  return newState({
    sessions: [
      session({
        status: "ended",
        ended_at: "2026-12-01T14:05:00.000Z",
        end_reason: "disconnect",
        command_count: 2,
        detection_count: 2,
        current_haunt_level: 1,
      }),
    ],
    events: { [SESSION_A]: recordedSession() },
    ...overrides,
  });
}

test("the replay shows commands and output in order (R6.6, R6.7)", async ({ page }) => {
  await installMockApi(page, setup());
  await page.goto(URL_A);

  await expect(page.getByTestId("session-title")).toHaveText(SESSION_A);
  const turns = page.getByTestId("turn");
  await expect(turns).toHaveCount(2);
  await expect(turns.nth(0).getByTestId("command-line")).toHaveText("ls -la /etc");
  await expect(turns.nth(0).getByTestId("output")).toHaveText("passwd\nshadow\n");
  await expect(turns.nth(1).getByTestId("command-line")).toHaveText("cat /etc/shadow");
  await expect(turns.nth(1).getByTestId("output")).toContainText(
    "cat: /etc/shadow: Permission denied",
  );
  await expect(turns.nth(1).getByTestId("output")).toContainText("exit 1");

  // Auth and connection events are listed too.
  const notes = page.getByTestId("note-text");
  await expect(notes.nth(0)).toHaveText("connection opened");
  await expect(notes.nth(1)).toHaveText('login success · user "root" · password');
  await expect(notes.nth(2)).toHaveText("disconnected · disconnect");
});

test("detections and haunt events are marked at the command that triggered them (R6.4, R6.5)", async ({
  page,
}) => {
  await installMockApi(page, setup());
  await page.goto(URL_A);

  const first = page.getByTestId("turn").nth(0);
  await expect(first.getByTestId("mark-attack")).toHaveCount(1);
  await expect(first.getByTestId("mark-attack")).toHaveText(
    "ATT&CK T1083 · File and Directory Discovery · rule DISC-1",
  );
  await expect(first.getByTestId("mark-haunt")).toHaveCount(0);

  const second = page.getByTestId("turn").nth(1);
  await expect(second.getByTestId("mark-attack")).toHaveText("ATT&CK T1003 · rule CRED-1");
  await expect(second.getByTestId("mark-haunt")).toHaveText([
    "haunt level 0 → 1",
    "Command Echo: A file named after the attacker's last command appeared in their home directory. L2-01 · level 2",
  ]);
  // The name and description come first; the ID is small text after them.
  const event = second.getByTestId("mark-haunt").nth(1);
  await expect(event.getByTestId("haunt-name")).toHaveText("Command Echo");
  await expect(event.getByTestId("haunt-id")).toHaveText("L2-01 · level 2");
});

const ALL_TEMPLATES: [string, string, string][] = [
  ["L1-01", "Unexpected File", "A file named .cache.old appeared in the current directory."],
  ["L1-02", "Timestamp Anomaly", "A syslog entry dated minutes in the future showed up."],
  [
    "L1-03",
    "Changing File Size",
    "A file's size changed between two listings although nobody touched it.",
  ],
  [
    "L2-01",
    "Command Echo",
    "A file named after the attacker's last command appeared in their home directory.",
  ],
  ["L2-02", "Identity Confusion", "whoami answered with a different username."],
  [
    "L2-05",
    "Unexplained Response",
    'A file named .still_here appeared, saying "You already looked here."',
  ],
  [
    "L3-01",
    "Prompt Mutation",
    "The shell prompt showed still_here in place of the directory for a few commands.",
  ],
  ["L3-03", "Session Awareness", "A log file reported how long the attacker had been connected."],
  ["L3-05", "Final Message", "A README.last file appeared with the system's final message."],
];

test("all 9 haunt templates are shown by name and description, with the ID in small text", async ({
  page,
}) => {
  const events = ALL_TEMPLATES.flatMap(([id], i) => [
    event(i * 2, "command", { line: `cmd${i}` }),
    event(i * 2 + 1, "haunt_event", { template_id: id, level: Number(id[1]) }),
  ]);
  await installMockApi(page, setup({ events: { [SESSION_A]: events } }));
  await page.goto(URL_A);

  const marks = page.getByTestId("mark-haunt");
  await expect(marks).toHaveCount(9);
  for (const [i, [id, name, description]] of ALL_TEMPLATES.entries()) {
    const mark = marks.nth(i);
    await expect(mark.getByTestId("haunt-name")).toHaveText(name);
    await expect(mark.getByTestId("haunt-description")).toHaveText(`: ${description}`);
    await expect(mark.getByTestId("haunt-id")).toContainText(id);
  }
});

test("an unknown haunt template shows only its ID", async ({ page }) => {
  const events = [
    event(0, "command", { line: "ls" }),
    event(1, "haunt_event", { template_id: "L9-99", level: 3 }),
  ];
  await installMockApi(page, setup({ events: { [SESSION_A]: events } }));
  await page.goto(URL_A);
  const mark = page.getByTestId("mark-haunt");
  await expect(mark.getByTestId("haunt-name")).toHaveText("Haunt event");
  await expect(mark.getByTestId("haunt-description")).toHaveCount(0);
  await expect(mark.getByTestId("haunt-id")).toHaveText("L9-99 · level 3");
});

test("the replay header draws the haunt level with the 0-3 indicator", async ({ page }) => {
  await installMockApi(page, setup());
  await page.goto(URL_A);
  const meter = page.getByRole("img", { name: "Haunt level 1 of 3" });
  await expect(meter).toBeVisible();
  await expect(meter).toHaveAttribute("data-level", "1");
});

test("the header names the product", async ({ page }) => {
  await installMockApi(page, setup());
  await page.goto(URL_A);
  await expect(page.getByRole("link", { name: "Haunted House Honeypot" })).toBeVisible();
});

test("a detection is attached by event_seq even if it is recorded later", async ({ page }) => {
  const events = [
    event(0, "command", { line: "whoami" }),
    event(1, "command", { line: "uname -a" }),
    event(2, "detection", { rule_id: "DISC-9", technique_id: "T1033", event_seq: 0 }),
  ];
  await installMockApi(page, setup({ events: { [SESSION_A]: events } }));
  await page.goto(URL_A);
  await expect(page.getByTestId("turn").nth(0).getByTestId("mark-attack")).toHaveCount(1);
  await expect(page.getByTestId("turn").nth(1).getByTestId("mark-attack")).toHaveCount(0);
});

test("session facts are shown, and passwords never are", async ({ page }) => {
  await installMockApi(page, setup());
  await page.goto(URL_A);
  await expect(page.getByText("203.0.113.7:51234")).toBeVisible();
  await expect(page.getByTestId("session-status")).toHaveText("ended · disconnect");
  await expect(page.getByTestId("haunt-meter")).toHaveAttribute("data-level", "1");

  const html = await page.content();
  expect(html).not.toContain("FINGERPRINT-SHOULD-NOT-SHOW");
  expect(html).not.toContain("PASSWORD-SHOULD-NOT-SHOW");
});

test("terminal escape sequences are removed from replayed output (R6.10)", async ({ page }) => {
  const events = [
    event(0, "command", { line: "echo \u001b]0;pwned\u0007hi" }),
    event(1, "output", {
      stdout: "\u001b[31mred\u001b[0m \u001b[2Jclear \u202Eevil\u0000\r\nnext",
      stderr: "",
      exit_status: 0,
    }),
  ];
  await installMockApi(page, setup({ events: { [SESSION_A]: events } }));
  await page.goto(URL_A);
  await expect(page.getByTestId("command-line")).toHaveText("echo hi");
  await expect(page.getByTestId("output")).toHaveText("red clear evil\nnext");
});

test("long output is a preview with an expand control that asks the API (R6.14)", async ({
  page,
}) => {
  const preview = "A".repeat(2000);
  const full = "A".repeat(2000) + "\nTAIL-OF-THE-OUTPUT";
  const events = [
    event(0, "command", { line: "cat big.log" }),
    event(1, "output", { stdout: preview, stderr: "", exit_status: 0 }, ["stdout"]),
  ];
  const state = setup({
    events: { [SESSION_A]: events },
    fullEvents: {
      [`${SESSION_A}:1`]: event(1, "output", { stdout: full, stderr: "", exit_status: 0 }),
    },
  });
  await installMockApi(page, state);
  await page.goto(URL_A);

  const out = page.getByTestId("text-output");
  await expect(out).toContainText("AAAA");
  await expect(out).not.toContainText("TAIL-OF-THE-OUTPUT");
  expect(count(state, "GET", `/api/sessions/${SESSION_A}/events/1`)).toBe(0);

  await out.getByRole("button", { name: "Show full output" }).click();
  await expect(out).toContainText("TAIL-OF-THE-OUTPUT");
  expect(count(state, "GET", `/api/sessions/${SESSION_A}/events/1`)).toBe(1);
  await expect(out.getByRole("button", { name: "Collapse" })).toBeVisible();
});

test("output with many lines is also bounded on screen (R6.14)", async ({ page }) => {
  const lines = Array.from({ length: 80 }, (_, i) => `line ${i}`).join("\n");
  const events = [
    event(0, "command", { line: "seq 80" }),
    event(1, "output", { stdout: lines, stderr: "", exit_status: 0 }),
  ];
  await installMockApi(page, setup({ events: { [SESSION_A]: events } }));
  await page.goto(URL_A);

  const out = page.getByTestId("text-output");
  await expect(out).toContainText("line 19");
  await expect(out).not.toContainText("line 20");
  await out.getByRole("button", { name: "Show all 80 lines" }).click();
  await expect(out).toContainText("line 79");
});

test("a failed full-text request is reported and the preview stays", async ({ page }) => {
  const events = [
    event(0, "command", { line: "cat big.log" }),
    event(1, "output", { stdout: "B".repeat(2000), stderr: "", exit_status: 0 }, ["stdout"]),
  ];
  await installMockApi(page, setup({ events: { [SESSION_A]: events } }));
  await page.route(`**/api/sessions/${SESSION_A}/events/1`, (route) =>
    route.fulfill({ status: 404, contentType: "application/json", body: '{"detail":"event not found"}' }),
  );
  await page.goto(URL_A);
  await page.getByRole("button", { name: "Show full output" }).click();
  await expect(page.getByText("Could not load (404)")).toBeVisible();
  await expect(page.getByTestId("text-output")).toContainText("BBBB");
});

test("the replay stream is per session and resumes with Last-Event-ID (R6.13)", async ({
  page,
}) => {
  const state = setup({ sessions: [session({ status: "active" })] });
  state.events[SESSION_A] = [event(0, "connect", {}), event(1, "command", { line: "uptime" })];
  // A real SSE server stands in for /api/stream, because the Last-Event-ID header is added
  // by the browser and is not visible on routed (fulfilled) requests. The first connection
  // delivers seq 2 and closes; the browser reconnects by itself after 300 ms.
  const server = await startSseServer([
    sse(SESSION_A, event(2, "command", { line: "pwd" }), { retry: 300 }),
    dropAfter(60000),
  ]);
  const streamUrls: string[] = [];
  try {
    await installMockApi(page, state);
    await page.route("**/api/stream**", (route) => {
      const url = new URL(route.request().url());
      streamUrls.push(url.pathname + url.search);
      return route.continue({ url: `${server.origin}${url.pathname}${url.search}` });
    });
    await page.goto(URL_A);

    await expect(page.getByTestId("command-line")).toHaveText(["uptime", "pwd"]);
    await expect.poll(() => server.lastEventIds.length).toBeGreaterThanOrEqual(2);

    // The per-session stream URL is used, with no resume id on the first connection and the
    // last id the browser saw on the reconnect.
    expect(streamUrls[0]).toBe(`/api/stream?session_id=${SESSION_A}`);
    expect(server.lastEventIds[0]).toBeUndefined();
    expect(server.lastEventIds[1]).toBe("2");
  } finally {
    server.close();
  }
});

test("a live event appears once even if history and stream both carry it", async ({ page }) => {
  const state = setup({ sessions: [session({ status: "active" })] });
  state.events[SESSION_A] = [event(0, "command", { line: "uptime" })];
  state.streams = [sse(SESSION_A, event(0, "command", { line: "uptime" }))];
  await installMockApi(page, state);
  await page.goto(URL_A);
  await expect(page.getByTestId("command-line")).toHaveText(["uptime"]);
  await page.waitForTimeout(300);
  await expect(page.getByTestId("command-line")).toHaveCount(1);
});

test("an unknown or malformed session id shows not found", async ({ page }) => {
  await installMockApi(page, setup());
  await page.goto("/session/?session_id=33333333-3333-4333-8333-333333333333");
  await expect(page.getByText("Session not found.")).toBeVisible();
  await page.goto("/session/?session_id=../../etc/passwd");
  await expect(page.getByText("Session not found.")).toBeVisible();
  await page.goto("/session/");
  await expect(page.getByText("Session not found.")).toBeVisible();
});

test.describe("deleting a recording", () => {
  test("an admin must confirm, and the request carries the CSRF token from /api/me", async ({
    page,
  }) => {
    const state = setup();
    await installMockApi(page, state);
    await page.goto(URL_A);

    await page.getByRole("button", { name: "Delete recording…" }).click();
    const dialog = page.getByRole("alertdialog");
    await expect(dialog).toContainText("This cannot be undone");
    expect(state.deleted).toEqual([]);

    // Cancel: nothing is sent.
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toHaveCount(0);
    expect(count(state, "DELETE", "/api/sessions")).toBe(0);

    await page.getByRole("button", { name: "Delete recording…" }).click();
    await page.getByRole("button", { name: "Delete permanently" }).click();
    await expect(page).toHaveURL(/\/$/);
    expect(state.deleted).toEqual([SESSION_A]);
    const del = state.requests.find((r) => r.method === "DELETE");
    expect(del?.headers["x-csrf-token"]).toBe(CSRF);
  });

  test("an active session cannot be deleted (409 is explained)", async ({ page }) => {
    const state = setup({ sessions: [session({ status: "active" })] });
    await installMockApi(page, state);
    await page.route(`**/api/sessions/${SESSION_A}`, (route) =>
      route.request().method() === "DELETE"
        ? route.fulfill({
            status: 409,
            contentType: "application/json",
            body: JSON.stringify({ detail: "session is still active" }),
          })
        : route.fallback(),
    );
    await page.goto(URL_A);
    await page.getByRole("button", { name: "Delete recording…" }).click();
    await page.getByRole("button", { name: "Delete permanently" }).click();
    await expect(page.locator('p[role="alert"]')).toContainText("still active");
    await expect(page).toHaveURL(/session/);
  });

  test("a judge has no delete control (R6.16)", async ({ page }) => {
    await installMockApi(page, setup({ role: "judge", username: "jules" }));
    await page.goto(URL_A);
    await expect(page.getByTestId("whoami")).toHaveText("jules · judge");
    await expect(page.getByTestId("command-line").first()).toBeVisible();
    await expect(page.getByRole("button", { name: /Delete/ })).toHaveCount(0);
  });
});
