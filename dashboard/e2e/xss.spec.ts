import { expect, test, type Page } from "@playwright/test";
import {
  SESSION_A,
  detection,
  event,
  installMockApi,
  newState,
  session,
  sse,
} from "./mock-api";

// R6.9: attacker text is shown as literal text. Each payload would run script, load an
// image, or create an element if it were ever treated as HTML.
const IMG = `<img src=x onerror="window.__xss='img'">`;
const SCRIPT = `<script>window.__xss='script'</script>`;
const SVG = `<svg onload="window.__xss='svg'"></svg>`;
const ANCHOR = `<a href="javascript:window.__xss='a'">click</a>`;
const MARKDOWN = "**bold** _italic_ [link](javascript:window.__xss='md') `code` # heading";
const COMMAND = `echo ${IMG}${SCRIPT}`;
const USERNAME = `<b onmouseover="window.__xss='user'">root</b>`;

declare global {
  interface Window {
    __xss?: string;
  }
}

async function watchForExecution(page: Page): Promise<string[]> {
  const dialogs: string[] = [];
  page.on("dialog", async (dialog) => {
    dialogs.push(dialog.message());
    await dialog.dismiss();
  });
  return dialogs;
}

async function expectNoInjection(page: Page, dialogs: string[]): Promise<void> {
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  expect(dialogs).toEqual([]);
  // Nothing the payloads describe became a real element.
  await expect(page.locator('img[src="x"]')).toHaveCount(0);
  await expect(page.locator("main svg[onload]")).toHaveCount(0);
  await expect(page.locator('a[href^="javascript:"]')).toHaveCount(0);
  await expect(page.locator("main script")).toHaveCount(0);
  await expect(page.locator("main strong, main em, main code")).toHaveCount(0);
}

function hostileState() {
  return newState({
    sessions: [
      session({
        status: "ended",
        username: USERNAME,
        client_version: SCRIPT,
        command_count: 2,
        detection_count: 1,
      }),
    ],
    events: {
      [SESSION_A]: [
        event(0, "command", { line: COMMAND }),
        event(1, "detection", {
          rule_id: IMG,
          technique_id: "T1059",
          technique_name: SVG,
          event_seq: 0,
        }),
        event(2, "output", { stdout: `${SVG}\n${ANCHOR}\n${MARKDOWN}`, stderr: IMG, exit_status: 0 }),
        event(3, "command", { line: MARKDOWN }),
        event(4, "auth_attempt", { username: USERNAME, result: "failure", method: ANCHOR }),
        event(5, "haunt_event", { template_id: IMG }),
      ],
    },
    detections: [
      detection({ rule_id: IMG, technique_id: "T1059", trigger_line: COMMAND, event_seq: 0 }),
    ],
  });
}

test("a hostile recorded command is shown as literal text in the replay (R6.9)", async ({
  page,
}) => {
  const dialogs = await watchForExecution(page);
  await installMockApi(page, hostileState());
  await page.goto(`/session/?session_id=${SESSION_A}`);

  const commands = page.getByTestId("command-line");
  // Exact text, not "contains": every character of the payload is on the page, in place.
  await expect(commands.nth(0)).toHaveText(COMMAND);
  await expect(commands.nth(1)).toHaveText(MARKDOWN);
  const output = page.getByTestId("output").first();
  await expect(output).toContainText(SVG);
  await expect(output).toContainText(ANCHOR);
  await expect(page.getByTestId("mark-attack")).toHaveText(
    `ATT&CK T1059 · ${SVG} · rule ${IMG}`,
  );
  await expect(page.getByTestId("note-text").first()).toHaveText(
    `login failure · user "${USERNAME}" · ${ANCHOR}`,
  );
  await expect(page.getByText(`${USERNAME}`, { exact: false }).first()).toBeVisible();
  // An unrecognised template ID is shown as literal text too.
  await expect(page.getByTestId("haunt-id")).toHaveText(IMG);

  await expectNoInjection(page, dialogs);
});

test("hostile usernames are literal text in the overview", async ({ page }) => {
  const dialogs = await watchForExecution(page);
  await installMockApi(page, hostileState());
  await page.goto("/");
  await expect(page.getByTestId("session-row").locator("td").nth(2)).toHaveText(USERNAME);
  await expectNoInjection(page, dialogs);
});

test("a hostile username arriving on the live stream stays literal", async ({ page }) => {
  const dialogs = await watchForExecution(page);
  const state = hostileState();
  state.streams = [sse(SESSION_A, event(5, "command", { line: COMMAND }))];
  await installMockApi(page, state);
  await page.goto("/");
  await expect(page.getByTestId("command-count")).toHaveText("3");
  await expectNoInjection(page, dialogs);
});

test("the detections table shows the triggering command literally", async ({ page }) => {
  const dialogs = await watchForExecution(page);
  await installMockApi(page, hostileState());
  await page.goto("/detections/");
  await expect(page.getByTestId("detection-row")).toHaveCount(1);
  await expect(page.getByTestId("detection-row").locator("td").nth(2)).toHaveText(IMG);
  await expect(page.getByTestId("detection-row").locator("td").nth(3)).toHaveText(COMMAND);
  await expectNoInjection(page, dialogs);
});

test("a hostile full-text response stays literal after expanding (R6.14)", async ({ page }) => {
  const dialogs = await watchForExecution(page);
  const state = newState({
    sessions: [session({ status: "ended" })],
    events: {
      [SESSION_A]: [
        event(0, "command", { line: "cat evil" }),
        event(1, "output", { stdout: "x".repeat(2000), stderr: "", exit_status: 0 }, ["stdout"]),
      ],
    },
    fullEvents: {
      [`${SESSION_A}:1`]: event(1, "output", {
        stdout: "x".repeat(2000) + SCRIPT + IMG,
        stderr: "",
        exit_status: 0,
      }),
    },
  });
  await installMockApi(page, state);
  await page.goto(`/session/?session_id=${SESSION_A}`);
  await page.getByRole("button", { name: "Show full output" }).click();
  await expect(page.getByTestId("text-output")).toContainText(SCRIPT + IMG);
  await expectNoInjection(page, dialogs);
});
