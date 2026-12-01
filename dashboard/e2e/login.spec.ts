import { expect, test } from "@playwright/test";
import { CSRF, PASSWORD, count, installMockApi, newState, session, SESSION_A } from "./mock-api";

test("an anonymous visitor is sent to the login page (R6.1)", async ({ page }) => {
  const state = newState({ loggedIn: false });
  await installMockApi(page, state);
  await page.goto("/");
  await expect(page).toHaveURL(/\/login\/$/);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  // Nothing was requested beyond the login check: no telemetry for an anonymous visitor.
  expect(count(state, "GET", "/api/sessions")).toBe(0);
});

test("protected pages also send an anonymous visitor to login", async ({ page }) => {
  await installMockApi(page, newState({ loggedIn: false }));
  await page.goto(`/session/?session_id=${SESSION_A}`);
  await expect(page).toHaveURL(/\/login\/$/);
  await page.goto("/detections/");
  await expect(page).toHaveURL(/\/login\/$/);
});

test("a wrong password shows an error, stays on the page, and clears the field", async ({
  page,
}) => {
  await installMockApi(page, newState({ loggedIn: false }));
  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator('p[role="alert"]')).toHaveText("Invalid username or password.");
  await expect(page).toHaveURL(/\/login\/$/);
  await expect(page.getByLabel("Password")).toHaveValue("");
});

test("the password field hides what is typed", async ({ page }) => {
  await installMockApi(page, newState({ loggedIn: false }));
  await page.goto("/login/");
  await expect(page.getByLabel("Password")).toHaveAttribute("type", "password");
});

test("a rate-limited login explains the wait", async ({ page }) => {
  await installMockApi(page, newState({ loggedIn: false }));
  await page.route("**/api/login", (route) =>
    route.fulfill({
      status: 429,
      headers: { "retry-after": "600", "content-type": "application/json" },
      body: JSON.stringify({ detail: "too many failed logins" }),
    }),
  );
  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill("x");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator('p[role="alert"]')).toHaveText("Too many failed attempts. Try again in 10 min.");
});

test("login reaches the overview and the CSRF token comes from /api/me", async ({ page }) => {
  const state = newState({ loggedIn: false, sessions: [session()] });
  await installMockApi(page, state);
  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByTestId("whoami")).toHaveText("ada · admin");
  expect(count(state, "GET", "/api/me")).toBeGreaterThanOrEqual(2); // once on load, once after login

  // Log out: the request must carry the token from /api/me, not the one in the login reply.
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/login\/$/);
  const logout = state.requests.find((r) => r.method === "POST" && r.path === "/api/logout");
  expect(logout?.headers["x-csrf-token"]).toBe(CSRF);
});

test("an already signed-in visitor skips the login page", async ({ page }) => {
  await installMockApi(page, newState());
  await page.goto("/login/");
  await expect(page).toHaveURL(/\/$/);
});

test("the password never appears on any page after login", async ({ page }) => {
  await installMockApi(page, newState({ loggedIn: false, sessions: [session()] }));
  await page.goto("/login/");
  await page.getByLabel("Username").fill("ada");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByTestId("sessions-table")).toBeVisible();
  expect(await page.content()).not.toContain(PASSWORD);
});
