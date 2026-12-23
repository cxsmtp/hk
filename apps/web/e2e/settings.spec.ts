import { SETTINGS_GROUPS } from "@/lib/settings-menu";
import { ADMIN, callApi, expect, signIn, test } from "./support/fixtures";
import { measureLayout } from "./support/layout";

/** Settings as the first administrator (Owner): every page of the menu, and the pages that change something. */

test.beforeEach(async ({ page }) => {
  await signIn(page, ADMIN.email, ADMIN.password);
});

type Item = { href: string; label: string; external?: boolean };
const ALL_ITEMS: Item[] = SETTINGS_GROUPS.flatMap((group: { items: Item[] }) => group.items);
// The console's own pages; the Knowledge Center is a link out to docs.cyquake.com (checked below).
const ITEMS = ALL_ITEMS.filter((item) => !item.external);

test("every Settings page opens with its heading, no console errors and no API errors", async ({ page }) => {
  // Every page of settings-menu.mjs, in the menu's order, each opened from the address bar.
  expect(ITEMS.length).toBeGreaterThan(10);
  for (const item of ITEMS) {
    await test.step(item.label, async () => {
      const response = await page.goto(item.href);
      expect(response?.status(), item.href).toBe(200);
      await expect(page.getByRole("heading", { level: 1, name: item.label, exact: true })).toBeVisible();
      // The Settings menu beside it, with this page marked as the one open.
      const nav = page.getByRole("navigation", { name: "Settings" });
      await expect(nav).toHaveAttribute("aria-busy", "false");
      await expect(nav.getByRole("link", { name: item.label, exact: true })).toHaveAttribute("aria-current", "page");
      // Let the page's own requests settle before the next one (the watch fails the test on any error answer).
      await page.waitForLoadState("networkidle");
    });
  }
});

test("the Knowledge Center entry links out to docs.cyquake.com in a new tab", async ({ page }) => {
  await page.goto("/settings/about");
  const nav = page.getByRole("navigation", { name: "Settings" });
  await expect(nav).toHaveAttribute("aria-busy", "false");
  const link = nav.getByRole("link", { name: /Knowledge Center/ });
  await expect(link).toHaveAttribute("href", "https://docs.cyquake.com");
  await expect(link).toHaveAttribute("target", "_blank");
});

test("People: add a person and see them in the list", async ({ page }) => {
  const email = `pat.e2e.${Date.now()}@hawk-e2e.test`;
  await page.goto("/settings/people");
  await expect(page.getByRole("heading", { level: 1, name: "People", exact: true })).toBeVisible();
  await page.locator("#add-toggle").click();
  const form = page.locator("form#add");
  await form.locator("input[name=email]").fill(email);
  await form.locator("input[name=name]").fill("Pat Example");
  await form.locator("input[name=title]").fill("Security Analyst");
  await form.locator("select[name=role]").selectOption("operator");
  await form.locator("input[name=password]").fill("Temporary-Person-2026");
  await form.getByRole("button", { name: "Add person", exact: true }).click();
  await expect(form.locator(".err")).toHaveText("");
  await expect(form.locator(".callout")).toContainText(email);
  // In the list, with their role.
  await page.locator("#q").fill("Pat Example");
  const row = page.locator("tr", { hasText: email });
  await expect(row).toBeVisible();
  await expect(row.locator("select.inline-sel").first()).toHaveValue("operator");
});

test("Roles & permissions shows the permission grid", async ({ page }) => {
  await page.goto("/settings/roles");
  await expect(page.getByRole("heading", { level: 1, name: "Roles & permissions" })).toBeVisible();
  const grid = page.locator("table.matrix");
  await expect(grid).toBeVisible();
  for (const role of ["Owner", "Admin", "Auditor", "Operator", "Viewer"]) {
    await expect(grid.locator("thead th", { hasText: role }).first()).toBeVisible();
  }
  // One tick box per role and permission: Owner's and Admin's locked on, the others' editable.
  const boxes = grid.getByRole("checkbox");
  expect(await boxes.count()).toBeGreaterThan(5 * 10);
  const ownerBoxes = grid.getByRole("checkbox", { name: /^Owner: / });
  expect(await ownerBoxes.count()).toBeGreaterThan(10);
  await expect(ownerBoxes.first()).toBeChecked();
  await expect(ownerBoxes.first()).toBeDisabled();
  await expect(grid.getByRole("checkbox", { name: /^Viewer: / }).first()).toBeEnabled();
});

test("Branding: a new product name shows in the menu", async ({ page }) => {
  const name = `Kestrel ${Date.now() % 100000}`;
  await page.goto("/settings/branding");
  await expect(page.getByRole("heading", { level: 1, name: "Branding" })).toBeVisible();
  const field = page.locator("input[name=appName]");
  await expect(field).not.toHaveValue("");
  const saved = page.waitForResponse((r) => r.url().endsWith("/api/settings/branding") && r.request().method() === "PUT");
  await field.fill(name);
  expect((await saved).status()).toBe(200);
  await expect(page.getByText(/All changes are saved ✓/)).toBeVisible();
  // The menu's head follows at once, and keeps it after a reload (it is the server's setting, not the page's).
  await expect(page.getByRole("link", { name: `${name} home` })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("link", { name: `${name} home` })).toContainText(name);
  await page.goto("/settings/people");
  await expect(page.getByRole("link", { name: `${name} home` })).toContainText(name);
});

test("Two-step sign-in: setting it up shows a QR code", async ({ page }) => {
  await page.goto("/settings/two-step");
  await expect(page.getByRole("heading", { level: 1, name: "Two-step sign-in" })).toBeVisible();
  await page.getByRole("button", { name: "Turn on two-step sign-in" }).click();
  const key = page.locator("[data-ui=two-step-key]");
  await expect(key.getByRole("img", { name: "QR code for your authenticator app" })).toBeVisible();
  const path = key.locator("svg path");
  expect(((await path.getAttribute("d")) || "").length).toBeGreaterThan(100);
  await expect(key.locator("code")).toHaveText(/^[A-Z2-7 ]{16,}$/);
  // Not confirmed with a code, so it stays off.
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Turn on two-step sign-in" })).toBeVisible();
});

test("Licence shows the installation ID and the licence in force, gives the licence request and refuses a file that is not a licence", async ({ page, watch }) => {
  // The refused upload is expected here.
  watch.allow(400, /^\/api\/licence\/import$/);
  await page.goto("/settings/activation");
  await expect(page.getByRole("heading", { level: 1, name: "Licence" })).toBeVisible();
  const status = await callApi(page, "GET", "/licence/status");
  expect(status.status).toBe(200);
  // Its own ID, and the licence the harness uploaded at the start (there is no trial: nothing works without one).
  expect(status.json.installationId).toMatch(/^HK-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/);
  expect(status.json.trial).toBeUndefined();
  expect(status.json.product.active).toBe(true);
  expect(status.json.product.reason).toBe("");
  await expect(page.locator("[data-ui=installation-id] code")).toHaveText(status.json.installationId);
  await expect(page.locator("[data-ui=licence-product]")).toContainText("Hawk AI · Licensed · Until the end of");
  // A year left: no banner.
  await expect(page.locator("[data-ui=licence-banner]")).toHaveCount(0);
  // The server's administrator gets the request and the upload, without the read-only note.
  expect(status.json.canManage).toBe(true);
  const download = page.waitForEvent("download");
  await page.locator("[data-ui=licence-request]").click();
  const file = await download;
  expect(file.suggestedFilename()).toBe(`hawk-ai-${status.json.installationId}.hawkai-request`);
  await expect(page.locator("#licence-file")).toHaveAttribute("accept", ".hawkai");
  await page.locator("#licence-file").setInputFiles({ name: "not-a-licence.hawkai", mimeType: "application/octet-stream", buffer: Buffer.from("{}") });
  await page.getByRole("button", { name: "Upload .hawkai licence" }).click();
  await expect(page.locator("[data-ui=licence-upload] [role=status]")).toHaveText("This file is not a Hawk AI licence.");
  // The licence in force is unchanged.
  expect((await callApi(page, "GET", "/licence")).json.active).toBe(true);
});

test("The deactivation page shows the installation ID and, signed in as the administrator, the upload, on a phone too", async ({ page }) => {
  // The licence has not ended here: the licence's answer is made to say so for this page only.
  await page.route(/\/api\/licence$/, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ active: false, reason: "expired", until: "2026-11-28T12:00:00.000Z", installationId: "HK-TEST-TEST-TEST-TEST", message: "The product has been deactivated. Please contact us at cyquake.com." }),
    }),
  );
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto("/settings/activation");
  const screen = page.locator("[data-ui=licence-deactivated]");
  await expect(screen.getByRole("heading", { level: 1, name: "The product has been deactivated." })).toBeVisible();
  const status = await callApi(page, "GET", "/licence/status");
  await expect(screen.locator("[data-ui=installation-id] code")).toHaveText(status.json.installationId);
  await expect(screen.getByRole("button", { name: "Copy" })).toBeVisible();
  await expect(screen.locator("[data-ui=licence-request]")).toBeVisible();
  await expect(screen.getByRole("button", { name: "Upload .hawkai licence" })).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test("Without a licence every page asks for one (there is no trial), and the administrator can upload it", async ({ page, watch }) => {
  // Without a licence a page's own requests are refused (503) until the licence screen takes over.
  watch.allow(503, /^\/api\//);
  // A server with no licence yet: the licence's answer is made to say so for this page only.
  await page.route(/\/api\/licence$/, (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ active: false, reason: "no_licence", until: "", installationId: "HK-TEST-TEST-TEST-TEST", message: "Hawk AI needs a licence." }),
    }),
  );
  for (const path of ["/", "/settings/activation", "/validation/red-team"]) {
    await page.goto(path);
    const screen = page.locator("[data-ui=licence-deactivated]");
    await expect(screen.getByRole("heading", { level: 1, name: "Hawk AI needs a licence." })).toBeVisible();
    // No feature is shown behind it.
    await expect(page.locator("nav")).toHaveCount(0);
  }
  const screen = page.locator("[data-ui=licence-deactivated]");
  await expect(screen.locator("[data-ui=licence-request]")).toBeVisible();
  await expect(screen.getByRole("button", { name: "Upload .hawkai licence" })).toBeVisible();
});

test("One workspace: its owner is the server's administrator and changes the whole server's settings", async ({ page }) => {
  // The first workspace's owners and admins are the server's administrators (app/core/installation.py): with one
  // workspace nothing is read-only for them.
  const me = await callApi(page, "GET", "/settings/me");
  expect(me.status).toBe(200);
  expect(me.json.installationAdmin).toBe(true);
  await page.goto("/settings/signin");
  await expect(page.getByRole("heading", { level: 1, name: "Sign-in" })).toBeVisible();
  await expect(page.locator("input[name=minLength]")).toBeEnabled();
  await expect(page.locator("[data-ui=server-setting-note]")).toHaveCount(0);
  const compliance = await callApi(page, "GET", "/compliance");
  expect(compliance.status).toBe(200);
  expect(compliance.json.mayChange).toBe(true);
});

test("Compliance → Data requests: record one, open it with its trail, export it, and it fits a phone", async ({ page }) => {
  await page.goto("/settings/compliance");
  await expect(page.getByRole("heading", { level: 1, name: "Compliance" })).toBeVisible();
  const made = await callApi(page, "POST", "/compliance/data-requests", { kind: "access", law: "pdpl", subjectEmail: ADMIN.email, channel: "email" });
  expect(made.status).toBe(201);
  await page.locator("[data-ui=compliance-tab-requests]").click();
  const row = page.locator(`[data-ui=dsr-table] tr[data-request="${made.json.request.id}"]`);
  await expect(row).toContainText("See their data");
  await row.getByRole("button", { name: "Open" }).click();
  const detail = page.locator("[data-ui=dsr-detail]");
  await expect(detail.locator("[data-ui=dsr-timeline]")).toContainText("Recorded");
  const download = page.waitForEvent("download");
  await detail.locator("[data-ui=dsr-export]").click();
  expect((await download).suggestedFilename()).toMatch(/^hawk-data-request-.*-export\.json$/);
  await expect(detail.locator("[data-ui=dsr-timeline]")).toContainText("Export made");
  // From a phone to a laptop, nothing scrolls sideways: the table becomes cards.
  for (const width of [360, 768, 1280]) {
    await page.setViewportSize({ width, height: 820 });
    await page.waitForTimeout(250);
    const report = await measureLayout(page);
    expect(report.pageOverflow, `${width}px`).toBe(0);
    expect(report.sideScrollers.filter((b) => !b.intended), `${width}px`).toEqual([]);
  }
});

test("The menus do not prefetch every page, so a click in Settings' menu opens the page at once", async ({ page }) => {
  // Every page is rendered per request (its CSP nonce): prefetching the ~40 menu links rendered them all on the server
  // at each page view, and a click waited behind them for seconds, looking as if nothing happened (0.3.63).
  const prefetched: string[] = [];
  page.on("request", (request) => {
    if (request.headers()["next-router-prefetch"] || /[?&]_rsc=/.test(request.url())) prefetched.push(new URL(request.url()).pathname);
  });
  await page.goto("/settings/people");
  await expect(page.getByRole("heading", { level: 1, name: "People" })).toBeVisible();
  await page.waitForLoadState("networkidle");
  expect(prefetched, "pages fetched before any click").toEqual([]);
  for (const [label, path, heading] of [["Compliance", "/settings/compliance", "Compliance"], ["Network & proxy", "/settings/network", "Network & proxy"], ["People", "/settings/people", "People"]]) {
    const started = Date.now();
    await page.locator("nav.set-nav").getByRole("link", { name: label, exact: true }).click();
    await page.waitForURL(`**${path}`);
    expect(Date.now() - started, `${label} opened`).toBeLessThan(3000);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
  }
});
