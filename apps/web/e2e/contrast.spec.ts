import fs from "node:fs";
import path from "node:path";

import { expect } from "@playwright/test";

import { ADMIN, signIn, test } from "./support/fixtures";

// Text contrast in the light look (the default), WCAG AA 4.5:1, with axe-core's color-contrast rule. 0.3.56 found
// dark-on-dark banner headings, faded coloured menu text and see-through badges on 84 pages; these pages between them
// carry every kind that failed (the menu on every page, gradient banners, badges, the settings pages' faint text).
const PAGES = ["/dashboard", "/users", "/ai-ecosystem", "/assets", "/shadow-ai", "/policies", "/discovery/scans", "/validate", "/settings/branding", "/settings/updates"];
const AXE = fs.readFileSync(path.join(process.cwd(), "node_modules", "axe-core", "axe.min.js"), "utf8");

test("text has enough contrast in the light look", async ({ page, watch }) => {
  test.setTimeout(PAGES.length * 30_000);
  // The test installation runs without Redis and the worker, so the areas that need them refuse (fail-secure, 503).
  // That is not what this test checks: the pages still draw their text, which is.
  watch.allow(503, /^\/api\/(ai-iam|auditor|simulations|simulation-policies|validation)\//);
  await signIn(page, ADMIN.email, ADMIN.password);
  const failures: string[] = [];
  for (const route of PAGES) {
    await page.goto(route);
    await page.waitForLoadState("networkidle").catch(() => undefined);
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await page.addScriptTag({ content: AXE });
    const found = await page.evaluate(async () => {
      const axe = (window as unknown as { axe: { run: (context: Document, options: object) => Promise<{ violations: { nodes: { html: string; any: { data?: { contrastRatio?: number } }[] }[] }[] }> } }).axe;
      const result = await axe.run(document, { runOnly: { type: "rule", values: ["color-contrast"] }, resultTypes: ["violations"] });
      return result.violations.flatMap((v) => v.nodes.map((n) => `${n.any[0]?.data?.contrastRatio ?? "?"}:1 ${n.html.slice(0, 140)}`));
    });
    failures.push(...found.map((line) => `${route} ${line}`));
  }
  expect(failures, failures.join("\n")).toEqual([]);
});
