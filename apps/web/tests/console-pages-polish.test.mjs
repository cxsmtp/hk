import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// Sign-in, the account menu, Downloads, the pages a link from an email opens, and each page's one h1.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

test("an empty sign-in form says what is missing and sends nothing", () => {
  const login = source("app/login/page.tsx");
  const submit = login.slice(login.indexOf("async function onSubmit"), login.indexOf("async function onTwoStep"));
  assert.match(submit, /const missing = !email\.trim\(\) \? "Enter your email\." : !password \? "Enter your password\." : "";/);
  assert.ok(submit.indexOf("if (missing)") < submit.indexOf("api.login("), "checked before the request");
});

test("signed in, /login opens the console and Downloads offers the way back to it", () => {
  const login = source("app/login/page.tsx");
  assert.match(login, /const session = getSession\(\);\n    if \(session\?\.tenantId\) router\.replace\(defaultRouteForRole\(session\.userRole\)\);/);
  const downloads = source("app/downloads/page.tsx");
  assert.match(downloads, /if \(session\?\.tenantId\) setBack\(\{ href: defaultRouteForRole\(session\.userRole\), text: "Back to Hawk AI" \}\)/);
  assert.match(downloads, /<Link href=\{back\.href\}[^>]*data-ui="downloads-back">\s*\{back\.text\}/);
});

test("the account menu closes with Escape and gives the focus back to its button", () => {
  const topbar = source("components/topbar.tsx");
  assert.match(topbar, /if \(event\.key !== "Escape"\) return;\n\s+setAccountOpen\(false\);\n\s+accountButtonRef\.current\?\.focus\(\);/);
  assert.match(topbar, /window\.addEventListener\("keydown", onKey\)/);
  assert.match(topbar, /window\.removeEventListener\("keydown", onKey\)/);
  assert.match(topbar, /ref=\{accountButtonRef\}\n\s+onClick=\{\(\) => setAccountOpen/);
});

test("a page opened without its email link's token says it needs the link, not that the link expired", () => {
  const reset = source("app/login/reset/page.tsx");
  const none = reset.slice(reset.indexOf("if (!found)"), reset.indexOf("setToken(found)"));
  assert.match(none, /This page needs the link from your email/);
  assert.doesNotMatch(none, /no longer works/);
  const handsOff = source("app/hands-off/confirm/page.tsx");
  const missing = handsOff.slice(handsOff.indexOf("if (!found)"), handsOff.indexOf("api\n      .describeHandsOffLink"));
  assert.match(missing, /setTitle\(NO_LINK\.title\)/);
  assert.match(handsOff, /const NO_LINK = \{ title: "This page needs the link from your email"/);
  // A link the API refuses is still the expired one.
  assert.match(handsOff, /\.catch\(\(error\) => \{\n\s+setTitle\(EXPIRED\.title\)/);
});

test("each page has one h1 of its own", () => {
  const h1 = (path) => (source(path).match(/<h1[\s>]|<CardTitle as="h1"|<PageHeader[\s\S]*?title=/g) ?? []).length;
  for (const path of ["app/monitoring/page.tsx", "app/discovery/trends/page.tsx", "app/ops/jobs/page.tsx", "app/hands-off/confirm/page.tsx", "app/login/reset/page.tsx"]) assert.ok(h1(path) >= 1, path);
  // The sign-in page's boxes are shown one at a time, each with its title as the h1.
  const login = source("app/login/page.tsx");
  for (const title of ["Create the first administrator", "Recovery codes", "Two-step sign-in", "Forgot your password?", "Enterprise Sign In"]) assert.ok(login.includes(`<CardTitle as="h1">${title}</CardTitle>`), title);
  assert.doesNotMatch(login, /<CardTitle>/);
  const join = source("app/join/page.tsx");
  assert.ok(join.includes('<CardTitle as="h1">Finish joining</CardTitle>') && join.includes('<CardTitle as="h1">Join</CardTitle>'));
  assert.match(source("components/ui/card.tsx"), /as: Tag = "h3"/);
  // Titles that were the same on two pages are told apart, as the navigation names them.
  const title = (path) => /<PageHeader[\s\S]*?title="([^"]+)"/.exec(source(path))?.[1];
  assert.equal(title("app/policies/page.tsx"), "Advanced Policies");
  assert.match(source("components/lifecycle/policy-builder.tsx"), /title="Policies"/);
  assert.equal(title("app/dashboard/page.tsx"), "Executive dashboard");
  assert.match(source("app/dashboard/command-center/page.tsx"), /title="Overview"/);
  assert.equal(title("app/ops/jobs/page.tsx"), "Operations jobs");
  assert.equal(title("app/monitoring/page.tsx"), "Monitoring");
});

test("the approval pages start neutral: no error before anything is entered", () => {
  const board = source("components/agui-oversight-board.tsx");
  assert.doesNotMatch(board, /Runtime record details are unavailable/);
  assert.match(board, /"No record chosen yet\. Enter the affected record's ID below when you decide\."/);
  assert.match(board, /Affected record ID/);
});

test("the auditor export asks for CSV or JSON and downloads that file", () => {
  const page = source("app/auditor/page.tsx");
  assert.doesNotMatch(page, /Export Audit Snapshot \(CSV\/JSON\)/);
  assert.match(page, /exportSnapshot\("csv"\)[^\n]*>Export audit snapshot as CSV</);
  assert.match(page, /exportSnapshot\("json"\)[^\n]*>Export audit snapshot as JSON</);
  assert.match(page, /const path = result\.download_urls\?\.\[format\];/);
  assert.match(page, /api\.downloadAuditorArtifact\(path\)/);
});

test("Deployments says three control methods in the menu, as on its page", () => {
  assert.match(source("lib/navigation.ts"), /label: "Deployments",\n\s+description: "Set up the three control methods"/);
  assert.match(source("components/lifecycle/deploy-workspace.tsx"), /title="Connect the three control methods"/);
});
