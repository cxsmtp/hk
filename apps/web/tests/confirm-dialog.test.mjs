import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

// The console asks "Are you sure?" in its own dialog (components/confirm-dialog.tsx), never with the browser's
// window.confirm box.
const SRC = new URL("../src/", import.meta.url).pathname;
const source = (path) => readFileSync(join(SRC, path), "utf8");

function files(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? files(path) : /\.(tsx?|mjs)$/.test(name) ? [path] : [];
  });
}

test("no page or component asks with window.confirm", () => {
  const offenders = files(SRC).filter((path) => /window\.confirm\(|(^|[^.\w])confirm\(\s*[`"']/m.test(readFileSync(path, "utf8")));
  assert.deepEqual(offenders, []);
});

test("the in-app dialog: one host for every page, Esc and a click outside cancel, the focus comes back", () => {
  const dialog = source("components/confirm-dialog.tsx");
  assert.match(dialog, /export function askConfirm\(message: string, options: ConfirmOptions = \{\}\): Promise<boolean>/);
  assert.match(dialog, /role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-text"/);
  assert.match(dialog, /e\.key === "Escape"[\s\S]*onAnswer\(false\)/);
  assert.match(dialog, /e\.target === e\.currentTarget && onAnswer\(false\)/);
  assert.match(dialog, /back\.focus\(\)/);
  assert.match(dialog, /ok\.current\?\.focus\(\)/);
  const layout = source("app/layout.tsx");
  assert.match(layout, /import \{ ConfirmHost \} from "@\/components\/confirm-dialog"/);
  assert.match(layout, /<ConfirmHost \/>/);
});

test("People's Turn access off asks in the dialog, with a red Turn access off button", () => {
  const people = source("app/settings/people/page.tsx");
  assert.ok((people.match(/askConfirm\(`Turn off \$\{u\.name\}'s access\?[^`]*`, \{ confirmLabel: "Turn access off", danger: true \}\)/g) ?? []).length >= 2);
});
