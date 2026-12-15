import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// 0.3.56: the light look turned the text on the decorative gradient banners dark (Users, Assets, Simulations …) but
// left the banners themselves dark, so their headings and buttons were dark on dark. Every gradient with a dark stop
// must have a light version in the generated stylesheet, with no dark stop left in it.
const src = fileURLToPath(new URL("../src", import.meta.url));
const css = readFileSync(join(src, "styles", "light-theme.generated.css"), "utf8");

function files(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : /\.(tsx|ts|mjs)$/.test(e.name) ? [join(dir, e.name)] : []));
}
const lum = (r, g, b) => [r, g, b].map((v) => v / 255).map((s) => (s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4)).reduce((a, v, i) => a + v * [0.2126, 0.7152, 0.0722][i], 0);
const hex = (h) => [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16));
const darkStops = (value) => [
  ...[...value.matchAll(/#([0-9a-fA-F]{6})(?![0-9a-fA-F])/g)].map((m) => hex(m[1])),
  ...[...value.matchAll(/rgba?\((\d+),\s*(\d+),\s*(\d+)/g)].map((m) => [+m[1], +m[2], +m[3]]),
].filter(([r, g, b]) => lum(r, g, b) < 0.02);

test("every dark gradient banner has a light version without dark stops", () => {
  const classes = new Set(files(src).flatMap((f) => [...readFileSync(f, "utf8").matchAll(/(?<![\w-])bg-\[((?:radial|linear)-gradient[^\s"'`]*)\]/g)].filter((m) => darkStops(m[1]).length).map((m) => m[0])));
  assert.ok(classes.size >= 10, `expected the dark gradient banners, found ${classes.size}`);
  for (const cls of classes) {
    const escaped = cls.replace(/[^a-zA-Z0-9_-]/g, (ch) => `\\${ch}`);
    const rule = css.split("\n").find((line) => line.includes(`.${escaped} {`) && line.includes("background-image"));
    assert.ok(rule, `no light version for ${cls}`);
    assert.deepEqual(darkStops(rule.split("background-image:")[1]), [], `dark stop left in ${cls}`);
  }
});
