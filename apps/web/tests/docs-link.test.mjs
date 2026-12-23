import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";

import { DOCS_URL, docsUrl, oldGuideRedirects } from "../src/lib/docs.mjs";
import { hawkNextConfig } from "../next.config.mjs";

// The Knowledge Center is Cyquake's site (docs.cyquake.com), not a part of the console (0.3.70): the console links to
// it, and the console's old addresses (/settings/guide/…) go there.
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

test("docsUrl: the first page, a topic, a section", () => {
  assert.equal(DOCS_URL, "https://docs.cyquake.com");
  assert.equal(docsUrl(), "https://docs.cyquake.com");
  assert.equal(docsUrl("licence"), "https://docs.cyquake.com/t/licence");
  assert.equal(docsUrl("integrations", "checkmarx-one"), "https://docs.cyquake.com/t/integrations#checkmarx-one");
});

test("the old Knowledge center addresses redirect to the docs site, short names to their topic first", async () => {
  const redirects = oldGuideRedirects();
  const find = (source) => redirects.find((r) => r.source === source);
  assert.deepEqual(find("/settings/guide"), { source: "/settings/guide", destination: "https://docs.cyquake.com", permanent: true });
  assert.equal(find("/settings/guide/:topic").destination, "https://docs.cyquake.com/t/:topic");
  assert.equal(find("/settings/guide/people").destination, "https://docs.cyquake.com/t/people-and-access");
  assert.equal(find("/settings/guide/value-report").destination, "https://docs.cyquake.com/t/licence");
  // A short name is matched before the catch-all.
  assert.ok(redirects.indexOf(find("/settings/guide/sso")) < redirects.indexOf(find("/settings/guide/:topic")));
  assert.deepEqual(await hawkNextConfig("phase-development-server", undefined, {}).redirects(), redirects);
});

test("the console has no Knowledge center of its own, and its links open the docs site in a new tab", () => {
  for (const path of ["lib/guide", "components/guide", "app/settings/guide"]) assert.ok(!existsSync(new URL(`../src/${path}`, import.meta.url)), path);
  for (const page of ["app/help/page.tsx", "app/settings/help/page.tsx"]) {
    assert.match(source(page), /<a className="btn ghost" href=\{DOCS_URL\} target="_blank" rel="noopener noreferrer" data-guide-link>/);
  }
  assert.match(source("components/jump-to.tsx"), /window\.open\(entry\.href, "_blank", "noopener,noreferrer"\)/);
});
