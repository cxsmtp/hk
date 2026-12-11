import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// Each page asks for its data once per visit: a loader that depends on what it loads gets a new identity once the
// first answer is stored, and the effect that runs it fires a second time (the test report's D-023).
const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

/** The dependency list of the useCallback that starts with ``const <name> = useCallback(``. */
function callbackDeps(text, name) {
  const start = text.indexOf(`const ${name} = useCallback(`);
  assert.ok(start >= 0, `${name} is a useCallback`);
  let depth = 0;
  for (let index = text.indexOf("(", start); index < text.length; index += 1) {
    const char = text[index];
    if (char === "(") depth += 1;
    if (char === ")") {
      depth -= 1;
      if (depth === 0) {
        const body = text.slice(start, index);
        return body.slice(body.lastIndexOf("[")).replace(/\s+/g, " ");
      }
    }
  }
  throw new Error(`no end for ${name}`);
}

test("AI IAM loads its twelve sources once: the first selections are set through the setters", () => {
  const page = source("app/ai-iam/page.tsx");
  assert.equal(callbackDeps(page, "load"), "[]");
  assert.match(page, /setSelectedAgentId\(\(current\) => current \|\| nextAgents\[0\]\.id\)/);
  assert.match(page, /setSelectedActivityUserId\(\(current\) => current \|\| nextUsers\[0\]\.user_id\)/);
  assert.match(page, /setSelectedActivityEndpointId\(\(current\) => current \|\| nextEndpoints\[0\]\.endpoint_id\)/);
});

test("Inventory loads features, AI systems and identities once: stale is worked out from the state", () => {
  const workspace = source("components/lifecycle/assets-workspace.tsx");
  assert.equal(callbackDeps(workspace, "load"), "[]");
  assert.doesNotMatch(workspace, /\.length \? "stale" : "unavailable"/);
  assert.match(workspace, /function staleOrUnavailable\(current: SourceState\): SourceState/);
});

test("the activity map loads events once and not again for each letter typed in the chain box", () => {
  const page = source("app/runtime-intelligence/activity-map/page.tsx");
  assert.equal(callbackDeps(page, "loadBaseData"), "[surfaceFilter]");
  assert.match(page, /setChainIdInput\(\(current\) => current\.trim\(\) \? current :/);
});

test("the live stream's hello is not taken for an update (Overview loaded its dashboard twice)", () => {
  const hook = source("hooks/use-runtime-intelligence-stream.ts");
  assert.match(hook, /export const STREAM_CONNECTED_EVENT = "runtime\.stream\.connected"/);
  assert.match(hook, /if \(event\.event_type === STREAM_CONNECTED_EVENT\) return;\s*onEventRef\.current\(event\);/);
  const server = readFileSync(new URL("../../api/app/services/runtime_intelligence/streaming.py", import.meta.url), "utf8");
  assert.match(server, /event_type="runtime\.stream\.connected"/);
  // Overview refreshes on every runtime.* event: the hello must stop at the hook.
  assert.match(source("app/dashboard/command-center/page.tsx"), /if \(!eventType\.startsWith\("runtime\."\)\) return;/);
});

test("findings with no filter set are one request, which is also the catalog of filter choices", () => {
  const page = source("app/discovery/findings/page.tsx");
  assert.match(page, /const filtered = Object\.values\(filters\)\.some\(Boolean\)/);
  assert.match(page, /if \(!filtered\) \{\s*setFindings\(\(await loadCatalog\(\)\)\.slice\(0, 200\)\)/);
  assert.doesNotMatch(page, /useEffect\(\(\) => \{\s*loadCatalog\(\)/);
});
