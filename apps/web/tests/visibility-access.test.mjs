import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { createVisibilityGate, VISIBILITY_REFUSAL } from "../src/lib/visibility-access.mjs";

const refusal = () => Object.assign(new Error("refused"), { body: JSON.stringify({ detail: VISIBILITY_REFUSAL }) });

test("a call the person is not granted is refused here, without reaching the API", async () => {
  let calls = 0;
  const gate = createVisibilityGate({ loadAccess: async () => ({ capabilities: ["view_aggregates"] }), refuse: refusal });
  await assert.rejects(gate.guard("t:u", "view_user_metadata", async () => { calls += 1; }), (error) => String(error.body).includes(VISIBILITY_REFUSAL));
  assert.equal(calls, 0);
});

test("a granted call goes through, and my-access is asked once while fresh", async () => {
  let asked = 0;
  const gate = createVisibilityGate({ loadAccess: async () => { asked += 1; return { capabilities: ["view_user_metadata"] }; }, refuse: refusal });
  assert.equal(await gate.guard("t:u", "view_user_metadata", async () => "ok"), "ok");
  assert.equal(await gate.guard("t:u", "view_user_metadata", async () => "ok"), "ok");
  assert.equal(asked, 1);
});

test("a new grant, another tenant or person, or an old answer asks again", async () => {
  let clock = 0;
  let held = [];
  let asked = 0;
  const gate = createVisibilityGate({ loadAccess: async () => { asked += 1; return { capabilities: held }; }, refuse: refusal, now: () => clock, ttlMs: 1000 });
  await assert.rejects(gate.guard("t:u", "view_action_details", async () => "ok"));
  held = ["view_action_details"];
  gate.clear();
  assert.equal(await gate.guard("t:u", "view_action_details", async () => "ok"), "ok");
  await gate.guard("t2:u", "view_action_details", async () => "ok");
  clock = 5000;
  await gate.guard("t2:u", "view_action_details", async () => "ok");
  assert.equal(asked, 4);
});

test("if my-access fails, the call goes to the API as before", async () => {
  const gate = createVisibilityGate({ loadAccess: async () => { throw new Error("404"); }, refuse: refusal });
  assert.equal(await gate.guard("t:u", "view_user_metadata", async () => "api"), "api");
});

test("the named-people calls in api.ts go through the gate, and a new grant clears it", () => {
  const source = readFileSync(new URL("../src/lib/api.ts", import.meta.url), "utf8");
  for (const [capability, path] of [["view_user_metadata", "/user-visibility/users$"], ["view_action_details", "/user-visibility/actions$"], ["view_user_metadata", "/user-visibility/groups$"]]) {
    assert.match(source, new RegExp(`visibilityGate\\.guard\\(visibilityKey\\(\\), "${capability}", \\(\\) =>\\s+request<[^>]+>>\\(\`${path.replace("$", "\\$")}`));
  }
  assert.match(source, /"\/user-visibility\/access-grants",[\s\S]{0,120}\.finally\(\(\) => visibilityGate\.clear\(\)\)/);
});
