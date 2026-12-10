import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const panel = readFileSync("src/components/policies/topic-policies-panel.tsx", "utf8");
const policies = readFileSync("src/app/policies/page.tsx", "utf8");
const lib = readFileSync("src/lib/topic-policies.ts", "utf8");
const api = readFileSync("src/lib/api.ts", "utf8");

test("the Policies page shows the topic policies panel, with a link to it", () => {
  assert.match(policies, /<TopicPoliciesPanel \/>/);
  assert.match(policies, /\["#topic-policies", "Topic policies"\]/);
  assert.match(panel, /id="topic-policies"/);
});

test("topic policies are read, saved and tried through the policy API", () => {
  assert.match(api, /request<TopicPolicySettings>\("\/policies\/topic-policies"\)/);
  assert.match(api, /"\/policies\/topic-policies", \{ method: "PUT"/);
  assert.match(api, /"\/policies\/topic-policies\/test", \{ method: "POST"/);
  assert.match(panel, /api\.saveTopicPolicies\(\{/);
  assert.match(panel, /api\.testTopicPolicyPrompt\(\{ text, category_id: categoryId \}\)/);
});

test("each category is off, warn or block, with a message and a try-a-prompt box", () => {
  assert.match(lib, /export const TOPIC_ACTIONS = \["off", "warn", "block"\] as const/);
  assert.match(panel, /role="radiogroup"/);
  assert.match(panel, /Message people see/);
  assert.match(panel, /Try a prompt \(nothing is stored\)/);
  assert.match(panel, /Also check answers/);
});

test("the panel says where topics are enforced, that self-harm carries resources and that changes are audited", () => {
  assert.match(panel, /in Mask mode a\s+block is shown as a warning, in Monitor mode it is only recorded/);
  assert.match(panel, /reason topic:&lt;category&gt;/);
  assert.match(panel, /always carries support resources/);
  assert.match(panel, /Changes are recorded in the audit log/);
});
