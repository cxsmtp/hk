import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const panel = readFileSync("src/components/policies/ai-use-notice-panel.tsx", "utf8");
const policies = readFileSync("src/app/policies/page.tsx", "utf8");
const lib = readFileSync("src/lib/ai-use-notice.ts", "utf8");
const api = readFileSync("src/lib/api.ts", "utf8");

test("the Policies page shows the AI use notice near the top, with a link to it", () => {
  assert.match(policies, /<AiUseNoticePanel \/>/);
  assert.match(policies, /\["#ai-use-notice", "AI use notice"\]/);
  assert.ok(policies.indexOf("<AiUseNoticePanel />") < policies.indexOf("policy-administration-tools"));
  assert.match(panel, /id="ai-use-notice"/);
});

test("the notice is read and saved through the policy API", () => {
  assert.match(api, /request<AiUseNoticeSettings>\("\/policies\/ai-use-notice"\)/);
  assert.match(api, /"\/policies\/ai-use-notice", \{ method: "PUT"/);
  assert.match(panel, /api\.saveAiUseNotice\(\{/);
});

test("the admin sees clearly when the notice is off and can turn it on", () => {
  assert.match(panel, /The notice is off: no prompt carries it/);
  assert.match(panel, /Turn on the AI use notice/);
  assert.match(panel, />Off<\/Badge>/);
  assert.match(panel, />On<\/Badge>/);
});

test("the form edits on/off, the text and whether the organisation's name is included", () => {
  assert.match(panel, /Add the AI use notice to every AI prompt/);
  assert.match(panel, /Include the organisation&apos;s name/);
  assert.match(panel, /aria-label="AI use notice text"/);
  assert.match(panel, /Restore the default text/);
  assert.match(panel, /Preview: what the AI app receives/);
  assert.match(lib, /export const ORGANISATION_PLACEHOLDER = "\{Organisation\}"/);
  assert.match(lib, /export const GENERIC_ORGANISATION = "your organisation"/);
});

test("the panel says the send is never blocked for the notice and that changes are audited", () => {
  assert.match(panel, /the prompt is\s+still sent and the miss is recorded/);
  assert.match(panel, /Changes are recorded in the audit log/);
});
