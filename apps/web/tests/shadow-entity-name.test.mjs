import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import { shadowEntityDisplayName } from "../src/lib/shadow-entity-name.mjs";

test("a shadow AI entity is named by its product, not its internal key", () => {
  assert.equal(shadowEntityDisplayName({ canonical_name: "openai_chatgpt", vendor: "OpenAI ChatGPT" }), "OpenAI ChatGPT");
  assert.equal(shadowEntityDisplayName({ canonical_name: "deepseek_chat", vendor: "DeepSeek" }), "DeepSeek");
});

test("an API entity says API, so it is told apart from the vendor's chat app", () => {
  assert.equal(shadowEntityDisplayName({ canonical_name: "anthropic_api", vendor: "Anthropic" }), "Anthropic API");
  assert.equal(shadowEntityDisplayName({ canonical_name: "anthropic_claude", vendor: "Anthropic Claude" }), "Anthropic Claude");
  assert.equal(shadowEntityDisplayName({ canonical_name: "azure_openai_api", vendor: "Azure OpenAI API" }), "Azure OpenAI API");
});

test("without a vendor the key is made readable", () => {
  assert.equal(shadowEntityDisplayName({ canonical_name: "some_new_ai_tool", vendor: null }), "Some New AI Tool");
  assert.equal(shadowEntityDisplayName({}), "Unnamed AI app");
});

test("the Shadow AI explorer shows the display name and keeps the canonical key as a detail", () => {
  const page = readFileSync("src/app/shadow-ai/page.tsx", "utf8");
  assert.match(page, /shadowEntityDisplayName\(entity\)/);
  assert.match(page, /\["Canonical Name", selectedEntity\.canonical_name\]/);
});
