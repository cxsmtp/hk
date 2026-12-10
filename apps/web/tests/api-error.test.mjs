import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = (path) => readFileSync(new URL(`../src/${path}`, import.meta.url), "utf8");

async function load(path) {
  const result = ts.transpileModule(source(path), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputText).toString("base64")}`);
}

test("a refusal reads as a sentence, never as the API's JSON", async () => {
  const { ApiError, apiErrorMessage, errorBody, errorText } = await load("lib/api-error.ts");
  assert.equal(apiErrorMessage(400, '{"detail":"That name is taken."}'), "That name is taken.");
  assert.equal(apiErrorMessage(422, '{"detail":{"code":"invalid_input","message":"A value is not valid text.","correlation_id":"c1"}}'), "A value is not valid text.");
  assert.equal(apiErrorMessage(409, '{"detail":{"code":"csv_import_conflict"}}'), "Csv import conflict.");
  assert.equal(apiErrorMessage(403, '{"error":"Sign in first."}'), "Sign in first.");
  assert.equal(
    apiErrorMessage(422, '{"detail":[{"loc":["body","page_size"],"msg":"Input should be less than or equal to 1000"}]}'),
    "Check the values given. page size: Input should be less than or equal to 1000",
  );
  assert.equal(apiErrorMessage(500, "Internal Server Error").startsWith("Something went wrong on the server"), true);
  assert.equal(apiErrorMessage(502, "<html><body>Bad gateway</body></html>").startsWith("Something went wrong on the server"), true);
  assert.equal(apiErrorMessage(404, ""), "Not found.");
  assert.equal(apiErrorMessage(404, "{}"), "Not found.");
  assert.equal(apiErrorMessage(400, "Plain words."), "Plain words.");

  const body = '{"detail":{"code":"approval_required","message":"Needs approval.","approval_request_id":"a1"}}';
  const error = new ApiError(403, body);
  assert.equal(error.message, "Needs approval.");
  assert.equal(String(error), "Needs approval.");
  assert.equal(error.status, 403);
  assert.equal(error.code, "approval_required");
  assert.deepEqual(error.detail, { code: "approval_required", message: "Needs approval.", approval_request_id: "a1" });
  assert.equal(errorBody(error), body);
  assert.equal(errorBody(new Error("x")), "x");
  assert.equal(errorText(error), "Needs approval.");
  assert.equal(errorText(undefined, "Fallback"), "Fallback");
});

test("every refused request in the API client throws an ApiError", () => {
  const api = source("lib/api.ts");
  assert.doesNotMatch(api, /throw new Error\(text \|\| `API \$\{res\.status\}`\)/);
  assert.equal((api.match(/throw new ApiError\(res\.status, text\)/g) || []).length >= 5, true);
});
