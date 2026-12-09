import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("Pages portal app.js never persists scratchpad key to storage or uploads it", () => {
  const js = readFileSync(new URL("../public/app.js", import.meta.url), "utf-8");
  assert.equal(js.includes("localStorage"), false);
  assert.equal(js.includes("sessionStorage"), false);
  assert.equal(js.includes("indexedDB"), false);
  assert.ok(js.includes("tabMemoryProviderKey"));
});

test("Pages proxy function forwards /api/v1/* to env.API and fails closed when missing", async () => {
  const fnCode = readFileSync(new URL("../functions/api/v1/[[path]].ts", import.meta.url), "utf-8");
  assert.ok(fnCode.includes("context.env.API.fetch(context.request)"));
  assert.ok(fnCode.includes("503"));
});
