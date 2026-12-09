import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { createPkcePair, sha256Hex } from "../src/shared/pkce.js";
import { detectPlatformFromUrl, PLATFORM_REGISTRY } from "../src/shared/platforms.js";

test("platform registry covers required platforms and keeps DOM observers disabled", () => {
  const ids = new Set(PLATFORM_REGISTRY.map((p) => p.id));
  for (const required of [
    "chatgpt",
    "claude",
    "gemini",
    "copilot_ms",
    "perplexity",
    "grok",
    "deepseek",
    "mistral",
    "qwen",
    "github_copilot",
    "cursor_windsurf_web",
  ]) {
    assert.ok(ids.has(required), `missing platform ${required}`);
  }
  for (const p of PLATFORM_REGISTRY) {
    assert.equal(p.observationAvailable, false);
    assert.equal(p.verified, false);
  }
});

test("detectPlatformFromUrl detects supported AI sites without reading prompts", () => {
  const chatgpt = detectPlatformFromUrl("https://chatgpt.com/c/12345");
  assert.equal(chatgpt?.id, "chatgpt");
  assert.equal(chatgpt?.origin, "https://chatgpt.com");

  const claude = detectPlatformFromUrl("https://claude.ai/chat/abc");
  assert.equal(claude?.id, "claude");

  assert.equal(detectPlatformFromUrl("https://example.com/"), null);
  assert.equal(detectPlatformFromUrl("file:///C:/secret.txt"), null);
});

test("PKCE pair produces valid SHA-256 hex challenge", async () => {
  const { verifier, verifierChallenge } = await createPkcePair();
  assert.equal(verifier.length, 64);
  assert.equal(verifierChallenge, await sha256Hex(verifier));
});

test("dist/chromium and dist/firefox manifests have least-privilege permissions", () => {
  for (const target of ["chromium", "firefox"]) {
    const manifestPath = join("dist", target, "manifest.json");
    assert.ok(existsSync(manifestPath), `missing ${manifestPath}`);
    const m = JSON.parse(readFileSync(manifestPath, "utf-8"));
    assert.equal(m.manifest_version, 3);
    assert.deepEqual(m.permissions, ["storage", "alarms", "scripting", "activeTab", "tabs"]);
    assert.deepEqual(m.host_permissions, ["http://127.0.0.1:8765/*"]);
    assert.ok(Array.isArray(m.optional_host_permissions));
    assert.ok(m.optional_host_permissions.includes("https://chatgpt.com/*"));
  }
});
