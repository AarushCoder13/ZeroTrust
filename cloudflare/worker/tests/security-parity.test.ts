import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import test from "node:test";

import { computeEntryHash, GENESIS_HASH } from "../src/security/audit";
import { DataClassifier } from "../src/security/classifier";
import { PolicyEngine } from "../src/security/policy";
import { TaintGuard } from "../src/security/taint-guard";
import { TokenMeter } from "../src/security/token-meter";
import { TrustEvaluator } from "../src/security/trust";
import worker from "../src/index";

const PY_SRC = resolve(process.cwd(), "../../src");

test("Python vs TypeScript security engine parity", async () => {
  const pyScript = `
import json
from nexus.security.policy import PolicyDocument, PolicyEngine
from nexus.security.classifier import DataClassifier
from nexus.security.taint_guard import TaintGuard
from nexus.security.token_meter import TokenMeter
from nexus.security.trust import TrustEvaluator
from nexus.security.audit import compute_entry_hash, GENESIS_HASH

doc = PolicyDocument.from_dict({
    "version": 1,
    "default_action": "deny",
    "agents": {
        "agent-1": {
            "enabled": True,
            "allowed_tools": ["read_doc", "web_fetch"],
            "denied_tools": ["exec_shell"],
            "max_classification": "INTERNAL",
            "token_budget": 1000,
        }
    },
})
pe = PolicyEngine(doc)
p1 = pe.evaluate("agent-1", "read_doc", "INTERNAL")
p2 = pe.evaluate("unknown", "read_doc", "PUBLIC")
p3 = pe.evaluate("agent-1", "exec_shell", "PUBLIC")
p4 = pe.evaluate("agent-1", "web_fetch", "RESTRICTED")

clf = DataClassifier().classify("email alice@example.com key AKIA1234567890ABCDEF")
tg1 = TaintGuard().evaluate(["SECRET"], "external_http")
tg2 = TaintGuard().evaluate(["USER_INPUT"], "llm_prompt")

tm = TokenMeter()
t0 = tm.get_status("agent-1", 1000)
t1 = tm.record_usage("agent-1", 300, 200, 1000)

tr = TrustEvaluator().evaluate(
    agent_registered=True,
    policy_allowed=True,
    audit_chain_valid=True,
    taint_allowed=True,
    token_within_budget=None,
)

eh = compute_entry_hash({
    "seq": 1,
    "timestamp": "2026-12-06T00:00:00Z",
    "event_type": "agent.inspect",
    "actor": "agent-1",
    "metadata": {"b": 2, "a": 1},
    "prev_hash": GENESIS_HASH,
})

print(json.dumps({
    "p1": [p1.allowed, p1.reason],
    "p2": [p2.allowed, p2.reason],
    "p3": [p3.allowed, p3.reason],
    "p4": [p4.allowed, p4.reason],
    "clf_level": clf.level.value,
    "clf_taints": list(clf.suggested_taints),
    "tg1": [tg1.allowed, list(tg1.blocked_reasons)],
    "tg2": [tg2.allowed, list(tg2.blocked_reasons)],
    "t0": [t0.status, t0.total_tokens],
    "t1": [t1.status, t1.total_tokens, t1.within_budget],
    "trust": [tr.posture, tr.score, list(tr.factors)],
    "entry_hash": eh,
}))
`;

  const pyOut = execFileSync("python", ["-c", pyScript], {
    env: { ...process.env, PYTHONPATH: PY_SRC },
    encoding: "utf-8",
  });
  const py = JSON.parse(pyOut);

  const pe = new PolicyEngine({
    version: 1,
    default_action: "deny",
    agents: {
      "agent-1": {
        enabled: true,
        allowed_tools: ["read_doc", "web_fetch"],
        denied_tools: ["exec_shell"],
        max_classification: "INTERNAL",
        token_budget: 1000,
      },
    },
  });
  const p1 = pe.evaluate("agent-1", "read_doc", "INTERNAL");
  const p2 = pe.evaluate("unknown", "read_doc", "PUBLIC");
  const p3 = pe.evaluate("agent-1", "exec_shell", "PUBLIC");
  const p4 = pe.evaluate("agent-1", "web_fetch", "RESTRICTED");
  assert.deepEqual([p1.allowed, p1.reason], py.p1);
  assert.deepEqual([p2.allowed, p2.reason], py.p2);
  assert.deepEqual([p3.allowed, p3.reason], py.p3);
  assert.deepEqual([p4.allowed, p4.reason], py.p4);

  const clf = new DataClassifier().classify("email alice@example.com key AKIA1234567890ABCDEF");
  assert.equal(clf.level, py.clf_level);
  assert.deepEqual(clf.suggested_taints, py.clf_taints);

  const tg1 = new TaintGuard().evaluate(["SECRET"], "external_http");
  const tg2 = new TaintGuard().evaluate(["USER_INPUT"], "llm_prompt");
  assert.deepEqual([tg1.allowed, tg1.blocked_reasons], py.tg1);
  assert.deepEqual([tg2.allowed, tg2.blocked_reasons], py.tg2);

  const tm = new TokenMeter();
  const t0 = tm.getStatus("agent-1", 1000);
  const t1 = tm.recordUsage("agent-1", 300, 200, 1000);
  assert.deepEqual([t0.status, t0.total_tokens], py.t0);
  assert.deepEqual([t1.status, t1.total_tokens, t1.within_budget], py.t1);

  const tr = new TrustEvaluator().evaluate({
    agent_registered: true,
    policy_allowed: true,
    audit_chain_valid: true,
    taint_allowed: true,
    token_within_budget: null,
  });
  assert.deepEqual([tr.posture, tr.score, tr.factors], py.trust);

  const eh = await computeEntryHash({
    seq: 1,
    timestamp: "2026-12-06T00:00:00Z",
    event_type: "agent.inspect",
    actor: "agent-1",
    metadata: { b: 2, a: 1 },
    prev_hash: GENESIS_HASH,
  });
  assert.equal(eh, py.entry_hash);
});

test("Worker fails closed on registration when EMAIL binding is missing and rejects WS query tokens", async () => {
  const fakeEnv = { DB: {} as D1Database, MONITOR_HUB: {} as DurableObjectNamespace };
  const regResp = await worker.fetch(
    new Request("https://nexus.local/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.com", password: "longpassword123" }),
    }),
    fakeEnv,
  );
  assert.equal(regResp.status, 503);

  const wsResp = await worker.fetch(new Request("https://nexus.local/api/v1/ws?token=secret"), fakeEnv);
  assert.equal(wsResp.status, 400);
});
