"""Unit tests for Stage (a): NEXUS Python security engine & audit CLI."""

from __future__ import annotations

import json
from pathlib import Path

from nexus.security.audit import AuditLog, main as audit_cli_main
from nexus.security.classifier import DataClassifier, DataLevel
from nexus.security.policy import PolicyDocument, PolicyEngine
from nexus.security.taint_guard import TaintGuard, TaintLabel
from nexus.security.token_meter import TokenMeter
from nexus.security.trust import TrustEvaluator


def test_policy_default_deny_unknown_agent_and_tool(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.yaml"
    engine = PolicyEngine.from_yaml_file(policy_file)
    assert policy_file.exists()

    # Unknown agent fails closed
    d1 = engine.evaluate("unknown-agent", "read_file", "PUBLIC")
    assert not d1.allowed
    assert d1.reason == "default_deny:unknown_agent"

    # Configured agent
    doc = PolicyDocument.from_dict(
        {
            "version": 1,
            "default_action": "deny",
            "agents": {
                "codex-local": {
                    "enabled": True,
                    "allowed_tools": ["read_file", "search"],
                    "denied_tools": ["exec_shell"],
                    "max_classification": "INTERNAL",
                }
            },
        }
    )
    engine = PolicyEngine(doc)
    assert engine.evaluate("codex-local", "read_file", "INTERNAL").allowed
    assert not engine.evaluate("codex-local", "exec_shell", "PUBLIC").allowed
    assert not engine.evaluate("codex-local", "write_file", "PUBLIC").allowed
    assert not engine.evaluate("codex-local", "read_file", "RESTRICTED").allowed


def test_classifier_metadata_only_no_raw_secrets() -> None:
    clf = DataClassifier()
    res = clf.classify("Contact alice@example.com with key AKIA1234567890ABCDEF")
    assert res.level == DataLevel.RESTRICTED
    assert "SECRET" in res.suggested_taints
    assert "PII" in res.suggested_taints
    finding_types = {f.finding_type for f in res.findings}
    assert "aws_access_key" in finding_types
    assert "email_address" in finding_types

    clean = clf.classify("Hello world")
    assert clean.level == DataLevel.PUBLIC
    assert clean.findings == ()


def test_taint_guard_blocks_dangerous_sinks() -> None:
    tg = TaintGuard()
    d1 = tg.evaluate([TaintLabel.SECRET.value], "external_http")
    assert not d1.allowed
    assert "taint:SECRET->blocked_sink:external_http" in d1.blocked_reasons

    d2 = tg.evaluate([TaintLabel.UNTRUSTED_WEB.value], "shell_exec")
    assert not d2.allowed

    d3 = tg.evaluate([TaintLabel.USER_INPUT.value], "llm_prompt")
    assert d3.allowed


def test_token_meter_unavailable_until_reported() -> None:
    tm = TokenMeter()
    s0 = tm.get_status("agent-1", budget=1000)
    assert s0.status == "unavailable"
    assert s0.total_tokens is None
    assert s0.within_budget is None

    # Recording None does not fabricate 0 tokens
    s1 = tm.record_usage("agent-1", None, None, budget=1000)
    assert s1.status == "unavailable"
    assert s1.total_tokens is None

    s2 = tm.record_usage("agent-1", 400, 200, budget=1000)
    assert s2.status == "reported"
    assert s2.total_tokens == 600
    assert s2.within_budget is True

    s3 = tm.record_usage("agent-1", 500, 0, budget=1000)
    assert s3.total_tokens == 1100
    assert s3.within_budget is False


def test_trust_evaluator() -> None:
    te = TrustEvaluator()
    unreg = te.evaluate(
        agent_registered=False,
        policy_allowed=True,
        audit_chain_valid=True,
        taint_allowed=True,
    )
    assert unreg.posture == "untrusted"
    assert unreg.score == 0

    verified = te.evaluate(
        agent_registered=True,
        policy_allowed=True,
        audit_chain_valid=True,
        taint_allowed=True,
        token_within_budget=None,
    )
    assert verified.posture == "verified"
    assert verified.score == 100
    assert "token_usage_unavailable" in verified.factors


def test_audit_log_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    log = AuditLog(log_path, signing_key="test-hmac-key")
    e1 = log.append("agent.inspect", "agent-a", {"tool": "read_file", "allowed": True})
    e2 = log.append("agent.inspect", "agent-a", {"tool": "exec_shell", "allowed": False})
    assert e2.prev_hash == e1.entry_hash

    res = log.verify()
    assert res.valid
    assert res.count == 2
    assert res.last_hash == e2.entry_hash

    # CLI verify
    assert audit_cli_main(["verify", str(log_path)]) == 0

    # Tamper line 1
    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["actor"] = "attacker"
    lines[0] = json.dumps(tampered)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    bad = log.verify()
    assert not bad.valid
    assert "entry_hash mismatch" in (bad.error or "")
