"""Verifiable trust posture evaluator (no fabricated scores)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TrustAssessment:
    """Deterministic trust evaluation derived from real security signals."""

    posture: str  # "verified" | "degraded" | "untrusted" | "unknown"
    score: int | None
    factors: tuple[str, ...]


class TrustEvaluator:
    """Computes verifiable trust posture from observed security state."""

    def evaluate(
        self,
        *,
        agent_registered: bool,
        policy_allowed: bool,
        audit_chain_valid: bool,
        taint_allowed: bool,
        token_within_budget: bool | None = None,
    ) -> TrustAssessment:
        if not agent_registered:
            return TrustAssessment(
                posture="untrusted",
                score=0,
                factors=("agent_not_registered",),
            )

        factors: list[str] = ["agent_registered"]
        score = 40

        if policy_allowed:
            score += 25
            factors.append("policy_allowed")
        else:
            factors.append("policy_denied")

        if taint_allowed:
            score += 20
            factors.append("taint_clear")
        else:
            factors.append("taint_blocked")

        if audit_chain_valid:
            score += 15
            factors.append("audit_chain_valid")
        else:
            factors.append("audit_chain_invalid")

        if token_within_budget is False:
            score = max(0, score - 25)
            factors.append("token_budget_exceeded")
        elif token_within_budget is True:
            factors.append("token_within_budget")
        else:
            factors.append("token_usage_unavailable")

        if not policy_allowed or not taint_allowed or not audit_chain_valid:
            posture = "untrusted" if (not policy_allowed or not taint_allowed) else "degraded"
        elif token_within_budget is False:
            posture = "degraded"
        else:
            posture = "verified"

        return TrustAssessment(posture=posture, score=score, factors=tuple(factors))
