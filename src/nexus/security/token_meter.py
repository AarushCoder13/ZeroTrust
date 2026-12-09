"""Token budget meter that distinguishes reported usage from unavailable telemetry."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TokenStatus:
    """Token usage status for an agent."""

    agent_id: str
    status: str  # "reported" | "unavailable"
    total_tokens: int | None
    budget: int | None
    within_budget: bool | None


class TokenMeter:
    """Tracks reported token usage and enforces optional budgets."""

    def __init__(self) -> None:
        self._usage: dict[str, int] = {}

    def record_usage(
        self,
        agent_id: str,
        prompt_tokens: int | None,
        completion_tokens: int | None,
        budget: int | None = None,
    ) -> TokenStatus:
        """Record reported token usage. If tokens are None, keeps status unavailable."""
        if prompt_tokens is None and completion_tokens is None:
            return self.get_status(agent_id, budget=budget)

        added = max(0, int(prompt_tokens or 0)) + max(0, int(completion_tokens or 0))
        self._usage[agent_id] = self._usage.get(agent_id, 0) + added
        return self.get_status(agent_id, budget=budget)

    def get_status(self, agent_id: str, budget: int | None = None) -> TokenStatus:
        """Return token status; never fabricates 0 tokens for un-reported agents."""
        if agent_id not in self._usage:
            return TokenStatus(
                agent_id=agent_id,
                status="unavailable",
                total_tokens=None,
                budget=budget,
                within_budget=None,
            )
        total = self._usage[agent_id]
        within = True if budget is None else total <= budget
        return TokenStatus(
            agent_id=agent_id,
            status="reported",
            total_tokens=total,
            budget=budget,
            within_budget=within,
        )
