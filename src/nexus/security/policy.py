"""Default-deny YAML/JSON policy engine for NEXUS."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CLASSIFICATION_RANKS: dict[str, int] = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "RESTRICTED": 3,
}


@dataclass(frozen=True)
class AgentPolicy:
    """Policy configuration for a single registered agent."""

    enabled: bool = True
    allowed_tools: tuple[str, ...] = ()
    denied_tools: tuple[str, ...] = ()
    max_classification: str = "INTERNAL"
    token_budget: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentPolicy":
        max_cls = str(data.get("max_classification", "INTERNAL")).upper()
        if max_cls not in CLASSIFICATION_RANKS:
            max_cls = "PUBLIC"
        budget = data.get("token_budget")
        if budget is not None:
            budget = int(budget)
        return cls(
            enabled=bool(data.get("enabled", True)),
            allowed_tools=tuple(str(t) for t in data.get("allowed_tools", ())),
            denied_tools=tuple(str(t) for t in data.get("denied_tools", ())),
            max_classification=max_cls,
            token_budget=budget,
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "enabled": self.enabled,
            "allowed_tools": list(self.allowed_tools),
            "denied_tools": list(self.denied_tools),
            "max_classification": self.max_classification,
        }
        if self.token_budget is not None:
            out["token_budget"] = self.token_budget
        return out


@dataclass(frozen=True)
class PolicyDocument:
    """Complete policy document."""

    version: int = 1
    default_action: str = "deny"
    agents: dict[str, AgentPolicy] = field(default_factory=dict)

    @classmethod
    def default(cls) -> "PolicyDocument":
        return cls(version=1, default_action="deny", agents={})

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyDocument":
        raw_agents = data.get("agents") or {}
        agents = {
            str(agent_id): AgentPolicy.from_dict(cfg or {})
            for agent_id, cfg in raw_agents.items()
        }
        default_action = str(data.get("default_action", "deny")).lower()
        if default_action not in ("deny", "allow"):
            default_action = "deny"
        return cls(
            version=int(data.get("version", 1)),
            default_action=default_action,
            agents=agents,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "default_action": self.default_action,
            "agents": {k: v.to_dict() for k, v in self.agents.items()},
        }


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating a policy request."""

    allowed: bool
    reason: str
    agent_id: str
    tool_name: str
    classification: str


class PolicyEngine:
    """Default-deny policy evaluator."""

    def __init__(self, document: PolicyDocument | None = None) -> None:
        self.document = document if document is not None else PolicyDocument.default()

    @classmethod
    def from_yaml_file(cls, path: Path) -> "PolicyEngine":
        if not path.exists():
            doc = PolicyDocument.default()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(yaml.safe_dump(doc.to_dict(), sort_keys=False), encoding="utf-8")
            return cls(doc)
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        return cls(PolicyDocument.from_dict(raw))

    def save_yaml_file(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(self.document.to_dict(), sort_keys=False), encoding="utf-8")

    def evaluate(
        self,
        agent_id: str,
        tool_name: str,
        classification: str = "PUBLIC",
    ) -> PolicyDecision:
        """Evaluate whether `agent_id` may invoke `tool_name` with `classification` data."""
        cls_upper = classification.upper()
        if cls_upper not in CLASSIFICATION_RANKS:
            return PolicyDecision(
                allowed=False,
                reason="default_deny:unknown_classification",
                agent_id=agent_id,
                tool_name=tool_name,
                classification=cls_upper,
            )

        agent = self.document.agents.get(agent_id)
        if agent is None:
            return PolicyDecision(
                allowed=False,
                reason="default_deny:unknown_agent",
                agent_id=agent_id,
                tool_name=tool_name,
                classification=cls_upper,
            )

        if not agent.enabled:
            return PolicyDecision(
                allowed=False,
                reason="deny:agent_disabled",
                agent_id=agent_id,
                tool_name=tool_name,
                classification=cls_upper,
            )

        if tool_name in agent.denied_tools:
            return PolicyDecision(
                allowed=False,
                reason="deny:tool_explicitly_denied",
                agent_id=agent_id,
                tool_name=tool_name,
                classification=cls_upper,
            )

        if tool_name not in agent.allowed_tools and "*" not in agent.allowed_tools:
            return PolicyDecision(
                allowed=False,
                reason="default_deny:tool_not_allowed",
                agent_id=agent_id,
                tool_name=tool_name,
                classification=cls_upper,
            )

        if CLASSIFICATION_RANKS[cls_upper] > CLASSIFICATION_RANKS[agent.max_classification]:
            return PolicyDecision(
                allowed=False,
                reason="deny:classification_exceeded",
                agent_id=agent_id,
                tool_name=tool_name,
                classification=cls_upper,
            )

        return PolicyDecision(
            allowed=True,
            reason="allow:policy_matched",
            agent_id=agent_id,
            tool_name=tool_name,
            classification=cls_upper,
        )
