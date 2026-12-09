"""Taint Guard for tracking untrusted/sensitive data flows to sinks."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class TaintLabel(str, Enum):
    UNTRUSTED_WEB = "UNTRUSTED_WEB"
    PII = "PII"
    SECRET = "SECRET"
    USER_INPUT = "USER_INPUT"
    LOCAL_FILE = "LOCAL_FILE"


# Sinks blocked per taint label (fail-closed)
_BLOCKED_SINKS: dict[TaintLabel, frozenset[str]] = {
    TaintLabel.SECRET: frozenset({"external_http", "shell_exec", "llm_prompt", "public_post"}),
    TaintLabel.PII: frozenset({"external_http", "shell_exec", "public_post"}),
    TaintLabel.UNTRUSTED_WEB: frozenset({"shell_exec", "file_write", "credential_read"}),
    TaintLabel.USER_INPUT: frozenset(),
    TaintLabel.LOCAL_FILE: frozenset({"public_post"}),
}


@dataclass(frozen=True)
class TaintDecision:
    """Result of evaluating taint propagation into a sink."""

    allowed: bool
    sink: str
    active_taints: tuple[str, ...]
    blocked_reasons: tuple[str, ...]


class TaintGuard:
    """Evaluates whether tainted data may flow into a given execution sink."""

    def evaluate(self, taints: list[str] | tuple[str, ...], sink: str) -> TaintDecision:
        normalized_sink = sink.strip().lower()
        active: list[str] = []
        blocked: list[str] = []

        for raw in taints:
            upper = str(raw).strip().upper()
            if not upper:
                continue
            if upper not in active:
                active.append(upper)
            try:
                label = TaintLabel(upper)
            except ValueError:
                # Unknown taint label fails closed on high-risk sinks
                if normalized_sink in {"external_http", "shell_exec", "file_write", "llm_prompt"}:
                    blocked.append(f"unknown_taint:{upper}->sink:{normalized_sink}")
                continue

            if normalized_sink in _BLOCKED_SINKS[label]:
                blocked.append(f"taint:{label.value}->blocked_sink:{normalized_sink}")

        return TaintDecision(
            allowed=len(blocked) == 0,
            sink=normalized_sink,
            active_taints=tuple(active),
            blocked_reasons=tuple(blocked),
        )
