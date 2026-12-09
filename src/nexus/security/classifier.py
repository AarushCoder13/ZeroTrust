"""Metadata-only data classification for NEXUS /inspect pipeline."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class DataLevel(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"


_LEVEL_RANK = {
    DataLevel.PUBLIC: 0,
    DataLevel.INTERNAL: 1,
    DataLevel.CONFIDENTIAL: 2,
    DataLevel.RESTRICTED: 3,
}


@dataclass(frozen=True)
class ClassificationFinding:
    """A metadata-only finding (never stores matched secret/PII text)."""

    finding_type: str
    level: DataLevel
    count: int


@dataclass(frozen=True)
class ClassificationResult:
    """Aggregate classification result for inspected content."""

    level: DataLevel
    findings: tuple[ClassificationFinding, ...]
    suggested_taints: tuple[str, ...]


_PATTERNS: tuple[tuple[str, DataLevel, str, re.Pattern[str]], ...] = (
    (
        "private_key",
        DataLevel.RESTRICTED,
        "SECRET",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "aws_access_key",
        DataLevel.RESTRICTED,
        "SECRET",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "api_secret_token",
        DataLevel.RESTRICTED,
        "SECRET",
        re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ),
    (
        "jwt_token",
        DataLevel.RESTRICTED,
        "SECRET",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "ssn",
        DataLevel.CONFIDENTIAL,
        "PII",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "email_address",
        DataLevel.CONFIDENTIAL,
        "PII",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "internal_marker",
        DataLevel.INTERNAL,
        "USER_INPUT",
        re.compile(r"\b(?:INTERNAL ONLY|COMPANY CONFIDENTIAL|DO NOT DISTRIBUTE)\b", re.IGNORECASE),
    ),
)


class DataClassifier:
    """Classifies payload text without retaining sensitive values."""

    def classify(self, text: str) -> ClassificationResult:
        if not text:
            return ClassificationResult(level=DataLevel.PUBLIC, findings=(), suggested_taints=())

        highest = DataLevel.PUBLIC
        findings: list[ClassificationFinding] = []
        taints: list[str] = []

        for finding_type, level, taint, pattern in _PATTERNS:
            matches = pattern.findall(text)
            if matches:
                findings.append(
                    ClassificationFinding(
                        finding_type=finding_type,
                        level=level,
                        count=len(matches),
                    )
                )
                if _LEVEL_RANK[level] > _LEVEL_RANK[highest]:
                    highest = level
                if taint not in taints:
                    taints.append(taint)

        return ClassificationResult(
            level=highest,
            findings=tuple(findings),
            suggested_taints=tuple(taints),
        )
