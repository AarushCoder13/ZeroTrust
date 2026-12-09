"""Hash-chained JSONL audit log and CLI verifier for NEXUS."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(obj: dict[str, Any]) -> str:
    """Serialize dict deterministically for cross-language (Python/TS) hash parity."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(payload_without_hash: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical JSON of an audit entry."""
    return hashlib.sha256(canonical_json(payload_without_hash).encode("utf-8")).hexdigest()


def compute_hmac(entry_hash: str, signing_key: str) -> str:
    """Compute HMAC-SHA256 signature over entry_hash."""
    return hmac.new(signing_key.encode("utf-8"), entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp: str
    event_type: str
    actor: str
    metadata: dict[str, Any]
    prev_hash: str
    entry_hash: str
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "actor": self.actor,
            "metadata": self.metadata,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }
        if self.signature is not None:
            d["signature"] = self.signature
        return d


@dataclass(frozen=True)
class AuditVerifyResult:
    valid: bool
    count: int
    last_hash: str
    error: str | None = None


class AuditLog:
    """Append-only hash-chained JSONL audit log."""

    def __init__(self, path: Path, signing_key: str | None = None) -> None:
        self.path = path
        self.signing_key = signing_key
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _tail_state(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS_HASH
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0, GENESIS_HASH
        try:
            last = json.loads(lines[-1])
            return int(last["seq"]), str(last["entry_hash"])
        except (KeyError, ValueError, TypeError, json.JSONDecodeError):
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            backup = self.path.with_name(f"{self.path.name}.legacy-{stamp}")
            self.path.replace(backup)
            return 0, GENESIS_HASH

    def append(self, event_type: str, actor: str, metadata: dict[str, Any] | None = None) -> AuditEntry:
        last_seq, prev_hash = self._tail_state()
        seq = last_seq + 1
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = {
            "seq": seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "actor": actor,
            "metadata": metadata or {},
            "prev_hash": prev_hash,
        }
        entry_hash = compute_entry_hash(payload)
        sig = compute_hmac(entry_hash, self.signing_key) if self.signing_key else None
        entry = AuditEntry(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            actor=actor,
            metadata=metadata or {},
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            signature=sig,
        )
        with self.path.open("a", encoding="utf-8") as f:
            f.write(canonical_json(entry.to_dict()) + "\n")
        return entry

    def verify(self, signing_key: str | None = None) -> AuditVerifyResult:
        if not self.path.exists():
            return AuditVerifyResult(valid=True, count=0, last_hash=GENESIS_HASH)

        key = signing_key if signing_key is not None else self.signing_key
        expected_prev = GENESIS_HASH
        expected_seq = 1
        count = 0

        for idx, raw_line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                return AuditVerifyResult(
                    valid=False, count=count, last_hash=expected_prev, error=f"line {idx}: invalid JSON ({exc})"
                )

            if obj.get("seq") != expected_seq:
                return AuditVerifyResult(
                    valid=False,
                    count=count,
                    last_hash=expected_prev,
                    error=f"line {idx}: expected seq {expected_seq}, got {obj.get('seq')}",
                )
            if obj.get("prev_hash") != expected_prev:
                return AuditVerifyResult(
                    valid=False,
                    count=count,
                    last_hash=expected_prev,
                    error=f"line {idx}: prev_hash mismatch",
                )

            core = {
                "seq": obj["seq"],
                "timestamp": obj["timestamp"],
                "event_type": obj["event_type"],
                "actor": obj["actor"],
                "metadata": obj["metadata"],
                "prev_hash": obj["prev_hash"],
            }
            recomputed = compute_entry_hash(core)
            if obj.get("entry_hash") != recomputed:
                return AuditVerifyResult(
                    valid=False,
                    count=count,
                    last_hash=expected_prev,
                    error=f"line {idx}: entry_hash mismatch",
                )

            if key is not None:
                expected_sig = compute_hmac(recomputed, key)
                if obj.get("signature") != expected_sig:
                    return AuditVerifyResult(
                        valid=False,
                        count=count,
                        last_hash=expected_prev,
                        error=f"line {idx}: signature mismatch",
                    )

            expected_prev = recomputed
            expected_seq += 1
            count += 1

        return AuditVerifyResult(valid=True, count=count, last_hash=expected_prev)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nexus-audit", description="NEXUS audit log CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    verify_p = sub.add_parser("verify", help="Verify hash-chained audit.jsonl")
    verify_p.add_argument("path", type=Path, help="Path to audit.jsonl")

    tail_p = sub.add_parser("tail", help="Print last N audit entries")
    tail_p.add_argument("path", type=Path, help="Path to audit.jsonl")
    tail_p.add_argument("-n", type=int, default=10, help="Number of entries")

    args = parser.parse_args(argv)
    if args.command == "verify":
        res = AuditLog(args.path).verify()
        print(json.dumps({"valid": res.valid, "count": res.count, "last_hash": res.last_hash, "error": res.error}))
        return 0 if res.valid else 1
    if args.command == "tail":
        if not args.path.exists():
            print("[]")
            return 0
        lines = [ln for ln in args.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for ln in lines[-args.n :]:
            print(ln)
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
