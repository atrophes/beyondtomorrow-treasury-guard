"""Tamper-evident SHA-256 hash-chain audit ledger for TreasuryGuard evaluations."""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a dict deterministically for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(seq: int, prev_hash: str, timestamp: float, body: dict[str, Any]) -> str:
    """Compute SHA-256 digest binding sequence index, previous hash, timestamp, and payload."""
    material = _canonical_json(
        {
            "seq": seq,
            "prev_hash": prev_hash,
            "timestamp": round(float(timestamp), 6),
            "body": body,
        }
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of verifying the entire cryptographic audit chain."""

    valid: bool
    entries_checked: int
    broken_seq: int | None = None
    reason: str = "ok"

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "entries_checked": self.entries_checked,
            "broken_seq": self.broken_seq,
            "reason": self.reason,
        }


class AuditLedger:
    """Append-only SHA-256 hash-chained audit ledger with optional JSONL persistence."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.RLock()
        self._entries: list[dict[str, Any]] = []
        if self.path and self.path.exists():
            self._load()

    def _load(self) -> None:
        if not self.path:
            return
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self._entries = [json.loads(line) for line in lines if line.strip()]

    @property
    def entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._entries)

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._entries[-1]["entry_hash"] if self._entries else GENESIS_HASH

    def append(self, body: dict[str, Any], timestamp: float) -> dict[str, Any]:
        """Append a new event to the hash chain and persist if configured."""
        with self._lock:
            seq = len(self._entries) + 1
            prev_hash = self._entries[-1]["entry_hash"] if self._entries else GENESIS_HASH
            ts = round(float(timestamp), 6)
            entry_hash = compute_entry_hash(seq, prev_hash, ts, body)
            record = {
                "seq": seq,
                "timestamp": ts,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "body": body,
            }
            self._entries.append(record)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(_canonical_json(record) + "\n")
            return record

    def verify_chain(self) -> ChainVerificationResult:
        """Verify every link in the hash chain from genesis to head."""
        with self._lock:
            expected_prev = GENESIS_HASH
            for idx, entry in enumerate(self._entries, start=1):
                if entry.get("seq") != idx:
                    return ChainVerificationResult(
                        valid=False,
                        entries_checked=idx - 1,
                        broken_seq=idx,
                        reason=f"sequence mismatch: expected {idx}, got {entry.get('seq')}",
                    )
                if entry.get("prev_hash") != expected_prev:
                    return ChainVerificationResult(
                        valid=False,
                        entries_checked=idx - 1,
                        broken_seq=idx,
                        reason=f"prev_hash mismatch at seq {idx}",
                    )
                recomputed = compute_entry_hash(
                    idx,
                    expected_prev,
                    entry.get("timestamp", 0.0),
                    entry.get("body", {}),
                )
                if entry.get("entry_hash") != recomputed:
                    return ChainVerificationResult(
                        valid=False,
                        entries_checked=idx - 1,
                        broken_seq=idx,
                        reason=f"entry_hash tampered at seq {idx}",
                    )
                expected_prev = recomputed
            return ChainVerificationResult(valid=True, entries_checked=len(self._entries))
