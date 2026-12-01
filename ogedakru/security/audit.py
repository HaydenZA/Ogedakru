"""Hash-chained JSONL audit log.

Every security-relevant event (policy decisions, plugin loads, tool calls,
harness changes) is appended with a sha256 chain so tampering is detectable:
record N's hash covers its content and record N-1's hash.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

GENESIS = "0" * 64


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


class AuditLog:
    def __init__(self, path: str | os.PathLike) -> None:
        self.path = str(path)
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._seq, self._prev = self._tail()

    def _tail(self) -> tuple[int, str]:
        if not os.path.exists(self.path) or os.path.getsize(self.path) == 0:
            return 0, GENESIS
        with open(self.path, "rb") as fh:
            last = fh.read().rstrip(b"\n").rsplit(b"\n", 1)[-1]
        try:
            rec = json.loads(last)
            return int(rec["seq"]), str(rec["hash"])
        except Exception:
            return 0, GENESIS

    def append(self, actor: str, action: str, *, decision: str = "ok", **detail) -> dict:
        with self._lock:
            rec = {
                "seq": self._seq + 1,
                "ts": round(time.time(), 3),
                "actor": actor,
                "action": action,
                "decision": decision,
                "detail": detail,
                "prev": self._prev,
            }
            rec["hash"] = hashlib.sha256(_canonical(rec)).hexdigest()
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            self._seq += 1
            self._prev = rec["hash"]
            return rec

    def verify(self) -> tuple[bool, str | None, int]:
        """Walk the chain; returns (ok, error, record_count)."""
        if not os.path.exists(self.path):
            return True, None, 0
        prev = GENESIS
        count = 0
        with open(self.path, "r", encoding="utf-8") as fh:
            for i, line in enumerate(fh, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError as exc:
                    return False, f"line {i}: invalid JSON ({exc})", count
                expect = {k: v for k, v in rec.items() if k != "hash"}
                if hashlib.sha256(_canonical(expect)).hexdigest() != rec.get("hash"):
                    return False, f"line {i}: hash mismatch", count
                if rec.get("prev") != prev:
                    return False, f"line {i}: broken chain (prev != previous hash)", count
                if rec.get("seq") != count + 1:
                    return False, f"line {i}: seq gap", count
                prev = rec["hash"]
                count += 1
        return True, None, count
