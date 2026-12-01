"""Evidence-backed lessons - the persistent half of the improvement harness."""
from __future__ import annotations

import json
import os
import time


class Lessons:
    def __init__(self, path: str) -> None:
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def add(self, text: str, evidence: list[str] | None = None, score: float = 0.0) -> dict:
        rec = {"ts": round(time.time(), 3), "text": text,
               "evidence": evidence or [], "score": round(score, 4)}
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, separators=(",", ":"), ensure_ascii=False) + "\n")
        return rec

    def all(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        out.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return out

    def summary(self, limit: int = 20) -> str:
        recs = self.all()[-limit:]
        if not recs:
            return "(no lessons yet)"
        return "\n".join(f"- {r['text']}" for r in recs)
