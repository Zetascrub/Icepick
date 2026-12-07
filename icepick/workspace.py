"""File-backed run workspace and evidence storage (design §4.4).

Every run owns a directory under the configured output dir:

    <output_dir>/<assessment_id>/
        config.yaml              scope/policy snapshot
        assessment.json          normalised result + executions + observations
        summary.md               human-readable summary
        evidence/<module>/...    raw tool output + stderr (SHA-256 recorded)
"""
from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Workspace:
    def __init__(self, output_dir: str | Path, assessment_id: str):
        self.root = Path(output_dir).expanduser() / assessment_id
        self.evidence_dir = self.root / "evidence"
        self.root.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)

    def path(self, *parts: str) -> Path:
        return self.root.joinpath(*parts)

    def rel(self, p: Path) -> str:
        return str(p.relative_to(self.root))

    def write_text(self, name: str, text: str) -> Path:
        # Atomic: assessment.json is the source of truth; a torn write would
        # corrupt it. Write a sibling temp file then replace in one step.
        p = self.path(name)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(p)
        return p

    def write_evidence(self, module: str, name: str, data: bytes) -> tuple[str, str]:
        """Store a raw artifact. Returns (relative_path, sha256)."""
        d = self.evidence_dir / module
        d.mkdir(parents=True, exist_ok=True)
        p = d / name
        p.write_bytes(data)
        return self.rel(p), sha256_bytes(data)
