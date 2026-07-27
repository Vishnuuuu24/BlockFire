"""Immutable-on-completion evidence bundles for replay runs.

The bundle is deliberately local runtime output.  It records inputs, config,
environment, results, and hashes without treating a passing run as phase
acceptance.  The documentation ledger is updated only after validator review.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import subprocess
from typing import Any
from uuid import uuid4


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")


def _write_json(path: Path, value: Any) -> None:
    path.write_bytes(_canonical_json(value) + b"\n")


def _sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _revision(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        )
        return result.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "UNAVAILABLE"


def _source_manifest(root: Path) -> list[dict[str, str]]:
    """Hash replay-relevant source inputs, including uncommitted P1 files.

    P1 deliberately does not commit automatically.  A Git commit ID alone
    would therefore omit the source state that produced a local evidence run.
    """

    candidates = (root / "src", root / "tools", root / "tests", root / "contracts")
    files = (
        path
        for candidate in candidates
        if candidate.is_dir()
        for path in candidate.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"}
    )
    return [
        {"path": str(path.relative_to(root)), "sha256": _sha256(path)}
        for path in sorted(files)
    ]


@dataclass(slots=True)
class EvidenceBundle:
    """A single replay-run directory that refuses to overwrite an existing ID."""

    root: Path
    run_id: str
    directory: Path

    @classmethod
    def create(cls, output_root: Path, *, run_id: str | None = None) -> "EvidenceBundle":
        chosen = run_id or f"P1-REPLAY-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid4().hex[:12]}"
        directory = output_root / chosen
        if directory.exists():
            raise FileExistsError(f"evidence run already exists: {directory}")
        directory.mkdir(parents=True, exist_ok=False)
        (directory / "config").mkdir()
        (directory / "artifacts").mkdir()
        return cls(output_root, chosen, directory)

    def write_started(self, *, command: list[str], config: dict[str, object], input_path: Path, repository_root: Path) -> None:
        _write_json(self.directory / "config" / "replay_config.json", config)
        (self.directory / "command.txt").write_text(" ".join(command) + "\n", encoding="utf-8")
        _write_json(
            self.directory / "environment.json",
            {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "repository_revision": _revision(repository_root),
                "source_manifest": _source_manifest(repository_root),
                "pid": os.getpid(),
                "started_at_utc": datetime.now(timezone.utc).isoformat(),
            },
        )
        _write_json(
            self.directory / "input.json",
            {"path": str(input_path), "sha256": _sha256(input_path)},
        )

    def write_results(self, results: dict[str, object]) -> Path:
        path = self.directory / "results.json"
        _write_json(path, results)
        return path

    def seal(self) -> Path:
        files = sorted(path for path in self.directory.rglob("*") if path.is_file() and path.name != "manifest.json")
        manifest = {
            "bundle_schema": "BlockFireReplayEvidenceV1",
            "run_id": self.run_id,
            "sealed_at_utc": datetime.now(timezone.utc).isoformat(),
            "files": [{"path": str(path.relative_to(self.directory)), "sha256": _sha256(path)} for path in files],
        }
        manifest_path = self.directory / "manifest.json"
        _write_json(manifest_path, manifest)
        return manifest_path
