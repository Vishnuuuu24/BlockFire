#!/usr/bin/env python3
"""Dependency-free documentation checks; intentionally excludes docs/history."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
LOCAL_LINK = re.compile(r"\[[^]]*]\(([^)]+)\)")
REQUIREMENT_ID = re.compile(r"\b(?:FR|NFR)-\d{3}\b")
TEST_ID = re.compile(r"\bT-[A-Z0-9]+-\d{3}\b")
EVIDENCE_ID = re.compile(r"\bEV-[A-Z0-9-]+\b")


def document_paths() -> list[Path]:
    return sorted(path for path in DOCS.rglob("*.md") if "history" not in path.parts)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def markdown_link_findings(paths: list[Path]) -> list[str]:
    findings: list[str] = []
    for path in paths:
        for raw_target in LOCAL_LINK.findall(read(path)):
            target = raw_target.strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = target.split("#", 1)[0]
            if not target or target.startswith("<"):
                continue
            if not (path.parent / target).resolve().exists():
                findings.append(f"broken local Markdown link: {path.relative_to(ROOT)} -> {raw_target}")
    return findings


def declared_ids(path: Path, pattern: re.Pattern[str]) -> set[str]:
    return set(pattern.findall(read(path)))


def traceability_findings() -> list[str]:
    requirements = declared_ids(DOCS / "REQUIREMENTS.md", REQUIREMENT_ID)
    traceability = read(DOCS / "TRACEABILITY.md")
    validation = declared_ids(DOCS / "VALIDATION_PLAN.md", TEST_ID)
    evidence = declared_ids(DOCS / "EVIDENCE_REGISTER.md", EVIDENCE_ID)
    findings: list[str] = []

    for requirement in sorted(requirements):
        rows = [line for line in traceability.splitlines() if line.startswith(f"| {requirement} |")]
        if len(rows) != 1:
            findings.append(f"{requirement} has {len(rows)} traceability rows; expected exactly one")
            continue
        row = rows[0]
        for test_id in TEST_ID.findall(row):
            if test_id not in validation:
                findings.append(f"{requirement} maps to undeclared test {test_id}")
        for evidence_id in EVIDENCE_ID.findall(row):
            if evidence_id not in evidence:
                findings.append(f"{requirement} maps to undeclared evidence {evidence_id}")
        if not TEST_ID.search(row) or not EVIDENCE_ID.search(row):
            findings.append(f"{requirement} lacks an exact test or evidence mapping")

    return findings


def authority_findings() -> list[str]:
    findings: list[str] = []
    for adr in sorted((DOCS / "ADR").glob("ADR-*.md")):
        text = read(adr)
        if not re.search(r"^\*\*Status:\*\* (?:PROPOSED|ACCEPTED|REJECTED|SUPERSEDED)\s*$", text, re.MULTILINE):
            findings.append(f"{adr.relative_to(ROOT)} lacks a typed ADR status")
        if "**Decision class:**" not in text:
            findings.append(f"{adr.relative_to(ROOT)} lacks a decision class")

    for required in ("PROJECT_CONTROL.md", "RULES.md"):
        if not (DOCS / required).is_file():
            findings.append(f"P0-W10 authority missing: docs/{required}")
    return findings


def semantic_audit_findings() -> list[str]:
    """Require a recorded T-PLAN-002 review in addition to structural checks."""
    audit = DOCS / "evidence" / "P0-FINAL-AUDIT-20260727.md"
    if not audit.is_file():
        return ["T-PLAN-002 semantic audit record is missing"]
    text = read(audit)
    required = ("T-PLAN-002 semantic reconciliation", "No remaining", "P0-only contradiction was found")
    return [f"T-PLAN-002 audit lacks required finding: {item}" for item in required if item not in text]


def main() -> int:
    paths = document_paths()
    findings = markdown_link_findings(paths) + traceability_findings() + authority_findings() + semantic_audit_findings()
    if findings:
        print("docs-check: FAILED")
        for finding in findings:
            print(f"- {finding}")
        return 1
    print("docs-check: PASSED")
    print("T-PLAN-001: requirement-to-test/evidence mappings are structurally complete.")
    print("T-PLAN-002: recorded semantic contradiction/duplicate-authority review is present.")
    print("Scope excludes docs/history/**.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
