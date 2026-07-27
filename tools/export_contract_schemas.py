#!/usr/bin/env python3
"""Export JSON Schemas from the strict versioned Pydantic contract models."""

from __future__ import annotations

import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = ROOT / "src"
OUTPUT_ROOT = ROOT / "contracts" / "schemas"
sys.path.insert(0, str(SOURCE_ROOT))

from blockfire.contracts.context import (  # noqa: E402
    AccessContextVerdictV1,
    AssetContextV1,
    ContextPolicyManifestV1,
)
from blockfire.contracts.flow import FlowFeaturesV1, FlowRecordV1  # noqa: E402
from blockfire.contracts.evidence import ThreatVerdictV1  # noqa: E402
from blockfire.contracts.policy import EnforcementResultV1, EnforcementResultV2, PolicyDecisionV1  # noqa: E402


def main() -> None:
    OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    for model in (
        FlowRecordV1,
        FlowFeaturesV1,
        ContextPolicyManifestV1,
        AccessContextVerdictV1,
        AssetContextV1,
        ThreatVerdictV1,
        PolicyDecisionV1,
        EnforcementResultV1,
        EnforcementResultV2,
    ):
        output = OUTPUT_ROOT / f"{model.__name__}.schema.json"
        output.write_text(
            json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(output.relative_to(ROOT))


if __name__ == "__main__":
    main()
