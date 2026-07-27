"""Shared strict primitives for versioned BlockFire contracts.

These models deliberately contain no extractor, detector, or enforcement
behaviour.  They make the record boundary executable during P0.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from typing import Any, ClassVar
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator


SCHEMA_VERSION_V1 = "1.0.0"
SCHEMA_VERSION_V2 = "2.0.0"


def semantic_hash(value: Any) -> str:
    """Return a stable SHA-256 hash of a declared contract semantic payload.

    This is intentionally a hash of explicit semantic declarations, rather than
    Pydantic's generated JSON Schema, whose non-semantic presentation can vary
    with the Pydantic release.
    """

    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class StrictContractModel(BaseModel):
    """Base configuration for all module-boundary records."""

    model_config = ConfigDict(extra="forbid", strict=True, validate_assignment=True)


class RuntimeRecordV1(StrictContractModel):
    """Fields required on every runtime record by SCHEMA_CONTRACTS.md."""

    schema_name: str = Field(min_length=1)
    schema_version: str = Field(default=SCHEMA_VERSION_V1, pattern=r"^1\.0\.0$")
    record_id: UUID
    correlation_id: UUID
    created_at_utc: AwareDatetime
    producer_version: str = Field(min_length=1)

    _utc_suffix: ClassVar[str] = "_utc"

    @field_validator("created_at_utc")
    @classmethod
    def require_created_at_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() != timedelta(0):
            raise ValueError("timestamps must be timezone-aware UTC")
        return value


class RuntimeRecordV2(StrictContractModel):
    """Common identity boundary for independently versioned V2 records."""

    schema_name: str = Field(min_length=1)
    schema_version: str = Field(default=SCHEMA_VERSION_V2, pattern=r"^2\.0\.0$")
    record_id: UUID
    correlation_id: UUID
    created_at_utc: AwareDatetime
    producer_version: str = Field(min_length=1)

    @field_validator("created_at_utc")
    @classmethod
    def require_created_at_utc(cls, value: datetime) -> datetime:
        if value.utcoffset() != timedelta(0):
            raise ValueError("timestamps must be timezone-aware UTC")
        return value
