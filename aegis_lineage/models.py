from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any

from pydantic import BaseModel, Field, field_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def canonical_sha256(payload: Any) -> str:
    serialized = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


class SensitivityLevel(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED_PII = "restricted_pii"


class PolicyDecision(str, Enum):
    ALLOW = "allow"
    REQUIRE_HITL = "require_hitl"
    BLOCK = "block"


class ColumnMetadata(BaseModel):
    name: str = Field(min_length=1)
    data_type: str = Field(min_length=1)
    nullable: bool = True
    sample_tags: list[str] = Field(default_factory=list)
    description: str = ""

    @field_validator("name")
    @classmethod
    def normalize_name(cls, v: str) -> str:
        return v.strip().lower()


class DatasetNode(BaseModel):
    urn: str = Field(min_length=1)
    system: str
    domain: str
    owner: str
    columns: list[ColumnMetadata] = Field(default_factory=list)
    valid_from: datetime = Field(default_factory=utc_now)


class LineageEdge(BaseModel):
    edge_id: str
    source_urn: str
    source_column: str
    target_urn: str
    target_column: str
    transformation: str = ""
    is_masked: bool = False
    approved: bool = False