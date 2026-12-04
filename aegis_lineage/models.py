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


class DriftKind(str, Enum):
    NEW_COLUMN = "new_column"
    REMOVED_COLUMN = "removed_column"
    TYPE_CHANGED = "type_changed"
    MISSING_LINEAGE_EDGE = "missing_lineage_edge"


class DriftFinding(BaseModel):
    drift_id: str
    kind: DriftKind
    dataset_urn: str
    column_name: str
    details: str
    is_breaking: bool

class LineageProposal(BaseModel):
    """Structured suggestion produced by the AI agent for a column/lineage item."""

    proposal_id: str
    source_urn: str
    source_column: str
    target_urn: str
    target_column: str
    sensitivity: SensitivityLevel
    confidence: float = Field(ge=0.0, le=1.0)
    transformation_summary: str
    requires_masking: bool = False
    rationale: str

class HitlStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EDITED = "edited"


class HitlReviewItem(BaseModel):
    """A high-risk or low-confidence item waiting for human review."""

    item_id: str
    run_id: str
    target_domain: str
    proposal: LineageProposal
    reasons: list[str] = Field(default_factory=list)
    triggered_rules: list[str] = Field(default_factory=list)
    status: HitlStatus = HitlStatus.PENDING
    reviewer: str | None = None
    review_comment: str = ""
    reviewed_at: datetime | None = None


class AuditRecord(BaseModel):
    """One tamper-checked entry in our governance diary."""

    audit_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    run_id: str
    actor: str
    action: str
    subject_urn: str
    decision: PolicyDecision
    confidence: float | None = None
    evidence_hash: str
    metadata: dict[str, Any] = Field(default_factory=dict)

    @classmethod
    def create(
        cls,
        *,
        audit_id: str,
        run_id: str,
        actor: str,
        action: str,
        subject_urn: str,
        decision: PolicyDecision,
        evidence_payload: dict[str, Any],
        confidence: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditRecord:
        return cls(
            audit_id=audit_id,
            run_id=run_id,
            actor=actor,
            action=action,
            subject_urn=subject_urn,
            decision=decision,
            confidence=confidence,
            evidence_hash=canonical_sha256(evidence_payload),
            metadata=metadata or {},
        )