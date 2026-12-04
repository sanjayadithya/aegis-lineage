from __future__ import annotations

from aegis_lineage.models import (
    AuditRecord,
    HitlReviewItem,
    HitlStatus,
    LineageProposal,
    PolicyDecision,
    canonical_sha256,
    utc_now,
)
from aegis_lineage.policy import GuardrailResult

class AuditLedger:
    """Append-only record of governance decisions and evidence fingerprints."""

    def __init__(self) -> None:
        self._records: list[AuditRecord] = []

    def record(
        self,
        *,
        audit_id: str,
        run_id: str,
        actor: str,
        action: str,
        subject_urn: str,
        decision: PolicyDecision,
        evidence_payload: dict,
        confidence: float | None = None,
        metadata: dict | None = None,
    ) -> AuditRecord:
        entry = AuditRecord.create(
            audit_id=audit_id,
            run_id=run_id,
            actor=actor,
            action=action,
            subject_urn=subject_urn,
            decision=decision,
            evidence_payload=evidence_payload,
            confidence=confidence,
            metadata=metadata,
        )
        self._records.append(entry)
        return entry

    def list_records(self, *, run_id: str | None = None) -> list[AuditRecord]:
        if run_id is None:
            return list(self._records)
        return [r for r in self._records if r.run_id == run_id]

    @staticmethod
    def verify_evidence(record: AuditRecord, evidence_payload: dict) -> bool:
        """Return True if evidence_payload matches the stored SHA-256 fingerprint."""
        return record.evidence_hash == canonical_sha256(evidence_payload)


class HitlQueue:
    """Manages items paused for Human-in-the-Loop review."""

    def __init__(self) -> None:
        self._items: dict[str, HitlReviewItem] = {}

    def enqueue(
        self,
        *,
        item_id: str,
        run_id: str,
        target_domain: str,
        proposal: LineageProposal,
        evaluation: GuardrailResult,
    ) -> HitlReviewItem:
        item = HitlReviewItem(
            item_id=item_id,
            run_id=run_id,
            target_domain=target_domain,
            proposal=proposal.model_copy(deep=True),
            reasons=list(evaluation.reasons),
            triggered_rules=list(evaluation.triggered_rules),
            status=HitlStatus.PENDING,
        )
        self._items[item_id] = item
        return item.model_copy(deep=True)

    def get(self, item_id: str) -> HitlReviewItem:
        if item_id not in self._items:
            raise KeyError(f"HITL item '{item_id}' not found")
        return self._items[item_id].model_copy(deep=True)

    def list_pending(self) -> list[HitlReviewItem]:
        return [
            item.model_copy(deep=True)
            for item in self._items.values()
            if item.status == HitlStatus.PENDING
        ]

    def resolve(
        self,
        item_id: str,
        *,
        status: HitlStatus,
        reviewer: str,
        comment: str = "",
        updated_requires_masking: bool | None = None,
        updated_target_column: str | None = None,
    ) -> HitlReviewItem:
        if status == HitlStatus.PENDING:
            raise ValueError("Cannot resolve an item back to 'pending'")

        item = self._items.get(item_id)
        if not item:
            raise KeyError(f"HITL item '{item_id}' not found")

        if updated_requires_masking is not None:
            item.proposal.requires_masking = updated_requires_masking
        if updated_target_column is not None:
            item.proposal.target_column = updated_target_column.strip().lower()

        item.status = status
        item.reviewer = reviewer
        item.review_comment = comment
        item.reviewed_at = utc_now()
        return item.model_copy(deep=True)