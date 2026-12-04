from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from aegis_lineage.agent import LineageAgentTools, LineageComplianceAgent
from aegis_lineage.drift import detect_schema_and_lineage_drift, downstream_impact_urns
from aegis_lineage.governance import AuditLedger, HitlQueue
from aegis_lineage.models import (
    ColumnMetadata,
    DatasetNode,
    DriftKind,
    HitlStatus,
    LineageEdge,
    LineageProposal,
    PolicyDecision,
    SensitivityLevel,
)
from aegis_lineage.orchestrator import GovernanceOrchestrator
from aegis_lineage.policy import PolicyEngine, ProposalCheckInput
from aegis_lineage.solidatus_mock import MockSolidatusClient


def _sample_nodes() -> tuple[DatasetNode, DatasetNode, DatasetNode]:
    src = DatasetNode(
        urn="azure_sql://crm/dbo/customers",
        system="azure_sql",
        domain="customer_core",
        owner="crm-team",
        columns=[
            ColumnMetadata(name="customer_id", data_type="bigint", nullable=False),
            ColumnMetadata(name="national_id", data_type="varchar(32)", sample_tags=["gov_id"]),
        ],
    )
    analytics = DatasetNode(
        urn="synapse://dw/analytics/customer_view",
        system="synapse",
        domain="analytics",
        owner="bi-team",
        columns=[ColumnMetadata(name="customer_id", data_type="bigint", nullable=False)],
    )
    vault = DatasetNode(
        urn="synapse://dw/compliance_vault/pii_audit_map",
        system="synapse",
        domain="compliance_vault",
        owner="gov-team",
        columns=[ColumnMetadata(name="customer_id", data_type="bigint", nullable=False)],
    )
    return src, analytics, vault


# --- 1. Unit Tests: Policy, Drift & Agent Guardrails ---


def test_policy_blocks_unmasked_restricted_pii_in_analytics() -> None:
    engine = PolicyEngine()
    result = engine.evaluate(
        ProposalCheckInput(
            confidence=0.95,
            sensitivity=SensitivityLevel.RESTRICTED_PII,
            target_domain="analytics",
            requires_masking=False,
        )
    )
    assert result.decision == PolicyDecision.BLOCK
    assert "UNMASKED_PII_IN_ANALYTICS" in result.triggered_rules


def test_policy_requires_hitl_on_low_confidence() -> None:
    engine = PolicyEngine()
    result = engine.evaluate(
        ProposalCheckInput(
            confidence=0.60,
            sensitivity=SensitivityLevel.INTERNAL,
            target_domain="analytics",
            requires_masking=False,
        )
    )
    assert result.decision == PolicyDecision.REQUIRE_HITL
    assert "LOW_CONFIDENCE" in result.triggered_rules


def test_drift_and_downstream_impact_with_cycle_safety() -> None:
    src, analytics, _ = _sample_nodes()
    observed = src.model_copy(
        update={
            "columns": [
                ColumnMetadata(name="customer_id", data_type="varchar(64)", nullable=False),  # type changed
                ColumnMetadata(name="extra_col", data_type="text"),  # new + unmapped
            ]
        }
    )
    edges = [
        LineageEdge(
            edge_id="e1",
            source_urn=src.urn,
            source_column="customer_id",
            target_urn=analytics.urn,
            target_column="customer_id",
        ),
        # Cycle back to src to ensure downstream traversal does not loop infinitely
        LineageEdge(
            edge_id="e2",
            source_urn=analytics.urn,
            source_column="customer_id",
            target_urn=src.urn,
            target_column="customer_id",
        ),
    ]

    drifts = detect_schema_and_lineage_drift(src, observed, edges)
    kinds = {d.kind for d in drifts}
    assert DriftKind.REMOVED_COLUMN in kinds
    assert DriftKind.TYPE_CHANGED in kinds
    assert DriftKind.NEW_COLUMN in kinds
    assert DriftKind.MISSING_LINEAGE_EDGE in kinds

    impacted = downstream_impact_urns(src.urn, edges)
    assert impacted == [analytics.urn]


def test_agent_output_guardrail_rejects_empty_rationale() -> None:
    src, analytics, _ = _sample_nodes()
    mock_runner = MagicMock()
    mock_runner.generate_proposal.return_value = LineageProposal(
        proposal_id="p-bad",
        source_urn=src.urn,
        source_column="national_id",
        target_urn=analytics.urn,
        target_column="national_id",
        sensitivity=SensitivityLevel.RESTRICTED_PII,
        confidence=0.90,
        transformation_summary="direct copy",
        requires_masking=False,
        rationale="   ",  # violates guardrail
    )

    agent = LineageComplianceAgent(
        runner=mock_runner,
        tools=LineageAgentTools(nodes_by_urn={src.urn: src, analytics.urn: analytics}, edges=[]),
    )

    with pytest.raises(ValueError, match="rationale cannot be empty"):
        agent.propose_lineage(
            proposal_id="p-bad",
            source_urn=src.urn,
            source_column="national_id",
            target_urn=analytics.urn,
            target_column="national_id",
        )


# --- 2. Integration Tests: Mocking LLM & Solidatus Calls ---


def test_orchestrator_blocks_and_does_not_write_edge_to_solidatus() -> None:
    src, analytics, _ = _sample_nodes()
    solidatus = MockSolidatusClient()
    ledger = AuditLedger()
    hitl = HitlQueue()

    mock_llm_runner = MagicMock()
    mock_llm_runner.generate_proposal.return_value = LineageProposal(
        proposal_id="p-1",
        source_urn=src.urn,
        source_column="national_id",
        target_urn=analytics.urn,
        target_column="national_id",
        sensitivity=SensitivityLevel.RESTRICTED_PII,
        confidence=0.95,
        transformation_summary="copy raw id",
        requires_masking=False,
        rationale="Detected government ID column",
    )

    with patch.object(solidatus, "upsert_edge", wraps=solidatus.upsert_edge) as spy_upsert_edge:
        orch = GovernanceOrchestrator(
            solidatus=solidatus,
            policy=PolicyEngine(),
            agent_runner=mock_llm_runner,
            audit_ledger=ledger,
            hitl_queue=hitl,
        )

        summary = orch.run_column_governance(
            run_id="run-test-block",
            expected_node=src,
            observed_node=src,
            target_node=analytics,
            source_column="national_id",
            target_column="national_id",
            proposal_id="p-1",
            edge_id="e-should-not-exist",
        )

        assert summary.evaluation is not None
        assert summary.evaluation.decision == PolicyDecision.BLOCK
        assert summary.hitl_item is None
        assert summary.merged_edge is None
        spy_upsert_edge.assert_not_called()
        assert solidatus.list_edges() == []
        assert len(ledger.list_records(run_id="run-test-block")) == 2


def test_orchestrator_hitl_flow_and_audit_hash_verification() -> None:
    src, _, vault = _sample_nodes()
    solidatus = MockSolidatusClient()
    ledger = AuditLedger()
    hitl = HitlQueue()

    mock_llm_runner = MagicMock()
    mock_llm_runner.generate_proposal.return_value = LineageProposal(
        proposal_id="p-2",
        source_urn=src.urn,
        source_column="national_id",
        target_urn=vault.urn,
        target_column="national_id",
        sensitivity=SensitivityLevel.RESTRICTED_PII,
        confidence=0.92,
        transformation_summary="tokenized id",
        requires_masking=False,
        rationale="Restricted PII routed to compliance vault for review",
    )

    orch = GovernanceOrchestrator(
        solidatus=solidatus,
        policy=PolicyEngine(),
        agent_runner=mock_llm_runner,
        audit_ledger=ledger,
        hitl_queue=hitl,
    )

    summary = orch.run_column_governance(
        run_id="run-test-hitl",
        expected_node=src,
        observed_node=src,
        target_node=vault,
        source_column="national_id",
        target_column="national_id",
        proposal_id="p-2",
        edge_id="e-vault-1",
    )

    assert summary.evaluation is not None
    assert summary.evaluation.decision == PolicyDecision.REQUIRE_HITL
    assert summary.hitl_item is not None
    assert len(hitl.list_pending()) == 1
    assert solidatus.list_edges() == []  # Not merged yet while pending human review

    applied_edge = orch.approve_and_apply_hitl(
        item_id=summary.hitl_item.item_id,
        reviewer="lead.compliance",
        edge_id="e-vault-1",
        comment="Approved with masking enabled",
        updated_requires_masking=True,
    )

    assert applied_edge.approved is True
    assert applied_edge.is_masked is True
    assert len(hitl.list_pending()) == 0
    assert len(solidatus.list_edges()) == 1
    assert hitl.get(summary.hitl_item.item_id).status == HitlStatus.EDITED

    records = ledger.list_records(run_id="run-test-hitl")
    assert len(records) == 3
    first_record = records[0]
    assert summary.proposal is not None
    original_evidence = {
        "proposal": summary.proposal.model_dump(),
        "drifts_count": 0,
        "impacted_urns": [],
    }
    assert ledger.verify_evidence(first_record, original_evidence) is True
    assert ledger.verify_evidence(first_record, {"tampered": True}) is False