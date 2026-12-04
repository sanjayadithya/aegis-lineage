from __future__ import annotations

from dataclasses import dataclass, field

from aegis_lineage.agent import AgentRunner, LineageAgentTools, LineageComplianceAgent
from aegis_lineage.drift import detect_schema_and_lineage_drift, downstream_impact_urns
from aegis_lineage.governance import AuditLedger, HitlQueue
from aegis_lineage.models import (
    DatasetNode,
    DriftFinding,
    HitlReviewItem,
    HitlStatus,
    LineageEdge,
    LineageProposal,
    PolicyDecision,
)
from aegis_lineage.policy import PolicyEngine, ProposalCheckInput, GuardrailResult
from aegis_lineage.solidatus_mock import MockSolidatusClient


@dataclass
class RunSummary:
    run_id: str
    drifts: list[DriftFinding] = field(default_factory=list)
    impacted_urns: list[str] = field(default_factory=list)
    proposal: LineageProposal | None = None
    evaluation: GuardrailResult | None = None
    hitl_item: HitlReviewItem | None = None
    merged_edge: LineageEdge | None = None


class GovernanceOrchestrator:
    """Coordinates drift detection, AI proposals, deterministic policy, HITL, and audit logs."""

    def __init__(
        self,
        *,
        solidatus: MockSolidatusClient,
        policy: PolicyEngine,
        agent_runner: AgentRunner,
        audit_ledger: AuditLedger,
        hitl_queue: HitlQueue,
    ) -> None:
        self._solidatus = solidatus
        self._policy = policy
        self._agent_runner = agent_runner
        self._audit = audit_ledger
        self._hitl = hitl_queue
        self._audit_seq = 0
        self._hitl_seq = 0

    def _next_audit_id(self) -> str:
        self._audit_seq += 1
        return f"aud-{self._audit_seq:04d}"

    def _next_hitl_id(self) -> str:
        self._hitl_seq += 1
        return f"hitl-{self._hitl_seq:04d}"

    def run_column_governance(
        self,
        *,
        run_id: str,
        expected_node: DatasetNode,
        observed_node: DatasetNode,
        target_node: DatasetNode,
        source_column: str,
        target_column: str,
        proposal_id: str,
        edge_id: str,
        branch: str = "main",
    ) -> RunSummary:
        edges = self._solidatus.list_edges(branch=branch)
        drifts = detect_schema_and_lineage_drift(expected_node, observed_node, edges)
        impacted = downstream_impact_urns(expected_node.urn, edges)

        nodes_by_urn = {
            expected_node.urn: observed_node,
            target_node.urn: target_node,
        }
        agent = LineageComplianceAgent(
            runner=self._agent_runner,
            tools=LineageAgentTools(nodes_by_urn=nodes_by_urn, edges=edges),
        )
        proposal = agent.propose_lineage(
            proposal_id=proposal_id,
            source_urn=observed_node.urn,
            source_column=source_column,
            target_urn=target_node.urn,
            target_column=target_column,
        )

        self._audit.record(
            audit_id=self._next_audit_id(),
            run_id=run_id,
            actor="ai_agent",
            action="propose_lineage",
            subject_urn=target_node.urn,
            decision=PolicyDecision.ALLOW,
            confidence=proposal.confidence,
            evidence_payload={
                "proposal": proposal.model_dump(),
                "drifts_count": len(drifts),
                "impacted_urns": impacted,
            },
        )

        evaluation = self._policy.evaluate(
            ProposalCheckInput(
                confidence=proposal.confidence,
                sensitivity=proposal.sensitivity,
                target_domain=target_node.domain,
                requires_masking=proposal.requires_masking,
            )
        )

        hitl_item: HitlReviewItem | None = None
        merged_edge: LineageEdge | None = None

        if evaluation.decision == PolicyDecision.REQUIRE_HITL:
            hitl_item = self._hitl.enqueue(
                item_id=self._next_hitl_id(),
                run_id=run_id,
                target_domain=target_node.domain,
                proposal=proposal,
                evaluation=evaluation,
            )
        elif evaluation.decision == PolicyDecision.ALLOW:
            merged_edge = LineageEdge(
                edge_id=edge_id,
                source_urn=observed_node.urn,
                source_column=proposal.source_column,
                target_urn=target_node.urn,
                target_column=proposal.target_column,
                transformation=proposal.transformation_summary,
                is_masked=proposal.requires_masking,
                approved=True,
            )
            self._solidatus.upsert_edge(merged_edge, branch=branch)

        self._audit.record(
            audit_id=self._next_audit_id(),
            run_id=run_id,
            actor="policy_engine",
            action="evaluate_proposal",
            subject_urn=target_node.urn,
            decision=evaluation.decision,
            confidence=proposal.confidence,
            evidence_payload={
                "proposal_id": proposal.proposal_id,
                "evaluation": evaluation.model_dump(),
                "hitl_item_id": hitl_item.item_id if hitl_item else None,
            },
        )

        return RunSummary(
            run_id=run_id,
            drifts=drifts,
            impacted_urns=impacted,
            proposal=proposal,
            evaluation=evaluation,
            hitl_item=hitl_item,
            merged_edge=merged_edge,
        )

    def approve_and_apply_hitl(
        self,
        *,
        item_id: str,
        reviewer: str,
        edge_id: str,
        comment: str = "",
        updated_requires_masking: bool | None = None,
        branch: str = "main",
    ) -> LineageEdge:
        resolved = self._hitl.resolve(
            item_id,
            status=HitlStatus.EDITED if updated_requires_masking is not None else HitlStatus.APPROVED,
            reviewer=reviewer,
            comment=comment,
            updated_requires_masking=updated_requires_masking,
        )

        edge = LineageEdge(
            edge_id=edge_id,
            source_urn=resolved.proposal.source_urn,
            source_column=resolved.proposal.source_column,
            target_urn=resolved.proposal.target_urn,
            target_column=resolved.proposal.target_column,
            transformation=resolved.proposal.transformation_summary,
            is_masked=resolved.proposal.requires_masking,
            approved=True,
        )
        self._solidatus.upsert_edge(edge, branch=branch)

        self._audit.record(
            audit_id=self._next_audit_id(),
            run_id=resolved.run_id,
            actor=f"human:{reviewer}",
            action="hitl_approve_and_apply",
            subject_urn=resolved.proposal.target_urn,
            decision=PolicyDecision.ALLOW,
            confidence=resolved.proposal.confidence,
            evidence_payload={
                "hitl_item_id": resolved.item_id,
                "status": resolved.status.value,
                "comment": comment,
                "edge": edge.model_dump(),
            },
        )
        return edge