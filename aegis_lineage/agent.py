from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from aegis_lineage.drift import downstream_impact_urns
from aegis_lineage.models import (
    ColumnMetadata,
    DatasetNode,
    LineageEdge,
    LineageProposal,
    SensitivityLevel,
)


@dataclass
class LineageAgentTools:
    """Bounded read-only tools the agent can use to gather context."""

    nodes_by_urn: dict[str, DatasetNode]
    edges: list[LineageEdge]

    def get_column_info(self, urn: str, column_name: str) -> ColumnMetadata | None:
        node = self.nodes_by_urn.get(urn)
        if not node:
            return None
        target = column_name.strip().lower()
        for col in node.columns:
            if col.name == target:
                return col
        return None

    def get_downstream_datasets(self, urn: str) -> list[str]:
        return downstream_impact_urns(urn, self.edges)


class AgentRunner(Protocol):
    """Adapter boundary for LLM / Azure AI Foundry / Microsoft Agent Framework."""

    def generate_proposal(
        self,
        *,
        proposal_id: str,
        source_urn: str,
        source_column: str,
        target_urn: str,
        target_column: str,
        column_meta: ColumnMetadata | None,
        downstream_urns: list[str],
    ) -> LineageProposal:
        ...


class RuleBasedDemoAgentRunner:
    """Local offline runner (no external API needed) for demos & baseline runs."""

    def generate_proposal(
        self,
        *,
        proposal_id: str,
        source_urn: str,
        source_column: str,
        target_urn: str,
        target_column: str,
        column_meta: ColumnMetadata | None,
        downstream_urns: list[str],
    ) -> LineageProposal:
        col_lower = source_column.lower()
        tags = {t.lower() for t in (column_meta.sample_tags if column_meta else [])}

        pii_keywords = ("national_id", "ssn", "aadhaar", "pan", "passport", "email", "phone", "mobile")
        is_pii = any(k in col_lower for k in pii_keywords) or bool(
            tags & {"gov_id", "pii", "email", "phone"}
        )

        if is_pii:
            sensitivity = SensitivityLevel.RESTRICTED_PII
            confidence = 0.91
            requires_masking = False
            rationale = (
                f"Column '{source_column}' (tags={sorted(tags)}) matches restricted PII indicators; "
                f"downstream impact spans {len(downstream_urns)} dataset(s)."
            )
        else:
            sensitivity = SensitivityLevel.INTERNAL
            confidence = 0.88
            requires_masking = False
            rationale = (
                f"Column '{source_column}' does not match restricted PII indicators; "
                f"classified as internal data."
            )

        return LineageProposal(
            proposal_id=proposal_id,
            source_urn=source_urn,
            source_column=source_column,
            target_urn=target_urn,
            target_column=target_column,
            sensitivity=sensitivity,
            confidence=confidence,
            transformation_summary=f"Map {source_column} -> {target_column}",
            requires_masking=requires_masking,
            rationale=rationale,
        )


class LineageComplianceAgent:
    """Coordinates tools, structured proposal generation, and basic output guardrails."""

    def __init__(self, runner: AgentRunner, tools: LineageAgentTools) -> None:
        self._runner = runner
        self._tools = tools

    def propose_lineage(
        self,
        *,
        proposal_id: str,
        source_urn: str,
        source_column: str,
        target_urn: str,
        target_column: str,
    ) -> LineageProposal:
        col_meta = self._tools.get_column_info(source_urn, source_column)
        downstream = self._tools.get_downstream_datasets(source_urn)

        proposal = self._runner.generate_proposal(
            proposal_id=proposal_id,
            source_urn=source_urn,
            source_column=source_column,
            target_urn=target_urn,
            target_column=target_column,
            column_meta=col_meta,
            downstream_urns=downstream,
        )

        # Agent output guardrail: ensure rationale is never empty
        if not proposal.rationale.strip():
            raise ValueError("Agent output guardrail failed: proposal rationale cannot be empty")

        return proposal