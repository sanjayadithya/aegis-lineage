from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from pydantic import BaseModel, Field

from aegis_lineage.models import PolicyDecision, SensitivityLevel


class ProposalCheckInput(BaseModel):
    """Everything the rulebook needs to check a proposed column/lineage item."""

    confidence: float = Field(ge=0.0, le=1.0)
    sensitivity: SensitivityLevel
    target_domain: str
    requires_masking: bool = False


class GuardrailResult(BaseModel):
    """The rulebook's verdict and why it reached that verdict."""

    decision: PolicyDecision
    reasons: list[str] = Field(default_factory=list)
    triggered_rules: list[str] = Field(default_factory=list)


@dataclass(frozen=True)
class PolicySettings:
    """Configurable numbers and lists for our rules."""

    min_auto_approve_confidence: float = 0.85
    allowed_pii_domains: frozenset[str] = frozenset({"customer_core", "compliance_vault"})
    block_unmasked_pii_in_analytics: bool = True
    analytics_domains: frozenset[str] = frozenset({"analytics", "bi_reporting"})


class PolicyEngine:
    """Predictable, rule-based checks (no AI guessing here)."""

    def __init__(self, settings: PolicySettings | None = None) -> None:
        self.settings = settings or PolicySettings()

    def evaluate(self, item: ProposalCheckInput) -> GuardrailResult:
        reasons: list[str] = []
        rules: list[str] = []
        decision = PolicyDecision.ALLOW

        severity_rank = {
            PolicyDecision.ALLOW: 0,
            PolicyDecision.REQUIRE_HITL: 1,
            PolicyDecision.BLOCK: 2,
        }

        def apply_rule(next_decision: PolicyDecision, rule_id: str, reason: str) -> None:
            nonlocal decision
            rules.append(rule_id)
            reasons.append(reason)
            if severity_rank[next_decision] > severity_rank[decision]:
                decision = next_decision

        # 1. Low confidence -> human should double-check
        if item.confidence < self.settings.min_auto_approve_confidence:
            apply_rule(
                PolicyDecision.REQUIRE_HITL,
                "LOW_CONFIDENCE",
                f"Confidence {item.confidence:.2f} is below {self.settings.min_auto_approve_confidence:.2f}",
            )

        # 2. Sensitive personal data -> human review + check target area
        if item.sensitivity == SensitivityLevel.RESTRICTED_PII:
            apply_rule(
                PolicyDecision.REQUIRE_HITL,
                "RESTRICTED_PII_REVIEW",
                "Restricted PII requires human approval",
            )

            if item.target_domain not in self.settings.allowed_pii_domains:
                apply_rule(
                    PolicyDecision.REQUIRE_HITL,
                    "OUTSIDE_PII_DOMAIN",
                    f"Domain '{item.target_domain}' is not a standard PII domain",
                )

            if (
                self.settings.block_unmasked_pii_in_analytics
                and item.target_domain in self.settings.analytics_domains
                and not item.requires_masking #data is still unmasked
            ):
                apply_rule(
                    PolicyDecision.BLOCK,
                    "UNMASKED_PII_IN_ANALYTICS",
                    "Unmasked restricted PII cannot go into analytics/BI without masking",
                )

        return GuardrailResult(
            decision=decision,
            reasons=reasons,
            triggered_rules=rules,
        )