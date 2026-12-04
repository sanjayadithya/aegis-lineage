from __future__ import annotations

from aegis_lineage.drift import detect_schema_and_lineage_drift, downstream_impact_urns
from aegis_lineage.models import (
    ColumnMetadata,
    DatasetNode,
    LineageEdge,
    SensitivityLevel,
)
from aegis_lineage.policy import PolicyEngine, ProposalCheckInput
from aegis_lineage.solidatus_mock import MockSolidatusClient


def run_rehearsal() -> None:
    # 1. Start with our practice map and rulebook
    client = MockSolidatusClient()
    policy = PolicyEngine()

    # 2. Define two sample tables: a customer table and an analytics report table
    customers_expected = DatasetNode(
        urn="azure_sql://sales/dbo/customers",
        system="azure_sql",
        domain="customer_core",
        owner="crm-team",
        columns=[
            ColumnMetadata(name="customer_id", data_type="bigint", nullable=False),
            ColumnMetadata(name="email_address", data_type="varchar(255)", sample_tags=["email"]),
        ],
    )
    analytics_report = DatasetNode(
        urn="synapse://dw/analytics/customer_summary",
        system="synapse",
        domain="analytics",
        owner="bi-team",
        columns=[
            ColumnMetadata(name="customer_id", data_type="bigint", nullable=False),
        ],
    )
    existing_edge = LineageEdge(
        edge_id="edge-1",
        source_urn=customers_expected.urn,
        source_column="customer_id",
        target_urn=analytics_report.urn,
        target_column="customer_id",
        transformation="CAST(customer_id AS BIGINT)",
        approved=True,
    )

    client.upsert_node(customers_expected)
    client.upsert_node(analytics_report)
    client.upsert_edge(existing_edge)

    # 3. Pretend someone added a new column 'national_id' to the live customer table
    customers_observed = customers_expected.model_copy(
        update={
            "columns": [
                *customers_expected.columns,
                ColumnMetadata(
                    name="national_id",
                    data_type="varchar(32)",
                    sample_tags=["gov_id"],
                ),
            ]
        }
    )

    # 4. Check for drift and downstream impact
    drifts = detect_schema_and_lineage_drift(
        customers_expected,
        customers_observed,
        client.list_edges(),
    )
    impacted = downstream_impact_urns(customers_expected.urn, client.list_edges())

    # 5. Test what the rulebook says if 'national_id' is proposed into analytics unmasked
    check_input = ProposalCheckInput(
        confidence=0.90,
        sensitivity=SensitivityLevel.RESTRICTED_PII,
        target_domain=analytics_report.domain,
        requires_masking=False,
    )
    guardrail = policy.evaluate(check_input)

    print("=== Drift Findings ===")
    for item in drifts:
        print(f"- [{item.kind.value}] col={item.column_name} breaking={item.is_breaking}: {item.details}")

    print("\n=== Downstream Impact ===")
    print("Impacted datasets:", impacted)

    print("\n=== Policy Check ===")
    print("Decision:", guardrail.decision.value)
    print("Triggered rules:", guardrail.triggered_rules)
    print("Reasons:", guardrail.reasons)


if __name__ == "__main__":
    run_rehearsal()