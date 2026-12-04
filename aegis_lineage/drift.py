from __future__ import annotations

from collections import deque

from aegis_lineage.models import (
    ColumnMetadata,
    DatasetNode,
    DriftFinding,
    DriftKind,
    LineageEdge,
)


def detect_schema_and_lineage_drift(
    expected: DatasetNode,
    observed: DatasetNode,
    edges: list[LineageEdge],
) -> list[DriftFinding]:
    """Compare what we expected vs. what we actually see right now."""
    findings: list[DriftFinding] = []

    expected_cols: dict[str, ColumnMetadata] = {col.name: col for col in expected.columns}
    observed_cols: dict[str, ColumnMetadata] = {col.name: col for col in observed.columns}

    # 1. Check for new columns or type changes in observed columns
    for col_name, obs_col in observed_cols.items():
        if col_name not in expected_cols:
            findings.append(
                DriftFinding(
                    drift_id=f"drift-{expected.urn}-{col_name}-new",
                    kind=DriftKind.NEW_COLUMN,
                    dataset_urn=expected.urn,
                    column_name=col_name,
                    details=f"New column '{col_name}' ({obs_col.data_type}) appeared",
                    is_breaking=False,
                )
            )
        else:
            exp_col = expected_cols[col_name]
            if exp_col.data_type.lower() != obs_col.data_type.lower():
                findings.append(
                    DriftFinding(
                        drift_id=f"drift-{expected.urn}-{col_name}-type",
                        kind=DriftKind.TYPE_CHANGED,
                        dataset_urn=expected.urn,
                        column_name=col_name,
                        details=f"Type changed from {exp_col.data_type} to {obs_col.data_type}",
                        is_breaking=True,
                    )
                )

    # 2. Check for columns that disappeared
    for col_name in expected_cols:
        if col_name not in observed_cols:
            findings.append(
                DriftFinding(
                    drift_id=f"drift-{expected.urn}-{col_name}-removed",
                    kind=DriftKind.REMOVED_COLUMN,
                    dataset_urn=expected.urn,
                    column_name=col_name,
                    details=f"Expected column '{col_name}' is no longer present",
                    is_breaking=True,
                )
            )

    # 3. Check for observed columns that have no outgoing lineage edge yet
    mapped_source_cols = {
        edge.source_column for edge in edges if edge.source_urn == expected.urn
    }
    for col_name in observed_cols:
        if col_name not in mapped_source_cols:
            findings.append(
                DriftFinding(
                    drift_id=f"drift-{expected.urn}-{col_name}-unmapped",
                    kind=DriftKind.MISSING_LINEAGE_EDGE,
                    dataset_urn=expected.urn,
                    column_name=col_name,
                    details=f"Column '{col_name}' has no outgoing lineage edge",
                    is_breaking=False,
                )
            )

    return findings


def downstream_impact_urns(root_urn: str, edges: list[LineageEdge]) -> list[str]:
    """Find downstream datasets affected if root_urn changes."""
    neighbors: dict[str, list[str]] = {}
    for edge in edges:
        neighbors.setdefault(edge.source_urn, []).append(edge.target_urn)

    seen: set[str] = set()
    impacted: list[str] = []
    queue: deque[str] = deque(neighbors.get(root_urn, []))

    while queue:
        current = queue.popleft()
        if current == root_urn or current in seen:
            continue
        seen.add(current)
        impacted.append(current)
        for nxt in neighbors.get(current, []):
            if nxt not in seen:
                queue.append(nxt)

    return impacted