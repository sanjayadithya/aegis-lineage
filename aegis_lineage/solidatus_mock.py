from __future__ import annotations

from dataclasses import dataclass, field

from aegis_lineage.models import DatasetNode, LineageEdge


@dataclass
class _BranchCopy:
    """One version/copy of the lineage graph (such as 'main' or a draft branch)."""

    nodes: dict[str, DatasetNode] = field(default_factory=dict)
    edges: dict[str, LineageEdge] = field(default_factory=dict)
    revision: int = 1


class MockSolidatusClient:
    """Fake/in-memory Solidatus client for local development and testing."""

    def __init__(self) -> None:
        self._branches: dict[str, _BranchCopy] = {"main": _BranchCopy()}
        self._merged_changes: list[dict[str, str]] = []

    def create_fork(self, branch_name: str, from_branch: str = "main") -> None:
        """Make a safe copy of an existing branch so changes can be tested first."""
        if from_branch not in self._branches:
            raise KeyError(f"Source branch '{from_branch}' does not exist")

        source = self._branches[from_branch]
        self._branches[branch_name] = _BranchCopy(
            nodes={k: v.model_copy(deep=True) for k, v in source.nodes.items()},
            edges={k: v.model_copy(deep=True) for k, v in source.edges.items()},
            revision=source.revision,
        )

    def upsert_node(self, node: DatasetNode, *, branch: str = "main") -> int:
        """Add a new dataset node or update an existing one on a branch."""
        state = self._get_branch(branch)
        state.nodes[node.urn] = node.model_copy(deep=True)
        state.revision += 1
        return state.revision

    def upsert_edge(self, edge: LineageEdge, *, branch: str = "main") -> int:
        """Add a new lineage connection or update an existing one on a branch."""
        state = self._get_branch(branch)
        state.edges[edge.edge_id] = edge.model_copy(deep=True)
        state.revision += 1
        return state.revision

    def get_node(self, urn: str, *, branch: str = "main") -> DatasetNode | None:
        """Fetch a single dataset node by its unique name (URN)."""
        node = self._get_branch(branch).nodes.get(urn)
        return node.model_copy(deep=True) if node else None

    def list_edges(self, *, branch: str = "main") -> list[LineageEdge]:
        """List all lineage connections on a branch."""
        return [edge.model_copy(deep=True) for edge in self._get_branch(branch).edges.values()]

    def merge_fork_to_main(self, branch_name: str, summary: str) -> int:
        """Copy tested branch changes into 'main' and record the merge summary."""
        if branch_name == "main":
            raise ValueError("Cannot merge 'main' into itself")

        draft = self._get_branch(branch_name)
        main = self._branches["main"]
        main.nodes = {k: v.model_copy(deep=True) for k, v in draft.nodes.items()}
        main.edges = {k: v.model_copy(deep=True) for k, v in draft.edges.items()}
        main.revision += 1

        self._merged_changes.append(
            {
                "branch": branch_name,
                "summary": summary,
                "revision": str(main.revision),
            }
        )
        return main.revision

    def _get_branch(self, branch: str) -> _BranchCopy:
        if branch not in self._branches:
            raise KeyError(f"Branch '{branch}' does not exist")
        return self._branches[branch]