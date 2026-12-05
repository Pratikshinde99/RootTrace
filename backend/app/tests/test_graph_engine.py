"""
app/tests/test_graph_engine.py

Tests for the Dependency Graph Engine:
- Direct dependency depth d=1
- Transitive dependency depth d=2, d=3
- Shared dependency resolution (shortest path wins)
- Cycle safety (no infinite recursion)
- Lineage path tracking
"""

import pytest
from app.services.parser.lockfile_parser import ParsedPackage, ParsedDependencyEdge
from app.services.graph.graph_engine import build_dependency_graph


class TestDependencyGraphEngine:
    def test_direct_and_transitive_depths(self):
        """
        payment-api (d=0)
          -> internal-router (d=1)
            -> lodash (d=2)
        """
        packages = [
            ParsedPackage(name="internal-router", version="1.4.0", is_direct=True),
            ParsedPackage(name="lodash", version="4.17.15", is_direct=False),
        ]
        edges = [
            ParsedDependencyEdge(parent_name="payment-api", child_name="internal-router"),
            ParsedDependencyEdge(parent_name="internal-router", child_name="lodash"),
        ]

        graph = build_dependency_graph(
            root_name="payment-api",
            packages=packages,
            edges=edges,
            direct_dependency_names=["internal-router"],
        )

        assert graph.nodes["payment-api"].depth == 0
        assert graph.nodes["internal-router@1.4.0"].depth == 1
        assert graph.nodes["internal-router@1.4.0"].is_direct is True
        assert graph.nodes["lodash@4.17.15"].depth == 2
        assert graph.nodes["lodash@4.17.15"].is_direct is False

        # Lineage path verification
        assert graph.nodes["lodash@4.17.15"].path_from_root == ["payment-api", "internal-router", "lodash"]

    def test_shared_dependency_shortest_path_wins(self):
        """
        Package 'debug' is reachable at d=1 directly AND at d=3 transitively.
        Shortest path must win: d=1.
        """
        packages = [
            ParsedPackage(name="debug", version="4.3.0", is_direct=True),
            ParsedPackage(name="express", version="4.18.0", is_direct=True),
            ParsedPackage(name="router", version="1.0.0", is_direct=False),
        ]
        edges = [
            # Direct path: root -> debug (d=1)
            ParsedDependencyEdge(parent_name="root", child_name="debug"),
            # Transitive path: root -> express (d=1) -> router (d=2) -> debug (d=3)
            ParsedDependencyEdge(parent_name="root", child_name="express"),
            ParsedDependencyEdge(parent_name="express", child_name="router"),
            ParsedDependencyEdge(parent_name="router", child_name="debug"),
        ]

        graph = build_dependency_graph(
            root_name="root",
            packages=packages,
            edges=edges,
            direct_dependency_names=["debug", "express"],
        )

        assert graph.package_depths["debug"] == 1
        assert graph.nodes["debug@4.3.0"].depth == 1
        assert graph.nodes["debug@4.3.0"].is_direct is True

    def test_cycle_handling_without_infinite_recursion(self):
        """
        Dependency cycle: A -> B -> C -> A
        Must terminate safely with BFS and not hang or exceed recursion depth.
        """
        packages = [
            ParsedPackage(name="pkg-a", version="1.0.0", is_direct=True),
            ParsedPackage(name="pkg-b", version="1.0.0", is_direct=False),
            ParsedPackage(name="pkg-c", version="1.0.0", is_direct=False),
        ]
        edges = [
            ParsedDependencyEdge(parent_name="root", child_name="pkg-a"),
            ParsedDependencyEdge(parent_name="pkg-a", child_name="pkg-b"),
            ParsedDependencyEdge(parent_name="pkg-b", child_name="pkg-c"),
            ParsedDependencyEdge(parent_name="pkg-c", child_name="pkg-a"),  # Cycle back to A
        ]

        graph = build_dependency_graph(
            root_name="root",
            packages=packages,
            edges=edges,
            direct_dependency_names=["pkg-a"],
        )

        assert graph.package_depths["pkg-a"] == 1
        assert graph.package_depths["pkg-b"] == 2
        assert graph.package_depths["pkg-c"] == 3
        assert len(graph.edges) == 4
