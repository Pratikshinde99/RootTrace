"""
app/services/graph/graph_engine.py

Directed dependency graph builder with topological shortest-path depth calculation.

Semantics:
    Repository Root = d = 0
    Direct Dependency = d = 1
    Transitive Dependency = d >= 2

Features:
    - Breadth-First Search (BFS) for shortest path from root
    - Cycle safe (visited node tracking prevents infinite loops)
    - Shared dependency handling (shortest path wins: min(depth))
    - Tracks exact dependency chain / lineage from root
"""

from collections import deque
from typing import Optional
from pydantic import BaseModel, Field
from app.services.parser.lockfile_parser import ParsedPackage, ParsedDependencyEdge


class GraphNode(BaseModel):
    """Node in the dependency graph."""
    id: str = Field(..., description="Unique node identifier (e.g. 'lodash@4.17.15')")
    name: str = Field(..., description="Package name")
    version: Optional[str] = Field(default=None, description="Resolved version")
    ecosystem: str = Field(default="npm")
    depth: int = Field(default=0, description="Topological distance d from root")
    is_direct: bool = Field(default=False, description="True if direct dependency (d=1)")
    path_from_root: list[str] = Field(default_factory=list, description="Ordered shortest path from root")
    scope: Optional[str] = None
    resolved_url: Optional[str] = None
    integrity: Optional[str] = None


class GraphEdge(BaseModel):
    """Directed edge between two dependency nodes."""
    parent_id: str
    parent_name: str
    child_id: str
    child_name: str
    relationship_type: str = "direct"  # "direct" or "transitive"
    depth: int = 1


class DependencyGraphResult(BaseModel):
    """Complete analyzed dependency graph structure."""
    root_id: str
    root_name: str
    nodes: dict[str, GraphNode]
    edges: list[GraphEdge]
    package_depths: dict[str, int]  # package_name -> shortest depth d


def build_dependency_graph(
    root_name: str,
    packages: list[ParsedPackage],
    edges: list[ParsedDependencyEdge],
    direct_dependency_names: list[str],
) -> DependencyGraphResult:
    """
    Construct a directed dependency graph and calculate exact shortest-path depth
    from the repository root for each package.

    Args:
        root_name: Name of the root repository or project.
        packages: List of parsed package definitions from lockfile.
        edges: List of raw parent-child dependency edges.
        direct_dependency_names: Set of direct dependency names declared at root.

    Returns:
        DependencyGraphResult containing all graph nodes with shortest depth d,
        graph edges, and path lineage.
    """
    root_id = root_name

    # Index packages by name (if multiple versions, map by name -> versions list)
    pkg_by_name: dict[str, list[ParsedPackage]] = {}
    for p in packages:
        pkg_by_name.setdefault(p.name, []).append(p)

    # Build adjacency list: parent_name -> list of child_names
    adjacency: dict[str, set[str]] = {}
    for edge in edges:
        p_name = edge.parent_name
        c_name = edge.child_name
        adjacency.setdefault(p_name, set()).add(c_name)

    # Ensure all direct dependencies have an edge from root_name
    for direct_name in direct_dependency_names:
        adjacency.setdefault(root_name, set()).add(direct_name)

    # BFS from root_name to calculate shortest distance and path
    # Queue stores: (current_node_name, current_depth, current_path)
    queue: deque[tuple[str, int, list[str]]] = deque([(root_name, 0, [root_name])])
    shortest_depths: dict[str, int] = {root_name: 0}
    shortest_paths: dict[str, list[str]] = {root_name: [root_name]}

    while queue:
        curr_name, curr_depth, curr_path = queue.popleft()

        for child_name in adjacency.get(curr_name, set()):
            # If child has not been visited yet, this is its shortest path
            if child_name not in shortest_depths:
                child_depth = curr_depth + 1
                child_path = curr_path + [child_name]
                shortest_depths[child_name] = child_depth
                shortest_paths[child_name] = child_path
                queue.append((child_name, child_depth, child_path))

    # Assemble GraphNode objects
    nodes: dict[str, GraphNode] = {}

    # 1. Root node (d = 0)
    nodes[root_id] = GraphNode(
        id=root_id,
        name=root_name,
        version=None,
        ecosystem="npm",
        depth=0,
        is_direct=False,
        path_from_root=[root_name],
    )

    # 2. Package nodes
    for p in packages:
        # Determine depth from shortest_depths; if unreached in BFS, default to 1 if direct else 2
        d = shortest_depths.get(p.name)
        if d is None:
            d = 1 if p.is_direct else 2
            path = [root_name, p.name]
        else:
            path = shortest_paths.get(p.name, [root_name, p.name])

        is_direct = (d == 1)
        node_id = f"{p.name}@{p.version}"

        nodes[node_id] = GraphNode(
            id=node_id,
            name=p.name,
            version=p.version,
            ecosystem=p.ecosystem,
            depth=d,
            is_direct=is_direct,
            path_from_root=path,
            scope=p.scope,
            resolved_url=p.resolved_url,
            integrity=p.integrity,
        )

    # Assemble GraphEdge objects
    graph_edges: list[GraphEdge] = []
    seen_edges: set[tuple[str, str]] = set()

    for edge in edges:
        p_name = edge.parent_name
        c_name = edge.child_name
        
        # Parent ID
        if p_name == root_name:
            p_id = root_id
        else:
            p_ver = edge.parent_version
            p_id = f"{p_name}@{p_ver}" if p_ver else p_name

        # Child ID
        c_ver = edge.child_version
        c_id = f"{c_name}@{c_ver}" if c_ver else c_name

        edge_key = (p_id, c_id)
        if edge_key not in seen_edges:
            seen_edges.add(edge_key)
            c_depth = shortest_depths.get(c_name, 1)
            rel_type = "direct" if c_depth <= 1 else "transitive"

            graph_edges.append(
                GraphEdge(
                    parent_id=p_id,
                    parent_name=p_name,
                    child_id=c_id,
                    child_name=c_name,
                    relationship_type=rel_type,
                    depth=c_depth,
                )
            )

    return DependencyGraphResult(
        root_id=root_id,
        root_name=root_name,
        nodes=nodes,
        edges=graph_edges,
        package_depths=shortest_depths,
    )
