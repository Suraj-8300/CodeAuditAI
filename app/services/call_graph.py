"""
call_graph.py
-------------
Builds an in-memory directed dependency and call graph across a repository.
Computes module import edges, blast-radius (reverse dependencies), degree
centrality, entry points, and entry-to-sink taint paths without requiring
heavy external graph libraries.
"""

import os
from collections import defaultdict, deque
from typing import Dict, List, Any, Set, Tuple
from app.services.ast_analyzer import ASTAnalyzer


class CallGraphService:
    """Constructs and queries directed module dependency & call graphs."""

    @staticmethod
    def build_graph(repo_root: str, file_paths: List[str]) -> Dict[str, Any]:
        """
        Parses files with ASTAnalyzer and constructs a directed dependency graph.
        Returns nodes, edges, metrics, entry_points, and taint_paths.
        """
        norm_root = os.path.abspath(repo_root)
        rel_map: Dict[str, str] = {}
        module_to_rel: Dict[str, str] = {}
        analyses: Dict[str, Dict[str, Any]] = {}

        for fp in file_paths:
            abs_fp = os.path.abspath(fp)
            rel = os.path.relpath(abs_fp, norm_root)
            rel_map[abs_fp] = rel
            # Map dotted Python module names & stem names for import resolution
            stem = os.path.splitext(rel)[0]
            dotted = stem.replace(os.sep, ".")
            module_to_rel[dotted] = rel
            module_to_rel[os.path.basename(stem)] = rel
            analyses[rel] = ASTAnalyzer.analyze_file(abs_fp)

        edges: List[Dict[str, str]] = []
        adj: Dict[str, Set[str]] = defaultdict(set)
        rev_adj: Dict[str, Set[str]] = defaultdict(set)

        for rel, data in analyses.items():
            for imp in data.get("imports", []):
                target = CallGraphService._resolve_import(imp, module_to_rel)
                if target and target != rel and target not in adj[rel]:
                    adj[rel].add(target)
                    rev_adj[target].add(rel)
                    edges.append({"source": rel, "target": target, "type": "import"})

        # Build node payloads with centrality & blast radius
        nodes: List[Dict[str, Any]] = []
        entry_points: List[str] = []
        sink_modules: List[str] = []

        for rel, data in analyses.items():
            in_deg = len(rev_adj[rel])
            out_deg = len(adj[rel])
            has_entries = bool(data.get("entry_points"))
            has_sinks = bool(data.get("sinks"))
            if has_entries:
                entry_points.append(rel)
            if has_sinks:
                sink_modules.append(rel)

            nodes.append({
                "id": rel,
                "label": os.path.basename(rel),
                "symbols": len(data.get("symbols", [])),
                "in_degree": in_deg,
                "out_degree": out_deg,
                "centrality": in_deg + out_deg,
                "is_entry_point": has_entries,
                "has_sinks": has_sinks,
                "sinks": data.get("sinks", []),
                "static_findings": len(data.get("static_findings", [])),
            })

        nodes.sort(key=lambda n: n["centrality"], reverse=True)

        # Compute entry-point-to-sink paths via BFS
        taint_paths = CallGraphService._find_entry_to_sink_paths(
            entry_points, set(sink_modules), adj, analyses
        )

        return {
            "repo_path": norm_root,
            "node_count": len(nodes),
            "edge_count": len(edges),
            "nodes": nodes,
            "edges": edges,
            "entry_points": entry_points,
            "sink_modules": sink_modules,
            "high_centrality": [n["id"] for n in nodes[:5] if n["centrality"] > 0],
            "taint_paths": taint_paths,
        }

    @staticmethod
    def _resolve_import(imp: str, module_to_rel: Dict[str, str]) -> str:
        if imp in module_to_rel:
            return module_to_rel[imp]
        # Try progressively shorter prefixes (e.g., app.services.sqlite_db -> sqlite_db)
        parts = imp.split(".")
        for i in range(len(parts)):
            candidate = ".".join(parts[i:])
            if candidate in module_to_rel:
                return module_to_rel[candidate]
        last = parts[-1]
        return module_to_rel.get(last, "")

    @staticmethod
    def _find_entry_to_sink_paths(
        entry_points: List[str],
        sink_set: Set[str],
        adj: Dict[str, Set[str]],
        analyses: Dict[str, Dict[str, Any]],
        max_paths: int = 15,
    ) -> List[Dict[str, Any]]:
        paths: List[Dict[str, Any]] = []
        for entry in entry_points:
            queue: deque[Tuple[str, List[str]]] = deque([(entry, [entry])])
            visited: Set[str] = {entry}
            while queue and len(paths) < max_paths:
                curr, path = queue.popleft()
                if curr in sink_set:
                    paths.append({
                        "entry": entry,
                        "sink_module": curr,
                        "sinks": analyses[curr].get("sinks", []),
                        "path": path,
                        "hops": len(path) - 1,
                    })
                for nxt in adj.get(curr, set()):
                    if nxt not in visited and len(path) < 6:
                        visited.add(nxt)
                        queue.append((nxt, path + [nxt]))
        return paths

    @staticmethod
    def get_file_blast_radius(graph: Dict[str, Any], rel_path: str) -> Dict[str, Any]:
        """Returns direct callers (dependents), callees (imports), and relevant taint paths for one file."""
        callers = [e["source"] for e in graph.get("edges", []) if e["target"] == rel_path]
        callees = [e["target"] for e in graph.get("edges", []) if e["source"] == rel_path]
        related_paths = [
            p for p in graph.get("taint_paths", [])
            if rel_path in p.get("path", [])
        ]
        return {
            "file": rel_path,
            "imported_by": sorted(set(callers)),
            "imports": sorted(set(callees)),
            "related_taint_paths": related_paths,
        }
