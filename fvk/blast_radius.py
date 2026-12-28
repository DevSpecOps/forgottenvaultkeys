"""
Cross-Layer IaC & AST Data-Flow Blast Radius Analyzer (`fvk blast-radius`).
Traces secret variables from infrastructure manifests (.env, docker-compose.yml,
Dockerfile) into Python AST consumers (os.environ.get / os.getenv) and downstream
network/cloud sinks—distinguishing dead forgotten keys from production-critical ones.
"""

from __future__ import annotations

import ast
import os
import re
from collections import defaultdict, deque
from pathlib import Path

IGNORED_DIRS = {
    ".git", ".mycodex", ".workstate", ".fvk-cache", ".venv", "venv", "node_modules", "__pycache__",
    ".idea", ".vscode", "dist", "build", "tests",
}

SENSITIVE_NAME_TOKENS = (
    "secret", "token", "passwd", "password", "api_key",
    "apikey", "auth", "credential", "private_key",
)

EXTERNAL_SINKS = (
    "boto3", "requests", "httpx", "urllib", "psycopg2",
    "asyncpg", "pymysql", "redis", "pymongo", "stripe",
    "smtplib", "paramiko", "openai", "anthropic",
)


def _is_sensitive_name(name: str) -> bool:
    low = name.lower()
    return (
        low == "key"
        or low.endswith("_key")
        or any(tok in low for tok in SENSITIVE_NAME_TOKENS)
    )


def _scan_iac_sources(project_root: Path, base_dir: Path) -> dict[str, list[str]]:
    """Extract sensitive variable definitions from .env, docker-compose.yml, and Dockerfile."""
    iac_definitions: dict[str, list[str]] = defaultdict(list)
    if project_root.is_file():
        return iac_definitions

    env_assign_re = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
    yml_env_re = re.compile(r"^\s*(?:-\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*[:=]")
    docker_env_re = re.compile(r"^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\b")

    for root, dirs, files in os.walk(project_root):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for fname in files:
            fpath = Path(root) / fname
            rel_str = fpath.relative_to(base_dir).as_posix()
            low_name = fname.lower()

            if low_name.startswith(".env") and not low_name.endswith(".example"):
                pattern = env_assign_re
            elif low_name in {"docker-compose.yml", "docker-compose.yaml"}:
                pattern = yml_env_re
            elif low_name == "dockerfile" or low_name.startswith("dockerfile."):
                pattern = docker_env_re
            else:
                continue

            try:
                lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            for line_num, line in enumerate(lines, start=1):
                if "fvk:ignore" in line or line.strip().startswith("#"):
                    continue
                m = pattern.match(line)
                if m and _is_sensitive_name(m.group(1)):
                    iac_definitions[m.group(1)].append(f"{rel_str}:{line_num}")

    return iac_definitions


class _ModuleVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.secret_vars: dict[str, dict] = {}
        self.env_keys_read: dict[str, str] = {}
        self.imports: set[str] = set()
        self.sinks_used: set[str] = set()
        self.used_attributes: set[str] = set()
        self.func_tainted_by: dict[str, set[str]] = defaultdict(set)
        self._current_func: str | None = None

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root_pkg = alias.name.split(".")[int(0)]
            self.imports.add(alias.name)
            if root_pkg in EXTERNAL_SINKS:
                self.sinks_used.add(root_pkg)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            root_pkg = node.module.split(".")[int(0)]
            self.imports.add(node.module)
            if root_pkg in EXTERNAL_SINKS:
                self.sinks_used.add(root_pkg)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name) and _is_sensitive_name(target.id):
                source_kind = "env_lookup"
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    source_kind = "hardcoded_literal"
                self.secret_vars[target.id] = {
                    "line": node.lineno,
                    "source_kind": source_kind,
                }
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        # Track os.getenv("VAR") and os.environ.get("VAR")
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "getenv"}:
            first_argument = node.args[0] if node.args else None
            if isinstance(first_argument, ast.Constant) and isinstance(first_argument.value, str):
                env_key = first_argument.value
                if _is_sensitive_name(env_key):
                    self.env_keys_read[env_key] = self._current_func or "<module>"
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev = self._current_func
        self._current_func = node.name
        self.generic_visit(node)
        self._current_func = prev

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        prev = self._current_func
        self._current_func = node.name
        self.generic_visit(node)
        self._current_func = prev

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.used_attributes.add(node.attr)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load) and node.id in self.secret_vars:
            scope = self._current_func or "<module>"
            self.func_tainted_by[node.id].add(scope)
        self.generic_visit(node)


def analyze_blast_radius(project_root: Path) -> list[dict]:
    """Build Cross-Layer IaC + Python AST graph to compute secret blast radius."""
    base_dir = project_root.parent if project_root.is_file() else project_root
    iac_sources = _scan_iac_sources(project_root, base_dir)

    py_files: list[Path] = []
    if project_root.is_file() and project_root.suffix == ".py":
        py_files.append(project_root)
    else:
        for root, dirs, files in os.walk(project_root):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in files:
                if fname.endswith(".py"):
                    py_files.append(Path(root) / fname)

    module_visitors: dict[str, _ModuleVisitor] = {}
    module_paths: dict[str, str] = {}
    reverse_import_graph: dict[str, set[str]] = defaultdict(set)

    for fpath in py_files:
        try:
            source = fpath.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(source, filename=str(fpath))
        except SyntaxError:
            continue

        rel = fpath.relative_to(base_dir).with_suffix("")
        mod_name = ".".join(rel.parts)
        visitor = _ModuleVisitor()
        visitor.visit(tree)
        module_visitors[mod_name] = visitor
        module_paths[mod_name] = fpath.relative_to(base_dir).as_posix()

    for mod_name, visitor in module_visitors.items():
        for imp in visitor.imports:
            for candidate in module_visitors:
                if imp == candidate or imp.startswith(candidate + ".") or candidate.endswith("." + imp):
                    if candidate != mod_name:
                        reverse_import_graph[candidate].add(mod_name)

    report: list[dict] = []
    seen_python_vars: set[str] = set()

    for mod_name, visitor in module_visitors.items():
        for var_name, meta in visitor.secret_vars.items():
            seen_python_vars.add(var_name)
            visited = {mod_name}
            queue = deque([mod_name])
            while queue:
                curr = queue.popleft()
                for downstream in reverse_import_graph.get(curr, set()):
                    if downstream not in visited:
                        visited.add(downstream)
                        queue.append(downstream)

            downstream_files = sorted(
                module_paths[m]
                for m in visited
                if m != mod_name
                and (
                    var_name in module_visitors[m].used_attributes
                    or var_name in module_visitors[m].imports
                )
            )
            local_scopes = sorted(visitor.func_tainted_by.get(var_name, set()))
            reachable_sinks = sorted(
                {
                    sink
                    for m in visited
                    if m == mod_name or module_paths[m] in downstream_files
                    for sink in module_visitors[m].sinks_used
                }
            )
            iac_origins = iac_sources.get(var_name, [])

            is_dead = not local_scopes and not downstream_files
            if is_dead:
                impact = "DEAD / FORGOTTEN (Safe to revoke immediately — zero references)"
            elif reachable_sinks or downstream_files:
                impact = "CRITICAL / ACTIVE (Coordinate rotation — reaches downstream services/sinks)"
            else:
                impact = "LOCAL / MODERATE (Referenced locally, no external network sink detected)"

            report.append(
                {
                    "variable": var_name,
                    "defined_in": f"{module_paths[mod_name]}:{meta['line']}",
                    "iac_sources": iac_origins,
                    "source_kind": meta["source_kind"],
                    "local_scopes": local_scopes,
                    "downstream_files": downstream_files,
                    "reachable_sinks": reachable_sinks,
                    "impact": impact,
                }
            )

    # Also report IaC-only secrets never consumed by any Python file
    for iac_var, locations in iac_sources.items():
        if iac_var not in seen_python_vars:
            consumers = [
                module_paths[m]
                for m, vis in module_visitors.items()
                if iac_var in vis.env_keys_read
            ]
            report.append(
                {
                    "variable": iac_var,
                    "defined_in": locations[int(0)],
                    "iac_sources": locations,
                    "source_kind": "iac_manifest",
                    "local_scopes": [],
                    "downstream_files": sorted(consumers),
                    "reachable_sinks": [],
                    "impact": (
                        "CRITICAL / ACTIVE (IaC secret consumed by Python services)"
                        if consumers
                        else "DEAD / FORGOTTEN (Defined in IaC manifest, unused in Python code)"
                    ),
                }
            )

    return report
