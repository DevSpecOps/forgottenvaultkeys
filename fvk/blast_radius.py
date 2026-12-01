"""
AST Data-Flow & Blast Radius Analyzer (`fvk blast-radius`).
"""

import ast
import os
from collections import defaultdict, deque
from pathlib import Path

IGNORED_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__",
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
    return low == "key" or low.endswith("_key") or any(tok in low for tok in SENSITIVE_NAME_TOKENS)


class _ModuleVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.secret_vars: dict[str, dict] = {}
        self.imports: set[str] = set()
        self.sinks_used: set[str] = set()
        self.func_tainted_by: dict[str, set[str]] = defaultdict(set)
        self._current_func: str | None = None
        self.used_attributes: set[str] = set()


    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root_pkg = alias.name.split(".")[0]
            self.imports.add(alias.name)
            if root_pkg in EXTERNAL_SINKS:
                self.sinks_used.add(root_pkg)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            root_pkg = node.module.split(".")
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

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load) and node.id in self.secret_vars:
            scope = self._current_func or "<module>"
            self.func_tainted_by[node.id].add(scope)
        self.generic_visit(node)
    
    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.used_attributes.add(node.attr)
        self.generic_visit(node)



def analyze_blast_radius(project_root: Path) -> list[dict]:
    """Build repository import and AST taint graph to compute secret blast radius."""
    py_files: list[Path] = []
    if project_root.is_file() and project_root.suffix == ".py":
        py_files.append(project_root)
    else:
        for root, dirs, files in os.walk(project_root):
            dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
            for fname in files:
                if fname.endswith(".py"):
                    py_files.append(Path(root) / fname)

    base_dir = project_root.parent if project_root.is_file() else project_root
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
    for mod_name, visitor in module_visitors.items():
        for var_name, meta in visitor.secret_vars.items():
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
                {sink for m in visited for sink in module_visitors[m].sinks_used}
            )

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
                    "source_kind": meta["source_kind"],
                    "local_scopes": local_scopes,
                    "downstream_files": downstream_files,
                    "reachable_sinks": reachable_sinks,
                    "impact": impact,
                }
            )

    return report
