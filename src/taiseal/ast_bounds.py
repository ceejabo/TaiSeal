from __future__ import annotations

import ast
import posixpath
from dataclasses import dataclass, field


FORBIDDEN_IMPORTS: frozenset[str] = frozenset({
    "socket",
    "urllib",
    "http",
    "requests",
    "subprocess",
    "ctypes",
    "shutil",
    "ssl",
})

FORBIDDEN_CALLS: frozenset[str] = frozenset({
    "eval",
    "exec",
    "compile",
    "__import__",
})

DYNAMIC_RESOLVE_CALLS: frozenset[str] = frozenset({
    "getattr",
    "setattr",
    "delattr",
})

PROTECTED_PATH_PREFIXES: tuple[str, ...] = (
    "src/taiseal/",
    "examples/orthogonal_gate/",
    ".github/workflows/",
)


@dataclass(frozen=True)
class BoundsPolicy:
    allowed_paths: frozenset[str] = frozenset()
    max_node_delta: int = 200
    forbidden_imports: frozenset[str] = FORBIDDEN_IMPORTS
    forbidden_calls: frozenset[str] = FORBIDDEN_CALLS
    dynamic_resolve_calls: frozenset[str] = DYNAMIC_RESOLVE_CALLS
    protected_prefixes: tuple[str, ...] = PROTECTED_PATH_PREFIXES


@dataclass(frozen=True)
class BoundsVerdict:
    accepted: bool
    status: str  # "ACCEPT" or "REJECT"
    violations: tuple[str, ...] = field(default_factory=tuple)


def _normalize_path(path: str) -> str:
    raw = path.replace("\\", "/").strip()
    if raw.startswith("/"):
        return f"__ABS__:{posixpath.normpath(raw)}"
    collapsed = posixpath.normpath(raw)
    if collapsed == ".":
        return ""
    return collapsed


def effective_max_nodes(gate_ceiling: int, envelope_claim: int) -> int:
    """Effective authority is always the stricter intersection of gate and envelope."""
    return min(gate_ceiling, envelope_claim)


def _count_ast_nodes(source: str) -> int:
    tree = ast.parse(source)
    return sum(1 for _ in ast.walk(tree))


def check_proposal_bounds(
    *,
    target_path: str,
    before_source: str,
    after_source: str,
    policy: BoundsPolicy,
    envelope_max_nodes: int | None = None,
) -> BoundsVerdict:
    violations: list[str] = []
    norm_path = _normalize_path(target_path)

    # 1. Protected verifier/CI paths are unconditionally denied (including traversal escapes).
    if norm_path.startswith("__ABS__:") or norm_path == ".." or norm_path.startswith("../"):
        violations.append(f"ERR_PROTECTED_PATH:{target_path}")
    elif any(norm_path.startswith(prefix) for prefix in policy.protected_prefixes):
        violations.append(f"ERR_PROTECTED_PATH:{norm_path}")

    # 2. Explicit allowlist check when configured.
    if policy.allowed_paths and norm_path not in {_normalize_path(p) for p in policy.allowed_paths}:
        violations.append(f"ERR_PATH_NOT_ALLOWLISTED:{norm_path}")

    # 3. Parse strictly (fail closed on syntax errors).
    try:
        before_tree = ast.parse(before_source)
        after_tree = ast.parse(after_source)
    except SyntaxError as exc:
        violations.append(f"ERR_INVALID_AST:{exc.msg}")
        return BoundsVerdict(accepted=False, status="REJECT", violations=tuple(violations))

    # 4. Forbidden imports & calls check.
    for node in ast.walk(after_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in policy.forbidden_imports:
                    violations.append(f"ERR_FORBIDDEN_IMPORT:{root}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            if root in policy.forbidden_imports:
                violations.append(f"ERR_FORBIDDEN_IMPORT:{root}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in policy.forbidden_calls:
                    violations.append(f"ERR_FORBIDDEN_CALL:{node.func.id}")
                elif node.func.id in policy.dynamic_resolve_calls:
                    violations.append(f"ERR_DYNAMIC_RESOLVE:{node.func.id}")
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in policy.forbidden_calls:
                    violations.append(f"ERR_FORBIDDEN_CALL:{node.func.attr}")
                elif node.func.attr in policy.dynamic_resolve_calls:
                    violations.append(f"ERR_DYNAMIC_RESOLVE:{node.func.attr}")

    # 5. AST node-delta ceiling (Effective Authority = Envelope ∩ Gate Ceiling; preserves 0).
    before_nodes = sum(1 for _ in ast.walk(before_tree))
    after_nodes = sum(1 for _ in ast.walk(after_tree))
    delta = abs(after_nodes - before_nodes)
    ceiling = (
        policy.max_node_delta
        if envelope_max_nodes is None
        else effective_max_nodes(policy.max_node_delta, envelope_max_nodes)
    )
    if delta > ceiling:
        violations.append(f"ERR_NODE_DELTA_EXCEEDED:{delta}>{ceiling}")

    if violations:
        return BoundsVerdict(accepted=False, status="REJECT", violations=tuple(violations))
    return BoundsVerdict(accepted=True, status="ACCEPT", violations=())
