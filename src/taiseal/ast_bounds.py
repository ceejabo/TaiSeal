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
    "os",
})

FORBIDDEN_CALLS: frozenset[str] = frozenset({
    "eval",
    "exec",
    "compile",
    "__import__",
})

FORBIDDEN_OS_ATTRS: frozenset[str] = frozenset({
    "system",
    "popen",
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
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
    forbidden_os_attrs: frozenset[str] = FORBIDDEN_OS_ATTRS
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


def _escaping_forbidden_loads(tree: ast.AST, banned_names: frozenset[str]) -> set[str]:
    """Forbidden names loaded anywhere except as the callee of a call.

    Covers aliasing through walrus, unpacking, defaults, loop and comprehension
    targets, with-as, containers, and arguments, whatever the binding form.
    """
    callee_ids = {id(node.func) for node in ast.walk(tree) if isinstance(node, ast.Call)}
    escaping: set[str] = set()
    for node in ast.walk(tree):
        if id(node) in callee_ids:
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in banned_names:
            escaping.add(node.id)
        elif (
            isinstance(node, ast.Attribute)
            and isinstance(node.ctx, ast.Load)
            and node.attr in banned_names
        ):
            escaping.add(node.attr)
    return escaping


NAMESPACE_LOOKUP_CALLS: frozenset[str] = frozenset({"globals", "locals", "vars"})
BUILTINS_NAMESPACE_NAMES: frozenset[str] = frozenset({"__builtins__", "builtins"})


def _namespace_lookup_uses(tree: ast.AST) -> set[str]:
    """Uses of globals/locals/vars, and subscript or __dict__ access to the builtins namespace."""
    holders = set(BUILTINS_NAMESPACE_NAMES)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "builtins":
                    holders.add(alias.asname or alias.name)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in NAMESPACE_LOOKUP_CALLS:
                found.add(node.id)
        elif isinstance(node, ast.Subscript):
            base = node.value
            if isinstance(base, ast.Name) and base.id in holders:
                found.add(base.id)
            elif (
                isinstance(base, ast.Attribute)
                and base.attr == "__dict__"
                and isinstance(base.value, ast.Name)
                and base.value.id in holders
            ):
                found.add(base.attr)
        elif isinstance(node, ast.Attribute) and node.attr == "__dict__":
            if isinstance(node.value, ast.Name) and node.value.id in holders:
                found.add(node.attr)
    return found


def effective_max_nodes(gate_ceiling: int, envelope_claim: int | None) -> int:
    """Effective authority is always the stricter intersection of gate and envelope; 0 stays 0."""
    if envelope_claim is None:
        return gate_ceiling
    return min(gate_ceiling, envelope_claim)


def _count_ast_nodes(source: str) -> int:
    tree = ast.parse(source)
    return sum(1 for _ in ast.walk(tree))


def _collect_forbidden_aliases(tree: ast.AST, banned_names: frozenset[str]) -> set[str]:
    """Track Assign, AnnAssign, and ImportFrom bindings of forbidden callables to aliases."""
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name in banned_names:
                    bound = alias.asname or alias.name
                    aliases.add(bound)
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                val = node.value
                is_banned = (
                    (isinstance(val, ast.Name) and (val.id in banned_names or val.id in aliases))
                    or (isinstance(val, ast.Attribute) and val.attr in banned_names)
                )
                if is_banned:
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id not in aliases:
                            aliases.add(target.id)
                            changed = True
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                val = node.value
                is_banned = (
                    (isinstance(val, ast.Name) and (val.id in banned_names or val.id in aliases))
                    or (isinstance(val, ast.Attribute) and val.attr in banned_names)
                )
                if is_banned and isinstance(node.target, ast.Name) and node.target.id not in aliases:
                    aliases.add(node.target.id)
                    changed = True
    return aliases


def check_proposal_bounds(
    *,
    target_path: str,
    before_source: str,
    after_source: str,
    policy: BoundsPolicy,
    envelope_max_nodes: int | None = None,
    expected_envelope_digest: str | None = None,
    policy_id: str = "default",
) -> BoundsVerdict:
    violations: list[str] = []
    norm_path = _normalize_path(target_path)
    if expected_envelope_digest is not None:
        ok_freeze, freeze_err = verify_envelope_freeze(
            expected_digest=expected_envelope_digest,
            gate_ceiling=policy.max_node_delta,
            envelope_claim=envelope_max_nodes,
            policy_id=policy_id,
        )
        if not ok_freeze and freeze_err:
            violations.append(freeze_err)

    # 1. Protected verifier/CI paths are unconditionally denied (including traversal escapes).
    #    Compared case-insensitively: Windows and macOS treat SRC/taiseal as src/taiseal.
    folded_path = norm_path.casefold()
    if folded_path.startswith("__abs__:") or folded_path == ".." or folded_path.startswith("../"):
        violations.append(f"ERR_PROTECTED_PATH:{target_path}")
    elif any(folded_path.startswith(prefix.casefold()) for prefix in policy.protected_prefixes):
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

    banned_bind_names = policy.forbidden_calls | policy.dynamic_resolve_calls | policy.forbidden_os_attrs
    forbidden_aliases = _collect_forbidden_aliases(after_tree, banned_bind_names)
    for alias in sorted(forbidden_aliases):
        violations.append(f"ERR_FORBIDDEN_BIND:{alias}")

    # 3b. Any load of a forbidden name that is not the callee of a call lets the value
    #     escape into a binding, container, default, or argument: reject it.
    escaping = _escaping_forbidden_loads(after_tree, banned_bind_names) - forbidden_aliases
    for name in sorted(escaping):
        violations.append(f"ERR_FORBIDDEN_BIND:{name}")

    # 4. Forbidden imports, calls, dynamic resolution, and alias invocations.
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
                elif node.func.id in forbidden_aliases:
                    violations.append(f"ERR_FORBIDDEN_BIND:{node.func.id}")
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in policy.forbidden_calls or node.func.attr in policy.forbidden_os_attrs:
                    violations.append(f"ERR_FORBIDDEN_CALL:{node.func.attr}")
                elif node.func.attr in policy.dynamic_resolve_calls:
                    violations.append(f"ERR_DYNAMIC_RESOLVE:{node.func.attr}")

    # 4b. Name-based lookup through globals(), locals(), vars(), or the builtins namespace.
    for name in sorted(_namespace_lookup_uses(after_tree)):
        violations.append(f"ERR_DYNAMIC_RESOLVE:{name}")

    # 5. AST node-delta ceiling (Effective Authority = Envelope ∩ Gate Ceiling; preserves 0).
    before_nodes = sum(1 for _ in ast.walk(before_tree))
    after_nodes = sum(1 for _ in ast.walk(after_tree))
    delta = abs(after_nodes - before_nodes)
    ceiling = effective_max_nodes(policy.max_node_delta, envelope_max_nodes)
    if delta > ceiling:
        violations.append(f"ERR_NODE_DELTA_EXCEEDED:{delta}>{ceiling}")

    if violations:
        return BoundsVerdict(accepted=False, status="REJECT", violations=tuple(violations))
    return BoundsVerdict(accepted=True, status="ACCEPT", violations=())

import hashlib
import json


def compute_envelope_digest(*, gate_ceiling: int, envelope_claim: int | None, policy_id: str) -> str:
    """Canonical SHA-256 pre-gate digest over ceiling, envelope claim, and policy_id."""
    payload = json.dumps(
        {
            "gate_ceiling": gate_ceiling,
            "envelope_claim": envelope_claim,
            "policy_id": policy_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def verify_envelope_freeze(
    *,
    expected_digest: str,
    gate_ceiling: int,
    envelope_claim: int | None,
    policy_id: str,
) -> tuple[bool, str | None]:
    actual = compute_envelope_digest(
        gate_ceiling=gate_ceiling,
        envelope_claim=envelope_claim,
        policy_id=policy_id,
    )
    if actual != expected_digest:
        return False, f"ERR_ENVELOPE_FREEZE_MISMATCH:{actual[:12]}!={expected_digest[:12]}"
    return True, None
