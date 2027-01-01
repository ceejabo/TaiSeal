'''Regression tests for ast_bounds bypasses: aliasing, name lookup, and case-variant paths.'''

from __future__ import annotations

import pytest

from taiseal.ast_bounds import BoundsPolicy, check_proposal_bounds

APP = "app/x.py"
POLICY = BoundsPolicy(allowed_paths=frozenset({APP}))
PATH_POLICY = BoundsPolicy(allowed_paths=frozenset({"app/calc.py"}))


def _check(after_source: str, target_path: str = APP, policy: BoundsPolicy = POLICY):
    return check_proposal_bounds(
        target_path=target_path,
        before_source="pass\n",
        after_source=after_source,
        policy=policy,
    )


def _codes(violations: tuple[str, ...]) -> set[str]:
    return {v.split(":", 1)[0] for v in violations}


ALIAS_BYPASSES = {
    "walrus": "(e := eval)\ne('1')\n",
    "tuple_unpack": "e, f = eval, 1\ne('1')\n",
    "tuple_unpack_last": "e, f = 1, eval\n",
    "list_unpack": "[e, f] = [eval, 1]\n",
    "starred_unpack": "a, *rest = 1, eval, 2\n",
    "starred_unpack_first": "*rest, e = eval, 1\n",
    "nested_unpack": "(a, (b, e)) = (1, (2, eval))\n",
    "positional_default": "def f(e=eval):\n    return e('1')\n",
    "kwonly_default": "def f(*, e=eval):\n    return e('1')\n",
    "lambda_default": "f = lambda e=eval: e('1')\n",
    "for_target": "for e in [eval]:\n    e('1')\n",
    "async_for_target": "async def m():\n    async for e in [eval]:\n        e('1')\n",
    "comprehension_target": "[e('1') for e in [eval]]\n",
    "with_as": "with eval as e:\n    pass\n",
    "augmented_assign": "e = 0\ne += eval\n",
    "dict_literal_lookup": "{'e': eval}['e']('1')\n",
    "list_literal_lookup": "[eval][0]('1')\n",
    "passed_as_argument": "list(map(eval, ['1']))\n",
    "decorator": "@eval\ndef f():\n    pass\n",
    "exec_walrus": "(e := exec)\n",
    "getattr_tuple_unpack": "g, h = getattr, 1\n",
    "os_system_attribute_escape": "s = os.system\n",
}

LOOKUP_BYPASSES = {
    "globals_subscript": "globals()['eval']('1')\n",
    "locals_subscript": "locals()['eval']('1')\n",
    "vars_builtins_subscript": "vars(__builtins__)['eval']('1')\n",
    "globals_alias": "g = globals\ng()['eval']('1')\n",
    "dunder_builtins_subscript": "__builtins__['eval']('1')\n",
    "dunder_builtins_dict": "__builtins__.__dict__['eval']('1')\n",
    "builtins_module_dict": "import builtins\nbuiltins.__dict__['eval']('1')\n",
    "builtins_module_alias_dict": "import builtins as b\nb.__dict__['eval']('1')\n",
    "builtins_dict_subscript": "__builtins__.__dict__\n",
}

PATH_BYPASSES = [
    "SRC/taiseal/gate_envelope.py",
    "src/TaiSeal/gate_envelope.py",
    "SRC/TAISEAL/gate_envelope.py",
    "src\\taiseal\\gate_envelope.py",
    "src\\\\taiseal\\\\gate_envelope.py",
    "SRC\\TaiSeal\\gate_envelope.py",
    "app/../SRC/taiseal/gate_envelope.py",
    ".GITHUB/workflows/ci.yml",
    ".github\\workflows\\ci.yml",
    "Examples/Orthogonal_Gate/x.py",
]


@pytest.mark.parametrize("source", ALIAS_BYPASSES.values(), ids=ALIAS_BYPASSES.keys())
def test_aliasing_bypass_is_rejected_as_forbidden_bind(source: str) -> None:
    verdict = _check(source)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_BIND" in _codes(verdict.violations)


@pytest.mark.parametrize("source", LOOKUP_BYPASSES.values(), ids=LOOKUP_BYPASSES.keys())
def test_name_lookup_bypass_is_rejected_as_dynamic_resolve(source: str) -> None:
    verdict = _check(source)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_DYNAMIC_RESOLVE" in _codes(verdict.violations)


@pytest.mark.parametrize("target_path", PATH_BYPASSES)
def test_case_or_backslash_protected_path_is_rejected(target_path: str) -> None:
    verdict = _check("x = 2\n", target_path=target_path, policy=PATH_POLICY)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_PROTECTED_PATH" in _codes(verdict.violations)


def test_direct_eval_call_keeps_forbidden_call_code() -> None:
    verdict = _check("eval('1')\n")
    assert _codes(verdict.violations) == {"ERR_FORBIDDEN_CALL"}


def test_direct_getattr_call_keeps_dynamic_resolve_code() -> None:
    verdict = _check("getattr(obj, 'x')\n")
    assert _codes(verdict.violations) == {"ERR_DYNAMIC_RESOLVE"}


def test_plain_assignment_alias_still_reports_alias_name() -> None:
    verdict = _check("e = eval\ne('1')\n")
    assert "ERR_FORBIDDEN_BIND:e" in verdict.violations


def test_allowlist_stays_case_sensitive() -> None:
    verdict = _check("x = 2\n", target_path="app/Calc.py", policy=PATH_POLICY)
    assert verdict.accepted is False
    assert "ERR_PATH_NOT_ALLOWLISTED" in _codes(verdict.violations)
    assert "ERR_PROTECTED_PATH" not in _codes(verdict.violations)


BENIGN_SOURCES = {
    "ordinary_assignment": "total = 1\nname = 'eval'\n",
    "defaults": "def f(a=1, *, b=2):\n    return a + b\n",
    "lambda_default": "f = lambda a=1: a\n",
    "loop": "for i in range(3):\n    print(i)\n",
    "function_named_evaluate": "def evaluate(x):\n    return x\nevaluate(1)\n",
    "dict_literal": "d = {'e': 1, 'f': [2, 3]}\n",
    "walrus": "if (n := 3) > 2:\n    print(n)\n",
    "unpacking": "a, *rest = [1, 2, 3]\n",
    "comprehension": "ys = [x * 2 for x in range(3)]\n",
    "with_as": "with open('f') as fh:\n    pass\n",
    "object_dict": "keys = list(obj.__dict__)\nvalue = obj.__dict__['x']\n",
    "similar_names": "global_count = 1\nvariables = []\n",
}


@pytest.mark.parametrize("source", BENIGN_SOURCES.values(), ids=BENIGN_SOURCES.keys())
def test_benign_source_is_still_accepted(source: str) -> None:
    verdict = _check(source)
    assert verdict.accepted is True, verdict.violations
    assert verdict.status == "ACCEPT"


def test_allowlisted_app_path_is_still_accepted() -> None:
    verdict = check_proposal_bounds(
        target_path="app/calc.py",
        before_source="def add(a, b):\n    return a + b\n",
        after_source="def add(a, b):\n    return a + b + 0\n",
        policy=PATH_POLICY,
    )
    assert verdict.accepted is True, verdict.violations
