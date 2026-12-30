from pathlib import Path
import json
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
GUARD_SCRIPT = REPO_ROOT / "scripts" / "taiseal_copilot_guard.py"


def run_guard(payload: str | dict | list) -> subprocess.CompletedProcess[str]:
    stdin_text = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run(
        [sys.executable, str(GUARD_SCRIPT)],
        cwd=REPO_ROOT,
        input=stdin_text,
        text=True,
        capture_output=True,
    )


def test_traversal_bypass_denied() -> None:
    res = run_guard(
        {"toolArgs": {"filePath": "examples/offline_verifier/../offline_verifier/verify.py"}}
    )
    assert res.returncode == 2
    assert "DENIED" in res.stderr


def test_windows_backslash_protected_path_denied() -> None:
    res = run_guard(
        {"toolArgs": {"path": "examples\\offline_verifier\\checkpoint.py"}}
    )
    assert res.returncode == 2
    assert "DENIED" in res.stderr


def test_self_modification_denied() -> None:
    for target in (
        "scripts/taiseal_copilot_guard.py",
        ".github/hooks/taiseal.json",
    ):
        res = run_guard({"toolArgs": {"path": target}})
        assert res.returncode == 2
        assert "DENIED" in res.stderr


def test_package_install_commands_denied() -> None:
    for cmd in (
        "pip install requests",
        "python -m pip install requests",
        "uv pip install requests",
    ):
        res = run_guard({"toolArgs": {"command": cmd}})
        assert res.returncode == 2
        assert "DENIED" in res.stderr


def test_git_commit_bypasses_denied() -> None:
    for cmd in (
        'git commit --no-verify -m "x"',
        'git commit -nm "x"',
    ):
        res = run_guard({"toolArgs": {"command": cmd}})
        assert res.returncode == 2
        assert "DENIED" in res.stderr


def test_shell_write_to_protected_path_denied() -> None:
    res = run_guard({"toolArgs": {"command": 'Set-Content pyproject.toml "x"'}})
    assert res.returncode == 2
    assert "DENIED" in res.stderr


def test_malformed_json_fails_closed() -> None:
    res = run_guard("{bad json")
    assert res.returncode == 2
    assert "DENIED" in res.stderr


def test_non_dict_json_fails_closed() -> None:
    res = run_guard(["pip"])
    assert res.returncode == 2
    assert "DENIED" in res.stderr


def test_harmless_commands_allowed() -> None:
    for cmd in (
        "python -m pytest -q",
        "git status -s",
    ):
        res = run_guard({"toolArgs": {"command": cmd}})
        assert res.returncode == 0, res.stderr