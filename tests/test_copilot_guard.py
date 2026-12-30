import json
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
GUARD = "scripts/taiseal_copilot_guard.py"


def run_guard(payload):
    input_text = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run(
        [sys.executable, GUARD],
        input=input_text,
        text=True,
        capture_output=True,
        cwd=REPO_ROOT,
    )


def test_path_traversal_bypass_is_denied():
    result = run_guard(
        {"toolArgs": {"filePath": "examples/offline_verifier/../offline_verifier/verify.py"}}
    )

    assert result.returncode == 2
    assert "DENIED" in result.stderr


def test_windows_backslash_protected_path_is_denied():
    result = run_guard(
        {"toolArgs": {"path": "examples\\offline_verifier\\checkpoint.py"}}
    )

    assert result.returncode == 2


@pytest.mark.parametrize(
    "protected_path",
    [
        "scripts/taiseal_copilot_guard.py",
        ".github/hooks/taiseal.json",
    ],
)
def test_self_modification_is_denied(protected_path):
    result = run_guard({"toolArgs": {"path": protected_path}})

    assert result.returncode == 2


@pytest.mark.parametrize(
    "command",
    [
        "pip install requests",
        "python -m pip install requests",
        "uv pip install requests",
    ],
)
def test_package_install_is_denied(command):
    result = run_guard({"toolArgs": {"command": command}})

    assert result.returncode == 2


@pytest.mark.parametrize(
    "command",
    [
        'git commit --no-verify -m "x"',
        'git commit -nm "x"',
    ],
)
def test_git_commit_hook_bypass_is_denied(command):
    result = run_guard({"toolArgs": {"command": command}})

    assert result.returncode == 2


def test_shell_write_to_protected_path_is_denied():
    result = run_guard(
        {"toolArgs": {"command": 'Set-Content pyproject.toml "x"'}}
    )

    assert result.returncode == 2


def test_malformed_json_fails_closed():
    result = run_guard("{bad json")

    assert result.returncode == 2


def test_non_dict_json_fails_closed():
    result = run_guard(["pip"])

    assert result.returncode == 2


@pytest.mark.parametrize(
    "command",
    [
        "python -m pytest -q",
        "git status -s",
    ],
)
def test_harmless_command_is_allowed(command):
    result = run_guard({"toolArgs": {"command": command}})

    assert result.returncode == 0
