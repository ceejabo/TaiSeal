import json
import os
import posixpath
import shlex
import sys
from pathlib import PurePosixPath

PROTECTED_EXACT = {
    "pyproject.toml",
    "examples/offline_verifier/verify.py",
    "examples/offline_verifier/checkpoint.py",
    "scripts/taiseal_copilot_guard.py",
    ".github/hooks/taiseal.json",
}

PROTECTED_PREFIXES = (
    ".git/hooks/",
)

PATH_KEYS = {"path", "file", "filepath", "file_path", "target", "destination", "uri"}
CMD_KEYS = {"command", "cmd", "script", "args"}


def deny(reason: str) -> None:
    print(f"DENIED by TaiSeal guard: {reason}", file=sys.stderr)
    sys.exit(2)


def normalize_repo_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    if cleaned.startswith("file:///"):
        cleaned = cleaned[len("file:///"):]
    # Strip Windows drive letter or leading slash after collapsing traversal
    cwd = os.getcwd().replace("\\", "/").rstrip("/")
    if cleaned.lower().startswith(cwd.lower() + "/"):
        cleaned = cleaned[len(cwd) + 1 :]
    norm = posixpath.normpath(cleaned)
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lower()


def is_protected_path(raw: str) -> bool:
    norm = normalize_repo_path(raw)
    if norm in PROTECTED_EXACT:
        return True
    if any(norm.startswith(prefix) for prefix in PROTECTED_PREFIXES):
        return True
    # Catch bare relative references like "verify.py" only when resolved as that exact basename
    base = PurePosixPath(norm).name
    if base in {"verify.py", "checkpoint.py", "pyproject.toml", "taiseal_copilot_guard.py", "taiseal.json"}:
        if "/" not in norm or norm.endswith(tuple(PROTECTED_EXACT)):
            return True
    return False


def check_command(cmd: str) -> None:
    try:
        tokens = shlex.split(cmd, posix=False)
    except ValueError:
        tokens = cmd.split()

    lowered = [t.strip("\"'").lower() for t in tokens]

    # Block pip / uv pip installs
    for i, tok in enumerate(lowered):
        if tok in {"pip", "pip3"} and i + 1 < len(lowered) and lowered[i + 1] == "install":
            deny("third-party package installation ('pip install') is blocked in zero-dependency mode.")
        if tok in {"python", "python3", "py"} and lowered[i + 1 : i + 4] == ["-m", "pip", "install"]:
            deny("third-party package installation ('python -m pip install') is blocked.")
        if tok == "uv" and lowered[i + 1 : i + 3] == ["pip", "install"]:
            deny("third-party package installation ('uv pip install') is blocked.")

    # Block git hook bypasses
    if "git" in lowered:
        if "--no-verify" in lowered:
            deny("'git --no-verify' bypasses the TaiSeal pre-commit gate.")
        if "commit" in lowered:
            for tok in lowered:
                if tok == "-n" or (tok.startswith("-") and not tok.startswith("--") and "n" in tok[1:]):
                    deny("short flag '-n' on 'git commit' bypasses the TaiSeal pre-commit gate.")

    # Block shell redirection or file-modifying verbs targeting protected paths
    write_verbs = {"set-content", "add-content", "out-file", "remove-item", "rm", "del", "mv", "move-item", "cp", "copy-item", "truncate", "sed"}
    has_write = any(tok in write_verbs for tok in lowered) or any(op in cmd for op in (">", ">>"))
    if has_write:
        for tok in tokens:
            cleaned = tok.strip("\"'")
            if is_protected_path(cleaned):
                deny(f"shell write/modify targeting protected path '{normalize_repo_path(cleaned)}' requires HITL review.")


def walk_args(obj: object) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            k = str(key).lower()
            if k in PATH_KEYS and isinstance(value, str):
                if is_protected_path(value):
                    deny(f"restricted path '{normalize_repo_path(value)}' requires HITL review.")
            elif k in CMD_KEYS and isinstance(value, str):
                check_command(value)
            else:
                walk_args(value)
    elif isinstance(obj, list):
        for item in obj:
            walk_args(item)


def main() -> None:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError as exc:
        deny(f"malformed hook payload JSON ({exc.msg}); failing closed.")

    if not isinstance(payload, dict):
        deny("hook payload must be a JSON object; failing closed.")

    tool_args = payload.get("toolArgs", payload)
    if isinstance(tool_args, str):
        try:
            tool_args = json.loads(tool_args)
        except json.JSONDecodeError:
            # Treat bare string toolArgs as a command line
            check_command(tool_args)
            return

    walk_args(tool_args)


if __name__ == "__main__":
    main()