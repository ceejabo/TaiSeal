#!/usr/bin/env python3
"""One-command reproducible verification for TaiSeal (stdlib only).

Runs the pytest suite, the Python offline verifier, the checkpoint verifier,
the clean-room JavaScript verifier, and the cross-check. Prints SHA-256 hashes
of every fixture and of the conformance spec, then prints a summary hash over a
canonical JSON document that contains only deterministic fields.

Tool versions, the git commit, and the operating system are printed and saved,
but they are NOT part of the summary hash, so different machines can match.

Exit codes: 0 success, 1 a check failed or results disagree, 2 a requirement
(Python version, Node, pytest) is missing.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT / "examples" / "offline_verifier" / "fixtures"
FORKS_DIR = FIXTURES_DIR / "forks"
CHECKPOINT = FORKS_DIR / "checkpoint.json"
SPEC = ROOT / "docs" / "CONFORMANCE_SPEC.md"
PY_VERIFY = ROOT / "examples" / "offline_verifier" / "verify.py"
PY_CHECKPOINT = ROOT / "examples" / "offline_verifier" / "checkpoint.py"
JS_VERIFY = ROOT / "clean_room" / "js" / "verify.mjs"
CROSS_CHECK = ROOT / "clean_room" / "cross_check.py"
RESULT_PATH = ROOT / "reproduce_result.json"

MIN_PYTHON = (3, 11)
MIN_NODE = 18
FORMAT = "taiseal-reproduce-v1"

ERR_CODE_RE = re.compile(r"ERROR_CODE=([^\s]+)")
LOG_CODE_RE = re.compile(r"^([A-Z][A-Z0-9_]*):")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_json(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def run(cmd: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def extract_code(rc: int, stdout: str, stderr: str) -> str:
    if rc == 0:
        return "PASS"
    combined = (stdout + "\n" + stderr).strip()
    m = ERR_CODE_RE.search(combined)
    if m:
        return m.group(1)
    for line in combined.splitlines():
        m2 = LOG_CODE_RE.match(line.strip())
        if m2:
            return m2.group(1)
    return "FAIL(rc=%d)" % rc


def node_major(node: str) -> int | None:
    proc = subprocess.run([node, "--version"], capture_output=True, text=True, check=False)
    m = re.match(r"v?(\d+)", proc.stdout.strip())
    return int(m.group(1)) if m else None


def git_commit() -> str:
    git = shutil.which("git")
    if not git:
        return "unknown"
    proc = subprocess.run([git, "rev-parse", "HEAD"], cwd=str(ROOT), capture_output=True, text=True, check=False)
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def fixture_files() -> list[Path]:
    files = [p for p in FIXTURES_DIR.rglob("*") if p.is_file()]
    return sorted(files, key=lambda p: p.relative_to(FIXTURES_DIR).as_posix())


def main() -> int:
    problems: list[str] = []
    warnings: list[str] = []

    if sys.version_info < MIN_PYTHON:
        print("ERROR: Python %d.%d+ is required, found %s" % (MIN_PYTHON[0], MIN_PYTHON[1], sys.version.split()[0]))
        return 2
    node = shutil.which("node")
    if not node:
        print("ERROR: Node.js %d+ was not found on PATH." % MIN_NODE)
        return 2
    major = node_major(node)
    if major is None or major < MIN_NODE:
        print("ERROR: Node.js %d+ is required, found major version %s" % (MIN_NODE, major))
        return 2
    node_version = subprocess.run([node, "--version"], capture_output=True, text=True, check=False).stdout.strip()

    pytest_probe = subprocess.run([sys.executable, "-m", "pytest", "--version"], cwd=str(ROOT), capture_output=True, text=True, check=False)
    if pytest_probe.returncode != 0:
        print("ERROR: pytest is not installed for this Python. Install it with: python -m pip install pytest")
        return 2

    environment = {
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "node": node_version,
        "pytest": (pytest_probe.stdout + pytest_probe.stderr).strip().splitlines()[0] if (pytest_probe.stdout + pytest_probe.stderr).strip() else "unknown",
        "git_commit": git_commit(),
        "os": platform.platform(),
        "machine": platform.machine(),
    }

    # Fixture and spec hashes over raw bytes as checked out.
    fixtures: dict[str, str] = {}
    for path in fixture_files():
        rel = path.relative_to(FIXTURES_DIR).as_posix()
        data = path.read_bytes()
        fixtures["examples/offline_verifier/fixtures/" + rel] = hashlib.sha256(data).hexdigest()
        if b"\r\n" in data:
            warnings.append(
                "CRLF line endings in %s. The committed file uses LF; a checkout with core.autocrlf "
                "converted it, so its hash will differ from other machines. Fix: ensure .gitattributes "
                "contains '*.jsonl text eol=lf' and '*.json text eol=lf', then run "
                "'git rm --cached -r . && git reset --hard'." % rel
            )
    spec_bytes = SPEC.read_bytes()
    if b"\r\n" in spec_bytes:
        warnings.append("CRLF line endings in docs/CONFORMANCE_SPEC.md; the committed file uses LF.")
    spec_hash = hashlib.sha256(spec_bytes).hexdigest()

    # pytest
    pt = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=str(ROOT), capture_output=True, text=True, check=False,
    )
    pt_out = pt.stdout + pt.stderr
    def count(word: str) -> int:
        m = re.search(r"(\d+) " + word, pt_out)
        return int(m.group(1)) if m else 0
    pytest_result = {
        "passed": count("passed"),
        "failed": count("failed"),
        "errors": count("error"),
        "skipped": count("skipped"),
        "exit_code": pt.returncode,
    }
    if pt.returncode != 0 or pytest_result["passed"] == 0:
        problems.append("pytest did not pass (exit %d)" % pt.returncode)

    # Per-fixture verifier runs.
    verdicts: list[dict[str, object]] = []
    cases: list[tuple[str, str, Path]] = []
    for f in sorted(FIXTURES_DIR.glob("*.jsonl")):
        cases.append((f.relative_to(FIXTURES_DIR).as_posix(), "log", f))
    for f in sorted(FORKS_DIR.glob("*.jsonl")):
        cases.append((f.relative_to(FIXTURES_DIR).as_posix(), "checkpoint", f))
    for rel, mode, path in cases:
        if mode == "log":
            py_cmd = [sys.executable, str(PY_VERIFY), str(path)]
            js_cmd = [node, str(JS_VERIFY), str(path)]
        else:
            py_cmd = [sys.executable, str(PY_CHECKPOINT), "verify", "--checkpoint", str(CHECKPOINT), "--log", str(path)]
            js_cmd = [node, str(JS_VERIFY), "verify", "--checkpoint", str(CHECKPOINT), "--log", str(path)]
        py_rc, py_out, py_err = run(py_cmd)
        js_rc, js_out, js_err = run(js_cmd)
        py = {"exit_code": py_rc, "code": extract_code(py_rc, py_out, py_err)}
        js = {"exit_code": js_rc, "code": extract_code(js_rc, js_out, js_err)}
        agree = py == js
        if not agree:
            problems.append("verifiers disagree on %s" % rel)
        verdicts.append({"fixture": rel, "mode": mode, "python": py, "javascript": js, "agree": agree})

    cc_rc, cc_out, cc_err = run([sys.executable, str(CROSS_CHECK)])
    m = re.search(r"Checked (\d+) fixtures: (\d+) agreed, (\d+) mismatched\.", cc_out)
    cross = {
        "exit_code": cc_rc,
        "checked": int(m.group(1)) if m else 0,
        "agreed": int(m.group(2)) if m else 0,
        "mismatched": int(m.group(3)) if m else -1,
    }
    if cc_rc != 0:
        problems.append("cross-check failed (exit %d)" % cc_rc)

    summary = {
        "format": FORMAT,
        "spec": {"path": "docs/CONFORMANCE_SPEC.md", "sha256": spec_hash},
        "fixtures": fixtures,
        "verdicts": verdicts,
        "pytest": pytest_result,
        "cross_check": cross,
    }
    summary_hash = hashlib.sha256(canonical_json(summary)).hexdigest()
    ok = not problems

    result = {
        "summary_sha256": summary_hash,
        "ok": ok,
        "summary": summary,
        "environment": environment,
        "warnings": warnings,
        "problems": problems,
    }
    RESULT_PATH.write_bytes(json.dumps(result, indent=2, sort_keys=True).encode("utf-8") + b"\n")

    print("TaiSeal reproducible verification")
    print("  python %s | node %s | %s | commit %s" % (
        environment["python"], environment["node"], environment["os"], environment["git_commit"][:12]))
    print("  (versions, OS, and commit are recorded but excluded from the summary hash)")
    print("")
    print("Spec")
    print("  %s  docs/CONFORMANCE_SPEC.md" % spec_hash)
    print("Fixtures")
    for rel in sorted(fixtures):
        print("  %s  %s" % (fixtures[rel], rel))
    print("")
    print("Verdicts")
    for v in verdicts:
        py = v["python"]
        js = v["javascript"]
        print("  %-40s %-10s python rc=%s %s | js rc=%s %s | %s" % (
            v["fixture"], v["mode"], py["exit_code"], py["code"], js["exit_code"], js["code"],
            "OK" if v["agree"] else "MISMATCH"))
    print("")
    print("pytest: %d passed, %d failed, %d errors, %d skipped (exit %d)" % (
        pytest_result["passed"], pytest_result["failed"], pytest_result["errors"],
        pytest_result["skipped"], pytest_result["exit_code"]))
    print("cross-check: %d fixtures, %d agreed, %d mismatched (exit %d)" % (
        cross["checked"], cross["agreed"], cross["mismatched"], cross["exit_code"]))
    for w in warnings:
        print("WARNING: " + w)
    for p in problems:
        print("PROBLEM: " + p)
    print("")
    print("SUMMARY_SHA256=%s" % summary_hash)
    print("RESULT=%s" % ("OK" if ok else "FAIL"))
    print("Wrote reproduce_result.json")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
