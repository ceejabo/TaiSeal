#!/usr/bin/env python3
'''Cross-check the Python offline verifier and the clean-room JS verifier.

Runs both implementations over every fixture in examples/offline_verifier/fixtures
(both log-mode fixtures and checkpoint/fork fixtures) and fails if verdicts,
exit codes, or error codes disagree.
'''

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT / "examples" / "offline_verifier" / "fixtures"
FORKS_DIR = FIXTURES_DIR / "forks"
CHECKPOINT_PATH = FORKS_DIR / "checkpoint.json"
PY_VERIFY = ROOT / "examples" / "offline_verifier" / "verify.py"
PY_CHECKPOINT = ROOT / "examples" / "offline_verifier" / "checkpoint.py"
JS_VERIFY = ROOT / "clean_room" / "js" / "verify.mjs"

ERR_CODE_RE = re.compile(r"ERROR_CODE=(ERR_[A-Z0-9_]+)")
SEQ_CODE_RE = re.compile(r"^(SEQ_\d+_[A-Z0-9_]+):")


def extract_code(mode: str, rc: int, stdout: str, stderr: str) -> str:
    if rc == 0:
        return "PASS"
    combined = (stdout + "\n" + stderr).strip()
    m = ERR_CODE_RE.search(combined)
    if m:
        return m.group(1)
    for line in combined.splitlines():
        m2 = SEQ_CODE_RE.match(line.strip())
        if m2:
            return m2.group(1)
    return f"FAIL(rc={rc})"


def run_cmd(cmd: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def main() -> int:
    node_bin = shutil.which("node")
    if not node_bin:
        print("ERROR: 'node' not found on PATH (Node 18+ required).", file=sys.stderr)
        return 2

    cases: list[tuple[str, str, list[str], list[str]]] = []

    for f in sorted(FIXTURES_DIR.glob("*.jsonl")):
        rel = f.relative_to(FIXTURES_DIR).as_posix()
        cases.append((
            rel,
            "log",
            [sys.executable, str(PY_VERIFY), str(f)],
            [node_bin, str(JS_VERIFY), str(f)],
        ))

    for f in sorted(FORKS_DIR.glob("*.jsonl")):
        rel = f.relative_to(FIXTURES_DIR).as_posix()
        cases.append((
            rel,
            "checkpoint",
            [sys.executable, str(PY_CHECKPOINT), "verify", "--checkpoint", str(CHECKPOINT_PATH), "--log", str(f)],
            [node_bin, str(JS_VERIFY), "verify", "--checkpoint", str(CHECKPOINT_PATH), "--log", str(f)],
        ))

    if not cases:
        print("ERROR: no fixtures found.", file=sys.stderr)
        return 2

    rows: list[tuple[str, str, str, str, str]] = []
    mismatches = 0

    for rel, mode, py_cmd, js_cmd in cases:
        py_rc, py_out, py_err = run_cmd(py_cmd)
        js_rc, js_out, js_err = run_cmd(js_cmd)

        py_code = extract_code(mode, py_rc, py_out, py_err)
        js_code = extract_code(mode, js_rc, js_out, js_err)

        agreed = (py_rc == js_rc) and (py_code == js_code)
        if not agreed:
            mismatches += 1
        rows.append((
            rel,
            mode,
            f"rc={py_rc} {py_code}",
            f"rc={js_rc} {js_code}",
            "OK" if agreed else "MISMATCH",
        ))

    headers = ("Fixture", "Mode", "Python", "JS (clean-room)", "Status")
    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]

    def fmt(cols: tuple[str, ...]) -> str:
        return " | ".join(cols[i].ljust(widths[i]) for i in range(len(cols)))

    print(fmt(headers))
    print("-+-".join("-" * w for w in widths))
    for r in rows:
        print(fmt(r))

    print(f"\nChecked {len(rows)} fixtures: {len(rows) - mismatches} agreed, {mismatches} mismatched.")
    return 0 if mismatches == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
