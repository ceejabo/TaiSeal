#!/usr/bin/env python3
'''Cross-check the Python offline verifier and the clean-room JS verifier.

Runs both implementations over every fixture in examples/offline_verifier/fixtures
(both log-mode fixtures and checkpoint/fork fixtures) and fails if verdicts,
exit codes, or error codes disagree, or if either differs from the result
listed in docs/CONFORMANCE_SPEC.md section 13. A fixture with no listed
expectation is reported as a mismatch.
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

ERR_CODE_RE = re.compile(r"ERROR_CODE=([^\s]+)")
LOG_CODE_RE = re.compile(r"^([A-Z][A-Z0-9_]*):")

# Expected result per fixture, from docs/CONFORMANCE_SPEC.md section 13: (exit code, code).
EXPECTED: dict[str, tuple[int, str]] = {
    "valid_run.jsonl": (0, "PASS"),
    "tamper_replay.jsonl": (1, "SEQ_3_REPLAY_DETECTED"),
    "tamper_bad_seq.jsonl": (1, "SEQ_3_BAD_SEQ"),
    "tamper_input_hash.jsonl": (1, "SEQ_1_HASH_MISMATCH"),
    "tamper_post_abort_exit.jsonl": (1, "SEQ_2_POST_ABORT_EXIT"),
    "tamper_bad_sig.jsonl": (1, "SEQ_0_BAD_SIG"),
    "empty_log.jsonl": (1, "EMPTY_CHAIN"),
    "bom_valid_run.jsonl": (1, "LINE_0_JSON_ERROR"),
    "forks/valid_continuation.jsonl": (0, "PASS"),
    "forks/valid_full_log.jsonl": (0, "PASS"),
    "forks/tamper_forked_history.jsonl": (2, "ERR_FORKED_HISTORY"),
    "forks/deep_fork_full_log.jsonl": (2, "ERR_FORKED_HISTORY"),
    "forks/truncated_before_anchor.jsonl": (2, "ERR_TRUNCATED_LOG"),
    "forks/reordered_receipts.jsonl": (2, "ERR_BAD_SEQ"),
    "forks/tamper_continuation_payload.jsonl": (2, "ERR_HASH_MISMATCH"),
    "forks/empty_log.jsonl": (2, "ERR_EMPTY_LOG"),
    "forks/bom_valid_full_log.jsonl": (2, "ERR_JSON_DECODE"),
}


def extract_code(mode: str, rc: int, stdout: str, stderr: str) -> str:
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

    rows: list[tuple[str, str, str, str, str, str]] = []
    mismatches = 0

    for rel, mode, py_cmd, js_cmd in cases:
        py_rc, py_out, py_err = run_cmd(py_cmd)
        js_rc, js_out, js_err = run_cmd(js_cmd)

        py_code = extract_code(mode, py_rc, py_out, py_err)
        js_code = extract_code(mode, js_rc, js_out, js_err)

        agreed = (py_rc == js_rc) and (py_code == js_code)
        expected = EXPECTED.get(rel)
        if expected is None:
            expected_text = "none"
            agreed = False
        else:
            expected_text = f"rc={expected[0]} {expected[1]}"
            agreed = agreed and (py_rc, py_code) == expected and (js_rc, js_code) == expected
        if not agreed:
            mismatches += 1
        rows.append((
            rel,
            mode,
            f"rc={py_rc} {py_code}",
            f"rc={js_rc} {js_code}",
            expected_text,
            "OK" if agreed else "MISMATCH",
        ))

    headers = ("Fixture", "Mode", "Python", "JS (clean-room)", "Spec expected", "Status")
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
