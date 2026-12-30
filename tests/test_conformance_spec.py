from pathlib import Path
import json
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = REPO_ROOT / "examples" / "offline_verifier" / "verify.py"
CHECKPOINT_SCRIPT = REPO_ROOT / "examples" / "offline_verifier" / "checkpoint.py"
VALID_RUN = REPO_ROOT / "examples" / "offline_verifier" / "fixtures" / "valid_run.jsonl"
FORKS_DIR = REPO_ROOT / "examples" / "offline_verifier" / "fixtures" / "forks"
CHECKPOINT = FORKS_DIR / "checkpoint.json"
VALID_CONT = FORKS_DIR / "valid_continuation.jsonl"
FORK_FIXTURE = FORKS_DIR / "tamper_forked_history.jsonl"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
    )


def test_conformance_valid_run_and_continuation() -> None:
    assert run_cli(str(VERIFY_SCRIPT), str(VALID_RUN)).returncode == 0
    assert run_cli(
        str(CHECKPOINT_SCRIPT),
        "verify",
        "--checkpoint",
        str(CHECKPOINT),
        "--log",
        str(VALID_CONT),
    ).returncode == 0


def test_conformance_receipt_tamper_fails(tmp_path: Path) -> None:
    lines = VALID_RUN.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[-1])
    for key in ("state", "action", "payload", "event", "seq"):
        if key in record:
            record[key] = f"tampered_{record[key]}" if key != "seq" else record[key] + 99
            break
    lines[-1] = json.dumps(record)
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert run_cli(str(VERIFY_SCRIPT), str(tampered)).returncode != 0


def test_conformance_forked_continuation_fails(tmp_path: Path) -> None:
    if FORK_FIXTURE.exists():
        fork_target = FORK_FIXTURE
    else:
        lines = VALID_CONT.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        mutated = False
        for key in ("prev_hash", "parent_hash", "checkpoint_hash", "hash"):
            if isinstance(record.get(key), str):
                record[key] = "0" * len(record[key])
                mutated = True
                break
        if not mutated:
            record["seq"] = int(record.get("seq", 0)) + 999
        lines[0] = json.dumps(record)
        fork_target = tmp_path / "forked.jsonl"
        fork_target.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = run_cli(
        str(CHECKPOINT_SCRIPT),
        "verify",
        "--checkpoint",
        str(CHECKPOINT),
        "--log",
        str(fork_target),
    )
    assert res.returncode != 0, f"expected fork rejection, got stdout={res.stdout!r} stderr={res.stderr!r}"


def test_conformance_sequence_gap_or_replay_fails(tmp_path: Path) -> None:
    lines = VALID_RUN.read_text(encoding="utf-8").splitlines()
    replayed = tmp_path / "replay.jsonl"
    replayed.write_text("\n".join([lines[0], lines[0]]) + "\n", encoding="utf-8")
    assert run_cli(str(VERIFY_SCRIPT), str(replayed)).returncode != 0


def test_conformance_post_abort_continuation_fails(tmp_path: Path) -> None:
    lines = VALID_RUN.read_text(encoding="utf-8").splitlines()
    aborted = json.loads(lines[-1])
    aborted["state"] = "Aborted"
    cont = tmp_path / "post_abort.jsonl"
    cont.write_text("\n".join([lines[-1], json.dumps(aborted)]) + "\n", encoding="utf-8")
    assert run_cli(str(VERIFY_SCRIPT), str(cont)).returncode != 0