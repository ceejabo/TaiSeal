from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parent
VERIFY_SCRIPT = REPO_ROOT / "examples" / "offline_verifier" / "verify.py"
CHECKPOINT_SCRIPT = REPO_ROOT / "examples" / "offline_verifier" / "checkpoint.py"
VALID_RUN = REPO_ROOT / "examples" / "offline_verifier" / "fixtures" / "valid_run.jsonl"
FORKS_DIR = REPO_ROOT / "examples" / "offline_verifier" / "fixtures" / "forks"
CHECKPOINT = FORKS_DIR / "checkpoint.json"
VALID_CONT = FORKS_DIR / "valid_continuation.jsonl"
FORK_FIXTURE = FORKS_DIR / "tamper_forked_history.jsonl"


def _run(args: list[str]) -> dict:
    proc = subprocess.run(
        [sys.executable, *args],
        cwd=REPO_ROOT,
        text=True,
        capture_output=True,
    )
    return {
        "returncode": proc.returncode,
        "passed": proc.returncode == 0,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def run_conformance_summary() -> dict:
    cases: dict[str, dict] = {}
    cases["valid_run"] = _run([str(VERIFY_SCRIPT), str(VALID_RUN)])
    cases["valid_continuation"] = _run(
        [str(CHECKPOINT_SCRIPT), "verify", "--checkpoint", str(CHECKPOINT), "--log", str(VALID_CONT)]
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        lines = VALID_RUN.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[-1])
        for key in ("state", "action", "payload", "event", "seq"):
            if key in record:
                record[key] = f"tampered_{record[key]}" if key != "seq" else record[key] + 99
                break
        lines[-1] = json.dumps(record)
        tampered = tmp_path / "tampered.jsonl"
        tampered.write_text("\n".join(lines) + "\n", encoding="utf-8")
        cases["receipt_tamper_rejected"] = _run([str(VERIFY_SCRIPT), str(tampered)])

        fork_target = FORK_FIXTURE if FORK_FIXTURE.exists() else VALID_CONT
        cases["forked_continuation_rejected"] = _run(
            [str(CHECKPOINT_SCRIPT), "verify", "--checkpoint", str(CHECKPOINT), "--log", str(fork_target)]
        )

        replay = tmp_path / "replay.jsonl"
        replay.write_text("\n".join([lines[0], lines[0]]) + "\n", encoding="utf-8")
        cases["sequence_replay_rejected"] = _run([str(VERIFY_SCRIPT), str(replay)])

        aborted = json.loads(lines[-1])
        aborted["state"] = "Aborted"
        post_abort = tmp_path / "post_abort.jsonl"
        post_abort.write_text("\n".join([lines[-1], json.dumps(aborted)]) + "\n", encoding="utf-8")
        cases["post_abort_rejected"] = _run([str(VERIFY_SCRIPT), str(post_abort)])

    return {
        "release": "v0.1.5",
        "baseline_commit": "ea584dc",
        "cases": cases,
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path in ("/", "/healthz", "/conformance"):
            payload = json.dumps(run_conformance_summary(), indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"TaiSeal demo_server listening on http://127.0.0.1:{port}/conformance")
    server.serve_forever()


if __name__ == "__main__":
    main()