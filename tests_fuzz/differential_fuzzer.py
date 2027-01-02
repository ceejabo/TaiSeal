#!/usr/bin/env python3
"""Deterministic differential fuzzer for TaiSeal Python and JavaScript verifiers.

Stdlib-only. Generates equivalent valid and adversarially mutated receipt logs
in both log mode (examples/offline_verifier/verify.py vs clean_room/js/verify.mjs)
and checkpoint mode (examples/offline_verifier/checkpoint.py verify vs
clean_room/js/verify.mjs verify), and fails on any disagreement in verdict,
exit code, or error code.

Usage:
  python tests_fuzz/differential_fuzzer.py --seeds 42 1337 2027 --cases-per-seed 40
  python tests_fuzz/differential_fuzzer.py --seed 42 --case 17 --mode log
  python tests_fuzz/differential_fuzzer.py --replay-corpus tests_fuzz/corpus
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PY_VERIFY = ROOT / "examples" / "offline_verifier" / "verify.py"
PY_CHECKPOINT = ROOT / "examples" / "offline_verifier" / "checkpoint.py"
JS_VERIFY = ROOT / "clean_room" / "js" / "verify.mjs"
DEFAULT_CORPUS_DIR = ROOT / "tests_fuzz" / "corpus"

GENESIS_PREV_HASH = "0" * 64
DEV_SECRET = b"orthogonal-gate-dev-key-v1"
MAX_SAFE_INT = 2**53 - 1
DEFAULT_SEEDS = (42, 1337, 2027)

ERR_CODE_RE = re.compile(r"ERROR_CODE=([^\s]+)")
LOG_CODE_RE = re.compile(r"^([A-Z][A-Z0-9_]*):")

VALID_STATES = ("Idle", "Admitted", "Actuating", "Abort")
VALID_EVENTS = ("Admit", "Actuate", "Complete", "Abort")
NEXT_TRANSITIONS: dict[str, list[tuple[str, str]]] = {
    "Idle": [("Admit", "Admitted"), ("Abort", "Abort")],
    "Admitted": [("Actuate", "Actuating"), ("Abort", "Abort")],
    "Actuating": [("Complete", "Idle"), ("Abort", "Abort")],
}
REQUIRED_FIELDS = ("seq", "prev_hash", "event", "input_hash", "state", "ts", "sig", "hash")

UNICODE_STRINGS = (
    "2026-12-26T06:00:00Z",
    "",
    "hello\tworld\nline2\r\b\f",
    'quote\"slash\\fwd/',
    "caf\u00e9",
    "rocket\U0001f680end",
    "\x00\x1f\x7f",
    "alpha/beta:gamma",
)


@dataclass(frozen=True)
class VerifierOutcome:
    exit_code: int
    code: str
    stdout: str
    stderr: str

    def verdict_pair(self) -> tuple[int, str]:
        return (self.exit_code, self.code)


@dataclass(frozen=True)
class Disagreement:
    mode: str
    seed: int
    case_idx: int
    mutation: str
    py: VerifierOutcome
    js: VerifierOutcome
    raw_bytes: bytes
    checkpoint: dict[str, Any] | None = None


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def log_receipt_hash(entry: dict[str, Any]) -> str:
    body = {k: entry[k] for k in ("seq", "prev_hash", "event", "input_hash", "state", "ts")}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def ckpt_receipt_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canonical_json(body)).hexdigest()


def compute_sig(digest_hex: str) -> str:
    return hmac.new(DEV_SECRET, digest_hex.encode("utf-8"), hashlib.sha256).hexdigest()


def rand_hex64(rng: random.Random) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(64))


def rand_ts(rng: random.Random) -> Any:
    choice = rng.randint(0, 5)
    if choice == 0:
        return f"2026-12-26T06:00:{rng.randint(0, 59):02d}Z"
    if choice == 1:
        return rng.randint(0, 2_000_000_000)
    if choice == 2:
        return rng.choice([0, -1, 1, MAX_SAFE_INT, -MAX_SAFE_INT])
    if choice == 3:
        return rng.choice(UNICODE_STRINGS)
    if choice == 4:
        return {"k": rng.choice(UNICODE_STRINGS), "n": rng.randint(-100, 100)}
    return [rng.randint(-10, 10), rng.choice(UNICODE_STRINGS)]


def make_valid_log_chain(rng: random.Random, max_len: int = 6) -> list[dict[str, Any]]:
    length = rng.randint(1, max_len)
    state = "Idle"
    prev = GENESIS_PREV_HASH
    recs: list[dict[str, Any]] = []
    seen_admits: set[str] = set()
    last_admit_hash: str | None = None

    for seq in range(length):
        if state == "Abort":
            break
        ev, nxt = rng.choice(NEXT_TRANSITIONS[state])
        if ev == "Admit":
            ih = rand_hex64(rng)
            while ih in seen_admits:
                ih = rand_hex64(rng)
            seen_admits.add(ih)
            last_admit_hash = ih
        elif last_admit_hash is not None and rng.random() < 0.5:
            ih = last_admit_hash
        else:
            ih = rand_hex64(rng)

        rec: dict[str, Any] = {
            "seq": seq,
            "prev_hash": prev,
            "event": ev,
            "input_hash": ih,
            "state": nxt,
            "ts": rand_ts(rng),
        }
        rec["hash"] = log_receipt_hash(rec)
        rec["sig"] = compute_sig(rec["hash"])
        if rng.random() < 0.25:
            rec["extra_meta"] = rng.choice(["ok", 42, [1, 2], {"z": 1, "a": 2}])
        recs.append(rec)
        prev = rec["hash"]
        state = nxt
    return recs


def rehash_log_chain(recs: list[dict[str, Any]], *, fix_prev: bool = False) -> list[dict[str, Any]]:
    out = copy.deepcopy(recs)
    prev = GENESIS_PREV_HASH
    for r in out:
        if fix_prev:
            r["prev_hash"] = prev
        if all(k in r for k in ("seq", "prev_hash", "event", "input_hash", "state", "ts")):
            r["hash"] = log_receipt_hash(r)
            r["sig"] = compute_sig(r["hash"])
            prev = r["hash"]
    return out


def rehash_ckpt_chain(recs: list[dict[str, Any]], *, fix_prev: bool = True) -> list[dict[str, Any]]:
    out = copy.deepcopy(recs)
    for i, r in enumerate(out):
        if fix_prev and i > 0 and isinstance(out[i - 1].get("hash"), str):
            r["prev_hash"] = out[i - 1]["hash"]
        r["hash"] = ckpt_receipt_hash(r)
        r.setdefault("sig", "fixture-anchor-sig")
    return out


def encode_jsonl(recs: list[Any], rng: random.Random) -> bytes:
    sep = rng.choice(["\n", "\r\n", "\r"])
    lines: list[str] = []
    for r in recs:
        if rng.random() < 0.15:
            lines.append("   ")
        lines.append(json.dumps(r, ensure_ascii=rng.choice([True, False])))
    text = sep.join(lines) + (sep if rng.random() < 0.8 else "")
    return text.encode("utf-8")


LOG_MUTATIONS = (
    "valid",
    "valid",
    "tamper_field_no_rehash",
    "tamper_hash",
    "tamper_sig",
    "missing_field",
    "type_confusion_seq",
    "type_confusion_state",
    "type_confusion_event",
    "type_confusion_input_hash",
    "type_confusion_sig",
    "bad_seq_gap",
    "reorder",
    "duplicate_receipt",
    "broken_prev_hash",
    "replay_admit",
    "post_abort_exit",
    "illegal_transition",
    "invalid_state",
    "bom_prefix",
    "bom_only",
    "bom_blank_line",
    "empty_or_whitespace",
    "malformed_json",
    "non_object_json",
)


def generate_log_case(seed: int, case_idx: int) -> tuple[str, bytes]:
    rng = random.Random(f"log:{seed}:{case_idx}")
    mutation = rng.choice(LOG_MUTATIONS)
    recs = make_valid_log_chain(rng, max_len=6)

    if mutation == "valid":
        return mutation, encode_jsonl(recs, rng)
    if mutation == "tamper_field_no_rehash":
        idx = rng.randrange(len(recs))
        field = rng.choice(["ts", "input_hash"])
        recs[idx][field] = rand_hex64(rng) if field == "input_hash" else "tampered-ts"
        return mutation, encode_jsonl(recs, rng)
    if mutation == "tamper_hash":
        idx = rng.randrange(len(recs))
        recs[idx]["hash"] = rng.choice([rand_hex64(rng), "short", 123, None])
        return mutation, encode_jsonl(recs, rng)
    if mutation == "tamper_sig":
        idx = rng.randrange(len(recs))
        recs[idx]["sig"] = rng.choice([rand_hex64(rng), "bad", recs[idx]["sig"].upper(), 0, None, ["x"]])
        return mutation, encode_jsonl(recs, rng)
    if mutation == "missing_field":
        idx = rng.randrange(len(recs))
        del recs[idx][rng.choice(REQUIRED_FIELDS)]
        return mutation, encode_jsonl(recs, rng)
    if mutation == "type_confusion_seq":
        idx = rng.randrange(len(recs))
        recs[idx]["seq"] = rng.choice([True, False, "0", None, [0], {"s": 0}])
        return mutation, encode_jsonl(recs, rng)
    if mutation == "type_confusion_state":
        idx = rng.randrange(len(recs))
        recs[idx]["state"] = rng.choice([["Admitted"], {"s": "Admitted"}, 1, True, None])
        return mutation, encode_jsonl(recs, rng)
    if mutation == "type_confusion_event":
        idx = rng.randrange(len(recs))
        recs[idx]["event"] = rng.choice([["Admit"], {"e": "Admit"}, 1, True, None])
        recs = rehash_log_chain(recs, fix_prev=True)
        return mutation, encode_jsonl(recs, rng)
    if mutation == "type_confusion_input_hash":
        idx = rng.randrange(len(recs))
        recs[idx]["input_hash"] = rng.choice(["a" * 63, "a" * 65, "", 12345, None, ["a" * 64]])
        recs = rehash_log_chain(recs, fix_prev=True)
        return mutation, encode_jsonl(recs, rng)
    if mutation == "type_confusion_sig":
        idx = rng.randrange(len(recs))
        recs[idx]["sig"] = rng.choice([True, False, 123, None, [], {}])
        return mutation, encode_jsonl(recs, rng)
    if mutation == "bad_seq_gap":
        idx = rng.randrange(len(recs))
        recs[idx]["seq"] = recs[idx]["seq"] + rng.choice([-1, 1, 2, 100])
        return mutation, encode_jsonl(recs, rng)
    if mutation == "reorder":
        if len(recs) < 2:
            recs = make_valid_log_chain(rng, max_len=6)
        if len(recs) >= 2:
            i, j = rng.sample(range(len(recs)), 2)
            recs[i], recs[j] = recs[j], recs[i]
        return mutation, encode_jsonl(recs, rng)
    if mutation == "duplicate_receipt":
        idx = rng.randrange(len(recs))
        recs.insert(idx, copy.deepcopy(recs[idx]))
        return mutation, encode_jsonl(recs, rng)
    if mutation == "broken_prev_hash":
        idx = rng.randrange(len(recs))
        recs[idx]["prev_hash"] = rng.choice([rand_hex64(rng), "bad", None])
        return mutation, encode_jsonl(recs, rng)
    if mutation == "replay_admit":
        ih = rand_hex64(rng)
        r0 = {"seq": 0, "prev_hash": GENESIS_PREV_HASH, "event": "Admit", "input_hash": ih, "state": "Admitted", "ts": 1}
        r1 = {"seq": 1, "prev_hash": "", "event": "Actuate", "input_hash": ih, "state": "Actuating", "ts": 2}
        r2 = {"seq": 2, "prev_hash": "", "event": "Complete", "input_hash": ih, "state": "Idle", "ts": 3}
        r3 = {"seq": 3, "prev_hash": "", "event": "Admit", "input_hash": ih, "state": "Admitted", "ts": 4}
        recs = rehash_log_chain([r0, r1, r2, r3], fix_prev=True)
        return mutation, encode_jsonl(recs, rng)
    if mutation == "post_abort_exit":
        ih = rand_hex64(rng)
        r0 = {"seq": 0, "prev_hash": GENESIS_PREV_HASH, "event": "Abort", "input_hash": ih, "state": "Abort", "ts": 1}
        r1 = {
            "seq": 1,
            "prev_hash": "",
            "event": rng.choice(VALID_EVENTS),
            "input_hash": rand_hex64(rng),
            "state": rng.choice(VALID_STATES),
            "ts": 2,
        }
        recs = rehash_log_chain([r0, r1], fix_prev=True)
        return mutation, encode_jsonl(recs, rng)
    if mutation == "illegal_transition":
        idx = rng.randrange(len(recs))
        recs[idx]["event"] = rng.choice(["Complete", "Actuate", "admit", "unknown"])
        recs = rehash_log_chain(recs, fix_prev=True)
        return mutation, encode_jsonl(recs, rng)
    if mutation == "invalid_state":
        idx = rng.randrange(len(recs))
        recs[idx]["state"] = rng.choice(["Complete", "Unknown", "idle", ""])
        recs = rehash_log_chain(recs, fix_prev=True)
        return mutation, encode_jsonl(recs, rng)
    if mutation == "bom_prefix":
        return mutation, b"\xef\xbb\xbf" + encode_jsonl(recs, rng)
    if mutation == "bom_only":
        return mutation, b"\xef\xbb\xbf"
    if mutation == "bom_blank_line":
        return mutation, b"\xef\xbb\xbf\n" + encode_jsonl(recs, rng)
    if mutation == "empty_or_whitespace":
        return mutation, rng.choice([b"", b"   ", b"\n\r\n\t  \n"])
    if mutation == "malformed_json":
        return mutation, encode_jsonl(recs, rng) + b'{"seq": 99, broken\n'
    return mutation, (json.dumps(rng.choice([[1, 2], 42, "str", None, True])) + "\n").encode("utf-8")


CKPT_MUTATIONS = (
    "valid_full_log",
    "valid_continuation",
    "forked_continuation",
    "deep_fork_full_log",
    "truncated_before_anchor",
    "reordered_full_log",
    "tamper_payload",
    "bad_hash_format",
    "broken_chain_slice",
    "fork_seq_mismatch",
    "seq_bool_confusion",
    "seq_missing_or_str",
    "body_digest_mismatch",
    "bom_prefix",
    "bom_only",
    "bom_blank_line",
    "empty_or_whitespace",
    "malformed_json",
    "non_object_json",
)


def make_ckpt_base(rng: random.Random) -> tuple[list[dict[str, Any]], int, dict[str, Any]]:
    total = rng.randint(2, 6)
    anchor_idx = rng.randint(0, total - 1)
    dialect_lower = rng.random() < 0.5
    recs: list[dict[str, Any]] = []
    prev = GENESIS_PREV_HASH
    for seq in range(total):
        rec: dict[str, Any] = {
            "seq": seq,
            "prev_hash": prev,
            "event": rng.choice(["actuate", "complete"]) if dialect_lower else rng.choice(["Admit", "Actuate", "Complete"]),
            "input_hash": rand_hex64(rng),
            "state": rng.choice(["Actuating", "Complete", "Idle", "Admitted"]),
            "ts": rand_ts(rng),
        }
        if rng.random() < 0.3:
            rec["extra"] = rng.choice(UNICODE_STRINGS)
        rec["hash"] = ckpt_receipt_hash(rec)
        rec["sig"] = "fixture-anchor-sig"
        recs.append(rec)
        prev = rec["hash"]
    anchor = recs[anchor_idx]
    ckpt: dict[str, Any] = {
        "version": 1,
        "source_log": "fuzz.jsonl",
        "anchor_seq": anchor["seq"],
        "anchor_hash": anchor["hash"],
        "body_digest": ckpt_receipt_hash(anchor),
    }
    if rng.random() < 0.15:
        del ckpt["body_digest"]
    return recs, anchor_idx, ckpt


def generate_ckpt_case(seed: int, case_idx: int) -> tuple[str, dict[str, Any], bytes]:
    rng = random.Random(f"ckpt:{seed}:{case_idx}")
    recs, anchor_idx, ckpt = make_ckpt_base(rng)
    mutation = rng.choice(CKPT_MUTATIONS)

    cont = recs[anchor_idx + 1 :]
    if not cont:
        extra: dict[str, Any] = {
            "seq": recs[-1]["seq"] + 1,
            "prev_hash": recs[-1]["hash"],
            "event": "complete",
            "input_hash": rand_hex64(rng),
            "state": "Complete",
            "ts": rand_ts(rng),
        }
        extra["hash"] = ckpt_receipt_hash(extra)
        extra["sig"] = "fixture-anchor-sig"
        cont = [extra]

    if mutation == "valid_full_log":
        return mutation, ckpt, encode_jsonl(recs, rng)
    if mutation == "valid_continuation":
        return mutation, ckpt, encode_jsonl(cont, rng)
    if mutation == "forked_continuation":
        c = copy.deepcopy(cont)
        c[0]["prev_hash"] = rand_hex64(rng)
        c = rehash_ckpt_chain(c, fix_prev=True)
        return mutation, ckpt, encode_jsonl(c, rng)
    if mutation == "deep_fork_full_log":
        f = copy.deepcopy(recs)
        target = rng.randint(0, anchor_idx)
        f[target]["input_hash"] = rand_hex64(rng)
        f = rehash_ckpt_chain(f, fix_prev=True)
        return mutation, ckpt, encode_jsonl(f, rng)
    if mutation == "truncated_before_anchor":
        if anchor_idx == 0:
            ckpt["anchor_seq"] = 1
            return mutation, ckpt, encode_jsonl(recs[:1], rng)
        return mutation, ckpt, encode_jsonl(recs[:anchor_idx], rng)
    if mutation == "reordered_full_log":
        f = copy.deepcopy(recs)
        i, j = rng.sample(range(len(f)), 2)
        f[i], f[j] = f[j], f[i]
        return mutation, ckpt, encode_jsonl(f, rng)
    if mutation == "tamper_payload":
        target_list = copy.deepcopy(rng.choice([recs, cont]))
        idx = rng.randrange(len(target_list))
        target_list[idx]["ts"] = "tampered-payload"
        return mutation, ckpt, encode_jsonl(target_list, rng)
    if mutation == "bad_hash_format":
        target_list = copy.deepcopy(rng.choice([recs, cont]))
        idx = rng.randrange(len(target_list))
        target_list[idx]["hash"] = rng.choice(["short", "a" * 65, 123, None])
        return mutation, ckpt, encode_jsonl(target_list, rng)
    if mutation == "broken_chain_slice":
        f = copy.deepcopy(recs)
        idx = rng.randint(1, len(f) - 1)
        f[idx]["prev_hash"] = rand_hex64(rng)
        f[idx]["hash"] = ckpt_receipt_hash(f[idx])
        return mutation, ckpt, encode_jsonl(f, rng)
    if mutation == "fork_seq_mismatch":
        c = copy.deepcopy(cont)
        c[0]["seq"] = ckpt["anchor_seq"] + rng.choice([2, 3, 10])
        c = rehash_ckpt_chain(c, fix_prev=True)
        return mutation, ckpt, encode_jsonl(c, rng)
    if mutation == "seq_bool_confusion":
        c = copy.deepcopy(cont)
        c[0]["seq"] = rng.choice([True, False])
        c = rehash_ckpt_chain(c, fix_prev=True)
        return mutation, ckpt, encode_jsonl(c, rng)
    if mutation == "seq_missing_or_str":
        c = copy.deepcopy(cont)
        if rng.random() < 0.5:
            del c[0]["seq"]
        else:
            c[0]["seq"] = str(c[0]["seq"])
        return mutation, ckpt, encode_jsonl(c, rng)
    if mutation == "body_digest_mismatch":
        ckpt["body_digest"] = rand_hex64(rng)
        return mutation, ckpt, encode_jsonl(recs, rng)
    if mutation == "bom_prefix":
        return mutation, ckpt, b"\xef\xbb\xbf" + encode_jsonl(cont, rng)
    if mutation == "bom_only":
        return mutation, ckpt, b"\xef\xbb\xbf"
    if mutation == "bom_blank_line":
        return mutation, ckpt, b"\xef\xbb\xbf\n" + encode_jsonl(cont, rng)
    if mutation == "empty_or_whitespace":
        return mutation, ckpt, rng.choice([b"", b"  \n\t\r\n"])
    if mutation == "malformed_json":
        return mutation, ckpt, encode_jsonl(cont, rng) + b"{bad json\n"
    return mutation, ckpt, (json.dumps(rng.choice([[1], 7, "x", None])) + "\n").encode("utf-8")


def extract_code(mode: str, rc: int, out: str, err: str) -> str:
    if rc == 0:
        return "PASS"
    combined = (out + "\n" + err).strip()
    if mode == "checkpoint":
        m = ERR_CODE_RE.search(combined)
        if m:
            return m.group(1)
        return f"UNHANDLED(rc={rc})"
    for line in combined.splitlines():
        m = LOG_CODE_RE.match(line.strip())
        if m:
            return m.group(1)
    return f"UNHANDLED(rc={rc})"


def run_verifiers(
    mode: str,
    raw_bytes: bytes,
    node_bin: str,
    tmpdir: Path,
    ckpt: dict[str, Any] | None = None,
) -> tuple[VerifierOutcome, VerifierOutcome]:
    log_path = tmpdir / "case.jsonl"
    log_path.write_bytes(raw_bytes)
    if mode == "log":
        py_cmd = [sys.executable, str(PY_VERIFY), str(log_path)]
        js_cmd = [node_bin, str(JS_VERIFY), str(log_path)]
    else:
        assert ckpt is not None
        ckpt_path = tmpdir / "checkpoint.json"
        ckpt_path.write_text(json.dumps(ckpt, sort_keys=True), encoding="utf-8")
        py_cmd = [sys.executable, str(PY_CHECKPOINT), "verify", "--checkpoint", str(ckpt_path), "--log", str(log_path)]
        js_cmd = [node_bin, str(JS_VERIFY), "verify", "--checkpoint", str(ckpt_path), "--log", str(log_path)]

    py = subprocess.run(py_cmd, capture_output=True, text=True, check=False)
    js = subprocess.run(js_cmd, capture_output=True, text=True, check=False)
    py_out = VerifierOutcome(py.returncode, extract_code(mode, py.returncode, py.stdout, py.stderr), py.stdout.strip(), py.stderr.strip())
    js_out = VerifierOutcome(js.returncode, extract_code(mode, js.returncode, js.stdout, js.stderr), js.stdout.strip(), js.stderr.strip())
    return py_out, js_out


def minimize_case(
    mode: str,
    raw_bytes: bytes,
    node_bin: str,
    tmpdir: Path,
    ckpt: dict[str, Any] | None = None,
) -> bytes:
    """Shrink a failing input while preserving Python vs JS disagreement."""
    py0, js0 = run_verifiers(mode, raw_bytes, node_bin, tmpdir, ckpt=ckpt)
    target = (py0.verdict_pair(), js0.verdict_pair())
    if py0.verdict_pair() == js0.verdict_pair():
        return raw_bytes

    def still_disagrees(candidate: bytes) -> bool:
        p, j = run_verifiers(mode, candidate, node_bin, tmpdir, ckpt=ckpt)
        return (p.verdict_pair(), j.verdict_pair()) == target

    best = raw_bytes
    # 1. Try line-level delta shrinking (preserve leading BOM if present)
    has_bom = best.startswith(b"\xef\xbb\xbf")
    body = best[3:] if has_bom else best
    lines = body.splitlines(keepends=True)
    if len(lines) > 1:
        i = len(lines) - 1
        while i >= 0 and len(lines) > 1:
            trial_lines = lines[:i] + lines[i + 1 :]
            cand = (b"\xef\xbb\xbf" if has_bom else b"") + b"".join(trial_lines)
            if still_disagrees(cand):
                lines = trial_lines
                best = cand
            i -= 1
    # 2. Try stripping trailing newline or BOM-only reduction
    if has_bom and still_disagrees(b"\xef\xbb\xbf"):
        return b"\xef\xbb\xbf"
    return best


def save_failure(disagreement: Disagreement, minimized: bytes, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"fail_{disagreement.mode}_seed{disagreement.seed}_case{disagreement.case_idx}_{disagreement.mutation}"
    log_file = out_dir / f"{stem}.jsonl"
    log_file.write_bytes(minimized)
    meta: dict[str, Any] = {
        "mode": disagreement.mode,
        "seed": disagreement.seed,
        "case_idx": disagreement.case_idx,
        "mutation": disagreement.mutation,
        "python": {"exit_code": disagreement.py.exit_code, "code": disagreement.py.code},
        "javascript": {"exit_code": disagreement.js.exit_code, "code": disagreement.js.code},
        "log_file": log_file.name,
    }
    if disagreement.checkpoint is not None:
        ckpt_file = out_dir / f"{stem}_checkpoint.json"
        ckpt_file.write_text(json.dumps(disagreement.checkpoint, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        meta["checkpoint_file"] = ckpt_file.name
    meta_file = out_dir / f"{stem}.meta.json"
    meta_file.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return log_file


def run_campaign(
    seeds: list[int] | tuple[int, ...],
    cases_per_seed: int,
    *,
    modes: tuple[str, ...] = ("log", "checkpoint"),
    save_failures_dir: Path | None = None,
) -> tuple[int, list[Disagreement]]:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("Node.js (node) was not found on PATH.")

    disagreements: list[Disagreement] = []
    total = 0
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        for seed in seeds:
            for idx in range(cases_per_seed):
                if "log" in modes:
                    mut, raw = generate_log_case(seed, idx)
                    py_r, js_r = run_verifiers("log", raw, node_bin, tdp)
                    total += 1
                    if py_r.verdict_pair() != js_r.verdict_pair():
                        d = Disagreement("log", seed, idx, mut, py_r, js_r, raw)
                        disagreements.append(d)
                        if save_failures_dir is not None:
                            mini = minimize_case("log", raw, node_bin, tdp)
                            save_failure(d, mini, save_failures_dir)
                if "checkpoint" in modes:
                    mut_c, ckpt, raw_c = generate_ckpt_case(seed, idx)
                    py_rc, js_rc = run_verifiers("checkpoint", raw_c, node_bin, tdp, ckpt=ckpt)
                    total += 1
                    if py_rc.verdict_pair() != js_rc.verdict_pair():
                        d = Disagreement("checkpoint", seed, idx, mut_c, py_rc, js_rc, raw_c, checkpoint=ckpt)
                        disagreements.append(d)
                        if save_failures_dir is not None:
                            mini = minimize_case("checkpoint", raw_c, node_bin, tdp, ckpt=ckpt)
                            save_failure(d, mini, save_failures_dir)
    return total, disagreements


def replay_corpus(corpus_dir: Path) -> tuple[int, list[str]]:
    node_bin = shutil.which("node")
    if not node_bin:
        raise RuntimeError("Node.js (node) was not found on PATH.")
    manifest_path = corpus_dir / "manifest.json"
    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    failures: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        for item in entries:
            mode = item["mode"]
            raw = (corpus_dir / item["log_file"]).read_bytes()
            ckpt = None
            if mode == "checkpoint":
                ckpt = json.loads((corpus_dir / item["checkpoint_file"]).read_text(encoding="utf-8"))
            py_r, js_r = run_verifiers(mode, raw, node_bin, tdp, ckpt=ckpt)
            exp = (int(item["expected_exit_code"]), str(item["expected_code"]))
            if py_r.verdict_pair() != js_r.verdict_pair() or py_r.verdict_pair() != exp:
                failures.append(
                    f"{item['id']}: expected={exp}, py={py_r.verdict_pair()}, js={js_r.verdict_pair()}"
                )
    return len(entries), failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="TaiSeal deterministic differential fuzzer")
    ap.add_argument("--seeds", type=int, nargs="+", default=list(DEFAULT_SEEDS))
    ap.add_argument("--cases-per-seed", type=int, default=40)
    ap.add_argument("--seed", type=int, default=None, help="Reproduce one seed")
    ap.add_argument("--case", type=int, default=None, help="Reproduce one case index (requires --seed)")
    ap.add_argument("--mode", choices=("log", "checkpoint", "both"), default="both")
    ap.add_argument("--save-failures-dir", type=Path, default=None)
    ap.add_argument("--replay-corpus", type=Path, default=None)
    args = ap.parse_args(argv)

    if args.replay_corpus is not None:
        checked, failures = replay_corpus(args.replay_corpus)
        print(f"Corpus replay: {checked} cases, {len(failures)} failures")
        for f in failures:
            print(f"  FAIL: {f}")
        return 1 if failures else 0

    modes: tuple[str, ...] = ("log", "checkpoint") if args.mode == "both" else (args.mode,)
    if args.seed is not None and args.case is not None:
        node_bin = shutil.which("node")
        if not node_bin:
            print("ERROR: node not found", file=sys.stderr)
            return 2
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            rc = 0
            for m in modes:
                if m == "log":
                    mut, raw = generate_log_case(args.seed, args.case)
                    py_r, js_r = run_verifiers("log", raw, node_bin, tdp)
                    ckpt = None
                else:
                    mut, ckpt, raw = generate_ckpt_case(args.seed, args.case)
                    py_r, js_r = run_verifiers("checkpoint", raw, node_bin, tdp, ckpt=ckpt)
                status = "OK" if py_r.verdict_pair() == js_r.verdict_pair() else "DISAGREE"
                print(f"[{m}] seed={args.seed} case={args.case} mut={mut}: PY={py_r.verdict_pair()} JS={js_r.verdict_pair()} ({status})")
                if status != "OK":
                    rc = 1
                    if args.save_failures_dir is not None:
                        mini = minimize_case(m, raw, node_bin, tdp, ckpt=ckpt)
                        save_failure(Disagreement(m, args.seed, args.case, mut, py_r, js_r, raw, ckpt), mini, args.save_failures_dir)
            return rc

    seeds = [args.seed] if args.seed is not None else args.seeds
    total, diffs = run_campaign(seeds, args.cases_per_seed, modes=modes, save_failures_dir=args.save_failures_dir)
    print(f"Differential fuzz: {total} cases across seeds {seeds}, {len(diffs)} disagreements")
    for d in diffs[:20]:
        print(
            f"  DISAGREE [{d.mode}] seed={d.seed} case={d.case_idx} mut={d.mutation}: "
            f"PY={d.py.verdict_pair()} JS={d.js.verdict_pair()}"
        )
    return 1 if diffs else 0


if __name__ == "__main__":
    raise SystemExit(main())
