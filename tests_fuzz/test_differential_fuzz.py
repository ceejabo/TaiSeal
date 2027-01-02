from __future__ import annotations

from pathlib import Path

from tests_fuzz.differential_fuzzer import DEFAULT_CORPUS_DIR, DEFAULT_SEEDS, replay_corpus, run_campaign


def test_differential_fuzz_saved_seeds() -> None:
    total, disagreements = run_campaign(DEFAULT_SEEDS, cases_per_seed=40)
    assert total == len(DEFAULT_SEEDS) * 40 * 2
    assert not disagreements, (
        "Python and JS verifiers disagreed on generated cases: "
        + "; ".join(
            f"[{d.mode}] seed={d.seed} case={d.case_idx} mut={d.mutation} "
            f"PY={d.py.verdict_pair()} JS={d.js.verdict_pair()}"
            for d in disagreements[:5]
        )
    )


def test_differential_fuzz_saved_corpus() -> None:
    checked, failures = replay_corpus(DEFAULT_CORPUS_DIR)
    assert checked >= 5
    assert not failures, "Corpus replay failures: " + "; ".join(failures)
