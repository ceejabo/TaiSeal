# Mutation Testing

Mutation testing measures whether the tests would catch small deliberate changes
(mutants) to the code. This page covers three core modules:
`src/taiseal/hardening_contract.py`, `src/taiseal/pre_gate_freeze.py`, and
`src/taiseal/gate_envelope.py`. Other modules are not mutation tested yet.

Tool: [mutmut](https://github.com/boxed/mutmut) 3.10.0, pinned. It is a dev-only
tool. It is not a runtime dependency, and `pyproject.toml` still declares
`dependencies = []`.

## Run locally

```bash
python -m pip install pytest mutmut==3.10.0
mutmut run
mutmut results --all true
mutmut results --all true | python scripts/check_mutation_survivors.py
```

`mutmut show <mutant name>` prints the diff for one mutant.

mutmut 3.x supports Windows through a spawn-based process isolation mode, but
this setup was only run on Linux. If a native Windows run misbehaves, run the
same commands under WSL.

The configuration is the `[tool.mutmut]` section of `pyproject.toml`.
`also_copy` includes `examples/`, `scripts/`, and `docs/` because some tests
read those files from the repository root.

`scripts/check_mutation_survivors.py` exits 1 if any survivor is not in its
justified list, or if any mutant timed out or was not checked. The
`.github/workflows/mutation.yml` workflow runs this on pull requests that touch
the three modules or the tests, weekly, and on manual dispatch.

## Results

Baseline is main at 5efe2a0, before `tests/test_mutation_killers.py`.
Final is after adding that file.

| Module | Mutants | Killed (baseline) | Survived (baseline) | Killed (final) | Survived (final) | Timeout |
|---|---|---|---|---|---|---|
| hardening_contract | 124 | 62 | 62 | 116 | 8 | 0 |
| pre_gate_freeze | 235 | 138 | 97 | 222 | 13 | 0 |
| gate_envelope | 135 | 81 | 54 | 117 | 18 | 0 |
| total | 494 | 281 | 213 | 455 | 39 | 0 |

All 39 remaining survivors are justified below as equivalent mutants: each one
produces exactly the same observable behaviour as the original code. No survivor
revealed a bug.

## Justified survivors

### gate_envelope (18)

- `GateEnvelope.verify` mutants 34, 36, 39, 41 and `seal_gate_envelope` mutants 5, 7, 10, 12: `prev_receipt_hash` passed to `parents.verify` or `sidecars.verify` is replaced by `None` or dropped. Equivalent: the claim is verified first, and the envelope or seal already compared the bound claim digests, so these calls cannot fail on claim drift. `prev_receipt_hash` is only recorded in the drift receipt, and the returned bound digest does not depend on it. Order or sidecar tampering raises errors without a receipt.
- `compute_envelope_digest` mutants 11, 16, 20: `sort_keys=True` becomes `None`, is removed, or becomes `False`. Equivalent: the payload keys `claim_digest`, `parents_bound_digest`, `sidecars_bound_digest` are already in sorted order.
- `compute_envelope_digest` mutants 13, 18, 23: `ensure_ascii=True` becomes `None`, is removed, or becomes `False`. Removed is equivalent because `ensure_ascii` defaults to `True`. `None` and `False` are equivalent because every value in the payload is a hex digest or a fixed ASCII key.
- `compute_envelope_digest` mutants 14, 19, 24: `allow_nan=False` becomes `None`, is removed, or becomes `True`. Equivalent: the payload contains only strings, so NaN handling never applies. `None` is also falsy like `False`.
- `compute_envelope_digest` mutant 26: `.encode("utf-8")` becomes `.encode("UTF-8")`. Equivalent: codec names are case-insensitive.

### hardening_contract (8)

- `pre_decode_canonical_gate` mutants 9, 10, 12: `decode("utf-8", errors="strict")` drops the encoding, drops `errors`, or uses `"UTF-8"`. Equivalent: the default encoding is UTF-8, the default error handler is strict, and codec names are case-insensitive.
- `pre_decode_canonical_gate` mutants 30, 35, 40: `allow_nan=False` becomes `None`, is removed, or becomes `True`. Equivalent: `_validate_jcs_values` already rejects non-finite floats before canonicalization, so the dumps NaN setting never applies.
- `pre_decode_canonical_gate` mutant 34: `ensure_ascii=True` is removed. Equivalent: it defaults to `True`.
- `pre_decode_canonical_gate` mutant 42: `.encode("utf-8")` becomes `.encode("UTF-8")`. Equivalent: codec names are case-insensitive.

### pre_gate_freeze (13)

- `_validate_and_freeze` mutants 23, 25: the sort key `lambda kv: str(kv[0])` becomes `None` or is removed. Equivalent: mapping keys are required to be non-empty `str`, and sorting strings by `str(key)` is the same as sorting them directly.
- `canonical_claim_digest` mutants 13, 18, 22: `sort_keys=True` becomes `None`, is removed, or becomes `False`. Equivalent: the payload keys `envelope_claim`, `gate_ceiling`, `policy_id` are already sorted, and nested mappings are sorted by `_to_canonical_obj`.
- `canonical_claim_digest` mutant 16: `allow_nan=False` becomes `None`. Equivalent: `None` is falsy, same as `False`.
- `canonical_claim_digest` mutant 20: `ensure_ascii=True` is removed. Equivalent: it defaults to `True`.
- `canonical_claim_digest` mutant 28: `.encode("UTF-8")`. Equivalent: codec names are case-insensitive.
- `_make_receipt` mutants 20, 24, 27: `sort_keys=True` becomes `None`, is removed, or becomes `False`. Equivalent: the receipt keys `code`, `detail`, `expected_digest`, `observed_digest`, `policy_id`, `prev_receipt_hash`, `status` are already sorted.
- `_make_receipt` mutant 26: `ensure_ascii=True` is removed. Equivalent: it defaults to `True`.
- `_make_receipt` mutant 32: `.encode("UTF-8")`. Equivalent: codec names are case-insensitive.

## Limits

- Mutant names and numbers are tied to mutmut 3.10.0. A different mutmut version can renumber mutants, and the checker will then fail until the justified list is reviewed again.
- Equivalent-mutant judgements are manual review, not proof.
