"""Independent-witness signature boundary (stub).

Receipts may be hash-chained for local integrity.
External finality requires an independent signature over the receipt head.
This module is intentionally fail-closed until a concrete scheme is chosen.
"""

from __future__ import annotations

def verify_independent_witness(receipt_head: bytes, signature: bytes | None, public_key: bytes | None) -> bool:
    """Return True only if an independent witness signature is valid.

    Currently always returns False (fail-closed).
    """
    if signature is None or public_key is None:
        return False
    # Scheme selection and verification to be added; reject until then.
    return False
