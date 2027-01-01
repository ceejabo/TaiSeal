from taiseal.independent_witness import verify_independent_witness

def test_unsigned_receipt_rejected():
    assert verify_independent_witness(b"head", None, None) is False

def test_missing_key_rejected():
    assert verify_independent_witness(b"head", b"sig", None) is False
