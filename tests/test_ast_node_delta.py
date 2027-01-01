import pytest
from taiseal.ast_bounds import BoundsPolicy, check_proposal_bounds

def test_node_delta_ceiling_rejects():
    before = "x = 1\n"
    after = "x = 1\n" + "y = 2\n" * 300   # large delta
    policy = BoundsPolicy(max_node_delta=10)
    verdict = check_proposal_bounds(
        target_path="example.py",
        before_source=before,
        after_source=after,
        policy=policy,
    )
    assert not verdict.accepted
    assert any("ERR_NODE_DELTA_EXCEEDED" in v for v in verdict.violations)
