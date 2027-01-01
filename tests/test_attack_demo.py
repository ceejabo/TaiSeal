import importlib.util
from pathlib import Path


def test_attack_demo_rejects_every_attack(capsys):
    path = Path(__file__).resolve().parents[1] / "examples" / "attack_demo" / "demo_mcp_escalation.py"
    spec = importlib.util.spec_from_file_location("demo_mcp_escalation", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main() == 0
    out = capsys.readouterr().out
    assert "ERR_DUPLICATE_KEY" in out
    assert "ERR_POST_FREEZE_MUTATE" in out
    assert "ERR_PROTECTED_PATH" in out
    assert "3/3 attacks rejected" in out
