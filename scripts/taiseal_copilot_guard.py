import json, sys

payload = json.load(sys.stdin)
tool_input = json.dumps(payload.get("toolArgs", payload)).lower()

blocked = ["--no-verify", "pip install", "verify.py", "checkpoint.py", "pyproject.toml"]
for token in blocked:
    if token in tool_input:
        print(f"DENIED by TaiSeal guard: restricted token/path '{token}' requires HITL review.", file=sys.stderr)
        sys.exit(2)