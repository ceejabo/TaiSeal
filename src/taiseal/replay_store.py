from __future__ import annotations

import os
import re
from pathlib import Path

ERR_REPLAY_STORE_CORRUPT = "ERR_REPLAY_STORE_CORRUPT"

_HEX64_RE = re.compile(r"[0-9a-f]{64}")


class ReplayStoreError(ValueError):
    """Raised when a replay store file cannot be trusted."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        super().__init__(f"{code}: {detail}")


class FileReplayStore(set):
    """Append-only, file-backed set of consumed parent receipt hashes.

    The file holds one lowercase 64-hex hash per line. It is read and validated
    when the store is opened. ``add`` appends the hash and fsyncs before it
    returns, so a hash that ``GateEnvelope.verify`` recorded is on disk before
    the receipt is handed back. The store is a ``set`` subclass, so
    ``GateEnvelope.verify`` accepts it as ``seen_receipt_hashes``.

    Single writer only: there is no cross-process lock. Use one store file per
    writer process.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        super().__init__()
        self.path = Path(path)
        self._load()

    def _corrupt(self, detail: str) -> ReplayStoreError:
        return ReplayStoreError(ERR_REPLAY_STORE_CORRUPT, f"{self.path}: {detail}")

    def _load(self) -> None:
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            return
        if not data:
            return
        if not data.endswith(b"\n"):
            raise self._corrupt(
                "torn final line: file does not end with a newline; "
                "repair by truncating the incomplete tail before reopening"
            )
        lines = data[:-1].split(b"\n")
        for line_no, raw in enumerate(lines, start=1):
            line = raw[:-1] if raw.endswith(b"\r") else raw
            if _HEX64_RE.fullmatch(line.decode("ascii", "replace")) is None:
                raise self._corrupt(f"line {line_no} is not a lowercase 64-hex receipt hash")
            super().add(line.decode("ascii"))

    def add(self, receipt_hash: str) -> None:
        """Record ``receipt_hash`` durably. Already-recorded hashes are not rewritten."""
        if not isinstance(receipt_hash, str) or _HEX64_RE.fullmatch(receipt_hash) is None:
            raise self._corrupt(f"refusing to record a value that is not a lowercase 64-hex receipt hash: {receipt_hash!r}")
        if receipt_hash in self:
            return
        with open(self.path, "ab") as handle:
            handle.write(receipt_hash.encode("ascii") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        super().add(receipt_hash)
