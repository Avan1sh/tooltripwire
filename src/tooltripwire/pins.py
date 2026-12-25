"""Remember the tool definitions a person approved, and spot any change to them."""

import hashlib
import json
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

# Pinned items are called `tool:<name>`, plus this one for the instructions a
# server sends when it connects. Those go to the model just like descriptions.
INSTRUCTIONS = "server instructions"


class PinError(Exception):
    """The pin file is damaged. Treating it as empty would hide tampering."""


def digest(definition: Any) -> str:
    """Hash everything the server said, not only the name, description and schema.

    Titles, annotations and output schemas also reach the model or the user.
    """
    text = json.dumps(definition, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _retry(action: Callable[[], Any]) -> Any:
    """Windows refuses access to a file while another process is replacing or reading it."""
    for _ in range(100):
        try:
            return action()
        except PermissionError:
            time.sleep(0.01)
    return action()


class Pins:
    """Approved definitions for one server, in one readable JSON file.

    Whole definitions are kept, not only hashes, so a change can be shown as a
    diff. One file per server means two proxies never write the same file.
    """

    def __init__(self, folder: Path, server: str) -> None:
        self.path = folder / f"{server}.json"
        self._stamp: tuple[int, int, int] | None = None
        self._approved: dict[str, Any] = {}
        self._digests: dict[str, str] = {}

    @property
    def exists(self) -> bool:
        return self.path.exists()

    def get(self, item: str) -> Any | None:
        self._refresh()
        return self._approved.get(item)

    def digest_of(self, item: str) -> str | None:
        self._refresh()
        return self._digests.get(item)

    def approve(self, items: dict[str, Any]) -> None:
        self._refresh()
        self._save(self._approved | items)

    def _refresh(self) -> None:
        """Reload if the file changed, so approvals apply to a running proxy."""
        try:
            stat = _retry(self.path.stat)
        except FileNotFoundError:
            self._stamp, self._approved, self._digests = None, {}, {}
            return
        stamp = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
        if stamp == self._stamp:
            return
        try:
            data = json.loads(_retry(self.path.read_bytes))
            approved = data["approved"]
            if data["version"] != 1 or not isinstance(approved, dict):
                raise ValueError("unknown format")
        except (ValueError, KeyError, TypeError) as error:
            raise PinError(f"cannot use pin file {self.path}: {error}") from error
        self._approved = approved
        self._digests = {item: digest(definition) for item, definition in approved.items()}
        self._stamp = stamp

    def _save(self, approved: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        text = json.dumps({"version": 1, "approved": approved}, indent=2, sort_keys=True)
        # Write aside and rename, so a crash cannot leave half a file.
        handle, temporary = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                file.write(text + "\n")
            _retry(lambda: os.replace(temporary, self.path))
        except BaseException:
            os.unlink(temporary)
            raise
