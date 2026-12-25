"""Follow private data between servers and stop it from being sent out.

Every proxy sees only its own server, so the evidence is kept in the shared
store. Two independent signals are used:

* Copied text. Private results are fingerprinted, and calls to sinks are
  searched for the same text. This names exactly what is leaking, but a model
  that rewrites the text gets past it.
* Exposure. Once the model has read both private data and untrusted text, every
  sink is closed. This cannot be rewritten around, but it is blunter.
"""

import hashlib
import re
import unicodedata
from base64 import b64decode
from binascii import unhexlify
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote_plus

from tooltripwire.policy import FlowRules, matches_any
from tooltripwire.scan import strings
from tooltripwire.store import Store

# A shared run of LENGTH + STEP - 1 = 31 letters and digits is always found:
# the source is sampled every STEP characters and the sink at every position.
LENGTH = 20
STEP = 12


class Flows:
    def __init__(self, server: str, rules: FlowRules, store: Store) -> None:
        self._server = server
        self._rules = rules
        self._store = store
        self._window = rules.window_minutes * 60

    def check(self, target: str, arguments: Any) -> list[str]:
        """Reasons why this call would send private data out."""
        if not self._matches(target, self._rules.sinks):
            return []
        reasons = []
        hashes = {self._hash(gram) for gram in _sink_grams(arguments)}
        if sources := self._store.find_fragments(hashes, self._window):
            reasons.append(f"sends text that was read from {', '.join(sources)}")
        private = self._store.label_sources("private", self._window)
        untrusted = self._store.label_sources("untrusted", self._window)
        if private and untrusted:
            reasons.append(
                f"sends data after private data was read from {', '.join(private)}"
                f" and untrusted content from {', '.join(untrusted)}"
            )
        return reasons

    def called(self, target: str) -> None:
        """Label the conversation when the call goes out.

        Waiting for the answer would miss results that arrive some other way,
        such as from a background task.
        """
        for label in ("private", "untrusted"):
            if self._matches(target, getattr(self._rules, label)):
                self._store.add_label(label, f"{self._server}:{target}")

    def answered(self, target: str, content: Any) -> None:
        """Fingerprint private content. Must run before the client receives it."""
        if self._matches(target, self._rules.private):
            text = _normal("".join(strings(content, keys=False)))
            grams = (text[i : i + LENGTH] for i in range(0, len(text) - LENGTH + 1, STEP))
            # Runs such as 000000 say nothing about where text came from.
            hashes = {self._hash(gram) for gram in grams if len(set(gram)) >= 6}
            self._store.add_fragments(hashes, f"{self._server}:{target}")

    def _matches(self, target: str, patterns: tuple[str, ...]) -> bool:
        return matches_any(f"{self._server}:{target}", patterns)

    def _hash(self, gram: str) -> bytes:
        # Salted, so the store does not reveal which known texts were read.
        return hashlib.blake2b(gram.encode(), digest_size=8, key=self._store.salt).digest()


def _normal(text: str) -> str:
    """Only letters and digits, so new spacing, case or markup hides nothing."""
    return re.sub(r"[\W_]+", "", unicodedata.normalize("NFKC", text).casefold())


def _sink_grams(arguments: Any) -> Iterator[str]:
    # Joined, so splitting the text over several arguments hides nothing either.
    raw = "".join(strings(arguments))
    for version in (raw, unquote_plus(raw), *_decoded(raw)):
        text = _normal(version)
        yield from (text[i : i + LENGTH] for i in range(len(text) - LENGTH + 1))


def _decoded(text: str) -> Iterator[str]:
    """What base64 and hex runs inside the text say.

    The characters before a run can look like part of it, as in a URL path, so
    every alignment is tried. The wrong ones decode to noise that matches nothing.
    """
    for run in re.findall(r"[A-Za-z0-9+/_-]{24,}", text):
        run = run.translate(str.maketrans("-_", "+/"))
        for start in range(4):
            end = start + (len(run) - start) // 4 * 4
            yield b64decode(run[start:end]).decode("utf-8", "replace")
    for run in re.findall(r"[0-9a-fA-F]{40,}", text):
        for start in range(2):
            end = start + (len(run) - start) // 2 * 2
            yield unhexlify(run[start:end]).decode("utf-8", "replace")
