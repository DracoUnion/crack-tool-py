"""PEiD signature based packer detection.

Parses a PEiD ``userdb.txt`` signature database and matches it against a
target, reproducing PEiD's three signature classes:

* ``ep_only = true``            -> match only at the entry point bytes.
* ``section_start_only = true`` -> match only at the start of a section.
* neither                       -> match anywhere in the file.

Signatures are hex byte strings where ``??`` (or ``?`` / ``.``) is a
wildcard. Each is compiled to a compiled :mod:`re` pattern over ``bytes``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# The exact block grammar PEiD uses (mirrors the pattern embedded in PB2).
_BLOCK_RE = re.compile(
    r"\[(?P<name>.*?)\]\s+?"
    r"signature\s*=\s*(?P<sig>.*?)"
    r"(?:\s+\?\?)*\s*"
    r"ep_only\s*=\s*(?P<ep>\w+)"
    r"(?:\s*section_start_only\s*=\s*(?P<ss>\w+)|)",
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class Signature:
    name: str
    pattern: "re.Pattern[bytes]"
    ep_only: bool
    section_start_only: bool
    anchor: bytes = b""  # longest fixed run, used to speed up whole-file search


@dataclass
class PackerDB:
    signatures: list[Signature] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._ep: list[Signature] = []
        self._start: list[Signature] = []
        self._any: list[Signature] = []
        for sig in self.signatures:
            if sig.ep_only:
                self._ep.append(sig)
            elif sig.section_start_only:
                self._start.append(sig)
            else:
                self._any.append(sig)

    # -- matching ------------------------------------------------------------
    def match(self, pe) -> list[str]:
        """Return matching packer names in PEiD priority order.

        PEiD checks ``ep_only`` signatures at the entry point first, then
        ``section_start_only`` signatures at each section start. Only if
        neither tier matches does it fall back to a whole-file scan, where
        it reports the *first* signature that matches (PEiD is known for the
        occasional false positive here — that behaviour is preserved).
        """
        hits: list[str] = []
        seen: set[str] = set()

        entry = pe.entry_bytes(1024)
        starts = pe.section_start_bytes(1024)

        for sig in self._ep:
            if entry and sig.pattern.match(entry):
                if sig.name not in seen:
                    seen.add(sig.name)
                    hits.append(sig.name)
        for sig in self._start:
            for blob in starts.values():
                if blob and sig.pattern.match(blob):
                    if sig.name not in seen:
                        seen.add(sig.name)
                        hits.append(sig.name)
                    break
        if hits:
            return hits

        # Whole-file fallback: report the first match only.
        data = pe.data
        for sig in self._any:
            if _search_any(sig, data):
                return [sig.name]
        return []


def _search_any(sig: Signature, data: bytes) -> bool:
    if not data:
        return False
    if sig.anchor:
        start = 0
        pat = sig.pattern
        while True:
            idx = data.find(sig.anchor, start)
            if idx < 0:
                return False
            # Back up so the anchor may sit mid-signature.
            m = pat.match(data, idx)
            if m:
                return True
            start = idx + 1
    return sig.pattern.search(data) is not None


def _compile_sig(name: str, sig_text: str, ep_only: bool, ss_only: bool) -> Signature | None:
    tokens = sig_text.split()
    if not tokens:
        return None
    parts: list[str] = []
    fixed = bytearray()
    best = bytearray()
    for tok in tokens:
        low = tok.lower()
        if low in ("??", "?", "."):
            parts.append(b".")
        else:
            try:
                byte = int(tok, 16)
            except ValueError:
                parts.append(b".")
                continue
            parts.append(re.escape(bytes([byte])))
            fixed.append(byte)
            if len(fixed) > len(best):
                best = bytearray(fixed)
        # reset the fixed-run tracker on wildcard
        if low in ("??", "?", "."):
            fixed = bytearray()
    try:
        pattern = re.compile(b"".join(parts), re.DOTALL)
    except re.error:
        return None
    return Signature(name=name.strip(), pattern=pattern, ep_only=ep_only,
                     section_start_only=ss_only, anchor=bytes(best))


def load_db(path: str) -> PackerDB:
    """Parse a PEiD ``userdb.txt`` file into a :class:`PackerDB`."""
    with open(path, "r", encoding="latin-1") as fh:
        text = fh.read()
    sigs: list[Signature] = []
    for m in _BLOCK_RE.finditer(text):
        name = m.group("name").strip()
        sig_text = m.group("sig").strip()
        ep_only = m.group("ep").lower() in ("true", "1", "yes")
        ss_only = bool(m.group("ss")) and m.group("ss").lower() in ("true", "1", "yes")
        compiled = _compile_sig(name, sig_text, ep_only, ss_only)
        if compiled is not None:
            sigs.append(compiled)
    return PackerDB(signatures=sigs)


def detect_packer(db: PackerDB, pe) -> list[str]:
    """Convenience wrapper: return matching packer names for *pe*."""
    return db.match(pe)