"""Fast PII detection and redaction (Rust-backed)."""

from typing import Optional, Sequence

__version__: str
KINDS: list[str]

def redact(text: str, *, mask: bool = False, kinds: Optional[Sequence[str]] = None) -> str:
    """Replace PII with labels like ``[EMAIL]``, or with ``*`` when ``mask`` is true."""

def detect(
    text: str, *, kinds: Optional[Sequence[str]] = None
) -> list[tuple[str, int, int, str]]:
    """Return ``(kind, start, end, text)`` for each finding; offsets count characters."""

class Vault:
    """Stores the originals behind reversible tokens such as ``[EMAIL_1]``."""

    def __init__(self) -> None: ...
    def tokenize(self, text: str, *, kinds: Optional[Sequence[str]] = None) -> str: ...
    def restore(self, text: str) -> str: ...
    def get(self, token: str) -> Optional[str]: ...
    def items(self) -> list[tuple[str, str]]: ...
    def to_tsv(self) -> str: ...
    @staticmethod
    def from_tsv(tsv: str) -> "Vault": ...
    def __len__(self) -> int: ...
