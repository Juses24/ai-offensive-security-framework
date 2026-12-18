"""Helpers for rendering untrusted text safely in terminal output."""

from __future__ import annotations

import unicodedata


def safe_terminal_text(value: object) -> str:
    """Escape terminal controls and Unicode formatting controls in text."""
    text = str(value)
    return "".join(
        f"\\u{ord(character):04x}"
        if unicodedata.category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else character
        for character in text
    )
