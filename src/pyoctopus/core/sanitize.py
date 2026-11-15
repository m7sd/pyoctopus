"""Make untrusted text safe to show on a terminal.

Rich and Textual write control characters such as ESC to the terminal
unchanged, so a process name like "x\\x1b]0;title\\x07" would send escape
sequences to the administrator's terminal. Bidirectional overrides (U+202E)
can make text display in a misleading order. Both are replaced with visible
escapes such as "\\x1b" and "\\u202e".
"""

from __future__ import annotations

import re

_BIDI = "\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069"
_UNSAFE = re.compile(f"[\x00-\x1f\x7f-\x9f{_BIDI}]")
_UNSAFE_EXCEPT_NEWLINE = re.compile(f"[\x00-\x09\x0b-\x1f\x7f-\x9f{_BIDI}]")


def _escape(match: re.Match) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def sanitize(value: object, *, keep_newlines: bool = False) -> str:
    """Replace control and bidi-override characters with visible escapes; newlines optionally kept."""
    text = "" if value is None else str(value)
    return (_UNSAFE_EXCEPT_NEWLINE if keep_newlines else _UNSAFE).sub(_escape, text)
