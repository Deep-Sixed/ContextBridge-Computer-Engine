"""Text that looks like a password or key (docs/clipboard-c2-plan.md, "Text that looks like a secret").

A safety net for copied secrets that no program marked as private, never a boundary: a password such as
``sunflower`` looks like any other word. :func:`secret_shape` names the shape it recognizes, never the text.
Every pattern is bounded, so a long or hostile text costs no more than reading it.
"""

from __future__ import annotations

import math
import re
from collections import Counter

PRIVATE_KEY, TOKEN, WEB_TOKEN = "private key", "access token", "JSON web token"
ASSIGNMENT, URL_LOGIN, CODE, PASSWORD = "password assignment", "address with a password", "sign-in code", "password"
SHAPES = (PRIVATE_KEY, TOKEN, WEB_TOKEN, ASSIGNMENT, URL_LOGIN, CODE, PASSWORD)

_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY[A-Z ]{0,10}-----|PuTTY-User-Key-File-\d")
_WEB_TOKEN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,8000}\.[A-Za-z0-9_-]{8,}")
_TOKEN = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join((
    r"gh[opusr]_[A-Za-z0-9]{20,}", r"github_pat_[A-Za-z0-9_]{20,}", r"glpat-[A-Za-z0-9_-]{16,}",
    r"sk-(?:[A-Za-z0-9]{1,20}-){0,3}[A-Za-z0-9_-]{20,}", r"[sr]k_(?:live|test)_[A-Za-z0-9]{16,}",
    r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Za-z])", r"xox[abeoprs]-[A-Za-z0-9-]{10,}", r"xapp-\d-[A-Za-z0-9-]{10,}",
    r"AIza[0-9A-Za-z_-]{35}", r"ya29\.[0-9A-Za-z_-]{20,}", r"npm_[A-Za-z0-9]{30,}", r"pypi-[A-Za-z0-9_-]{40,}",
    r"hf_[A-Za-z0-9]{30,}", r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}", r"dop_v1_[0-9a-f]{40,}",
    r"tskey-[a-z]{2,12}-[A-Za-z0-9-]{16,}")) + ")")
_URL_LOGIN = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@<>{}$]{1,100}:([^\s/@<>{}$]{4,200})@[A-Za-z0-9\[]", re.IGNORECASE)
_ASSIGNMENT = re.compile(
    r"(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_-]?key|access[_-]?key|account[_-]?key|private[_-]?key|credential)"
    r"[A-Za-z0-9_-]{0,20}[\"']?[ \t]{0,8}(?::=|=>|[:=])[ \t]{0,8}(?:[\"']([^\"'\r\n]{8,200})[\"']|([^\s\"',;(){}\[\]<>$]{8,200}))",
    re.IGNORECASE)
_CODE = re.compile(r"\d{6,8}|\d{3}[ -]\d{3}|\d{4}[ -]\d{4}")
# One word that is something else: an address, a path, a version, a name in code, a file, an id, a date or time.
_NOT_A_PASSWORD = re.compile("|".join((
    r"[a-z][a-z0-9+.-]*://\S*", r"(?:[A-Za-z]:)?[\\/.~]\S*", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", r"v?\d+(?:\.\d+)+\S{0,20}",
    r"[a-z_][a-z0-9_]*", r"[A-Z_][A-Z0-9_]*", r"[a-z0-9]+(?:[-.][a-z0-9]+)+", r"[\d.,:/+-]+[A-Za-z%]{0,3}",
    r"[\w-]+(?:\.[\w-]+)*\.(?:py|js|ts|tsx|jsx|json|ya?ml|toml|md|txt|log|csv|xlsx?|docx?|pdf|png|jpe?g|html?|css|ps1|sh|"
    r"bat|exe|dll|cs|cpp|c|h|rs|go|java|sql|ini|cfg|conf|zip)", r"[\w.]+\([^)]*\);?", r"<[^>]*>")))


def _classes(text: str) -> int:
    return sum((any(c.islower() for c in text), any(c.isupper() for c in text), any(c.isdigit() for c in text),
                any(not c.isalnum() for c in text)))


def _entropy(text: str) -> float:
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def _random_looking(value: str) -> bool:
    """A literal that was made up or generated, rather than a name, a placeholder or an expression."""
    if re.search(r"\*{3}|\.{3}|x{4}|^(?:your|my|example|change|placeholder|none|null|true|false|test)", value, re.IGNORECASE):
        return False
    if re.fullmatch(r"[A-Za-z_][\w]*(?:\.[A-Za-z_]\w*)+", value) or re.search(r"[(){}<>]|\$[A-Za-z_{(]|%[A-Za-z_]+%", value):
        return False  # settings.password, get_secret(), ${TOKEN}
    if re.match(r"[a-z][a-z0-9+.-]*://", value, re.IGNORECASE):
        return False  # an address; one with a password in it is caught above
    return any(c.isdigit() for c in value) and _classes(value) >= 2 and _entropy(value) >= 2.5


def secret_shape(text: str) -> str | None:
    """The kind of secret ``text`` looks like or contains, or None."""
    if _PRIVATE_KEY.search(text):
        return PRIVATE_KEY
    if _WEB_TOKEN.search(text):
        return WEB_TOKEN
    if _TOKEN.search(text):
        return TOKEN
    if any(_random_looking(m[1]) or _classes(m[1]) >= 3 for m in _URL_LOGIN.finditer(text)):
        return URL_LOGIN
    if any(_random_looking(m[1] or m[2]) for m in _ASSIGNMENT.finditer(text)):
        return ASSIGNMENT
    word = text.strip()
    if _CODE.fullmatch(word):
        return CODE
    if 8 <= len(word) <= 64 and not any(c.isspace() for c in word) and any(c.isdigit() for c in word) \
            and _classes(word) >= 3 and not _NOT_A_PASSWORD.fullmatch(word):
        return PASSWORD
    return None
