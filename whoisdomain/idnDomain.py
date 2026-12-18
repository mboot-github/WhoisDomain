"""
Clean a user supplied domain name and convert it to its ASCII (punycode) form.

Used for every lookup (rdap and whois) and for the tld table, so one name always has one form:
- invisible bidirectional controls (copied with right-to-left text) are removed
- Unicode NFC normalization, lowercase, surrounding whitespace and the trailing dot are removed
- non-ASCII labels are converted with IDNA2008 + UTS46 (the `idna` package), as registries do;
  Python's builtin "idna" codec is IDNA2003, which drops U+200C (ZWNJ, common in Persian names)
  and so would look up a different domain
"""

import logging
import unicodedata

import idna

from .exceptions import WhoisInvalidDomainError

log = logging.getLogger(__name__)

# Bidirectional formatting characters: never valid in a domain name, often pasted along with RTL text.
# U+200C/U+200D (ZWNJ/ZWJ) are not removed: IDNA2008 allows them in some scripts (e.g. Persian).
BIDI_CONTROLS: frozenset[str] = frozenset(
    [
        "\u061c",  # ARABIC LETTER MARK
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE (BOM)
    ],
)

# label separators that UTS46 maps to "." (ideographic and fullwidth full stops)
_DOTS: dict[int, str] = {0x3002: ".", 0xFF0E: ".", 0xFF61: "."}


def removeBidiControls(s: str) -> str:
    return "".join(c for c in s if c not in BIDI_CONTROLS)


def cleanDomainString(domain: str) -> str:
    # remove invisible controls and normalize; does not convert to punycode
    d = removeBidiControls(domain)
    d = unicodedata.normalize("NFC", d).translate(_DOTS)
    return d.strip().lower().rstrip(".")


def labelToAscii(label: str) -> str:
    # ASCII labels are kept as they are (also non-hostname labels like "_dmarc");
    # non-ASCII labels become an A-label (xn--...) using IDNA2008 with UTS46 mapping
    if label.isascii():
        return label.lower()
    try:
        return idna.encode(label, uts46=True).decode("ascii")
    except UnicodeError as e:  # idna.IDNAError is a UnicodeError
        msg = f"invalid internationalized domain label {label!r}: {e}"
        raise WhoisInvalidDomainError(msg) from e


def domainToAscii(domain: str) -> str:
    # the cleaned ASCII (punycode) form of a domain name;
    # raises WhoisInvalidDomainError when a label cannot be converted under IDNA2008
    d = cleanDomainString(domain)
    if d.isascii():
        return d
    return ".".join(labelToAscii(label) if label else label for label in d.split("."))
