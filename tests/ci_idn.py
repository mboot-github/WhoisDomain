#! /usr/bin/env python3
"""Offline checks for internationalized and right-to-left domain names (no network)."""

import os
import sys
import tempfile

import idna

import whoisdomain
from whoisdomain.helpers import filterTldToSupportedPattern
from whoisdomain.idnDomain import cleanDomainString, domainToAscii

RLM, LRM, ZWNJ = "\u200f", "\u200e", "\u200c"

# all right-to-left TLDs in the IANA root zone (Arabic and Hebrew script), as of 2026-12
RTL_TLDS = [
    "xn--4dbrk0ce", "xn--4gbrim", "xn--9dbq2a", "xn--fhbei", "xn--lgbbat1ad8j", "xn--mgb9awbf",
    "xn--mgba3a3ejt", "xn--mgba3a4f16a", "xn--mgba7c0bbn0a", "xn--mgbaam7a8h", "xn--mgbab2bd",
    "xn--mgbah1a3hjkrd", "xn--mgbai9azgqp6j", "xn--mgbayh7gpa", "xn--mgbbh1a", "xn--mgbbh1a71e",
    "xn--mgbc0a9azcg", "xn--mgbca7dzdo", "xn--mgbcpq6gpa1a", "xn--mgberp4a5d4ar", "xn--mgbgu82a",
    "xn--mgbi4ecexp", "xn--mgbpl2fh", "xn--mgbt3dhd", "xn--mgbtx2b", "xn--mgbx4cd0ab", "xn--ngbc5azd",
    "xn--ngbe9e0a", "xn--ngbrx", "xn--ogbpf8fl", "xn--pgbs0dh", "xn--wgbh1c", "xn--wgbl6a", "xn--ygbi2ammx",
]  # fmt: skip

FAILED = 0


def check(label: str, got: object, expected: object) -> None:
    global FAILED
    ok = got == expected
    FAILED += not ok
    if not ok or "-v" in sys.argv:
        print(f"{'ok  ' if ok else 'FAIL'} {label}: got={got!r} expected={expected!r}")


def detect(domain: str) -> str | None:
    return filterTldToSupportedPattern(domainToAscii(domain).split("."))


def domainSentToWhois(domain: str) -> str:
    # TEST_WHOIS_PYTHON makes the cli step read <dir>/<domain>/input; with an empty dir the error names the domain
    with tempfile.TemporaryDirectory() as td:
        os.environ["TEST_WHOIS_PYTHON"] = td
        try:
            whoisdomain.query(domain, whoisOnly=True)
        except whoisdomain.WhoisCommandFailedError as e:
            return str(e).split(f"{td}/", 1)[1].removesuffix("/input")
        finally:
            del os.environ["TEST_WHOIS_PYTHON"]
    return "(no whois call)"


def main() -> int:
    # cleaning and conversion
    check("rlm/lrm removed", cleanDomainString(f"{RLM}Nic.مصر{LRM}."), "nic.مصر")
    check("fullwidth and ideographic dots", cleanDomainString("example\uff0ecom"), "example.com")
    check("ascii unchanged", domainToAscii("WWW.Example.COM."), "www.example.com")
    check("underscore label kept", domainToAscii("_dmarc.example.com"), "_dmarc.example.com")
    check("arabic", domainToAscii("مثال.مصر"), "xn--mgbh0fb.xn--wgbh1c")
    check("hebrew", domainToAscii("דוגמה.ישראל"), "xn--6dbbec0c.xn--4dbrk0ce")
    check("persian zwnj kept (IDNA2008)", domainToAscii(f"می{ZWNJ}خواهم.ایران"), "xn--mgbn2ecje63gr19l.xn--mgba3a4f16a")
    check("arabic with digit", domainToAscii("مثال1.مصر"), "xn--1-ymcl5hc.xn--wgbh1c")
    check("mark inside label", domainToAscii(f"مثال{RLM}.ایران"), "xn--mgbh0fb.xn--mgba3a4f16a")
    try:
        domainToAscii("\u2603.com")
        check("invalid label raises", "no exception", "WhoisInvalidDomainError")
    except whoisdomain.WhoisInvalidDomainError:
        check("invalid label raises", "WhoisInvalidDomainError", "WhoisInvalidDomainError")

    # tld detection for every rtl tld in every written form
    for tld in RTL_TLDS:
        uni = idna.decode(tld)
        for form in (f"nic.{tld}", f"nic.{uni}", f"{RLM}nic.{uni}{LRM}", f"NIC.{uni}.", f"nic{RLM}.{LRM}{uni}"):
            check(f"detect {form!r}", detect(form), tld)

    # what reaches the whois cli: always punycode
    check("whois gets punycode", domainSentToWhois(f"{RLM}مثال.ایران{LRM}"), "xn--mgbh0fb.xn--mgba3a4f16a")
    check("whois gets punycode (zwnj)", domainSentToWhois(f"می{ZWNJ}خواهم.ایران"), "xn--mgbn2ecje63gr19l.xn--mgba3a4f16a")
    check("whois ascii unchanged", domainSentToWhois("Example.COM."), "example.com")

    # simplistic: invalid domain gives a Domain with the exception text instead of raising
    d = whoisdomain.query("\u2603.com", simplistic=True, whoisOnly=True)
    check("simplistic invalid domain", bool(d and getattr(d, "_exception", "")), expected=True)

    total = 10 + 5 * len(RTL_TLDS) + 4
    print(f"{total - FAILED}/{total} ok")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
