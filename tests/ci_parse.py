#! /usr/bin/env python3
"""Offline checks of whois parsing: privacy filter, date offsets, domain validation, dnssec wording (no network)."""

import datetime as dt
import os
import pathlib
import sys
import tempfile
import time

import whoisdomain
from whoisdomain.handleDateStrings import str_to_date
from whoisdomain.idnDomain import domainToAscii

REPO = pathlib.Path(__file__).resolve().parent.parent
FAILED: list[str] = []


def check(what: str, got: object, *, expected: object) -> None:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'} {what}: got={got!r} expected={expected!r}")
    if not ok:
        FAILED.append(what)


def queryOffline(testDir: pathlib.Path, domain: str) -> whoisdomain.Domain | None:
    # TEST_WHOIS_PYTHON: read <dir>/<domain>/input instead of running the whois cli
    os.environ["TEST_WHOIS_PYTHON"] = str(testDir)
    pc = whoisdomain.ParameterContext(whoisOnly=True, simplistic=False)
    try:
        return whoisdomain.query(domain, pc=pc)
    finally:
        os.environ.pop("TEST_WHOIS_PYTHON")


def checkPrivacyFilter() -> None:
    # google.com answer renamed to hidden-valley.com, with name servers on a "hidden" host and a "None" registrant
    text = (REPO / "testdata" / "google.com" / "input").read_text()
    text = text.replace("google.com", "hidden-valley.com").replace("ns1.hidden-valley.com", "ns1.hidden.net")
    text = text.replace("Registrant Organization: Google LLC", "Registrant Organization: hidden")
    with tempfile.TemporaryDirectory() as d:
        dd = pathlib.Path(d) / "hidden-valley.com"
        dd.mkdir()
        (dd / "input").write_text(text)
        w = queryOffline(pathlib.Path(d), "hidden-valley.com")
    check("privacy filter keeps 'Domain Name: hidden-valley.com'", w.name if w else None, expected="hidden-valley.com")
    check("privacy filter keeps name server ns1.hidden.net", "ns1.hidden.net" in (w.name_servers if w else []), expected=True)
    check("privacy filter drops 'Registrant Organization: hidden'", w.registrant if w else None, expected="")


def utc(*args: int) -> dt.datetime:
    # the library returns naive datetimes in UTC
    return dt.datetime(*args, tzinfo=dt.UTC).replace(tzinfo=None)


def checkDateOffsets() -> None:
    # results are naive UTC and must not depend on the time zone of the host
    cases = [
        ("2025-04-27 02:54:19+03:00", utc(2025, 4, 26, 23, 54, 19)),
        ("2025-04-27T02:54:19Z", utc(2025, 4, 27, 2, 54, 19)),
        ("2025-04-27 02:54:19", utc(2025, 4, 27, 2, 54, 19)),
        ("2019-09-09T15:39:04+0000", utc(2019, 9, 9, 15, 39, 4)),
    ]
    for tz in ("UTC", "America/New_York", "Asia/Tokyo"):
        os.environ["TZ"] = tz
        time.tzset()
        for text, expected in cases:
            check(f"TZ={tz} str_to_date({text!r})", str_to_date(text, tld="com"), expected=expected)
    os.environ.pop("TZ")
    time.tzset()


def checkDomainValidation() -> None:
    bad = ["-hevil.com", "evil-.com", "a..com", "x.com/path", "http://x.com", "a b.com", "", "."]
    for d in bad:
        try:
            whoisdomain.query(d, pc=whoisdomain.ParameterContext(whoisOnly=True, cmd="false"))
            got = "accepted"
        except whoisdomain.WhoisInvalidDomainError:
            got = "rejected"
        except Exception as e:  # passed validation and failed later, e.g. in the (fake) whois call
            got = f"accepted, then {type(e).__name__}"
        check(f"invalid domain {d!r}", got, expected="rejected")

    good = ["google.com", "xn--mgbaam7a8h", "co.uk", "_dmarc.example.com", "a-b.example"]
    for d in good:
        check(f"valid domain {d!r}", domainToAscii(d), expected=d)


def checkEmptyFields() -> None:
    # empty fields (GANDI: "Name Server: ", "Domain Status: ") must not take the next line as their value;
    #   a value on an indented next line (.nl "Registrar:\n   Name") still counts
    text = """Domain Name: empty-fields.net
Registrar:
   Example Registrar Inc.
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status:
Domain Status:
Name Server: NS1.EXAMPLE.NET
Name Server:
Name Server:
DNSSEC: signedDelegation
"""
    with tempfile.TemporaryDirectory() as d:
        dd = pathlib.Path(d) / "empty-fields.net"
        dd.mkdir()
        (dd / "input").write_text(text)
        w = queryOffline(pathlib.Path(d), "empty-fields.net")
    check("empty Name Server fields skipped", w.name_servers if w else None, expected=["ns1.example.net"])
    check(
        "empty Domain Status fields skipped",
        w.statuses if w else None,
        expected=["clientTransferProhibited https://icann.org/epp#clientTransferProhibited"],
    )
    check("value on indented next line", w.registrar if w else None, expected="Example Registrar Inc.")


def checkDnsSecWording() -> None:
    # S36: .sg "DNSSEC: signedDelegation" / "unsigned", .bg "DNSSEC: active" / "inactive" (live wording 2026-12-21);
    #   each case under its own domain name, so the cache of an earlier query is not used
    cases = [
        ("sgnic.sg", "signed-sg.sg", None, True),
        ("sgnic.sg", "unsigned-sg.sg", ("DNSSEC: signedDelegation", "DNSSEC: unsigned"), False),
        ("register.bg", "active-bg.bg", None, True),
        ("register.bg", "inactive-bg.bg", ("DNSSEC: active", "DNSSEC: inactive"), False),
    ]
    with tempfile.TemporaryDirectory() as d:
        for src, name, repl, expected in cases:
            text = (REPO / "testdata" / src / "input").read_text().replace(src, name)
            if repl:
                text = text.replace(*repl)
            dd = pathlib.Path(d) / name
            dd.mkdir()
            (dd / "input").write_text(text)
            w = queryOffline(pathlib.Path(d), name)
            check(f"dnssec {name}", w.dnssec if w else None, expected=expected)


def checkRegistrarIanaId() -> None:
    # S44: "Registrar IANA ID:" / "Sponsoring Registrar IANA ID:"; no number (empty, "not applicable") -> ""
    want = {"google.com": "292", "nic.xn--zfr164b": "9999", "nic.sx": "", "tld.sy": "", "imperial.ac.uk": "", "nic.dz": ""}
    for name, expected in want.items():
        w = queryOffline(REPO / "testdata", name)
        check(f"registrar_iana_id {name}", w.registrar_iana_id if w else None, expected=expected)


def checkFlexiregRedacted() -> None:
    # S45.1: "Personal data, can not be publicly disclosed ..." is not a registrant, unless withRedacted
    w = queryOffline(REPO / "testdata", "google.com.ru")
    check("google.com.ru registrant", (w.registrant, w.registrant_country) if w else None, expected=("", "US"))


def main() -> None:
    checkPrivacyFilter()
    checkDateOffsets()
    checkDomainValidation()
    checkEmptyFields()
    checkDnsSecWording()
    checkRegistrarIanaId()
    checkFlexiregRedacted()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
