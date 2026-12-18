#! /usr/bin/env python3
"""Offline checks of the installed package: dependencies, public names, tld database (no network)."""

import importlib.metadata
import os
import pathlib
import sys
import tempfile

import whoisdomain

FAILED: list[str] = []


def check(what: str, got: object, *, expected: object) -> None:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'} {what}: got={got!r} expected={expected!r}")
    if not ok:
        FAILED.append(what)


def checkDependencies() -> None:
    # the code uses httpx2, which whodap pulls in from 0.2.0 on (0.1.x uses httpx)
    major, minor = (int(x) for x in importlib.metadata.version("whodap").split(".")[:2])
    check("installed whodap >= 0.2.0", (major, minor) >= (0, 2), expected=True)


def checkStarImport() -> None:
    ns: dict[str, object] = {}
    try:
        exec("from whoisdomain import *", ns)  # ruff: ignore[exec]
        got = "ok"
    except Exception as e:
        got = f"{type(e).__name__}: {e}"
    check("from whoisdomain import *", got, expected="ok")
    check("every name in __all__ exists", [n for n in whoisdomain.__all__ if not hasattr(whoisdomain, n)], expected=[])


def checkTldDatabase() -> None:
    zz = whoisdomain.ZZ
    bad = [k for k, v in zz.items() if "_server" in v and v["_server"] != str(v["_server"]).strip()]
    check("no whois server with surrounding whitespace", bad, expected=[])
    bad = [k for k, v in zz.items() if "domain_name" in v and v["domain_name"] is None]
    check("no tld with domain_name None", bad, expected=[])


def checkCf() -> None:
    # Freenom-style .cf answer (whois.dot.cf refuses connections at the time of writing)
    text = """
   Domain name:
      EXAMPLE.CF

   Domain Nameservers:
      NS01.EXAMPLE.NET
      NS02.EXAMPLE.NET

   Record maintained by: Dot CF Domain Registry

   Domain registered:  01/01/2020
   Record will expire: 01/01/2030
"""
    with tempfile.TemporaryDirectory() as d:
        dd = pathlib.Path(d) / "example.cf"
        dd.mkdir()
        (dd / "input").write_text(text)
        os.environ["TEST_WHOIS_PYTHON"] = d
        try:
            w = whoisdomain.query("example.cf", pc=whoisdomain.ParameterContext(whoisOnly=True, simplistic=False))
        finally:
            os.environ.pop("TEST_WHOIS_PYTHON")
    check(".cf domain name", w.name if w else None, expected="example.cf")
    check(".cf name servers", w.name_servers if w else None, expected=["ns01.example.net", "ns02.example.net"])


def main() -> None:
    checkDependencies()
    checkStarImport()
    checkTldDatabase()
    checkCf()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
