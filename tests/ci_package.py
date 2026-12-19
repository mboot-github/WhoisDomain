#! /usr/bin/env python3
"""Offline checks of the installed package: dependencies, public names, tld database (no network)."""

import importlib.metadata
import os
import pathlib
import subprocess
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


def checkIanaUpdates() -> None:
    # IANA changes found by the analyzer (2026-12): new servers, retired TLDs
    zz = whoisdomain.ZZ
    check(".bh server", zz["bh"].get("_server"), expected="whois.bhregistry.bh")
    check("xn--mgbcpq6gpa1a (البحرين) server", zz["xn--mgbcpq6gpa1a"].get("_server"), expected="whois.bhregistry.bh")
    check(".jo server", zz["jo"].get("_server"), expected="whois.nic.net.jo")
    check(".jo / البحرين no longer private", [t for t in ("jo", "xn--mgbcpq6gpa1a") if zz[t].get("_privateRegistry")], expected=[])

    for tld in ("helsinki", "juniper", "xihuan"):
        try:
            whoisdomain.query(f"nic.{tld}", pc=whoisdomain.ParameterContext(whoisOnly=True, cmd="false"))
            got = "accepted"
        except whoisdomain.UnknownTldError:
            got = "UnknownTldError"
        except Exception as e:  # still known: passed on to the (fake) whois
            got = type(e).__name__
        check(f".{tld} retired at IANA", got, expected="UnknownTldError")

    # real answer of whois.bhregistry.bh (testdata/register.bh/input, 2026-12-18)
    os.environ["TEST_WHOIS_PYTHON"] = str(pathlib.Path(__file__).resolve().parent.parent / "testdata")
    try:
        w = whoisdomain.query("register.bh", pc=whoisdomain.ParameterContext(whoisOnly=True, force=True))
    finally:
        os.environ.pop("TEST_WHOIS_PYTHON")
    check(".bh name", w.name if w else None, expected="register.bh")
    check(".bh registrar", w.registrar if w else None, expected="Telecommunications Regulatory Authority (TRA)")
    check(".bh expiration", str(w.expiration_date) if w else None, expected="2027-05-28 23:59:59")
    check(".bh name servers", w.name_servers if w else None, expected=["ns02.trs-dns.com", "ns02.trs-dns.net"])


def checkLazyImports() -> None:
    # whodap / httpx2 are imported on the first rdap query, tld only for withPublicSuffix,
    # not by "import whoisdomain" (fresh process)
    code = "import sys, whoisdomain; print(sorted(m for m in ('whodap', 'httpx2', 'tld') if m in sys.modules))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False, timeout=60)  # ruff: ignore[subprocess-without-shell-equals-true]
    check("import whoisdomain does not import whodap / httpx2 / tld", out.stdout.strip() or out.stderr.strip(), expected="[]")

    check("TLD_LIB_PRESENT without importing tld", whoisdomain.TLD_LIB_PRESENT, expected=True)

    # the rdap client does import it: _makeClient with a fake new_client, no network
    import whodap  # ruff: ignore[import-outside-top-level]

    from whoisdomain import whois_rdap  # ruff: ignore[import-outside-top-level]

    orig = whodap.DNSClient.new_client
    whodap.DNSClient.new_client = lambda **_kw: "fake client"  # type: ignore[method-assign]
    try:
        check("rdap client made with whodap on first use", whois_rdap._makeClient(useTruststore=False), expected="fake client")
    finally:
        whodap.DNSClient.new_client = orig  # type: ignore[method-assign]


def main() -> None:
    checkDependencies()
    checkStarImport()
    checkTldDatabase()
    checkCf()
    checkIanaUpdates()
    checkLazyImports()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
