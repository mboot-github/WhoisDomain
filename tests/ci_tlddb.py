#! /usr/bin/env python3
"""Offline checks of tld database entries: IANA special-use names (S23), rdap-only and dead-whois tlds (S24), donuts (S29) (no network)."""

import json
import os
import pathlib
import sys

import whodap

import whoisdomain
from whoisdomain import doWhoisCommand
from whoisdomain.data_response import DataResponse

TESTDATA = pathlib.Path(__file__).resolve().parent.parent / "testdata"
FAILED: list[str] = []
NO_WHOIS = "/nonexistent/whois"  # a whois lookup would fail with "whois command not found"


def check(what: str, got: object, *, expected: object) -> None:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'} {what}: got={got!r} expected={expected!r}")
    if not ok:
        FAILED.append(what)


class NoRdap:
    # replaces WhoisRdap.do_one_domain: counts calls, answers like a real rdap failure or success
    def __init__(self, answer: DataResponse | None = None) -> None:
        self.calls: list[str] = []
        self.answer = answer or DataResponse(status=False, message="no rdap (test)")

    def __call__(self, domain: str) -> DataResponse:  # an instance on the class: not bound, no self of WhoisRdap
        self.calls.append(domain)
        return self.answer


def withRdap(fake: NoRdap) -> object:
    orig = whoisdomain.WhoisRdap.do_one_domain
    whoisdomain.WhoisRdap.do_one_domain = fake  # type: ignore[method-assign,assignment]
    return orig


def errorName(domain: str, **kwargs: object) -> str:
    doWhoisCommand.CACHE_STUB = None
    try:
        whoisdomain.query(domain, pc=whoisdomain.ParameterContext(cmd=NO_WHOIS, force=True, **kwargs))
    except whoisdomain.WhoisExceptionError as e:
        return type(e).__name__
    return "no error"


# S23 --------------------------------------------------------------------------------------------------
def checkReserved() -> None:
    reserved = {k: v["_reserved"] for k, v in whoisdomain.ZZ.items() if "_reserved" in v}
    check(
        "special-use names in ZZ",
        sorted(reserved),
        expected=sorted(
            [
                "alt",
                "example",
                "invalid",
                "local",
                "localhost",
                "onion",
                "test",
                "6tisch.arpa",
                "eap.arpa",
                "eap-noob.arpa",
                "home.arpa",
                "ipv4only.arpa",
                "resolver.arpa",
                "service.arpa",
            ]
        ),
    )
    check("every entry names an RFC", [k for k, v in reserved.items() if not str(v).startswith("RFC ")], expected=[])

    fake = NoRdap()
    orig = withRdap(fake)
    try:
        got = {d: errorName(d) for d in ("foo.test", "x.local", "a.b.home.arpa", "site.onion", "x.alt", "printer.service.arpa")}
        check("special-use names raise WhoisReservedDomainError", set(got.values()), expected={"WhoisReservedDomainError"})
        check("no rdap lookup for special-use names", fake.calls, expected=[])
        try:
            whoisdomain.query("foo.test", pc=whoisdomain.ParameterContext(cmd=NO_WHOIS))
        except whoisdomain.WhoisReservedDomainError as e:
            check("message names domain and RFC", str(e), expected="foo.test: special-use domain name (RFC 6761), no whois or rdap data")
        w = whoisdomain.query("foo.local", pc=whoisdomain.ParameterContext(cmd=NO_WHOIS, simplistic=True))
        check(
            "simplistic: message in _exception",
            w.__dict__.get("_exception") if w else None,
            expected="foo.local: special-use domain name (RFC 6762), no whois or rdap data",
        )
        check("other .arpa names keep the arpa whois entry", errorName("1.in-addr.arpa", whoisOnly=True), expected="WhoisCommandFailedError")
    finally:
        whoisdomain.WhoisRdap.do_one_domain = orig  # type: ignore[method-assign]

    check(
        "WhoisReservedDomainError exported, derives from WhoisExceptionError",
        issubclass(whoisdomain.WhoisReservedDomainError, whoisdomain.WhoisExceptionError),
        expected=True,
    )

    # example.com / .net / .org are special-use too, but have real whois data: not reserved
    os.environ["TEST_WHOIS_PYTHON"] = str(TESTDATA)
    try:
        for d in ("example.com", "example.net", "example.org"):
            doWhoisCommand.CACHE_STUB = None
            w = whoisdomain.query(d, pc=whoisdomain.ParameterContext(whoisOnly=True, force=True))
            check(f"{d} still looked up", w.name if w else None, expected=d)
    finally:
        os.environ.pop("TEST_WHOIS_PYTHON")


# S24 --------------------------------------------------------------------------------------------------
def checkRdapOnly() -> None:
    # tlds whose whois server is gone and IANA lists none: rdap answers, whoisOnly gives WhoisPrivateRegistryError
    for tld in ("google", "global", "zip", "pro", "xn--5tzm5g"):
        check(f".{tld} rdap only", whoisdomain.ZZ[tld], expected={"_privateRegistry": True})

    rdapJson = {"objectClassName": "domain", "ldhName": "nic.google", "rdapConformance": ["rdap_level_0"], "events": [], "entities": []}
    data = whodap.DomainResponse.from_json(json.dumps(rdapJson)).to_whois_dict()
    fake = NoRdap(DataResponse(status=True, data=dict(data)))
    orig = withRdap(fake)
    try:
        doWhoisCommand.CACHE_STUB = None
        w = whoisdomain.query("nic.google", pc=whoisdomain.ParameterContext(cmd=NO_WHOIS, force=True))
        check("default query: rdap answer for an rdap-only tld", (w.name if w else None, fake.calls), expected=("nic.google", ["nic.google"]))
    finally:
        whoisdomain.WhoisRdap.do_one_domain = orig  # type: ignore[method-assign]
    check("whoisOnly: WhoisPrivateRegistryError, no whois command run", errorName("nic.google", whoisOnly=True), expected="WhoisPrivateRegistryError")

    # S22-like fixes of the same rerun: servers that moved (old names gone from DNS)
    servers = {t: whoisdomain.ZZ[t]["_server"] for t in ("gi", "sc", "win")}
    check("gi / sc / win servers as in IANA", servers, expected={"gi": "whois.identitydigital.services", "sc": "whois.nic.sc", "win": "whois.nic.win"})


# S24.3 ------------------------------------------------------------------------------------------------
def checkDeadWhois() -> None:
    # whois server dead also at IANA (NXDOMAIN on public resolvers too, refused, or "no whois server")
    dead = ("aco", "gdn", "gea", "gop", "iq", "xn--mgbtx2b", "عراق", "fj", "gq")
    check("dead whois tlds are private registries", [t for t in dead if whoisdomain.ZZ[t] != {"_privateRegistry": True}], expected=[])
    check("whoisOnly on a dead whois tld: WhoisPrivateRegistryError", errorName("cmc.iq", whoisOnly=True), expected="WhoisPrivateRegistryError")
    # NXDOMAIN on the local resolver only: kept (whois.nic.mw, whois.sx answer)
    kept = {t: whoisdomain.ZZ[t].get("_server") for t in ("mw", "sx")}
    check("mw / sx keep their whois server", kept, expected={"mw": "whois.nic.mw", "sx": "whois.sx"})


def checkMovedServers() -> None:
    # S28: ZZ servers that no longer serve the tld ("tld not supported", "does not exist", timeout); IANA's answers (live 2026-12-20)
    moved = {
        "whois.nic.{}": "bar blog fun host online press rest site space store tech uno website audio blackfriday christmas"
        " diet flowers guitars help hosting photo tattoo creditunion gives nokia",
        "whois.registry.click": "feedback forum country diy food hiv lifestyle living property sexy trust vana",
    }
    want = {t: srv.format(t) for srv, tlds in moved.items() for t in tlds.split()}
    want |= {"gift": "whois.registry.gift", "bf": "whois.registre.bf", "gf": "whois.nic.gf", "mq": "whois.nic.mq"}
    tldRe = whoisdomain.get_TLD_RE()
    got = {t: tldRe[t].get("_server") for t in want}
    check(f"{len(want)} moved servers as in IANA", {t: s for t, s in got.items() if s != want[t]}, expected={})
    check("gf / mq parse like fr (AFNIC)", [t for t in ("gf", "mq") if whoisdomain.ZZ[t].get("extend") != "fr"], expected=[])


# S29 --------------------------------------------------------------------------------------------------
def checkDonutsRdapOnly() -> None:
    # whois.donuts.co answers "TLD is not supported" for all its tlds (live 2026-12-20): private, rdap only
    src = (pathlib.Path(whoisdomain.__file__).parent / "tldDb" / "tld_regexpr.py").read_text()
    donuts = [line.split('"')[1] for line in src.splitlines() if line.endswith('# donuts: whois "TLD is not supported", rdap only (iana), 2026-12')]
    check("236 donuts tlds marked", len(donuts), expected=236)
    check("donuts tlds are private registries", [t for t in donuts if whoisdomain.ZZ[t] != {"_privateRegistry": True}], expected=[])
    tldRe = whoisdomain.get_TLD_RE()
    check("no tld uses whois.donuts.co", sorted(t for t, v in tldRe.items() if v.get("_server") == "whois.donuts.co"), expected=[])
    check("whoisOnly on a donuts tld: WhoisPrivateRegistryError", errorName("nic.academy", whoisOnly=True), expected="WhoisPrivateRegistryError")
    kept = {t: tldRe[t].get("_server") for t in ("charity", "foundation", "gives")}
    check("charity / foundation / gives keep whois.nic.<tld>", kept, expected={t: f"whois.nic.{t}" for t in kept})

    rdapJson = {"objectClassName": "domain", "ldhName": "nic.academy", "rdapConformance": ["rdap_level_0"], "events": [], "entities": []}
    data = whodap.DomainResponse.from_json(json.dumps(rdapJson)).to_whois_dict()
    fake = NoRdap(DataResponse(status=True, data=dict(data)))
    orig = withRdap(fake)
    try:
        doWhoisCommand.CACHE_STUB = None
        w = whoisdomain.query("nic.academy", pc=whoisdomain.ParameterContext(cmd=NO_WHOIS, force=True))
        check("default query on a donuts tld: rdap answer", (w.name if w else None, fake.calls), expected=("nic.academy", ["nic.academy"]))
    finally:
        whoisdomain.WhoisRdap.do_one_domain = orig  # type: ignore[method-assign]


def main() -> None:
    checkReserved()
    checkRdapOnly()
    checkDeadWhois()
    checkMovedServers()
    checkDonutsRdapOnly()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
