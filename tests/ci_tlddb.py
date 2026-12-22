#! /usr/bin/env python3
"""
Offline checks of tld database entries (no network).

IANA special-use names (S23), rdap-only, dead-whois tlds (S24, S29, S30), punycode keys only (S31), 香港 test domain (S33).
"""

import json
import os
import pathlib
import sys

import whodap

import whoisdomain
from whoisdomain import doWhoisCommand
from whoisdomain.data_response import DataResponse
from whoisdomain.idnDomain import domainToAscii
from whoisdomain.tldInfo import TldInfo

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
    dead = ("aco", "gdn", "gea", "gop", "iq", "xn--mgbtx2b", "fj", "gq")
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


def words(*lines: str) -> list[str]:
    return " ".join(lines).split()


# S30 --------------------------------------------------------------------------------------------------
def checkRdapOnlyRest() -> None:
    # rdap-only tlds (no whois at IANA) whose ZZ whois server failed live (2026-12-20): private, rdap only
    notSupported = words(  # TLD is not supported
        "apple broker forex juegos markets trading xn--czrs0t xn--fjq720a xn--unup4y xn--vhquv zara",
    )
    gmo = words(  # whois.gmoregistry.net: port 43 timeout / refused
        "bridgestone brother canon datsun dnp epson firestone fujitsu ggee gmo goldpoint hisamitsu hitachi",
        "honda hyundai infiniti jcb kddi kia komatsu kyoto lexus lotte mitsubishi nagoya nec nhk nico nissan",
        "okinawa otsuka panasonic playstation ricoh ryukyu sharp softbank sony suzuki tokyo toray toshiba",
        "toyota yodobashi yokohama",
    )
    nicBr = words(  # whois.gtlds.nic.br: port 43 timeout
        "bom final globo rio uol",
    )
    nicTld = words(  # whois.nic.<tld> (213.248.243.x): port 43 timeout
        "abbvie amazon audible author aws bbva book bot broadway buy call career deal fairwinds fast fire",
        "free gucci hot imdb jobs joy kindle like locus med moi mtn now nowruz omega pars pay pin pioneer",
        "prime read realestate realtor room safe save secure shell shia silk sky smile spot swatch talk tci",
        "tunes tushu virgin wanggou wed wow xn--cckwcxetd xn--jlq480n2rg xn--mgbt3dhd yamaxun you zappos",
    )
    private = [*notSupported, *gmo, *nicBr, *nicTld, "desi", "versicherung"]  # desi: EBERO, versicherung: empty answer
    check("127 rdap-only tlds", len(set(private)), expected=127)
    tldRe = whoisdomain.get_TLD_RE()
    check("all private", [t for t in private if not tldRe[t].get("_privateRegistry")], expected=[])
    check("whoisOnly on nic.amazon: WhoisPrivateRegistryError", errorName("nic.amazon", whoisOnly=True), expected="WhoisPrivateRegistryError")
    # answer live with a record: kept
    kept = {t: tldRe[t].get("_server") for t in ("cd", "et", "sl", "za", "uk", "kred", "health")}
    want = {"cd": "whois.nic.cd", "et": "whois.ethiotelecom.et", "sl": "whois.nic.sl", "za": "whois.nic.za", "uk": "whois.nic.uk"}
    check("whois that answers is kept", kept, expected=want | {"kred": "whois.centralnic.com", "health": "whois.nic.health"})


def checkUnicodeAliasKeys() -> None:
    # S31: ZZ has punycode keys only; a unicode key never overrides the punycode entry, except on purpose
    check("ZZ keys all ascii", [k for k in whoisdomain.ZZ if not k.isascii()], expected=[])
    tldRe = whoisdomain.get_TLD_RE()
    got = {t: tldRe[t].get("_server") for t in ("xn--80asehdb", "xn--efvy88h", "xn--ses554g", "xn--8y0a063a", "xn--kprw13d")}
    want = {
        "xn--80asehdb": "whois.nic.xn--80asehdb",  # онлайн
        "xn--efvy88h": "whois.gtld.zdns.cn",  # 新闻
        "xn--ses554g": "whois.gtld.knet.cn",  # 网址: IANA server port 43 timeout
        "xn--8y0a063a": "whois.nic.xn--8y0a063a",  # 联通
        "xn--kprw13d": "whois.twnic.net.tw",  # 台湾
    }
    check("idn tld servers", got, expected=want)
    ext = {t: tldRe[t].get("_test") for t in ("xn--80asehdb", "xn--efvy88h", "xn--8y0a063a")}
    check("idn tld _test from punycode entry", ext, expected={t: f"nic.{t}" for t in ext})

    # key order: a unicode key before or after its punycode key, the punycode entry wins
    uni = "\u00e4zz"
    puny = domainToAscii(uni)
    pair = [(uni, {"_server": "uni"}), (puny, {"_server": "puny"})]
    for order in ("unicode first", "punycode first"):
        info = TldInfo(dict(pair if order == "unicode first" else pair[::-1]))
        info.init()
        check(f"punycode entry wins ({order})", info.tldRegexDb[puny]["_server"], expected="puny")
        info.mergeExternalDictWithRegex({uni: {"_server": "user"}})
        check(f"user unicode key overrides ({order})", info.tldRegexDb[puny]["_server"], expected="user")


def checkHkIdnTest() -> None:
    # S33: 香港 has its own test domain (hk + 香港 both on hkirc.hk ran into the hkirc rate limit), with testdata
    tldRe = whoisdomain.get_TLD_RE()
    hkTest = "xn--blq35eru2b4ynehd87sxlz.xn--j6w193g"  # 香港互聯網註冊.香港
    check("香港 _test", (tldRe["xn--j6w193g"].get("_test"), tldRe["hk"].get("_test")), expected=(hkTest, "hkirc.hk"))
    check("香港 testdata", (TESTDATA / hkTest / "input").is_file() and (TESTDATA / hkTest / "output").is_file(), expected=True)


def checkTestDomains() -> None:
    # S43: _test domains that exist in the tld itself; com.ru / spb.ru at their own registry; gov.uk has no whois
    tldRe = whoisdomain.get_TLD_RE()
    want = {
        "vg": ("whois.nic.vg", "google.vg"),
        "tw": ("whois.twnic.net.tw", "google.tw"),
        "com.ru": ("whois.flexireg.net", "google.com.ru"),
        "spb.ru": ("whois.flexireg.net", "iac.spb.ru"),
        "sa": ("whois.nic.net.sa", "google.sa"),
        "xn--mgberp4a5d4ar": ("whois.nic.net.sa", "xn--rgbn6c.xn--mgberp4a5d4ar"),  # السعودية
        "xn--90ae": ("whois.imena.bg", "xn--80ajiqg.xn--90ae"),  # IDN of bg
        "xn--ygbi2ammx": ("whois.pnina.ps", "xn--rgba6eo.xn--ygbi2ammx"),  # فلسطين
    }
    flexireg = {"com.ru", "spb.ru", "msk.ru", "nov.ru", "msk.su", "ru.net"}  # S45.2
    check("Flexireg zones", {t for t, v in tldRe.items() if v.get("_server") == "whois.flexireg.net"}, expected=flexireg)
    own = [t for t in ("th", "xn--y9a3aq", "xn--ogbpf8fl", "xn--mgba3a4f16a", "xn--h2brj9c", "xn--2scrj9c") if not tldRe[t]["_test"].endswith("." + t)]
    check("S45 own _test domains", own, expected=[])
    check("S43 servers and _test", {t: (tldRe[t].get("_server"), tldRe[t].get("_test")) for t in want}, expected=want)
    extends = {t: whoisdomain.ZZ[t].get("extend") for t in ("xn--90ae", "xn--lgbbat1ad8j", "xn--mgberp4a5d4ar")}
    check("bg / dz / sa IDN use the rules of the country tld", extends, expected={"xn--90ae": "bg", "xn--lgbbat1ad8j": "dz", "xn--mgberp4a5d4ar": "sa"})
    check("whoisOnly on gov.uk: WhoisPrivateRegistryError", errorName("service.gov.uk", whoisOnly=True), expected="WhoisPrivateRegistryError")


def main() -> None:
    checkReserved()
    checkRdapOnly()
    checkDeadWhois()
    checkMovedServers()
    checkDonutsRdapOnly()
    checkRdapOnlyRest()
    checkUnicodeAliasKeys()
    checkHkIdnTest()
    checkTestDomains()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
