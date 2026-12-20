#! /usr/bin/env python3

# should run after a valid database is created with analizeIanaTld.py

import pathlib
import re
import sys
from typing import (
    Any,
)

import dns.exception
import dns.resolver

from ianaDatabase import IanaDatabase
from oneTld import OneTld
from specialUse import getSpecialUse

# the next 2 belong together: use the library from the parent directory
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from whoisdomain.exceptions import WhoisInvalidDomainError
from whoisdomain.idnDomain import domainToAscii
from whoisdomain.tldDb import tld_regexpr


def extract_server_hints(aDict: dict[str, Any]) -> dict[str, list[str]]:
    # key will be the whois server, data will be the list of tld's using this server
    servers: dict[str, list[str]] = {}
    k = "_server"

    for key, value in aDict.items():
        if k in value:
            server = value[k]
            if server not in servers:
                servers[server] = []
            servers[server].append(key)

    return servers


def look_for_missing_in_iana_web(allTld: list[str], tld: str) -> None:
    if "." in tld:  # not a real tld a pseudo tld
        return

    if tld.startswith("_"):  # magic collector tld
        return

    if "_reserved" in tld_regexpr.ZZ[tld]:  # special-use name, not in the root zone: see report_special_use
        return

    try:
        tld2 = domainToAscii(tld)  # same conversion as the library uses for lookups
    except WhoisInvalidDomainError as e:
        print(f"{tld} {e} ", file=sys.stderr)
        tld2 = tld

    if tld not in allTld and tld2 not in allTld:
        print(f"# currently defined in ZZ but missing in iana: {tld}, {tld2}")


# local resolvers can be wrong (a VM bridge gave NXDOMAIN for whois.nic.mw, and whois.sx answers on some public
# resolvers only): a name resolves when the system resolver or one of these answers
PUBLIC_RESOLVERS = ("1.1.1.1", "9.9.9.9")


def makeResolvers() -> list[dns.resolver.Resolver]:
    resolvers = [dns.resolver.Resolver()]
    for ns in PUBLIC_RESOLVERS:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers = [ns]
        resolvers.append(r)
    for r in resolvers:
        r.lifetime = 5
    return resolvers


def _resolves(resolvers: list[dns.resolver.Resolver], host: str) -> bool:
    for resolver in resolvers:
        for rtype in ("A", "AAAA"):
            try:
                resolver.resolve(host, rtype)
            except dns.exception.DNSException:
                continue
            return True
    return False


def report_stale_servers(iad: IanaDatabase) -> None:
    # entries that processRow passes over because the tld is already in ZZ:
    # - _privateRegistry while IANA names a whois server that resolves
    # - a ZZ _server that no longer resolves (then suggest the IANA server)
    _, cur = iad.getAllDataTld()
    ianaWhois = {OneTld._fromDb(row[0]): OneTld._fromDb(row[5]) for row in cur}

    resolvers = makeResolvers()
    seen: set[str] = set()
    for tld, value in tld_regexpr.ZZ.items():
        if tld.startswith("_") or "." in tld:
            continue
        try:
            link = domainToAscii(tld)
        except WhoisInvalidDomainError:
            continue
        if link in seen:
            continue
        seen.add(link)

        whois = ianaWhois.get(link, "")
        if value.get("_privateRegistry") and whois and _resolves(resolvers, whois):
            # a dead iana server (NXDOMAIN) is not reported; one that resolves may be back (or may refuse)
            print(f"# _privateRegistry but iana has a whois server that resolves: {tld} {whois}")

        server = value.get("_server")
        if server and not _resolves(resolvers, server):
            print(f"# ZZ server does not resolve: {tld} {server}; iana: {whois or '-'}")


def _rfcNumbers(text: str) -> set[str]:
    return set(re.findall(r"RFC (\d+)", text))


def report_special_use() -> None:
    # ZZ "_reserved" entries against the IANA special-use registry. Left out on purpose:
    # example.com / .net / .org (real whois data) and names of more than 2 labels
    # (reverse zones; ZZ keys have at most 2)
    special = getSpecialUse()
    reserved = {k: str(v["_reserved"]) for k, v in tld_regexpr.ZZ.items() if "_reserved" in v}
    skip = {"example.com", "example.net", "example.org"}

    for name, rfc in sorted(special.items()):
        if name in skip or name.count(".") > 1:
            continue
        if name not in reserved:
            print(f'ZZ["{name}"] = {{"_reserved": "{rfc}"}}  # iana special-use name missing in ZZ')
        elif _rfcNumbers(reserved[name]) != _rfcNumbers(rfc):
            print(f"# special-use {name}: ZZ {reserved[name]!r}, iana {rfc!r}")

    for name in sorted(set(reserved) - set(special)):
        print(f"# _reserved in ZZ but not in the iana special-use registry: {name}")


def xMain() -> None:
    verbose = True
    dbFileName = "IanaDb.sqlite"
    allTld: list[str] = []

    server_hints = extract_server_hints(tld_regexpr.ZZ)

    iad = IanaDatabase(verbose=verbose)
    iad.connectDb(dbFileName)
    _, cur = iad.getAllDataTld()

    for row in cur:
        ot = OneTld(tld_regexpr.ZZ, verbose=verbose)
        ot.processRow(row, allTld, server_hints)

    allTld = sorted(allTld)
    for tld in tld_regexpr.ZZ:
        look_for_missing_in_iana_web(allTld, tld)

    report_stale_servers(iad)
    report_special_use()


if __name__ == "__main__":
    xMain()
