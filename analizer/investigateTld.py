#! /usr/bin/env python3

# should run after a valid database is created with analizeIanaTld.py

import pathlib
import sys
from typing import (
    Any,
)

from ianaDatabase import IanaDatabase
from oneTld import OneTld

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

    try:
        tld2 = domainToAscii(tld)  # same conversion as the library uses for lookups
    except WhoisInvalidDomainError as e:
        print(f"{tld} {e} ", file=sys.stderr)
        tld2 = tld

    if tld not in allTld and tld2 not in allTld:
        print(f"# currently defined in ZZ but missing in iana: {tld}, {tld2}")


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


xMain()
