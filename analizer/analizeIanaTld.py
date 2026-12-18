#! /usr/bin/env python3

# Analyze all tld's currently in the iana root db

import io
import re

from dns.resolver import (
    LRUCache,
    Resolver,
)

from ianaCrawler import IanaCrawler
from ianaDatabase import IanaDatabase
from pslGrabber import PslGrabber


def prepDb(
    dbFileName: str,
    verbose: bool = False,
) -> IanaDatabase:
    iad: IanaDatabase = IanaDatabase(verbose=verbose)
    iad.connectDb(dbFileName)
    iad.createTableTld()
    iad.createTablePsl()
    return iad


def prepResolver() -> Resolver:
    resolver: Resolver = Resolver()
    resolver.cache = LRUCache()
    return resolver


def updateAllIanaTldData(
    resolver: Resolver,
    verbose: bool = False,
) -> IanaCrawler:
    iac = IanaCrawler(verbose=verbose, resolver=resolver)
    iac.fromIanaGetAllCurrenlyDefinedTld()
    iac.addInfoToAllTld()
    return iac


def doOnePslEntry(
    iad: IanaDatabase,
    z: str,
    section: str,
    pg: PslGrabber,
    verbose: bool = False,
) -> None:
    z = z.split(maxsplit=1)[0]
    tld = z.split(".")[-1]
    n = len(z.split("."))  # number of labels: com = 1, co.uk = 2

    sql, data = iad.makeInsOrUpdSqlPsl(
        pg.ColumnsPsl(),
        [
            tld,
            z,
            n,
            section,
            None,
        ],
    )
    iad.doSql(sql, data)


def getAllPslDataAndProcess(
    iad: IanaDatabase,
    verbose: bool = False,
) -> None:
    pg: PslGrabber = PslGrabber()
    response = pg.getData(pg.getUrl())
    text = response.text
    buf = io.StringIO(text)

    section = ""
    while True:
        line = buf.readline()
        if not line:
            return

        z = line.strip()
        if len(z) == 0:
            continue

        if "// ===END " in z:
            section = ""

        if "// ===BEGIN ICANN" in z:
            section = "ICANN"
            continue

        if "// ===BEGIN PRIVATE" in z:
            section = "PRIVATE"
            continue

        if section == "PRIVATE":
            continue

        if re.match(r"^\s*//", z):
            # comment line
            continue

        doOnePslEntry(
            iad,
            z,
            section,
            pg,
            verbose,
        )


def xMain() -> None:
    verbose: bool = True
    dbFileName: str = "IanaDb.sqlite"

    resolver: Resolver = prepResolver()
    print(resolver)
    iac = updateAllIanaTldData(resolver, verbose)

    iad = prepDb(dbFileName, verbose)

    # process deleted tld's (not currently active)
    for tld in iac.getDeleted():
        sql, data = iad.makeDelSqlTld(tld)
        iad.doSql(sql, data)

        sql, data = iad.makeDelSqlPsl(tld)
        iad.doSql(sql, data)

    # process all known tld's
    results = iac.getResults()
    for item in results["data"]:
        sql, data = iad.makeInsOrUpdSqlTld(
            results["header"],
            item,
        )
        iad.doSql(sql, data)

    getAllPslDataAndProcess(
        iad,
        verbose,
    )


xMain()
