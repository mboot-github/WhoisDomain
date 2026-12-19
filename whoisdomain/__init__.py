# pylint: disable=duplicate-code
"""
Module providing all public accessible functions and data for the whoisdomain package.

## optional modules supported:

- if the tld library is installed you can use the `withPublicSuffix:bool` option

All public data is vizible via the __all__ List
"""

import dataclasses
import importlib.util
import logging
import os
import sys
from functools import wraps
from typing import Any

from .cache.dbmCache import DBMCache
from .cache.dummyCache import DummyCache
from .cache.simpleCacheBase import SimpleCacheBase
from .cache.simpleCacheWithFile import SimpleCacheWithFile
from .context.dataContext import DataContext
from .context.parameterContext import ParameterContext
from .domain import Domain
from .doWhoisCommand import setMyCache
from .exceptions import (
    FailedParsingWhoisOutputError,
    UnknownDateFormatError,
    UnknownTldError,
    WhoisCommandFailedError,
    WhoisCommandTimeoutError,
    WhoisExceptionError,
    WhoisInvalidDomainError,
    WhoisPrivateRegistryError,
    WhoisQuotaExceededError,
    WhoisReservedDomainError,
)
from .helpers import (
    cleanupWhoisResponse,
    filterTldToSupportedPattern,
    get_TLD_RE,
    getTestHint,
    getVersion,
    mergeExternalDictWithRegex,
    validTlds,
)
from .idnDomain import domainToAscii
from .lastWhois import (
    get_last_raw_whois_data,
    initLastWhois,
)
from .processWhoisDomainRequest import ProcessWhoisDomainRequest
from .procFunc import ProcFunc
from .strings.ignoreStrings import IgnoreStrings, IgnoreStringsAdd
from .strings.noneStrings import NoneStrings, NoneStringsAdd
from .strings.quotaStrings import QuotaStrings, QuotaStringsAdd
from .tldDb.tld_regexpr import ZZ
from .tldInfo import TldInfo
from .version import VERSION
from .whois_rdap import WhoisRdap
from .whoisCliInterface import WhoisCliInterface
from .whoisParser import WhoisParser

log = logging.getLogger(__name__)

HAS_REDIS = False
try:
    import redis  # ruff: ignore[unused-import]

    HAS_REDIS = True
except ImportError as e:
    _ = e

WHOISDOMAIN: str = ""
if os.getenv("WHOISDOMAIN"):
    WHOISDOMAIN = str(os.getenv("WHOISDOMAIN"))

WD = WHOISDOMAIN.upper().split(":")

SIMPLISTIC = False
if "SIMPLISTIC" in WD:
    SIMPLISTIC = True

# the tld package is only imported when withPublicSuffix is used (about 30 ms import time)
TLD_LIB_PRESENT: bool = importlib.util.find_spec("tld") is not None


__all__ = [
    "VERSION",
    "ZZ",
    "DBMCache",
    "DummyCache",
    "FailedParsingWhoisOutputError",
    "IgnoreStrings",
    "IgnoreStringsAdd",
    "NoneStrings",
    "NoneStringsAdd",
    "ParameterContext",
    "ProcFunc",
    "QuotaStrings",
    "QuotaStringsAdd",
    "SimpleCacheBase",
    "SimpleCacheWithFile",
    "TldInfo",
    "UnknownDateFormatError",
    "UnknownTldError",
    "WhoisCommandFailedError",
    "WhoisCommandTimeoutError",
    "WhoisExceptionError",
    "WhoisInvalidDomainError",
    "WhoisPrivateRegistryError",
    "WhoisQuotaExceededError",
    "WhoisRdap",
    "WhoisReservedDomainError",
    "cleanupWhoisResponse",
    "filterTldToSupportedPattern",
    "getTestHint",
    "getVersion",
    "get_TLD_RE",
    "get_last_raw_whois_data",
    "mergeExternalDictWithRegex",
    "q2",
    "query",
    "setMyCache",
    "validTlds",
]

if HAS_REDIS:
    from .cache.redisCache import RedisCache

    __all__ += ["RedisCache"]


def _result2dict(
    func: Any,
) -> Any:
    @wraps(func)
    def _inner(*args: str, **kw: Any) -> dict[str, Any]:
        r = func(*args, **kw)
        return (r and vars(r)) or {}

    return _inner


def remoteQ2(
    conn: Any,
    max_requests: int,
    *,
    verbose: bool = False,
) -> None:
    n: int = 0
    while True:
        n += 1
        reply: dict[str, Any] = {}

        try:
            # unpicle the request
            request = conn.recv()
            if verbose:
                print("remoteQ2:Receive:", request, file=sys.stderr)

            pc: ParameterContext = ParameterContext.from_json(request["pc"])  # from_json returns a new object

            # call the func
            allOk = True
            try:
                d = q2(domain=request["domain"], pc=pc)
                # pickle the result
                reply["result"] = d.__dict__ if d is not None else None
            except Exception as e:
                allOk = False

                # catch exceptions and picle them also
                reply["exception"] = e

            # pickle the status
            reply["status"] = allOk

            # add some remote info
            reply["remote"] = {
                "pid": os.getpid(),
                "count": n,
                "maxCount": max_requests,
            }

            if verbose:
                print("remoteQ2:Reply:", reply, file=sys.stderr)

            conn.send(reply)
        except EOFError as e:
            # if the caller is done so are we
            _ = e
            sys.exit(0)

        if n >= max_requests:
            break


def _rdapDomain(asciiDomain: str, pc: ParameterContext) -> str:
    # same www rule as the whois path; rdap has no data for www.<domain>
    if not pc.noIgnoreWww and asciiDomain.startswith("www.") and asciiDomain.count(".") >= 2:  # ruff: ignore[magic-value-comparison]
        return asciiDomain[4:]
    return asciiDomain


def _reservedReason(asciiDomain: str) -> str | None:
    # the RFC when the domain is (under) an IANA special-use name, e.g. foo.test or a.home.arpa
    labels = asciiDomain.split(".")
    if len(labels) < 2:  # ruff: ignore[magic-value-comparison]
        return None
    tld = filterTldToSupportedPattern(labels)
    if tld is None:
        return None
    reason = get_TLD_RE().get(tld, {}).get("_reserved")
    return str(reason) if reason else None


def q2(
    domain: str,
    pc: ParameterContext,
) -> Domain | None:
    # the lookup fills in per-TLD values (server, slow_down, raw flags, cmd): work on a copy,
    #   so a ParameterContext reused by the caller does not carry them into the next query
    pc = dataclasses.replace(pc)

    # one form for every lookup: bidi controls removed, normalized, punycode (IDNA2008)
    try:
        asciiDomain = domainToAscii(domain)
    except WhoisInvalidDomainError as e:
        if not pc.simplistic:
            raise
        dc = DataContext(domain=domain, hasLibTld=TLD_LIB_PRESENT)
        dc.exceptionStr = f"{e}"
        dom = Domain(pc=pc, dc=dc)
        dom.init(pc=pc, dc=dc)
        return dom

    if asciiDomain != domain:
        msg = f"domain {domain!r} looked up as {asciiDomain!r}"
        log.debug(msg)
    domain = asciiDomain

    dc = DataContext(
        domain=domain,
        hasLibTld=TLD_LIB_PRESENT,
    )

    # special-use names have no whois / rdap data: no network lookup
    reason = _reservedReason(domain)
    if reason:
        msg = f"{domain}: special-use domain name ({reason}), no whois or rdap data"
        if not pc.simplistic:
            raise WhoisReservedDomainError(msg)
        dc.exceptionStr = msg
        dom = Domain(pc=pc, dc=dc)
        dom.init(pc=pc, dc=dc)
        return dom

    if not pc.whoisOnly:
        wr = WhoisRdap(useTruststore=pc.useTruststore, retryOn429=pc.rdapOnly)
        dd = wr.do_one_domain(_rdapDomain(domain, pc))
        if dd.status:
            with_rdap_whois = True
            d: dict[str, Any] = wr.map_data_to_whoisdomain(
                dd.data,
                with_rdap_whois=with_rdap_whois,
                withRedacted=pc.withRedacted,
            )
            d["__lookup__"] = "rdap"

            rr = Domain(pc=pc, dc=dc)
            rr.from_whodap_dict(d)
            msg = f"lookup: {domain} using whodap"
            log.info(msg)
            return rr  # also show the raw data from whodap

        log.warning(dd)  # no proper answer from rdap try whois
        if pc.rdapOnly:
            return None

    initLastWhois()

    dom = Domain(
        pc=pc,
        dc=dc,
    )

    parser = WhoisParser(
        pc=pc,
        dc=dc,
    )

    wci = WhoisCliInterface(
        pc=pc,
        dc=dc,
    )

    pwdr = ProcessWhoisDomainRequest(
        pc=pc,
        dc=dc,
        dom=dom,
        wci=wci,
        parser=parser,
    )

    return pwdr.processRequest()


def query(
    domain: str,
    *,
    pc: ParameterContext | None = None,
    verbose: bool = False,
    **kwargs: Any,
    # see documentation about parameters in context/parameterContext.py
    #    force: bool = False,
    #    cache_file: str | None = None,
    #    cache_age: int = 60 * 60 * 48,
    #    slow_down: int = 0,
    #    ignore_returncode: bool = False,
    #    server: str | None = None,
    #    verbose: bool = False,
    #    with_cleanup_results: bool = False,
    #    internationalized: bool = False, (no effect: domains are always converted to punycode)
    #    include_raw_whois_text: bool = False,
    #    return_raw_text_for_unsupported_tld: bool = False,
    #    timeout: float | None = None,
    #    parse_partial_response: bool = False,
    #    cmd: str = "whois",
    #    simplistic: bool = False,
    #    withRedacted: bool = False,
    #    tryInstallMissingWhoisOnWindows: bool = False,
    #    shortResponseLen: int = 5,
    #    withPublicSuffix: bool = False,
    #    extractServers: bool = False,
    #    stripHttpStatus: bool = False,
    #    noIgnoreWww: bool = False,
    #    rdapOnly: bool = false,
    #    whoisOnly: bool = false,
    #    useTruststore: bool = False,
    #    strictDates: bool = False,
) -> Domain | None:
    assert isinstance(domain, str), Exception("`domain` - must be <str>")
    _ = verbose  # ha_ck
    if pc is None:
        pc = ParameterContext(**kwargs)

    msg = f"{pc}"
    log.debug(msg)

    return q2(domain=domain, pc=pc)


# Add get function to support return result in dictionary form
get = _result2dict(query)
