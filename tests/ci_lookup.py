#! /usr/bin/env python3
"""Offline checks of the lookup path: unknown dates, cache, reused ParameterContext, partial answers, refused / reset (S32) (no network)."""

import contextlib
import dataclasses
import datetime as dt
import json
import os
import pathlib
import re
import sys
import tempfile
import time

import whoisdomain
from whoisdomain.exceptions import WhoisExceptionError
from whoisdomain.handleDateStrings import str_to_date

REPO = pathlib.Path(__file__).resolve().parent.parent
TESTDATA = REPO / "testdata"
FAILED: list[str] = []
MAX_PARTIAL_SECONDS = 10  # timeout is 1 s, the fake whois sleeps 30 s


def check(what: str, got: object, *, expected: object) -> None:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'} {what}: got={got!r} expected={expected!r}")
    if not ok:
        FAILED.append(what)


def freshCache() -> whoisdomain.SimpleCacheBase:
    cache = whoisdomain.SimpleCacheBase()
    whoisdomain.setMyCache(cache)
    return cache


def queryOffline(testDir: pathlib.Path | str, domain: str, **kwargs: object) -> whoisdomain.Domain | None:
    # TEST_WHOIS_PYTHON: read <dir>/<domain>/input instead of running the whois cli
    os.environ["TEST_WHOIS_PYTHON"] = str(testDir)
    try:
        return whoisdomain.query(domain, pc=whoisdomain.ParameterContext(whoisOnly=True, **kwargs))
    finally:
        os.environ.pop("TEST_WHOIS_PYTHON")


def withAnswer(domain: str, text: str) -> tempfile.TemporaryDirectory[str]:
    d = tempfile.TemporaryDirectory()
    dd = pathlib.Path(d.name) / domain
    dd.mkdir()
    (dd / "input").write_text(text)
    return d


# R4 ---------------------------------------------------------------------------------------------------
def checkDates() -> None:
    utc = dt.datetime(2025, 1, 2, 10, 0, 0)  # ruff: ignore[call-datetime-without-tzinfo]
    check("date with trailing ' UTC'", str_to_date("2025-01-02 10:00:00 UTC"), expected=utc)
    check("date with trailing ' GMT'", str_to_date("2025-01-02T10:00:00 GMT"), expected=utc)
    check(
        "date with 7 fraction digits",
        str_to_date("2025-01-02T10:00:00.1234567Z"),
        expected=utc.replace(microsecond=123456),
    )
    check(".ml custom format still used", str_to_date("01/02/2025", tld="ml"), expected=dt.datetime(2025, 1, 2))  # ruff: ignore[call-datetime-without-tzinfo]
    check(".ml falls back to general formats", str_to_date("2025-01-02", tld="ml"), expected=dt.datetime(2025, 1, 2))  # ruff: ignore[call-datetime-without-tzinfo]
    try:
        str_to_date("sometime soon")
        got = "no error"
    except whoisdomain.UnknownDateFormatError:
        got = "UnknownDateFormatError"
    check("str_to_date still raises on unknown format", got, expected="UnknownDateFormatError")

    freshCache()
    orig = queryOffline(TESTDATA, "google.com")
    text = (TESTDATA / "google.com" / "input").read_text()
    text = re.sub(r"Creation Date: .*", "Creation Date: sometime in 1997", text)
    with withAnswer("google.com", text) as d:
        freshCache()
        w = queryOffline(d, "google.com")
        check("unknown creation date: result still returned", w is not None, expected=True)
        check("unknown creation date: creation_date None", w.creation_date if w else "no result", expected=None)
        check("unknown creation date: expiration_date kept", w.expiration_date if w else None, expected=orig.expiration_date if orig else "no orig")
        freshCache()
        try:
            queryOffline(d, "google.com", strictDates=True)
            got = "no error"
        except whoisdomain.UnknownDateFormatError:
            got = "UnknownDateFormatError"
        check("strictDates=True raises", got, expected="UnknownDateFormatError")


# R5 ---------------------------------------------------------------------------------------------------
def checkCache() -> None:
    quota = "% Query rate limit exceeded: quota exceeded, please try again later\n"
    with withAnswer("google.com", quota) as d:
        cache = freshCache()
        with contextlib.suppress(whoisdomain.WhoisQuotaExceededError):
            queryOffline(d, "google.com")
        check("quota answer not cached", list(cache.memCache), expected=[])

        cache.put("google.com", quota)  # as cached by an older version
        good = (TESTDATA / "google.com" / "input").read_text()
        (pathlib.Path(d) / "google.com" / "input").write_text(good)
        w = queryOffline(d, "google.com")
        check("cached quota answer ignored, fresh answer used", w.name if w else None, expected="google.com")
        check("good answer cached", "google.com" in cache.memCache, expected=True)

    # S34: the hkirc rate-limit answer is a quota answer, not a parse failure, and not cached
    hkirc = "[Querying whois.hkirc.hk]\n[whois.hkirc.hk]\nPlease maintain at least 10-second time before starting another enquiry.\n"
    with withAnswer("hkirc.hk", hkirc) as d:
        cache = freshCache()
        try:
            queryOffline(d, "hkirc.hk")
            got = "no error"
        except WhoisExceptionError as e:
            got = type(e).__name__
        check("hkirc rate limit: WhoisQuotaExceededError", got, expected="WhoisQuotaExceededError")
        check("hkirc rate limit not cached", list(cache.memCache), expected=[])

    with tempfile.TemporaryDirectory() as d:
        f = str(pathlib.Path(d) / "cache.dbm")
        c = whoisdomain.DBMCache(dbmFile=f, cache_max_age=100)
        c.put("a.com", "answer")
        check("dbm get fresh entry", c.get("a.com"), expected="answer")

        import dbm  # ruff: ignore[import-outside-top-level]

        with dbm.open(f, "c") as db:
            db["old.com"] = b"plain text from an older version"
            db["exp.com"] = json.dumps([int(time.time()) - 200, "expired"]).encode()
        check("dbm old-format entry counts as expired", c.get("old.com"), expected=None)
        check("dbm entry older than cache_max_age expired", c.get("exp.com"), expected=None)

    if "RedisCache" in whoisdomain.__all__:
        seen: dict[str, object] = {}

        class FakeRedis:
            @staticmethod
            def set(key: str, value: bytes, **kwargs: object) -> None:
                seen.update(kwargs, key=key, value=value)

        r = whoisdomain.RedisCache(cache_max_age=123)  # type: ignore[attr-defined]
        r.redis = FakeRedis()
        r.put("a.com", "answer")
        check("redis put sets expiry", seen.get("ex"), expected=123)
    else:
        print("skip redis (not installed)")


# R6 / R7 helpers: a fake whois cli --------------------------------------------------------------------
def fakeWhois(d: str, body: str) -> str:
    fake = pathlib.Path(d) / "whois"
    fake.write_text(f"#!/bin/sh\n{body}\n")
    fake.chmod(0o755)
    return str(fake)


# R6 ---------------------------------------------------------------------------------------------------
def checkReusedPc() -> None:
    with tempfile.TemporaryDirectory() as d:
        log = pathlib.Path(d) / "args"
        # answer = testdata/<last argument>/input; every call appends its arguments to the log
        cmd = fakeWhois(d, f'echo "$@" >> {log}\nfor a in "$@"; do last="$a"; done\ncat "{TESTDATA}/$last/input"')
        pc = whoisdomain.ParameterContext(whoisOnly=True, force=True, cmd=cmd)
        before = dataclasses.asdict(pc)
        freshCache()
        whoisdomain.query("dns.lu", pc=pc)  # .lu has _server whois.dns.lu
        whoisdomain.query("google.com", pc=pc)
        check("caller's ParameterContext unchanged", dataclasses.asdict(pc), expected=before)
        lines = log.read_text().splitlines()
        check("dns.lu asked whois.dns.lu", "-h whois.dns.lu dns.lu" in lines[0], expected=True)
        check("google.com without the .lu server", lines[1].strip(), expected="google.com")


# R7 ---------------------------------------------------------------------------------------------------
def checkPartial() -> None:
    with tempfile.TemporaryDirectory() as d:
        # print a full answer, then hang: the timeout kills the child (returncode -9)
        cmd = fakeWhois(d, f'cat "{TESTDATA}/google.com/input"\nexec sleep 30')
        freshCache()
        t = time.time()
        try:
            w = whoisdomain.query("google.com", pc=whoisdomain.ParameterContext(whoisOnly=True, cmd=cmd, timeout=1, parse_partial_response=True))
            got = w.name if w else None
        except WhoisExceptionError as e:
            got = type(e).__name__
        check("partial answer after timeout parsed", got, expected="google.com")
        check("returned after the timeout, not after sleep", time.time() - t < MAX_PARTIAL_SECONDS, expected=True)

        freshCache()
        try:
            whoisdomain.query("google.com", pc=whoisdomain.ParameterContext(whoisOnly=True, cmd=cmd, timeout=1))
            got = "no error"
        except whoisdomain.WhoisCommandTimeoutError:
            got = "WhoisCommandTimeoutError"
        check("without parse_partial_response: timeout error", got, expected="WhoisCommandTimeoutError")


# S32: refused / reset by the whois server ------------------------------------------------------------
HEADER = 'echo "Using server whois.example.com."; echo "Query string: \\"$last\\""; echo'


def outcome(cmd: str, **kwargs: object) -> str:
    freshCache()
    try:
        w = whoisdomain.query("google.com", pc=whoisdomain.ParameterContext(whoisOnly=True, cmd=cmd, **kwargs))  # type: ignore[arg-type]
    except WhoisExceptionError as e:
        return f"{type(e).__name__}: {e}"
    if w is None:
        return "None"
    return f"_exception: {w._exception}" if getattr(w, "_exception", None) else f"name: {w.name}"


def checkRefusedReset() -> None:
    with tempfile.TemporaryDirectory() as d:
        last = 'for a in "$@"; do last="$a"; done'
        for err in ("connect: Connection refused", "fgets: Connection reset by peer", "connect: Network is unreachable"):
            reason = err.split(": ", 1)[1]
            cmd = fakeWhois(d, f'{last}\n{HEADER}\necho "{err}" >&2\nexit 2')
            got = outcome(cmd)
            check(f"{reason}, no answer: WhoisCommandFailedError", got.split(":", 1)[0], expected="WhoisCommandFailedError")
            check(f"{reason}: message names it", f"did not answer ({reason})" in got, expected=True)
            got = outcome(cmd, simplistic=True)
            check(f"{reason}, simplistic: message in _exception", got.startswith("_exception:") and reason in got, expected=True)
        # an answer received before the reset is still parsed
        cmd = fakeWhois(d, f'{last}\n{HEADER}\ncat "{TESTDATA}/google.com/input"\necho "fgets: Connection reset by peer" >&2\nexit 2')
        check("reset after an answer: parsed", outcome(cmd), expected="name: google.com")
        # IPv6 tried first, then refused on IPv4: still no answer
        cmd = fakeWhois(d, f'{last}\n{HEADER}\necho "connect: Network is unreachable" >&2\necho "connect: Connection refused" >&2\nexit 2')
        got = outcome(cmd)
        check("unreachable + refused: WhoisCommandFailedError", got.split(":", 1)[0], expected="WhoisCommandFailedError")
        check("unreachable + refused: names refused", "did not answer (Connection refused)" in got, expected=True)
        # another failure keeps its old error
        cmd = fakeWhois(d, f'{last}\n{HEADER}\necho "connect: No route to host" >&2\nexit 2')
        check("other connect error: WhoisCommandFailedError", outcome(cmd).split(":", 1)[0], expected="WhoisCommandFailedError")


# S21.1: tld is imported only for withPublicSuffix ------------------------------------------------------
def checkPublicSuffix() -> None:
    freshCache()
    w = queryOffline(TESTDATA, "www.google.com.tr", withPublicSuffix=True)
    check("withPublicSuffix: public_suffix from tld", (w.name, w.public_suffix) if w else None, expected=("google.com.tr", "com.tr"))
    freshCache()
    w = queryOffline(TESTDATA, "www.google.com.tr")
    check("without withPublicSuffix: no public_suffix", getattr(w, "public_suffix", None), expected=None)


def main() -> None:
    checkDates()
    checkCache()
    checkReusedPc()
    checkPartial()
    checkRefusedReset()
    checkPublicSuffix()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
