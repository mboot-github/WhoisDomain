#! /usr/bin/env python3
"""Offline checks: exported base exception, cache eviction, rdap mapping, threads and the remote process (no network)."""

import collections
import dataclasses
import datetime as dt
import json
import os
import pathlib
import sys
import tempfile
import threading
import time
from typing import Any

import whodap

import whoisdomain
from whoisdomain import doWhoisCommand, lastWhois, whois_rdap
from whoisdomain.cache import simpleCacheBase
from whoisdomain.whois_rdap import WhoisRdap

TESTDATA = pathlib.Path(__file__).resolve().parent.parent / "testdata"
FAILED: list[str] = []


def check(what: str, got: object, *, expected: object) -> None:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'} {what}: got={got!r} expected={expected!r}")
    if not ok:
        FAILED.append(what)


def checkExport() -> None:
    base = getattr(whoisdomain, "WhoisExceptionError", None)
    check("WhoisExceptionError exported", base is not None and "WhoisExceptionError" in whoisdomain.__all__, expected=True)
    if base is not None:
        subs = [e for e in ("UnknownTldError", "WhoisQuotaExceededError", "WhoisInvalidDomainError") if not issubclass(getattr(whoisdomain, e), base)]
        check("library exceptions derive from WhoisExceptionError", subs, expected=[])


# R9 ---------------------------------------------------------------------------------------------------
def checkCache() -> None:
    c = whoisdomain.SimpleCacheBase(cache_max_age=100)
    c.memCache["old.com"] = (time.time() - 200, "old")
    check("expired entry: get returns None", c.get("old.com"), expected=None)
    check("expired entry: removed on get", "old.com" in c.memCache, expected=False)

    for i in range(simpleCacheBase.PRUNE_EVERY - 1):
        c.memCache[f"old{i}.com"] = (time.time() - 200, "old")
    for i in range(simpleCacheBase.PRUNE_EVERY):
        c.put(f"new{i}.com", "new")
    check("expired entries pruned by put", sorted({k[:3] for k in c.memCache}), expected=["new"])

    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "cache.json"
        fc = whoisdomain.SimpleCacheWithFile(cache_file_path=str(f))
        fc.put("a.com", "answer")
        check("file cache: valid json written", list(json.loads(f.read_text())), expected=["a.com"])
        check("file cache: no temporary file left", sorted(p.name for p in pathlib.Path(d).iterdir()), expected=["cache.json"])

    # default cache follows cache_age / cache_file; a cache set by the user is always kept
    doWhoisCommand.CACHE_STUB = None
    doWhoisCommand._DEFAULT_CACHE_KEY = None
    a = doWhoisCommand._initDefaultCache(whoisdomain.ParameterContext(cache_age=10))
    b = doWhoisCommand._initDefaultCache(whoisdomain.ParameterContext(cache_age=20))
    check("default cache recreated for another cache_age", (a is not b, b.cache_max_age), expected=(True, 20))
    mine = whoisdomain.SimpleCacheBase()
    whoisdomain.setMyCache(mine)
    got = doWhoisCommand._initDefaultCache(whoisdomain.ParameterContext(cache_age=30))
    check("cache from setMyCache kept", got is mine, expected=True)


# R10 --------------------------------------------------------------------------------------------------
def checkRdapMapping() -> None:
    data: dict[str, Any] = collections.defaultdict(lambda: None)
    data.update(
        {
            "domain_name": "GOOGLE.CO.UK",
            "nameservers": ["NS2.GOOGLE.COM", "ns1.google.com"],
            "created_date": dt.datetime(2020, 1, 1, 12, 0, tzinfo=dt.timezone(dt.timedelta(hours=2))),
            "updated_date": dt.datetime(2021, 1, 1, 12, 0),  # ruff: ignore[call-datetime-without-tzinfo]
            "expires_date": "2030-01-01 12:00:00 utc",  # whodap gives the string back when no format matched
            "registrant_email": "abuse@example.com",
            "registrant_organization": "Example Org",
        },
    )
    rr = WhoisRdap.map_data_to_whoisdomain(data)
    check("rdap name lower case", rr["name"], expected="google.co.uk")
    check("rdap tld like whois", rr["tld"], expected="co.uk")
    check("rdap name servers lower case, sorted", rr["name_servers"], expected=["ns1.google.com", "ns2.google.com"])
    check("rdap aware date -> naive UTC", rr["creation_date"], expected=dt.datetime(2020, 1, 1, 10, 0))  # ruff: ignore[call-datetime-without-tzinfo]
    check("rdap naive date kept", rr["updated_date"], expected=dt.datetime(2021, 1, 1, 12, 0))  # ruff: ignore[call-datetime-without-tzinfo]
    check("rdap string date parsed", rr["expiration_date"], expected=dt.datetime(2030, 1, 1, 12, 0))  # ruff: ignore[call-datetime-without-tzinfo]
    check("rdap registrant: organization before email", rr["registrant"], expected="Example Org")


def checkRdapRedacted() -> None:
    # rdap like whois: a redaction placeholder is not a value unless withRedacted=True; _rdap_ keeps the raw answer
    data: dict[str, Any] = collections.defaultdict(lambda: None)
    data.update(
        {
            "domain_name": "example.com",
            "registrant_organization": "REDACTED FOR PRIVACY",
            "registrant_name": "REDACTED REGISTRANT",
            "registrant_email": "REDACTED FOR PRIVACY",
            "registrar_name": "Example Registrar Inc.",
            "admin_email": "Redacted for Privacy Purposes",
            "abuse_email": "abuse@registrar.example",
        },
    )
    rr = WhoisRdap.map_data_to_whoisdomain(data, with_rdap_whois=True)
    check("rdap redacted registrant -> ''", rr["registrant"], expected="")
    check("rdap redacted admin dropped", rr.get("admin"), expected=None)
    check("rdap real values kept", (rr["registrar"], rr["abuse_contact"]), expected=("Example Registrar Inc.", "abuse@registrar.example"))
    check("rdap _rdap_ unchanged", rr["_rdap_"]["registrant_organization"], expected="REDACTED FOR PRIVACY")
    data["registrant_name"] = "Jane Example"
    rr = WhoisRdap.map_data_to_whoisdomain(data)
    check("rdap next registrant field when the first is redacted", rr["registrant"], expected="Jane Example")
    rr = WhoisRdap.map_data_to_whoisdomain(data, withRedacted=True)
    check("rdap withRedacted=True keeps the placeholder", rr["registrant"], expected="REDACTED FOR PRIVACY")


def checkWhoisNotFound() -> None:
    # a missing whois cli gives a clear WhoisCommandFailedError, not "stdbuf: failed ..." or FileNotFoundError
    os.environ.pop("TEST_WHOIS_PYTHON", None)
    oldPath = os.environ.get("PATH", "")
    with tempfile.TemporaryDirectory() as d:
        for label, path, cmd in (("default cmd, no whois on PATH", d, "whois"), ("custom cmd missing", oldPath, "/no/such/whois")):
            os.environ["PATH"] = path
            try:
                whoisdomain.query("example.com", whoisOnly=True, cmd=cmd)
                got = "no exception"
            except whoisdomain.WhoisCommandFailedError as e:
                got = str(e).split(";")[0]
            except Exception as e:
                got = f"{type(e).__name__}: {e}"
            finally:
                os.environ["PATH"] = oldPath
            check(f"whois not found: {label}", got, expected=f"whois command not found: {cmd!r}")


# R11 --------------------------------------------------------------------------------------------------
def checkLastWhoisPerThread() -> None:
    pc = whoisdomain.ParameterContext()
    lastWhois.initLastWhois()
    lastWhois.updateLastWhois(["mine", "com"], "my answer", pc)

    def other() -> None:
        lastWhois.initLastWhois()
        lastWhois.updateLastWhois(["other", "com"], "other answer", pc)

    t = threading.Thread(target=other)
    t.start()
    t.join()
    got = [x["Domain"] for x in whoisdomain.get_last_raw_whois_data()["Try"]]
    check("last whois data not changed by another thread", got, expected=["mine.com"])


def checkProcFunc() -> None:
    # child process exits after max_requests=2: the third query must restart it; the caller's pc must be used
    os.environ["TEST_WHOIS_PYTHON"] = str(TESTDATA)  # inherited by the spawned child
    try:
        pf = whoisdomain.ProcFunc()
        f = pf.makeHandler(whoisdomain.remoteQ2, 2)
        pc = whoisdomain.ParameterContext(whoisOnly=True, include_raw_whois_text=True)
        names = []
        try:
            for _ in range(3):
                r = f("google.com", pc)
                names.append((r or {}).get("name"))
            got = "ok"
        except Exception as e:
            got = f"{type(e).__name__}: {e}"
        check("remote: 3 queries with max_requests=2 (restart)", (got, names), expected=("ok", ["google.com"] * 3))
        r = f("google.com", pc)
        check("remote: caller's pc used (raw text included)", bool((r or {}).get("text")), expected=True)
        try:
            f("nosuchdomain.com", pc)  # no testdata: WhoisCommandFailedError in the child
            got = "no error"
        except Exception as e:
            got = "raised" if "no test data" in str(e) else f"{type(e).__name__}: {e}"
        check("remote: error answer is raised in the caller", got, expected="raised")
    except Exception as e:
        check("remote: no unexpected error", f"{type(e).__name__}: {e}", expected="none")
    finally:
        os.environ.pop("TEST_WHOIS_PYTHON")
        pf.stopProc()


# S3.2 -------------------------------------------------------------------------------------------------
# Many threads ask for the rdap client at once: new_client() (the bootstrap download) runs once per trust mode
# and all threads get the same client; a failed creation is not cached, so the next caller retries.
RACE_THREADS = 16


@dataclasses.dataclass
class FakeRdapClient:
    httpx_client: object


class FakeNewClient:
    # stands in for whodap.DNSClient.new_client: slow, counts calls, can fail the first call
    def __init__(self, *, failFirst: bool = False) -> None:
        self.calls: list[object] = []
        self.failFirst = failFirst
        self.lock = threading.Lock()

    def __call__(self, **kw: Any) -> FakeRdapClient:
        with self.lock:
            self.calls.append(kw.get("httpx_client"))
            fail = self.failFirst and len(self.calls) == 1
        time.sleep(0.2)  # other threads arrive meanwhile
        if fail:
            msg = "bootstrap download failed"
            raise ConnectionError(msg)
        return FakeRdapClient(kw.get("httpx_client"))


def raceGetClient(*, useTruststore: bool) -> tuple[list[object], list[str]]:
    got: list[object] = []
    errors: list[str] = []
    lock = threading.Lock()
    barrier = threading.Barrier(RACE_THREADS)

    def worker() -> None:
        barrier.wait()
        try:
            c = whois_rdap._getClient(useTruststore=useTruststore)
            with lock:
                got.append(c)
        except ConnectionError as e:
            with lock:
                errors.append(str(e))

    threads = [threading.Thread(target=worker) for _ in range(RACE_THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return got, errors


def withFakeNewClient(fake: FakeNewClient, test: Any) -> None:
    # patch the class itself: whois_rdap may import whodap only when it first needs it
    orig = whodap.DNSClient.new_client
    whodap.DNSClient.new_client = fake  # type: ignore[method-assign]
    whois_rdap._CLIENTS.clear()
    try:
        test(fake)
    finally:
        whodap.DNSClient.new_client = orig  # type: ignore[method-assign]
        for c in whois_rdap._CLIENTS.values():
            if isinstance(c, FakeRdapClient) and c.httpx_client is not None:
                c.httpx_client.close()  # type: ignore[attr-defined]
        whois_rdap._CLIENTS.clear()


def _raceSuccess(fake: FakeNewClient) -> None:
    got, errors = raceGetClient(useTruststore=False)
    check(f"rdap client: new_client called once for {RACE_THREADS} threads", len(fake.calls), expected=1)
    check("rdap client: every thread got the same client", (len(got), len({id(c) for c in got})), expected=(RACE_THREADS, 1))
    check("rdap client: no errors", errors, expected=[])

    got2, _ = raceGetClient(useTruststore=False)
    check("rdap client: reused later, no new creation", (len(fake.calls), all(c is got[0] for c in got2)), expected=(1, True))

    got3, _ = raceGetClient(useTruststore=True)
    check("rdap client: own client per trust mode", (len(fake.calls), len({id(c) for c in got3}), got3[0] is not got[0]), expected=(2, 1, True))
    check("rdap client: truststore mode passes its httpx client", fake.calls[1] is not None, expected=True)


def _raceFailure(fake: FakeNewClient) -> None:
    got, errors = raceGetClient(useTruststore=False)
    check("rdap client: failed creation raises in one thread only", errors, expected=["bootstrap download failed"])
    check("rdap client: next caller retries, the others share it", (len(fake.calls), len(got), len({id(c) for c in got})), expected=(2, RACE_THREADS - 1, 1))


def checkRdapClientThreads() -> None:
    withFakeNewClient(FakeNewClient(), _raceSuccess)
    withFakeNewClient(FakeNewClient(failFirst=True), _raceFailure)


def main() -> None:
    checkExport()
    checkCache()
    checkRdapMapping()
    checkRdapRedacted()
    checkWhoisNotFound()
    checkLastWhoisPerThread()
    checkProcFunc()
    checkRdapClientThreads()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
