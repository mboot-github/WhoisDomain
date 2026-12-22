#! /usr/bin/env python3
"""Offline checks of rdap HTTP 429 handling (S22): cooldown per tld, Retry-After, retries with rdapOnly."""

# The real whodap client and our httpx client run against an httpx2.MockTransport: no network.

import datetime as dt
import email.utils
import json
import os
import pathlib
import sys
from collections.abc import Callable
from typing import Any

import httpx2
import whodap

import whoisdomain
from whoisdomain import doWhoisCommand, whois_rdap
from whoisdomain.data_response import DataResponse

TESTDATA = pathlib.Path(__file__).resolve().parent.parent / "testdata"
FAILED: list[str] = []
HTTP_OK = 200

DOMAIN_JSON = {
    "objectClassName": "domain",
    "ldhName": "google.com",
    "rdapConformance": ["rdap_level_0"],
    "status": ["active"],
    "events": [{"eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z"}],
    "nameservers": [{"objectClassName": "nameserver", "ldhName": "ns1.google.com"}],
    "entities": [],
}


def check(what: str, got: object, *, expected: object) -> None:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'} {what}: got={got!r} expected={expected!r}")
    if not ok:
        FAILED.append(what)


class FakeServer:
    # answers are popped in order; the last one repeats. An answer: (status, Retry-After header or None)
    def __init__(self, answers: list[tuple[int, str | None]]) -> None:
        self.answers = list(answers)
        self.requests: list[str] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(str(request.url))
        status, retryAfter = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        headers = {"Retry-After": retryAfter} if retryAfter is not None else {}
        body = json.dumps(DOMAIN_JSON) if status == HTTP_OK else "{}"
        return httpx2.Response(status, headers=headers, content=body)


class Clock:
    # stands in for whois_rdap._now and _sleep: sleeping moves the clock, nothing really waits
    def __init__(self) -> None:
        self.t = 1000.0
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(round(seconds, 1))
        self.t += seconds


def withServer(server: FakeServer, test: Callable[[Clock], None]) -> None:
    # _makeClient builds the real httpx client (with our hook); only its transport is the fake server
    origClient = httpx2.Client
    origNew = whodap.DNSClient.new_client
    origSleep, origNow = whois_rdap._sleep, whois_rdap._now
    clock = Clock()

    def client(**kw: Any) -> httpx2.Client:
        return origClient(transport=httpx2.MockTransport(server), **kw)

    def newClient(httpx_client: httpx2.Client | None = None, **_kw: Any) -> whodap.DNSClient:
        c = whois_rdap._clientClass()(httpx_client)  # no bootstrap download
        c.iana_dns_server_map = {"com": "https://rdap.example/"}
        return c

    httpx2.Client = client  # type: ignore[misc]
    whodap.DNSClient.new_client = newClient  # type: ignore[method-assign,assignment]
    whois_rdap._sleep, whois_rdap._now = clock.sleep, clock.now
    whois_rdap._CLIENTS.clear()
    whois_rdap._COOLDOWN.clear()
    try:
        test(clock)
    finally:
        httpx2.Client = origClient  # type: ignore[misc]
        whodap.DNSClient.new_client = origNew  # type: ignore[method-assign]
        whois_rdap._sleep, whois_rdap._now = origSleep, origNow
        for c in whois_rdap._CLIENTS.values():
            c.httpx_client.close()
        whois_rdap._CLIENTS.clear()
        whois_rdap._COOLDOWN.clear()


def lookup(*, retry: bool = False) -> DataResponse:
    return whois_rdap.WhoisRdap(retryOn429=retry).do_one_domain("google.com")


def checkParseRetryAfter() -> None:
    now = dt.datetime(2026, 12, 19, 12, 0, 0, tzinfo=dt.UTC)
    later = email.utils.format_datetime(now + dt.timedelta(seconds=30), usegmt=True)
    earlier = email.utils.format_datetime(now - dt.timedelta(seconds=30), usegmt=True)
    got = [whois_rdap.parseRetryAfter(v, now=now) for v in ("120", " 5 ", later, earlier, "soon", "", None)]
    check("Retry-After: seconds, HTTP date, past date, junk, empty, absent", got, expected=[120.0, 5.0, 30.0, 0.0, None, None, None])


def checkCooldown() -> None:
    server = FakeServer([(429, "120"), (200, None)])

    def test(clock: Clock) -> None:
        r = lookup()
        check("429: no rdap answer", (r.status, "HTTP 429" in str(r.message)), expected=(False, True))
        check("429: Retry-After 120 -> cooldown 120 s", "skipped for 120 s" in str(r.message), expected=True)
        r = lookup()
        check("during cooldown: rdap server not asked again", (r.status, len(server.requests)), expected=(False, 1))
        clock.t += 121
        r = lookup()
        check("after cooldown: rdap asked again, answer used", (r.status, len(server.requests)), expected=(True, 2))
        check("success clears the cooldown", whois_rdap._COOLDOWN, expected={})
        check("default mode never sleeps", clock.sleeps, expected=[])

    withServer(server, test)


def checkCooldownDefault() -> None:
    def test(clock: Clock) -> None:
        r = lookup()
        check("429 without Retry-After -> cooldown 60 s", "skipped for 60 s" in str(r.message), expected=True)
        clock.t += 59
        check("still skipped after 59 s", whois_rdap._cooldownLeft("com") > 0, expected=True)
        clock.t += 2
        check("cooldown over after 61 s", whois_rdap._cooldownLeft("com"), expected=0.0)

    withServer(FakeServer([(429, None)]), test)

    def testMax(_clock: Clock) -> None:
        r = lookup()
        check("Retry-After capped at COOLDOWN_MAX", "skipped for 3600 s" in str(r.message), expected=True)

    withServer(FakeServer([(429, "86400")]), testMax)


def checkRetries() -> None:
    server = FakeServer([(429, None), (429, None), (200, None)])

    def test(clock: Clock) -> None:
        r = lookup(retry=True)
        check("rdapOnly: retried after 1 s and 2 s, then answer", (r.status, clock.sleeps, len(server.requests)), expected=(True, [1.0, 2.0], 3))

    withServer(server, test)

    server = FakeServer([(429, None)])

    def testGiveUp(clock: Clock) -> None:
        r = lookup(retry=True)
        check("rdapOnly: gives up after 2 retries", (r.status, clock.sleeps, len(server.requests)), expected=(False, [1.0, 2.0], 3))

    withServer(server, testGiveUp)

    server = FakeServer([(429, "3"), (200, None)])

    def testRetryAfter(clock: Clock) -> None:
        r = lookup(retry=True)
        check("rdapOnly: waits Retry-After (3 s)", (r.status, clock.sleeps), expected=(True, [3.0]))

    withServer(server, testRetryAfter)

    server = FakeServer([(429, "120"), (200, None)])

    def testTooLong(clock: Clock) -> None:
        r = lookup(retry=True)
        check("rdapOnly: Retry-After 120 > 10 s: no wait, no retry", (r.status, clock.sleeps, len(server.requests)), expected=(False, [], 1))
        clock.t += 115
        r = lookup(retry=True)
        check("rdapOnly: short rest of a cooldown is waited, then asked", (r.status, clock.sleeps, len(server.requests)), expected=(True, [5.0], 2))

    withServer(server, testTooLong)


def checkQueryFallback() -> None:
    # query(): a 429 falls back to whois (testdata), the next query skips rdap; rdapOnly gives None
    server = FakeServer([(429, "120")])

    def test(_clock: Clock) -> None:
        os.environ["TEST_WHOIS_PYTHON"] = str(TESTDATA)
        try:
            for i in (1, 2):
                doWhoisCommand.CACHE_STUB = None
                w = whoisdomain.query("google.com", pc=whoisdomain.ParameterContext(force=True))
                check(f"query {i}: whois answer after rdap 429", (w.name if w else None, len(server.requests)), expected=("google.com", 1))
            w = whoisdomain.query("google.com", pc=whoisdomain.ParameterContext(force=True, rdapOnly=True))
            check("query rdapOnly during a long cooldown: None, server not asked", (w, len(server.requests)), expected=(None, 1))
        finally:
            os.environ.pop("TEST_WHOIS_PYTHON")

    withServer(server, test)


def checkHookInstalled() -> None:
    # both trust modes build their httpx client with the response hook
    seen: list[Any] = []
    origNew = whodap.DNSClient.new_client

    def newClient(httpx_client: httpx2.Client | None = None, **_kw: Any) -> object:
        seen.append(httpx_client)
        return object()

    whodap.DNSClient.new_client = newClient  # type: ignore[method-assign,assignment]
    try:
        for ts in (False, True):
            whois_rdap._makeClient(useTruststore=ts)
    finally:
        whodap.DNSClient.new_client = origNew  # type: ignore[method-assign]
    hooks = [c.event_hooks["response"] for c in seen]
    check("response hook in both trust modes", hooks, expected=[[whois_rdap._onResponse], [whois_rdap._onResponse]])
    check("client settings like whodap's default", [(c.follow_redirects, c.timeout.read) for c in seen], expected=[(True, 10), (True, 10)])
    for c in seen:
        c.close()


def checkExtraServers() -> None:
    # S45.3: rdap servers missing in the IANA file are asked; a server listed there wins; other tlds unchanged
    server = FakeServer([(200, None)])

    def test(_clock: Clock) -> None:
        def ask(domain: str) -> str:
            whois_rdap.WhoisRdap().do_one_domain(domain)
            return server.requests[-1] if server.requests else ""

        check("td not in the IANA file: extra server", ask("google.td"), expected="https://rdap.nic.td/domain/google.td")
        whois_rdap._getClient(useTruststore=False).iana_dns_server_map["td"] = "https://iana.example/"
        check("td listed by IANA: that server", ask("google.td"), expected="https://iana.example/domain/google.td")
        check("ve: server with a path", ask("google.co.ve"), expected="https://rdap.nic.ve/rdap/domain/google.co.ve")
        bad = [u for u in whois_rdap.EXTRA_RDAP_SERVERS.values() if not (u.startswith("https://") and u.endswith("/"))]
        check("extra servers: https and a final slash", bad, expected=[])
        n = len(server.requests)
        r = whois_rdap.WhoisRdap().do_one_domain("example.zz")
        check("unlisted tld: no request", (r.status, len(server.requests) - n), expected=(False, 0))

    withServer(server, test)


def checkRegistrarFollowUp() -> None:
    # S47: whodap follows the registrar's rdap link; whatever goes wrong there, the registry's answer is used
    regUrl = "https://registrar.example/domain/google.com"
    registry = DOMAIN_JSON | {"handle": "REGISTRY", "links": [{"rel": "related", "href": regUrl, "type": "application/rdap+json"}]}
    good = json.dumps(DOMAIN_JSON | {"handle": "REGISTRAR", "ldhName": "registrar-answer.com"})

    def timeout(_request: httpx2.Request) -> httpx2.Response:
        msg = "registrar timeout"
        raise httpx2.ReadTimeout(msg)

    cases: dict[str, tuple[Callable[[httpx2.Request], httpx2.Response], str]] = {
        "good answer": (lambda _r: httpx2.Response(200, content=good), "registrar-answer.com"),
        "429": (lambda _r: httpx2.Response(429, headers={"Retry-After": "600"}, content="{}"), "google.com"),
        "500": (lambda _r: httpx2.Response(500, content="{}"), "google.com"),
        "400": (lambda _r: httpx2.Response(400, content="{}"), "google.com"),
        "404": (lambda _r: httpx2.Response(404, content="{}"), "google.com"),
        "html": (lambda _r: httpx2.Response(200, content="<html></html>"), "google.com"),
        "json without a domain": (lambda _r: httpx2.Response(200, content='{"errorCode": 429}'), "google.com"),
        "json list": (lambda _r: httpx2.Response(200, content="[]"), "google.com"),
        "timeout": (timeout, "google.com"),
    }
    for what, (registrar, expected) in cases.items():

        class Server(FakeServer):
            def __call__(self, request: httpx2.Request, answer: Callable[[httpx2.Request], httpx2.Response] = registrar) -> httpx2.Response:
                self.requests.append(str(request.url))
                return answer(request) if str(request.url) == regUrl else httpx2.Response(200, content=json.dumps(registry))

        server = Server([(200, None)])

        def test(_clock: Clock, what: str = what, expected: str = expected, server: FakeServer = server) -> None:
            r = lookup()
            name = str((r.data or {}).get("domain_name")).lower()
            got = (r.status, name, server.requests[-1] == regUrl, whois_rdap._cooldownLeft("com"))
            check(f"registrar {what}", got, expected=(True, expected, True, 0))

        withServer(server, test)


def main() -> None:
    checkParseRetryAfter()
    checkCooldown()
    checkCooldownDefault()
    checkRetries()
    checkQueryFallback()
    checkHookInstalled()
    checkExtraServers()
    checkRegistrarFollowUp()
    if FAILED:
        print(f"{len(FAILED)} failed")
        sys.exit(1)
    print("all ok")


if __name__ == "__main__":
    main()
