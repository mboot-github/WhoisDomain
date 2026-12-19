import sys
import time
from typing import (
    Any,
)

import dns.exception
import dns.resolver
import requests_cache

from osTrust import useOsTrust


class IanaCrawler:
    # machine readable export of the iana root zone database (schema: https://data.iana.org/TLD/v1/tlds-schema.json)
    URL: str = "https://data.iana.org/TLD/v1/tlds.json"
    # the plain list of all tld's in the root zone (active only), used as a cross check
    URL_TXT: str = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
    SPEC_VERSION: int = 1  # only incremented by iana for changes that break existing consumers

    CacheTime: int = 3600 * 24  # default 24 hours
    Session: Any = None
    cacheName: str = ".iana_cache"
    verbose: bool = False
    cacheBackend: str = "filesystem"

    # the columns of IANA_TLD, in this order
    COLUMNS: tuple[str, ...] = (
        "Link",
        "Domain",
        "Type",
        "TLD_Manager",
        "Whois",
        "RegistrationUrl",
        "Rdap",
        "DnsResolve-A",
    )

    def __init__(
        self,
        verbose: bool = False,
        resolver: Any = None,
    ):
        self.verbose = verbose
        self.resolver = resolver
        self.Session = requests_cache.CachedSession(
            self.cacheName,
            backend=self.cacheBackend,
            expire_after=self.CacheTime,  # without it requests_cache keeps responses forever
        )
        useOsTrust(self.Session)
        self.domains: list[dict[str, Any]] = []
        self.records: list[list[Any]] = []
        self.toDelete: list[str] = []

    def _get(
        self,
        url: str,
    ) -> Any:
        maxTry: int = 5
        lastError: Exception | None = None
        for n in range(1, maxTry + 1):
            try:
                response = self.Session.get(url, timeout=60)
                response.raise_for_status()
            except Exception as e:
                lastError = e
                print(f"{url}: try {n}/{maxTry}: {e}", file=sys.stderr)
                if n < maxTry:
                    time.sleep(5)
            else:
                return response

        msg = f"cannot fetch {url} after {maxTry} tries: {lastError}"
        raise RuntimeError(msg)

    def _resolveWhois(
        self,
        whois: str,
    ) -> list[Any] | None:
        ll: list[Any] = []

        if not self.resolver:
            print(f"no resolver set: {whois}")
            return None

        answer: list[Any] = []

        n: int = 3
        while n:
            try:
                x = self.resolver.resolve(whois, "A")  # the configured resolver (with its cache)
                answer = list(x.response.answer)
                break
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as e:
                # a definite answer: the name does not exist or has no A record; retrying will not change it
                print(whois, e, file=sys.stderr)
                break
            except dns.exception.DNSException as e:
                print(whois, e, n, file=sys.stderr)
                time.sleep(5)
                n -= 1

        for a in answer:
            s = str(a)
            if "\n" in s:
                ss = s.split("\n")
                ll.append(ss)
            else:
                ll.append(s)

        return ll

    @staticmethod
    def _toRecord(item: dict[str, Any]) -> list[Any]:
        # one json domain to the IANA_TLD columns (without DnsResolve-A)
        name: str = item["name"]
        rdap: list[str] = item.get("rdap_base_urls") or []
        return [
            name,
            "." + (item.get("ulabel") or name),  # unicode form for IDN, as on the web pages
            item.get("type"),
            (item.get("manager") or {}).get("organization"),
            item.get("whois_server"),
            item.get("registration_url"),
            rdap[0] if rdap else None,
        ]

    def _crossCheckTxt(self, active: set[str]) -> None:
        # the txt list is the root zone itself; warn if the json export does not match it
        lines = self._get(self.URL_TXT).text.splitlines()
        txt = {line.strip().lower() for line in lines if line.strip() and not line.startswith("#")}
        if txt != active:
            print(
                f"WARNING: tlds.json and tlds-alpha-by-domain.txt differ: "
                f"only in json: {sorted(active - txt)}, only in txt: {sorted(txt - active)}",
                file=sys.stderr,
            )

    # Public
    def fromIanaGetAllCurrenlyDefinedTld(self) -> None:
        data = self._get(self.URL).json()
        version = data.get("meta", {}).get("specversion")
        if version != self.SPEC_VERSION:
            msg = f"{self.URL}: specversion {version}, expected {self.SPEC_VERSION}: check the schema"
            raise RuntimeError(msg)

        self.domains = data["domains"]
        self._crossCheckTxt({d["name"] for d in self.domains if d.get("status") == "active"})

    def addInfoToAllTld(self) -> None:
        # only active tld's are kept; retired, reserved, ... are deleted from the database
        self.records = []
        self.toDelete = []
        for item in self.domains:
            if item.get("status") != "active":
                self.toDelete.append(item["name"])
                continue

            record = self._toRecord(item)
            whois = record[4]
            if self.verbose and whois:
                print(record[0], whois)
            record.append(self._resolveWhois(whois) if whois else None)  # does the whois server exist
            self.records.append(record)

    def getDeleted(
        self,
    ) -> list[str]:
        return self.toDelete

    def getResults(self) -> dict[str, Any]:
        return {
            "header": list(self.COLUMNS),
            "data": self.records,
        }
