import sys
import time
from typing import (
    Any,
)

import dns.exception
import dns.resolver
import requests_cache
from bs4 import BeautifulSoup


class IanaCrawler:
    URL: str = "https://www.iana.org/domains/root/db"

    CacheTime: int = 3600 * 24  # default 24 hours
    Session: Any = None
    cacheName: str = ".iana_cache"
    verbose: bool = False
    cacheBackend: str = "filesystem"

    records: list[Any] = []
    columns: list[Any] = []
    toDelete: list[str] = []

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

    def _getUrl(self) -> str:
        return self.URL

    """
    get the data from the url , with retry N times
    return the data as soup
    """

    def _getPageFromUrlIntoSoupWithRetry(
        self,
        url: str,
    ) -> BeautifulSoup:
        maxTry: int = 5
        lastError: Exception | None = None
        for n in range(1, maxTry + 1):
            try:
                response = self.Session.get(url, timeout=60)
                response.raise_for_status()
                return BeautifulSoup(response.text, "html.parser")
            except Exception as e:
                lastError = e
                print(f"{url}: try {n}/{maxTry}: {e}", file=sys.stderr)
                if n < maxTry:
                    time.sleep(5)

        msg = f"cannot fetch {url} after {maxTry} tries: {lastError}"
        raise RuntimeError(msg)

    def _getAdditionalItem(
        self,
        what: str,
        data: list[str],
    ) -> str | None:
        for i in [0, 1]:
            try:
                z: str = f"{what}:"
                if z in data[i]:
                    return data[i].replace(z, "").strip()
            except Exception as e:
                _ = e
                return None
        return None

    def _getTldParagraphWithString(
        self,
        soup: BeautifulSoup,
        text: str,
    ) -> str | None:
        gfg: list[Any] = soup.find_all(lambda tag: tag.name == "p" and text in tag.text)
        return gfg[0].text.strip() if len(gfg) else None

    @staticmethod
    def _getLabeledValue(
        soup: BeautifulSoup,
        label: str,
    ) -> str | None:
        # iana layout since 2026: <div class="... muted ...">WHOIS Server</div><div class="col-4">whois.x</div>
        # "-" means: not defined
        for tag in soup.find_all("div", class_="muted"):
            if tag.get_text(strip=True) != label:
                continue
            value = tag.find_next_sibling("div")
            if value is None:
                return None
            text = value.get_text(" ", strip=True)
            return None if text in ("", "-") else text
        return None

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

    def extractInfoFromPageSoup(
        self,
        page: BeautifulSoup,
        tldItem: list[Any],
    ) -> None:
        # old layout, paragraphs:
        #   URL for registration services: http://www.aaa.com
        #   WHOIS Server: whois.nic.aaa
        #   RDAP Server: https://rdap.nic.aaa/
        # new layout (2026), label/value divs: "Website", "RDAP Base URLs", "WHOIS Server"
        newLabels = {
            "Whois": "WHOIS Server",
            "RegistrationUrl": "Website",
            "Rdap": "RDAP Base URLs",
        }
        zz = {
            "Whois": "WHOIS Server",
            "RegistrationUrl": "URL for registration services",
            "Rdap": "RDAP Server",
        }
        if page.find("div", id="rzdb-body") is not None:
            tldItem.extend(self._getLabeledValue(page, newLabels[key]) for key in zz)
            return

        for key, val in zz.items():
            regDataW: str | None = self._getTldParagraphWithString(page, val)
            if not regDataW:
                tldItem.append(None)
                continue

            regDataW = regDataW.replace(val, key)
            regDataA = regDataW.split("\n")
            tldItem.append(self._getAdditionalItem(key, regDataA))

    def doWhoisServerResolve_DoesItExist(
        self,
        server: str | None,
        tldItem: list[Any],
    ) -> None:
        if server is None:
            tldItem.append(None)
            return

        ll = self._resolveWhois(server)
        print(ll)
        tldItem.append(ll)

    def _addInfoToOneTld(
        self,
        tld_item: list[Any],
    ) -> list[Any] | None:
        this_tld_name = tld_item[0]

        if this_tld_name in self.notAssigned:
            return None

        this_tld_url: str = self._getUrl() + "/" + this_tld_name + ".html"
        page = self._getPageFromUrlIntoSoupWithRetry(this_tld_url)

        self.extractInfoFromPageSoup(page, tld_item)
        print(tld_item[4])
        self.doWhoisServerResolve_DoesItExist(tld_item[4], tld_item)

        return tld_item

    # the columns we store, and the iana table headers they come from (old layout first, then the 2026 layout)
    _TABLE_COLUMNS: dict[str, tuple[str, ...]] = {
        "Domain": ("Domain", "TLD"),
        "Type": ("Type",),
        "TLD_Manager": ("TLD Manager", "TLD Manager / Purpose"),
    }

    def _processOneTableRow(self, tr: Any, headers: list[str]) -> None:
        tds = tr.find_all("td")  # Table Data
        if not tds:
            return

        cells = dict(zip(headers, tds, strict=False))
        first = tds[0].find("a")
        link = first["href"].split("/")[-1].replace(".html", "") if first else tds[0].get_text(strip=True).lstrip(".")

        record: list[Any] = [link]
        for column, names in self._TABLE_COLUMNS.items():
            cell = next((cells[n] for n in names if n in cells), None)
            if cell is None:
                record.append(None)
            elif column == "Domain" and cell.find("a") is not None:
                # only the text of the link itself: the 2026 layout adds spans with the script and the a-label
                record.append("".join(cell.find("a").find_all(string=True, recursive=False)).strip())
            elif column == "Type":
                record.append(cell.get_text(strip=True).lower().replace(" ", "-"))  # "Country Code" -> "country-code"
            else:
                record.append(cell.get_text(strip=True))

        status = cells["Status"].get_text(strip=True) if "Status" in cells else ""
        manager = record[3]
        if (status and status != "Active") or manager == "Not assigned":  # retired, reserved, ...
            self.notAssigned.add(link)
            record[3] = None

        self.records.append(record)

    # Public
    def fromIanaGetAllCurrenlyDefinedTld(self) -> None:
        # from the main page we get all the current tld names
        page = self._getPageFromUrlIntoSoupWithRetry(self._getUrl())
        table: Any = page.find("table")  # from the first table we get the current defined tld records
        self.records: list[Any] = []
        self.notAssigned: set[str] = set()

        headers = [th.get_text(strip=True) for th in table.find_all("th")]
        for tr in table.find_all("tr"):  # Table Row
            self._processOneTableRow(tr, headers)

        self.columns: list[Any] = ["Link", *self._TABLE_COLUMNS]

    def addInfoToAllTld(self) -> None:
        records2: list[list[Any]] = []
        toDelete: list[str] = []

        self.columns.insert(4, "Whois")  # is there a whois server defined
        self.columns.insert(5, "RegistrationUrl")  # is there a registration url defined
        self.columns.insert(6, "Rdap")  # is there a whois server defined
        self.columns.insert(7, "DnsResolve-A")  # if we have a whois server does it actually resolve to sometething real

        for tldItem in self.records:  # tldItem is a list
            rr = self._addInfoToOneTld(tldItem)
            if rr is None:  # tld is not assigned any more
                toDelete.append(tldItem[0])
                continue
            records2.append(rr)

        self.records = records2
        self.toDelete = toDelete

    def getDeleted(
        self,
    ) -> list[str]:
        return self.toDelete

    def getResults(self) -> dict[str, Any]:
        ll = list(self.columns)
        return {
            "header": ll,
            "data": self.records,
        }
