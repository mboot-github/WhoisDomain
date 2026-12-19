import pathlib
import sys
from typing import (
    Any,
)

# the next 2 belong together: use the library from the parent directory
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from whoisdomain.exceptions import WhoisInvalidDomainError
from whoisdomain.idnDomain import domainToAscii, removeBidiControls

MM = {
    "com": [
        "whois.afilias-srs.net",
        "whois2.afilias-grs.net",
        "whois.nic.google",
        "whois.nic.gmo",
        "whois.gtld.knet.cn",
        "whois.registry.in",
        "whois.ngtld.cn",
    ],
    "sg": [
        "whois.sgnic.sg",
    ],
    "_teleinfo": [
        "whois.teleinfo.cn",
    ],
    "tw": [
        "whois.twnic.net.tw",
    ],
    "_centralnic": [
        "whois.centralnic.com",
    ],
}


class OneTld:
    verbose: bool = True
    allKnownTldDict: dict[str, Any] = {}

    row: Any = None
    allTld: list[str]
    server_hints: dict[str, list[str]]

    tld: str = ""  # iana link name: ascii / punycode (xn--...)
    tld2: str = ""  # iana display name without dot and bidi controls (unicode for IDN)
    tld3: str = ""  # tld2 converted to punycode with the library (IDNA2008); must equal tld

    manager: str = ""
    whois_hint: str = ""
    resolved_whois_servers: str = ""
    registration_url: str = ""
    rdap_info: str = ""
    thisTld: dict[str, Any]

    def __init__(
        self,
        allKnownTldDict: dict[str, Any],
        verbose: bool = False,
    ):
        self.verbose = verbose
        self.allKnownTldDict = allKnownTldDict
        self.allTld = []
        self.server_hints = {}
        self.thisTld = {}

    def _normalizeRow(self) -> None:
        # print("row:", self.row, file=sys.stderr)

        # 0: Link
        # 1: Domain
        # 2: Type
        # 3: TldManager
        # 4: REgistrationUrl
        # 5: Whois
        # 6: RDap
        # 7: whois resolved
        self.tld = self.row[0]
        # keep combining marks (vowel signs, viramas): stripping them gave wrong names like "भरत" for "भारत"
        # the dot can be on either side (rtl names on the 2026 iana pages have it at the end)
        self.tld2 = removeBidiControls(self.row[1]).strip(" .")
        self.tld3 = self.tld2

        self.manager = self.row[3]
        self.registration_url = self.row[4]
        self.whois_hint = self.row[5]
        self.resolved_whois_servers = self.row[7]
        self.rdap_info = self.row[6]

    def _doCentralNic(self, s1: str, TLD: dict[str, Any]) -> bool:
        return True

        kk = "_centralnic"
        if s1 == self.whois_hint and "extend" in TLD and TLD["extend"] in [kk, "com"]:
            return True

        s = f'ZZ[\'{self.tld}\'] = {{"extend": {kk}, "_server":"{self.whois_hint}"}} # < suggest ### '

        if "extend" in TLD:
            print(s, "# current > ", s1, self.whois_hint, TLD["extend"], TLD)
        else:
            print(s, "# current > ", s1, self.whois_hint, "_no_extend_", TLD)

        return True

    def _doDonuts(self, s1: str, TLD: dict[str, Any]) -> bool:
        # currently not used
        return True

        kk = "_donuts"
        if s1 == self.whois_hint and "extend" in TLD and TLD["extend"] in [kk, "com"]:
            return True

        s = f'ZZ[\'{self.tld}\'] = {{"extend": {kk}, "_server":"{self.whois_hint}"}} # suggest ### '

        if "extend" in TLD:
            print(s, "# current ", s1, self.whois_hint, TLD["extend"], TLD)
        else:
            print(s, "# current ", s1, self.whois_hint, "_no_extend_", TLD)

        return True

    def _doUnknownTld(self) -> None:
        if not self.whois_hint:  # no whois server defined
            print(f'# ZZ["{self.tld}"] = ' + '{"_privateRegistry": True} # no whois server found in iana')
        else:
            print(f"# unknown tld {self.tld}, {self.tld2}, {self.tld3}, {self.whois_hint},")

    def _getServerHint(self) -> str:
        k = "_server"
        serverHint = ""
        if k in self.thisTld:
            serverHint = self.thisTld[k]
        return serverHint

    def _skipSpecialResolve(self) -> bool:
        serverHint = self._getServerHint()

        if "whois.centralnicregistry.com." in self.resolved_whois_servers and self._doCentralNic(
            serverHint, self.thisTld
        ):
            return True

        return "whois.donuts.co" in self.resolved_whois_servers and self._doDonuts(serverHint, self.thisTld)

    def _doUtf8Preparations(self) -> bool | None:
        # the display name must convert to the link name, as the library converts every lookup (IDNA2008)
        try:
            self.tld3 = domainToAscii(self.tld2)
        except WhoisInvalidDomainError as e:
            print(f"## {self.tld} {self.tld2} {e}")
            return None

        if self.tld != self.tld3:
            print(f"#SKIP {self.tld} {self.tld2} {self.tld3}")
            return True

        return False

    def _skipKnowTld(self) -> bool:
        # lookups are always punycode, so only the link name (tld) matters; unicode alias keys are not needed.
        # _privateRegistry entries too: report_stale_servers in investigateTld.py reports those whose iana
        # whois server resolves (here they printed "# MISSING" also when that server is dead)
        return self.tld in self.allKnownTldDict

    def _doNoManagerTld(self) -> bool:
        if not self.manager:
            print(f"no manager for tld: {self.tld}")
            if self.tld not in self.allKnownTldDict:
                print(f'# ZZ["{self.tld}"] = ' + '{"_privateRegistry": True} # no manager')

            return True

        return False

    def _doFoundTld(self) -> bool:
        for key, value in MM.items():
            for n in value:
                if n in self.resolved_whois_servers:
                    if self.tld not in self.allKnownTldDict:
                        print(f'ZZ["{self.tld}"] = ' + '{"_server": "' + n + '", "extend": "' + key + '"}')
                    return True
        return False

    def _doNoWhois(self) -> bool:
        if not self.registration_url and not self.whois_hint:
            print(f"{self.tld} has no whois and no reg server", file=sys.stderr)
            return True

        if not self.whois_hint:
            if self.tld not in self.allKnownTldDict:
                print(f'# ZZ["{self.tld}"] = ' + '{"_privateRegistry": True} # noWhois ')

        return not self.whois_hint

    def _do_cleanup_whois_info(self) -> bool:
        # a tld whose iana whois server is already used by other ZZ entries: suggest extending the first of them
        if self.whois_hint in self.server_hints:
            if self.tld not in self.allKnownTldDict:
                users = self.server_hints[self.whois_hint]
                x = f'{{"_server": "{self.whois_hint}", "extend": "{users[0]}"}}'
                print(f'ZZ["{self.tld}"] = {x}  # {self.whois_hint} {users}')
            return True
        return False

    @staticmethod
    def _fromDb(value: Any) -> str:
        # NULL -> ""; also reads databases made before the ianaDatabase fix,
        # where every text was stored with surrounding quotes and NULL as the text 'NULL'
        if value is None:
            return ""
        s = str(value)
        if len(s) > 1 and s[0] == "'" and s[-1] == "'":
            s = s[1:-1]
        return "" if s == "NULL" else s

    def processRow(
        self,
        row: Any,
        allTld: list[str],
        server_hints: dict[str, list[str]],
    ) -> None:
        self.allTld = allTld
        self.server_hints = server_hints

        self.row = [self._fromDb(v) for v in row]

        # ---------------------------------
        self._normalizeRow()
        if self.tld not in self.allTld:
            self.allTld.append(self.tld)

        if self.allKnownTldDict.get(self.tld) is None:
            if self.verbose:
                print(f"|{self.tld}|", file=sys.stderr)
            self._doUnknownTld()
            return

        self.thisTld = self.allKnownTldDict[self.tld]

        # run a sequence of functions are return if we have a value
        sequence = [
            self._skipSpecialResolve,
            self._doUtf8Preparations,
            self._skipKnowTld,
            self._doNoManagerTld,
            self._doFoundTld,
            self._doNoWhois,
            self._do_cleanup_whois_info,
        ]

        for n in sequence:
            if n():
                return

        if "whois.identitydigital.services" in self.resolved_whois_servers:
            return

        if "tucowsregistry.net" in self.resolved_whois_servers:
            return

        print(
            "# MISSING",
            self.tld,
            self.tld2,
            self.tld3,
            self.manager.replace("\n", ";"),
            self.whois_hint,
            self.resolved_whois_servers,
            self.registration_url,
        )
