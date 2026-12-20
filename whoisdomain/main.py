#!/usr/bin/python3

import argparse
import gc
import json
import logging
import pathlib
import re
import sys
from typing import (
    Any,
    NoReturn,
)

import whoisdomain as whois  # to be compatible with dannycork
from whoisdomain.idnDomain import domainToAscii

log = logging.getLogger(__name__)


# if we are not running as test2.py run in a simplistic way
SIMPLISTIC: bool = False
WithRedacted: bool = False

PrintJson: bool = False
Verbose: bool = False
PrintGetRawWhoisResult: bool = False
Ruleset: bool = False

Failures: dict[str, Any] = {}
IgnoreReturncode: bool = False
TestAllTld: bool = False
TestRunOnly: bool = False

WithPublicSuffix: bool = False
WithExtractServers: bool = False
WithStripHttpStatus: bool = False
WithNoIgnoreWww: bool = False

RdapOnly: bool = False
WhoisOnly: bool = False
UseTruststore: bool = False


class ResponseCleaner:
    data: str
    my_response_dict: dict[str, Any]

    def __init__(
        self,
        pathToTestFile: str,
    ):
        self.data = self.readInputFile(pathToTestFile)
        self.my_response_dict = {}

    @classmethod
    def readInputFile(
        cls,
        pathToTestFile: str,
    ) -> str:
        if not pathlib.Path(pathToTestFile).exists():
            return ""

        # switch to binary mode as that is what Popen uses; make sure the data is treated exactly the same
        return pathlib.Path(pathToTestFile).read_bytes().decode(errors="ignore")

    @classmethod
    def cleanSection(
        cls,
        section: list[str],
    ) -> list[str]:
        # cleanup any beginning and ending empty lines from the section

        if len(section) == 0:
            return section

        rr = r"^\s*$"
        n = 0  # remove empty lines from the start of section
        while re.match(rr, section[n]):
            section.pop(n)
            # n stays 0

        n = len(section) - 1  # remove empty lines from the end of the section
        while re.match(rr, section[n]):
            section.pop(n)
            n = len(section) - 1  # remove empty lines from the end of section

        return section

    def splitBodyInSections(
        self,
        body: list[str],
    ) -> list[str]:
        # split the body on empty line, cleanup all sections, remove empty sections
        # return list of body's

        sections: list[list[str]] = []
        n = 0
        sections.append([])
        for line in body:
            if re.match(r"^\s*$", line):
                n += 1
                sections.append([])
                continue
            sections[n].append(line)

        m = 0
        while m < len(sections):
            sections[m] = self.cleanSection(sections[m])
            m += 1

        # now remove empty sections and return
        sections2: list[str] = []
        m = 0
        while m < len(sections):
            if len(sections[m]) > 0:
                sections2.append("\n".join(sections[m]))
            m += 1

        return sections2

    def cleanupWhoisResponse(  # ruff: ignore[complex-structure]
        self,
        *,
        verbose: bool = False,
        with_cleanup_results: bool = False,
    ) -> tuple[str, dict[Any, Any]]:
        result = whois.cleanupWhoisResponse(
            self.data,
            verbose=verbose,
            with_cleanup_results=with_cleanup_results,
        )

        self.my_response_dict: dict[str, Any] = {
            "BodyHasSections": False,  # if this is true the body is not a list of lines but a list of sections with lines
            "Preamble": [],  # the lines telling what whois servers wwere contacted
            "Percent": [],  # lines staring with %% , often not present but may contain hints
            "Body": [],  # the body of the whois, may be in sections separated by empty lines
            "Postamble": [],  # copyright and other not relevant info for actual parsing whois
        }
        body: list[str] = []

        rr: list[str] = []
        z = result.split("\n")
        preambleSeen = False
        postambleSeen = False
        percentSeen = False
        for line in z:
            lline = line
            if not preambleSeen:
                if lline.startswith("["):
                    self.my_response_dict["Preamble"].append(lline)
                    lline = "PRE;" + lline
                    continue
                preambleSeen = True

            if preambleSeen and not percentSeen:
                if lline.startswith("%"):
                    self.my_response_dict["Percent"].append(lline)
                    lline = "PERCENT;" + lline
                    continue
                percentSeen = True

            if not postambleSeen:
                valid = [
                    "-- ",
                    ">>> ",
                    "Copyright notice",
                ]
                if lline.startswith(tuple(valid)):
                    postambleSeen = True

            if postambleSeen:
                self.my_response_dict["Postamble"].append(lline)
                lline = "POST;" + lline
                continue

            body.append(lline)

            ll = lline
            if "\t" in lline:
                ll = "TAB;" + lline  # mark lines having tabs

            if ll.endswith("\r"):
                ll = "CR;" + lline  # mark lines having CR (\r)

            rr.append(ll)

        body = self.cleanSection(body)
        self.my_response_dict["Body"] = self.splitBodyInSections(body)
        return "\n".join(rr), self.my_response_dict

    def printMe(self) -> None:
        zz = ["Preamble", "Percent", "Postamble"]
        for k in zz:
            n = 0
            for lines in self.my_response_dict[k]:
                tab = " [TAB] " if "\t" in lines else ""  # tabs are present in this section
                cr = " [CR] " if "\r" in lines else ""  # \r is present in this section
                print(k, cr, tab, lines)

        k = "Body"
        if self.my_response_dict[k]:
            for n, lines in enumerate(self.my_response_dict[k]):
                ws = " [WHITESPACE AT END] " if re.search(r"[ \t]+\r?\n", lines) else ""
                tab = " [TAB] " if "\t" in lines else ""  # tabs are present in this section
                cr = " [CR] " if "\r" in lines else ""  # \r is present in this section
                print(f"# --- {k} Section: {n} {cr}{tab}{ws}")
                print(lines)


def prepItem(d: str) -> None:
    if not PrintJson:
        print()
        print(f"test domain: <<<<<<<<<< {d} >>>>>>>>>>>>>>>>>>>>")


def xType(x: Any) -> str:
    s = f"{type(x)}"
    return s.split("'")[1]


# @profile
def testItem(d: str, pc: whois.ParameterContext) -> Any:
    w = whois.query(domain=d, pc=pc)
    gc.collect()
    return w


def testItem1(
    d: str,
) -> None:
    global \
        IgnoreReturncode, \
        Verbose, \
        PrintGetRawWhoisResult, \
        SIMPLISTIC, \
        TestAllTld, \
        TestRunOnly, \
        WithRedacted, \
        WithPublicSuffix, \
        WithExtractServers, \
        WithStripHttpStatus, \
        WithNoIgnoreWww, \
        RdapOnly, \
        WhoisOnly, \
        UseTruststore

    pc = whois.ParameterContext(
        ignore_returncode=IgnoreReturncode,
        verbose=Verbose,
        internationalized=True,
        include_raw_whois_text=PrintGetRawWhoisResult,
        simplistic=SIMPLISTIC,
        withRedacted=WithRedacted,
        withPublicSuffix=WithPublicSuffix,
        extractServers=WithExtractServers,
        stripHttpStatus=WithStripHttpStatus,
        noIgnoreWww=WithNoIgnoreWww,
        whoisOnly=WhoisOnly,
        rdapOnly=RdapOnly,
        useTruststore=UseTruststore,
        strictDates=True,  # test runs report new date formats as UnknownDateFormat
    )

    # use the new query (can also simply use q2()

    w = testItem(d=d, pc=pc)

    if w is None:
        print("None")
        print("\n", whois.get_last_raw_whois_data())
        return

    # the 3 date time items can be None if not present or a datetime string
    # dnssec is a bool
    # some strings are return as '' when empty (status)
    # statuses can be a array of one empty string if no data

    # not all values are always present it mainly depends on whet we see in the output of whois
    # if we return not None: the elements that ars always there ars domain_name , tld, dnssec

    wd = w.__dict__
    if PrintJson:
        # datetime fields (creation_date, expiration_date, updated_date, ...) as their str() form
        print(json.dumps(wd, default=str))

        return

    for k, v in wd.items():
        if SIMPLISTIC:
            ss = "%-18s "
            if isinstance(v, str):
                print((ss + "'%s'") % (k, v))
            else:
                print((ss + "%s") % (k, v))
        else:
            ss = "%-18s %-17s "
            if isinstance(v, str):
                print((ss + "'%s'") % (k, xType(v), v))
            else:
                print((ss + "%s") % (k, xType(v), v))


def errorItem(d: str, e: Any, what: str = "Generic") -> None:
    if what not in Failures:
        Failures[what] = {}
    Failures[what][d] = e

    message = f"Domain: {d}; Exception: {what}; Error: {e}"
    print(message)


def testDomains(aList: list[str]) -> None:  # ruff: ignore[complex-structure]
    for d in aList:
        # skip empty lines
        if not d:
            continue

        if len(d.strip()) == 0:
            continue

        # skip comments
        if d.strip().startswith("#"):
            continue

        # skip comments behind the domain
        dd = d.split("#")[0].strip()

        prepItem(dd)
        try:
            testItem1(dd)
        except whois.UnknownTldError as e:
            errorItem(dd, e, what="UnknownTld")
        except whois.FailedParsingWhoisOutputError as e:
            errorItem(dd, e, what="FailedParsingWhoisOutput")
        except whois.UnknownDateFormatError as e:
            errorItem(dd, e, what="UnknownDateFormat")
        except whois.WhoisCommandFailedError as e:
            errorItem(dd, e, what="WhoisCommandFailed")
        except whois.WhoisQuotaExceededError as e:
            errorItem(dd, e, what="WhoisQuotaExceeded")
        except whois.WhoisPrivateRegistryError as e:
            errorItem(dd, e, what="WhoisPrivateRegistry")
        except whois.WhoisReservedDomainError as e:
            errorItem(dd, e, what="WhoisReservedDomain")
        except whois.WhoisCommandTimeoutError as e:
            errorItem(dd, e, what="WhoisCommandTimeout")


def getTestFileOne(fPath: str, fileData: dict[str, Any]) -> None:
    # -f: any file name; the .txt filter is only for -D (getTestFilesAll)
    fileData[fPath] = []
    xx = fileData[fPath]

    with pathlib.Path(fPath).open(encoding="utf-8") as f:
        for line in f:
            ll = line.strip()
            if len(ll) == 0 or ll.startswith("#"):
                continue

            aa = re.split(r"\s+", ll)
            if aa[0] not in xx:
                xx.append(aa[0])


def getTestFilesAll(
    tDir: str,
    fileData: dict[str, Any],
) -> None:
    for item in sorted(pathlib.Path(tDir).iterdir()):
        if item.is_file() and item.name.endswith(".txt"):
            getTestFileOne(str(item), fileData)


def getAllCurrentTld() -> list[str]:
    return whois.validTlds()


def appendHintOrMeta(
    rr: list[str],
    tld: str,
) -> None:
    global TestAllTld, TestRunOnly

    if TestAllTld:
        hint = whois.getTestHint(tld)
        hint = hint or f"meta.{tld}"
        rr.append(f"{hint}")
    else:
        rr.append(f"meta.{tld}")


def appendHint(
    rr: list[str],
    tld: str,
) -> None:
    global TestAllTld, TestRunOnly

    if TestAllTld:
        hint = whois.getTestHint(tld)
        if hint:
            rr.append(f"{hint}")


def makeMetaAllCurrentTld(
    allRegex: str | None = None,
) -> list[str]:
    rr: list[str] = []
    for tld in getAllCurrentTld():
        if allRegex is None:
            appendHintOrMeta(rr, tld)
            continue

        if re.search(allRegex, tld):
            appendHintOrMeta(rr, tld)

    return rr


def makeTestAllCurrentTld(
    allRegex: str | None = None,
) -> list[str]:
    rr: list[str] = []
    for tld in getAllCurrentTld():
        if allRegex is None:
            appendHint(rr, tld)
            continue
        if re.search(allRegex, tld):
            appendHint(rr, tld)

    return rr


def rulesetKey(arg: str) -> str | None:
    # -R: the tld key for a tld or a domain (google.com -> com, www.bbc.co.uk -> co.uk, nic.рф -> рф / xn--p1ai)
    rr = whois.get_TLD_RE()
    name = arg.strip().lower().strip(".")
    if not name:
        return None
    if name in rr:
        return name
    try:
        name = domainToAscii(name)
    except whois.WhoisExceptionError:
        return None
    key = whois.filterTldToSupportedPattern(name.split("."))
    return key if key in rr else None


def ShowRuleset(arg: str) -> bool:
    # one line per key: the regex (or finder arguments) and IGNORECASE when the rule ignores case;
    # a domain gets a header line with its tld; an unknown tld: message on stderr, False
    tld = rulesetKey(arg)
    if tld is None:
        print(f"{arg}: no ruleset (tld not supported)", file=sys.stderr)
        return False
    if tld != arg.strip().lower().strip("."):
        print(f"# {arg} -> {tld}")
    rr = whois.get_TLD_RE()
    for key in sorted(rr[tld].keys()):
        value = rr[tld][key]
        if not callable(value):
            print(key, value)
            continue
        rule = getattr(value, "rule", None)
        if rule is None:
            print(key, getattr(value, "__qualname__", repr(value)).split(".")[0])
            continue
        suffix = " IGNORECASE" if getattr(value, "ignoreCase", False) else ""
        print(f"{key} {rule}{suffix}")
    return True


EPILOG = """examples:
    # two domains, verbose (on stderr)
    {name} -v -d meta.org -d meta.com

    # one domain as json, only the expiration date
    {name} -j -d google.com | jq -r .expiration_date

    # all supported tld
    {name} -a

    # the domains in a file, ignore whois cli exit codes
    {name} -I -f domains.txt

    # all *.txt files in a directory
    {name} -D lists/
"""


class CliParser(argparse.ArgumentParser):
    """An option error prints the message on stderr and the full help on stdout, exit 2."""

    def error(self, message: str) -> NoReturn:
        print(f"{self.prog}: {message}", file=sys.stderr)
        self.print_help()
        sys.exit(2)


def buildParser(name: str) -> CliParser:
    p = CliParser(
        prog=name,
        description="Whois and rdap lookup of domain names.",
        epilog=EPILOG.format(name=name),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-V", "--Version", action="store_true", help="print the build version string and exit")
    p.add_argument("-S", "--SupportedTld", action="store_true", help="print all known top level domains and exit")
    p.add_argument("-a", "--all", action="store_true", help="test all existing tld currently supported and exit")
    p.add_argument("-r", "--reg", metavar="REGEX", help="like --all, but only the tld matching the regex")
    p.add_argument("-t", "--test", action="store_true", help="like --all, but only the tld that have a test domain (_test) and only that domain")
    p.add_argument("-T", "--Testing", action="store_true", help="print the test domains (_test) of all tld and exit")
    p.add_argument(
        "-f",
        "--file",
        metavar="FILE",
        action="append",
        default=[],
        help="test all domains in the file (one domain per line; # comments and empty lines are skipped, anything after the "
        "domain is ignored); repeatable; exits after processing all the files",
    )
    p.add_argument(
        "-D",
        "--Directory",
        metavar="DIR",
        action="append",
        default=[],
        help="like -f for every file ending in .txt in the directory; repeatable; exits after processing all the dirs",
    )
    p.add_argument("-d", "--domain", metavar="DOMAIN", action="append", default=[], help="only analyze the given domain; repeatable")
    p.add_argument("-v", "--verbose", action="store_true", help="verbose output, on stderr only")
    p.add_argument("-j", "--json", action="store_true", help="print each result as json")
    p.add_argument("-I", "--IgnoreReturncode", action="store_true", help="parse the whois answer even if the whois cli exits with an error code")
    p.add_argument("-p", "--print", action="store_true", help="also print the raw output of the cli whois")
    p.add_argument(
        "-R",
        "--Ruleset",
        action="store_true",
        help="dump the ruleset for the tld of each -d (a tld or a domain) and exit; exit 1 if a tld is not supported",
    )
    p.add_argument("-C", "--Cleanup", metavar="FILE", help="run the cleanup of whois.query on the file, print it and exit")
    only = p.add_mutually_exclusive_group()
    only.add_argument("--rdapOnly", action="store_true", help="only use rdap (https); default: rdap first, whois as fallback")
    only.add_argument("--whoisOnly", action="store_true", help="only use the whois cli")
    p.add_argument(
        "--useTruststore",
        action="store_true",
        help="rdap: verify certificates with the OS trust store (truststore), for TLS-inspecting proxies whose CA fails the strict checks of Python >= 3.13",
    )
    p.add_argument("--withRedacted", action="store_true", help="also show fields the registry marks as redacted")
    p.add_argument(
        "--withPublicSuffix",
        action="store_true",
        help="add the field public_suffix (from the library 'tld', e.g. www.dublin.airport.aero -> airport.aero)",
    )
    p.add_argument(
        "--extractServers",
        action="store_true",
        help="whois: run the whois cli with --verbose and add the field servers (the whois servers queried)",
    )
    p.add_argument("--stripHttpStatus", action="store_true", help="remove the http(s)://icann.org/epp# part from the status values")
    p.add_argument("--withNoIgnoreWww", action="store_true", help="do not strip a leading www. from the domain")
    return p


def mustExist(path: str, *, isDir: bool) -> None:
    ok = pathlib.Path(path).is_dir() if isDir else pathlib.Path(path).is_file()
    if not ok:
        print(f"{path} cannot be found or is not a {'directory' if isDir else 'file'}", file=sys.stderr)
        sys.exit(101)


def unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def showFailures() -> None:
    if len(Failures):
        print("\n# ========================")
        for i in sorted(Failures.keys()):
            for j in sorted(Failures[i].keys()):
                print(i, j, Failures[i][j])


def setGlobals(args: argparse.Namespace) -> None:
    global PrintJson, Verbose, IgnoreReturncode, PrintGetRawWhoisResult, Ruleset, WithRedacted, TestAllTld, TestRunOnly, WithPublicSuffix, WithExtractServers, WithStripHttpStatus, WithNoIgnoreWww, RdapOnly, WhoisOnly, UseTruststore  # ruff: ignore[line-too-long]  # pylint: disable=line-too-long

    Verbose = args.verbose
    if Verbose:
        logging.basicConfig(level="DEBUG")
    PrintGetRawWhoisResult = args.print
    PrintJson = args.json
    IgnoreReturncode = args.IgnoreReturncode
    Ruleset = args.Ruleset
    WithExtractServers = args.extractServers
    WithStripHttpStatus = args.stripHttpStatus
    WithRedacted = args.withRedacted
    WithPublicSuffix = args.withPublicSuffix
    WithNoIgnoreWww = args.withNoIgnoreWww
    RdapOnly = args.rdapOnly
    WhoisOnly = args.whoisOnly
    UseTruststore = args.useTruststore
    # -f wins over -a / -r / -t (as with getopt when -f came last)
    TestAllTld = not args.file and (args.all or args.reg is not None or args.test)
    TestRunOnly = args.test


def runFiles(paths: list[str], *, isDir: bool) -> None:
    fileData: dict[str, Any] = {}
    for path in paths:
        if isDir:
            getTestFilesAll(path, fileData)
        else:
            getTestFileOne(path, fileData)
    for x in fileData.values():
        testDomains(x)
    showFailures()
    sys.exit(0)


def runPrintAndExit(args: argparse.Namespace) -> None:
    global TestAllTld

    # print-and-exit options, in a fixed order (getopt acted in argument order)
    if args.Version:
        print(whois.getVersion())
        sys.exit(0)

    if args.SupportedTld:
        for tld in sorted(whois.validTlds()):
            print(tld)
        sys.exit(0)

    if args.Testing:
        # print out all names of tld where we have _test
        TestAllTld = True
        for item in sorted(makeTestAllCurrentTld(None)):
            print(item)
        sys.exit(0)

    # check all paths before any lookup
    for d in args.Directory:
        mustExist(d, isDir=True)
    for f in args.file:
        mustExist(f, isDir=False)
    if args.Cleanup is not None:
        mustExist(args.Cleanup, isDir=False)

    if args.Cleanup is not None:
        rc = ResponseCleaner(args.Cleanup)
        _, _ = rc.cleanupWhoisResponse()
        rc.printMe()
        sys.exit(0)


def main() -> None:
    global SIMPLISTIC

    name: str = pathlib.Path(sys.argv[0]).name
    SIMPLISTIC = name != "test2.py"

    parser = buildParser(name)
    args = parser.parse_args()

    runPrintAndExit(args)

    setGlobals(args)
    log.debug("%s SIMPLISTIC: %s", name, SIMPLISTIC)

    domains = unique(args.domain)
    if Ruleset and domains:
        found = [ShowRuleset(domain) for domain in domains]
        sys.exit(0 if all(found) else 1)

    if TestAllTld:
        # -t: only the _test entries, not the default meta.tld
        if not TestRunOnly:
            testDomains(makeMetaAllCurrentTld(args.reg))
        else:
            testDomains(makeTestAllCurrentTld(args.reg))
        showFailures()
        sys.exit(0)

    if args.Directory:
        runFiles(unique(args.Directory), isDir=True)

    if args.file:
        runFiles(unique(args.file), isDir=False)

    if domains:
        testDomains(domains)
        showFailures()
        sys.exit(0)

    parser.print_help()  # nothing to do
    sys.exit(1)


if __name__ == "__main__":
    main()
