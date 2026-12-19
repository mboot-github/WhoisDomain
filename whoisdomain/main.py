#!/usr/bin/python3

import gc
import getopt
import json
import logging
import pathlib
import re
import sys
from typing import (
    Any,
)

import whoisdomain as whois  # to be compatible with dannycork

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
    if not pathlib.Path(fPath).is_file():  # only files
        return

    if not fPath.endswith(".txt"):  # ending in .txt
        return

    bName = fPath[:-4]
    fileData[bName] = []
    xx = fileData[bName]

    with pathlib.Path(fPath).open(encoding="utf-8") as f:
        for line in f:
            ll = line.strip()
            if len(ll) == 0 or ll.startswith("#"):
                continue

            aa = re.split(r"\s+", ll)
            if aa[0] not in xx:
                xx.append(aa[0])

    return


def getTestFilesAll(
    tDir: str,
    fileData: dict[str, Any],
) -> None:
    for item in pathlib.Path(tDir).iterdir():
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


def ShowRuleset(tld: str) -> None:
    rr = whois.get_TLD_RE()
    if tld in rr:
        for key in sorted(rr[tld].keys()):
            rule = f"{rr[tld][key]}"
            if "re.compile" in rule:
                rule = rule.split("re.compile(")[1]
                rule = rule.split(", re.IGNORECASE)")[0]
            print(key, rule, "IGNORECASE")


def usage() -> None:
    name = pathlib.Path(sys.argv[0]).name

    print(f"""
{name}
    [ -h | --help ]
        print this text and exit

    [ -V | --Version ]
        print the build version string
        and exit

    [ -S | --SupportedTld ]
        print all known top level domains
        and exit

    [ -a | --all ]
        test all existing tld currently supported
        and exit

    [ -r <regex> | --reg <regex> ]
        like --all, but only the tld matching the regex

    [ -t | --test ]
        like --all, but only the tld that have a test domain (_test) and only that domain

    [ -T | --Testing ]
        print the test domains (_test) of all tld and exit

    [ -f <filename> | --file <filename> ]
        use the named file to test all domains (one domain per line)
        lines starting with # or empty lines are skipped, anything after the domain is ignored
        the option can be repeated to specify more then one file
        exits after processing all the files

    [ -D <directory> | --Directory <directory> ]
        use the named directory, and use all files ending in .txt as files containing domains
        files are processed as in the -f option so comments and empty lines are skipped
        the option can be repeated to specify more then one directory
        exits after processing all the dirs

    [ -d <domain> | --domain <domain> ]
        only analyze the given domains
        the option can be repeated to specify more domain's

    [ -v | --verbose ]
        set verbose to True,
        verbose output will be printed on stderr only

    [ -j | --json ]
        print each result as json

    [ -I | --IgnoreReturncode ]
        parse the whois answer even if the whois cli exits with an error code

    [ -p | --print ]
        also print text containing the raw output of the cli whois

    [ -R | --Ruleset ]
        dump the ruleset for the requested tld and exit
        should be combined with -d to specify tld's

    [ -C <file> | --Cleanup <file> ]
        read the input file specified and run the same cleanup as in whois.query,
        then exit

    [ --rdapOnly | --whoisOnly ]
        only use rdap (https) or only use the whois cli; default: rdap first, whois as fallback

    [ --useTruststore ]
        rdap: verify certificates with the OS trust store (truststore),
        for TLS-inspecting proxies whose CA fails the strict checks of Python >= 3.13

    [ --withRedacted ]
        also show fields the registry marks as redacted

    [ --withPublicSuffix ]
        add the field public_suffix (from the library 'tld', e.g. www.dublin.airport.aero -> airport.aero)

    [ --extractServers ]
        whois: run the whois cli with --verbose and add the field servers (the whois servers queried)

    [ --stripHttpStatus ]
        remove the http(s)://icann.org/epp# part from the status values

    [ --withNoIgnoreWww ]
        do not strip a leading www. from the domain

    # two domains, verbose (on stderr)
    example: {name} -v -d meta.org -d meta.com

    # one domain as json, only the expiration date
    example: {name} -j -d google.com | jq -r .expiration_date

    # all supported tld
    example: {name} -a

    # the domains in a file, ignore whois cli exit codes
    example: {name} -I -f domains.txt

    # all *.txt files in a directory
    example: {name} -D lists/
""")


def showFailures() -> None:
    if len(Failures):
        print("\n# ========================")
        for i in sorted(Failures.keys()):
            for j in sorted(Failures[i].keys()):
                print(i, j, Failures[i][j])


def main() -> None:  # ruff: ignore[complex-structure, too-many-statements]
    global PrintJson, Verbose, IgnoreReturncode, PrintGetRawWhoisResult, Ruleset, SIMPLISTIC, WithRedacted, TestAllTld, TestRunOnly, WithPublicSuffix, WithExtractServers, WithStripHttpStatus, WithNoIgnoreWww, RdapOnly, WhoisOnly, UseTruststore  # ruff: ignore[line-too-long]  # pylint: disable=line-too-long

    name: str = pathlib.Path(sys.argv[0]).name
    SIMPLISTIC = True
    if name == "test2.py":
        SIMPLISTIC = False

    try:
        opts, _ = getopt.getopt(
            sys.argv[1:],
            "TtjRSpvVIhaf:d:D:r:C:",
            [
                "help",
                "Testing",
                "test",
                "json",
                "Ruleset",
                "SupportedTld",
                "print",
                "verbose",
                "Version",
                "IgnoreReturncode",
                "all",
                "file=",
                "Directory=",
                "domain=",
                "reg=",
                "Cleanup=",
                "withRedacted",
                "withPublicSuffix",
                "extractServers",
                "stripHttpStatus",
                "withNoIgnoreWww",
                "rdapOnly",
                "whoisOnly",
                "useTruststore",
            ],
        )
    except getopt.GetoptError as e:
        print(f"{name}: {e}", file=sys.stderr)
        usage()
        sys.exit(2)

    allRegex: str | None = None  # from all supported tld process only the ones matching this regex

    directory: str | None = None
    dirs: list[str] = []

    filename: str | None = None
    files: list[str] = []

    domain: str | None = None
    domains: list[str] = []

    fileData: dict[str, Any] = {}

    for opt, arg in opts:
        if opt in {"-S", "--SupportedTld"}:
            for tld in sorted(whois.validTlds()):
                print(tld)
            sys.exit(0)

        if opt in {"-V", "--Version"}:
            print(whois.getVersion())
            sys.exit(0)

        if opt in {"-h", "--help"}:
            usage()
            sys.exit(0)

        if opt in {"-a", "--all"}:
            TestAllTld = True

        if opt in {"-r", "--reg"}:
            TestAllTld = True
            allRegex = str(arg)

        if opt in {"-v", "--verbose"}:
            Verbose = True
            logging.basicConfig(level="DEBUG")

        if opt in {"-p", "--print"}:
            PrintGetRawWhoisResult = True

        if opt in {"-j", "--json"}:
            PrintJson = True

        if opt in {"-I", "--IgnoreReturncode"}:
            IgnoreReturncode = True

        if opt in {"-T", "--Testing"}:
            # print out all names of tld where we have _test
            TestAllTld = True
            rr = makeTestAllCurrentTld(None)
            for item in sorted(rr):
                print(item)
            sys.exit(0)

        if opt in {"-t", "--test"}:
            # collect all _test entries defined and only run those,
            # o not run the default meta.tld
            TestAllTld = True
            TestRunOnly = True

        if opt in {"-R", "--Ruleset"}:
            Ruleset = True

        if opt in {"-D", "--Directory"}:
            directory = arg
            isDir = pathlib.Path(directory).is_dir()
            if not isDir:
                print(f"{directory} cannot be found or is not a directory", file=sys.stderr)
                sys.exit(101)

        if opt in {"-C", "--Cleanup"}:
            inFile = arg
            isFile = pathlib.Path(arg).is_file()
            if not isFile:
                print(f"{inFile} cannot be found or is not a file", file=sys.stderr)
                sys.exit(101)

            rc = ResponseCleaner(inFile)
            _, _ = rc.cleanupWhoisResponse()
            rc.printMe()
            sys.exit(0)

        if opt in {"-f", "--file"}:  # a set
            filename = arg
            isFile = pathlib.Path(filename).is_file()
            if not isFile:
                print(f"{filename} cannot be found or is not a file", file=sys.stderr)
                sys.exit(101)

            if filename not in files:
                files.append(filename)
                TestAllTld = False

        if opt in {"-d", "--domain"}:  # set
            domain = arg
            if domain not in domains:
                domains.append(domain)

        if opt == "--extractServers":
            WithExtractServers = True

        if opt == "--stripHttpStatus":
            WithStripHttpStatus = True

        if opt == "--withRedacted":
            WithRedacted = True

        if opt == "--withPublicSuffix":
            WithPublicSuffix = True

        if opt == "--withNoIgnoreWww":
            WithNoIgnoreWww = True

        if opt == "--rdapOnly":
            RdapOnly = True

        if opt == "--whoisOnly":
            WhoisOnly = True

        if opt == "--useTruststore":
            UseTruststore = True

    msg = f"{name} SIMPLISTIC: {SIMPLISTIC}"
    log.debug(msg)

    if Ruleset and domains:
        for domain in domains:
            ShowRuleset(domain)
        sys.exit(0)

    if TestAllTld:
        if not TestRunOnly:
            testDomains(makeMetaAllCurrentTld(allRegex))
        else:
            testDomains(makeTestAllCurrentTld(allRegex))

        showFailures()
        sys.exit(0)

    if dirs:
        fileData = {}
        for dName in dirs:
            getTestFilesAll(dName, fileData)
        for x in fileData.values():
            testDomains(x)
        showFailures()
        sys.exit(0)

    if files:
        fileData = {}
        for testFile in files:
            getTestFileOne(testFile, fileData)
        for x in fileData.values():
            testDomains(x)
        showFailures()
        sys.exit(0)

    if domains:
        testDomains(domains)
        showFailures()
        sys.exit(0)

    usage()  # nothing to do
    sys.exit(1)


if __name__ == "__main__":
    main()
