#! /usr/bin/env python3
"""
Live check of the `_test` domains (not in CI: it asks hundreds of whois servers).

For every tld with its own `_test` in tld_regexpr.ZZ (private registries skipped), query that domain
whois only (no rdap) and flag answers the parser no longer understands: exception, None, no name, no dates.
testdata is a snapshot: a registry format change keeps bin/test.sh green; this check sees it (sg, kz).

Queries to one server are spaced (--gap, longer for known rate limiters); servers are interleaved.
A domain shared by several tlds (same server) is asked once.

Also the domains of testdata/DOMAINS.txt (--file): tlds without their own _test (kz).

usage: bin/liveTestCheck.py [--tld REGEX] [--gap S] [--timeout S] [--cmd CMD] [--file F] [--out DIR] [--limit N]
  --cmd "python3 bin/whois43.py"   on a host without the whois cli (plain port 43)
  --out DIR                        report.tsv + the raw answer of each domain
exit 0: nothing flagged; 1: something flagged (timeouts / refused are listed but do not count as flagged).
"""

import argparse
import collections
import pathlib
import re
import sys
import time
from typing import Any

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import whoisdomain  # ruff: ignore[module-import-not-at-top-of-file]
from whoisdomain.tldDb.tld_regexpr import ZZ  # ruff: ignore[module-import-not-at-top-of-file]

# tlds whose whois answer has no dates (Plan.md); also their IDN aliases via `extend`
KNOWN_NO_DATES = {"nl", "be", "at", "jp", "bg", "lu", "om", "qa", "lv", "sa", "ae", "dz"}
# IDN aliases that answer in the layout of a date-less tld but extend com (bg, dz, sa)
KNOWN_NO_DATES |= {"xn--90ae", "xn--lgbbat1ad8j", "xn--mgberp4a5d4ar"}
# seconds between two queries to one server (default --gap otherwise)
SLOW_SERVERS = {"whois.hkirc.hk": 75.0}
# not a parser problem: the server did not answer (may be rate limiting, never "dead" on this alone)
NOT_FLAGGED = {"WhoisCommandTimeoutError", "WhoisCommandFailedError", "WhoisQuotaExceededError"}


def selectTlds(tldRegex: str | None) -> dict[tuple[str, str], list[str]]:
    # (domain, server) -> tlds; only tlds with their own _test (an inherited one is not a domain of the tld)
    jobs: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
    for tld, v in ZZ.items():
        if tld.startswith("_") or not isinstance(v, dict) or not v.get("_test") or v.get("_privateRegistry"):
            continue
        if tldRegex and not re.search(tldRegex, tld):
            continue
        jobs[v["_test"], v.get("_server") or ""].append(tld)
    return dict(jobs)


def addFileDomains(jobs: dict[tuple[str, str], list[str]], files: list[pathlib.Path], tldRegex: str | None) -> None:
    # domains from files (testdata/DOMAINS.txt: one per line, # comments): covers tlds without their own _test (kz)
    for f in files:
        for line in f.read_text().splitlines():
            domain = line.split("#")[0].strip().lower()
            if not domain:
                continue
            tld = whoisdomain.filterTldToSupportedPattern(domain.split("."))
            if tld is None or tld not in ZZ or ZZ[tld].get("_privateRegistry"):
                print(f"# skip {domain}: tld not supported or private", file=sys.stderr)
                continue
            if tldRegex and not re.search(tldRegex, tld):
                continue
            key = (domain, ZZ[tld].get("_server") or "")
            if tld not in jobs.setdefault(key, []):
                jobs[key].append(tld)


def knownNoDates(tlds: list[str]) -> bool:
    return any(t in KNOWN_NO_DATES or ZZ[t].get("extend") in KNOWN_NO_DATES for t in tlds)


def serverKey(job: tuple[str, str], jobs: dict[tuple[str, str], list[str]]) -> str:
    # no _server: the whois cli picks the server per tld
    return job[1] or f"(default {jobs[job][0]})"


def schedule(jobs: dict[tuple[str, str], list[str]]) -> list[tuple[str, str]]:
    # round robin over servers: one server is not asked twice in a row while others wait
    byServer: dict[str, list[tuple[str, str]]] = collections.defaultdict(list)
    for j in sorted(jobs):
        byServer[serverKey(j, jobs)].append(j)
    out: list[tuple[str, str]] = []
    queues = sorted(byServer.values(), key=len, reverse=True)
    while any(queues):
        out.extend(q.pop(0) for q in queues if q)
    return out


def classify(w: Any, tlds: list[str]) -> tuple[str, str]:
    if w is None:
        return "NONE", "query returned None"
    if not getattr(w, "name", None):
        return "NO_NAME", ""
    dates = [getattr(w, k, None) for k in ("creation_date", "expiration_date", "updated_date")]
    if not any(dates):
        if knownNoDates(tlds):
            return "ok", "no dates (known)"
        return "NO_DATES", ""
    missing = [k for k, d in zip(("creation", "expiration", "updated"), dates, strict=True) if not d]
    return "ok", ("no " + "/".join(missing)) if missing else ""


def query(domain: str, tlds: list[str], args: argparse.Namespace) -> tuple[str, str, str]:
    pc = whoisdomain.ParameterContext(
        whoisOnly=True,
        internationalized=True,
        strictDates=True,  # new date formats show up as UnknownDateFormatError
        timeout=args.timeout,
        cmd=args.cmd,
        force=True,  # no cache: a live check
    )
    try:
        w = whoisdomain.query(domain, pc=pc)
        status, detail = classify(w, tlds)
    except whoisdomain.WhoisExceptionError as e:
        name = type(e).__name__
        status, detail = (name if name in NOT_FLAGGED else f"ERR_{name}"), str(e).splitlines()[0][:160]
    tries = whoisdomain.get_last_raw_whois_data().get("Try", [])
    raw = "\n".join(f"### server {t.get('server')}\n{t.get('rawData', '')}" for t in tries)
    return status, detail, raw


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--tld", help="only tlds matching this regex")
    p.add_argument("--gap", type=float, default=15.0, help="seconds between queries to one server (default 15)")
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--cmd", default="whois", help='whois command, e.g. "python3 bin/whois43.py"')
    p.add_argument("--out", type=pathlib.Path, help="directory for report.tsv and raw answers")
    p.add_argument(
        "--file",
        type=pathlib.Path,
        action="append",
        help="more domains, one per line (default: testdata/DOMAINS.txt; give --file /dev/null for none)",
    )
    p.add_argument("--limit", type=int, default=0, help="stop after N domains (0: all)")
    args = p.parse_args()

    jobs = selectTlds(args.tld)
    addFileDomains(jobs, args.file or [REPO / "testdata" / "DOMAINS.txt"], args.tld)
    order = schedule(jobs)
    if args.limit:
        order = order[: args.limit]
    if args.out:
        (args.out / "raw").mkdir(parents=True, exist_ok=True)
    print(f"# {len(order)} domains, {len({serverKey(j, jobs) for j in order})} servers", file=sys.stderr)

    lastAsked: dict[str, float] = {}
    rows: list[tuple[str, str, str, str, str]] = []
    for i, (domain, server) in enumerate(order, 1):
        tlds = jobs[domain, server]
        key = serverKey((domain, server), jobs)
        wait = lastAsked.get(key, 0.0) + SLOW_SERVERS.get(server, args.gap) - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        status, detail, raw = query(domain, tlds, args)
        lastAsked[key] = time.monotonic()
        row = (status, ",".join(tlds), domain, key, detail)
        rows.append(row)
        print(f"{i:4} " + "\t".join(row), flush=True)
        if args.out and raw:
            (args.out / "raw" / domain).write_text(raw)

    flagged = [r for r in rows if r[0] != "ok" and r[0] not in NOT_FLAGGED]
    counts = collections.Counter(r[0] for r in rows)
    print("\n# summary: " + ", ".join(f"{k} {n}" for k, n in counts.most_common()))
    if flagged:
        print("# flagged (parser):")
        for r in flagged:
            print("  " + "\t".join(r))
    if args.out:
        (args.out / "report.tsv").write_text("status\ttlds\tdomain\tserver\tdetail\n" + "".join("\t".join(r) + "\n" for r in rows))
    return 1 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
