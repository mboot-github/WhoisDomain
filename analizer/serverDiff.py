#! /usr/bin/env python3
"""
ZZ whois servers that differ from the IANA whois name (S28).

Step 1 (default): DNS only. Follow the CNAME chain of both names and classify:
  A same backend: one chain reaches the other name, or both end at the same canonical name
  B same addresses: no CNAME link, but the A/AAAA sets overlap
  C different: both resolve, different final names and addresses
  D IANA name does not resolve
  E ZZ name does not resolve
Step 2 (--live): for C and E (or the tlds given with --tld), ask both servers on port 43 for the
  tld's _test domain (else nic.<tld>), slowly (--delay seconds between queries to one backend),
  and save the answers in --out.
"""

import argparse
import pathlib
import socket
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from typing import Any

import dns.exception
import dns.resolver

# use the library from the parent directory
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import whoisdomain
from whoisdomain.tldDb import tld_regexpr

from investigateTld import makeResolvers

MAX_CHAIN = 10


@dataclass
class Name:
    name: str
    chain: list[str] = field(default_factory=list)  # name, cname targets ..., the last one has the addresses
    addrs: set[str] = field(default_factory=set)

    @property
    def final(self) -> str:
        return self.chain[-1] if self.chain else self.name


def norm(name: str) -> str:
    return name.strip().strip(".").lower()


def cnameOf(resolvers: list[dns.resolver.Resolver], name: str) -> str | None:
    for r in resolvers:
        try:
            ans = r.resolve(name, "CNAME")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return None
        except dns.exception.DNSException:
            continue
        return norm(str(ans[0].target))
    return None


def addrsOf(resolvers: list[dns.resolver.Resolver], name: str) -> set[str]:
    # the first resolver with an answer wins (the system resolver here can say NXDOMAIN wrongly)
    for r in resolvers:
        found: set[str] = set()
        for rtype in ("A", "AAAA"):
            try:
                found |= {str(x) for x in r.resolve(name, rtype)}
            except dns.exception.DNSException:
                continue
        if found:
            return found
    return set()


def lookup(resolvers: list[dns.resolver.Resolver], name: str) -> Name:
    n = Name(norm(name))
    cur = n.name
    n.chain.append(cur)
    for _ in range(MAX_CHAIN):
        nxt = cnameOf(resolvers, cur)
        if nxt is None or nxt in n.chain:
            break
        n.chain.append(nxt)
        cur = nxt
    n.addrs = addrsOf(resolvers, n.name)
    return n


def classify(zz: Name, iana: Name) -> str:
    if not zz.addrs:
        return "E"
    if not iana.addrs:
        return "D"
    if zz.name in iana.chain or iana.name in zz.chain or zz.final == iana.final:
        return "A"
    if zz.addrs & iana.addrs:
        return "B"
    return "C"


def differences(db: str) -> list[tuple[str, str, str, str]]:
    # (tld, zz server, iana server, test domain) for tlds whose effective ZZ _server differs from IANA
    con = sqlite3.connect(db)
    iana = {row[0]: (row[1] or "") for row in con.execute("select Link, Whois from IANA_TLD")}
    out = []
    for tld, rules in sorted(whoisdomain.get_TLD_RE().items()):
        server = rules.get("_server")
        if not server or rules.get("_privateRegistry") or "." in tld:
            continue
        iw = norm(str(iana.get(tld, "")).strip("'"))
        if not iw or iw == "null" or norm(server) == iw:
            continue
        # only the tld's own _test: an inherited one (extend com -> google.com) is not in this tld
        own = tld_regexpr.ZZ.get(tld, {}).get("_test")
        out.append((tld, norm(server), iw, str(own or f"nic.{tld}")))
    return out


def whois43(server: str, query: str, timeout: float = 15.0) -> str:
    try:
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall(f"{query}\r\n".encode())
            data = b""
            while chunk := s.recv(65536):
                data += chunk
    except OSError as e:
        return f"#ERROR {type(e).__name__}: {e}"
    return data.decode("utf-8", errors="replace")


def summary(text: str) -> str:
    if text.startswith("#ERROR"):
        return text.splitlines()[0]
    # the domain line when the server knows the domain, else the first line (often the "not found" message)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    for ln in lines:
        if ln.lower().startswith(("domain name:", "domain:")):
            return f"{len(text)} bytes, {ln[:80]}"
    return f"{len(text)} bytes, no domain line: {lines[0][:80] if lines else '(empty)'}"


def runLive(rows: list[dict[str, Any]], outDir: pathlib.Path, delay: float) -> None:
    outDir.mkdir(parents=True, exist_ok=True)
    last: dict[str, float] = {}
    for row in rows:
        for which in ("zz", "iana"):
            server = row[which]
            backend = row[f"{which}_final"]  # the delay is per backend: many names point to one
            wait = last.get(backend, 0.0) + delay - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            text = whois43(server, row["test"])
            last[backend] = time.monotonic()
            (outDir / f"{row['tld']}.{which}.{server}.txt").write_text(text, encoding="utf-8")
            row[f"{which}_live"] = summary(text)
        print(f"{row['tld']}\t{row['test']}", flush=True)
        for which in ("zz", "iana"):
            print(f"  {which:4} {row[which]}: {row[f'{which}_live']}", flush=True)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=str(pathlib.Path(__file__).resolve().parent / "IanaDb.sqlite"))
    p.add_argument("--live", action="store_true", help="step 2: port 43 queries for class C and E")
    p.add_argument("--tld", action="append", default=[], help="live check only these tlds (repeatable)")
    p.add_argument("--delay", type=float, default=5.0, help="seconds between two queries to the same server")
    p.add_argument("--out", default="serverDiff.out", help="directory for the live answers")
    args = p.parse_args()

    resolvers = makeResolvers()
    rows: list[dict[str, Any]] = []
    for tld, zzName, ianaName, test in differences(args.db):
        zz, iana = lookup(resolvers, zzName), lookup(resolvers, ianaName)
        cls = classify(zz, iana)
        rows.append(
            {
                "tld": tld,
                "zz": zzName,
                "iana": ianaName,
                "test": test,
                "class": cls,
                "zz_final": zz.final,
                "iana_final": iana.final,
            }
        )
        zzText = f"{' -> '.join(zz.chain)} {sorted(zz.addrs)[:2]}"
        ianaText = f"{' -> '.join(iana.chain)} {sorted(iana.addrs)[:2]}"
        print(f"{cls}\t{tld}\tzz {zzText}\tiana {ianaText}", flush=True)

    counts = {c: sum(1 for r in rows if r["class"] == c) for c in "ABCDE"}
    print(f"# {len(rows)} differ: " + ", ".join(f"{c}={n}" for c, n in counts.items()), flush=True)

    if args.live:
        todo = [r for r in rows if r["tld"] in args.tld] if args.tld else [r for r in rows if r["class"] in "CE"]
        runLive(todo, pathlib.Path(args.out), args.delay)


if __name__ == "__main__":
    main()
