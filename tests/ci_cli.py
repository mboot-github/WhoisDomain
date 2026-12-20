#! /usr/bin/env python3
"""Offline checks of the whoisdomain command line: short and long options, -I / --IgnoreReturncode, argparse (S25), -R and -f (S26), -R with a domain (S27)."""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

import whoisdomain

EXE = shutil.which("whoisdomain")
REPO = pathlib.Path(__file__).resolve().parent.parent


def run(*args: str) -> str:
    if EXE is None:
        print("FAIL: whoisdomain command not found on PATH")
        sys.exit(1)
    # fixed command and options from this file, no untrusted input
    r = subprocess.run([EXE, *args], capture_output=True, text=True, timeout=60, check=False)  # ruff: ignore[subprocess-without-shell-equals-true]
    if r.returncode != 0:
        print(f"FAIL: whoisdomain {' '.join(args)} exit {r.returncode}: {r.stderr.strip()}")
        sys.exit(1)
    return r.stdout.strip()


def checkIgnoreReturncode() -> None:
    """
    Check -I with a whois cli that prints a valid answer but exits 2: an error without -I, parsed with -I.

    Runs test2.py (not simplistic, so a failing whois raises) with a fake whois first on PATH.
    """
    answer = REPO / "testdata" / "google.com" / "input"
    with tempfile.TemporaryDirectory() as d:
        fake = pathlib.Path(d) / "whois"
        fake.write_text(f"#!/bin/sh\ncat '{answer}'\nexit 2\n")
        fake.chmod(0o755)
        env = {**os.environ, "PATH": f"{d}{os.pathsep}{os.environ['PATH']}"}
        for opts, wantError in (([], True), (["-I"], False), (["--IgnoreReturncode"], False)):
            cmd = [sys.executable, str(REPO / "test2.py"), "--whoisOnly", *opts, "-d", "google.com"]
            # fixed command and options from this file, no untrusted input
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False, env=env)  # ruff: ignore[subprocess-without-shell-equals-true]
            out = r.stdout + r.stderr
            gotError = "WhoisCommandFailed" in out
            parsed = "'google.com'" in out
            if gotError != wantError or parsed == wantError:
                print(f"FAIL: test2.py {' '.join(opts) or '(no -I)'}: error={gotError} parsed={parsed}\n{out[:2000]}")
                sys.exit(1)
    print("ok: whois exit 2 -> WhoisCommandFailed without -I; parsed with -I / --IgnoreReturncode")


def checkExitCodes() -> None:
    """-h / --help: usage on stdout, exit 0; unknown option: message on stderr, exit 2; no option: exit 1."""
    for args, want in ((["-h"], 0), (["--help"], 0), (["--noSuchOption"], 2), ([], 1)):
        # fixed command and options from this file, no untrusted input
        r = subprocess.run([str(EXE), *args], capture_output=True, text=True, timeout=60, check=False)  # ruff: ignore[subprocess-without-shell-equals-true]
        if r.returncode != want or "--help" not in r.stdout:
            print(f"FAIL: whoisdomain {' '.join(args)}: exit {r.returncode} (expected {want}), usage shown: {'--help' in r.stdout}")
            sys.exit(1)
    print("ok: -h / --help exit 0, unknown option exit 2, no option exit 1")


def runTest2(*args: str) -> tuple[int, str, str]:
    """
    Run test2.py --whoisOnly on the saved answers in testdata/ (no network).

    Returns:
        exit code, stdout, stderr

    """
    env = {**os.environ, "TEST_WHOIS_PYTHON": str(REPO / "testdata")}
    cmd = [sys.executable, str(REPO / "test2.py"), "--whoisOnly", *args]
    # fixed command and options from this file, no untrusted input
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False, env=env)  # ruff: ignore[subprocess-without-shell-equals-true]
    return r.returncode, r.stdout, r.stderr


def tested(out: str) -> list[str]:
    """
    Find the domains test2.py looked up.

    Returns:
        the domains, in order

    """
    return [line.split("<<<<<<<<<< ")[1].split(" >")[0] for line in out.splitlines() if line.startswith("test domain:")]


def expect(what: str, got: object, want: object) -> None:
    if got != want:
        print(f"FAIL: {what}: got {got!r}, expected {want!r}")
        sys.exit(1)


def checkArgparse() -> None:
    """S25: -D works, -f / -d repeatable and deduplicated, -r regex, rdapOnly + whoisOnly exclusive, prefixes, extra words."""
    with tempfile.TemporaryDirectory() as d:
        lists = pathlib.Path(d)
        (lists / "a.txt").write_text("google.com\n# comment\n\nnic.sx  anything after the domain\n")
        (lists / "b.txt").write_text("google.nl\n")
        (lists / "c.lst").write_text("example.com\n")  # not .txt: skipped by -D

        rc, out, _ = runTest2("-D", d)
        expect("-D rc", rc, 0)
        expect("-D domains", sorted(tested(out)), ["google.com", "google.nl", "nic.sx"])

        rc, out, _ = runTest2("-f", str(lists / "a.txt"), "--file", str(lists / "b.txt"), "-f", str(lists / "a.txt"))
        expect("-f repeated", (rc, tested(out)), (0, ["google.com", "nic.sx", "google.nl"]))

        rc, out, _ = runTest2("-a", "-f", str(lists / "b.txt"))
        expect("-a with -f (file wins)", (rc, tested(out)), (0, ["google.nl"]))

        rc, out, _ = runTest2("-d", "google.com", "--domain", "nic.sx", "-d", "google.com")
        expect("-d repeated", (rc, tested(out)), (0, ["google.com", "nic.sx"]))

        rc, out, _ = runTest2("-t", "-r", "^(sx|win)$")
        expect("-t -r regex", (rc, tested(out)), (0, ["nic.sx", "nic.win"]))

        (lists / "d.lst").write_text("google.nl\n")
        rc, out, _ = runTest2("-f", str(lists / "d.lst"))
        expect("-f file not ending in .txt (S26.2)", (rc, tested(out)), (0, ["google.nl"]))

        for opt in ("-D", "-f"):
            rc, _, _ = runTest2(opt, str(lists / "missing"))
            expect(f"{opt} missing path rc", rc, 101)

        rc, _, _ = runTest2("-f", d)
        expect("-f directory rc (S26.2)", rc, 101)

    rc, _, err = runTest2("--rdapOnly", "-d", "google.com")
    expect("--rdapOnly with --whoisOnly rc", rc, 2)
    if "not allowed with" not in err:
        print(f"FAIL: --rdapOnly --whoisOnly: no message on stderr: {err!r}")
        sys.exit(1)

    rc, _, _ = runTest2("google.com")
    expect("extra word rc", rc, 2)

    expect("--Vers (prefix of --Version)", run("--Vers"), whoisdomain.getVersion())
    print("ok: -D, -f / -d repeated, -a with -f, -t -r, -f .lst, missing path / -f dir 101, rdapOnly + whoisOnly exit 2, extra word exit 2, --Vers")


def runRc(*args: str) -> tuple[int, str, str]:
    """
    Run whoisdomain without failing on a non-zero exit.

    Returns:
        exit code, stdout, stderr

    """
    # fixed command and options from this file, no untrusted input
    r = subprocess.run([str(EXE), *args], capture_output=True, text=True, timeout=60, check=False)  # ruff: ignore[subprocess-without-shell-equals-true]
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def checkRuleset() -> None:
    """S26.1, S27: -R shows the regex of each key, no function repr; a domain maps to its tld; unknown tld exit 1."""
    out = run("-R", "-d", "com")
    if "<function" in out:
        print(f"FAIL: -R -d com shows a function repr:\n{out}")
        sys.exit(1)
    lines = out.splitlines()
    want = ["_test google.com", "domain_name Domain Name[ \\t]*:(?:[ \\t]*|[ \\t]*\\n[ \\t]+)(\\S[^\\n]*) IGNORECASE"]
    for w in want:
        if w not in lines:
            print(f"FAIL: -R -d com lacks line {w!r}:\n{out}")
            sys.exit(1)
    out = run("-R", "-d", "at")
    if "_split split on \\n\\n IGNORECASE" not in out.splitlines() or "registrant findFirst " not in out:
        print(f"FAIL: -R -d at: _split or findFirst rule not shown:\n{out}")
        sys.exit(1)

    com = run("-R", "-d", "com")
    expect("-R -d COM", run("-R", "-d", "COM"), com)
    expect("-R -d google.com", run("-R", "-d", "google.com"), f"# google.com -> com\n{com}")
    couk = run("-R", "-d", "co.uk")
    expect("-R -d www.bbc.co.uk", run("-R", "-d", "www.bbc.co.uk"), f"# www.bbc.co.uk -> co.uk\n{couk}")
    rf = run("-R", "-d", "xn--p1ai")
    expect("-R -d nic.рф", run("-R", "-d", "nic.рф"), f"# nic.рф -> xn--p1ai\n{rf}")

    rc, out, err = runRc("-R", "-d", "foo.unknowntld")
    expect("-R unknown tld", (rc, out, err), (1, "", "foo.unknowntld: no ruleset (tld not supported)"))
    rc, out, err = runRc("-R", "-d", "com", "-d", "unknowntld")
    expect("-R com + unknown tld", (rc, out, err), (1, com, "unknowntld: no ruleset (tld not supported)"))

    expect("filterTldToSupportedPattern one label", whoisdomain.filterTldToSupportedPattern(["com"]), "com")
    expect("filterTldToSupportedPattern unknown", whoisdomain.filterTldToSupportedPattern(["nope"]), None)
    print("ok: -R regex / finder arguments; domain -> tld header, COM, co.uk, IDN; unknown tld exit 1; one-label filter")


def main() -> None:
    version = whoisdomain.getVersion()
    for opt in ("-V", "--Version"):
        got = run(opt)
        if got != version:
            print(f"FAIL: whoisdomain {opt} printed {got!r}, expected {version!r}")
            sys.exit(1)

    short, long_ = run("-S"), run("--SupportedTld")
    tlds = short.splitlines()
    if short != long_ or "com" not in tlds:
        print(f"FAIL: -S ({len(tlds)} lines) and --SupportedTld ({len(long_.splitlines())} lines) differ or lack 'com'")
        sys.exit(1)

    print(f"ok: -V / --Version = {version}; -S / --SupportedTld = {len(tlds)} tlds")

    checkExitCodes()
    checkIgnoreReturncode()
    checkArgparse()
    checkRuleset()


if __name__ == "__main__":
    main()
