#! /usr/bin/env python3
"""Offline checks of the whoisdomain command line: short and long options, -I / --IgnoreReturncode."""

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


if __name__ == "__main__":
    main()
