#! /usr/bin/env python3
"""Offline checks of the whoisdomain command line: short and long options give the same result."""

import shutil
import subprocess
import sys

import whoisdomain

EXE = shutil.which("whoisdomain")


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


if __name__ == "__main__":
    main()
