#! /usr/bin/env python3
"""Minimal live lookup for CI: one well-known domain, with retries."""

import sys
import time

import whoisdomain

DOMAIN = "google.com"
TRIES = 3
WAIT = 10


def main() -> int:
    for attempt in range(1, TRIES + 1):
        try:
            d = whoisdomain.query(DOMAIN, timeout=30)
        except Exception as e:  # ruff: ignore[catch-exception-or-base-exception]
            print(f"attempt {attempt}: {type(e).__name__}: {e}")
        else:
            if d and d.name == DOMAIN and d.expiration_date and d.registrar:
                print(f"ok: {d.name} registrar={d.registrar} expires={d.expiration_date} via={d.__lookup__}")
                return 0
            print(f"attempt {attempt}: unexpected result: {d and d.__dict__}")
        if attempt < TRIES:
            time.sleep(WAIT)
    return 1


if __name__ == "__main__":
    sys.exit(main())
