#! /usr/bin/env python3
"""
Minimal stand-in for the whois cli: `whois43.py [-h server] domain`, plain port 43.

For hosts without the whois cli (pass it as cmd: `--cmd "python3 bin/whois43.py"`).
Without -h it asks whois.iana.org for the tld's server first (one referral, no registrar referral).
Connection errors are printed like the whois cli (`connect: Connection refused`) and exit 2.
"""

import socket
import sys

TIMEOUT = 30.0


def ask(server: str, query: str) -> str:
    with socket.create_connection((server, 43), timeout=TIMEOUT) as s:
        s.sendall(f"{query}\r\n".encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    return data.decode("utf-8", errors="replace")


def ianaServer(domain: str) -> str | None:
    tld = domain.rstrip(".").rsplit(".", 1)[-1]
    for line in ask("whois.iana.org", tld).splitlines():
        if line.startswith("whois:") and line.split(":", 1)[1].strip():
            return line.split(":", 1)[1].strip()
    return None


def main(argv: list[str]) -> int:
    server = None
    args = [a for a in argv if a not in {"-v", "--verbose"}]
    if args[:1] == ["-h"] and len(args) > 1:
        server = args[1]
        args = args[2:]
    if len(args) != 1:
        print("usage: whois43.py [-h server] domain", file=sys.stderr)
        return 2
    domain = args[0]
    try:
        if server is None:
            server = ianaServer(domain)
            if server is None:
                print(f"No whois server is known for this kind of object: {domain}")
                return 1
        print(f"[Querying {server}]\n[{server}]")
        # like the whois cli: English answer from JPRS
        query = f"{domain}/e" if server == "whois.jprs.jp" else domain
        sys.stdout.write(ask(server, query))
    except TimeoutError:
        print("connect: Connection timed out", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"connect: {e.strerror or e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
