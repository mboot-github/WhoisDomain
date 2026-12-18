#! /usr/bin/env python3
"""Offline checks for the registrar fallback on raw rdap data (no network)."""

import sys

from whoisdomain.whois_rdap import WhoisRdap


def vcard(*items: list[object]) -> list[object]:
    return ["vcard", [["version", {}, "text", "4.0"], *items]]


def run(whodap_name: str | None, entities: list[object]) -> tuple[str, str]:
    data: dict[str, object] = {"registrar_name": whodap_name, "registrar_email": None, "registrar_phone": None}
    WhoisRdap.add_registrar_from_raw(data, {"entities": entities})
    return WhoisRdap.get_registrar(data), str(data["registrar_iana_id"])


IANA = [{"type": "IANA Registrar ID", "identifier": "292"}]

CASES: list[tuple[str, str | None, list[object], tuple[str, str]]] = [
    (
        "whodap name kept, iana id added",
        "Markmonitor Inc.",
        [{"roles": ["registrar"], "vcardArray": vcard(["fn", {}, "text", "Markmonitor Inc."]), "publicIds": IANA}],
        ("Markmonitor Inc.", "292"),
    ),
    (
        "vcard org only",
        None,
        [{"roles": ["registrar"], "vcardArray": vcard(["org", {}, "text", "Org Only Ltd"])}],
        ("Org Only Ltd", ""),
    ),
    (
        "vcard structured org",
        None,
        [{"roles": ["registrar"], "vcardArray": vcard(["org", {}, "text", ["Big Corp", "Domains"]])}],
        ("Big Corp Domains", ""),
    ),
    (
        "jscontact name.full (.kr)",
        None,
        [{"roles": ["registrar"], "jscontact_card": {"name": {"full": "Gabia, Inc."}, "organizations": {"org": {"name": "X"}}}}],
        ("Gabia, Inc.", ""),
    ),
    (
        "jscontact organizations only",
        None,
        [{"roles": ["registrar"], "jscontact_card": {"organizations": {"org": {"name": "Only Org"}}}}],
        ("Only Org", ""),
    ),
    (
        "nested registrar entity",
        None,
        [{"roles": ["registrant"], "entities": [{"roles": ["registrar"], "vcardArray": vcard(["fn", {}, "text", "Nested"])}]}],
        ("Nested", ""),
    ),
    ("no registrar entity (.fi, .br)", None, [{"roles": ["registrant"], "vcardArray": vcard(["fn", {}, "text", "Owner"])}], ("", "")),
    ("malformed entities", None, [None, "x", {"roles": ["registrar"], "vcardArray": "bad", "publicIds": ["bad"]}], ("", "")),
]


def main() -> int:
    failed = 0
    for label, whodap_name, entities, expected in CASES:
        got = run(whodap_name, entities)
        ok = got == expected
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {label}: got={got} expected={expected}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
