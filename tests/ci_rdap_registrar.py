#! /usr/bin/env python3
"""Offline checks for the registrar fallback on raw rdap data (no network)."""

import sys

from whoisdomain.whois_rdap import WhoisRdap, countryToCode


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


REDACTED_ADR = ["", "", "REDACTED FOR PRIVACY", "REDACTED FOR PRIVACY", "CA", "REDACTED FOR PRIVACY", ""]


def adr(params: dict[str, object], value: list[str]) -> list[object]:
    return ["adr", params, "text", value]


def countries(entities: list[object]) -> tuple[str, str]:
    data: dict[str, object] = {"registrar_name": "x"}
    WhoisRdap.add_registrar_from_raw(data, {"entities": entities})
    return str(data["registrant_country"]), str(data["registrar_country"])


COUNTRY_CASES: list[tuple[str, list[object], tuple[str, str]]] = [
    (
        "cc param kept while address redacted (gTLD); CA is a state, not Canada",
        [{"roles": ["registrant"], "vcardArray": vcard(adr({"cc": "US"}, REDACTED_ADR))}],
        ("US", ""),
    ),
    (
        "registrar country separate from registrant",
        [
            {"roles": ["registrant"], "vcardArray": vcard(adr({}, REDACTED_ADR))},
            {"roles": ["registrar"], "vcardArray": vcard(adr({"cc": "FR"}, ["", "", "x", "Paris", "", "75001", ""]))},
        ],
        ("", "FR"),
    ),
    (
        "country name only (.fi)",
        [{"roles": ["registrant"], "vcardArray": vcard(adr({}, ["", "", "1600 Amphitheatre", "Mountain View", "", "94043", "United States of America"]))}],
        ("US", ""),
    ),
    ("jscontact countryCode (.kr)", [{"roles": ["registrant"], "jscontact_card": {"addresses": {"a": {"countryCode": "kr"}}}}], ("KR", "")),
    ("jscontact country name", [{"roles": ["registrant"], "jscontact_card": {"addresses": {"a": {"country": "Türkiye"}}}}], ("TR", "")),
    ("unknown name gives empty", [{"roles": ["registrant"], "vcardArray": vcard(adr({}, ["", "", "", "", "", "", "Atlantis"]))}], ("", "")),
    ("no registrant/registrar (.uk redacted, .no)", [{"roles": ["technical"], "vcardArray": vcard(adr({"cc": "NO"}, REDACTED_ADR))}], ("", "")),
]

CODE_CASES: list[tuple[object, str]] = [
    ("US", "US"),
    ("us", "US"),
    ("USA", "US"),
    ("NLD", "NL"),
    ("United States of America", "US"),
    ("  united   kingdom ", "GB"),
    ("UK", "GB"),
    ("Korea, Republic of", "KR"),
    ("South Korea", "KR"),
    ("Cote d'Ivoire", "CI"),
    ("Côte d'Ivoire", "CI"),
    ("Iceland", "IS"),
    ("EU", "EU"),
    ("XX", ""),
    ("REDACTED FOR PRIVACY", ""),
    ("", ""),
    (None, ""),
]


def check(label: str, got: object, expected: object) -> int:
    ok = got == expected
    print(f"{'ok  ' if ok else 'FAIL'} {label}: got={got!r} expected={expected!r}")
    return 0 if ok else 1


def main() -> int:
    failed = 0
    for label, whodap_name, entities, expected in CASES:
        failed += check(label, run(whodap_name, entities), expected)
    for label, entities, expected in COUNTRY_CASES:
        failed += check(label, countries(entities), expected)
    for value, expected in CODE_CASES:
        failed += check(f"countryToCode({value!r})", countryToCode(value), expected)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
