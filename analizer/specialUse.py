import xml.etree.ElementTree as ET  # ruff: ignore[suspicious-xml-etree-import]

import requests_cache

from osTrust import useOsTrust

# IANA Special-Use Domain Names registry (RFC 6761); the xml form of
# https://www.iana.org/assignments/special-use-domain-names/special-use-domain-names.txt
URL = "https://www.iana.org/assignments/special-use-domain-names/special-use-domain-names.xml"
NS = "{http://www.iana.org/assignments}"
CacheTime = 3600 * 24


def getSpecialUse() -> dict[str, str]:
    # name (lower case, no trailing dot, "(DEPRECATED)" dropped) -> "RFC n, RFC m"
    session = requests_cache.CachedSession(".iana_cache", backend="filesystem", expire_after=CacheTime)
    useOsTrust(session)
    response = session.get(URL, timeout=60)
    response.raise_for_status()

    root = ET.fromstring(response.content)  # ruff: ignore[suspicious-xml-element-tree-usage]
    result: dict[str, str] = {}
    for record in root.iter(f"{NS}record"):
        name = (record.findtext(f"{NS}name") or "").split()
        if not name:
            continue
        rfcs = [x.get("data", "") for x in record.findall(f"{NS}xref") if x.get("type") == "rfc"]
        result[name[0].rstrip(".").lower()] = ", ".join(f"RFC {r.removeprefix('rfc')}" for r in rfcs)
    return result
