import datetime as dt
import logging
import threading
from typing import TYPE_CHECKING, Any, cast

from .data_response import DataResponse
from .exceptions import UnknownDateFormatError
from .handleDateStrings import str_to_date
from .helpers import filterTldToSupportedPattern
from .strings.countryCodes import ALPHA2, ALPHA3_TO_ALPHA2, NAME_TO_ALPHA2
from .strings.ignoreStrings import isIgnoredValue

if TYPE_CHECKING:
    import whodap

logger = logging.getLogger(__name__)

# One DNSClient per trust mode, created on first use and reused:
# new_client() downloads the IANA rdap bootstrap file, so do that once per process, not per query.
# whodap (and httpx2) are imported on first use: about 50 ms of the package import time.
_CLIENTS: dict[bool, "whodap.DNSClient"] = {}
_CLIENTS_LOCK = threading.Lock()

# vcardArray is ["vcard", [items]]; each item is [name, params, type, value]
_VCARD_ARRAY_LEN = 2
_VCARD_ITEM_LEN = 4
# vCard adr value: [pobox, ext, street, locality, region, code, country]
_VCARD_ADR_COUNTRY = 6


def countryToCode(value: Any) -> str:
    # ISO 3166-1 alpha-2 code for a country code (alpha-2/alpha-3) or name, "" if unknown
    if not isinstance(value, str):
        return ""
    v = " ".join(value.strip().strip(".").split())
    if not v:
        return ""
    up = v.upper()
    if up in ALPHA2 or up == "EU":  # EU: not ISO 3166-1, but used for .eu
        return up
    if up in ALPHA3_TO_ALPHA2:
        return ALPHA3_TO_ALPHA2[up]
    return NAME_TO_ALPHA2.get(v.lower(), "")


def _makeClient(*, useTruststore: bool) -> "whodap.DNSClient":
    import whodap  # ruff: ignore[import-outside-top-level]

    if not useTruststore:
        return cast("whodap.DNSClient", whodap.DNSClient.new_client())

    # Verify with the OS trust store (truststore is a dependency of httpcore2, so it is always present).
    # Needed behind TLS-inspecting proxies whose CA certificates fail the strict X.509 checks of Python >= 3.13.
    import ssl  # ruff: ignore[import-outside-top-level]

    import httpx2  # ruff: ignore[import-outside-top-level]
    import truststore  # ruff: ignore[import-outside-top-level]

    httpxClient = httpx2.Client(
        verify=truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
        follow_redirects=True,
        timeout=10,
    )
    try:
        client = cast("whodap.DNSClient", whodap.DNSClient.new_client(httpx_client=httpxClient))
    except Exception:
        httpxClient.close()
        raise
    return client


def _getClient(*, useTruststore: bool) -> "whodap.DNSClient":
    with _CLIENTS_LOCK:
        client = _CLIENTS.get(useTruststore)
        if client is None:
            # on failure nothing is cached, so the next query tries again
            client = _makeClient(useTruststore=useTruststore)
            _CLIENTS[useTruststore] = client
        return client


class WhoisRdap:
    def __init__(self, *, useTruststore: bool = False) -> None:
        self.useTruststore = useTruststore

    def do_one_domain(self, domain: str) -> DataResponse:
        # any failure, including setting up the client (network, TLS), returns status False
        # so the caller can fall back to whois
        try:
            dnsc = _getClient(useTruststore=self.useTruststore)
            a = str(domain).split(".")
            dom = ".".join(a[:-1])
            xtld = a[-1]
            resp = dnsc.lookup(dom, xtld)
            # keys are WHOISKeys (a str Enum), so plain str keys address the same entries
            data = cast("dict[str, Any]", resp.to_whois_dict())
            self.add_registrar_from_raw(data, resp.to_dict())
            return DataResponse(status=True, data=data)
        except NotImplementedError as e:
            msg = f"Exception: {e}"
            return DataResponse(status=False, message=msg)
        except Exception as e:
            msg = f"Exception: {e}"
            return DataResponse(status=False, message=msg)

    # registries fill the registrar entity in different ways; whodap only reads the vCard "fn",
    # so look at the raw response ourselves for what it misses.

    @classmethod
    def _entities_with_role(cls, entities: Any, role: str) -> list[dict[str, Any]]:
        # entities having this role, also when nested inside another entity
        found: list[dict[str, Any]] = []
        if not isinstance(entities, list):
            return found
        for e in entities:
            if not isinstance(e, dict):
                continue
            if role in (e.get("roles") or []):
                found.append(e)
            found.extend(cls._entities_with_role(e.get("entities"), role))
        return found

    @classmethod
    def _name_from_vcard(cls, entity: dict[str, Any]) -> str:
        # vcardArray: ["vcard", [[name, params, type, value], ...]]; prefer "fn", then "org"
        vcard = entity.get("vcardArray")
        if not (isinstance(vcard, list) and len(vcard) == _VCARD_ARRAY_LEN and isinstance(vcard[1], list)):
            return ""
        values: dict[str, str] = {}
        for item in vcard[1]:
            if not (isinstance(item, list) and len(item) >= _VCARD_ITEM_LEN and item[0] in {"fn", "org"}):
                continue
            v = item[3]
            if isinstance(v, list):  # org can be structured: [org, unit, ...]
                v = " ".join(str(x) for x in v if x)
            if isinstance(v, str) and v.strip():
                values.setdefault(item[0], v.strip())
        return values.get("fn") or values.get("org") or ""

    @classmethod
    def _name_from_jscontact(cls, entity: dict[str, Any]) -> str:
        # JSContact card (RFC 9553, rdap-jscontact), used e.g. by .kr instead of a vCard
        card = entity.get("jscontact_card")
        if not isinstance(card, dict):
            return ""
        name = card.get("name")
        if isinstance(name, dict) and isinstance(name.get("full"), str) and name["full"].strip():
            return str(name["full"]).strip()
        orgs = card.get("organizations")
        if isinstance(orgs, dict):
            for org in orgs.values():
                if isinstance(org, dict) and isinstance(org.get("name"), str) and org["name"].strip():
                    return str(org["name"]).strip()
        return ""

    @classmethod
    def _iana_id(cls, entity: dict[str, Any]) -> str:
        for pid in entity.get("publicIds") or []:
            if not isinstance(pid, dict):
                continue
            if str(pid.get("type", "")).strip().lower() == "iana registrar id" and pid.get("identifier"):
                return str(pid["identifier"]).strip()
        return ""

    @classmethod
    def _country_from_vcard(cls, entity: dict[str, Any], names: list[Any]) -> str:
        # vCard adr parameter "cc" (often kept when the address itself is redacted); collect country names
        vcard = entity.get("vcardArray")
        if not (isinstance(vcard, list) and len(vcard) == _VCARD_ARRAY_LEN and isinstance(vcard[1], list)):
            return ""
        for item in vcard[1]:
            if not (isinstance(item, list) and len(item) >= _VCARD_ITEM_LEN and item[0] == "adr"):
                continue
            params = item[1] if isinstance(item[1], dict) else {}
            code = countryToCode(params.get("cc"))
            if code:
                return code
            value = item[3]
            if isinstance(value, list) and len(value) > _VCARD_ADR_COUNTRY:
                names.append(value[_VCARD_ADR_COUNTRY])
        return ""

    @classmethod
    def _country_from_jscontact(cls, entity: dict[str, Any], names: list[Any]) -> str:
        # JSContact addresses countryCode; collect country names
        card = entity.get("jscontact_card")
        addresses = card.get("addresses") if isinstance(card, dict) else None
        if not isinstance(addresses, dict):
            return ""
        for adr in addresses.values():
            if not isinstance(adr, dict):
                continue
            code = countryToCode(adr.get("countryCode"))
            if code:
                return code
            names.append(adr.get("country"))
        return ""

    @classmethod
    def _country_from_entity(cls, entity: dict[str, Any]) -> str:
        # ISO 3166-1 alpha-2: explicit codes first (vCard cc, JSContact countryCode), then country names mapped to a code
        names: list[Any] = []
        code = cls._country_from_vcard(entity, names) or cls._country_from_jscontact(entity, names)
        if code:
            return code
        for name in names:
            code = countryToCode(name)
            if code:
                return code
        return ""

    @classmethod
    def _first_country(cls, raw: dict[str, Any], role: str) -> str:
        for entity in cls._entities_with_role(raw.get("entities"), role):
            code = cls._country_from_entity(entity)
            if code:
                return code
        return ""

    @classmethod
    def add_registrar_from_raw(cls, data: dict[str, Any], raw: dict[str, Any]) -> None:
        # whodap drops what we add here:
        #   registrar_name when whodap found none, registrar_iana_id,
        #   registrant_country and registrar_country as ISO 3166-1 alpha-2 ("" when not published)
        data["registrant_country"] = cls._first_country(raw, "registrant")
        data["registrar_country"] = cls._first_country(raw, "registrar")
        data["registrar_iana_id"] = ""
        for entity in cls._entities_with_role(raw.get("entities"), "registrar"):
            if not data.get("registrar_name"):
                name = cls._name_from_vcard(entity) or cls._name_from_jscontact(entity)
                if name:
                    data["registrar_name"] = name
            if not data["registrar_iana_id"]:
                data["registrar_iana_id"] = cls._iana_id(entity)

    @staticmethod
    def _withoutRedacted(data: dict[str, Any], *, withRedacted: bool) -> dict[str, Any]:
        if withRedacted:
            return data
        # like whois (where such lines are dropped): a contact value that is a privacy / redaction placeholder
        #   ("REDACTED FOR PRIVACY", "Data Protected", ...) counts as not published
        keys = (
            "registrant_organization",
            "registrant_name",
            "registrant_email",
            "registrar_name",
            "registrar_email",
            "registrar_phone",
            "abuse_email",
            "admin_email",
            "billing_email",
            "technical_email",
        )
        clean = data.copy()
        for k in keys:
            v = clean.get(k)
            if isinstance(v, str) and isIgnoredValue(v):
                clean[k] = None
        return clean

    @classmethod
    def get_registrant(cls, data: dict[str, Any]) -> tuple[str, str]:
        registrant = ""

        # same preference as whois (registrant_organization first); the email only as a last resort
        ll = [
            "registrant_organization",
            "registrant_name",
            "registrant_email",
        ]
        for k in ll:
            if not registrant and data.get(k):
                registrant = data[k]
                break

        # only a real country code, never the (often redacted) address or a phone number
        registrant_country = data.get("registrant_country") or ""

        return registrant, registrant_country

    @classmethod
    def get_registrar(cls, data: dict[str, Any]) -> str:
        # prefer the name; email/phone only as a last resort identifier
        ll = [
            "registrar_name",
            "registrar_email",
            "registrar_phone",
        ]
        for k in ll:
            if data.get(k):
                return str(data[k])

        return ""

    @classmethod
    def get_emails(cls, data: dict[str, Any]) -> list[str]:
        r: list[str] = []
        email_fields: list[str] = [
            "abuse_email",
            "admin_email",
            "billing_email",
            "registrant_email",
            "registrar_email",
            "technical_email",
        ]
        for k in email_fields:
            if data[k] and "@" in data[k]:
                email = str(data[k])
                if email not in r:
                    r.append(email)

        return r

    @staticmethod
    def _toNaiveUtc(value: Any) -> dt.datetime | None:
        # whodap returns a naive datetime ("...Z"), an aware one ("+02:00") or the string when no format matched;
        #   whois results are naive UTC: make rdap the same, so the two can be compared and sorted
        if isinstance(value, dt.datetime):
            if value.tzinfo is None:
                return value
            return value.astimezone(dt.UTC).replace(tzinfo=None)
        if isinstance(value, str) and value:
            try:
                return str_to_date(value)
            except UnknownDateFormatError as e:
                msg = f"rdap date set to None: {e}"
                logger.warning(msg)
        return None

    @staticmethod
    def _tld(name: str) -> str:
        # same as whois: the supported pattern (co.uk, com.tr), else the last label
        labels = name.split(".")
        return filterTldToSupportedPattern(labels) or labels[-1]

    @classmethod
    def map_data_to_whoisdomain(
        cls,
        data: dict[str, Any],
        *,
        with_rdap_whois: bool = False,
        withRedacted: bool = False,
    ) -> dict[str, Any]:
        rr: dict[str, Any] = {}
        raw = data  # _rdap_ keeps the answer as it came
        data = cls._withoutRedacted(data, withRedacted=withRedacted)
        # registries send ldhName as they store it (Verisign: GOOGLE.COM); whois results are lower case
        rr["name"] = str(data["domain_name"] or "").lower()
        rr["tld"] = cls._tld(rr["name"]) if rr["name"] else ""

        rr["dnssec"] = False
        if data.get("dnssec"):
            rr["dnssec"] = data["dnssec"] == "signed"

        if data["abuse_email"]:
            rr["abuse_contact"] = data["abuse_email"]

        if data["admin_email"]:
            rr["admin"] = data["admin_email"]

        if data["nameservers"]:
            rr["name_servers"] = sorted({str(ns).lower() for ns in data["nameservers"]})

        for src, dst in (("created_date", "creation_date"), ("updated_date", "updated_date"), ("expires_date", "expiration_date")):
            if data[src]:
                rr[dst] = cls._toNaiveUtc(data[src])

        rr["statuses"] = []
        rr["status"] = ""
        if data["status"]:
            rr["statuses"] = data["status"]
        if len(rr["statuses"]):
            rr["status"] = rr["statuses"][0]

        rr["emails"] = cls.get_emails(data)

        rr["registrant"], rr["registrant_country"] = cls.get_registrant(data)
        rr["registrar"] = cls.get_registrar(data)
        rr["registrar_iana_id"] = data.get("registrar_iana_id") or ""
        rr["registrar_country"] = data.get("registrar_country") or ""

        if with_rdap_whois:
            rr["_rdap_"] = raw

        return rr
