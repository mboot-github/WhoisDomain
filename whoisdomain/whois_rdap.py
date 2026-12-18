import logging
import threading
from typing import Any, cast

# import tld
import whodap

# as rdap has no concept of second level domains we will drop the import tld
# and just take the last item of the domain: domain.split('.')[-1]
from .data_response import DataResponse

logger = logging.getLogger(__name__)

# One DNSClient per trust mode, created on first use and reused:
# new_client() downloads the IANA rdap bootstrap file, so do that once per process, not per query.
_CLIENTS: dict[bool, whodap.DNSClient] = {}
_CLIENTS_LOCK = threading.Lock()


def _makeClient(*, useTruststore: bool) -> whodap.DNSClient:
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


def _getClient(*, useTruststore: bool) -> whodap.DNSClient:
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

    @classmethod
    def fld(cls, domain: str) -> str | None:
        return str(domain).split(".")[-1]

    def do_one_domain(self, domain: str) -> DataResponse:
        # any failure, including setting up the client (network, TLS), returns status False
        # so the caller can fall back to whois
        try:
            dnsc = _getClient(useTruststore=self.useTruststore)
            a = str(domain).split(".")
            dom = ".".join(a[:-1])
            xtld = a[-1]
            resp = dnsc.lookup(dom, xtld)
            return DataResponse(status=True, data=resp.to_whois_dict())
        except NotImplementedError as e:
            msg = f"Exception: {e}"
            return DataResponse(status=False, message=msg)
        except Exception as e:
            msg = f"Exception: {e}"
            return DataResponse(status=False, message=msg)

    @classmethod
    def get_registrant(cls, data: dict[str, Any]) -> tuple[str, str]:
        registrant = ""
        registrant_country = ""

        ll = [
            "registrant_email",
            "registrant_organization",
            "registrant_name",
        ]
        for k in ll:
            if not registrant and data[k]:
                registrant = data[k]
                break

        mm = [
            "registrant_address",
            "registrant_phone",
        ]
        for k in mm:
            if not registrant_country and data[k]:
                registrant_country = data[k]
                break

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

    @classmethod
    def map_data_to_whoisdomain(  # ruff: ignore[complex-structure] # is too complex
        cls,
        data: dict[str, Any],
        *,
        with_rdap_whois: bool = False,
    ) -> dict[str, Any]:
        rr: dict[str, Any] = {}
        rr["name"] = data["domain_name"]

        rr["dnssec"] = False
        if data.get("dnssec"):
            rr["dnssec"] = data["dnssec"] == "signed"

        if data["abuse_email"]:
            rr["abuse_contact"] = data["abuse_email"]

        if data["admin_email"]:
            rr["admin"] = data["admin_email"]

        if data["nameservers"]:
            rr["name_servers"] = data["nameservers"]

        if data["created_date"]:
            rr["creation_date"] = data["created_date"]

        if data["updated_date"]:
            rr["updated_date"] = data["updated_date"]

        if data["expires_date"]:
            rr["expiration_date"] = data["expires_date"]

        rr["statuses"] = []
        rr["status"] = ""
        if data["status"]:
            rr["statuses"] = data["status"]
        if len(rr["statuses"]):
            rr["status"] = rr["statuses"][0]

        rr["emails"] = cls.get_emails(data)

        rr["registrant"], rr["registrant_country"] = cls.get_registrant(data)
        rr["registrar"] = cls.get_registrar(data)

        if with_rdap_whois:
            rr["_rdap_"] = data

        return rr
