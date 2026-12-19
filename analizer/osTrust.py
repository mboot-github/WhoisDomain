import ssl
from typing import Any

import requests
import truststore
from requests.adapters import HTTPAdapter


class OsTrustAdapter(HTTPAdapter):
    # Verify https with the OS trust store (truststore) instead of certifi.
    # Behind a TLS-inspecting proxy whose CA is not RFC 5280 strict, Python >= 3.13 with certifi fails with
    # "Basic Constraints of CA cert not marked critical"; urllib3 adds VERIFY_X509_STRICT to its own context,
    # so give it a ready context (truststore.inject_into_ssl() alone is not enough). Elsewhere: same result.
    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        kwargs["ssl_context"] = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        super().init_poolmanager(*args, **kwargs)


def useOsTrust(session: requests.Session) -> None:
    session.mount("https://", OsTrustAdapter())
