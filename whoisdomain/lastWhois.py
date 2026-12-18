"""
Keep track of the original whois string for the last query request.

it should be rewritten to use a static class or singleton
it is re-initialized on each new request

public access is only needed fow: get_last_raw_whois_data()

"""

import logging
import threading
from typing import (
    Any,
)

from .context.parameterContext import ParameterContext

log = logging.getLogger(__name__)


# one record per thread: a query in another thread must not reset or extend the data of this thread's last query
_local = threading.local()


def _lastWhois() -> dict[str, Any]:
    if not hasattr(_local, "data"):
        _local.data = {}
    data: dict[str, Any] = _local.data
    return data


def updateLastWhois(
    dList: list[str],
    whoisStr: str,
    pc: ParameterContext,
) -> None:
    _lastWhois().setdefault("Try", []).append(
        {
            "Domain": ".".join(dList),
            "rawData": whoisStr,
            "server": pc.server,
        },
    )


def initLastWhois() -> None:
    _local.data = {"Try": []}  # init on start of query


def get_last_raw_whois_data() -> dict[str, Any]:
    # the raw whois data of the last query in the calling thread
    return _lastWhois()
