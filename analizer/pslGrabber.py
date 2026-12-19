from typing import (
    Any,
)

import requests_cache

from osTrust import useOsTrust


class PslGrabber:
    # notes: https://github.com/publicsuffix/list/wiki/Format

    URL: str = "https://publicsuffix.org/list/public_suffix_list.dat"
    CacheTime = 3600 * 24  # default 24 hours
    Session: Any = None
    cacheName = ".psl_cache"
    verbose: bool = False
    cacheBackend: str = "filesystem"

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.Session = requests_cache.CachedSession(
            self.cacheName,
            backend=self.cacheBackend,
            expire_after=self.CacheTime,  # without it requests_cache keeps responses forever
        )
        useOsTrust(self.Session)

    def getUrl(self) -> str:
        return self.URL

    def getData(
        self,
        url: str,
    ) -> Any:
        response = self.Session.get(url, timeout=60)
        response.raise_for_status()
        return response

    def ColumnsPsl(self) -> list[str]:
        return [
            "Tld",
            "Psl",
            "Level",
            "Type",
            "Comment",
        ]
