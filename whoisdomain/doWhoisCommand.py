import logging
from typing import (
    Any,
)

from .cache.simpleCacheWithFile import SimpleCacheWithFile
from .context.dataContext import DataContext
from .context.parameterContext import ParameterContext
from .strings.quotaStrings import QuotaStrings
from .whoisCliInterface import WhoisCliInterface

log = logging.getLogger(__name__)


# actually also whois uses cache, so if you really dont want to use cache
# you should also pass the --force-lookup flag (on linux)

# Globals in Python are global to a module, not across all modules.
# (Many people are confused by this, because in, say, C, a global is the same across all implementation files unless you explicitly make it static.)
# see: https://stackoverflow.com/questions/15959534/visibility-of-global-variables-in-imported-modules
CACHE_STUB: Any = None

# (cache_file, cache_age) of the default cache we created; None when the user set a cache with setMyCache()
_DEFAULT_CACHE_KEY: tuple[str | None, int] | None = None


def setMyCache(myCache: Any) -> None:
    global CACHE_STUB, _DEFAULT_CACHE_KEY

    if myCache:
        CACHE_STUB = myCache
        _DEFAULT_CACHE_KEY = None


def _initDefaultCache(
    pc: ParameterContext,
    #    dc: DataContext,
) -> Any:
    global CACHE_STUB, _DEFAULT_CACHE_KEY

    msg = f"CACHE_STUB {CACHE_STUB}"
    log.debug(msg)

    # a cache set with setMyCache() is always used; the default cache follows cache_file / cache_age of this query
    #   (before, the first query's values were kept for every later query)
    key = (pc.cache_file, pc.cache_age)
    if CACHE_STUB and (_DEFAULT_CACHE_KEY is None or key == _DEFAULT_CACHE_KEY):
        msg = "cache already initialized"
        log.debug(msg)
        return CACHE_STUB

    # if no cache defined init the default cache (optional with file storage based on pc)
    CACHE_STUB = SimpleCacheWithFile(
        verbose=pc.verbose,
        cache_file_path=pc.cache_file,
        cache_max_age=pc.cache_age,
    )

    _DEFAULT_CACHE_KEY = key
    msg = "initializing default cache"
    log.debug(msg)
    return CACHE_STUB


def _isCacheable(whoisStr: str | None) -> bool:
    # quota / rate limit / error answers are temporary: caching them would hide the real answer for cache_age
    #   (same tests as the parser: an "error" or quota text gives no data there)
    if not whoisStr or not whoisStr.strip():
        return False
    s = whoisStr.lower()
    if "error" in s:
        return False
    return not any(q in s for q in QuotaStrings())


def doWhoisAndReturnString(
    pc: ParameterContext,
    dc: DataContext,
    wci: WhoisCliInterface,
) -> str:
    cache = _initDefaultCache(
        pc=pc,
        # dc=dc,
    )
    keyString = ".".join(dc.dList)

    if pc.force is False:
        oldData: str | None = cache.get(keyString)
        if oldData and _isCacheable(oldData):  # also skips quota answers cached by older versions
            return str(oldData)

    wci.init()
    whoisStr = wci.executeWhoisQueryOrReturnFileData()
    if not _isCacheable(whoisStr):
        msg = f"not caching the whois answer for {keyString}: empty, error or quota"
        log.debug(msg)
        return str(whoisStr)

    return str(cache.put(keyString, whoisStr))


setMyCache(None)
