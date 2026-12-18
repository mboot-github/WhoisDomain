import logging
import time

log = logging.getLogger(__name__)

# expired entries are dropped on every PRUNE_EVERY-th put (a long-running process would otherwise only grow)
PRUNE_EVERY = 100


class SimpleCacheBase:
    def __init__(
        self,
        *,
        verbose: bool = False,
        cache_max_age: int = (60 * 60 * 48),
    ) -> None:
        self.verbose = verbose
        self.memCache: dict[str, tuple[float, str]] = {}
        self.cache_max_age: int = cache_max_age
        self._puts: int = 0

    def _isExpired(self, stored: float) -> bool:
        return stored < (time.time() - self.cache_max_age)

    def prune(self) -> None:
        # remove every expired entry
        for k in [k for k, v in self.memCache.items() if self._isExpired(v[0])]:
            del self.memCache[k]

    def put(
        self,
        keyString: str,
        data: str,
    ) -> str:
        # store the currentTime and data tuple (time, data)
        self.memCache[keyString] = (
            int(time.time()),
            data,
        )
        self._puts += 1
        if self._puts % PRUNE_EVERY == 0:
            self.prune()
        return data

    def get(
        self,
        keyString: str,
    ) -> str | None:
        cData = self.memCache.get(keyString)
        if cData is None:
            return None

        if self._isExpired(cData[0]):
            del self.memCache[keyString]
            return None

        return cData[1]
