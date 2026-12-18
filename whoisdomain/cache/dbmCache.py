import dbm
import json
import logging
import time

log = logging.getLogger(__name__)


class DBMCache:
    """
    Whois answers in a dbm file; an entry expires after cache_max_age seconds (default 48 h).

    Entries are stored as json [time, data]; entries written by older versions (plain text) count as expired.
    """

    def __init__(
        self,
        dbmFile: str,
        *,
        verbose: bool = False,
        cache_max_age: int = (60 * 60 * 48),
    ) -> None:
        self.verbose = verbose
        self.dbmFile = dbmFile
        self.cache_max_age = cache_max_age

    def get(
        self,
        keyString: str,
    ) -> str | None:
        msg = f"{type(self).__name__} get: {keyString}"
        log.debug(msg)

        with dbm.open(self.dbmFile, "c") as db:
            raw = db.get(keyString, None)

        if not raw:
            return None

        try:
            stored, data = json.loads(raw.decode("utf-8"))
        except (ValueError, TypeError):  # old format without time: expired
            return None

        if not isinstance(stored, (int, float)) or not isinstance(data, str):
            return None

        if stored < time.time() - self.cache_max_age:
            return None

        return data

    def put(
        self,
        keyString: str,
        data: str,
    ) -> str:
        msg = f"{type(self).__name__} put: {keyString}"
        log.debug(msg)

        with dbm.open(self.dbmFile, "c") as db:
            db[keyString] = json.dumps([int(time.time()), data]).encode("utf-8")

        return data
