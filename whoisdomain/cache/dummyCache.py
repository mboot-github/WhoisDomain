import logging

log = logging.getLogger(__name__)


class DummyCache:
    def __init__(
        self,
        *,
        verbose: bool = False,
    ) -> None:
        self.verbose = verbose

    def get(  # ruff: ignore[unused-self]
        self,
        keyString: str,  # ruff: ignore[unused-method-parameter]
    ) -> str | None:
        return None

    def put(  # ruff: ignore[unused-self]
        self,
        keyString: str,  # ruff: ignore[unused-method-parameter]
        data: str,
    ) -> str:
        return data
