import logging
from typing import Any

logger = logging.getLogger(__name__)


class DataResponse:
    status: bool  # if status is True we have data else a message
    data: Any
    message: str

    def __init__(
        self,
        *,
        status: bool = False,
        data: Any = None,
        message: str = "",
    ) -> None:
        self.status = status
        self.data = data
        self.message = message

    def __repr__(self) -> str:
        # data can be a large rdap dict; show only its type
        data = type(self.data).__name__ if self.data is not None else None
        return f"DataResponse(status={self.status}, message={self.message!r}, data={data})"
