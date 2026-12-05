from __future__ import annotations


class TransportError(Exception):
    """Base class for transport-level failures."""


class ServerCrashed(TransportError):
    def __init__(self, returncode: int | None, stderr_tail: str = "", detail: str = ""):
        self.returncode = returncode
        self.stderr_tail = stderr_tail
        self.detail = detail
        super().__init__(f"server crashed (returncode={returncode}) {detail}".strip())


class RequestTimeout(TransportError):
    def __init__(self, method: str, timeout: float):
        self.method = method
        self.timeout = timeout
        super().__init__(f"request '{method}' timed out after {timeout:.1f}s")


class ProtocolViolation(TransportError):
    def __init__(self, message: str, raw: str | None = None):
        self.raw = raw
        super().__init__(message)
