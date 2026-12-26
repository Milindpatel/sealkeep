"""Domain errors. Each maps to one HTTP status in the API layer."""

from __future__ import annotations


class SealkeepError(Exception):
    status = 500

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class InvalidRequest(SealkeepError):
    status = 400


class PermissionDenied(SealkeepError):
    status = 403

    def __init__(self, message: str = "permission denied") -> None:
        super().__init__(message)


class NotFound(SealkeepError):
    status = 404


class Conflict(SealkeepError):
    status = 409


class Sealed(SealkeepError):
    status = 503

    def __init__(self, message: str = "sealkeep is sealed") -> None:
        super().__init__(message)


class NotInitialized(SealkeepError):
    status = 501

    def __init__(self, message: str = "sealkeep is not initialized") -> None:
        super().__init__(message)


class AuditFailure(SealkeepError):
    """Raised when the audit log cannot be written: requests fail closed."""

    status = 503
