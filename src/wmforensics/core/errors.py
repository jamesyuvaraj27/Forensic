"""Exception types shared across wmforensics."""


class WmForensicsError(Exception):
    """Base class for all framework errors."""


class IntegrityError(WmForensicsError):
    """Evidence, a record, or a log failed an integrity (hash) check."""


class CaseMismatchError(WmForensicsError):
    """A case database belongs to a different case than the one requested."""
