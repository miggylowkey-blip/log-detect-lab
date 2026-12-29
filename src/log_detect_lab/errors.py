"""Domain errors for log-detect-lab."""


class DetectError(Exception):
    """Base error for expected detection failures."""


class ParseError(DetectError):
    """Raised when a log line cannot be parsed."""


class RuleError(DetectError):
    """Raised when a detection rule is invalid."""
