"""Shared protocol contracts for read-only Observability MCP operations."""

from datetime import UTC, datetime, timedelta
from re import fullmatch

from pydantic import BaseModel, ConfigDict, ValidationError

MAX_LOG_QUERY_WINDOW = timedelta(hours=1)
MAX_LOG_QUERY_ENTRIES = 100
MAX_LOG_LINE_LENGTH = 8192

# Application-specific JSON-RPC server error codes.
OBS_ACCESS_DENIED = -32070
OBS_BACKEND_TRANSIENT = -32071
OBS_BACKEND_REJECTED = -32072
OBS_INVALID_BACKEND_RESPONSE = -32073


class InvalidObservabilityMcpResponseError(RuntimeError):
    """An untrusted MCP response violates the expected log search contract."""


class SanitizedLogEntry(BaseModel):
    """A redacted log entry returned by the Observability MCP server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    timestamp_ns: int
    line: str


class LogsSearchResult(BaseModel):
    """Only redacted log content; never tenant IDs or untrusted stream labels."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    service_name: str
    start: datetime
    end: datetime
    entries: list[SanitizedLogEntry]
    limit_reached: bool


def _parse_utc_timestamp(value: object) -> datetime:
    """Parse an explicit UTC timestamp from the MCP JSON response."""
    if (
        not isinstance(value, str)
        or fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
            r"T[0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:\.[0-9]{1,6})?(?:Z|\+00:00)",
            value,
        )
        is None
    ):
        raise InvalidObservabilityMcpResponseError("Invalid MCP response timestamp.")

    try:
        return datetime.fromisoformat(value).astimezone(UTC)
    except ValueError:
        raise InvalidObservabilityMcpResponseError("Invalid MCP response timestamp.") from None


def _unix_ns(timestamp: datetime) -> int:
    delta = timestamp - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000


def validate_logs_search_result(
    payload: object,
    *,
    expected_service: str,
    expected_start: datetime,
    expected_end: datetime,
    expected_limit: int,
) -> LogsSearchResult:
    """Validate an untrusted MCP response against the original request."""

    if (
        expected_start.utcoffset() != timedelta(0)
        or expected_end.utcoffset() != timedelta(0)
        or not expected_start < expected_end
        or expected_end - expected_start > MAX_LOG_QUERY_WINDOW
    ):
        raise ValueError("Invalid expected log query window.")

    if type(expected_limit) is not int or not 1 <= expected_limit <= MAX_LOG_QUERY_ENTRIES:
        raise ValueError("Invalid expected log query limit.")

    if not isinstance(payload, dict):
        raise InvalidObservabilityMcpResponseError("Missing or invalid MCP structured content.")

    raw_entries = payload.get("entries")

    if (
        not isinstance(raw_entries, list)
        or len(raw_entries) > expected_limit
        or not all(isinstance(entry, dict) for entry in raw_entries)
    ):
        raise InvalidObservabilityMcpResponseError("Invalid MCP log entries.")

    normalized = dict(payload)
    normalized["start"] = _parse_utc_timestamp(payload.get("start"))
    normalized["end"] = _parse_utc_timestamp(payload.get("end"))

    try:
        result = LogsSearchResult.model_validate(
            normalized,
            strict=True,
        )
    except ValidationError:
        raise InvalidObservabilityMcpResponseError(
            "MCP log response schema validation failed."
        ) from None

    if result.service_name != expected_service:
        raise InvalidObservabilityMcpResponseError(
            "MCP response service does not match the request."
        )

    if result.start != expected_start or result.end != expected_end:
        raise InvalidObservabilityMcpResponseError(
            "MCP response window does not match the request."
        )

    start_ns = _unix_ns(expected_start)
    end_ns = _unix_ns(expected_end)

    for entry in result.entries:
        if entry.timestamp_ns < 0 or not start_ns <= entry.timestamp_ns < end_ns:
            raise InvalidObservabilityMcpResponseError(
                "MCP log timestamp is outside the requested window."
            )

        if len(entry.line) > MAX_LOG_LINE_LENGTH:
            raise InvalidObservabilityMcpResponseError("MCP log entry exceeds the maximum length.")

        try:
            entry.line.encode("utf-8")
        except UnicodeEncodeError:
            raise InvalidObservabilityMcpResponseError(
                "MCP log entry contains invalid Unicode."
            ) from None

    if result.limit_reached != (len(result.entries) == expected_limit):
        raise InvalidObservabilityMcpResponseError("MCP response limit flag is inconsistent.")

    return result
