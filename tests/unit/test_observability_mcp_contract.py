"""Unit tests for the shared Observability MCP protocol contract."""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from ai_incident_commander.application import log_query_policy
from ai_incident_commander.application import observability_mcp_contract as contract
from ai_incident_commander.application import observability_mcp_server as server
from ai_incident_commander.infrastructure import loki_client


@pytest.fixture
def result() -> contract.LogsSearchResult:
    return contract.LogsSearchResult(
        service_name="checkout",
        start=datetime(2026, 11, 30, 11, 45, tzinfo=UTC),
        end=datetime(2026, 11, 30, 12, 0, tzinfo=UTC),
        entries=[
            contract.SanitizedLogEntry(
                timestamp_ns=1796039700000000000,
                line="Synthetic redacted log entry",
            ),
        ],
        limit_reached=False,
    )


def test_server_reexports_shared_response_models() -> None:
    assert server.SanitizedLogEntry is contract.SanitizedLogEntry
    assert server.LogsSearchResult is contract.LogsSearchResult


def test_protocol_error_codes_remain_compatible() -> None:
    assert server.OBS_ACCESS_DENIED == contract.OBS_ACCESS_DENIED == -32070
    assert server.OBS_BACKEND_TRANSIENT == contract.OBS_BACKEND_TRANSIENT == -32071
    assert server.OBS_BACKEND_REJECTED == contract.OBS_BACKEND_REJECTED == -32072
    assert server.OBS_INVALID_BACKEND_RESPONSE == contract.OBS_INVALID_BACKEND_RESPONSE == -32073


def test_log_search_result_json_round_trip(
    result: contract.LogsSearchResult,
) -> None:
    serialized = result.model_dump_json()

    restored = contract.LogsSearchResult.model_validate_json(serialized)

    assert restored == result


def test_log_search_result_structured_content_round_trip(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")

    restored = contract.LogsSearchResult.model_validate(payload)

    assert restored == result


def test_log_search_result_rejects_unexpected_fields(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")
    payload["tenant_id"] = "unexpected-tenant"

    with pytest.raises(ValidationError):
        contract.LogsSearchResult.model_validate(payload)


def test_log_entry_rejects_unexpected_fields() -> None:
    with pytest.raises(ValidationError):
        contract.SanitizedLogEntry.model_validate(
            {
                "timestamp_ns": 1796039700000000000,
                "line": "Synthetic redacted log entry",
                "labels": {"service_name": "checkout"},
            }
        )


def _validate_payload(
    result: contract.LogsSearchResult,
    payload: object,
    *,
    limit: int = 100,
) -> contract.LogsSearchResult:
    return contract.validate_logs_search_result(
        payload,
        expected_service=result.service_name,
        expected_start=result.start,
        expected_end=result.end,
        expected_limit=limit,
    )


def test_strict_response_accepts_valid_payload(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")

    assert _validate_payload(result, payload) == result


def test_strict_response_accepts_empty_entries(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")
    payload["entries"] = []

    validated = _validate_payload(result, payload)

    assert validated.entries == []
    assert validated.limit_reached is False


@pytest.mark.parametrize(
    "payload",
    [None, [], "invalid-response", 123],
)
def test_strict_response_rejects_invalid_envelope(
    result: contract.LogsSearchResult,
    payload: object,
) -> None:
    with pytest.raises(contract.InvalidObservabilityMcpResponseError):
        _validate_payload(result, payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("service_name", "another-service"),
        ("service_name", 123),
        ("start", "2026-11-30T11:46:00Z"),
        ("end", "2026-11-30T12:01:00Z"),
        ("start", "2026-11-30T11:45:00"),
        ("start", "2026-11-30T12:45:00+01:00"),
        ("start", 1796039100),
        ("start", "2026-11-30T11:45:00.0000001Z"),
        ("end", "invalid-timestamp"),
        ("limit_reached", "false"),
        ("limit_reached", 0),
        ("limit_reached", True),
        ("tenant_id", "unexpected-tenant"),
        ("entries", None),
        ("entries", {}),
        ("entries", ["invalid-entry"]),
    ],
)
def test_strict_response_rejects_invalid_fields(
    result: contract.LogsSearchResult,
    field: str,
    value: object,
) -> None:
    payload = result.model_dump(mode="json")
    payload[field] = value

    with pytest.raises(contract.InvalidObservabilityMcpResponseError):
        _validate_payload(result, payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("timestamp_ns", "1796039700000000000"),
        ("timestamp_ns", 1796039700000000000.0),
        ("timestamp_ns", True),
        ("timestamp_ns", -1),
        ("timestamp_ns", 1796039099999999999),
        ("timestamp_ns", 1796040000000000000),
        ("line", 123),
        ("line", None),
        ("line", "x" * 8193),
        ("line", "\ud800"),
        ("labels", {"service_name": "checkout"}),
    ],
)
def test_strict_response_rejects_invalid_log_entry(
    result: contract.LogsSearchResult,
    field: str,
    value: object,
) -> None:
    payload = result.model_dump(mode="json")
    payload["entries"][0][field] = value

    with pytest.raises(contract.InvalidObservabilityMcpResponseError):
        _validate_payload(result, payload)


@pytest.mark.parametrize(
    "timestamp_ns",
    [
        1796039100000000000,
        1796039999999999999,
    ],
)
def test_strict_response_accepts_valid_timestamp_boundaries(
    result: contract.LogsSearchResult,
    timestamp_ns: int,
) -> None:
    payload = result.model_dump(mode="json")
    payload["entries"][0]["timestamp_ns"] = timestamp_ns

    validated = _validate_payload(result, payload)

    assert validated.entries[0].timestamp_ns == timestamp_ns


def test_strict_response_accepts_maximum_log_length(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")
    payload["entries"][0]["line"] = "x" * 8192

    validated = _validate_payload(result, payload)

    assert len(validated.entries[0].line) == 8192


def test_strict_response_rejects_excess_entries(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")
    payload["entries"] *= 2

    with pytest.raises(contract.InvalidObservabilityMcpResponseError):
        _validate_payload(result, payload, limit=1)


def test_strict_response_requires_limit_flag_at_limit(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")

    with pytest.raises(contract.InvalidObservabilityMcpResponseError):
        _validate_payload(result, payload, limit=1)


def test_strict_response_accepts_consistent_limit_flag(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")
    payload["limit_reached"] = True

    validated = _validate_payload(result, payload, limit=1)

    assert validated.limit_reached is True


def test_strict_response_does_not_mutate_input(
    result: contract.LogsSearchResult,
) -> None:
    payload = result.model_dump(mode="json")
    original = result.model_dump(mode="json")

    _validate_payload(result, payload)

    assert payload == original


def test_strict_response_error_does_not_expose_payload(
    result: contract.LogsSearchResult,
) -> None:
    canary = "synthetic-sensitive-response-canary"

    payload: dict[str, Any] = result.model_dump(mode="json")
    payload["unexpected_field"] = canary

    with pytest.raises(contract.InvalidObservabilityMcpResponseError) as exc_info:
        _validate_payload(result, payload)

    assert canary not in str(exc_info.value)


def test_log_query_policy_uses_shared_protocol_limits() -> None:
    assert log_query_policy.MAX_LOG_QUERY_WINDOW is contract.MAX_LOG_QUERY_WINDOW
    assert log_query_policy.MAX_LOG_QUERY_ENTRIES == contract.MAX_LOG_QUERY_ENTRIES
    assert log_query_policy.LogQueryPolicy().limit_per_service == contract.MAX_LOG_QUERY_ENTRIES


def test_loki_client_uses_shared_protocol_limits() -> None:
    assert loki_client.MAX_QUERY_WINDOW is contract.MAX_LOG_QUERY_WINDOW
    assert loki_client.MAX_QUERY_ENTRIES == contract.MAX_LOG_QUERY_ENTRIES
    assert loki_client.MAX_LOG_LINE_LENGTH == contract.MAX_LOG_LINE_LENGTH
    assert server.MAX_LOG_LINE_LENGTH == contract.MAX_LOG_LINE_LENGTH
    assert server.MAX_LOG_QUERY_ENTRIES == contract.MAX_LOG_QUERY_ENTRIES
