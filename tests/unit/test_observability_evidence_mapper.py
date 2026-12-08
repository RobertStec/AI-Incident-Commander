"""Unit tests for deterministic mapping of validated MCP log results."""

from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from uuid import UUID

import pytest

from ai_incident_commander.application.observability_evidence_mapper import map_logs_to_evidence
from ai_incident_commander.application.observability_mcp_contract import (
    LogsSearchResult,
    SanitizedLogEntry,
    validate_logs_search_result,
)
from ai_incident_commander.domain.evidence import Evidence, EvidenceType

INCIDENT_ID = UUID(int=1)
COLLECTION_ID = UUID(int=2)
START = datetime(2026, 11, 30, 11, 45, tzinfo=UTC)
END = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
COLLECTED_AT = END + timedelta(minutes=5)
TIMESTAMP_NS = 1796039700123456789
LINE = '{"http_status":500,"redacted":true}'


def _entry(timestamp_ns: int = TIMESTAMP_NS, line: str = LINE) -> SanitizedLogEntry:
    return SanitizedLogEntry(timestamp_ns=timestamp_ns, line=line)


def _result(
    entries: list[SanitizedLogEntry],
    *,
    service: str = "checkout",
    limit: int = 100,
) -> LogsSearchResult:
    result = LogsSearchResult(
        service_name=service,
        start=START,
        end=END,
        entries=entries,
        limit_reached=len(entries) == limit,
    )
    return validate_logs_search_result(
        result.model_dump(mode="json"),
        expected_service=service,
        expected_start=START,
        expected_end=END,
        expected_limit=limit,
    )


def _map(
    result: LogsSearchResult,
    *,
    incident_id: UUID = INCIDENT_ID,
    collection_id: UUID = COLLECTION_ID,
    collected_at: datetime = COLLECTED_AT,
) -> list[Evidence]:
    return map_logs_to_evidence(
        result,
        incident_id=incident_id,
        collection_id=collection_id,
        collected_at=collected_at,
    )


def test_mapping_preserves_provenance_and_nanosecond_precision() -> None:
    (item,) = _map(_result([_entry()], limit=1))

    assert item.incident_id == INCIDENT_ID
    assert item.evidence_type is EvidenceType.LOG
    assert item.source == "observability_mcp"
    assert item.service_name == "checkout"
    assert item.summary == LINE
    assert item.content_hash == sha256(LINE.encode("utf-8")).hexdigest()
    assert "blank_log_line" not in item.metadata
    assert item.observed_at == datetime(2026, 11, 30, 11, 55, 0, 123456, tzinfo=UTC)
    assert item.collected_at == COLLECTED_AT
    assert item.metadata["timestamp_ns"] == str(TIMESTAMP_NS)
    assert item.metadata["collection_id"] == str(COLLECTION_ID)
    assert item.metadata["query_start"] == START.isoformat()
    assert item.metadata["query_end"] == END.isoformat()
    assert item.metadata["limit_reached"] is True
    assert item.source_reference.startswith("observability_mcp:v1:")
    assert LINE not in item.source_reference
    assert item.evidence_id.version == 5


def test_repeated_mapping_returns_identical_evidence() -> None:
    result = _result([_entry()])

    assert _map(result) == _map(result)


def test_mapping_is_independent_of_entry_order() -> None:
    entries = [_entry(), _entry(line="other"), _entry()]
    result = _result(entries)

    assert _map(result) == _map(_result(list(reversed(entries))))
    assert result.entries == entries


def test_distinct_collections_preserve_source_identity() -> None:
    result = _result([_entry()])
    (first,) = _map(result)
    (second,) = _map(
        result, collection_id=UUID(int=3), collected_at=COLLECTED_AT + timedelta(seconds=1)
    )

    assert first.source_reference == second.source_reference
    assert first.evidence_id != second.evidence_id
    assert first.collected_at != second.collected_at


def test_distinct_incidents_have_distinct_evidence_identity() -> None:
    result = _result([_entry()])
    (first,) = _map(result)
    (second,) = _map(result, incident_id=UUID(int=4))

    assert first.source_reference == second.source_reference
    assert first.evidence_id != second.evidence_id


def test_source_identity_distinguishes_service_timestamp_and_content() -> None:
    (base,) = _map(_result([_entry()]))
    (other_service,) = _map(_result([_entry()], service="payments"))
    (other_time,) = _map(_result([_entry(timestamp_ns=TIMESTAMP_NS + 1)]))
    (other_content,) = _map(_result([_entry(line="different")]))

    items = [base, other_service, other_time, other_content]

    assert len({item.source_reference for item in items}) == 4
    assert len({item.evidence_id for item in items}) == 4
    assert base.observed_at == other_time.observed_at


def test_duplicate_observations_preserve_multiplicity() -> None:
    first, second = _map(_result([_entry(), _entry()]))

    assert first.source_reference == second.source_reference
    assert first.evidence_id != second.evidence_id
    assert first.metadata["occurrence"] == 1
    assert second.metadata["occurrence"] == 2


@pytest.mark.parametrize("line", ["", " \t\n"])
def test_blank_log_preserves_original_content_hash(line: str) -> None:
    (item,) = _map(_result([_entry(line=line)]))

    assert item.summary == "[Empty redacted log entry]"
    assert item.content_hash == sha256(line.encode("utf-8")).hexdigest()
    assert item.metadata["blank_log_line"] == line


def test_empty_result_returns_no_evidence() -> None:
    assert _map(_result([])) == []


@pytest.mark.parametrize("tz", [None, timezone(timedelta(hours=1))])
def test_mapper_rejects_non_utc_collection_timestamp(tz: timezone | None) -> None:
    with pytest.raises(ValueError, match="Collection timestamp must use UTC"):
        _map(_result([]), collected_at=COLLECTED_AT.replace(tzinfo=tz))


def test_literal_empty_log_summary_is_not_blank() -> None:
    line = "[Empty redacted log entry]"
    (item,) = _map(_result([_entry(line=line)]))

    assert item.summary == line
    assert item.content_hash == sha256(line.encode("utf-8")).hexdigest()
    assert "blank_log_line" not in item.metadata


def test_v1_identity_matches_golden_vector() -> None:
    """Prevent accidental changes to identities used by persisted v1 snapshots."""
    (item,) = _map(_result([_entry()]))

    assert item.content_hash == "f18ffc98fea4aa525967f355533030c47b14485fb78b1e8a296bb78ae34d0a47"
    assert item.source_reference == (
        "observability_mcp:v1:746a045b5cd24e1ac958e4140a1e342095993957f548ad162b3963a654e83aab"
    )
    assert item.evidence_id == UUID("922ecfa8-95bb-509a-a8a7-b720caba1f46")
