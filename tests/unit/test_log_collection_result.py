"""Unit tests for consistency between log evidence and collection coverage."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID

import pytest

from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_collection_result import LogCollectionResult
from ai_incident_commander.application.log_query_policy import LogQueryPlan, LogQueryWindow
from ai_incident_commander.application.observability_evidence_mapper import map_logs_to_evidence
from ai_incident_commander.application.observability_mcp_contract import (
    LogsSearchResult,
    SanitizedLogEntry,
    validate_logs_search_result,
)
from ai_incident_commander.domain.evidence import Evidence, EvidenceMetadataValue, EvidenceType

INCIDENT_ID = UUID(int=1)
COLLECTION_ID = UUID(int=2)
END = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
START = END - timedelta(minutes=15)
COLLECTED_AT = END + timedelta(seconds=1)

PLAN = LogQueryPlan(
    services=("checkout", "payments"),
    window=LogQueryWindow(start=START, end=END),
    limit_per_service=2,
)


def _build_result(
    checkout_count: int = 2,
    payments_count: int = 0,
) -> LogCollectionResult:
    items: list[Evidence] = []
    reports: list[ServiceLogCoverage] = []

    for service, count in zip(PLAN.services, (checkout_count, payments_count), strict=True):
        raw = LogsSearchResult(
            service_name=service,
            start=START,
            end=END,
            entries=[
                SanitizedLogEntry(
                    timestamp_ns=1796039700000000000,
                    line="HTTP 500",
                )
                for _ in range(count)
            ],
            limit_reached=count == PLAN.limit_per_service,
        )

        validated = validate_logs_search_result(
            raw.model_dump(mode="json"),
            expected_service=service,
            expected_start=START,
            expected_end=END,
            expected_limit=PLAN.limit_per_service,
        )

        items.extend(
            map_logs_to_evidence(
                validated,
                incident_id=INCIDENT_ID,
                collection_id=COLLECTION_ID,
                collected_at=COLLECTED_AT,
            )
        )

        reports.append(
            ServiceLogCoverage(
                service_name=service,
                collected_at=COLLECTED_AT,
                entry_count=len(validated.entries),
                limit_reached=validated.limit_reached,
            )
        )

    return LogCollectionResult(
        evidence=tuple(items),
        coverage=LogCollectionCoverage(
            incident_id=INCIDENT_ID,
            collection_id=COLLECTION_ID,
            plan=PLAN,
            service_results=tuple(reports),
        ),
    )


def test_result_accepts_empty_service_and_duplicate_observations() -> None:
    result = _build_result()
    first, second = result.evidence

    assert first.source_reference == second.source_reference
    assert first.evidence_id != second.evidence_id
    assert result.coverage.total_entries == 2
    assert result.coverage.service_results[1].entry_count == 0
    assert result.coverage.services_with_limit_reached == ("checkout",)


def test_result_accepts_all_empty_services() -> None:
    result = _build_result(0, 0)

    assert result.evidence == ()
    assert len(result.coverage.service_results) == 2
    assert result.coverage.total_entries == 0


def test_result_rejects_mutable_evidence() -> None:
    result = _build_result()

    with pytest.raises(ValueError, match="immutable tuple"):
        replace(
            result,
            evidence=cast(tuple[Evidence, ...], list(result.evidence)),
        )


def test_result_rejects_duplicate_evidence_id() -> None:
    result = _build_result()
    first = result.evidence[0]

    with pytest.raises(ValueError, match="Duplicate collection evidence ID"):
        replace(result, evidence=(first, first))


def test_result_rejects_missing_evidence() -> None:
    result = _build_result()

    with pytest.raises(ValueError, match="count does not match"):
        replace(result, evidence=())


def test_result_rejects_wrong_per_service_counts_with_same_total() -> None:
    result = _build_result(1, 1)
    first, second = result.evidence
    moved = replace(second, service_name="checkout")

    with pytest.raises(ValueError, match="count does not match"):
        replace(result, evidence=(first, moved))


@pytest.mark.parametrize(
    "field",
    [
        "incident",
        "type",
        "source",
        "service",
        "collected_at",
        "observed_at",
    ],
)
def test_result_rejects_inconsistent_evidence(field: str) -> None:
    result = _build_result()
    first, second = result.evidence

    changes = {
        "incident": replace(first, incident_id=UUID(int=99)),
        "type": replace(first, evidence_type=EvidenceType.METRIC),
        "source": replace(first, source="another-source"),
        "service": replace(first, service_name="inventory"),
        "collected_at": replace(
            first,
            collected_at=COLLECTED_AT + timedelta(seconds=1),
        ),
        "observed_at": replace(first, observed_at=END),
    }

    with pytest.raises(ValueError):
        replace(result, evidence=(changes[field], second))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("collection_id", str(UUID(int=99))),
        ("query_start", END.isoformat()),
        ("query_end", START.isoformat()),
        ("limit_reached", False),
        ("limit_reached", 1),
    ],
)
def test_result_rejects_inconsistent_metadata(
    key: str,
    value: EvidenceMetadataValue,
) -> None:
    result = _build_result()
    first, second = result.evidence

    metadata = dict(first.metadata)
    metadata[key] = value

    with pytest.raises(ValueError):
        replace(
            result,
            evidence=(replace(first, metadata=metadata), second),
        )
