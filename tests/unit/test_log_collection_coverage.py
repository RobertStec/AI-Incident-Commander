"""Unit tests for successful log collection coverage."""

from datetime import UTC, datetime, timedelta, timezone
from uuid import UUID

import pytest

from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_query_policy import (
    LogQueryPlan,
    LogQueryWindow,
)

END = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)

PLAN = LogQueryPlan(
    services=("checkout", "payments"),
    window=LogQueryWindow(
        start=END - timedelta(minutes=15),
        end=END,
    ),
    limit_per_service=2,
)


def _service(
    name: str,
    count: int,
    reached: bool = False,
) -> ServiceLogCoverage:
    return ServiceLogCoverage(
        service_name=name,
        collected_at=END + timedelta(seconds=1),
        entry_count=count,
        limit_reached=reached,
    )


def _coverage(*items: ServiceLogCoverage) -> LogCollectionCoverage:
    return LogCollectionCoverage(
        incident_id=UUID(int=1),
        collection_id=UUID(int=2),
        plan=PLAN,
        service_results=items,
    )


def test_coverage_preserves_empty_and_limited_services() -> None:
    coverage = _coverage(
        _service("checkout", 0),
        _service("payments", 2, True),
    )

    assert coverage.incident_id == UUID(int=1)
    assert coverage.collection_id == UUID(int=2)
    assert coverage.plan == PLAN
    assert coverage.service_results[0].entry_count == 0
    assert coverage.service_results[0].collected_at == END + timedelta(seconds=1)
    assert coverage.total_entries == 2
    assert coverage.services_with_limit_reached == ("payments",)


def test_all_services_can_return_no_logs() -> None:
    coverage = _coverage(
        _service("checkout", 0),
        _service("payments", 0),
    )

    assert coverage.total_entries == 0
    assert coverage.services_with_limit_reached == ()
    assert len(coverage.service_results) == 2


@pytest.mark.parametrize(
    "names",
    [
        (),
        ("checkout",),
        ("checkout", "checkout"),
        ("checkout", "other"),
        ("payments", "checkout"),
        ("checkout", "payments", "other"),
    ],
)
def test_coverage_rejects_mismatched_services(
    names: tuple[str, ...],
) -> None:
    with pytest.raises(ValueError, match="planned services"):
        _coverage(*(_service(name, 0) for name in names))


def test_coverage_rejects_count_above_limit() -> None:
    with pytest.raises(ValueError, match="exceeds the query limit"):
        _coverage(
            _service("checkout", 3, True),
            _service("payments", 0),
        )


@pytest.mark.parametrize(
    ("count", "reached"),
    [(0, True), (1, True), (2, False)],
)
def test_coverage_rejects_inconsistent_limit_flag(
    count: int,
    reached: bool,
) -> None:
    with pytest.raises(ValueError, match="limit flag is inconsistent"):
        _coverage(
            _service("checkout", count, reached),
            _service("payments", 0),
        )


@pytest.mark.parametrize("count", [-1, True, False])
def test_service_rejects_invalid_count(count: int) -> None:
    with pytest.raises(ValueError, match="Invalid coverage entry count"):
        _service("checkout", count)


@pytest.mark.parametrize(
    "tz",
    [None, timezone(timedelta(hours=1))],
)
def test_service_requires_utc_timestamp(tz: timezone | None) -> None:
    with pytest.raises(ValueError, match="timestamp must use UTC"):
        ServiceLogCoverage(
            service_name="checkout",
            collected_at=END.replace(tzinfo=tz),
            entry_count=0,
            limit_reached=False,
        )
