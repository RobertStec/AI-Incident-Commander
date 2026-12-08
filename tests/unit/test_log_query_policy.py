"""Unit tests for deterministic incident log query windows."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest

from ai_incident_commander.application.evidence_collection import (
    IncidentSnapshot,
)
from ai_incident_commander.application.log_query_policy import (
    LogQueryPlan,
    LogQueryPolicy,
    LogQueryWindow,
)


@pytest.fixture
def incident() -> IncidentSnapshot:
    return IncidentSnapshot(
        incident_id="00000000-0000-4000-8000-000000000001",
        title="Elevated HTTP error rate",
        description="HTTP 500 responses increased.",
        status="open",
        severity="high",
        affected_services=["checkout"],
        detected_at="2026-11-30T12:00:00+00:00",
        created_at="2026-11-30T12:05:00+00:00",
        updated_at="2026-11-30T12:10:00+00:00",
        resolved_at=None,
    )


def test_default_query_window_uses_detected_at(
    incident: IncidentSnapshot,
) -> None:
    policy = LogQueryPolicy()

    window = policy.window_for(incident)

    assert window.start == datetime(2026, 11, 30, 11, 45, tzinfo=UTC)
    assert window.end == datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
    assert policy.limit_per_service == 100


def test_query_window_falls_back_to_created_at(
    incident: IncidentSnapshot,
) -> None:
    incident["detected_at"] = None

    window = LogQueryPolicy().window_for(incident)

    assert window.start == datetime(2026, 11, 30, 11, 50, tzinfo=UTC)
    assert window.end == datetime(2026, 11, 30, 12, 5, tzinfo=UTC)


def test_query_window_is_stable_across_repeated_calls(
    incident: IncidentSnapshot,
) -> None:
    policy = LogQueryPolicy()

    first = policy.window_for(incident)

    incident["updated_at"] = "2026-11-30T13:00:00+00:00"

    second = policy.window_for(incident)

    assert first == second


def test_custom_query_policy(
    incident: IncidentSnapshot,
) -> None:
    policy = LogQueryPolicy(
        lookback=timedelta(minutes=30),
        limit_per_service=25,
    )

    window = policy.window_for(incident)

    assert window.end - window.start == timedelta(minutes=30)
    assert policy.limit_per_service == 25


def test_maximum_query_window_is_allowed(
    incident: IncidentSnapshot,
) -> None:
    policy = LogQueryPolicy(lookback=timedelta(hours=1))

    window = policy.window_for(incident)

    assert window.end - window.start == timedelta(hours=1)


@pytest.mark.parametrize(
    "lookback",
    [
        timedelta(0),
        timedelta(seconds=-1),
        timedelta(hours=1, microseconds=1),
    ],
)
def test_policy_rejects_invalid_lookback(
    lookback: timedelta,
) -> None:
    with pytest.raises(ValueError):
        LogQueryPolicy(lookback=lookback)


@pytest.mark.parametrize(
    "limit",
    [0, -1, 101, True, False],
)
def test_policy_rejects_invalid_limit(limit: int) -> None:
    with pytest.raises(ValueError):
        LogQueryPolicy(limit_per_service=limit)


@pytest.mark.parametrize(
    "anchor",
    [
        "",
        "invalid-timestamp",
        "2026-11-30T12:00:00",
        "2026-11-30T12:00:00+01:00",
    ],
)
def test_query_window_rejects_invalid_anchor(
    incident: IncidentSnapshot,
    anchor: str,
) -> None:
    incident["detected_at"] = anchor

    with pytest.raises(ValueError):
        LogQueryPolicy().window_for(incident)


def test_query_window_rejects_datetime_underflow(
    incident: IncidentSnapshot,
) -> None:
    incident["detected_at"] = "0001-01-01T00:00:00+00:00"

    with pytest.raises(ValueError):
        LogQueryPolicy().window_for(incident)


@pytest.mark.parametrize(
    "duration",
    [
        timedelta(0),
        timedelta(seconds=-1),
        timedelta(hours=2),
    ],
)
def test_window_rejects_invalid_interval(
    duration: timedelta,
) -> None:
    end = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)

    with pytest.raises(ValueError):
        LogQueryWindow(start=end - duration, end=end)


def test_window_rejects_naive_timestamps() -> None:
    with pytest.raises(ValueError):
        LogQueryWindow(
            start=datetime(2026, 11, 30, 11, 45),
            end=datetime(2026, 11, 30, 12, 0),
        )


def test_default_plan(incident: IncidentSnapshot) -> None:
    policy = LogQueryPolicy()
    plan = policy.plan_for(incident)

    assert plan.services == ("checkout",)
    assert plan.window == policy.window_for(incident)
    assert plan.limit_per_service == 100
    assert plan.max_entries == 100


def test_plan_is_order_independent_and_deduplicates_services(
    incident: IncidentSnapshot,
) -> None:
    incident["affected_services"] = ["payments", "checkout", "payments"]
    policy = LogQueryPolicy()
    plan = policy.plan_for(incident)

    assert plan.services == ("checkout", "payments")
    assert incident["affected_services"] == ["payments", "checkout", "payments"]

    incident["affected_services"] = ["checkout", "payments"]
    assert policy.plan_for(incident) == plan


def test_custom_collection_budget(incident: IncidentSnapshot) -> None:
    incident["affected_services"] = ["checkout", "payments"]
    plan = LogQueryPolicy(
        max_services=2,
        limit_per_service=25,
    ).plan_for(incident)

    assert plan.max_entries == 50


def test_plan_accepts_maximum_service_budget(
    incident: IncidentSnapshot,
) -> None:
    incident["affected_services"] = [f"service-{i}" for i in range(5)]
    plan = LogQueryPolicy().plan_for(incident)

    assert len(plan.services) == 5
    assert plan.max_entries == 500


@pytest.mark.parametrize("max_services", [0, -1, 6, True, False])
def test_policy_rejects_invalid_service_budget(max_services: int) -> None:
    with pytest.raises(ValueError, match="service budget"):
        LogQueryPolicy(max_services=max_services)


@pytest.mark.parametrize(
    "service",
    ["", " ", " checkout", "checkout ", "a/b", "a" * 129, "*"],
)
def test_plan_rejects_invalid_service_name(
    incident: IncidentSnapshot,
    service: str,
) -> None:
    incident["affected_services"] = ["checkout", service]

    with pytest.raises(ValueError, match="Invalid affected service name"):
        LogQueryPolicy().plan_for(incident)


def test_plan_rejects_missing_services(incident: IncidentSnapshot) -> None:
    incident["affected_services"] = []

    with pytest.raises(ValueError, match="at least one affected service"):
        LogQueryPolicy().plan_for(incident)


def test_plan_rejects_service_budget_overflow(
    incident: IncidentSnapshot,
) -> None:
    incident["affected_services"] = ["checkout", "payments"]

    with pytest.raises(ValueError, match="service budget exceeded"):
        LogQueryPolicy(max_services=1).plan_for(incident)


def test_plan_rejects_invalid_query_anchor(
    incident: IncidentSnapshot,
) -> None:
    incident["detected_at"] = "invalid-timestamp"

    with pytest.raises(ValueError, match="Invalid incident query anchor"):
        LogQueryPolicy().plan_for(incident)


@pytest.mark.parametrize(
    "services",
    [
        (),
        ["checkout"],
        "checkout",
        ("checkout", "checkout"),
        ("payments", "checkout"),
        tuple(f"service-{i}" for i in range(6)),
        ("checkout/invalid",),
        ("",),
        ("a" * 129,),
        (123,),
    ],
)
def test_reconstructed_plan_rejects_invalid_services(
    incident: IncidentSnapshot,
    services: object,
) -> None:
    plan = LogQueryPolicy().plan_for(incident)

    with pytest.raises(ValueError):
        replace(plan, services=cast(tuple[str, ...], services))


@pytest.mark.parametrize("limit", [0, -1, 101, True, False, 1.5, "2"])
def test_reconstructed_plan_rejects_invalid_limit(
    incident: IncidentSnapshot,
    limit: object,
) -> None:
    plan = LogQueryPolicy().plan_for(incident)

    with pytest.raises(ValueError, match="plan limit"):
        replace(plan, limit_per_service=cast(int, limit))


@pytest.mark.parametrize("window", [None, {}])
def test_reconstructed_plan_rejects_invalid_window(
    incident: IncidentSnapshot,
    window: object,
) -> None:
    plan = LogQueryPolicy().plan_for(incident)

    with pytest.raises(ValueError, match="plan window"):
        replace(plan, window=cast(LogQueryWindow, window))


@pytest.mark.parametrize("field", ["start", "end"])
def test_window_rejects_non_datetime_values(field: str) -> None:
    end = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
    window = LogQueryWindow(start=end - timedelta(minutes=15), end=end)
    invalid = cast(datetime, "invalid-timestamp")

    with pytest.raises(ValueError, match="datetime values"):
        if field == "start":
            replace(window, start=invalid)
        else:
            replace(window, end=invalid)


@pytest.mark.parametrize("limit", [1, 100])
def test_reconstructed_plan_accepts_valid_boundaries(
    incident: IncidentSnapshot,
    limit: int,
) -> None:
    plan = LogQueryPolicy(limit_per_service=limit).plan_for(incident)
    restored = LogQueryPlan(
        services=plan.services,
        window=LogQueryWindow(
            start=plan.window.start,
            end=plan.window.end,
        ),
        limit_per_service=plan.limit_per_service,
    )

    assert restored == plan
    assert restored.max_entries == limit
