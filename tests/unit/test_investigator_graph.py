"""Tests for the standalone, narrower-state Investigator subgraph."""

import asyncio
import json
import ssl
from copy import deepcopy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID

import pytest
from langgraph.types import RetryPolicy
from mcp.client.auth.exceptions import OAuthFlowError

from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_collection_result import (
    LogCollectionResult,
    LogEvidenceCollector,
)
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.application.observability_evidence_mapper import map_logs_to_evidence
from ai_incident_commander.application.observability_mcp_contract import (
    InvalidObservabilityMcpResponseError,
    LogsSearchResult,
    SanitizedLogEntry,
)
from ai_incident_commander.domain.evidence import Evidence, EvidenceType
from ai_incident_commander.domain.incident import Incident
from ai_incident_commander.infrastructure.observability_mcp_client import (
    OutboundRequestSecurityError,
)
from ai_incident_commander.infrastructure.observability_mcp_log_collector import (
    ObservabilityMcpCapacityError,
    ObservabilityMcpDeadlineError,
    ObservabilityMcpToolError,
)
from ai_incident_commander.observability_bootstrap import ObservabilityRuntimeLifecycleError
from ai_incident_commander.orchestration.incident_state import (
    EvidenceSnapshotConflictError,
    IncidentSnapshot,
    InvestigationPlanSnapshot,
    InvestigationSource,
    InvestigatorState,
    snapshot_evidence,
    snapshot_incident,
)
from ai_incident_commander.orchestration.investigator_graph import (
    EvidenceCollector,
    EvidenceIncidentMismatchError,
    InvestigationPlanner,
    TransientEvidenceCollectionError,
    build_investigator_graph,
)
from ai_incident_commander.orchestration.log_collection_snapshot import (
    InvalidLogCollectionSnapshotError,
    restore_log_collection_record,
    snapshot_log_collection_record,
)

_INCIDENT_ID = UUID(int=100)
_OBSERVED_AT = datetime(2026, 11, 16, 9, 0, tzinfo=UTC)


def _state() -> InvestigatorState:
    incident = Incident(
        incident_id=_INCIDENT_ID,
        title="Payments API errors",
        description="HTTP 500 rate increased after deployment",
        created_at=_OBSERVED_AT,
        updated_at=_OBSERVED_AT,
    )
    return InvestigatorState(
        incident=snapshot_incident(incident),
        workflow_phase="planning",
        investigation_plan=None,
        evidence=[],
    )


def _observation(
    identifier: int,
    *,
    evidence_type: EvidenceType = EvidenceType.LOG,
    incident_id: UUID = _INCIDENT_ID,
    summary: str = "Observed increased failures",
) -> Evidence:
    return Evidence(
        evidence_id=UUID(int=identifier),
        incident_id=incident_id,
        evidence_type=evidence_type,
        source="test-observability",
        source_reference=f"source-{identifier}",
        summary=summary,
        observed_at=_OBSERVED_AT,
        collected_at=_OBSERVED_AT,
        metadata={"count": 4},
    )


def _collector(*items: Evidence) -> EvidenceCollector:
    async def collect(_incident: IncidentSnapshot) -> list[Evidence]:
        return list(items)

    return collect


def _planner(*sources: InvestigationSource) -> InvestigationPlanner:
    async def plan(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        return InvestigationPlanSnapshot(sources=list(sources), rationale="Check signals.")

    return plan


def _run(
    *,
    logs: EvidenceCollector,
    metrics: EvidenceCollector,
    planner: InvestigationPlanner | None = None,
    state: InvestigatorState | None = None,
) -> InvestigatorState:
    if planner is None:
        graph = build_investigator_graph(collect_logs=logs, collect_metrics=metrics)
    else:
        graph = build_investigator_graph(
            collect_logs=logs,
            collect_metrics=metrics,
            investigation_planner=planner,
        )
    result = asyncio.run(graph.ainvoke(_state() if state is None else state))
    return cast(InvestigatorState, result)


def test_subgraph_default_planner_collects_both_without_coordinator_fields() -> None:
    logs = _observation(1)
    metrics = _observation(2, evidence_type=EvidenceType.METRIC)

    result = _run(logs=_collector(logs), metrics=_collector(metrics))

    assert result["workflow_phase"] == "analyzing"
    assert result["investigation_plan"] == {
        "sources": ["logs", "metrics"],
        "rationale": f"Collect baseline logs and metrics for incident {_INCIDENT_ID}.",
    }
    assert [item["evidence_id"] for item in result["evidence"]] == [
        str(logs.evidence_id),
        str(metrics.evidence_id),
    ]
    assert set(result) == {
        "incident",
        "workflow_phase",
        "investigation_plan",
        "evidence",
    }
    assert json.loads(json.dumps(result, allow_nan=False)) == result


@pytest.mark.parametrize(
    "sources",
    [
        ("logs",),
        ("metrics",),
        ("logs", "metrics"),
    ],
)
def test_only_selected_collectors_run_and_aggregation_fires_once(
    sources: tuple[InvestigationSource, ...],
) -> None:
    calls: list[str] = []

    async def logs(_incident: IncidentSnapshot) -> list[Evidence]:
        calls.append("logs")
        return []

    async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
        calls.append("metrics")
        return []

    async def scenario() -> int:
        graph = build_investigator_graph(
            collect_logs=logs,
            collect_metrics=metrics,
            investigation_planner=_planner(*sources),
        )
        aggregations = 0
        async for update in graph.astream(_state(), stream_mode="updates"):
            if "aggregate_evidence" in update:
                aggregations += 1
        return aggregations

    assert asyncio.run(scenario()) == 1
    assert sorted(calls) == sorted(sources)
    assert len(calls) == len(sources)


def test_selected_collectors_really_run_concurrently() -> None:
    async def scenario() -> InvestigatorState:
        logs_started = asyncio.Event()
        metrics_started = asyncio.Event()

        async def logs(_incident: IncidentSnapshot) -> list[Evidence]:
            logs_started.set()
            await metrics_started.wait()
            return [_observation(1)]

        async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
            metrics_started.set()
            await logs_started.wait()
            return [_observation(2, evidence_type=EvidenceType.METRIC)]

        graph = build_investigator_graph(collect_logs=logs, collect_metrics=metrics)
        result = await asyncio.wait_for(graph.ainvoke(_state()), timeout=5)
        return cast(InvestigatorState, result)

    result = asyncio.run(scenario())
    assert result["workflow_phase"] == "analyzing"
    assert len(result["evidence"]) == 2


def test_subgraph_deduplicates_same_observation_from_parallel_branches() -> None:
    item = _observation(1)

    result = _run(logs=_collector(item), metrics=_collector(item))

    assert len(result["evidence"]) == 1


def test_subgraph_rejects_conflicting_evidence_identifiers() -> None:
    with pytest.raises(EvidenceSnapshotConflictError, match="Conflicting evidence"):
        _run(
            logs=_collector(_observation(1)),
            metrics=_collector(_observation(1, summary="Different measurement")),
        )


def test_subgraph_rejects_evidence_from_another_incident() -> None:
    with pytest.raises(EvidenceIncidentMismatchError, match="different incident"):
        _run(
            logs=_collector(_observation(1, incident_id=UUID(int=999))),
            metrics=_collector(),
        )


def test_subgraph_unions_seeded_and_new_evidence() -> None:
    state = _state()
    existing = snapshot_evidence(_observation(10))
    state["evidence"] = [existing]

    result = _run(
        logs=_collector(_observation(1)),
        metrics=_collector(),
        planner=_planner("logs"),
        state=state,
    )

    assert [item["evidence_id"] for item in result["evidence"]] == [
        str(UUID(int=1)),
        str(UUID(int=10)),
    ]
    assert state["evidence"] == [existing]


def test_subgraph_revalidates_planner_before_calling_collectors() -> None:
    calls: list[str] = []

    async def collector(_incident: IncidentSnapshot) -> list[Evidence]:
        calls.append("collector")
        return []

    async def planner(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        unknown = cast("InvestigationSource", "deployments")
        return InvestigationPlanSnapshot(sources=[unknown], rationale="Investigate release impact.")

    with pytest.raises(ValueError, match="unsupported source"):
        _run(logs=collector, metrics=collector, planner=planner)

    assert calls == []


def test_subgraph_requires_planning_phase_and_unset_plan() -> None:
    state = _state()
    state["workflow_phase"] = "intake"
    with pytest.raises(ValueError, match="planning phase"):
        _run(logs=_collector(), metrics=_collector(), state=state)

    state = _state()
    state["investigation_plan"] = InvestigationPlanSnapshot(
        sources=["logs"], rationale="Injected by caller."
    )
    with pytest.raises(ValueError, match="plan must be unset"):
        _run(logs=_collector(), metrics=_collector(), state=state)


def test_subgraph_does_not_retry_failed_planner() -> None:
    attempts = 0

    async def failing(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        nonlocal attempts
        attempts += 1
        raise RuntimeError("Planner offline")

    with pytest.raises(RuntimeError, match="Planner offline"):
        _run(logs=_collector(), metrics=_collector(), planner=failing)

    assert attempts == 1


def test_subgraph_does_not_retry_failed_collector() -> None:
    attempts = 0

    async def failing(_incident: IncidentSnapshot) -> list[Evidence]:
        nonlocal attempts
        attempts += 1
        raise RuntimeError("Observability offline")

    with pytest.raises(RuntimeError, match="Observability offline"):
        _run(logs=failing, metrics=_collector())

    assert attempts == 1


def test_subgraph_isolates_incident_snapshot_from_injected_dependencies() -> None:
    state = _state()
    original = deepcopy(state)

    async def planner(incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        incident["title"] = "Untrusted replacement"
        incident["affected_services"].append("wrong-service")
        return InvestigationPlanSnapshot(sources=["logs"], rationale="Inspect logs.")

    async def logs(incident: IncidentSnapshot) -> list[Evidence]:
        incident["title"] = "Changed by collector"
        incident["affected_services"].append("foreign-service")
        return [_observation(1)]

    result = _run(logs=logs, metrics=_collector(), planner=planner, state=state)

    assert result["incident"] == original["incident"]
    assert state == original


def _retry_transient_reads() -> RetryPolicy:
    """Explicitly retry only classified transient read-only source failures."""
    return RetryPolicy(
        max_attempts=3,
        initial_interval=0.001,
        max_interval=0.01,
        backoff_factor=2.0,
        jitter=False,
        retry_on=TransientEvidenceCollectionError,
    )


def test_transient_collector_failure_retries_only_selected_source() -> None:
    attempts = {"logs": 0, "metrics": 0}

    async def logs(_incident: IncidentSnapshot) -> list[Evidence]:
        attempts["logs"] += 1
        if attempts["logs"] < 3:
            raise TransientEvidenceCollectionError("Transient observability read failure")
        return [_observation(1)]

    async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
        attempts["metrics"] += 1
        raise AssertionError("Metrics were not selected")

    graph = build_investigator_graph(
        collect_logs=logs,
        collect_metrics=metrics,
        investigation_planner=_planner("logs"),
        collector_retry_policy=_retry_transient_reads(),
    )
    result = asyncio.run(graph.ainvoke(_state()))

    assert attempts == {"logs": 3, "metrics": 0}
    assert result["workflow_phase"] == "analyzing"
    assert [item["evidence_id"] for item in result["evidence"]] == [str(UUID(int=1))]


def test_permanent_collector_failure_is_not_retried() -> None:
    attempts = 0

    async def permanent(_incident: IncidentSnapshot) -> list[Evidence]:
        nonlocal attempts
        attempts += 1
        raise ValueError("Permanent source configuration error")

    graph = build_investigator_graph(
        collect_logs=permanent,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
        collector_retry_policy=_retry_transient_reads(),
    )
    with pytest.raises(ValueError, match="Permanent source configuration error"):
        asyncio.run(graph.ainvoke(_state()))

    assert attempts == 1


def test_transient_collector_failure_propagates_after_bounded_attempts() -> None:
    attempts = 0

    async def unavailable(_incident: IncidentSnapshot) -> list[Evidence]:
        nonlocal attempts
        attempts += 1
        raise TransientEvidenceCollectionError("Observability still unavailable")

    graph = build_investigator_graph(
        collect_logs=unavailable,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
        collector_retry_policy=_retry_transient_reads(),
    )
    with pytest.raises(TransientEvidenceCollectionError, match="still unavailable"):
        asyncio.run(graph.ainvoke(_state()))

    assert attempts == 3


def test_wrong_incident_evidence_is_not_retried() -> None:
    attempts = 0

    async def foreign(_incident: IncidentSnapshot) -> list[Evidence]:
        nonlocal attempts
        attempts += 1
        return [_observation(1, incident_id=UUID(int=999))]

    graph = build_investigator_graph(
        collect_logs=foreign,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
        collector_retry_policy=_retry_transient_reads(),
    )
    with pytest.raises(EvidenceIncidentMismatchError, match="different incident"):
        asyncio.run(graph.ainvoke(_state()))

    assert attempts == 1


def test_planner_is_not_retried_even_when_raising_transient_collector_error() -> None:
    attempts = 0

    async def planner(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        nonlocal attempts
        attempts += 1
        raise TransientEvidenceCollectionError("Planner must not inherit collector retry")

    graph = build_investigator_graph(
        collect_logs=_collector(),
        collect_metrics=_collector(),
        investigation_planner=planner,
        collector_retry_policy=_retry_transient_reads(),
    )
    with pytest.raises(TransientEvidenceCollectionError, match="Planner must not"):
        asyncio.run(graph.ainvoke(_state()))

    assert attempts == 1


_STRUCTURED_POLICY = LogQueryPolicy(limit_per_service=2)
_COLLECTION_ID = UUID(int=500)


def _structured_state() -> InvestigatorState:
    state = _state()
    state["incident"]["affected_services"] = ["checkout", "payments"]
    return state


def _structured_result(
    incident: IncidentSnapshot,
    *,
    count: int = 2,
    policy: LogQueryPolicy = _STRUCTURED_POLICY,
    incident_id: UUID = _INCIDENT_ID,
) -> LogCollectionResult:
    plan = policy.plan_for(incident)
    observed_at = plan.window.end - timedelta(seconds=1)
    timestamp_ns = int(observed_at.timestamp()) * 1_000_000_000
    evidence: list[Evidence] = []
    reports: list[ServiceLogCoverage] = []
    for index, service in enumerate(plan.services):
        entry_count = count if index == 0 else 0
        logs = LogsSearchResult(
            service_name=service,
            start=plan.window.start,
            end=plan.window.end,
            entries=[
                SanitizedLogEntry(timestamp_ns=timestamp_ns, line="HTTP 500")
                for _ in range(entry_count)
            ],
            limit_reached=entry_count == plan.limit_per_service,
        )
        collected_at = plan.window.end + timedelta(seconds=index + 1)
        evidence.extend(
            map_logs_to_evidence(
                logs,
                incident_id=incident_id,
                collection_id=_COLLECTION_ID,
                collected_at=collected_at,
            )
        )
        reports.append(
            ServiceLogCoverage(
                service_name=service,
                collected_at=collected_at,
                entry_count=entry_count,
                limit_reached=logs.limit_reached,
            )
        )
    return LogCollectionResult(
        evidence=tuple(evidence),
        coverage=LogCollectionCoverage(
            incident_id=incident_id,
            collection_id=_COLLECTION_ID,
            plan=plan,
            service_results=tuple(reports),
        ),
    )


def _result_collector(result: LogCollectionResult) -> LogEvidenceCollector:
    async def collect(_incident: IncidentSnapshot) -> LogCollectionResult:
        return result

    return collect


@pytest.mark.parametrize("count", [0, 1, 2])
def test_structured_logs_publish_evidence_and_coverage(count: int) -> None:
    state = _structured_state()
    original = deepcopy(state)
    collected = _structured_result(state["incident"], count=count)
    metric = _observation(10, evidence_type=EvidenceType.METRIC)
    graph = build_investigator_graph(
        collect_log_result=_result_collector(collected),
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(metric),
    )
    result = asyncio.run(graph.ainvoke(state))

    assert result["workflow_phase"] == "analyzing"
    assert result["log_collection"] == snapshot_log_collection_record(collected)
    assert len(result["evidence"]) == count + 1
    assert snapshot_evidence(metric) in result["evidence"]
    assert (
        restore_log_collection_record(
            result["log_collection"],
            result["evidence"],
            expected_incident_id=_INCIDENT_ID,
        )
        == collected
    )
    assert json.loads(json.dumps(result, allow_nan=False)) == result
    assert state == original


def test_structured_logs_only_run_when_selected() -> None:
    state = _state()  # No affected services: logs would fail policy validation.

    async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
        raise AssertionError("Logs were not selected.")

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(_observation(2, evidence_type=EvidenceType.METRIC)),
        investigation_planner=_planner("metrics"),
    )
    result = asyncio.run(graph.ainvoke(state))
    assert "log_collection" not in result
    assert result["workflow_phase"] == "analyzing"


def test_structured_logs_and_metrics_run_concurrently() -> None:
    state = _structured_state()
    collected = _structured_result(state["incident"])

    async def scenario() -> InvestigatorState:
        logs_started = asyncio.Event()
        metrics_started = asyncio.Event()

        async def logs(incident: IncidentSnapshot) -> LogCollectionResult:
            incident["affected_services"].clear()
            logs_started.set()
            await metrics_started.wait()
            return collected

        async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
            metrics_started.set()
            await logs_started.wait()
            return [_observation(2, evidence_type=EvidenceType.METRIC)]

        graph = build_investigator_graph(
            collect_log_result=logs,
            log_query_policy=_STRUCTURED_POLICY,
            collect_metrics=metrics,
        )
        result = await asyncio.wait_for(graph.ainvoke(state), timeout=5)
        return cast(InvestigatorState, result)

    result = asyncio.run(scenario())
    assert result["incident"]["affected_services"] == ["checkout", "payments"]
    assert state["incident"]["affected_services"] == ["checkout", "payments"]
    assert result["log_collection"] == snapshot_log_collection_record(collected)
    assert result["workflow_phase"] == "analyzing"


@pytest.mark.parametrize("count", [0, 1])
def test_structured_logs_reject_foreign_incident(count: int) -> None:
    state = _structured_state()
    collected = _structured_result(state["incident"], count=count, incident_id=UUID(int=999))
    graph = build_investigator_graph(
        collect_log_result=_result_collector(collected),
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
    )
    with pytest.raises(EvidenceIncidentMismatchError, match="different incident"):
        asyncio.run(graph.ainvoke(state))


@pytest.mark.parametrize("mismatch", ["services", "window", "limit"])
def test_structured_logs_reject_unexpected_query_plan(mismatch: str) -> None:
    state = _structured_state()
    incident = deepcopy(state["incident"])
    policy = _STRUCTURED_POLICY
    if mismatch == "services":
        incident["affected_services"] = ["checkout"]
    elif mismatch == "window":
        policy = LogQueryPolicy(lookback=timedelta(minutes=30), limit_per_service=2)
    else:
        policy = LogQueryPolicy(limit_per_service=3)
    collected = _structured_result(incident, count=0, policy=policy)
    graph = build_investigator_graph(
        collect_log_result=_result_collector(collected),
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
    )
    with pytest.raises(ValueError, match="trusted query plan"):
        asyncio.run(graph.ainvoke(state))


def test_structured_logs_validate_query_before_calling_collector() -> None:
    async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
        raise AssertionError("Invalid query must not reach collector.")

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
    )
    with pytest.raises(ValueError, match="at least one affected service"):
        asyncio.run(graph.ainvoke(_state()))


def test_structured_logs_reject_invalid_identity_before_publishing() -> None:
    state = _structured_state()
    collected = _structured_result(state["incident"], count=1)
    (item,) = collected.evidence
    tampered = replace(collected, evidence=(replace(item, summary="HTTP 200"),))
    graph = build_investigator_graph(
        collect_log_result=_result_collector(tampered),
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
    )

    async def scenario() -> None:
        with pytest.raises(InvalidLogCollectionSnapshotError):
            async for update in graph.astream(state, stream_mode="updates"):
                assert "collect_logs" not in update
                assert "aggregate_evidence" not in update

    asyncio.run(scenario())


def test_structured_logs_reject_legacy_result_instead_of_downgrading() -> None:
    graph = build_investigator_graph(
        collect_log_result=cast(LogEvidenceCollector, _collector()),
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
    )
    with pytest.raises(ValueError, match="Invalid structured log collection result"):
        asyncio.run(graph.ainvoke(_structured_state()))


def test_structured_aggregation_rejects_unreferenced_same_collection_evidence() -> None:
    state = _structured_state()
    collected = _structured_result(state["incident"], count=1)
    (item,) = collected.evidence
    unreferenced = replace(item, evidence_id=UUID(int=999))
    graph = build_investigator_graph(
        collect_log_result=_result_collector(collected),
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(unreferenced),
    )
    with pytest.raises(InvalidLogCollectionSnapshotError):
        asyncio.run(graph.ainvoke(state))


def test_new_investigation_rejects_preexisting_log_report() -> None:
    state = _structured_state()
    collected = _structured_result(state["incident"], count=0)
    state["log_collection"] = snapshot_log_collection_record(collected)

    async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
        raise AssertionError("Stale report must be rejected before collection.")

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
    )
    with pytest.raises(ValueError, match="report must be unset"):
        asyncio.run(graph.ainvoke(state))


@pytest.mark.parametrize("legacy,structured", [(False, False), (True, True)])
def test_builder_requires_exactly_one_log_collector(legacy: bool, structured: bool) -> None:
    state = _structured_state()
    with pytest.raises(ValueError, match="Exactly one log collector"):
        build_investigator_graph(
            collect_logs=_collector() if legacy else None,
            collect_log_result=(
                _result_collector(_structured_result(state["incident"])) if structured else None
            ),
            log_query_policy=_STRUCTURED_POLICY if structured else None,
            collect_metrics=_collector(),
        )


@pytest.mark.parametrize("structured", [False, True])
def test_builder_requires_policy_only_for_structured_collector(structured: bool) -> None:
    state = _structured_state()
    with pytest.raises(ValueError, match="explicit query policy"):
        build_investigator_graph(
            collect_logs=None if structured else _collector(),
            collect_log_result=(
                _result_collector(_structured_result(state["incident"])) if structured else None
            ),
            log_query_policy=None if structured else _STRUCTURED_POLICY,
            collect_metrics=_collector(),
        )


def test_structured_logs_only_publish_report_without_metrics() -> None:
    state = _structured_state()
    collected = _structured_result(state["incident"], count=1)

    async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
        raise AssertionError("Metrics were not selected.")

    graph = build_investigator_graph(
        collect_log_result=_result_collector(collected),
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=metrics,
        investigation_planner=_planner("logs"),
    )
    result = asyncio.run(graph.ainvoke(state))
    assert result["workflow_phase"] == "analyzing"
    assert result["log_collection"] == snapshot_log_collection_record(collected)
    assert result["evidence"] == [snapshot_evidence(collected.evidence[0])]


def _broad_caller_retry_policy() -> RetryPolicy:
    """A deliberately permissive test policy must never control structured logs."""
    return RetryPolicy(
        max_attempts=5,
        initial_interval=0.001,
        max_interval=0.01,
        backoff_factor=2.0,
        jitter=False,
        retry_on=Exception,
    )


def test_structured_logs_retry_transient_failure_without_repeating_metrics() -> None:
    state = _structured_state()
    original = deepcopy(state)
    collected = _structured_result(state["incident"], count=1)
    metric = _observation(10, evidence_type=EvidenceType.METRIC)
    attempts = {"logs": 0, "metrics": 0, "planner": 0}

    async def logs(incident: IncidentSnapshot) -> LogCollectionResult:
        attempts["logs"] += 1
        assert incident == original["incident"]
        incident["affected_services"].clear()
        if attempts["logs"] < 3:
            raise TransientEvidenceCollectionError("Synthetic transient failure.")
        return collected

    async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
        attempts["metrics"] += 1
        return [metric]

    async def planner(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        attempts["planner"] += 1
        return InvestigationPlanSnapshot(sources=["logs", "metrics"], rationale="Check signals.")

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=metrics,
        investigation_planner=planner,
    )
    result = asyncio.run(graph.ainvoke(state))

    assert attempts == {"logs": 3, "metrics": 1, "planner": 1}
    assert state == original
    assert result["workflow_phase"] == "analyzing"
    assert result["log_collection"] == snapshot_log_collection_record(collected)
    assert len(result["evidence"]) == 2
    assert snapshot_evidence(metric) in result["evidence"]
    assert (
        restore_log_collection_record(
            result["log_collection"], result["evidence"], expected_incident_id=_INCIDENT_ID
        )
        == collected
    )


@pytest.mark.parametrize("broad_caller_policy", [False, True])
def test_structured_logs_stop_after_three_attempts(broad_caller_policy: bool) -> None:
    attempts = 0

    async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
        nonlocal attempts
        attempts += 1
        raise TransientEvidenceCollectionError("Synthetic persistent transient failure.")

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
        collector_retry_policy=_broad_caller_retry_policy() if broad_caller_policy else None,
    )

    async def scenario() -> None:
        with pytest.raises(TransientEvidenceCollectionError, match="persistent transient"):
            async for update in graph.astream(_structured_state(), stream_mode="updates"):
                assert "collect_logs" not in update
                assert "aggregate_evidence" not in update

    asyncio.run(scenario())
    assert attempts == 3


@pytest.mark.parametrize(
    "error_type",
    [
        ObservabilityMcpToolError,
        ObservabilityMcpCapacityError,
        ObservabilityMcpDeadlineError,
        ObservabilityRuntimeLifecycleError,
        OutboundRequestSecurityError,
        InvalidObservabilityMcpResponseError,
        InvalidLogCollectionSnapshotError,
        OAuthFlowError,
        ssl.SSLError,
        TimeoutError,
        ValueError,
        RuntimeError,
    ],
)
def test_structured_logs_never_retry_unclassified_failures(
    error_type: type[Exception],
) -> None:
    attempts = 0

    async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
        nonlocal attempts
        attempts += 1
        raise error_type("Synthetic non-retryable failure.")

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
        collector_retry_policy=_broad_caller_retry_policy(),
    )
    with pytest.raises(error_type) as exc_info:
        asyncio.run(graph.ainvoke(_structured_state()))

    assert type(exc_info.value) is error_type
    assert attempts == 1


def test_structured_logs_do_not_retry_result_validation_failure() -> None:
    state = _structured_state()
    wrong_policy = LogQueryPolicy(limit_per_service=3)
    collected = _structured_result(state["incident"], count=0, policy=wrong_policy)
    attempts = 0

    async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
        nonlocal attempts
        attempts += 1
        return collected

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=_collector(),
        investigation_planner=_planner("logs"),
        collector_retry_policy=_broad_caller_retry_policy(),
    )
    with pytest.raises(ValueError, match="trusted query plan"):
        asyncio.run(graph.ainvoke(state))

    assert attempts == 1


def test_structured_mode_keeps_caller_retry_policy_for_metrics() -> None:
    state = _structured_state()
    collected = _structured_result(state["incident"], count=1)
    attempts = {"logs": 0, "metrics": 0}

    async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
        attempts["logs"] += 1
        return collected

    async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
        attempts["metrics"] += 1
        if attempts["metrics"] == 1:
            raise TransientEvidenceCollectionError("Synthetic transient metrics failure.")
        return []

    graph = build_investigator_graph(
        collect_log_result=logs,
        log_query_policy=_STRUCTURED_POLICY,
        collect_metrics=metrics,
        collector_retry_policy=_retry_transient_reads(),
    )
    result = asyncio.run(graph.ainvoke(state))

    assert attempts == {"logs": 1, "metrics": 2}
    assert result["workflow_phase"] == "analyzing"
    assert result["log_collection"] == snapshot_log_collection_record(collected)


def test_structured_logs_propagate_task_cancellation_without_retry() -> None:
    async def scenario() -> None:
        started = asyncio.Event()
        closed = asyncio.Event()
        blocked = asyncio.Event()
        attempts = 0

        async def logs(_incident: IncidentSnapshot) -> LogCollectionResult:
            nonlocal attempts
            attempts += 1
            started.set()
            try:
                await blocked.wait()
                raise AssertionError("Unexpected collection completion.")
            finally:
                closed.set()

        graph = build_investigator_graph(
            collect_log_result=logs,
            log_query_policy=_STRUCTURED_POLICY,
            collect_metrics=_collector(),
            investigation_planner=_planner("logs"),
            collector_retry_policy=_broad_caller_retry_policy(),
        )
        task = asyncio.create_task(graph.ainvoke(_structured_state()))
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=5)

        assert closed.is_set()
        assert attempts == 1

    asyncio.run(scenario())
