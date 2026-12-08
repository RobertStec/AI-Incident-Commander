"""In-memory checkpoint contract for the parent graph and nested Investigator.

These tests exercise checkpoint persistence, not crash-safe durable execution.
"""

import asyncio
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast, override
from uuid import UUID

import pytest
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.memory import InMemorySaver

from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_collection_result import LogCollectionResult
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.application.observability_evidence_mapper import map_logs_to_evidence
from ai_incident_commander.application.observability_mcp_contract import (
    LogsSearchResult,
    SanitizedLogEntry,
)
from ai_incident_commander.domain.evidence import Evidence, EvidenceType
from ai_incident_commander.domain.incident import Incident
from ai_incident_commander.orchestration.incident_graph import (
    EvidenceCollector,
    IncidentGraph,
    build_incident_graph,
)
from ai_incident_commander.orchestration.incident_state import (
    IncidentSnapshot,
    IncidentState,
    InvestigationPlanSnapshot,
    initial_incident_state,
    snapshot_evidence,
)
from ai_incident_commander.orchestration.investigator_graph import (
    baseline_investigation_planner,
)
from ai_incident_commander.orchestration.log_collection_snapshot import (
    restore_log_collection_record,
    snapshot_log_collection_record,
)

_OBSERVED_AT = datetime(2026, 11, 16, 9, 0, tzinfo=UTC)


def _state(incident_number: int = 100) -> IncidentState:
    incident = Incident(
        incident_id=UUID(int=incident_number),
        title="Payments API errors",
        description="HTTP 500 rate increased after deployment",
        created_at=_OBSERVED_AT,
        updated_at=_OBSERVED_AT,
    )
    return initial_incident_state(incident)


def _collector(kind: EvidenceType, evidence_number: int) -> EvidenceCollector:
    async def collect(incident: IncidentSnapshot) -> list[Evidence]:
        return [
            Evidence(
                evidence_id=UUID(int=evidence_number),
                incident_id=UUID(incident["incident_id"]),
                evidence_type=kind,
                source="test-observability",
                source_reference=f"checkpoint-source-{evidence_number}",
                summary="Observed increased failures",
                observed_at=_OBSERVED_AT,
                collected_at=_OBSERVED_AT,
                metadata={"count": 4},
            )
        ]

    return collect


class _PendingWritesSaver(InMemorySaver):
    """Observe successful child writes only after the real saver stores them."""

    def __init__(self, expected: dict[str, object]) -> None:
        super().__init__()
        self._expected = expected
        self.persisted = asyncio.Event()
        self._saved_config: RunnableConfig | None = None
        self._saved_task_id: str | None = None

    @override
    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        await super().aput_writes(config, writes, task_id, task_path)
        if self.persisted.is_set() or not config.get("configurable", {}).get("checkpoint_ns"):
            return
        actual = dict(writes)
        if all(
            channel in actual and actual[channel] == value
            for channel, value in self._expected.items()
        ):
            self._saved_config = config
            self._saved_task_id = task_id
            self.persisted.set()

    async def wait_for_successful_write(self) -> None:
        await asyncio.wait_for(self.persisted.wait(), timeout=10)

    async def assert_saved_pending_writes(self) -> None:
        assert self._saved_config is not None
        assert self._saved_task_id is not None
        saved = await self.aget_tuple(self._saved_config)
        assert saved is not None
        actual = {
            channel: value
            for task_id, channel, value in saved.pending_writes or []
            if task_id == self._saved_task_id
        }
        for channel, value in self._expected.items():
            assert channel in actual
            assert actual[channel] == value


def _graph(checkpointer: InMemorySaver | None = None) -> IncidentGraph:
    return build_incident_graph(
        collect_logs=_collector(EvidenceType.LOG, 1),
        collect_metrics=_collector(EvidenceType.METRIC, 2),
        checkpointer=checkpointer,
    )


def test_existing_invocation_without_checkpointer_still_works() -> None:
    result = asyncio.run(_graph().ainvoke(_state()))
    assert result["workflow_phase"] == "analyzing"
    assert len(result["evidence"]) == 2


def test_checkpoint_stores_complete_parent_state_after_nested_investigation() -> None:
    async def scenario() -> tuple[IncidentState, dict[str, object], tuple[str, ...]]:
        saver = InMemorySaver()
        graph = _graph(saver)
        config: RunnableConfig = {"configurable": {"thread_id": "run-checkpoint-001"}}
        result = await graph.ainvoke(_state(), config=config)
        saved = await graph.aget_state(config)
        return cast(IncidentState, result), dict(saved.values), saved.next

    result, saved_values, next_nodes = asyncio.run(scenario())
    assert saved_values == result
    assert saved_values["workflow_phase"] == "analyzing"
    assert saved_values["investigation_plan"] == result["investigation_plan"]
    assert len(result["evidence"]) == 2
    assert saved_values["hypotheses"] == []
    assert "log_collection" not in saved_values
    assert next_nodes == ()


def test_checkpoint_history_records_parent_intake_and_subgraph_completion() -> None:
    async def scenario() -> tuple[list[str], int]:
        graph = _graph(InMemorySaver())
        config: RunnableConfig = {"configurable": {"thread_id": "run-history-001"}}
        await graph.ainvoke(_state(), config=config)
        history = [item async for item in graph.aget_state_history(config)]
        phases = [item.values.get("workflow_phase", "") for item in history]
        return phases, len(history)

    phases, count = asyncio.run(scenario())
    assert count >= 3
    assert phases[0] == "analyzing"
    assert "planning" in phases


def test_two_thread_ids_do_not_share_incident_state() -> None:
    async def scenario() -> tuple[str, str]:
        graph = _graph(InMemorySaver())
        first: RunnableConfig = {"configurable": {"thread_id": "run-A"}}
        second: RunnableConfig = {"configurable": {"thread_id": "run-B"}}
        await graph.ainvoke(_state(100), config=first)
        await graph.ainvoke(_state(101), config=second)
        snapshot_a = await graph.aget_state(first)
        snapshot_b = await graph.aget_state(second)
        return (
            snapshot_a.values["incident"]["incident_id"],
            snapshot_b.values["incident"]["incident_id"],
        )

    first_id, second_id = asyncio.run(scenario())
    assert first_id == str(UUID(int=100))
    assert second_id == str(UUID(int=101))
    assert first_id != second_id


def test_new_graph_instance_can_read_state_from_same_in_memory_saver() -> None:
    async def scenario() -> dict[str, object]:
        saver = InMemorySaver()
        config: RunnableConfig = {"configurable": {"thread_id": "run-shared-saver"}}
        await _graph(saver).ainvoke(_state(), config=config)
        return dict((await _graph(saver).aget_state(config)).values)

    saved = asyncio.run(scenario())
    assert saved["workflow_phase"] == "analyzing"
    assert isinstance(saved["evidence"], list)
    assert len(saved["evidence"]) == 2


def test_checkpointer_requires_thread_id_for_invocation() -> None:
    async def scenario() -> None:
        graph = _graph(InMemorySaver())
        with pytest.raises(ValueError, match="thread_id"):
            await graph.ainvoke(_state())

    asyncio.run(scenario())


def test_resume_failed_metrics_preserves_successful_parallel_work() -> None:
    """Resume a nested investigation without repeating completed sibling work.

    The first invocation fails in metrics after logs finishes. A second graph
    instance with the same saver and thread_id explicitly resumes the run.
    """

    async def scenario() -> None:
        state = _state()
        config: RunnableConfig = {"configurable": {"thread_id": "run-failed-metrics-resume"}}
        calls = {"planner": 0, "logs": 0, "metrics": 0}
        log_collector = _collector(EvidenceType.LOG, 1)
        metric_collector = _collector(EvidenceType.METRIC, 2)
        expected_logs = await log_collector(state["incident"])
        saver = _PendingWritesSaver(
            {"evidence": [snapshot_evidence(item) for item in expected_logs]}
        )

        async def planner(incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
            calls["planner"] += 1
            return await baseline_investigation_planner(incident)

        async def logs(incident: IncidentSnapshot) -> list[Evidence]:
            calls["logs"] += 1
            return await log_collector(incident)

        async def metrics(incident: IncidentSnapshot) -> list[Evidence]:
            calls["metrics"] += 1
            if calls["metrics"] == 1:
                await saver.wait_for_successful_write()
                raise RuntimeError("transient metrics failure")
            return await metric_collector(incident)

        def make_graph() -> IncidentGraph:
            return build_incident_graph(
                collect_logs=logs,
                collect_metrics=metrics,
                investigation_planner=planner,
                checkpointer=saver,
            )

        original = make_graph()
        with pytest.raises(RuntimeError, match="transient metrics failure"):
            await original.ainvoke(state, config=config, durability="sync")

        await saver.assert_saved_pending_writes()
        failed = await original.aget_state(config)
        assert failed.next  # The parent graph has not finished.
        assert calls == {"planner": 1, "logs": 1, "metrics": 1}

        # This is resume, not a fresh call with initial state.
        resumed = make_graph()
        result = await resumed.ainvoke(None, config=config, durability="sync")
        final = await resumed.aget_state(config)

        assert result["workflow_phase"] == "analyzing"
        assert {item["evidence_id"] for item in result["evidence"]} == {
            str(UUID(int=1)),
            str(UUID(int=2)),
        }
        assert len(result["evidence"]) == 2
        assert final.next == ()
        assert dict(final.values) == result
        assert "log_collection" not in result
        assert calls == {"planner": 1, "logs": 1, "metrics": 2}

    asyncio.run(scenario())


_STRUCTURED_POLICY = LogQueryPolicy(limit_per_service=2)


def _structured_state(incident_number: int = 100) -> IncidentState:
    state = _state(incident_number)
    state["incident"]["affected_services"] = ["checkout", "payments"]
    return state


def _structured_result(
    incident: IncidentSnapshot,
    *,
    count: int,
    collection_id: UUID,
) -> LogCollectionResult:
    """Construct real mapped evidence, including empty and limited services."""
    incident_id = UUID(incident["incident_id"])
    plan = _STRUCTURED_POLICY.plan_for(incident)
    timestamp_ns = int((plan.window.end - timedelta(seconds=1)).timestamp()) * 1_000_000_000
    evidence: list[Evidence] = []
    coverage: list[ServiceLogCoverage] = []
    for index, service in enumerate(plan.services):
        entry_count = count if index == 0 else 0
        response = LogsSearchResult(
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
                response,
                incident_id=incident_id,
                collection_id=collection_id,
                collected_at=collected_at,
            )
        )
        coverage.append(
            ServiceLogCoverage(
                service_name=service,
                collected_at=collected_at,
                entry_count=entry_count,
                limit_reached=response.limit_reached,
            )
        )
    return LogCollectionResult(
        evidence=tuple(evidence),
        coverage=LogCollectionCoverage(
            incident_id=incident_id,
            collection_id=collection_id,
            plan=plan,
            service_results=tuple(coverage),
        ),
    )


@pytest.mark.parametrize(
    ("failed_branch", "count", "change_policy"),
    [
        pytest.param("metrics", 0, False, id="metrics-fail-empty-logs"),
        pytest.param("metrics", 1, False, id="metrics-fail-nonempty-logs"),
        pytest.param("metrics", 2, False, id="metrics-fail-limited-logs"),
        pytest.param("logs", 0, False, id="logs-fail-empty-recovery"),
        pytest.param("logs", 1, False, id="logs-fail-nonempty-recovery"),
        pytest.param("logs", 2, False, id="logs-fail-limited-recovery"),
        pytest.param("metrics", 0, True, id="policy-drift-empty-logs"),
        pytest.param("metrics", 2, True, id="policy-drift-limited-logs"),
    ],
)
def test_structured_pending_writes_recovery(
    failed_branch: Literal["logs", "metrics"], count: int, change_policy: bool
) -> None:
    async def scenario() -> None:
        state = _structured_state()
        incident_id = UUID(state["incident"]["incident_id"])
        config: RunnableConfig = {"configurable": {"thread_id": "structured-recovery"}}
        calls = {"planner": 0, "logs": 0, "metrics": 0}
        expected_log_attempt = 1 if failed_branch == "metrics" else 2
        collected = _structured_result(
            state["incident"], count=count, collection_id=UUID(int=500 + expected_log_attempt)
        )
        record = snapshot_log_collection_record(collected)
        log_snapshots = [snapshot_evidence(item) for item in collected.evidence]
        metric_collector = _collector(EvidenceType.METRIC, 2)
        metrics_evidence = await metric_collector(state["incident"])
        metric_snapshots = [snapshot_evidence(item) for item in metrics_evidence]
        expected: dict[str, object]
        if failed_branch == "metrics":
            expected = {"evidence": log_snapshots, "log_collection": record}
        else:
            expected = {"evidence": metric_snapshots}
        saver = _PendingWritesSaver(expected)

        async def planner(incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
            calls["planner"] += 1
            return await baseline_investigation_planner(incident)

        async def logs(incident: IncidentSnapshot) -> LogCollectionResult:
            calls["logs"] += 1
            if failed_branch == "logs" and calls["logs"] == 1:
                await saver.wait_for_successful_write()
                # Deliberately non-retryable: exercise explicit graph recovery.
                raise RuntimeError("Injected logs failure")
            return _structured_result(
                incident, count=count, collection_id=UUID(int=500 + calls["logs"])
            )

        async def metrics(incident: IncidentSnapshot) -> list[Evidence]:
            calls["metrics"] += 1
            if failed_branch == "metrics" and calls["metrics"] == 1:
                await saver.wait_for_successful_write()
                raise RuntimeError("Injected metrics failure")
            return await metric_collector(incident)

        def make_graph(policy: LogQueryPolicy = _STRUCTURED_POLICY) -> IncidentGraph:
            return build_incident_graph(
                collect_log_result=logs,
                log_query_policy=policy,
                collect_metrics=metrics,
                investigation_planner=planner,
                checkpointer=saver,
            )

        original = make_graph()
        with pytest.raises(RuntimeError, match=f"Injected {failed_branch} failure"):
            await original.ainvoke(state, config=config, durability="sync")
        await saver.assert_saved_pending_writes()
        failed = await original.aget_state(config)
        assert failed.next
        assert calls == {"planner": 1, "logs": 1, "metrics": 1}

        if change_policy:
            # A previously valid report must still match today's trusted policy.
            resumed = make_graph(LogQueryPolicy(limit_per_service=3))
            with pytest.raises(ValueError, match="trusted query plan"):
                await resumed.ainvoke(None, config=config, durability="sync")
            rejected = await resumed.aget_state(config)
            assert rejected.next
            assert calls == {"planner": 1, "logs": 1, "metrics": 2}
            return

        resumed = make_graph()
        result = await resumed.ainvoke(None, config=config, durability="sync")
        final = await resumed.aget_state(config)
        expected_calls = {"planner": 1, "logs": 1, "metrics": 1}
        expected_calls[failed_branch] += 1
        assert calls == expected_calls
        assert final.next == ()
        assert dict(final.values) == result
        assert result["workflow_phase"] == "analyzing"
        assert result["log_collection"] == record
        assert len(result["evidence"]) == count + 1
        assert {item["evidence_id"] for item in result["evidence"]} == {
            item["evidence_id"] for item in log_snapshots + metric_snapshots
        }
        assert metric_snapshots[0] in result["evidence"]
        assert (
            restore_log_collection_record(
                final.values["log_collection"],
                final.values["evidence"],
                expected_incident_id=incident_id,
            )
            == collected
        )

    asyncio.run(scenario())


def test_structured_checkpoints_keep_reports_isolated_between_threads() -> None:
    async def scenario() -> None:
        saver = InMemorySaver()
        first = _structured_state(100)
        second = _structured_state(101)
        first_result = _structured_result(first["incident"], count=0, collection_id=UUID(int=500))
        second_result = _structured_result(second["incident"], count=2, collection_id=UUID(int=501))
        results = {
            str(first_result.coverage.incident_id): first_result,
            str(second_result.coverage.incident_id): second_result,
        }

        async def logs(incident: IncidentSnapshot) -> LogCollectionResult:
            return results[incident["incident_id"]]

        async def metrics(incident: IncidentSnapshot) -> list[Evidence]:
            return await _collector(EvidenceType.METRIC, UUID(incident["incident_id"]).int + 100)(
                incident
            )

        graph = build_incident_graph(
            collect_log_result=logs,
            log_query_policy=_STRUCTURED_POLICY,
            collect_metrics=metrics,
            checkpointer=saver,
        )
        config_a: RunnableConfig = {"configurable": {"thread_id": "structured-A"}}
        config_b: RunnableConfig = {"configurable": {"thread_id": "structured-B"}}
        await graph.ainvoke(first, config=config_a, durability="sync")
        await graph.ainvoke(second, config=config_b, durability="sync")

        for config, collected in ((config_a, first_result), (config_b, second_result)):
            saved = await graph.aget_state(config)
            incident_id = collected.coverage.incident_id
            assert saved.next == ()
            assert saved.values["incident"]["incident_id"] == str(incident_id)
            assert saved.values["log_collection"] == snapshot_log_collection_record(collected)
            assert len(saved.values["evidence"]) == len(collected.evidence) + 1
            assert all(item["incident_id"] == str(incident_id) for item in saved.values["evidence"])
            assert (
                restore_log_collection_record(
                    saved.values["log_collection"],
                    saved.values["evidence"],
                    expected_incident_id=incident_id,
                )
                == collected
            )

    asyncio.run(scenario())
