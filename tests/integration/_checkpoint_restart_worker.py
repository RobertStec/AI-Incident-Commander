"""Subprocess worker and shared fixtures for PostgreSQL checkpoint recovery tests.

Execute only from the opt-in integration test, with a unique test-owned thread ID.
Never runs AsyncPostgresSaver.setup() or mutating MCP operations.
"""

import asyncio
import sys
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

from _checkpoint_test_config import load_checkpoint_test_config
from langchain_core.runnables import RunnableConfig
from psycopg import AsyncConnection
from psycopg.rows import tuple_row

from ai_incident_commander.application.checkpoint_bootstrap import (
    postgres_checkpoint_runtime_lifespan,
)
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
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.orchestration.incident_graph import build_incident_graph
from ai_incident_commander.orchestration.incident_state import (
    IncidentSnapshot,
    InvestigationPlanSnapshot,
    create_investigation_plan,
    initial_incident_state,
    snapshot_evidence,
    snapshot_incident,
)
from ai_incident_commander.orchestration.log_collection_snapshot import (
    restore_log_collection_record,
    snapshot_log_collection_record,
)

_OBSERVED_AT = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)
_EXPECTED_FAILURE = "Simulated metrics failure before process restart"


def _append_event(trace_path: Path, phase: str, name: str) -> None:
    # Test-only cross-process instrumentation, not an application log.
    with trace_path.open("a", encoding="utf-8") as trace:
        trace.write(f"{phase}:{name}\n")


def legacy_restart_log(snapshot: IncidentSnapshot) -> Evidence:
    incident_id = UUID(snapshot["incident_id"])
    evidence_id = uuid5(NAMESPACE_URL, f"checkpoint-integration:{incident_id}")
    return Evidence(
        evidence_id=evidence_id,
        incident_id=incident_id,
        evidence_type=EvidenceType.LOG,
        source="checkpoint-restart-test",
        source_reference=f"log-{evidence_id}",
        summary="Read-only log observation",
        observed_at=_OBSERVED_AT,
        collected_at=_OBSERVED_AT,
        metadata={},
    )


async def wait_for_committed_writes(
    config: CheckpointRuntimeConfig,
    thread_id: str,
    expected: Mapping[str, object],
    *,
    timeout: float = 20,
) -> None:
    """Poll the real DB, then decode one child's exact persisted task writes.

    The SQL query only locates candidate checkpoint/task IDs. The checkpointer
    reads the serialized values; evidence and coverage must belong to one task.
    No guessed delay and no reads of unrelated test threads.
    """
    if not thread_id.startswith("checkpoint-integration-") or "evidence" not in expected:
        raise ValueError("Invalid pending-writes test scope.")
    async with asyncio.timeout(timeout):
        async with postgres_checkpoint_runtime_lifespan(config=config) as reader:
            conn = reader.conn
            if not isinstance(conn, AsyncConnection):
                raise RuntimeError("Pending-writes reader requires a dedicated connection.")

            while True:
                # The reader is private to this function. Close the SQL cursor
                # before calling the saver on the same connection.
                async with conn.cursor(row_factory=tuple_row) as cursor:
                    await cursor.execute(
                        """
                        SELECT DISTINCT checkpoint_ns, checkpoint_id, task_id
                        FROM langgraph_checkpoint.checkpoint_writes
                        WHERE thread_id = %s AND checkpoint_ns <> ''
                          AND channel = 'evidence'
                        """,
                        (thread_id,),
                    )
                    candidates = await cursor.fetchall()
                for namespace, checkpoint_id, task_id in candidates:
                    candidate: RunnableConfig = {
                        "configurable": {
                            "thread_id": thread_id,
                            "checkpoint_ns": namespace,
                            "checkpoint_id": checkpoint_id,
                        }
                    }
                    saved = await reader.aget_tuple(candidate)
                    if saved is None:
                        continue
                    actual = {
                        channel: value
                        for saved_task, channel, value in saved.pending_writes or []
                        if saved_task == task_id
                    }
                    if all(
                        channel in actual and actual[channel] == value
                        for channel, value in expected.items()
                    ):
                        return
                await asyncio.sleep(0.1)


STRUCTURED_POLICY = LogQueryPolicy(limit_per_service=2)


def structured_incident(incident_id: UUID | None = None) -> Incident:
    return Incident(
        incident_id=uuid4() if incident_id is None else incident_id,
        title="Structured checkpoint integration incident",
        description="Read-only structured collection persistence test",
        affected_services=("checkout", "payments"),
        created_at=_OBSERVED_AT,
        updated_at=_OBSERVED_AT,
    )


def structured_result(
    incident: IncidentSnapshot,
    *,
    count: int,
    collection_id: UUID,
) -> LogCollectionResult:
    """Construct real mapped evidence, including empty and limited services."""
    incident_id = UUID(incident["incident_id"])
    plan = STRUCTURED_POLICY.plan_for(incident)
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


def structured_metric(incident: IncidentSnapshot) -> Evidence:
    incident_id = UUID(incident["incident_id"])
    metric_id = uuid5(NAMESPACE_URL, f"structured-checkpoint-metric:{incident_id}")
    return Evidence(
        evidence_id=metric_id,
        incident_id=incident_id,
        evidence_type=EvidenceType.METRIC,
        source="checkpoint-integration-test",
        source_reference=f"metric-{metric_id}",
        summary="Synthetic metric observation",
        observed_at=_OBSERVED_AT,
        collected_at=_OBSERVED_AT,
        metadata={},
    )


async def _run(phase: str, thread_id: str, incident_id: UUID, trace_path: Path) -> None:
    if phase not in ("fail", "resume", "hang"):
        raise ValueError("Unknown checkpoint worker phase.")
    config = load_checkpoint_test_config()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}

    async def planner(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        _append_event(trace_path, phase, "planner")
        return create_investigation_plan(
            sources=["logs", "metrics"],
            rationale="Verify recovery after restarting the Python interpreter.",
        )

    async def logs(snapshot: IncidentSnapshot) -> list[Evidence]:
        _append_event(trace_path, phase, "logs")
        return [legacy_restart_log(snapshot)]

    async def metrics(snapshot: IncidentSnapshot) -> list[Evidence]:
        _append_event(trace_path, phase, "metrics")
        if phase == "fail":
            await wait_for_committed_writes(
                config, thread_id, {"evidence": [snapshot_evidence(legacy_restart_log(snapshot))]}
            )
            raise RuntimeError(_EXPECTED_FAILURE)
        if phase == "hang":
            # Remain in a read-only node while the parent verifies that logs'
            # pending writes have been committed to PostgreSQL.
            await asyncio.Event().wait()
            raise AssertionError("Hanging collector unexpectedly resumed.")

        evidence_id = uuid5(NAMESPACE_URL, f"checkpoint-restart-metric:{incident_id}")
        return [
            Evidence(
                evidence_id=evidence_id,
                incident_id=UUID(snapshot["incident_id"]),
                evidence_type=EvidenceType.METRIC,
                source="checkpoint-restart-test",
                source_reference=f"metric-{evidence_id}",
                summary="Read-only metric observation after restart",
                observed_at=_OBSERVED_AT,
                collected_at=_OBSERVED_AT,
                metadata={},
            )
        ]

    async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
        graph = build_incident_graph(
            collect_logs=logs,
            collect_metrics=metrics,
            investigation_planner=planner,
            checkpointer=saver,
        )
        if phase in ("fail", "hang"):
            incident = Incident(
                incident_id=incident_id,
                title="Process restart checkpoint test",
                description="Read-only failure then manual resume",
                created_at=_OBSERVED_AT,
                updated_at=_OBSERVED_AT,
            )
            if phase == "hang":
                # Expected to be killed by its own test parent, never to return.
                await graph.ainvoke(
                    initial_incident_state(incident),
                    config=run_config,
                    durability="sync",
                )
                raise AssertionError("Hanging graph unexpectedly completed.")

            try:
                await graph.ainvoke(
                    initial_incident_state(incident),
                    config=run_config,
                    durability="sync",
                )
            except RuntimeError as error:
                if str(error) != _EXPECTED_FAILURE:
                    raise
            else:
                raise AssertionError("Metrics collector did not fail as expected.")
            checkpoint = await graph.aget_state(run_config)
            assert checkpoint.next, "Failure must leave unfinished graph work."
        else:
            result = await graph.ainvoke(None, config=run_config, durability="sync")
            checkpoint = await graph.aget_state(run_config)
            assert result["workflow_phase"] == "analyzing"
            assert checkpoint.next == ()
            assert checkpoint.values["incident"]["incident_id"] == str(incident_id)
            assert len(result["evidence"]) == 2


async def _run_structured(
    phase: str,
    thread_id: str,
    incident_id: UUID,
    trace_path: Path,
    failed_source: str,
    count: int,
    collection_id: UUID,
) -> None:
    if phase not in ("fail", "hang", "resume") or failed_source not in ("logs", "metrics"):
        raise ValueError("Invalid structured worker scenario.")
    if count not in (0, 1, 2):
        raise ValueError("Invalid structured worker count.")
    config = load_checkpoint_test_config()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    incident = structured_incident(incident_id)
    snapshot = snapshot_incident(incident)
    collected = structured_result(snapshot, count=count, collection_id=collection_id)
    metric = structured_metric(snapshot)
    expected: dict[str, object] = (
        {"evidence": [snapshot_evidence(metric)]}
        if failed_source == "logs"
        else {
            "evidence": [snapshot_evidence(item) for item in collected.evidence],
            "log_collection": snapshot_log_collection_record(collected),
        }
    )
    failure = "Simulated structured collector failure before restart"

    async def planner(actual: IncidentSnapshot) -> InvestigationPlanSnapshot:
        _append_event(trace_path, phase, "planner")
        assert actual == snapshot
        assert phase != "resume", "Persisted planner unexpectedly replayed."
        return create_investigation_plan(
            sources=["logs", "metrics"], rationale="Verify structured process recovery."
        )

    async def before_collect(source: str, actual: IncidentSnapshot) -> None:
        _append_event(trace_path, phase, source)
        assert actual == snapshot
        if phase == "resume":
            assert source == failed_source, "Persisted successful collector unexpectedly replayed."
        elif source == failed_source:
            if phase == "fail":
                await wait_for_committed_writes(config, thread_id, expected)
                raise RuntimeError(failure)
            await asyncio.Event().wait()
            raise AssertionError("Hanging collector unexpectedly resumed.")

    async def logs(actual: IncidentSnapshot) -> LogCollectionResult:
        await before_collect("logs", actual)
        return collected

    async def metrics(actual: IncidentSnapshot) -> list[Evidence]:
        await before_collect("metrics", actual)
        return [metric]

    async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
        graph = build_incident_graph(
            collect_log_result=logs,
            log_query_policy=STRUCTURED_POLICY,
            collect_metrics=metrics,
            investigation_planner=planner,
            checkpointer=saver,
        )
        if phase == "hang":
            await graph.ainvoke(
                initial_incident_state(incident), config=run_config, durability="sync"
            )
            raise AssertionError("Hanging graph unexpectedly completed.")
        if phase == "fail":
            try:
                await graph.ainvoke(
                    initial_incident_state(incident), config=run_config, durability="sync"
                )
            except RuntimeError as error:
                if str(error) != failure:
                    raise
            else:
                raise AssertionError("Structured collector did not fail as expected.")
            assert (await graph.aget_state(run_config)).next
        else:
            result = await graph.ainvoke(None, config=run_config, durability="sync")
            assert result["workflow_phase"] == "analyzing"
            assert (await graph.aget_state(run_config)).next == ()
            assert (
                restore_log_collection_record(
                    result["log_collection"], result["evidence"], expected_incident_id=incident_id
                )
                == collected
            )


def main() -> None:
    if len(sys.argv) not in (5, 8):
        raise SystemExit(
            "Expected phase, thread_id, incident_id, trace_path and optional structured scenario."
        )
    phase, thread_id, incident_str, trace_str = sys.argv[1:5]
    if not thread_id.startswith("checkpoint-integration-"):
        raise SystemExit("Refusing non-test checkpoint thread ID.")
    if len(sys.argv) == 5:
        asyncio.run(_run(phase, thread_id, UUID(incident_str), Path(trace_str)))
    else:
        failed_source, count, collection_id = sys.argv[5:]
        asyncio.run(
            _run_structured(
                phase,
                thread_id,
                UUID(incident_str),
                Path(trace_str),
                failed_source,
                int(count),
                UUID(collection_id),
            )
        )


if __name__ == "__main__":
    main()
