"""Opt-in PostgreSQL integration tests for the nested incident graph checkpointer.

Requires a pre-provisioned local langgraph_checkpoint schema. Tests never run
AsyncPostgresSaver.setup() and only delete checkpoints owned by their thread IDs.
"""

import asyncio
import os
import signal
import subprocess
import sys
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import IO
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5

import pytest
from _checkpoint_restart_worker import (
    STRUCTURED_POLICY,
    legacy_restart_log,
    structured_incident,
    structured_metric,
    structured_result,
    wait_for_committed_writes,
)
from _checkpoint_test_config import (
    build_checkpoint_worker_environment,
    checkpoint_tests_enabled,
    load_checkpoint_test_config,
)
from langchain_core.runnables import RunnableConfig
from langgraph.types import Command
from psycopg import AsyncConnection
from psycopg.rows import tuple_row

from ai_incident_commander.application.checkpoint_bootstrap import (
    postgres_checkpoint_runtime_lifespan,
)
from ai_incident_commander.application.log_collection_result import LogCollectionResult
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


def _local_checkpoint_config() -> CheckpointRuntimeConfig:
    if not checkpoint_tests_enabled():
        pytest.skip("Set RUN_DB_CHECKPOINT_TESTS=1 to enable checkpoint database tests")
    return load_checkpoint_test_config()


async def _assert_prepared_checkpoint_schema(config: CheckpointRuntimeConfig) -> None:
    """Read-only preflight; schema migrations must be applied out of band."""
    async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
        conn = saver.conn
        if not isinstance(conn, AsyncConnection):
            raise AssertionError("Checkpoint preflight requires a dedicated connection.")
        async with conn.cursor(row_factory=tuple_row) as cursor:
            await cursor.execute(
                """
                SELECT current_database(), current_user, current_schema(),
                       current_setting('search_path'),
                       to_regclass('langgraph_checkpoint.checkpoints') IS NOT NULL,
                       to_regclass('langgraph_checkpoint.checkpoint_blobs') IS NOT NULL,
                       to_regclass('langgraph_checkpoint.checkpoint_writes') IS NOT NULL,
                       to_regclass('langgraph_checkpoint.checkpoint_migrations') IS NOT NULL,
                       NOT EXISTS (
                           SELECT 1
                           FROM pg_catalog.pg_class AS c
                           JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
                           WHERE n.nspname = 'public' AND c.relname = 'checkpoints'
                       )
                """
            )
            identity = await cursor.fetchone()

    if identity != (
        config.database,
        config.username,
        "langgraph_checkpoint",
        "langgraph_checkpoint",
        True,
        True,
        True,
        True,
        True,
    ):
        pytest.fail("Checkpoint integration schema is missing or the connection is misconfigured")


def _open_worker_diagnostics(path: Path) -> IO[bytes]:
    """Keep raw diagnostics local; never overwrite or follow an existing file."""
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")


async def _start_checkpoint_worker(
    config: CheckpointRuntimeConfig,
    diagnostics: Path,
    *argv: str,
) -> asyncio.subprocess.Process:
    environment = build_checkpoint_worker_environment(config)
    with _open_worker_diagnostics(diagnostics) as stderr:
        return await asyncio.create_subprocess_exec(
            sys.executable,
            *argv,
            env=environment,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=stderr,
        )


def _incident() -> Incident:
    return Incident(
        incident_id=uuid4(),
        title="Checkpoint integration incident",
        description="Read-only diagnostic checkpoint persistence test",
        created_at=_OBSERVED_AT,
        updated_at=_OBSERVED_AT,
    )


async def _logs(incident: IncidentSnapshot) -> list[Evidence]:
    incident_id = UUID(incident["incident_id"])
    evidence_id = uuid5(NAMESPACE_URL, f"checkpoint-integration:{incident_id}")
    return [
        Evidence(
            evidence_id=evidence_id,
            incident_id=incident_id,
            evidence_type=EvidenceType.LOG,
            source="checkpoint-integration-test",
            source_reference=f"log-{evidence_id}",
            summary="Integration test observation",
            observed_at=_OBSERVED_AT,
            collected_at=_OBSERVED_AT,
            metadata={},
        )
    ]


async def _metrics(_incident: IncidentSnapshot) -> list[Evidence]:
    return []


def _thread_id() -> str:
    return f"checkpoint-integration-{uuid4()}"


def test_completed_incident_persists_across_independent_checkpointer_lifespans() -> None:
    """Persist the actual parent + Investigator graph and reload its history."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    incident = _incident()

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        try:
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=_logs,
                    collect_metrics=_metrics,
                    checkpointer=saver,
                )
                result = await graph.ainvoke(
                    initial_incident_state(incident),
                    config=run_config,
                    durability="sync",
                )
                assert result["workflow_phase"] == "analyzing"
                assert len(result["evidence"]) == 1

            # The first DB connection has closed. This graph has a fresh saver.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=_logs,
                    collect_metrics=_metrics,
                    checkpointer=saver,
                )
                snapshot = await graph.aget_state(run_config)
                history = [item async for item in graph.aget_state_history(run_config)]

                assert snapshot.next == ()
                assert snapshot.values["workflow_phase"] == "analyzing"
                assert snapshot.values["incident"]["incident_id"] == str(incident.incident_id)
                assert snapshot.values["evidence"] == result["evidence"]
                assert snapshot.values["hypotheses"] == []
                assert len(history) >= 2
                assert any(item.values.get("workflow_phase") == "planning" for item in history)
        finally:
            # The ID is random and owned only by this test. Never truncate tables.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(thread_id)

    asyncio.run(scenario())


def test_checkpoint_threads_remain_isolated_in_shared_postgres_schema() -> None:
    """Two independent incident runs cannot read each other's checkpoint state."""
    config = _local_checkpoint_config()
    first_id, second_id = _thread_id(), _thread_id()
    first, second = _incident(), _incident()
    first_config: RunnableConfig = {"configurable": {"thread_id": first_id}}
    second_config: RunnableConfig = {"configurable": {"thread_id": second_id}}

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        try:
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=_logs,
                    collect_metrics=_metrics,
                    checkpointer=saver,
                )
                await graph.ainvoke(
                    initial_incident_state(first), config=first_config, durability="sync"
                )
                await graph.ainvoke(
                    initial_incident_state(second), config=second_config, durability="sync"
                )

            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=_logs,
                    collect_metrics=_metrics,
                    checkpointer=saver,
                )
                first_state = (await graph.aget_state(first_config)).values
                second_state = (await graph.aget_state(second_config)).values
                assert first_state["incident"]["incident_id"] == str(first.incident_id)
                assert second_state["incident"]["incident_id"] == str(second.incident_id)
                assert first_state["workflow_phase"] == "analyzing"
                assert second_state["workflow_phase"] == "analyzing"
                assert len(first_state["evidence"]) == len(second_state["evidence"]) == 1
                assert first_state["evidence"][0]["incident_id"] == str(first.incident_id)
                assert second_state["evidence"][0]["incident_id"] == str(second.incident_id)
                assert first_state["evidence"] != second_state["evidence"]
        finally:
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(first_id)
                await saver.adelete_thread(second_id)

    asyncio.run(scenario())


def test_failed_parallel_collector_resumes_across_independent_checkpointer_lifespans() -> None:
    """Persist pending writes and resume only unfinished read-only work."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    incident = _incident()
    calls = {"planner": 0, "logs": 0, "metrics": 0}
    metric_id = uuid5(NAMESPACE_URL, f"checkpoint-metric:{incident.incident_id}")
    log_id = uuid5(NAMESPACE_URL, f"checkpoint-integration:{incident.incident_id}")

    async def planner(_snapshot: IncidentSnapshot) -> InvestigationPlanSnapshot:
        calls["planner"] += 1
        return create_investigation_plan(
            sources=["logs", "metrics"],
            rationale="Verify PostgreSQL recovery of parallel diagnostic collectors.",
        )

    async def counting_logs(snapshot: IncidentSnapshot) -> list[Evidence]:
        calls["logs"] += 1
        return await _logs(snapshot)

    async def transient_metrics(snapshot: IncidentSnapshot) -> list[Evidence]:
        calls["metrics"] += 1
        if calls["metrics"] == 1:
            # Wait for the actual persisted sibling result, not a timing guess.
            await wait_for_committed_writes(
                config,
                thread_id,
                {"evidence": [snapshot_evidence(item) for item in await _logs(snapshot)]},
            )
            raise RuntimeError("Simulated transient metrics collector failure")

        return [
            Evidence(
                evidence_id=metric_id,
                incident_id=UUID(snapshot["incident_id"]),
                evidence_type=EvidenceType.METRIC,
                source="checkpoint-integration-test",
                source_reference=f"metric-{metric_id}",
                summary="Metric observation after manual resume",
                observed_at=_OBSERVED_AT,
                collected_at=_OBSERVED_AT,
                metadata={},
            )
        ]

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        try:
            # First lifespan: logs succeeds; metrics fails in the same superstep.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=counting_logs,
                    collect_metrics=transient_metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                )
                with pytest.raises(
                    RuntimeError, match="Simulated transient metrics collector failure"
                ):
                    await graph.ainvoke(
                        initial_incident_state(incident),
                        config=run_config,
                        durability="sync",
                    )

                assert calls == {"planner": 1, "logs": 1, "metrics": 1}
                failed_state = await graph.aget_state(run_config)
                assert failed_state.next  # The parent graph is not yet finished.

            # New saver and graph: manually resume the *same* thread with no new input.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=counting_logs,
                    collect_metrics=transient_metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                )
                result = await graph.ainvoke(None, config=run_config, durability="sync")
                state = await graph.aget_state(run_config)

                assert result["workflow_phase"] == "analyzing"
                assert state.next == ()
                assert state.values["workflow_phase"] == "analyzing"
                assert state.values["incident"]["incident_id"] == str(incident.incident_id)
                assert state.values["evidence"] == result["evidence"]
                assert len(result["evidence"]) == 2
                assert {item["evidence_id"] for item in result["evidence"]} == {
                    str(log_id),
                    str(metric_id),
                }
                assert calls == {"planner": 1, "logs": 1, "metrics": 2}
        finally:
            # Delete only this test's random thread, including failed-step writes.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(thread_id)

    asyncio.run(scenario())


def test_failed_investigation_resumes_after_python_process_restart(tmp_path: Path) -> None:
    """A failed parallel step resumes in a fresh Python process using PostgreSQL."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    incident = _incident()
    trace_path = tmp_path / "checkpoint-restart-events.txt"
    worker = Path(__file__).with_name("_checkpoint_restart_worker.py")
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}

    def run_worker(phase: str) -> None:
        # Each subprocess is a new interpreter, graph and PostgreSQL connection.
        environment = build_checkpoint_worker_environment(config)
        with _open_worker_diagnostics(tmp_path / f"worker-{phase}.stderr") as stderr:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(worker),
                    phase,
                    thread_id,
                    str(incident.incident_id),
                    str(trace_path),
                ],
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr,
                check=False,
                timeout=45,
            )
        assert completed.returncode == 0, (
            f"Checkpoint {phase} worker exited with code {completed.returncode}; "
            f"inspect worker-{phase}.stderr locally."
        )

    async def inspect_state() -> None:
        async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
            graph = build_incident_graph(
                collect_logs=_logs,
                collect_metrics=_metrics,
                checkpointer=saver,
            )
            state = await graph.aget_state(run_config)
            assert state.next == ()
            assert state.values["workflow_phase"] == "analyzing"
            assert state.values["incident"]["incident_id"] == str(incident.incident_id)
            assert len(state.values["evidence"]) == 2
            assert {item["evidence_type"] for item in state.values["evidence"]} == {
                EvidenceType.LOG.value,
                EvidenceType.METRIC.value,
            }

    async def cleanup() -> None:
        async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
            await saver.adelete_thread(thread_id)

    asyncio.run(_assert_prepared_checkpoint_schema(config))
    try:
        run_worker("fail")
        assert Counter(trace_path.read_text(encoding="utf-8").splitlines()) == {
            "fail:planner": 1,
            "fail:logs": 1,
            "fail:metrics": 1,
        }
        run_worker("resume")
        assert Counter(trace_path.read_text(encoding="utf-8").splitlines()) == {
            "fail:planner": 1,
            "fail:logs": 1,
            "fail:metrics": 1,
            "resume:metrics": 1,
        }
        asyncio.run(inspect_state())
    finally:
        # Remove only checkpoints created under this test's random thread ID.
        asyncio.run(cleanup())


@pytest.mark.skipif(os.name != "posix", reason="SIGKILL test requires POSIX")
def test_inflight_collector_recovers_after_sigkill(tmp_path: Path) -> None:
    """SIGKILL only the owned worker, after logs' pending write is committed."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    incident = _incident()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    worker_path = Path(__file__).with_name("_checkpoint_restart_worker.py")
    trace_path = tmp_path / "checkpoint-sigkill-events.txt"
    argv = (
        str(worker_path),
        "hang",
        thread_id,
        str(incident.incident_id),
        str(trace_path),
    )
    expected_first_events = {"hang:planner", "hang:logs", "hang:metrics"}

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        child: asyncio.subprocess.Process | None = None
        try:
            # Only the process handle created here may be killed. No shell or PID lookup.
            child = await _start_checkpoint_worker(config, tmp_path / "worker-hang.stderr", *argv)

            async def wait_for_committed_logs() -> None:
                await wait_for_committed_writes(
                    config,
                    thread_id,
                    {
                        "evidence": [
                            snapshot_evidence(legacy_restart_log(snapshot_incident(incident)))
                        ]
                    },
                    timeout=30,
                )
                async with asyncio.timeout(10):
                    while not expected_first_events.issubset(
                        set(
                            trace_path.read_text(encoding="utf-8").splitlines()
                            if trace_path.exists()
                            else []
                        )
                    ):
                        assert child is not None and child.returncode is None, (
                            "Worker exited before crash injection."
                        )
                        await asyncio.sleep(0.1)

            await wait_for_committed_logs()
            assert child.returncode is None
            child.kill()  # SIGKILL only this test-owned subprocess (WSL/Linux).
            await asyncio.wait_for(child.wait(), timeout=10)
            assert child.returncode == -signal.SIGKILL

            # Read the unfinished parent state from an independent connection.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=_logs,
                    collect_metrics=_metrics,
                    checkpointer=saver,
                )
                unfinished = await graph.aget_state(run_config)
                assert unfinished.next

            # Fresh interpreter; use the production graph and the same thread_id.
            child = await _start_checkpoint_worker(
                config,
                tmp_path / "worker-resume.stderr",
                str(worker_path),
                "resume",
                thread_id,
                str(incident.incident_id),
                str(trace_path),
            )
            await asyncio.wait_for(child.wait(), timeout=45)
            assert child.returncode == 0, (
                f"Resume worker failed with exit code {child.returncode}; "
                "inspect worker-resume.stderr locally."
            )

            assert Counter(trace_path.read_text(encoding="utf-8").splitlines()) == {
                "hang:planner": 1,
                "hang:logs": 1,
                "hang:metrics": 1,
                "resume:metrics": 1,
            }
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=_logs,
                    collect_metrics=_metrics,
                    checkpointer=saver,
                )
                completed = await graph.aget_state(run_config)
                assert completed.next == ()
                assert completed.values["workflow_phase"] == "analyzing"
                assert completed.values["incident"]["incident_id"] == str(incident.incident_id)
                assert {item["evidence_type"] for item in completed.values["evidence"]} == {
                    EvidenceType.LOG.value,
                    EvidenceType.METRIC.value,
                }
                assert len(completed.values["evidence"]) == 2
        finally:
            # Always reap our child before deleting its test-owned checkpoint data.
            if child is not None:
                if child.returncode is None:
                    child.kill()
                await asyncio.wait_for(child.wait(), timeout=10)
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(thread_id)

    asyncio.run(scenario())


def test_analysis_review_survives_independent_postgres_lifespans() -> None:
    """Persist a real HITL interrupt and resume it without replaying investigation."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    incident = _incident()
    calls = {"planner": 0, "logs": 0, "metrics": 0}
    expected_review = {
        "outcome": "needs_follow_up",
        "note": "Inspect the most recent deployment before remediation.",
    }

    async def planner(_snapshot: IncidentSnapshot) -> InvestigationPlanSnapshot:
        calls["planner"] += 1
        return create_investigation_plan(
            sources=["logs", "metrics"],
            rationale="Collect diagnostics for human analysis review.",
        )

    async def logs(snapshot: IncidentSnapshot) -> list[Evidence]:
        calls["logs"] += 1
        return await _logs(snapshot)

    async def metrics(snapshot: IncidentSnapshot) -> list[Evidence]:
        calls["metrics"] += 1
        return await _metrics(snapshot)

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        try:
            # Lifecycle A: the actual parent + Investigator reaches a persisted HITL interrupt.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=logs,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=True,
                )
                interrupted = await graph.ainvoke(
                    initial_incident_state(incident), config=run_config, durability="sync"
                )
                assert "__interrupt__" in interrupted
                assert len(interrupted["__interrupt__"]) == 1
                request = interrupted["__interrupt__"][0].value
                assert request == {
                    "kind": "analysis_review",
                    "incident_id": str(incident.incident_id),
                    "evidence_count": 1,
                    "allowed_outcomes": ["acknowledged", "needs_follow_up"],
                }
                paused = await graph.aget_state(run_config)
                assert paused.next == ("analysis_review",)
                assert paused.values["workflow_phase"] == "analyzing"
                assert paused.values.get("analysis_review") is None
                assert len(paused.values["evidence"]) == 1
                evidence_before_resume = paused.values["evidence"]
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}

            # Lifecycle B: fresh connection and compiled graph, same topology and thread.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=logs,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=True,
                )
                restored = await graph.aget_state(run_config)
                assert restored.next == ("analysis_review",)
                assert restored.values["incident"]["incident_id"] == str(incident.incident_id)
                assert restored.values["evidence"] == evidence_before_resume
                assert restored.values.get("analysis_review") is None
                assert len(restored.tasks) == 1
                assert restored.tasks[0].interrupts[0].value == request

                result = await graph.ainvoke(
                    Command(
                        resume={
                            "outcome": "needs_follow_up",
                            "note": "  Inspect the most recent deployment before remediation.  ",
                        }
                    ),
                    config=run_config,
                    durability="sync",
                )
                finished = await graph.aget_state(run_config)
                assert finished.next == ()
                assert result["analysis_review"] == expected_review
                assert finished.values["analysis_review"] == expected_review
                assert finished.values["workflow_phase"] == "analyzing"
                assert finished.values["evidence"] == evidence_before_resume
                assert finished.values["hypotheses"] == []
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}
        finally:
            # The checkpointer does not own any other thread or database objects.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(thread_id)

    asyncio.run(scenario())


def test_rejected_analysis_review_resume_can_be_corrected_across_postgres_lifespans() -> None:
    """An invalid HITL reply must not consume the pending operator review."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    incident = _incident()
    calls = {"planner": 0, "logs": 0, "metrics": 0}
    accepted_review = {
        "outcome": "needs_follow_up",
        "note": "Inspect deployment changes before remediation.",
    }

    async def planner(_snapshot: IncidentSnapshot) -> InvestigationPlanSnapshot:
        calls["planner"] += 1
        return create_investigation_plan(
            sources=["logs", "metrics"],
            rationale="Collect diagnostics before an operator reviews the incident.",
        )

    async def logs(snapshot: IncidentSnapshot) -> list[Evidence]:
        calls["logs"] += 1
        return await _logs(snapshot)

    async def metrics(snapshot: IncidentSnapshot) -> list[Evidence]:
        calls["metrics"] += 1
        return await _metrics(snapshot)

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        try:
            # Lifespan A: persist the review interrupt after completing diagnostics.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=logs,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=True,
                )
                interrupted = await graph.ainvoke(
                    initial_incident_state(incident),
                    config=run_config,
                    durability="sync",
                )
                assert len(interrupted["__interrupt__"]) == 1
                paused = await graph.aget_state(run_config)
                assert paused.next == ("analysis_review",)
                assert paused.values.get("analysis_review") is None
                evidence_before = paused.values["evidence"]
                assert len(evidence_before) == 1
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}

            # Lifespan B: untrusted input cannot smuggle remediation approval.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=logs,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=True,
                )
                with pytest.raises(ValueError, match="invalid fields"):
                    await graph.ainvoke(
                        Command(resume={"outcome": "acknowledged", "approved": True}),
                        config=run_config,
                        durability="sync",
                    )
                failed = await graph.aget_state(run_config)
                assert failed.next == ("analysis_review",)
                assert failed.values["incident"]["incident_id"] == str(incident.incident_id)
                assert failed.values.get("analysis_review") is None
                assert failed.values["evidence"] == evidence_before
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}

            # Lifespan C: a corrected reply must complete the *same* pending thread.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_logs=logs,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=True,
                )
                restored = await graph.aget_state(run_config)
                assert restored.next == ("analysis_review",)
                assert restored.values.get("analysis_review") is None
                result = await graph.ainvoke(
                    Command(
                        resume={
                            "outcome": "needs_follow_up",
                            "note": "  Inspect deployment changes before remediation.  ",
                        }
                    ),
                    config=run_config,
                    durability="sync",
                )
                completed = await graph.aget_state(run_config)
                assert completed.next == ()
                assert result["analysis_review"] == accepted_review
                assert completed.values["analysis_review"] == accepted_review
                assert completed.values["workflow_phase"] == "analyzing"
                assert completed.values["incident"]["incident_id"] == str(incident.incident_id)
                assert completed.values["evidence"] == evidence_before
                assert completed.values["hypotheses"] == []
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}
        finally:
            # No DDL or table-wide cleanup: delete only this test-owned thread.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(thread_id)

    asyncio.run(scenario())


def _assert_structured_values(
    values: Mapping[str, object],
    *,
    incident: IncidentSnapshot,
    collected: LogCollectionResult,
    metric: Evidence,
) -> None:
    expected_record = snapshot_log_collection_record(collected)
    expected_evidence = sorted(
        [snapshot_evidence(item) for item in (*collected.evidence, metric)],
        key=lambda item: item["evidence_id"],
    )
    assert values["incident"] == incident
    assert values["workflow_phase"] == "analyzing"
    assert values["hypotheses"] == []
    assert values["log_collection"] == expected_record
    assert values["evidence"] == expected_evidence
    assert (
        restore_log_collection_record(
            values["log_collection"],
            values["evidence"],
            expected_incident_id=UUID(incident["incident_id"]),
        )
        == collected
    )


@pytest.mark.parametrize("count", [0, 1, 2], ids=["empty", "nonempty", "limited"])
@pytest.mark.parametrize("review", [False, True], ids=["completed", "hitl"])
def test_structured_collection_persists_across_postgres_lifespans(count: int, review: bool) -> None:
    """Reload actual persisted report and evidence; resume review without new collection."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    incident = structured_incident()
    state = initial_incident_state(incident)
    incident_snapshot = snapshot_incident(incident)
    collected = structured_result(incident_snapshot, count=count, collection_id=uuid4())
    metric = structured_metric(incident_snapshot)
    calls = {"planner": 0, "logs": 0, "metrics": 0}
    accepted_review = {"outcome": "acknowledged", "note": None}

    async def planner(snapshot: IncidentSnapshot) -> InvestigationPlanSnapshot:
        calls["planner"] += 1
        assert snapshot == incident_snapshot
        return create_investigation_plan(
            sources=["logs", "metrics"], rationale="Verify structured checkpoint persistence."
        )

    async def logs(snapshot: IncidentSnapshot) -> LogCollectionResult:
        calls["logs"] += 1
        assert snapshot == incident_snapshot
        assert calls["logs"] == 1, "Persisted log collection must not run again."
        return collected

    async def metrics(snapshot: IncidentSnapshot) -> list[Evidence]:
        calls["metrics"] += 1
        assert snapshot == incident_snapshot
        assert calls["metrics"] == 1, "Persisted metrics must not run again."
        return [metric]

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        try:
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_log_result=logs,
                    log_query_policy=STRUCTURED_POLICY,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=review,
                )
                result = await graph.ainvoke(state, config=run_config, durability="sync")
                before = await graph.aget_state(run_config)
                _assert_structured_values(
                    before.values, incident=incident_snapshot, collected=collected, metric=metric
                )
                assert result["log_collection"] == before.values["log_collection"]
                assert result["evidence"] == before.values["evidence"]
                assert before.next == (("analysis_review",) if review else ())
                assert before.values.get("analysis_review") is None
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}
                if review:
                    assert len(result["__interrupt__"]) == 1
                    assert result["__interrupt__"][0].value["evidence_count"] == count + 1

            # Independent DB connection and compiled graph; no new input.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_log_result=logs,
                    log_query_policy=STRUCTURED_POLICY,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=review,
                )
                restored = await graph.aget_state(run_config)
                _assert_structured_values(
                    restored.values,
                    incident=incident_snapshot,
                    collected=collected,
                    metric=metric,
                )
                assert restored.values == before.values
                assert restored.next == before.next
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}
                if review:
                    assert len(restored.tasks) == 1
                    assert restored.tasks[0].interrupts[0].value == {
                        "kind": "analysis_review",
                        "incident_id": str(incident.incident_id),
                        "evidence_count": count + 1,
                        "allowed_outcomes": ["acknowledged", "needs_follow_up"],
                    }
                    resumed = await graph.ainvoke(
                        Command(resume=accepted_review), config=run_config, durability="sync"
                    )
                    assert resumed["analysis_review"] == accepted_review
                    assert resumed["log_collection"] == before.values["log_collection"]
                    assert resumed["evidence"] == before.values["evidence"]
                    assert calls == {"planner": 1, "logs": 1, "metrics": 1}

            # Verify the final state after another independent connection is opened.
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_log_result=logs,
                    log_query_policy=STRUCTURED_POLICY,
                    collect_metrics=metrics,
                    investigation_planner=planner,
                    checkpointer=saver,
                    enable_analysis_review=review,
                )
                finished = await graph.aget_state(run_config)
                _assert_structured_values(
                    finished.values,
                    incident=incident_snapshot,
                    collected=collected,
                    metric=metric,
                )
                assert finished.next == ()
                assert finished.values.get("analysis_review") == (
                    accepted_review if review else None
                )
                assert calls == {"planner": 1, "logs": 1, "metrics": 1}
        finally:
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(thread_id)

    asyncio.run(scenario())


def test_structured_checkpoint_reports_remain_isolated_in_postgres() -> None:
    """A shared schema must not mix two threads' reports or evidence."""
    config = _local_checkpoint_config()
    first_id, second_id = _thread_id(), _thread_id()
    first, second = structured_incident(), structured_incident()
    first_config: RunnableConfig = {"configurable": {"thread_id": first_id}}
    second_config: RunnableConfig = {"configurable": {"thread_id": second_id}}
    first_snapshot, second_snapshot = snapshot_incident(first), snapshot_incident(second)
    first_result = structured_result(first_snapshot, count=0, collection_id=uuid4())
    second_result = structured_result(second_snapshot, count=2, collection_id=uuid4())
    results = {
        str(first.incident_id): first_result,
        str(second.incident_id): second_result,
    }
    calls: Counter[str] = Counter()

    async def logs(snapshot: IncidentSnapshot) -> LogCollectionResult:
        calls[snapshot["incident_id"]] += 1
        return results[snapshot["incident_id"]]

    async def metrics(snapshot: IncidentSnapshot) -> list[Evidence]:
        return [structured_metric(snapshot)]

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        try:
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_log_result=logs,
                    log_query_policy=STRUCTURED_POLICY,
                    collect_metrics=metrics,
                    checkpointer=saver,
                )
                await graph.ainvoke(
                    initial_incident_state(first), config=first_config, durability="sync"
                )
                await graph.ainvoke(
                    initial_incident_state(second), config=second_config, durability="sync"
                )

            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_log_result=logs,
                    log_query_policy=STRUCTURED_POLICY,
                    collect_metrics=metrics,
                    checkpointer=saver,
                )
                for run_config, incident_snapshot, collected in (
                    (first_config, first_snapshot, first_result),
                    (second_config, second_snapshot, second_result),
                ):
                    saved = await graph.aget_state(run_config)
                    assert saved.next == ()
                    _assert_structured_values(
                        saved.values,
                        incident=incident_snapshot,
                        collected=collected,
                        metric=structured_metric(incident_snapshot),
                    )
                assert first_result.coverage.collection_id != second_result.coverage.collection_id
                assert calls == {str(first.incident_id): 1, str(second.incident_id): 1}
        finally:
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(first_id)
                await saver.adelete_thread(second_id)

    asyncio.run(scenario())


@pytest.mark.parametrize("count", [0, 1, 2], ids=["empty", "nonempty", "limited"])
@pytest.mark.parametrize("failed_source", ["metrics", "logs"])
@pytest.mark.parametrize(
    "phase",
    [
        "fail",
        pytest.param(
            "hang", marks=pytest.mark.skipif(os.name != "posix", reason="SIGKILL requires POSIX")
        ),
    ],
    ids=["failure", "sigkill"],
)
def test_structured_pending_writes_survive_process_restart(
    tmp_path: Path, phase: str, failed_source: str, count: int
) -> None:
    """Recover a real persisted child result in a new interpreter, in both directions."""
    config = _local_checkpoint_config()
    thread_id = _thread_id()
    run_config: RunnableConfig = {"configurable": {"thread_id": thread_id}}
    incident = structured_incident()
    snapshot = snapshot_incident(incident)
    collection_id = uuid4()
    collected = structured_result(snapshot, count=count, collection_id=collection_id)
    metric = structured_metric(snapshot)
    trace = tmp_path / "structured-restart-events.txt"
    worker = Path(__file__).with_name("_checkpoint_restart_worker.py")
    expected: dict[str, object] = (
        {"evidence": [snapshot_evidence(metric)]}
        if failed_source == "logs"
        else {
            "evidence": [snapshot_evidence(item) for item in collected.evidence],
            "log_collection": snapshot_log_collection_record(collected),
        }
    )
    initial_events = {f"{phase}:{name}": 1 for name in ("planner", "logs", "metrics")}

    async def start_worker(worker_phase: str) -> asyncio.subprocess.Process:
        return await _start_checkpoint_worker(
            config,
            tmp_path / f"worker-{worker_phase}.stderr",
            str(worker),
            worker_phase,
            thread_id,
            str(incident.incident_id),
            str(trace),
            failed_source,
            str(count),
            str(collection_id),
        )

    async def forbidden_logs(_snapshot: IncidentSnapshot) -> LogCollectionResult:
        raise AssertionError("State inspection must not invoke logs.")

    async def forbidden_metrics(_snapshot: IncidentSnapshot) -> list[Evidence]:
        raise AssertionError("State inspection must not invoke metrics.")

    async def scenario() -> None:
        await _assert_prepared_checkpoint_schema(config)
        child: asyncio.subprocess.Process | None = None
        try:
            child = await start_worker(phase)
            if phase == "hang":
                await wait_for_committed_writes(config, thread_id, expected, timeout=30)
                # Both branches must have entered before the test-owned worker is killed.
                async with asyncio.timeout(10):
                    while not initial_events.keys() <= set(
                        trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
                    ):
                        assert child.returncode is None, "Worker exited before crash injection."
                        await asyncio.sleep(0.1)
                assert child.returncode is None
                child.kill()
                await asyncio.wait_for(child.wait(), timeout=10)
                assert child.returncode == -signal.SIGKILL
            else:
                await asyncio.wait_for(child.wait(), timeout=45)
                assert child.returncode == 0, (
                    f"Failure worker exit code: {child.returncode}; inspect worker-fail.stderr locally."
                )
            assert Counter(trace.read_text(encoding="utf-8").splitlines()) == initial_events

            # Independent DB reader verifies the exact successful pending writes after exit.
            await wait_for_committed_writes(config, thread_id, expected, timeout=10)
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_log_result=forbidden_logs,
                    log_query_policy=STRUCTURED_POLICY,
                    collect_metrics=forbidden_metrics,
                    checkpointer=saver,
                )
                unfinished = await graph.aget_state(run_config)
                assert unfinished.next
                assert unfinished.values["incident"] == snapshot

            child = await start_worker("resume")
            await asyncio.wait_for(child.wait(), timeout=45)
            assert child.returncode == 0, (
                f"Resume worker exit code: {child.returncode}; inspect worker-resume.stderr locally."
            )
            assert Counter(trace.read_text(encoding="utf-8").splitlines()) == {
                **initial_events,
                f"resume:{failed_source}": 1,
            }
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                graph = build_incident_graph(
                    collect_log_result=forbidden_logs,
                    log_query_policy=STRUCTURED_POLICY,
                    collect_metrics=forbidden_metrics,
                    checkpointer=saver,
                )
                finished = await graph.aget_state(run_config)
                assert finished.next == ()
                _assert_structured_values(
                    finished.values, incident=snapshot, collected=collected, metric=metric
                )
        finally:
            if child is not None:
                if child.returncode is None:
                    child.kill()
                await asyncio.wait_for(child.wait(), timeout=10)
            async with postgres_checkpoint_runtime_lifespan(config=config) as saver:
                await saver.adelete_thread(thread_id)

    asyncio.run(scenario())
