"""Connection-free tests of incident workflow composition and resource ownership."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import cast
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest
from langchain_core.runnables import RunnableConfig
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.types import Command, RetryPolicy

from ai_incident_commander import incident_bootstrap
from ai_incident_commander.application.evidence_collection import (
    IncidentSnapshot,
    TransientEvidenceCollectionError,
)
from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_collection_result import (
    LogCollectionResult,
    LogEvidenceCollector,
)
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.domain.evidence import Evidence
from ai_incident_commander.domain.incident import Incident
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfig,
    DatabaseConfigurationError,
)
from ai_incident_commander.observability_bootstrap import ObservabilityCollectionSettings
from ai_incident_commander.orchestration.incident_graph import build_incident_graph
from ai_incident_commander.orchestration.incident_state import (
    InvestigationPlanSnapshot,
    initial_incident_state,
)


async def _metrics(_incident: IncidentSnapshot) -> list[Evidence]:
    return []


async def _logs(_incident: IncidentSnapshot) -> LogCollectionResult:
    raise AssertionError("Unexpected log collection.")


async def _planner(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
    return InvestigationPlanSnapshot(sources=["metrics"], rationale="Inspect metrics.")


@pytest.fixture
def config(tmp_path: Path) -> CheckpointRuntimeConfig:
    return CheckpointRuntimeConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_runtime",
        password_file=tmp_path / "password",
        sslrootcert=tmp_path / "ca.crt",
        connect_timeout_seconds=5,
    )


@pytest.fixture
def settings() -> ObservabilityCollectionSettings:
    # The collector lifecycle is replaced at the composition boundary; no MCP
    # client settings or secret files are required for these tests.
    value = Mock(spec=ObservabilityCollectionSettings)
    value.query_policy = LogQueryPolicy(limit_per_service=2)
    return cast(ObservabilityCollectionSettings, value)


class Resources:
    def __init__(self) -> None:
        self.events: list[str] = []
        self.configs: list[CheckpointRuntimeConfig] = []
        self.settings: list[ObservabilityCollectionSettings] = []
        self.savers: list[InMemorySaver] = []
        self.shared_saver: InMemorySaver | None = None
        self.open_failure: Exception | None = None
        self.log_collector: LogEvidenceCollector = _logs

    @asynccontextmanager
    async def observability(
        self, settings: ObservabilityCollectionSettings
    ) -> AsyncGenerator[LogEvidenceCollector]:
        self.settings.append(settings)
        self.events.append("collector-open")
        try:
            yield self.log_collector
        finally:
            self.events.append("collector-close")

    @asynccontextmanager
    async def checkpoint(
        self, *, config: CheckpointRuntimeConfig
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        self.configs.append(config)
        if self.open_failure is not None:
            raise self.open_failure
        saver = self.shared_saver if self.shared_saver is not None else InMemorySaver()
        self.savers.append(saver)
        self.events.append("checkpoint-open")
        try:
            yield cast(AsyncPostgresSaver, saver)
        finally:
            self.events.append("checkpoint-close")


@pytest.fixture
def resources(monkeypatch: pytest.MonkeyPatch) -> Resources:
    value = Resources()
    monkeypatch.setattr(
        incident_bootstrap, "observability_collection_lifespan", value.observability
    )
    monkeypatch.setattr(
        incident_bootstrap, "postgres_checkpoint_runtime_lifespan", value.checkpoint
    )
    return value


def test_wires_shared_collector_and_distinct_savers(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    retry = RetryPolicy(retry_on=TransientEvidenceCollectionError)
    builder = Mock(wraps=build_incident_graph)
    monkeypatch.setattr(incident_bootstrap, "build_incident_graph", builder)
    monkeypatch.setattr(
        DatabaseConfig, "from_environment", Mock(side_effect=AssertionError("Admin fallback"))
    )

    async def scenario() -> None:
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=_metrics,
            max_concurrent_executions=2,
            investigation_planner=_planner,
            enable_analysis_review=True,
            collector_retry_policy=retry,
        ) as execution:
            assert resources.events == ["collector-open"]
            async with execution() as first, execution() as second:
                assert first is not second
                assert resources.savers[0] is not resources.savers[1]
                assert resources.events.count("checkpoint-open") == 2
                assert resources.events.count("checkpoint-close") == 0
            assert resources.events.count("checkpoint-close") == 2
        assert resources.events[-1] == "collector-close"

    asyncio.run(scenario())
    assert resources.settings == [settings]
    assert len(resources.configs) == 2
    assert all(value is config for value in resources.configs)
    assert builder.call_count == 2
    for call, saver in zip(builder.call_args_list, resources.savers, strict=True):
        kwargs = call.kwargs
        assert kwargs["collect_log_result"] is _logs
        assert kwargs["log_query_policy"] is settings.query_policy
        assert kwargs["collect_metrics"] is _metrics
        assert kwargs["investigation_planner"] is _planner
        assert kwargs["checkpointer"] is saver
        assert kwargs["enable_analysis_review"] is True
        assert kwargs["collector_retry_policy"] is retry
        assert "collect_logs" not in kwargs


@pytest.mark.parametrize("limit", [0, -1, True, 1.5])
def test_invalid_capacity_rejected_before_resource_acquisition(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
    limit: object,
) -> None:
    async def scenario() -> None:
        with pytest.raises(ValueError, match="positive integer"):
            async with incident_bootstrap.incident_workflow_lifespan(
                checkpoint_config=config,
                observability_settings=settings,
                collect_metrics=_metrics,
                max_concurrent_executions=cast(int, limit),
            ):
                pytest.fail("Invalid configuration accepted.")

    asyncio.run(scenario())
    assert resources.events == []


@pytest.mark.parametrize("invalid", ["missing", "administrative"])
def test_rejects_non_runtime_configuration(
    settings: ObservabilityCollectionSettings, resources: Resources, invalid: str
) -> None:
    value = None if invalid == "missing" else Mock(spec=DatabaseConfig)

    async def scenario() -> None:
        with pytest.raises(DatabaseConfigurationError, match="Dedicated checkpoint runtime"):
            async with incident_bootstrap.incident_workflow_lifespan(
                checkpoint_config=cast(CheckpointRuntimeConfig, value),
                observability_settings=settings,
                collect_metrics=_metrics,
                max_concurrent_executions=1,
            ):
                pytest.fail("Invalid configuration accepted.")

    asyncio.run(scenario())
    assert resources.events == []


def test_capacity_rejected_before_open_and_released_after_exit(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
) -> None:
    async def scenario() -> None:
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=_metrics,
            max_concurrent_executions=1,
        ) as execution:
            async with execution():
                with pytest.raises(incident_bootstrap.IncidentExecutionCapacityError):
                    async with execution():
                        pytest.fail("Capacity exceeded.")
                assert len(resources.configs) == 1
            async with execution():
                assert len(resources.configs) == 2
        assert resources.events.count("checkpoint-close") == 2

    asyncio.run(scenario())


@pytest.mark.parametrize("stage", ["open", "build", "caller"])
def test_failure_releases_slot_and_preserves_error(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
    monkeypatch: pytest.MonkeyPatch,
    stage: str,
) -> None:
    failure = RuntimeError("Synthetic failure.")
    original_builder = build_incident_graph

    async def scenario() -> None:
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=_metrics,
            max_concurrent_executions=1,
        ) as execution:
            if stage == "open":
                resources.open_failure = failure
            if stage == "build":
                monkeypatch.setattr(
                    incident_bootstrap, "build_incident_graph", Mock(side_effect=failure)
                )
            with pytest.raises(RuntimeError) as caught:
                async with execution():
                    assert stage == "caller"
                    raise failure
            assert caught.value is failure
            assert resources.events.count("checkpoint-close") == (0 if stage == "open" else 1)
            resources.open_failure = None
            monkeypatch.setattr(incident_bootstrap, "build_incident_graph", original_builder)
            async with execution():
                pass
        assert resources.events[-1] == "collector-close"

    asyncio.run(scenario())


def test_cancellation_releases_checkpoint_and_capacity(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
) -> None:
    async def scenario() -> None:
        entered = asyncio.Event()
        blocked = asyncio.Event()
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=_metrics,
            max_concurrent_executions=1,
        ) as execution:

            async def owner() -> None:
                async with execution():
                    entered.set()
                    await blocked.wait()

            task = asyncio.create_task(owner())
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(task, timeout=5)
                assert resources.events.count("checkpoint-close") == 1
                async with execution():
                    pass
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        assert resources.events[-1] == "collector-close"

    asyncio.run(scenario())


def test_factory_rejects_closed_runtime(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
) -> None:
    async def scenario() -> None:
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=_metrics,
            max_concurrent_executions=1,
        ) as execution:
            pass
        with pytest.raises(incident_bootstrap.IncidentRuntimeLifecycleError, match="closed"):
            async with execution():
                pytest.fail("Closed runtime accepted execution.")

    asyncio.run(scenario())
    assert resources.configs == []


def test_factory_rejects_another_event_loop(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
) -> None:
    async def scenario() -> None:
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=_metrics,
            max_concurrent_executions=1,
        ) as execution:

            async def foreign() -> None:
                with pytest.raises(
                    incident_bootstrap.IncidentRuntimeLifecycleError, match="event loop"
                ):
                    async with execution():
                        pytest.fail("Foreign loop accepted execution.")

            await asyncio.wait_for(asyncio.to_thread(lambda: asyncio.run(foreign())), timeout=5)

    asyncio.run(scenario())
    assert resources.configs == []


def test_interrupt_and_resume_across_execution_scopes(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
) -> None:
    # A shared memory saver models persistent state, not independent DB sessions.
    resources.shared_saver = InMemorySaver()
    now = datetime(2026, 12, 3, 12, tzinfo=UTC)
    state = initial_incident_state(
        Incident(
            incident_id=uuid4(),
            title="API errors",
            description="HTTP 500",
            created_at=now,
            updated_at=now,
        )
    )
    run_config: RunnableConfig = {"configurable": {"thread_id": str(uuid4())}}
    calls = 0

    async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
        nonlocal calls
        calls += 1
        return []

    async def scenario() -> None:
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=metrics,
            max_concurrent_executions=1,
            investigation_planner=_planner,
            enable_analysis_review=True,
        ) as execution:
            async with execution() as graph:
                result = await graph.ainvoke(state, config=run_config)
                assert len(result["__interrupt__"]) == 1
            assert resources.events.count("checkpoint-close") == 1
            async with execution() as resumed:
                assert resumed is not graph
                result = await resumed.ainvoke(
                    Command(resume={"outcome": "acknowledged"}), config=run_config
                )
                assert result["analysis_review"] == {"outcome": "acknowledged", "note": None}
                assert (await resumed.aget_state(run_config)).next == ()
        assert calls == 1
        assert resources.events.count("checkpoint-close") == 2

    asyncio.run(scenario())


def test_shutdown_stops_admission_and_drains_active_execution(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
) -> None:
    async def scenario() -> None:
        ready: asyncio.Future[incident_bootstrap.IncidentExecutionFactory] = (
            asyncio.get_running_loop().create_future()
        )
        entered = asyncio.Event()
        stop = asyncio.Event()
        closing = asyncio.Event()
        release = asyncio.Event()

        async def runtime_owner() -> None:
            async with incident_bootstrap.incident_workflow_lifespan(
                checkpoint_config=config,
                observability_settings=settings,
                collect_metrics=_metrics,
                max_concurrent_executions=2,
            ) as execution:
                ready.set_result(execution)
                await stop.wait()
                closing.set()
                # No suspension between signalling and entering the shutdown path.

        async def execution_owner() -> None:
            execution = await ready
            async with execution():
                entered.set()
                await release.wait()

        runtime_task = asyncio.create_task(runtime_owner())
        execution_task = asyncio.create_task(execution_owner())
        try:
            await asyncio.wait_for(entered.wait(), timeout=5)
            execution = ready.result()
            stop.set()
            await asyncio.wait_for(closing.wait(), timeout=5)
            assert not runtime_task.done()
            assert "collector-close" not in resources.events
            with pytest.raises(incident_bootstrap.IncidentRuntimeLifecycleError, match="closed"):
                async with execution():
                    pytest.fail("Shutdown admitted a new execution.")
            release.set()
            await asyncio.wait_for(execution_task, timeout=5)
            await asyncio.wait_for(runtime_task, timeout=5)
        finally:
            release.set()
            stop.set()
            for task in (execution_task, runtime_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(execution_task, runtime_task, return_exceptions=True)
        assert resources.events == [
            "collector-open",
            "checkpoint-open",
            "checkpoint-close",
            "collector-close",
        ]

    asyncio.run(scenario())


def test_structured_log_result_reaches_real_graph(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
) -> None:
    now = datetime(2026, 12, 3, 12, tzinfo=UTC)
    state = initial_incident_state(
        Incident(
            incident_id=uuid4(),
            title="API errors",
            description="HTTP 500",
            created_at=now,
            updated_at=now,
        )
    )
    state["incident"]["affected_services"] = ["checkout"]
    calls = 0

    async def logs(incident: IncidentSnapshot) -> LogCollectionResult:
        nonlocal calls
        calls += 1
        plan = settings.query_policy.plan_for(incident)
        return LogCollectionResult(
            evidence=(),
            coverage=LogCollectionCoverage(
                incident_id=UUID(incident["incident_id"]),
                collection_id=uuid4(),
                plan=plan,
                service_results=(
                    ServiceLogCoverage(
                        service_name="checkout",
                        collected_at=now + timedelta(seconds=1),
                        entry_count=0,
                        limit_reached=False,
                    ),
                ),
            ),
        )

    async def planner(_incident: IncidentSnapshot) -> InvestigationPlanSnapshot:
        return InvestigationPlanSnapshot(sources=["logs"], rationale="Inspect logs.")

    async def metrics(_incident: IncidentSnapshot) -> list[Evidence]:
        raise AssertionError("Metrics were not selected.")

    resources.log_collector = logs

    async def scenario() -> None:
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=metrics,
            max_concurrent_executions=1,
            investigation_planner=planner,
        ) as execution:
            async with execution() as graph:
                result = await graph.ainvoke(
                    state, config={"configurable": {"thread_id": str(uuid4())}}
                )
                assert result["workflow_phase"] == "analyzing"
                assert result["evidence"] == []
                assert "log_collection" in result
        assert calls == 1

    asyncio.run(scenario())


def test_opening_connection_reserves_capacity_and_cancellation_releases_it(
    config: CheckpointRuntimeConfig,
    settings: ObservabilityCollectionSettings,
    resources: Resources,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        opening = asyncio.Event()
        blocked = asyncio.Event()
        closed = asyncio.Event()
        attempts = 0

        @asynccontextmanager
        async def slow_open(
            *, config: CheckpointRuntimeConfig
        ) -> AsyncGenerator[AsyncPostgresSaver]:
            nonlocal attempts
            attempts += 1
            try:
                opening.set()
                await blocked.wait()
                yield cast(AsyncPostgresSaver, InMemorySaver())
            finally:
                closed.set()

        monkeypatch.setattr(incident_bootstrap, "postgres_checkpoint_runtime_lifespan", slow_open)
        async with incident_bootstrap.incident_workflow_lifespan(
            checkpoint_config=config,
            observability_settings=settings,
            collect_metrics=_metrics,
            max_concurrent_executions=1,
        ) as execution:

            async def owner() -> None:
                async with execution():
                    pytest.fail("Unexpected completion of connection opening.")

            task = asyncio.create_task(owner())
            try:
                await asyncio.wait_for(opening.wait(), timeout=5)
                with pytest.raises(incident_bootstrap.IncidentExecutionCapacityError):
                    async with execution():
                        pytest.fail("Capacity exceeded during connection opening.")
                assert attempts == 1
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(task, timeout=5)
                assert closed.is_set()
                monkeypatch.setattr(
                    incident_bootstrap, "postgres_checkpoint_runtime_lifespan", resources.checkpoint
                )
                async with execution():
                    pass
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())
