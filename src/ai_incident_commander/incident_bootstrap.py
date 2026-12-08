"""Trusted composition of the durable, read-only incident workflow."""

import asyncio
from collections.abc import AsyncGenerator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from langgraph.types import RetryPolicy

from ai_incident_commander.application.checkpoint_bootstrap import (
    postgres_checkpoint_runtime_lifespan,
)
from ai_incident_commander.application.evidence_collection import EvidenceCollector
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import DatabaseConfigurationError
from ai_incident_commander.observability_bootstrap import (
    ObservabilityCollectionSettings,
    observability_collection_lifespan,
)
from ai_incident_commander.orchestration.incident_graph import (
    IncidentGraph,
    InvestigationPlanner,
    build_incident_graph,
)
from ai_incident_commander.orchestration.investigator_graph import (
    baseline_investigation_planner,
)

type IncidentExecutionFactory = Callable[[], AbstractAsyncContextManager[IncidentGraph]]


class IncidentRuntimeLifecycleError(RuntimeError):
    """An execution was requested outside its owning runtime scope."""


class IncidentExecutionCapacityError(RuntimeError):
    """The local runtime has no available execution slots."""


@asynccontextmanager
async def incident_workflow_lifespan(
    *,
    checkpoint_config: CheckpointRuntimeConfig,
    observability_settings: ObservabilityCollectionSettings,
    collect_metrics: EvidenceCollector,
    max_concurrent_executions: int,
    enable_analysis_review: bool = False,
    investigation_planner: InvestigationPlanner = baseline_investigation_planner,
    collector_retry_policy: RetryPolicy | None = None,
) -> AsyncGenerator[IncidentExecutionFactory]:
    """Own one collector and a bounded number of dedicated checkpoint sessions.

    Enter once per runtime event loop. Each execution context owns a fresh
    verified saver and graph. Complete or cancel and await all graph operations
    (including streams) before leaving that execution context. Never retain the
    graph beyond it. Close the context when an interrupt returns; resume in a
    fresh context with the same thread ID and compatible workflow configuration.

    The trusted runtime owner must stop admission and finish or cancel and await
    its execution tasks before exiting. Shutdown closes admission and waits for
    admitted scopes; the owner is responsible for bounded task completion.
    There is no internal queue, automatic execution retry, distributed
    concurrency control or thread authorization at this composition boundary.
    """
    if type(checkpoint_config) is not CheckpointRuntimeConfig:
        raise DatabaseConfigurationError("Dedicated checkpoint runtime configuration is required.")
    if not isinstance(observability_settings, ObservabilityCollectionSettings):
        raise ValueError("Explicit observability collection settings are required.")
    if type(max_concurrent_executions) is not int or max_concurrent_executions < 1:
        raise ValueError("Maximum concurrent executions must be a positive integer.")
    if type(enable_analysis_review) is not bool:
        raise ValueError("Analysis review flag must be a boolean.")
    if not callable(collect_metrics) or not callable(investigation_planner):
        raise ValueError("Explicit callable investigation dependencies are required.")

    owner_loop = asyncio.get_running_loop()
    accepting = True
    active = 0
    drained = asyncio.Event()
    drained.set()

    async with observability_collection_lifespan(observability_settings) as collect_logs:

        @asynccontextmanager
        async def execution() -> AsyncGenerator[IncidentGraph]:
            nonlocal active
            if asyncio.get_running_loop() is not owner_loop:
                raise IncidentRuntimeLifecycleError(
                    "Incident runtime belongs to another event loop."
                )
            if not accepting:
                raise IncidentRuntimeLifecycleError("Incident runtime is closed to new executions.")
            if active >= max_concurrent_executions:
                raise IncidentExecutionCapacityError("Incident execution capacity exhausted.")

            # No await between checking capacity and reserving the slot.
            active += 1
            drained.clear()
            try:
                async with postgres_checkpoint_runtime_lifespan(config=checkpoint_config) as saver:
                    yield build_incident_graph(
                        collect_log_result=collect_logs,
                        log_query_policy=observability_settings.query_policy,
                        collect_metrics=collect_metrics,
                        investigation_planner=investigation_planner,
                        checkpointer=saver,
                        enable_analysis_review=enable_analysis_review,
                        collector_retry_policy=collector_retry_policy,
                    )
            finally:
                active -= 1
                if active == 0:
                    drained.set()

        try:
            yield execution
        finally:
            accepting = False
            await drained.wait()
