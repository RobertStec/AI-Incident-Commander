"""Trusted composition configuration for read-only observability collection."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from mcp import Client
from pydantic import BaseModel, ConfigDict, Field, InstanceOf, field_validator

from ai_incident_commander.application.clock import Clock
from ai_incident_commander.application.evidence_collection import (
    IncidentSnapshot,
)
from ai_incident_commander.application.log_collection_result import (
    LogCollectionResult,
    LogEvidenceCollector,
)
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.infrastructure.observability_mcp_client import (
    ObservabilityMcpClientSettings,
    observability_mcp_client_lifespan,
)
from ai_incident_commander.infrastructure.observability_mcp_log_collector import (
    DEFAULT_COLLECTION_TIMEOUT_SECONDS,
    DEFAULT_MAX_CONCURRENT_COLLECTIONS,
    DEFAULT_MAX_PENDING_COLLECTIONS,
    MAX_COLLECTION_TIMEOUT_SECONDS,
    MAX_CONCURRENT_COLLECTIONS,
    MAX_PENDING_COLLECTIONS,
    MIN_COLLECTION_TIMEOUT_SECONDS,
    ObservabilityMcpLogCollector,
)
from ai_incident_commander.infrastructure.system_clock import SystemClock


class ObservabilityCollectionSettings(BaseModel):
    """Immutable deployment-managed configuration for log collection.

    Construct once from trusted runtime configuration.
    Never populate from incident data, graph state or LLM output.
    """

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        validate_default=True,
        hide_input_in_errors=True,
    )

    client: InstanceOf[ObservabilityMcpClientSettings]

    query_policy: InstanceOf[LogQueryPolicy] = Field(
        default_factory=LogQueryPolicy,
    )

    max_concurrent_collections: int = Field(
        default=DEFAULT_MAX_CONCURRENT_COLLECTIONS,
        ge=1,
        le=MAX_CONCURRENT_COLLECTIONS,
    )

    max_pending_collections: int = Field(
        default=DEFAULT_MAX_PENDING_COLLECTIONS,
        ge=0,
        le=MAX_PENDING_COLLECTIONS,
    )

    collection_timeout_seconds: float = Field(
        default=DEFAULT_COLLECTION_TIMEOUT_SECONDS,
        ge=MIN_COLLECTION_TIMEOUT_SECONDS,
        le=MAX_COLLECTION_TIMEOUT_SECONDS,
        allow_inf_nan=False,
    )

    @field_validator("collection_timeout_seconds", mode="before")
    @classmethod
    def validate_timeout_type(cls, value: object) -> object:
        """Accept only the numeric types supported by the collector."""

        if type(value) is not int and type(value) is not float:
            raise ValueError("Invalid collection timeout type.")

        return value


def create_observability_log_collector(
    settings: ObservabilityCollectionSettings,
    *,
    clock: Clock | None = None,
) -> ObservabilityMcpLogCollector:
    """Wire a read-only collector from trusted runtime configuration.

    Construct once per runtime event loop, not once per incident.
    Each collection opens its own managed MCP client session.
    """
    resolved_clock = clock if clock is not None else SystemClock()

    def client_factory() -> AbstractAsyncContextManager[Client]:
        return observability_mcp_client_lifespan(settings.client)

    return ObservabilityMcpLogCollector(
        client_factory=client_factory,
        policy=settings.query_policy,
        now=resolved_clock.now,
        max_concurrent_collections=settings.max_concurrent_collections,
        max_pending_collections=settings.max_pending_collections,
        collection_timeout_seconds=settings.collection_timeout_seconds,
    )


class ObservabilityRuntimeLifecycleError(RuntimeError):
    """The collector was invoked outside its owning runtime scope."""


@asynccontextmanager
async def observability_collection_lifespan(
    settings: ObservabilityCollectionSettings,
    *,
    clock: Clock | None = None,
) -> AsyncGenerator[LogEvidenceCollector]:
    """Expose one shared collector within its owning runtime event loop.

    Enter once per application runtime, not once per incident.
    The runtime owner must finish or cancel and await all collection
    tasks before leaving this scope.
    """
    owner_loop = asyncio.get_running_loop()

    collector = create_observability_log_collector(
        settings,
        clock=clock,
    )

    is_open = True

    async def collect(
        incident: IncidentSnapshot,
    ) -> LogCollectionResult:
        if asyncio.get_running_loop() is not owner_loop:
            raise ObservabilityRuntimeLifecycleError(
                "Observability collector belongs to another event loop."
            )

        if not is_open:
            raise ObservabilityRuntimeLifecycleError("Observability collection runtime is closed.")

        return await collector(incident)

    try:
        yield collect
    finally:
        is_open = False
