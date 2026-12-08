"""Read-only incident log collection through the secure Observability MCP client."""

import asyncio
import ssl
from asyncio import timeout_at
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import datetime
from uuid import UUID, uuid4

import httpx2
from mcp import Client, MCPError
from mcp.client.auth.exceptions import OAuthFlowError

from ai_incident_commander.application.evidence_collection import (
    IncidentSnapshot,
    TransientEvidenceCollectionError,
)
from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_collection_result import LogCollectionResult
from ai_incident_commander.application.log_query_policy import (
    LogQueryPlan,
    LogQueryPolicy,
)
from ai_incident_commander.application.observability_evidence_mapper import map_logs_to_evidence
from ai_incident_commander.application.observability_mcp_contract import (
    OBS_BACKEND_TRANSIENT,
    InvalidObservabilityMcpResponseError,
    validate_logs_search_result,
)
from ai_incident_commander.domain.evidence import Evidence
from ai_incident_commander.infrastructure.observability_mcp_client import (
    OutboundRequestSecurityError,
)

DEFAULT_MAX_CONCURRENT_COLLECTIONS = 2
DEFAULT_MAX_PENDING_COLLECTIONS = 4

MAX_CONCURRENT_COLLECTIONS = 5
MAX_PENDING_COLLECTIONS = 10

DEFAULT_COLLECTION_TIMEOUT_SECONDS = 60.0
MIN_COLLECTION_TIMEOUT_SECONDS = 1.0
MAX_COLLECTION_TIMEOUT_SECONDS = 120.0

type McpClientFactory = Callable[[], AbstractAsyncContextManager[Client]]


class ObservabilityMcpToolError(RuntimeError):
    """The MCP session or tool failed without a recognized retryable error."""


class ObservabilityMcpCapacityError(RuntimeError):
    """The local collection capacity has been exhausted."""


class ObservabilityMcpDeadlineError(RuntimeError):
    """The total collection time budget has been exhausted."""


def _all_retryable_leaves(error: BaseException) -> bool:
    """Require every exception group leaf to be explicitly retryable."""
    pending = [error]

    while pending:
        current = pending.pop()

        if isinstance(current, BaseExceptionGroup):
            pending.extend(current.exceptions)
        elif isinstance(current, MCPError):
            if current.code != OBS_BACKEND_TRANSIENT:
                return False
        elif not isinstance(
            current,
            (httpx2.ConnectTimeout, httpx2.ReadTimeout),
        ):
            return False

    return True


def _is_retryable_failure(error: Exception) -> bool:
    """Classify failures conservatively, with security errors taking precedence."""
    if not _all_retryable_leaves(error):
        return False

    pending: list[BaseException] = [error]
    visited: set[int] = set()

    while pending:
        current = pending.pop()

        if id(current) in visited:
            continue

        visited.add(id(current))

        if not isinstance(current, Exception):
            return False

        if isinstance(
            current,
            (
                ssl.SSLError,
                OAuthFlowError,
                OutboundRequestSecurityError,
                InvalidObservabilityMcpResponseError,
                ObservabilityMcpToolError,
                TransientEvidenceCollectionError,
                ValueError,
                TypeError,
                AssertionError,
            ),
        ):
            return False

        if isinstance(current, MCPError):
            if current.code != OBS_BACKEND_TRANSIENT:
                return False

        if isinstance(current, httpx2.HTTPError) and not isinstance(
            current,
            (httpx2.ConnectTimeout, httpx2.ReadTimeout),
        ):
            return False

        if isinstance(current, BaseExceptionGroup):
            if not _all_retryable_leaves(current):
                return False

            pending.extend(current.exceptions)

        cause = current.__cause__
        context = current.__context__

        if cause is not None:
            pending.append(cause)

        if context is not None and context is not cause:
            if not _all_retryable_leaves(context):
                return False

            pending.append(context)

    return True


class ObservabilityMcpLogCollector:
    """Execute a bounded log collection using a managed MCP session."""

    def __init__(
        self,
        *,
        client_factory: McpClientFactory,
        policy: LogQueryPolicy,
        now: Callable[[], datetime],
        new_collection_id: Callable[[], UUID] = uuid4,
        max_concurrent_collections: int = DEFAULT_MAX_CONCURRENT_COLLECTIONS,
        max_pending_collections: int = DEFAULT_MAX_PENDING_COLLECTIONS,
        collection_timeout_seconds: float = DEFAULT_COLLECTION_TIMEOUT_SECONDS,
    ) -> None:
        if (
            type(max_concurrent_collections) is not int
            or not 1 <= max_concurrent_collections <= MAX_CONCURRENT_COLLECTIONS
        ):
            raise ValueError("Invalid concurrent collection limit.")

        if (
            type(max_pending_collections) is not int
            or not 0 <= max_pending_collections <= MAX_PENDING_COLLECTIONS
        ):
            raise ValueError("Invalid pending collection limit.")

        if (
            type(collection_timeout_seconds) not in (int, float)
            or not MIN_COLLECTION_TIMEOUT_SECONDS
            <= collection_timeout_seconds
            <= MAX_COLLECTION_TIMEOUT_SECONDS
        ):
            raise ValueError("Invalid collection timeout.")

        self._client_factory = client_factory
        self._policy = policy
        self._now = now
        self._new_collection_id = new_collection_id

        self._collection_slots = asyncio.BoundedSemaphore(max_concurrent_collections)
        self._max_admitted_collections = max_concurrent_collections + max_pending_collections
        self._admitted_collections = 0
        self._collection_timeout_seconds = float(collection_timeout_seconds)

    async def __call__(
        self,
        incident: IncidentSnapshot,
    ) -> LogCollectionResult:
        """Execute a collection within local capacity and time budgets."""

        incident_id = UUID(incident["incident_id"])
        plan = self._policy.plan_for(incident)

        if self._admitted_collections >= self._max_admitted_collections:
            raise ObservabilityMcpCapacityError("Observability MCP collection capacity exhausted.")

        loop = asyncio.get_running_loop()
        deadline_at = loop.time() + self._collection_timeout_seconds
        deadline = timeout_at(deadline_at)

        collection_id = self._new_collection_id()
        self._admitted_collections += 1

        try:
            async with deadline:
                async with self._collection_slots:
                    if loop.time() >= deadline_at:
                        raise ObservabilityMcpDeadlineError(
                            "Observability MCP collection deadline exceeded."
                        )

                    result = await self._collect(
                        incident_id=incident_id,
                        collection_id=collection_id,
                        plan=plan,
                    )

            if deadline.expired() or loop.time() >= deadline_at:
                raise ObservabilityMcpDeadlineError(
                    "Observability MCP collection deadline exceeded."
                )

            return result

        except Exception as error:
            if (
                isinstance(error, TimeoutError)
                and deadline.expired()
                and isinstance(error.__cause__, asyncio.CancelledError)
            ):
                raise ObservabilityMcpDeadlineError(
                    "Observability MCP collection deadline exceeded."
                ) from None

            if _is_retryable_failure(error):
                if deadline.expired() or loop.time() >= deadline_at:
                    raise ObservabilityMcpDeadlineError(
                        "Observability MCP collection deadline exceeded."
                    ) from None

                raise TransientEvidenceCollectionError(
                    "Observability MCP collection failed transiently."
                ) from None

            if isinstance(
                error,
                (
                    MCPError,
                    ExceptionGroup,
                    httpx2.HTTPError,
                    ssl.SSLError,
                    OAuthFlowError,
                    OutboundRequestSecurityError,
                    TransientEvidenceCollectionError,
                ),
            ):
                raise ObservabilityMcpToolError(
                    "Observability MCP request or session failed."
                ) from None

            raise

        finally:
            self._admitted_collections -= 1

    async def _collect(
        self,
        *,
        incident_id: UUID,
        collection_id: UUID,
        plan: LogQueryPlan,
    ) -> LogCollectionResult:

        evidence: list[Evidence] = []
        reports: list[ServiceLogCoverage] = []

        async with self._client_factory() as client:
            for service in plan.services:
                response = await client.call_tool(
                    "search_service_logs",
                    arguments={
                        "service_name": service,
                        "start": plan.window.start.isoformat(),
                        "end": plan.window.end.isoformat(),
                        "limit": plan.limit_per_service,
                    },
                )

                if response.is_error is not False:
                    raise ObservabilityMcpToolError("Observability MCP tool returned an error.")

                validated = validate_logs_search_result(
                    response.structured_content,
                    expected_service=service,
                    expected_start=plan.window.start,
                    expected_end=plan.window.end,
                    expected_limit=plan.limit_per_service,
                )

                collected_at = self._now()

                evidence.extend(
                    map_logs_to_evidence(
                        validated,
                        incident_id=incident_id,
                        collection_id=collection_id,
                        collected_at=collected_at,
                    )
                )

                reports.append(
                    ServiceLogCoverage(
                        service_name=service,
                        collected_at=collected_at,
                        entry_count=len(validated.entries),
                        limit_reached=validated.limit_reached,
                    )
                )

        return LogCollectionResult(
            evidence=tuple(evidence),
            coverage=LogCollectionCoverage(
                incident_id=incident_id,
                collection_id=collection_id,
                plan=plan,
                service_results=tuple(reports),
            ),
        )
