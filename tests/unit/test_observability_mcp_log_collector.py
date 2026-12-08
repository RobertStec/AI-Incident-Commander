"""Unit tests for bounded Observability MCP log collection."""

import asyncio
import ssl
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import httpx2
import pytest
from mcp import Client, MCPError
from mcp.client.auth.exceptions import OAuthFlowError

from ai_incident_commander.application.evidence_collection import (
    IncidentSnapshot,
    TransientEvidenceCollectionError,
)
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.application.observability_mcp_contract import (
    OBS_ACCESS_DENIED,
    OBS_BACKEND_REJECTED,
    OBS_BACKEND_TRANSIENT,
    OBS_INVALID_BACKEND_RESPONSE,
    InvalidObservabilityMcpResponseError,
)
from ai_incident_commander.infrastructure import (
    observability_mcp_log_collector as collector_module,
)
from ai_incident_commander.infrastructure.observability_mcp_client import (
    OutboundRequestSecurityError,
)
from ai_incident_commander.infrastructure.observability_mcp_log_collector import (
    ObservabilityMcpCapacityError,
    ObservabilityMcpDeadlineError,
    ObservabilityMcpLogCollector,
    ObservabilityMcpToolError,
)

INCIDENT_ID = UUID(int=1)
COLLECTION_ID = UUID(int=2)

END = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
START = END - timedelta(minutes=15)
COLLECTED_AT = END + timedelta(seconds=5)
TIMESTAMP_NS = 1796039700000000000


@pytest.fixture
def incident() -> IncidentSnapshot:
    return IncidentSnapshot(
        incident_id=str(INCIDENT_ID),
        title="Elevated HTTP error rate",
        description="HTTP 500 responses increased.",
        status="open",
        severity="high",
        affected_services=["payments", "checkout", "checkout"],
        detected_at=END.isoformat(),
        created_at=END.isoformat(),
        updated_at=END.isoformat(),
        resolved_at=None,
    )


class FakeMcpSession:
    """Managed test session without external network operations."""

    def __init__(self, responses: list[object]) -> None:
        self.client = Mock(spec=Client)
        self.call_tool = AsyncMock(side_effect=responses)
        self.client.call_tool = self.call_tool
        self.opened = 0
        self.closed = 0

    @asynccontextmanager
    async def open(self) -> AsyncGenerator[Client]:
        self.opened += 1
        try:
            yield cast(Client, self.client)
        finally:
            self.closed += 1


def _response(
    service: str,
    count: int,
) -> SimpleNamespace:
    return SimpleNamespace(
        is_error=False,
        structured_content={
            "service_name": service,
            "start": START.isoformat(),
            "end": END.isoformat(),
            "entries": [
                {
                    "timestamp_ns": TIMESTAMP_NS,
                    "line": "HTTP 500",
                }
                for _ in range(count)
            ],
            "limit_reached": count == 2,
        },
    )


def _collector(
    session: FakeMcpSession,
) -> ObservabilityMcpLogCollector:
    return ObservabilityMcpLogCollector(
        client_factory=session.open,
        policy=LogQueryPolicy(limit_per_service=2),
        now=lambda: COLLECTED_AT,
        new_collection_id=lambda: COLLECTION_ID,
    )


def test_collector_executes_plan_and_preserves_coverage(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession([_response("checkout", 2), _response("payments", 0)])

    result = asyncio.run(_collector(session)(incident))

    assert session.opened == session.closed == 1
    assert session.call_tool.await_count == 2

    assert result.coverage.incident_id == INCIDENT_ID
    assert result.coverage.collection_id == COLLECTION_ID
    assert result.coverage.total_entries == 2
    assert result.coverage.services_with_limit_reached == ("checkout",)
    assert result.coverage.service_results[1].entry_count == 0

    assert len(result.evidence) == 2
    assert all(item.service_name == "checkout" for item in result.evidence)
    assert all(item.collected_at == COLLECTED_AT for item in result.evidence)

    for service, call in zip(
        ("checkout", "payments"),
        session.call_tool.await_args_list,
        strict=True,
    ):
        assert call.args == ("search_service_logs",)
        assert call.kwargs == {
            "arguments": {
                "service_name": service,
                "start": START.isoformat(),
                "end": END.isoformat(),
                "limit": 2,
            }
        }


def test_collector_preserves_all_empty_responses(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])

    result = asyncio.run(_collector(session)(incident))

    assert result.evidence == ()
    assert result.coverage.total_entries == 0
    assert len(result.coverage.service_results) == 2
    assert session.closed == 1


@pytest.mark.parametrize(
    "services",
    [[], [f"service-{i}" for i in range(6)]],
)
def test_collector_rejects_invalid_plan_before_io(
    incident: IncidentSnapshot,
    services: list[str],
) -> None:
    session = FakeMcpSession([])
    incident["affected_services"] = services

    with pytest.raises(ValueError):
        asyncio.run(_collector(session)(incident))

    assert session.opened == session.closed == 0
    session.call_tool.assert_not_awaited()


def test_collector_rejects_invalid_incident_identity_before_io(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession([])
    incident["incident_id"] = "invalid-uuid"

    with pytest.raises(ValueError):
        asyncio.run(_collector(session)(incident))

    assert session.opened == 0
    session.call_tool.assert_not_awaited()


def test_collector_rejects_tool_error_without_using_payload(
    incident: IncidentSnapshot,
) -> None:
    response = _response("checkout", 2)
    response.is_error = True

    session = FakeMcpSession([response])

    with pytest.raises(ObservabilityMcpToolError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


def test_collector_rejects_missing_structured_content(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession([SimpleNamespace(is_error=False, structured_content=None)])

    with pytest.raises(InvalidObservabilityMcpResponseError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


def test_collector_rejects_response_for_different_service(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession([_response("inventory", 1)])

    with pytest.raises(InvalidObservabilityMcpResponseError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


def test_collector_classifies_transient_backend_error(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession(
        [
            MCPError(
                code=OBS_BACKEND_TRANSIENT,
                message="OBS_BACKEND_TRANSIENT",
            )
        ]
    )

    with pytest.raises(TransientEvidenceCollectionError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


@pytest.mark.parametrize(
    "code",
    [
        OBS_ACCESS_DENIED,
        OBS_BACKEND_REJECTED,
        OBS_INVALID_BACKEND_RESPONSE,
        -32099,
    ],
)
def test_collector_rejects_non_retryable_protocol_errors(
    incident: IncidentSnapshot,
    code: int,
) -> None:
    canary = "synthetic-sensitive-error-canary"

    session = FakeMcpSession([MCPError(code=code, message=canary)])

    with pytest.raises(ObservabilityMcpToolError) as exc_info:
        asyncio.run(_collector(session)(incident))

    assert canary not in str(exc_info.value)
    assert session.call_tool.await_count == 1
    assert session.closed == 1


def test_collector_does_not_return_partial_success(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession(
        [
            _response("checkout", 2),
            MCPError(
                code=OBS_BACKEND_TRANSIENT,
                message="OBS_BACKEND_TRANSIENT",
            ),
        ]
    )

    with pytest.raises(TransientEvidenceCollectionError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 2
    assert session.closed == 1


@pytest.mark.parametrize(
    "error_type",
    [httpx2.ConnectTimeout, httpx2.ReadTimeout],
)
def test_collector_classifies_transport_timeout(
    incident: IncidentSnapshot,
    error_type: type[httpx2.TimeoutException],
) -> None:
    session = FakeMcpSession([error_type("synthetic timeout")])

    with pytest.raises(TransientEvidenceCollectionError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


def test_collector_classifies_nested_retryable_exception_group(
    incident: IncidentSnapshot,
) -> None:
    error = ExceptionGroup(
        "synthetic group",
        [
            httpx2.ReadTimeout("synthetic timeout"),
            ExceptionGroup(
                "nested group",
                [
                    MCPError(
                        code=OBS_BACKEND_TRANSIENT,
                        message="synthetic backend failure",
                    ),
                ],
            ),
        ],
    )
    session = FakeMcpSession([error])

    with pytest.raises(TransientEvidenceCollectionError):
        asyncio.run(_collector(session)(incident))

    assert session.closed == 1


@pytest.mark.parametrize(
    "other",
    [
        MCPError(
            code=OBS_ACCESS_DENIED,
            message="synthetic ACL denial",
        ),
        RuntimeError("unexpected failure"),
    ],
)
def test_collector_rejects_mixed_exception_group(
    incident: IncidentSnapshot,
    other: Exception,
) -> None:
    error = ExceptionGroup(
        "synthetic mixed group",
        [httpx2.ReadTimeout("synthetic timeout"), other],
    )
    session = FakeMcpSession([error])

    with pytest.raises(ObservabilityMcpToolError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


@pytest.mark.parametrize(
    "cause",
    [
        ssl.SSLCertVerificationError("synthetic TLS failure"),
        OAuthFlowError("synthetic OAuth failure"),
        OutboundRequestSecurityError("synthetic policy violation"),
    ],
)
def test_collector_rejects_timeout_with_permanent_cause(
    incident: IncidentSnapshot,
    cause: Exception,
) -> None:
    error = httpx2.ConnectTimeout("synthetic timeout")
    error.__cause__ = cause

    session = FakeMcpSession([error])

    with pytest.raises(ObservabilityMcpToolError):
        asyncio.run(_collector(session)(incident))

    assert session.closed == 1


@pytest.mark.parametrize(
    "error",
    [
        httpx2.ConnectError("synthetic connection failure"),
        httpx2.WriteTimeout("synthetic write timeout"),
        httpx2.PoolTimeout("synthetic pool timeout"),
        OAuthFlowError("synthetic OAuth failure"),
        OutboundRequestSecurityError("synthetic policy violation"),
        ssl.SSLError("synthetic TLS failure"),
    ],
)
def test_collector_rejects_non_retryable_transport_or_auth_error(
    incident: IncidentSnapshot,
    error: Exception,
) -> None:
    session = FakeMcpSession([error])

    with pytest.raises(ObservabilityMcpToolError):
        asyncio.run(_collector(session)(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


def test_collector_does_not_promote_unknown_wrapper(
    incident: IncidentSnapshot,
) -> None:
    error = RuntimeError("synthetic unexpected wrapper")
    error.__cause__ = httpx2.ReadTimeout("synthetic timeout")

    session = FakeMcpSession([error])

    with pytest.raises(RuntimeError) as exc_info:
        asyncio.run(_collector(session)(incident))

    assert exc_info.value is error
    assert session.closed == 1


def test_collector_rejects_unclassified_transient_exception(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession([TransientEvidenceCollectionError("unexpected transient error")])

    with pytest.raises(ObservabilityMcpToolError):
        asyncio.run(_collector(session)(incident))

    assert session.closed == 1


@pytest.mark.parametrize("stage", ["enter", "exit"])
def test_collector_classifies_session_lifecycle_timeout(
    incident: IncidentSnapshot,
    stage: str,
) -> None:
    session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])

    @asynccontextmanager
    async def open_with_failure() -> AsyncGenerator[Client]:
        if stage == "enter":
            raise httpx2.ConnectTimeout("synthetic startup timeout")

        async with session.open() as client:
            yield client

        raise httpx2.ReadTimeout("synthetic cleanup timeout")

    collector = ObservabilityMcpLogCollector(
        client_factory=open_with_failure,
        policy=LogQueryPolicy(limit_per_service=2),
        now=lambda: COLLECTED_AT,
        new_collection_id=lambda: COLLECTION_ID,
    )

    with pytest.raises(TransientEvidenceCollectionError):
        asyncio.run(collector(incident))

    expected_sessions = 0 if stage == "enter" else 1
    expected_calls = 0 if stage == "enter" else 2

    assert session.opened == session.closed == expected_sessions
    assert session.call_tool.await_count == expected_calls


def test_collector_does_not_retry_cleanup_timeout_after_permanent_failure(
    incident: IncidentSnapshot,
) -> None:
    session = FakeMcpSession([SimpleNamespace(is_error=False, structured_content=None)])

    @asynccontextmanager
    async def open_with_failure() -> AsyncGenerator[Client]:
        async with session.open() as client:
            try:
                yield client
            finally:
                raise httpx2.ReadTimeout("synthetic cleanup timeout")

    collector = ObservabilityMcpLogCollector(
        client_factory=open_with_failure,
        policy=LogQueryPolicy(limit_per_service=2),
        now=lambda: COLLECTED_AT,
        new_collection_id=lambda: COLLECTION_ID,
    )

    with pytest.raises(ObservabilityMcpToolError):
        asyncio.run(collector(incident))

    assert session.call_tool.await_count == 1
    assert session.closed == 1


@pytest.mark.parametrize(
    "error",
    [
        asyncio.CancelledError(),
        BaseExceptionGroup(
            "synthetic cancellation group",
            [
                asyncio.CancelledError(),
                httpx2.ReadTimeout("synthetic timeout"),
            ],
        ),
    ],
)
def test_collector_preserves_cancellation(
    incident: IncidentSnapshot,
    error: BaseException,
) -> None:
    session = FakeMcpSession([error])

    with pytest.raises(type(error)) as exc_info:
        asyncio.run(_collector(session)(incident))

    assert exc_info.value is error
    assert session.closed == 1


def test_concurrent_collections_use_isolated_sessions(
    incident: IncidentSnapshot,
) -> None:
    async def scenario() -> None:
        first_session = FakeMcpSession([])
        second_session = FakeMcpSession([])

        sessions = iter((first_session, second_session))
        collection_ids = iter((COLLECTION_ID, UUID(int=3)))

        both_entered = asyncio.Event()
        release = asyncio.Event()
        entered_count = 0

        async def respond(
            _name: str,
            *,
            arguments: dict[str, object],
        ) -> SimpleNamespace:
            nonlocal entered_count

            service = arguments["service_name"]
            assert isinstance(service, str)

            if service == "checkout":
                entered_count += 1
                if entered_count == 2:
                    both_entered.set()

                await release.wait()

            return _response(
                service,
                1 if service == "checkout" else 0,
            )

        first_session.call_tool.side_effect = respond
        second_session.call_tool.side_effect = respond

        @asynccontextmanager
        async def open_session() -> AsyncGenerator[Client]:
            async with next(sessions).open() as client:
                yield client

        collector = ObservabilityMcpLogCollector(
            client_factory=open_session,
            policy=LogQueryPolicy(limit_per_service=2),
            now=lambda: COLLECTED_AT,
            new_collection_id=lambda: next(collection_ids),
        )

        async with asyncio.timeout(5):
            async with asyncio.TaskGroup() as group:
                first_task = group.create_task(collector(incident))
                second_task = group.create_task(collector(incident))

                await both_entered.wait()

                assert first_session.opened == 1
                assert second_session.opened == 1
                assert first_session.closed == 0
                assert second_session.closed == 0
                assert first_session.call_tool.await_count == 1
                assert second_session.call_tool.await_count == 1

                release.set()

        first = first_task.result()
        second = second_task.result()

        assert first_session.opened == first_session.closed == 1
        assert second_session.opened == second_session.closed == 1
        assert first_session.call_tool.await_count == 2
        assert second_session.call_tool.await_count == 2

        assert {
            first.coverage.collection_id,
            second.coverage.collection_id,
        } == {COLLECTION_ID, UUID(int=3)}

        (first_evidence,) = first.evidence
        (second_evidence,) = second.evidence

        assert first_evidence.source_reference == second_evidence.source_reference
        assert first_evidence.evidence_id != second_evidence.evidence_id

        assert first_evidence.metadata["collection_id"] == str(first.coverage.collection_id)
        assert second_evidence.metadata["collection_id"] == str(second.coverage.collection_id)

    asyncio.run(scenario())


def test_collector_closes_session_on_task_cancellation(
    incident: IncidentSnapshot,
) -> None:
    async def scenario() -> None:
        session = FakeMcpSession([])
        request_started = asyncio.Event()
        release = asyncio.Event()

        async def blocked_request(
            _name: str,
            *,
            arguments: dict[str, object],
        ) -> SimpleNamespace:
            assert arguments["service_name"] == "checkout"

            request_started.set()
            await release.wait()

            return _response("checkout", 0)

        session.call_tool.side_effect = blocked_request
        collector = _collector(session)

        async with asyncio.timeout(5):
            async with asyncio.TaskGroup() as group:
                task = group.create_task(collector(incident))

                await request_started.wait()

                assert session.opened == 1
                assert session.closed == 0

                task.cancel()

                with pytest.raises(asyncio.CancelledError):
                    await task

        assert task.cancelled()
        assert session.opened == session.closed == 1
        assert session.call_tool.await_count == 1

    asyncio.run(scenario())


def test_new_attempt_uses_fresh_session_and_collection_identity(
    incident: IncidentSnapshot,
) -> None:
    async def scenario() -> None:
        first_session = FakeMcpSession(
            [
                _response("checkout", 2),
                MCPError(
                    code=OBS_BACKEND_TRANSIENT,
                    message="synthetic backend failure",
                ),
            ]
        )

        second_session = FakeMcpSession(
            [
                _response("checkout", 0),
                _response("payments", 1),
            ]
        )

        sessions = iter((first_session, second_session))
        collection_ids = iter((COLLECTION_ID, UUID(int=3)))

        @asynccontextmanager
        async def open_session() -> AsyncGenerator[Client]:
            async with next(sessions).open() as client:
                yield client

        collector = ObservabilityMcpLogCollector(
            client_factory=open_session,
            policy=LogQueryPolicy(limit_per_service=2),
            now=lambda: COLLECTED_AT,
            new_collection_id=lambda: next(collection_ids),
        )

        with pytest.raises(TransientEvidenceCollectionError):
            await collector(incident)

        assert first_session.opened == first_session.closed == 1
        assert second_session.opened == 0

        result = await collector(incident)

        assert second_session.opened == second_session.closed == 1
        assert first_session.call_tool.await_count == 2
        assert second_session.call_tool.await_count == 2

        assert result.coverage.collection_id == UUID(int=3)
        assert result.coverage.total_entries == 1

        (item,) = result.evidence

        assert item.service_name == "payments"
        assert item.metadata["collection_id"] == str(UUID(int=3))

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("active", "pending"),
    [
        (0, 4),
        (True, 4),
        (6, 4),
        (1.5, 4),
        (2, -1),
        (2, True),
        (2, 11),
        (2, 1.5),
    ],
)
def test_collector_rejects_invalid_capacity_configuration(
    active: object,
    pending: object,
) -> None:
    session = FakeMcpSession([])

    with pytest.raises(ValueError):
        ObservabilityMcpLogCollector(
            client_factory=session.open,
            policy=LogQueryPolicy(),
            now=lambda: COLLECTED_AT,
            max_concurrent_collections=cast(int, active),
            max_pending_collections=cast(int, pending),
        )

    assert session.opened == 0


@pytest.mark.parametrize("cancel_waiter", [False, True])
def test_collector_enforces_bounded_admission(
    incident: IncidentSnapshot,
    cancel_waiter: bool,
) -> None:
    async def scenario() -> None:
        first_session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])
        second_session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])

        sessions = iter((first_session, second_session))

        cleanup_started = asyncio.Event()
        release_cleanup = asyncio.Event()
        waiter_started = asyncio.Event()

        @asynccontextmanager
        async def open_session() -> AsyncGenerator[Client]:
            session = next(sessions)

            async with session.open() as client:
                yield client

                if session is first_session:
                    cleanup_started.set()
                    await release_cleanup.wait()

        collector = ObservabilityMcpLogCollector(
            client_factory=open_session,
            policy=LogQueryPolicy(limit_per_service=2),
            now=lambda: COLLECTED_AT,
            max_concurrent_collections=1,
            max_pending_collections=1,
        )

        async def wait_for_collection() -> None:
            waiter_started.set()
            await collector(incident)

        async with asyncio.timeout(5):
            async with asyncio.TaskGroup() as group:
                group.create_task(collector(incident))

                await cleanup_started.wait()

                waiter = group.create_task(wait_for_collection())
                await waiter_started.wait()

                assert first_session.opened == 1
                assert first_session.closed == 0
                assert second_session.opened == 0
                assert not waiter.done()

                with pytest.raises(ObservabilityMcpCapacityError):
                    await collector(incident)

                assert second_session.opened == 0

                if cancel_waiter:
                    waiter.cancel()

                    with pytest.raises(asyncio.CancelledError):
                        await waiter

                    waiter_started.clear()

                    waiter = group.create_task(wait_for_collection())
                    await waiter_started.wait()

                    assert not waiter.done()
                    assert second_session.opened == 0

                    with pytest.raises(ObservabilityMcpCapacityError):
                        await collector(incident)

                release_cleanup.set()

        assert first_session.opened == first_session.closed == 1
        assert second_session.opened == second_session.closed == 1
        assert first_session.call_tool.await_count == 2
        assert second_session.call_tool.await_count == 2

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("error", "expected_error"),
    [
        (
            MCPError(
                code=OBS_BACKEND_TRANSIENT,
                message="synthetic backend failure",
            ),
            TransientEvidenceCollectionError,
        ),
        (
            MCPError(
                code=OBS_ACCESS_DENIED,
                message="synthetic ACL denial",
            ),
            ObservabilityMcpToolError,
        ),
        (
            asyncio.CancelledError(),
            asyncio.CancelledError,
        ),
    ],
)
def test_collector_releases_capacity_after_failure(
    incident: IncidentSnapshot,
    error: BaseException,
    expected_error: type[BaseException],
) -> None:
    async def scenario() -> None:
        first_session = FakeMcpSession([error])
        second_session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])

        sessions = iter((first_session, second_session))

        @asynccontextmanager
        async def open_session() -> AsyncGenerator[Client]:
            async with next(sessions).open() as client:
                yield client

        collector = ObservabilityMcpLogCollector(
            client_factory=open_session,
            policy=LogQueryPolicy(limit_per_service=2),
            now=lambda: COLLECTED_AT,
            max_concurrent_collections=1,
            max_pending_collections=0,
        )

        async with asyncio.timeout(5):
            with pytest.raises(expected_error):
                await collector(incident)

            assert first_session.opened == first_session.closed == 1
            assert second_session.opened == 0

            result = await collector(incident)

        assert second_session.opened == second_session.closed == 1
        assert result.evidence == ()
        assert len(result.coverage.service_results) == 2

    asyncio.run(scenario())


@pytest.mark.parametrize(
    "timeout",
    [
        0,
        -1,
        121,
        True,
        False,
        float("nan"),
        float("inf"),
        "60",
        None,
    ],
)
def test_collector_rejects_invalid_deadline_configuration(
    timeout: object,
) -> None:
    session = FakeMcpSession([])

    with pytest.raises(ValueError, match="Invalid collection timeout"):
        ObservabilityMcpLogCollector(
            client_factory=session.open,
            policy=LogQueryPolicy(),
            now=lambda: COLLECTED_AT,
            collection_timeout_seconds=cast(float, timeout),
        )

    assert session.opened == 0


@pytest.fixture
def deadline_scopes(
    monkeypatch: pytest.MonkeyPatch,
) -> list[asyncio.Timeout]:
    scopes: list[asyncio.Timeout] = []

    def capture_timeout(when: float | None) -> asyncio.Timeout:
        scope = asyncio.timeout_at(when)
        scopes.append(scope)
        return scope

    monkeypatch.setattr(
        collector_module,
        "timeout_at",
        capture_timeout,
    )

    return scopes


@pytest.mark.parametrize("stage", ["enter", "call", "exit"])
def test_deadline_covers_entire_session_lifecycle(
    incident: IncidentSnapshot,
    deadline_scopes: list[asyncio.Timeout],
    stage: str,
) -> None:
    async def scenario() -> None:
        first_session = FakeMcpSession([_response("checkout", 1), _response("payments", 0)])
        second_session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])

        sessions = iter((first_session, second_session))
        blocked = asyncio.Event()
        release = asyncio.Event()

        async def block() -> None:
            blocked.set()
            await release.wait()

        async def respond(
            _name: str,
            *,
            arguments: dict[str, object],
        ) -> SimpleNamespace:
            service = arguments["service_name"]
            assert isinstance(service, str)

            if service == "payments":
                await block()

            return _response(service, 1 if service == "checkout" else 0)

        if stage == "call":
            first_session.call_tool.side_effect = respond

        @asynccontextmanager
        async def open_session() -> AsyncGenerator[Client]:
            session = next(sessions)

            async with session.open() as client:
                if session is first_session and stage == "enter":
                    await block()

                yield client

                if session is first_session and stage == "exit":
                    await block()

        collector = ObservabilityMcpLogCollector(
            client_factory=open_session,
            policy=LogQueryPolicy(limit_per_service=2),
            now=lambda: COLLECTED_AT,
            max_concurrent_collections=1,
            max_pending_collections=0,
        )

        async def expect_deadline() -> None:
            with pytest.raises(ObservabilityMcpDeadlineError):
                await collector(incident)

        async with asyncio.timeout(5):
            async with asyncio.TaskGroup() as group:
                task = group.create_task(expect_deadline())

                await blocked.wait()

                assert len(deadline_scopes) == 1

                deadline_scopes[0].reschedule(asyncio.get_running_loop().time())

                await task

            assert deadline_scopes[0].expired()
            assert first_session.opened == first_session.closed == 1
            assert second_session.opened == 0

            expected_calls = 0 if stage == "enter" else 2
            assert first_session.call_tool.await_count == expected_calls

            result = await collector(incident)

        assert second_session.opened == second_session.closed == 1
        assert result.evidence == ()
        assert result.coverage.total_entries == 0

    asyncio.run(scenario())


def test_deadline_expires_while_waiting_for_collection_slot(
    incident: IncidentSnapshot,
    deadline_scopes: list[asyncio.Timeout],
) -> None:
    async def scenario() -> None:
        first_session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])
        second_session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])

        sessions = iter((first_session, second_session))

        cleanup_started = asyncio.Event()
        release_cleanup = asyncio.Event()
        waiter_started = asyncio.Event()

        @asynccontextmanager
        async def open_session() -> AsyncGenerator[Client]:
            session = next(sessions)

            async with session.open() as client:
                yield client

                if session is first_session:
                    cleanup_started.set()
                    await release_cleanup.wait()

        collector = ObservabilityMcpLogCollector(
            client_factory=open_session,
            policy=LogQueryPolicy(limit_per_service=2),
            now=lambda: COLLECTED_AT,
            max_concurrent_collections=1,
            max_pending_collections=1,
        )

        async def expect_waiting_deadline() -> None:
            waiter_started.set()

            with pytest.raises(ObservabilityMcpDeadlineError):
                await collector(incident)

        async with asyncio.timeout(5):
            async with asyncio.TaskGroup() as group:
                group.create_task(collector(incident))

                await cleanup_started.wait()

                waiter = group.create_task(expect_waiting_deadline())
                await waiter_started.wait()

                assert len(deadline_scopes) == 2
                assert second_session.opened == 0

                deadline_scopes[1].reschedule(asyncio.get_running_loop().time())

                await waiter

                assert deadline_scopes[1].expired()
                assert not deadline_scopes[0].expired()
                assert second_session.opened == 0
                assert first_session.closed == 0

                release_cleanup.set()

            result = await collector(incident)

        assert first_session.opened == first_session.closed == 1
        assert second_session.opened == second_session.closed == 1
        assert result.evidence == ()

    asyncio.run(scenario())


def test_collector_does_not_misclassify_unrelated_timeout(
    incident: IncidentSnapshot,
) -> None:
    error = TimeoutError("synthetic unrelated timeout")
    session = FakeMcpSession([error])

    with pytest.raises(TimeoutError) as exc_info:
        asyncio.run(_collector(session)(incident))

    assert exc_info.value is error
    assert session.opened == session.closed == 1


@pytest.mark.parametrize("security_failure", [False, True])
def test_deadline_never_returns_late_success_or_retries_security_failure(
    incident: IncidentSnapshot,
    deadline_scopes: list[asyncio.Timeout],
    security_failure: bool,
) -> None:
    async def scenario() -> None:
        session = FakeMcpSession([_response("checkout", 0), _response("payments", 0)])

        cleanup_started = asyncio.Event()
        release = asyncio.Event()

        @asynccontextmanager
        async def open_session() -> AsyncGenerator[Client]:
            async with session.open() as client:
                yield client

                cleanup_started.set()

                try:
                    await release.wait()
                except asyncio.CancelledError:
                    if security_failure:
                        raise OutboundRequestSecurityError("synthetic security failure") from None

        collector = ObservabilityMcpLogCollector(
            client_factory=open_session,
            policy=LogQueryPolicy(limit_per_service=2),
            now=lambda: COLLECTED_AT,
        )

        expected_error = (
            ObservabilityMcpToolError if security_failure else ObservabilityMcpDeadlineError
        )

        async def expect_failure() -> None:
            with pytest.raises(expected_error):
                await collector(incident)

        async with asyncio.timeout(5):
            async with asyncio.TaskGroup() as group:
                task = group.create_task(expect_failure())

                await cleanup_started.wait()

                deadline_scopes[0].reschedule(asyncio.get_running_loop().time())

                await task

        assert deadline_scopes[0].expired()
        assert session.opened == session.closed == 1
        assert session.call_tool.await_count == 2

    asyncio.run(scenario())
