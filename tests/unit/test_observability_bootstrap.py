"""Unit tests for trusted observability composition configuration."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest
from mcp import Client, MCPError
from pydantic import ValidationError

from ai_incident_commander import observability_bootstrap as bootstrap_module
from ai_incident_commander.application.evidence_collection import (
    IncidentSnapshot,
    TransientEvidenceCollectionError,
)
from ai_incident_commander.application.log_collection_result import (
    LogCollectionResult,
    LogEvidenceCollector,
)
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.application.observability_mcp_contract import (
    OBS_ACCESS_DENIED,
    OBS_BACKEND_TRANSIENT,
)
from ai_incident_commander.infrastructure.observability_mcp_client import (
    ObservabilityMcpClientSettings,
)
from ai_incident_commander.infrastructure.observability_mcp_log_collector import (
    ObservabilityMcpCapacityError,
    ObservabilityMcpLogCollector,
    ObservabilityMcpToolError,
)
from ai_incident_commander.observability_bootstrap import (
    ObservabilityCollectionSettings,
    ObservabilityRuntimeLifecycleError,
    create_observability_log_collector,
    observability_collection_lifespan,
)


def _client_settings() -> ObservabilityMcpClientSettings:
    """Create settings without reading secrets or opening connections."""

    return ObservabilityMcpClientSettings(
        server_url="https://observability-mcp:8000/mcp",
        issuer_url="https://auth.aic.test:8443/realms/incidents",
        client_id="incident-worker",
        client_secret_file=Path("/nonexistent/test-client.secret"),
        ca_bundle_file=Path("/nonexistent/test-ca.pem"),
    )


def test_collection_settings_defaults() -> None:
    client = _client_settings()

    settings = ObservabilityCollectionSettings(client=client)

    assert settings.client is client
    assert settings.query_policy == LogQueryPolicy()
    assert settings.max_concurrent_collections == 2
    assert settings.max_pending_collections == 4
    assert settings.collection_timeout_seconds == 60.0


@pytest.mark.parametrize(
    ("active", "pending", "timeout"),
    [
        (1, 0, 1),
        (5, 10, 120.0),
    ],
)
def test_collection_settings_accepts_explicit_boundaries(
    active: int,
    pending: int,
    timeout: float,
) -> None:
    client = _client_settings()

    policy = LogQueryPolicy(
        lookback=timedelta(minutes=30),
        limit_per_service=20,
        max_services=3,
    )

    settings = ObservabilityCollectionSettings(
        client=client,
        query_policy=policy,
        max_concurrent_collections=active,
        max_pending_collections=pending,
        collection_timeout_seconds=timeout,
    )

    assert settings.client is client
    assert settings.query_policy is policy
    assert settings.max_concurrent_collections == active
    assert settings.max_pending_collections == pending
    assert settings.collection_timeout_seconds == timeout


def test_collection_settings_requires_explicit_client() -> None:
    with pytest.raises(ValidationError):
        ObservabilityCollectionSettings.model_validate({})


@pytest.mark.parametrize("field", ["client", "query_policy"])
def test_collection_settings_requires_typed_dependencies(
    field: str,
) -> None:
    payload: dict[str, object] = {
        "client": _client_settings(),
        "query_policy": LogQueryPolicy(),
    }

    payload[field] = {}

    with pytest.raises(ValidationError):
        ObservabilityCollectionSettings.model_validate(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("max_concurrent_collections", 0),
        ("max_concurrent_collections", 6),
        ("max_concurrent_collections", True),
        ("max_concurrent_collections", "2"),
        ("max_concurrent_collections", 2.0),
        ("max_pending_collections", -1),
        ("max_pending_collections", 11),
        ("max_pending_collections", False),
        ("max_pending_collections", "4"),
        ("max_pending_collections", 4.0),
        ("collection_timeout_seconds", 0),
        ("collection_timeout_seconds", 121),
        ("collection_timeout_seconds", True),
        ("collection_timeout_seconds", "60"),
        ("collection_timeout_seconds", float("nan")),
        ("collection_timeout_seconds", float("inf")),
        ("collection_timeout_seconds", Decimal("60")),
        ("collection_timeout_seconds", None),
    ],
)
def test_collection_settings_rejects_invalid_budget(
    field: str,
    value: object,
) -> None:
    payload: dict[str, object] = {
        "client": _client_settings(),
        field: value,
    }

    with pytest.raises(ValidationError) as exc_info:
        ObservabilityCollectionSettings.model_validate(payload)

    assert exc_info.value.errors()[0]["loc"] == (field,)


def test_collection_settings_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        ObservabilityCollectionSettings.model_validate(
            {
                "client": _client_settings(),
                "unexpected_setting": True,
            }
        )


def test_collection_settings_is_immutable() -> None:
    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
    )

    with pytest.raises(ValidationError, match="frozen"):
        settings.max_pending_collections = 1

    assert settings.max_pending_collections == 4


END = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
START = END - timedelta(minutes=30)
COLLECTED_AT = END + timedelta(seconds=5)
TIMESTAMP_NS = 1796039700000000000

INCIDENT_ID = UUID(int=1)


class FixedClock:
    """Deterministic implementation of the application clock port."""

    def now(self) -> datetime:
        return COLLECTED_AT


@pytest.fixture
def incident() -> IncidentSnapshot:
    return IncidentSnapshot(
        incident_id=str(INCIDENT_ID),
        title="Elevated HTTP error rate",
        description="HTTP 500 responses increased.",
        status="open",
        severity="high",
        affected_services=["checkout"],
        detected_at=END.isoformat(),
        created_at=END.isoformat(),
        updated_at=END.isoformat(),
        resolved_at=None,
    )


def test_collector_factory_does_not_open_mcp_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lifespan = Mock(side_effect=AssertionError("MCP session opened during composition."))

    monkeypatch.setattr(
        bootstrap_module,
        "observability_mcp_client_lifespan",
        lifespan,
    )

    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
    )

    collector = create_observability_log_collector(settings)

    assert isinstance(collector, ObservabilityMcpLogCollector)
    lifespan.assert_not_called()


def test_collector_factory_wires_configured_dependencies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
        query_policy=LogQueryPolicy(
            lookback=timedelta(minutes=30),
            limit_per_service=2,
            max_services=3,
        ),
        max_concurrent_collections=1,
        max_pending_collections=0,
        collection_timeout_seconds=45.0,
    )

    clock = FixedClock()

    constructor = Mock(wraps=ObservabilityMcpLogCollector)

    monkeypatch.setattr(
        bootstrap_module,
        "ObservabilityMcpLogCollector",
        constructor,
    )

    collector = create_observability_log_collector(
        settings,
        clock=clock,
    )

    assert isinstance(collector, ObservabilityMcpLogCollector)
    constructor.assert_called_once()

    call = constructor.call_args
    assert call is not None

    arguments = call.kwargs

    assert callable(arguments["client_factory"])
    assert arguments["policy"] is settings.query_policy
    assert arguments["now"] == clock.now
    assert arguments["max_concurrent_collections"] == 1
    assert arguments["max_pending_collections"] == 0
    assert arguments["collection_timeout_seconds"] == 45.0


@pytest.mark.parametrize("inject_clock", [False, True])
def test_collector_factory_opens_fresh_session_per_collection(
    monkeypatch: pytest.MonkeyPatch,
    incident: IncidentSnapshot,
    inject_clock: bool,
) -> None:
    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
        query_policy=LogQueryPolicy(
            lookback=timedelta(minutes=30),
            limit_per_service=2,
        ),
    )

    clock = FixedClock()
    clock_factory = Mock(return_value=clock)

    monkeypatch.setattr(
        bootstrap_module,
        "SystemClock",
        clock_factory,
    )

    sessions: list[Mock] = []
    closed_sessions: list[Mock] = []
    received_settings: list[ObservabilityMcpClientSettings] = []

    @asynccontextmanager
    async def open_session(
        client_settings: ObservabilityMcpClientSettings,
    ) -> AsyncGenerator[Client]:
        received_settings.append(client_settings)

        client = Mock(spec=Client)

        client.call_tool = AsyncMock(
            return_value=SimpleNamespace(
                is_error=False,
                structured_content={
                    "service_name": "checkout",
                    "start": START.isoformat(),
                    "end": END.isoformat(),
                    "entries": [
                        {
                            "timestamp_ns": TIMESTAMP_NS,
                            "line": "HTTP 500",
                        }
                    ],
                    "limit_reached": False,
                },
            )
        )

        sessions.append(client)

        try:
            yield cast(Client, client)
        finally:
            closed_sessions.append(client)

    monkeypatch.setattr(
        bootstrap_module,
        "observability_mcp_client_lifespan",
        open_session,
    )

    async def scenario() -> None:
        collector = create_observability_log_collector(
            settings,
            clock=clock if inject_clock else None,
        )

        assert sessions == []

        async with asyncio.timeout(5):
            first = await collector(incident)
            second = await collector(incident)

        assert len(sessions) == 2
        assert sessions[0] is not sessions[1]
        assert closed_sessions == sessions

        assert len(received_settings) == 2
        assert all(item is settings.client for item in received_settings)

        assert first.coverage.incident_id == INCIDENT_ID
        assert second.coverage.incident_id == INCIDENT_ID

        assert first.coverage.collection_id != second.coverage.collection_id

        for result in (first, second):
            assert result.coverage.total_entries == 1
            assert result.coverage.plan.limit_per_service == 2
            assert result.coverage.plan.window.start == START
            assert result.coverage.plan.window.end == END

            (item,) = result.evidence

            assert item.summary == "HTTP 500"
            assert item.collected_at == COLLECTED_AT

        assert first.evidence[0].evidence_id != second.evidence[0].evidence_id

        for client in sessions:
            client.call_tool.assert_awaited_once_with(
                "search_service_logs",
                arguments={
                    "service_name": "checkout",
                    "start": START.isoformat(),
                    "end": END.isoformat(),
                    "limit": 2,
                },
            )

    asyncio.run(scenario())

    if inject_clock:
        clock_factory.assert_not_called()
    else:
        clock_factory.assert_called_once_with()


def test_collection_lifespan_creates_one_collector_per_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
    )

    factory = Mock(wraps=create_observability_log_collector)
    lifespan = Mock(side_effect=AssertionError("Unexpected MCP session initialization."))

    monkeypatch.setattr(
        bootstrap_module,
        "create_observability_log_collector",
        factory,
    )
    monkeypatch.setattr(
        bootstrap_module,
        "observability_mcp_client_lifespan",
        lifespan,
    )

    async def scenario() -> None:
        clock = FixedClock()

        async with observability_collection_lifespan(
            settings,
            clock=clock,
        ) as first:
            assert callable(first)
            factory.assert_called_once_with(settings, clock=clock)

        async with observability_collection_lifespan(
            settings,
            clock=clock,
        ) as second:
            assert callable(second)
            assert first is not second
            assert factory.call_count == 2

        lifespan.assert_not_called()

    asyncio.run(scenario())


@pytest.mark.parametrize("fail", [False, True])
def test_collection_lifespan_rejects_use_after_exit(
    monkeypatch: pytest.MonkeyPatch,
    incident: IncidentSnapshot,
    fail: bool,
) -> None:
    lifespan = Mock(side_effect=AssertionError("Unexpected MCP session."))

    monkeypatch.setattr(
        bootstrap_module,
        "observability_mcp_client_lifespan",
        lifespan,
    )

    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
    )

    async def scenario() -> None:
        try:
            async with observability_collection_lifespan(
                settings,
            ) as collect:
                if fail:
                    raise ValueError("Synthetic runtime failure.")
        except ValueError as error:
            assert fail
            assert str(error) == "Synthetic runtime failure."
        else:
            assert not fail

        with pytest.raises(
            ObservabilityRuntimeLifecycleError,
            match="runtime is closed",
        ):
            await collect(incident)

        lifespan.assert_not_called()

    asyncio.run(scenario())


def test_collection_lifespan_rejects_foreign_event_loop(
    monkeypatch: pytest.MonkeyPatch,
    incident: IncidentSnapshot,
) -> None:
    lifespan = Mock(side_effect=AssertionError("Unexpected MCP session."))

    monkeypatch.setattr(
        bootstrap_module,
        "observability_mcp_client_lifespan",
        lifespan,
    )

    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
    )

    async def scenario() -> None:
        async with observability_collection_lifespan(
            settings,
        ) as collect:

            async def invoke() -> None:
                await collect(incident)

            with pytest.raises(
                ObservabilityRuntimeLifecycleError,
                match="another event loop",
            ):
                await asyncio.to_thread(lambda: asyncio.run(invoke()))

        lifespan.assert_not_called()

    asyncio.run(scenario())


async def _invoke_collection(
    collect: LogEvidenceCollector,
    incident: IncidentSnapshot,
) -> LogCollectionResult:
    return await collect(incident)


def test_collection_lifespan_shares_capacity_across_incidents(
    monkeypatch: pytest.MonkeyPatch,
    incident: IncidentSnapshot,
) -> None:
    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
        query_policy=LogQueryPolicy(
            lookback=timedelta(minutes=30),
            limit_per_service=2,
        ),
        max_concurrent_collections=1,
        max_pending_collections=0,
    )

    other_incident = incident.copy()
    other_incident["incident_id"] = str(UUID(int=2))

    async def scenario() -> None:
        started = asyncio.Event()
        release = asyncio.Event()

        sessions: list[Mock] = []
        closed_sessions: list[Mock] = []

        async def respond(
            _name: str,
            *,
            arguments: dict[str, object],
        ) -> SimpleNamespace:
            assert arguments["service_name"] == "checkout"

            started.set()
            await release.wait()

            return SimpleNamespace(
                is_error=False,
                structured_content={
                    "service_name": "checkout",
                    "start": START.isoformat(),
                    "end": END.isoformat(),
                    "entries": [],
                    "limit_reached": False,
                },
            )

        @asynccontextmanager
        async def open_session(
            client_settings: ObservabilityMcpClientSettings,
        ) -> AsyncGenerator[Client]:
            assert client_settings is settings.client

            client = Mock(spec=Client)
            client.call_tool = AsyncMock(side_effect=respond)

            sessions.append(client)

            try:
                yield cast(Client, client)
            finally:
                closed_sessions.append(client)

        monkeypatch.setattr(
            bootstrap_module,
            "observability_mcp_client_lifespan",
            open_session,
        )

        async with observability_collection_lifespan(
            settings,
            clock=FixedClock(),
        ) as collect:
            async with asyncio.timeout(5):
                async with asyncio.TaskGroup() as group:
                    first_task = group.create_task(_invoke_collection(collect, incident))

                    await started.wait()

                    assert len(sessions) == 1
                    assert closed_sessions == []

                    with pytest.raises(
                        ObservabilityMcpCapacityError,
                    ):
                        await collect(other_incident)

                    assert len(sessions) == 1

                    release.set()

                first = first_task.result()
                second = await collect(other_incident)

            assert first.coverage.incident_id == INCIDENT_ID
            assert second.coverage.incident_id == UUID(int=2)
            assert first.coverage.collection_id != second.coverage.collection_id

        assert len(sessions) == 2
        assert sessions[0] is not sessions[1]
        assert closed_sessions == sessions

    asyncio.run(scenario())


def test_collection_lifespan_closes_on_owner_cancellation(
    monkeypatch: pytest.MonkeyPatch,
    incident: IncidentSnapshot,
) -> None:
    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
    )

    async def scenario() -> None:
        started = asyncio.Event()
        closed = asyncio.Event()
        never_release = asyncio.Event()

        collectors: list[LogEvidenceCollector] = []
        sessions: list[Mock] = []

        async def respond(
            _name: str,
            *,
            arguments: dict[str, object],
        ) -> SimpleNamespace:
            assert arguments["service_name"] == "checkout"

            started.set()
            await never_release.wait()

            raise AssertionError("Unexpected collection completion.")

        @asynccontextmanager
        async def open_session(
            client_settings: ObservabilityMcpClientSettings,
        ) -> AsyncGenerator[Client]:
            assert client_settings is settings.client

            client = Mock(spec=Client)
            client.call_tool = AsyncMock(side_effect=respond)

            sessions.append(client)

            try:
                yield cast(Client, client)
            finally:
                closed.set()

        monkeypatch.setattr(
            bootstrap_module,
            "observability_mcp_client_lifespan",
            open_session,
        )

        async def runtime_owner() -> None:
            async with observability_collection_lifespan(
                settings,
                clock=FixedClock(),
            ) as collect:
                collectors.append(collect)

                async with asyncio.TaskGroup() as group:
                    group.create_task(_invoke_collection(collect, incident))

                    await never_release.wait()

        async with asyncio.timeout(5):
            async with asyncio.TaskGroup() as group:
                owner = group.create_task(runtime_owner())

                await started.wait()

                assert len(sessions) == 1
                assert not closed.is_set()

                owner.cancel()

                with pytest.raises(asyncio.CancelledError):
                    await owner

            assert owner.cancelled()
            assert closed.is_set()

            (collect,) = collectors

            with pytest.raises(
                ObservabilityRuntimeLifecycleError,
                match="runtime is closed",
            ):
                await collect(incident)

        assert len(sessions) == 1
        sessions[0].call_tool.assert_awaited_once()

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("code", "expected_error"),
    [
        (
            OBS_BACKEND_TRANSIENT,
            TransientEvidenceCollectionError,
        ),
        (
            OBS_ACCESS_DENIED,
            ObservabilityMcpToolError,
        ),
    ],
)
def test_collection_lifespan_preserves_failure_classification(
    monkeypatch: pytest.MonkeyPatch,
    incident: IncidentSnapshot,
    code: int,
    expected_error: type[RuntimeError],
) -> None:
    settings = ObservabilityCollectionSettings(
        client=_client_settings(),
    )

    async def scenario() -> None:
        sessions: list[Mock] = []
        closed_sessions: list[Mock] = []

        @asynccontextmanager
        async def open_session(
            client_settings: ObservabilityMcpClientSettings,
        ) -> AsyncGenerator[Client]:
            assert client_settings is settings.client

            client = Mock(spec=Client)
            client.call_tool = AsyncMock(
                side_effect=MCPError(
                    code=code,
                    message="Synthetic MCP failure.",
                )
            )

            sessions.append(client)

            try:
                yield cast(Client, client)
            finally:
                closed_sessions.append(client)

        monkeypatch.setattr(
            bootstrap_module,
            "observability_mcp_client_lifespan",
            open_session,
        )

        async with observability_collection_lifespan(
            settings,
            clock=FixedClock(),
        ) as collect:
            async with asyncio.timeout(5):
                with pytest.raises(expected_error) as exc_info:
                    await collect(incident)

            assert type(exc_info.value) is expected_error
            assert len(sessions) == 1
            assert closed_sessions == sessions

        sessions[0].call_tool.assert_awaited_once()

    asyncio.run(scenario())
