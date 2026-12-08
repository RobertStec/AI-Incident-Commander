"""Exercise checkpoint security composition without a live PostgreSQL server."""

import asyncio
import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import cast
from unittest.mock import AsyncMock, Mock

import pytest
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from psycopg import AsyncConnection, OperationalError
from psycopg.conninfo import conninfo_to_dict
from psycopg.pq import TransactionStatus

from ai_incident_commander.application.checkpoint_bootstrap import (
    postgres_checkpoint_runtime_lifespan,
)
from ai_incident_commander.application.checkpoint_schema import (
    initialize_postgres_checkpoint_schema,
)
from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_admin_security import (
    CheckpointAdminSecurityError,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_security import (
    CheckpointRuntimeSecurityError,
)


@pytest.fixture(autouse=True)
def _clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in tuple(os.environ):
        if name.startswith("PG") or name == "SSLKEYLOGFILE":
            monkeypatch.delenv(name)


@pytest.fixture
def configs(tmp_path: Path) -> tuple[CheckpointAdminConfig, CheckpointRuntimeConfig]:
    admin_secret = tmp_path / "admin-password"
    runtime_secret = tmp_path / "runtime-password"
    for path, value in ((admin_secret, b"synthetic-admin"), (runtime_secret, b"synthetic-runtime")):
        path.write_bytes(value)
        path.chmod(0o600)
    return (
        CheckpointAdminConfig(
            host="localhost",
            port=5433,
            database="incident_commander",
            username="aic_checkpoint_migrator",
            password_file=admin_secret,
            sslrootcert=tmp_path / "ca.crt",
            connect_timeout_seconds=5,
        ),
        CheckpointRuntimeConfig(
            host="localhost",
            port=5433,
            database="incident_commander",
            username="aic_checkpoint_runtime",
            password_file=runtime_secret,
            sslrootcert=tmp_path / "ca.crt",
            connect_timeout_seconds=5,
        ),
    )


class SessionBoundary:
    """Fake only the external connection, cursor and saver operations."""

    def __init__(self, row: tuple[object, ...], *, fail_query: bool = False) -> None:
        self.events: list[str] = []
        self.parameters: list[object] = []
        self.credentials: list[tuple[object, object]] = []
        self.connection = Mock(spec=AsyncConnection)
        self.connection.autocommit = True
        self.connection.info = Mock(transaction_status=TransactionStatus.IDLE)
        cursor = AsyncMock()

        async def execute(sql: str, parameters: object) -> None:
            assert sql.lstrip().startswith("SELECT")
            self.events.append("verify")
            self.parameters.append(parameters)
            if fail_query:
                raise OperationalError("synthetic-private-diagnostic")

        async def fetchone() -> tuple[object, ...]:
            self.events.append("result")
            return row

        cursor.execute.side_effect = execute
        cursor.fetchone.side_effect = fetchone
        context = AsyncMock()
        context.__aenter__.return_value = cursor
        context.__aexit__.return_value = False
        self.connection.cursor.return_value = context
        self.saver = Mock(spec=AsyncPostgresSaver)
        self.saver.conn = self.connection
        self.saver.setup = AsyncMock(side_effect=self._setup)

    async def _setup(self) -> None:
        self.events.append("setup")

    @asynccontextmanager
    async def open(
        self, conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        parsed = conninfo_to_dict(conn_string)
        self.credentials.append((parsed["user"], parsed["password"]))
        assert parsed["sslmode"] == "verify-full"
        assert parsed["channel_binding"] == "require"
        assert not serde.pickle_fallback
        self.events.append("open")
        try:
            yield cast(AsyncPostgresSaver, self.saver)
        finally:
            self.events.append("close")


@pytest.mark.parametrize("outcome", ["accepted", "wrong-identity", "wrong-ownership", "driver"])
def test_admin_setup_composes_real_security_components(
    configs: tuple[CheckpointAdminConfig, CheckpointRuntimeConfig],
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
) -> None:
    admin, _ = configs
    row = [True] * 11
    if outcome == "wrong-identity":
        row[0] = False
    elif outcome == "wrong-ownership":
        row[-1] = False
    boundary = SessionBoundary(tuple(row), fail_query=outcome == "driver")
    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", boundary.open)

    async def scenario() -> None:
        if outcome == "accepted":
            await initialize_postgres_checkpoint_schema(config=admin, apply_schema_changes=True)
        else:
            with pytest.raises(CheckpointAdminSecurityError) as caught:
                await initialize_postgres_checkpoint_schema(config=admin, apply_schema_changes=True)
            assert "synthetic-private-diagnostic" not in str(caught.value)

    asyncio.run(scenario())
    expected = ["open", "verify"]
    if outcome != "driver":
        expected.append("result")
    if outcome == "accepted":
        expected.append("setup")
        boundary.saver.setup.assert_awaited_once_with()
    else:
        boundary.saver.setup.assert_not_called()
    assert boundary.events == [*expected, "close"]
    assert boundary.credentials == [("aic_checkpoint_migrator", "synthetic-admin")]
    assert boundary.parameters == [(admin.username, admin.username, admin.database)]


@pytest.mark.parametrize("accepted", [True, False])
def test_runtime_composes_real_security_components_without_ddl(
    configs: tuple[CheckpointAdminConfig, CheckpointRuntimeConfig],
    monkeypatch: pytest.MonkeyPatch,
    accepted: bool,
) -> None:
    _, runtime = configs
    boundary = SessionBoundary((accepted, *((True,) * 8)))
    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", boundary.open)

    async def scenario() -> None:
        if accepted:
            async with postgres_checkpoint_runtime_lifespan(config=runtime) as saver:
                assert saver is boundary.saver
                boundary.events.append("exposed")
        else:
            with pytest.raises(CheckpointRuntimeSecurityError, match="session identity"):
                async with postgres_checkpoint_runtime_lifespan(config=runtime):
                    pytest.fail("Rejected runtime session was exposed.")

    asyncio.run(scenario())
    expected = ["open", "verify", "result"]
    if accepted:
        expected.append("exposed")
    assert boundary.events == [*expected, "close"]
    assert boundary.credentials == [("aic_checkpoint_runtime", "synthetic-runtime")]
    assert boundary.parameters == [(runtime.username, runtime.username, runtime.database)]
    boundary.saver.setup.assert_not_called()
