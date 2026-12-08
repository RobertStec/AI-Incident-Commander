"""Connection-free tests of the administrative checkpoint session policy."""

import asyncio
import traceback
from pathlib import Path
from typing import cast
from unittest.mock import AsyncMock, Mock

import pytest
from psycopg import AsyncConnection, OperationalError
from psycopg.pq import TransactionStatus
from psycopg.rows import DictRow, tuple_row
from sqlalchemy.engine import URL

from ai_incident_commander.infrastructure import checkpoint_admin_security
from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_admin_security import (
    CheckpointAdminSecurityError,
    verify_checkpoint_admin_session,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import DatabaseConfig

# Independent expected ordering of the SQL result contract.
_CHECKS = (
    "session identity",
    "effective identity",
    "database identity",
    "TLS transport",
    "schema resolution",
    "role attributes",
    "role memberships",
    "database privileges",
    "schema privileges",
    "schema ownership",
    "relation ownership and kind",
)
_PASS = (True,) * len(_CHECKS)
_CANARY = "synthetic-private-diagnostic"


@pytest.fixture
def config(tmp_path: Path) -> CheckpointAdminConfig:
    return CheckpointAdminConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_migrator",
        password_file=tmp_path / "admin-password",
        sslrootcert=tmp_path / "ca.crt",
        connect_timeout_seconds=5,
    )


@pytest.fixture
def session() -> tuple[Mock, AsyncMock]:
    connection = Mock(spec=AsyncConnection)
    connection.autocommit = True
    connection.info = Mock(transaction_status=TransactionStatus.IDLE)
    cursor = AsyncMock()
    cursor.fetchone.return_value = _PASS
    context = AsyncMock()
    context.__aenter__.return_value = cursor
    context.__aexit__.return_value = False
    connection.cursor.return_value = context
    return connection, cursor


def _verify(connection: Mock, config: CheckpointAdminConfig) -> None:
    asyncio.run(
        verify_checkpoint_admin_session(cast("AsyncConnection[DictRow]", connection), config=config)
    )


def test_admin_session_accepts_verified_policy(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock]
) -> None:
    connection, cursor = session
    _verify(connection, config)

    connection.cursor.assert_called_once_with(row_factory=tuple_row)
    cursor.execute.assert_awaited_once()
    call = cursor.execute.call_args
    assert call is not None
    sql, parameters = call.args
    assert parameters == (config.username, config.username, config.database)
    assert sql.lstrip().startswith("SELECT")
    assert "pg_catalog.pg_namespace" in sql
    assert "pg_catalog.pg_class" in sql
    cursor.fetchone.assert_awaited_once_with()
    connection.cursor.return_value.__aexit__.assert_awaited_once()
    connection.close.assert_not_called()


@pytest.mark.parametrize("check", _CHECKS)
def test_admin_session_rejects_each_failed_check(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock], check: str
) -> None:
    connection, cursor = session
    row = list(_PASS)
    row[_CHECKS.index(check)] = False
    cursor.fetchone.return_value = tuple(row)

    with pytest.raises(CheckpointAdminSecurityError) as caught:
        _verify(connection, config)

    assert str(caught.value) == f"Administrative session security policy rejected: {check}."
    connection.cursor.return_value.__aexit__.assert_awaited_once()
    connection.close.assert_not_called()


@pytest.mark.parametrize("value", [None, 1, "true"])
def test_admin_session_requires_literal_true(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock], value: object
) -> None:
    connection, cursor = session
    cursor.fetchone.return_value = (*_PASS[:-1], value)
    with pytest.raises(CheckpointAdminSecurityError, match="relation ownership and kind"):
        _verify(connection, config)


@pytest.mark.parametrize("row", [None, _PASS[:-1], (*_PASS, True)])
def test_admin_session_rejects_invalid_result_shape(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock], row: object
) -> None:
    connection, cursor = session
    cursor.fetchone.return_value = row
    with pytest.raises(CheckpointAdminSecurityError, match="Invalid administrative session"):
        _verify(connection, config)


@pytest.mark.parametrize("kind", ["missing", "runtime", "generic"])
def test_admin_session_requires_dedicated_config(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock], kind: str
) -> None:
    connection, _ = session
    invalid: object = None
    if kind == "runtime":
        invalid = CheckpointRuntimeConfig(
            host=config.host,
            port=config.port,
            database=config.database,
            username="aic_checkpoint_runtime",
            password_file=config.password_file.with_name("runtime-password"),
            sslrootcert=config.sslrootcert,
            connect_timeout_seconds=config.connect_timeout_seconds,
        )
    elif kind == "generic":
        invalid = DatabaseConfig(
            url=URL.create("postgresql+psycopg", username="admin", database="admin")
        )
    with pytest.raises(CheckpointAdminSecurityError, match="Dedicated administrative"):
        _verify(connection, cast(CheckpointAdminConfig, invalid))
    connection.cursor.assert_not_called()


@pytest.mark.parametrize("condition", ["not-autocommit", "active-transaction"])
def test_admin_session_requires_idle_autocommit(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock], condition: str
) -> None:
    connection, _ = session
    if condition == "not-autocommit":
        connection.autocommit = False
    else:
        connection.info.transaction_status = TransactionStatus.INTRANS
    with pytest.raises(CheckpointAdminSecurityError, match="idle and in autocommit"):
        _verify(connection, config)
    connection.cursor.assert_not_called()


@pytest.mark.parametrize("stage", ["execute", "fetchone"])
def test_admin_session_sanitizes_driver_failure(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock], stage: str
) -> None:
    connection, cursor = session
    method = cursor.execute if stage == "execute" else cursor.fetchone
    method.side_effect = OperationalError(_CANARY)

    with pytest.raises(CheckpointAdminSecurityError, match="Unable to verify") as caught:
        _verify(connection, config)

    error = caught.value
    assert _CANARY not in str(error)
    assert _CANARY not in repr(error)
    assert _CANARY not in "".join(traceback.format_exception(error))
    assert error.__cause__ is None
    assert error.__context__ is None
    connection.cursor.return_value.__aexit__.assert_awaited_once()


def test_admin_session_timeout_is_fail_closed(
    config: CheckpointAdminConfig,
    session: tuple[Mock, AsyncMock],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connection, cursor = session

    async def blocked(*_args: object) -> None:
        await asyncio.Event().wait()

    cursor.execute.side_effect = blocked
    monkeypatch.setattr(checkpoint_admin_security, "_VERIFICATION_TIMEOUT_SECONDS", 0)

    with pytest.raises(CheckpointAdminSecurityError, match="Unable to verify") as caught:
        _verify(connection, config)
    assert caught.value.__context__ is None
    connection.cursor.return_value.__aexit__.assert_awaited_once()


def test_admin_session_propagates_external_cancellation(
    config: CheckpointAdminConfig, session: tuple[Mock, AsyncMock]
) -> None:
    connection, cursor = session

    async def scenario() -> None:
        entered = asyncio.Event()
        blocked = asyncio.Event()

        async def execute(*_args: object) -> None:
            entered.set()
            await blocked.wait()

        cursor.execute.side_effect = execute
        task = asyncio.create_task(
            verify_checkpoint_admin_session(
                cast("AsyncConnection[DictRow]", connection), config=config
            )
        )
        try:
            await asyncio.wait_for(entered.wait(), timeout=2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=2)
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())
    connection.cursor.return_value.__aexit__.assert_awaited_once()
    connection.close.assert_not_called()
