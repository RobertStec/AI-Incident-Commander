"""Connection-free tests for checkpoint runtime session verification."""

import asyncio
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Self, cast

import pytest
from psycopg import AsyncConnection, OperationalError
from psycopg.pq import TransactionStatus
from psycopg.rows import DictRow, tuple_row

from ai_incident_commander.infrastructure import checkpoint_runtime_security
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_security import (
    CheckpointRuntimeSecurityError,
    verify_checkpoint_runtime_session,
)

_CHECK_NAMES = (
    "session identity",
    "effective identity",
    "database identity",
    "TLS transport",
    "schema resolution",
    "role attributes",
    "role memberships",
    "database privileges",
    "schema privileges",
)
_VALID_ROW = (True,) * len(_CHECK_NAMES)


@dataclass
class FakeConnectionInfo:
    transaction_status: TransactionStatus = TransactionStatus.IDLE


class FakeCursor:
    def __init__(self, row: tuple[object, ...] | None = _VALID_ROW) -> None:
        self.row = row
        self.executed: list[tuple[str, tuple[str, ...]]] = []
        self.entered = False
        self.exited = False
        self.failure: Exception | None = None
        self.reached: asyncio.Event | None = None
        self.blocked: asyncio.Event | None = None

    async def __aenter__(self) -> Self:
        self.entered = True
        return self

    async def __aexit__(self, *exc: object) -> None:
        self.exited = True

    async def execute(self, query: str, params: tuple[str, ...]) -> None:
        self.executed.append((query, params))
        if self.reached is not None:
            self.reached.set()
        if self.blocked is not None:
            await self.blocked.wait()
        if self.failure is not None:
            raise self.failure

    async def fetchone(self) -> tuple[object, ...] | None:
        return self.row


class FakeConnection:
    def __init__(self, cursor: FakeCursor) -> None:
        self.autocommit = True
        self.info = FakeConnectionInfo()
        self.fake_cursor = cursor
        self.cursor_calls = 0

    def cursor(self, *, row_factory: object) -> FakeCursor:
        assert row_factory is tuple_row
        self.cursor_calls += 1
        return self.fake_cursor

    def as_connection(self) -> AsyncConnection[DictRow]:
        # Deliberately substitute only the database I/O boundary in unit tests.
        return cast("AsyncConnection[DictRow]", self)


@pytest.fixture
def config(tmp_path: Path) -> CheckpointRuntimeConfig:
    return CheckpointRuntimeConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_runtime",
        password_file=tmp_path / "unused-password",
        sslrootcert=tmp_path / "unused-ca.crt",
        connect_timeout_seconds=5,
    )


def test_verifier_accepts_valid_session_and_closes_cursor(config: CheckpointRuntimeConfig) -> None:
    cursor = FakeCursor()
    connection = FakeConnection(cursor)

    asyncio.run(verify_checkpoint_runtime_session(connection.as_connection(), config=config))

    assert cursor.entered and cursor.exited
    assert connection.cursor_calls == 1
    assert len(cursor.executed) == 1
    query, params = cursor.executed[0]
    assert query.lstrip().startswith("SELECT")
    assert query.count("%s") == 3
    assert params == (config.username, config.username, config.database)
    assert "pg_catalog.pg_stat_ssl" in query
    assert "pg_catalog.pg_backend_pid()" in query


@pytest.mark.parametrize("index", range(len(_CHECK_NAMES)), ids=_CHECK_NAMES)
def test_verifier_rejects_each_failed_check(config: CheckpointRuntimeConfig, index: int) -> None:
    row = list(_VALID_ROW)
    row[index] = False
    cursor = FakeCursor(tuple(row))

    with pytest.raises(CheckpointRuntimeSecurityError, match=_CHECK_NAMES[index]):
        asyncio.run(
            verify_checkpoint_runtime_session(FakeConnection(cursor).as_connection(), config=config)
        )

    assert cursor.exited


@pytest.mark.parametrize("value", [None, 1, "true", "synthetic-sensitive-canary"])
def test_verifier_requires_literal_true(config: CheckpointRuntimeConfig, value: object) -> None:
    cursor = FakeCursor((value, *_VALID_ROW[1:]))
    with pytest.raises(CheckpointRuntimeSecurityError, match="session identity") as caught:
        asyncio.run(
            verify_checkpoint_runtime_session(FakeConnection(cursor).as_connection(), config=config)
        )
    assert "synthetic-sensitive-canary" not in str(caught.value)
    assert cursor.exited


@pytest.mark.parametrize("row", [None, (), _VALID_ROW[:-1], (*_VALID_ROW, True)])
def test_verifier_rejects_invalid_result_shape(
    config: CheckpointRuntimeConfig, row: tuple[object, ...] | None
) -> None:
    cursor = FakeCursor(row)
    with pytest.raises(CheckpointRuntimeSecurityError, match="Invalid runtime session"):
        asyncio.run(
            verify_checkpoint_runtime_session(FakeConnection(cursor).as_connection(), config=config)
        )
    assert cursor.exited


@pytest.mark.parametrize(
    ("autocommit", "status"),
    [(False, TransactionStatus.IDLE), (True, TransactionStatus.INTRANS)],
)
def test_verifier_requires_idle_autocommit_connection(
    config: CheckpointRuntimeConfig, autocommit: bool, status: TransactionStatus
) -> None:
    connection = FakeConnection(FakeCursor())
    connection.autocommit = autocommit
    connection.info.transaction_status = status

    with pytest.raises(CheckpointRuntimeSecurityError, match="idle and in autocommit"):
        asyncio.run(verify_checkpoint_runtime_session(connection.as_connection(), config=config))
    assert connection.cursor_calls == 0


def test_verifier_rejects_invalid_configuration(config: CheckpointRuntimeConfig) -> None:
    connection = FakeConnection(FakeCursor())
    with pytest.raises(CheckpointRuntimeSecurityError, match="Dedicated runtime configuration"):
        asyncio.run(
            verify_checkpoint_runtime_session(
                connection.as_connection(), config=cast(CheckpointRuntimeConfig, None)
            )
        )
    assert connection.cursor_calls == 0


def test_verifier_sanitizes_driver_failure(config: CheckpointRuntimeConfig) -> None:
    cursor = FakeCursor()
    canary = "synthetic-sensitive-canary"
    cursor.failure = OperationalError(canary)

    with pytest.raises(CheckpointRuntimeSecurityError, match="Unable to verify") as caught:
        asyncio.run(
            verify_checkpoint_runtime_session(FakeConnection(cursor).as_connection(), config=config)
        )

    assert cursor.exited
    assert canary not in str(caught.value)
    assert canary not in repr(caught.value)
    assert canary not in "".join(traceback.format_exception(caught.value))
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_verifier_times_out_and_closes_cursor(
    config: CheckpointRuntimeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A zero deadline expires at the first suspension point; no timing race.
    monkeypatch.setattr(checkpoint_runtime_security, "_VERIFICATION_TIMEOUT_SECONDS", 0)

    async def scenario() -> None:
        cursor = FakeCursor()
        cursor.blocked = asyncio.Event()
        with pytest.raises(CheckpointRuntimeSecurityError, match="Unable to verify"):
            await verify_checkpoint_runtime_session(
                FakeConnection(cursor).as_connection(), config=config
            )
        assert cursor.entered and cursor.exited

    asyncio.run(scenario())


def test_verifier_propagates_cancellation(config: CheckpointRuntimeConfig) -> None:
    async def scenario() -> None:
        cursor = FakeCursor()
        reached = asyncio.Event()
        cursor.reached = reached
        cursor.blocked = asyncio.Event()
        task = asyncio.create_task(
            verify_checkpoint_runtime_session(FakeConnection(cursor).as_connection(), config=config)
        )
        try:
            await asyncio.wait_for(reached.wait(), timeout=2)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert cursor.exited
        finally:
            if not task.done():
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task

    asyncio.run(scenario())
