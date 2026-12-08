"""Connection-free tests for the dedicated checkpoint administrative lifecycle."""

import asyncio
import os
import traceback
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager
from pathlib import Path
from typing import cast
from unittest.mock import Mock

import pytest
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from psycopg import AsyncConnection, OperationalError
from psycopg.conninfo import conninfo_to_dict
from psycopg.rows import DictRow
from pydantic import SecretStr
from sqlalchemy.engine import URL

from ai_incident_commander.application import checkpoint_bootstrap
from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_admin_connection import (
    create_checkpoint_admin_conninfo,
)
from ai_incident_commander.infrastructure.checkpoint_admin_security import (
    CheckpointAdminSecurityError,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfig,
    DatabaseConfigurationError,
)

_PASSWORD = "synthetic-admin-lifecycle-canary"


class FakeSaver:
    def __init__(self) -> None:
        self.setup_calls = 0
        self.conn = cast("AsyncConnection[DictRow]", Mock(spec=AsyncConnection))

    async def setup(self) -> None:
        self.setup_calls += 1


@pytest.fixture(autouse=True)
def _clean_libpq_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in tuple(os.environ):
        if name.startswith("PG") or name == "SSLKEYLOGFILE":
            monkeypatch.delenv(name)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://admin:unused@localhost/admin")


@pytest.fixture(autouse=True)
def verified_sessions(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[AsyncConnection[DictRow], CheckpointAdminConfig]]:
    calls: list[tuple[AsyncConnection[DictRow], CheckpointAdminConfig]] = []

    async def verify(
        connection: AsyncConnection[DictRow], *, config: CheckpointAdminConfig
    ) -> None:
        calls.append((connection, config))

    monkeypatch.setattr(checkpoint_bootstrap, "verify_checkpoint_admin_session", verify)
    return calls


@pytest.fixture
def config(tmp_path: Path) -> CheckpointAdminConfig:
    password_file = tmp_path / "password"
    password_file.write_bytes(_PASSWORD.encode("ascii") + b"\n")
    password_file.chmod(0o600)
    return CheckpointAdminConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_migrator",
        password_file=password_file,
        sslrootcert=tmp_path / "ca.crt",
        connect_timeout_seconds=5,
    )


def _forbid_open(monkeypatch: pytest.MonkeyPatch) -> None:
    @asynccontextmanager
    async def forbidden_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        pytest.fail("Connection must not be opened.")
        yield cast("AsyncPostgresSaver", FakeSaver())  # pragma: no cover

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", forbidden_open)


def test_schema_lifespan_uses_dedicated_policy_and_closes(
    config: CheckpointAdminConfig,
    monkeypatch: pytest.MonkeyPatch,
    verified_sessions: list[tuple[AsyncConnection[DictRow], CheckpointAdminConfig]],
) -> None:
    fake = FakeSaver()
    expected = cast("AsyncPostgresSaver", fake)
    observed: list[Mapping[str, str | int | None]] = []
    serializers: list[JsonPlusSerializer] = []
    exited = False

    @asynccontextmanager
    async def fake_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        nonlocal exited
        observed.append(conninfo_to_dict(conn_string))
        serializers.append(serde)
        try:
            yield expected
        finally:
            exited = True

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", fake_open)

    async def scenario() -> None:
        async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config) as saver:
            assert saver is expected
            assert len(verified_sessions) == 1
            assert verified_sessions[0][0] is fake.conn
            assert verified_sessions[0][1] is config
            assert not exited
            assert fake.setup_calls == 0

    asyncio.run(scenario())
    assert exited
    assert len(verified_sessions) == 1
    assert fake.setup_calls == 0
    assert len(observed) == 1
    assert observed[0]["user"] == "aic_checkpoint_migrator"
    assert observed[0]["dbname"] == config.database
    assert observed[0]["host"] == config.host
    assert observed[0]["port"] == str(config.port)
    assert observed[0]["password"] == _PASSWORD
    assert observed[0]["sslmode"] == "verify-full"
    assert observed[0]["sslrootcert"] == str(config.sslrootcert)
    assert observed[0]["require_auth"] == "scram-sha-256"
    assert observed[0]["channel_binding"] == "require"
    assert observed[0]["application_name"] == "aic-checkpoint-admin"
    assert observed[0]["options"] == "-csearch_path=langgraph_checkpoint"
    assert len(serializers) == 1
    assert not serializers[0].pickle_fallback
    with pytest.raises(NotImplementedError, match="pickle"):
        serializers[0].loads_typed(("pickle", b"untrusted bytes"))


@pytest.mark.parametrize("kind", ["none", "generic", "runtime"])
def test_schema_lifespan_rejects_non_admin_config(
    monkeypatch: pytest.MonkeyPatch, kind: str, config: CheckpointAdminConfig
) -> None:
    _forbid_open(monkeypatch)
    invalid: object = None
    if kind == "generic":
        invalid = DatabaseConfig(
            url=URL.create("postgresql+psycopg", username="admin", database="admin")
        )

    if kind == "runtime":
        invalid = CheckpointRuntimeConfig(
            host=config.host,
            port=config.port,
            database=config.database,
            username="aic_checkpoint_runtime",
            password_file=config.password_file,
            sslrootcert=config.sslrootcert,
            connect_timeout_seconds=config.connect_timeout_seconds,
        )

    async def scenario() -> None:
        with pytest.raises(DatabaseConfigurationError, match="Dedicated checkpoint administrative"):
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(
                config=cast(CheckpointAdminConfig, invalid)
            ):
                pytest.fail("Invalid configuration was accepted.")

    asyncio.run(scenario())


def test_schema_lifespan_missing_secret_does_not_open(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_open(monkeypatch)
    config.password_file.unlink()

    async def scenario() -> None:
        with pytest.raises(DatabaseConfigurationError, match="Unable to read"):
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                pytest.fail("Missing secret was accepted.")

    asyncio.run(scenario())


def test_schema_lifespan_rechecks_ambient_environment(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    _forbid_open(monkeypatch)
    original_builder = create_checkpoint_admin_conninfo

    def builder(value: CheckpointAdminConfig) -> SecretStr:
        result = original_builder(value)
        monkeypatch.setenv("PGHOSTADDR", "127.0.0.2")
        return result

    monkeypatch.setattr(checkpoint_bootstrap, "create_checkpoint_admin_conninfo", builder)

    async def scenario() -> None:
        with pytest.raises(DatabaseConfigurationError, match="forbids ambient"):
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                pytest.fail("Ambient settings were accepted.")

    asyncio.run(scenario())
    assert os.environ["PGHOSTADDR"] == "127.0.0.2"


def test_schema_lifespan_sanitizes_driver_open_failure(
    config: CheckpointAdminConfig,
    monkeypatch: pytest.MonkeyPatch,
    verified_sessions: list[tuple[AsyncConnection[DictRow], CheckpointAdminConfig]],
) -> None:
    @asynccontextmanager
    async def broken_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        raise OperationalError(f"Synthetic connection failure: {conn_string}")
        yield cast("AsyncPostgresSaver", FakeSaver())  # pragma: no cover

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", broken_open)

    async def scenario() -> None:
        with pytest.raises(
            checkpoint_bootstrap.CheckpointAdminConnectionError,
            match="Unable to open checkpoint administrative connection",
        ) as caught:
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                pytest.fail("A failed connection yielded a saver.")
        error = caught.value
        assert _PASSWORD not in str(error)
        assert _PASSWORD not in repr(error)
        assert _PASSWORD not in "".join(traceback.format_exception(error))
        assert error.__cause__ is None
        assert error.__context__ is None

    asyncio.run(scenario())
    assert not verified_sessions


@pytest.mark.parametrize("error_type", [RuntimeError, OperationalError])
def test_schema_lifespan_preserves_caller_failure_and_closes(
    config: CheckpointAdminConfig,
    monkeypatch: pytest.MonkeyPatch,
    error_type: type[Exception],
) -> None:
    exited = False
    failure = error_type("Caller operation failed")

    @asynccontextmanager
    async def fake_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        nonlocal exited
        try:
            yield cast("AsyncPostgresSaver", FakeSaver())
        finally:
            exited = True

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", fake_open)

    async def scenario() -> None:
        with pytest.raises(error_type) as caught:
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                raise failure
        assert caught.value is failure
        assert exited

    asyncio.run(scenario())


@pytest.mark.parametrize("stage", ["opening", "active"])
def test_schema_lifespan_propagates_cancellation_and_releases_resources(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    async def scenario() -> None:
        reached = asyncio.Event()
        blocked = asyncio.Event()
        exited = asyncio.Event()

        @asynccontextmanager
        async def fake_open(
            conn_string: str, *, serde: JsonPlusSerializer
        ) -> AsyncGenerator[AsyncPostgresSaver]:
            try:
                if stage == "opening":
                    reached.set()
                    await blocked.wait()
                yield cast("AsyncPostgresSaver", FakeSaver())
            finally:
                exited.set()

        monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", fake_open)

        async def owner() -> None:
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                assert stage == "active"
                reached.set()
                await blocked.wait()

        task = asyncio.create_task(owner())
        try:
            await asyncio.wait_for(reached.wait(), timeout=5)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)
            assert exited.is_set()
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())


def test_schema_lifespan_reads_rotated_secret_on_new_open(
    config: CheckpointAdminConfig,
    monkeypatch: pytest.MonkeyPatch,
    verified_sessions: list[tuple[AsyncConnection[DictRow], CheckpointAdminConfig]],
) -> None:
    observed: list[str | int | None] = []

    @asynccontextmanager
    async def fake_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        observed.append(conninfo_to_dict(conn_string)["password"])
        yield cast("AsyncPostgresSaver", FakeSaver())

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", fake_open)

    async def scenario() -> None:
        async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
            pass
        replacement = config.password_file.with_name("replacement")
        replacement.write_bytes(b"new-synthetic-lifecycle-secret")
        replacement.chmod(0o600)
        replacement.replace(config.password_file)
        async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
            pass

    asyncio.run(scenario())
    assert observed == [_PASSWORD, "new-synthetic-lifecycle-secret"]
    assert len(verified_sessions) == 2
    assert verified_sessions[0][0] is not verified_sessions[1][0]
    assert all(value is config for _, value in verified_sessions)


def test_schema_lifespan_rejects_non_dedicated_connection(
    config: CheckpointAdminConfig,
    monkeypatch: pytest.MonkeyPatch,
    verified_sessions: list[tuple[AsyncConnection[DictRow], CheckpointAdminConfig]],
) -> None:
    fake = FakeSaver()
    fake.conn = cast("AsyncConnection[DictRow]", object())
    exited = False

    @asynccontextmanager
    async def fake_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        nonlocal exited
        try:
            yield cast("AsyncPostgresSaver", fake)
        finally:
            exited = True

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", fake_open)

    async def scenario() -> None:
        with pytest.raises(CheckpointAdminSecurityError, match="dedicated PostgreSQL connection"):
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                pytest.fail("Unverified connection was exposed.")

    asyncio.run(scenario())
    assert exited
    assert not verified_sessions
    assert fake.setup_calls == 0


def test_schema_lifespan_rejects_failed_verification_and_closes(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeSaver()
    failure = CheckpointAdminSecurityError("Administrative session security policy rejected.")
    events: list[str] = []

    @asynccontextmanager
    async def fake_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        events.append("open")
        try:
            yield cast("AsyncPostgresSaver", fake)
        finally:
            events.append("close")

    async def verify(
        connection: AsyncConnection[DictRow], *, config: CheckpointAdminConfig
    ) -> None:
        assert connection is fake.conn
        events.append("verify")
        raise failure

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", fake_open)
    monkeypatch.setattr(checkpoint_bootstrap, "verify_checkpoint_admin_session", verify)

    async def scenario() -> None:
        with pytest.raises(CheckpointAdminSecurityError) as caught:
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                pytest.fail("Rejected session was exposed.")
        assert caught.value is failure

    asyncio.run(scenario())
    assert events == ["open", "verify", "close"]
    assert fake.setup_calls == 0


def test_schema_lifespan_cancellation_during_verification_closes(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def scenario() -> None:
        fake = FakeSaver()
        reached = asyncio.Event()
        blocked = asyncio.Event()
        exited = asyncio.Event()
        verification_exited = asyncio.Event()

        @asynccontextmanager
        async def fake_open(
            conn_string: str, *, serde: JsonPlusSerializer
        ) -> AsyncGenerator[AsyncPostgresSaver]:
            try:
                yield cast("AsyncPostgresSaver", fake)
            finally:
                exited.set()

        async def verify(
            connection: AsyncConnection[DictRow], *, config: CheckpointAdminConfig
        ) -> None:
            assert connection is fake.conn
            try:
                reached.set()
                await blocked.wait()
            finally:
                verification_exited.set()

        monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", fake_open)
        monkeypatch.setattr(checkpoint_bootstrap, "verify_checkpoint_admin_session", verify)

        async def owner() -> None:
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                pytest.fail("Incomplete verification exposed the saver.")

        task = asyncio.create_task(owner())
        try:
            await asyncio.wait_for(reached.wait(), timeout=5)
            assert not exited.is_set()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5)
            assert verification_exited.is_set()
            assert exited.is_set()
            assert fake.setup_calls == 0
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    asyncio.run(scenario())


def test_schema_lifespan_preserves_non_driver_open_failure(
    config: CheckpointAdminConfig,
    monkeypatch: pytest.MonkeyPatch,
    verified_sessions: list[tuple[AsyncConnection[DictRow], CheckpointAdminConfig]],
) -> None:
    failure = RuntimeError("Synthetic non-driver open failure.")

    @asynccontextmanager
    async def broken_open(
        conn_string: str, *, serde: JsonPlusSerializer
    ) -> AsyncGenerator[AsyncPostgresSaver]:
        raise failure
        yield cast("AsyncPostgresSaver", FakeSaver())  # pragma: no cover

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", broken_open)

    async def scenario() -> None:
        with pytest.raises(RuntimeError) as caught:
            async with checkpoint_bootstrap.postgres_checkpoint_schema_lifespan(config=config):
                pytest.fail("A failed connection yielded a saver.")
        assert caught.value is failure

    asyncio.run(scenario())
    assert not verified_sessions
