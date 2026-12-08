"""Tests for the explicit PostgreSQL checkpoint runtime connection policy."""

import os
from dataclasses import replace
from pathlib import Path
from typing import cast

import pytest
from psycopg import ProgrammingError
from psycopg.conninfo import conninfo_to_dict
from pydantic import SecretStr

from ai_incident_commander.infrastructure import (
    checkpoint_connection_policy,
    checkpoint_runtime_connection,
)
from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_password_file import (
    read_checkpoint_password,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)

_PASSWORD = "synthetic-canary-'\\=:/@%?&"


@pytest.fixture(autouse=True)
def _clean_libpq_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in tuple(os.environ):
        if name.startswith("PG") or name == "SSLKEYLOGFILE":
            monkeypatch.delenv(name)


@pytest.fixture
def config(tmp_path: Path) -> CheckpointRuntimeConfig:
    password_file = tmp_path / "password"
    password_file.write_bytes(_PASSWORD.encode("ascii") + b"\n")
    password_file.chmod(0o600)
    return CheckpointRuntimeConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_runtime",
        password_file=password_file,
        sslrootcert=tmp_path / "CA with spaces.crt",
        connect_timeout_seconds=5,
    )


def test_runtime_conninfo_enforces_exact_policy(
    config: CheckpointRuntimeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql://admin:unused@localhost/admin")
    result = checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(config)

    assert isinstance(result, SecretStr)
    assert _PASSWORD not in str(result)
    assert _PASSWORD not in repr(result)
    assert "synthetic-canary" not in repr(result)
    assert conninfo_to_dict(result.get_secret_value()) == {
        "host": "localhost",
        "port": "5433",
        "dbname": "incident_commander",
        "user": "aic_checkpoint_runtime",
        "password": _PASSWORD,
        "passfile": "/dev/null",
        "sslmode": "verify-full",
        "sslrootcert": str(config.sslrootcert),
        "ssl_min_protocol_version": "TLSv1.2",
        "sslnegotiation": "postgres",
        "sslcertmode": "disable",
        "require_auth": "scram-sha-256",
        "channel_binding": "require",
        "gssencmode": "disable",
        "connect_timeout": "5",
        "application_name": "aic-checkpoint-runtime",
        "options": "-csearch_path=langgraph_checkpoint",
    }


@pytest.mark.parametrize("host", ["postgres", "127.0.0.1", "::1"])
def test_runtime_conninfo_preserves_tcp_endpoint(
    config: CheckpointRuntimeConfig, host: str
) -> None:
    updated = replace(config, host=host, port=5432, connect_timeout_seconds=30)
    result = checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(updated)
    params = conninfo_to_dict(result.get_secret_value())
    assert params["host"] == host
    assert params["port"] == "5432"
    assert params["connect_timeout"] == "30"


@pytest.mark.parametrize(
    "name",
    [
        "PGHOSTADDR",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGSYSCONFDIR",
        "PGUSER",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGOPTIONS",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGREQUIREAUTH",
        "PGCHANNELBINDING",
        "PGGSSENCMODE",
        "PGSSLKEYLOGFILE",
        "PGFUTURE_SETTING",
        "SSLKEYLOGFILE",
    ],
)
@pytest.mark.parametrize("value", ["", "synthetic-ambient-canary"])
def test_runtime_rejects_ambient_settings_before_secret_read(
    config: CheckpointRuntimeConfig,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    value: str,
) -> None:
    monkeypatch.setenv(name, value)

    def forbidden_read(path: Path) -> SecretStr:
        pytest.fail("Secret read must not happen with ambient settings.")

    monkeypatch.setattr(checkpoint_runtime_connection, "read_checkpoint_password", forbidden_read)
    with pytest.raises(DatabaseConfigurationError, match="forbids ambient") as error:
        checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(config)

    assert "synthetic-ambient-canary" not in str(error.value)
    assert os.environ[name] == value


def test_runtime_conninfo_reads_rotated_secret(config: CheckpointRuntimeConfig) -> None:
    first = checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(config)
    replacement = config.password_file.with_name("replacement")
    replacement.write_bytes(b"new-synthetic-secret")
    replacement.chmod(0o600)
    replacement.replace(config.password_file)
    second = checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(config)
    assert conninfo_to_dict(first.get_secret_value())["password"] == _PASSWORD
    assert conninfo_to_dict(second.get_secret_value())["password"] == "new-synthetic-secret"


def test_runtime_conninfo_rejects_missing_secret(config: CheckpointRuntimeConfig) -> None:
    config.password_file.unlink()
    with pytest.raises(DatabaseConfigurationError, match="Unable to read"):
        checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(config)


def test_runtime_conninfo_rejects_wrong_config_type() -> None:
    with pytest.raises(DatabaseConfigurationError, match="Dedicated checkpoint runtime"):
        checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(
            cast(CheckpointRuntimeConfig, object())
        )


def test_runtime_conninfo_sanitizes_driver_failure(
    config: CheckpointRuntimeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_build(conninfo: str = "", **kwargs: str | int | None) -> str:
        raise ProgrammingError(f"synthetic driver failure: {kwargs['password']}")

    monkeypatch.setattr(checkpoint_connection_policy, "make_conninfo", fail_build)
    with pytest.raises(DatabaseConfigurationError, match="Unable to build secure") as error:
        checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(config)

    assert "synthetic-canary" not in str(error.value)
    assert "synthetic-canary" not in repr(error.value)
    assert error.value.__cause__ is None
    assert error.value.__context__ is None


def test_runtime_conninfo_rejects_admin_config_before_secret_read(
    config: CheckpointRuntimeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin_config = CheckpointAdminConfig(
        host=config.host,
        port=config.port,
        database=config.database,
        username="aic_checkpoint_migrator",
        password_file=config.password_file.with_name("admin-password"),
        sslrootcert=config.sslrootcert,
        connect_timeout_seconds=config.connect_timeout_seconds,
    )

    def forbidden_read(path: Path) -> SecretStr:
        pytest.fail("Administrative secret must not be read by the runtime builder.")

    monkeypatch.setattr(checkpoint_runtime_connection, "read_checkpoint_password", forbidden_read)
    with pytest.raises(DatabaseConfigurationError, match="Dedicated checkpoint runtime"):
        checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(
            cast(CheckpointRuntimeConfig, admin_config)
        )


def test_runtime_conninfo_rechecks_environment_after_secret_read(
    config: CheckpointRuntimeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def read_with_environment_change(path: Path) -> SecretStr:
        password = read_checkpoint_password(path)
        monkeypatch.setenv("PGHOSTADDR", "127.0.0.2")
        return password

    def forbidden_build(conninfo: str = "", **kwargs: str | int | None) -> str:
        pytest.fail("Driver must not receive credentials with ambient settings.")

    monkeypatch.setattr(
        checkpoint_runtime_connection, "read_checkpoint_password", read_with_environment_change
    )
    monkeypatch.setattr(checkpoint_connection_policy, "make_conninfo", forbidden_build)

    with pytest.raises(DatabaseConfigurationError, match="forbids ambient"):
        checkpoint_runtime_connection.create_checkpoint_runtime_conninfo(config)

    assert os.environ["PGHOSTADDR"] == "127.0.0.2"
