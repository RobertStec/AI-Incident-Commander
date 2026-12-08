"""Connection-free tests for the administrative checkpoint credential boundary."""

import os
import traceback
from dataclasses import replace
from pathlib import Path
from typing import cast
from unittest.mock import Mock

import pytest
from psycopg import ProgrammingError
from psycopg.conninfo import conninfo_to_dict
from pydantic import SecretStr
from sqlalchemy.engine import URL

from ai_incident_commander.infrastructure import (
    checkpoint_admin_connection,
    checkpoint_connection_policy,
)
from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfig,
    DatabaseConfigurationError,
)

_PASSWORD = "synthetic-admin-canary-'\\=:/@%?&"


@pytest.fixture(autouse=True)
def _clean_libpq_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in tuple(os.environ):
        if name.startswith("PG") or name == "SSLKEYLOGFILE":
            monkeypatch.delenv(name)


@pytest.fixture
def config(tmp_path: Path) -> CheckpointAdminConfig:
    password_file = tmp_path / "admin-password"
    password_file.write_bytes(_PASSWORD.encode("ascii") + b"\n")
    password_file.chmod(0o600)
    return CheckpointAdminConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_migrator",
        password_file=password_file,
        sslrootcert=tmp_path / "CA with spaces.crt",
        connect_timeout_seconds=5,
    )


def test_admin_conninfo_enforces_exact_policy(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://admin:unused@localhost/admin")
    monkeypatch.setenv("AIC_CHECKPOINT_DB_USER", "aic_checkpoint_runtime")
    monkeypatch.setenv("AIC_CHECKPOINT_DB_PASSWORD_FILE", "/nonexistent/runtime-password")
    result = checkpoint_admin_connection.create_checkpoint_admin_conninfo(config)

    assert isinstance(result, SecretStr)
    assert "synthetic-admin-canary" not in str(result)
    assert "synthetic-admin-canary" not in repr(result)
    assert conninfo_to_dict(result.get_secret_value()) == {
        "host": "localhost",
        "port": "5433",
        "dbname": "incident_commander",
        "user": "aic_checkpoint_migrator",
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
        "application_name": "aic-checkpoint-admin",
        "options": "-csearch_path=langgraph_checkpoint",
    }


@pytest.mark.parametrize("host", ["postgres", "127.0.0.1", "::1"])
def test_admin_conninfo_preserves_tcp_endpoint(config: CheckpointAdminConfig, host: str) -> None:
    updated = replace(config, host=host, port=5432, connect_timeout_seconds=30)
    params = conninfo_to_dict(
        checkpoint_admin_connection.create_checkpoint_admin_conninfo(updated).get_secret_value()
    )
    assert params["host"] == host
    assert params["port"] == "5432"
    assert params["connect_timeout"] == "30"


@pytest.mark.parametrize("kind", ["missing", "unknown", "runtime", "generic"])
def test_admin_rejects_wrong_config_before_secret_read(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    invalid: object = None
    if kind == "unknown":
        invalid = object()
    elif kind == "runtime":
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
    reader = Mock(side_effect=AssertionError("Unexpected secret read."))
    builder = Mock(side_effect=AssertionError("Unexpected conninfo build."))
    monkeypatch.setattr(checkpoint_admin_connection, "read_checkpoint_password", reader)
    monkeypatch.setattr(checkpoint_admin_connection, "build_secure_checkpoint_conninfo", builder)
    with pytest.raises(DatabaseConfigurationError, match="Dedicated checkpoint administrative"):
        checkpoint_admin_connection.create_checkpoint_admin_conninfo(
            cast(CheckpointAdminConfig, invalid)
        )
    reader.assert_not_called()
    builder.assert_not_called()


@pytest.mark.parametrize(
    "name", ["PGHOSTADDR", "PGSERVICE", "PGPASSWORD", "PGFUTURE_SETTING", "SSLKEYLOGFILE"]
)
@pytest.mark.parametrize("value", ["", "synthetic-ambient-canary"])
def test_admin_rejects_ambient_settings_before_secret_read(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    monkeypatch.setenv(name, value)
    reader = Mock(side_effect=AssertionError("Unexpected secret read."))
    monkeypatch.setattr(checkpoint_admin_connection, "read_checkpoint_password", reader)
    with pytest.raises(DatabaseConfigurationError, match="administrative forbids ambient") as error:
        checkpoint_admin_connection.create_checkpoint_admin_conninfo(config)
    reader.assert_not_called()
    assert "synthetic-ambient-canary" not in str(error.value)
    assert os.environ[name] == value


def test_admin_rechecks_environment_after_secret_read(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def read(path: Path) -> SecretStr:
        assert path == config.password_file
        monkeypatch.setenv("PGOPTIONS", "synthetic-ambient-canary")
        return SecretStr(_PASSWORD)

    driver = Mock(side_effect=AssertionError("Unexpected driver invocation."))
    monkeypatch.setattr(checkpoint_admin_connection, "read_checkpoint_password", read)
    monkeypatch.setattr(checkpoint_connection_policy, "make_conninfo", driver)
    with pytest.raises(DatabaseConfigurationError, match="administrative forbids ambient"):
        checkpoint_admin_connection.create_checkpoint_admin_conninfo(config)
    driver.assert_not_called()
    assert os.environ["PGOPTIONS"] == "synthetic-ambient-canary"


@pytest.mark.parametrize("failure", ["missing", "permissions", "symlink"])
def test_admin_rejects_unsafe_secret_before_build(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    if failure == "missing":
        config.password_file.unlink()
    elif failure == "permissions":
        config.password_file.chmod(0o644)
    else:
        target = config.password_file.with_name("target")
        config.password_file.rename(target)
        config.password_file.symlink_to(target)

    builder = Mock(side_effect=AssertionError("Unexpected conninfo build."))
    monkeypatch.setattr(checkpoint_admin_connection, "build_secure_checkpoint_conninfo", builder)
    with pytest.raises(DatabaseConfigurationError):
        checkpoint_admin_connection.create_checkpoint_admin_conninfo(config)
    builder.assert_not_called()


def test_admin_reads_rotated_secret(config: CheckpointAdminConfig) -> None:
    first = checkpoint_admin_connection.create_checkpoint_admin_conninfo(config)
    replacement = config.password_file.with_name("replacement")
    replacement.write_bytes(b"new-synthetic-admin-secret")
    replacement.chmod(0o600)
    replacement.replace(config.password_file)
    second = checkpoint_admin_connection.create_checkpoint_admin_conninfo(config)
    assert conninfo_to_dict(first.get_secret_value())["password"] == _PASSWORD
    assert conninfo_to_dict(second.get_secret_value())["password"] == "new-synthetic-admin-secret"


def test_admin_sanitizes_driver_failure(
    config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_build(conninfo: str = "", **kwargs: str | int | None) -> str:
        raise ProgrammingError(f"Synthetic driver failure: {kwargs['password']}")

    monkeypatch.setattr(checkpoint_connection_policy, "make_conninfo", fail_build)
    with pytest.raises(
        DatabaseConfigurationError, match="Unable to build secure checkpoint administrative"
    ) as error:
        checkpoint_admin_connection.create_checkpoint_admin_conninfo(config)
    assert "synthetic-admin-canary" not in str(error.value)
    assert "synthetic-admin-canary" not in repr(error.value)
    assert "synthetic-admin-canary" not in "".join(traceback.format_exception(error.value))
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
