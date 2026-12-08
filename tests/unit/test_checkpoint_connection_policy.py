"""Tests for the shared checkpoint connection policy, without database access."""

import os
from pathlib import Path
from typing import cast

import pytest
from psycopg import ProgrammingError
from psycopg.conninfo import conninfo_to_dict
from pydantic import SecretStr

from ai_incident_commander.infrastructure import checkpoint_connection_policy
from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)


@pytest.fixture(autouse=True)
def _clean_libpq_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in tuple(os.environ):
        if name.startswith("PG") or name == "SSLKEYLOGFILE":
            monkeypatch.delenv(name)


@pytest.fixture
def admin_config(tmp_path: Path) -> CheckpointAdminConfig:
    return CheckpointAdminConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_migrator",
        password_file=tmp_path / "admin-password",
        sslrootcert=tmp_path / "ca.crt",
        connect_timeout_seconds=5,
    )


def test_shared_policy_preserves_transport_and_separates_identity(
    admin_config: CheckpointAdminConfig,
) -> None:
    runtime_config = CheckpointRuntimeConfig(
        host=admin_config.host,
        port=admin_config.port,
        database=admin_config.database,
        username="aic_checkpoint_runtime",
        password_file=admin_config.password_file.with_name("runtime-password"),
        sslrootcert=admin_config.sslrootcert,
        connect_timeout_seconds=admin_config.connect_timeout_seconds,
    )
    runtime = checkpoint_connection_policy.build_secure_checkpoint_conninfo(
        runtime_config, password=SecretStr("synthetic-runtime-password")
    )
    admin = checkpoint_connection_policy.build_secure_checkpoint_conninfo(
        admin_config, password=SecretStr("synthetic-admin-password")
    )

    runtime_params = conninfo_to_dict(runtime.get_secret_value())
    admin_params = conninfo_to_dict(admin.get_secret_value())
    assert runtime_params == {
        "host": "localhost",
        "port": "5433",
        "dbname": "incident_commander",
        "user": "aic_checkpoint_runtime",
        "password": "synthetic-runtime-password",
        "passfile": "/dev/null",
        "sslmode": "verify-full",
        "sslrootcert": str(admin_config.sslrootcert),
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
    assert admin_params == {
        **runtime_params,
        "user": "aic_checkpoint_migrator",
        "password": "synthetic-admin-password",
        "application_name": "aic-checkpoint-admin",
    }
    assert isinstance(admin, SecretStr)
    assert "synthetic-admin-password" not in str(admin)
    assert "synthetic-admin-password" not in repr(admin)
    assert not admin_config.password_file.exists()
    assert not runtime_config.password_file.exists()


def test_shared_policy_rejects_unrecognized_config_before_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden_build(conninfo: str = "", **kwargs: str | int | None) -> str:
        pytest.fail("Unrecognized configuration must not reach the driver.")

    monkeypatch.setattr(checkpoint_connection_policy, "make_conninfo", forbidden_build)
    with pytest.raises(DatabaseConfigurationError, match="Dedicated checkpoint configuration"):
        checkpoint_connection_policy.build_secure_checkpoint_conninfo(
            cast(CheckpointAdminConfig, object()), password=SecretStr("synthetic-password")
        )


def test_shared_policy_rejects_admin_ambient_environment_before_driver(
    admin_config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PGSERVICE", "synthetic-ambient-canary")

    def forbidden_build(conninfo: str = "", **kwargs: str | int | None) -> str:
        pytest.fail("Ambient settings must not reach the driver.")

    monkeypatch.setattr(checkpoint_connection_policy, "make_conninfo", forbidden_build)
    with pytest.raises(DatabaseConfigurationError, match="administrative forbids ambient") as error:
        checkpoint_connection_policy.build_secure_checkpoint_conninfo(
            admin_config, password=SecretStr("synthetic-password")
        )
    assert "synthetic-ambient-canary" not in str(error.value)
    assert os.environ["PGSERVICE"] == "synthetic-ambient-canary"


def test_shared_policy_sanitizes_admin_driver_failure(
    admin_config: CheckpointAdminConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_build(conninfo: str = "", **kwargs: str | int | None) -> str:
        raise ProgrammingError(f"Synthetic driver failure: {kwargs['password']}")

    monkeypatch.setattr(checkpoint_connection_policy, "make_conninfo", fail_build)
    with pytest.raises(
        DatabaseConfigurationError, match="Unable to build secure checkpoint administrative"
    ) as error:
        checkpoint_connection_policy.build_secure_checkpoint_conninfo(
            admin_config, password=SecretStr("synthetic-admin-canary")
        )
    assert "synthetic-admin-canary" not in str(error.value)
    assert "synthetic-admin-canary" not in repr(error.value)
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
