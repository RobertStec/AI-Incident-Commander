"""Tests for the dedicated checkpoint runtime configuration boundary."""

from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from typing import cast

import pytest

from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)

_ENVIRONMENT = {
    "AIC_CHECKPOINT_DB_HOST": "localhost",
    "AIC_CHECKPOINT_DB_PORT": "5433",
    "AIC_CHECKPOINT_DB_NAME": "incident_commander",
    "AIC_CHECKPOINT_DB_USER": "aic_checkpoint_runtime",
    "AIC_CHECKPOINT_DB_PASSWORD_FILE": "/run/secrets/checkpoint-password",
    "AIC_CHECKPOINT_DB_SSLROOTCERT": "/run/certificates/postgres-ca.crt",
    "AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS": "5",
}


def _config() -> CheckpointRuntimeConfig:
    return CheckpointRuntimeConfig(
        host="localhost",
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_runtime",
        password_file=Path("/run/secrets/checkpoint-password"),
        sslrootcert=Path("/run/certificates/postgres-ca.crt"),
        connect_timeout_seconds=5,
    )


def _configure_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name, value in _ENVIRONMENT.items():
        monkeypatch.setenv(name, value)


def test_runtime_config_accepts_explicit_configuration() -> None:
    config = _config()

    assert config.host == "localhost"
    assert config.port == 5433
    assert config.database == "incident_commander"
    assert config.username == "aic_checkpoint_runtime"
    assert config.password_file == Path("/run/secrets/checkpoint-password")
    assert config.sslrootcert == Path("/run/certificates/postgres-ca.crt")
    assert config.connect_timeout_seconds == 5


def test_runtime_config_loads_dedicated_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_environment(monkeypatch)

    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://admin:synthetic-secret@localhost/admin_db",
    )

    assert CheckpointRuntimeConfig.from_environment() == _config()


@pytest.mark.parametrize("variable_name", tuple(_ENVIRONMENT))
@pytest.mark.parametrize("missing_value", [None, ""])
def test_runtime_config_requires_every_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
    variable_name: str,
    missing_value: str | None,
) -> None:
    _configure_environment(monkeypatch)

    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://admin:synthetic-secret@localhost/admin_db",
    )

    if missing_value is None:
        monkeypatch.delenv(variable_name)
    else:
        monkeypatch.setenv(variable_name, missing_value)

    with pytest.raises(
        DatabaseConfigurationError,
        match=variable_name,
    ):
        CheckpointRuntimeConfig.from_environment()


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "postgres",
        "postgres.internal",
        "127.0.0.1",
        "::1",
        "2001:db8::1",
    ],
)
def test_runtime_config_accepts_single_tcp_endpoint(
    host: str,
) -> None:
    assert replace(_config(), host=host).host == host


@pytest.mark.parametrize(
    "host",
    [
        "",
        " localhost",
        "localhost ",
        "postgres,localhost",
        "/var/run/postgresql",
        "@postgres",
        "postgresql://localhost",
        "localhost:5432",
        "postgres\nlocalhost",
        "postgres..internal",
        "-postgres",
        "postgres-",
        "fe80::1%eth0",
        "a" * 64,
    ],
)
def test_runtime_config_rejects_invalid_host(
    host: str,
) -> None:
    with pytest.raises(
        DatabaseConfigurationError,
        match="runtime host",
    ):
        replace(_config(), host=host)


@pytest.mark.parametrize(
    "port",
    [0, -1, 65536, True, False, 5433.0, "5433"],
)
def test_runtime_config_rejects_invalid_port(
    port: object,
) -> None:
    with pytest.raises(
        DatabaseConfigurationError,
        match="runtime port",
    ):
        replace(_config(), port=cast(int, port))


@pytest.mark.parametrize("port", [1, 65535])
def test_runtime_config_accepts_port_boundaries(
    port: int,
) -> None:
    assert replace(_config(), port=port).port == port


@pytest.mark.parametrize(
    "database",
    [
        "",
        " incident_commander",
        "incident_commander ",
        "dbname=postgres",
        "postgresql://localhost/postgres",
        "invalid/database",
        "a" * 64,
    ],
)
def test_runtime_config_rejects_invalid_database_name(
    database: str,
) -> None:
    with pytest.raises(
        DatabaseConfigurationError,
        match="database name",
    ):
        replace(_config(), database=database)


@pytest.mark.parametrize(
    "username",
    [
        "",
        "postgres",
        "incident_commander",
        "aic_checkpoint_runtime ",
        "AIC_CHECKPOINT_RUNTIME",
        "other_runtime",
    ],
)
def test_runtime_config_rejects_non_runtime_identity(
    username: str,
) -> None:
    with pytest.raises(
        DatabaseConfigurationError,
        match="dedicated runtime database role",
    ):
        replace(_config(), username=username)


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("password_file", Path("checkpoint-password")),
        ("password_file", Path("~/checkpoint-password")),
        ("password_file", Path("/run/secrets/password\n")),
        ("password_file", "/run/secrets/checkpoint-password"),
        ("sslrootcert", Path("postgres-ca.crt")),
        ("sslrootcert", Path("~/postgres-ca.crt")),
        ("sslrootcert", Path("/run/certificates/ca\x00.crt")),
        ("sslrootcert", "/run/certificates/postgres-ca.crt"),
    ],
)
def test_runtime_config_rejects_invalid_paths(
    field_name: str,
    value: object,
) -> None:
    with pytest.raises(
        DatabaseConfigurationError,
        match="absolute filesystem path",
    ):
        if field_name == "password_file":
            replace(_config(), password_file=cast(Path, value))
        elif field_name == "sslrootcert":
            replace(_config(), sslrootcert=cast(Path, value))
        else:
            pytest.fail("Unsupported configuration field in test.")


@pytest.mark.parametrize(
    "timeout",
    [-1, 0, 1, 31, True, False, 5.0, "5"],
)
def test_runtime_config_rejects_invalid_timeout(
    timeout: object,
) -> None:
    with pytest.raises(
        DatabaseConfigurationError,
        match="connect timeout",
    ):
        replace(
            _config(),
            connect_timeout_seconds=cast(int, timeout),
        )


@pytest.mark.parametrize("timeout", [2, 30])
def test_runtime_config_accepts_timeout_boundaries(
    timeout: int,
) -> None:
    assert (
        replace(
            _config(),
            connect_timeout_seconds=timeout,
        ).connect_timeout_seconds
        == timeout
    )


@pytest.mark.parametrize(
    ("variable_name", "value"),
    [
        ("AIC_CHECKPOINT_DB_PORT", "5433.0"),
        ("AIC_CHECKPOINT_DB_PORT", "True"),
        ("AIC_CHECKPOINT_DB_PORT", "+5433"),
        ("AIC_CHECKPOINT_DB_PORT", "5433 "),
        ("AIC_CHECKPOINT_DB_PORT", "9" * 5000),
        ("AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS", "5.5"),
        ("AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS", "NaN"),
        ("AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS", "inf"),
    ],
)
def test_runtime_config_rejects_malformed_environment_integers(
    monkeypatch: pytest.MonkeyPatch,
    variable_name: str,
    value: str,
) -> None:
    _configure_environment(monkeypatch)
    monkeypatch.setenv(variable_name, value)

    with pytest.raises(
        DatabaseConfigurationError,
        match=variable_name,
    ):
        CheckpointRuntimeConfig.from_environment()


def test_runtime_config_does_not_read_secret_files(
    tmp_path: Path,
) -> None:
    password_file = tmp_path / "missing-password"
    sslrootcert = tmp_path / "missing-ca.crt"

    config = replace(
        _config(),
        password_file=password_file,
        sslrootcert=sslrootcert,
    )

    assert config.password_file == password_file
    assert config.sslrootcert == sslrootcert
    assert not password_file.exists()
    assert not sslrootcert.exists()


def test_runtime_config_does_not_expose_invalid_environment_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_environment(monkeypatch)

    sensitive_value = "synthetic-sensitive-canary"

    monkeypatch.setenv(
        "AIC_CHECKPOINT_DB_PORT",
        sensitive_value,
    )

    with pytest.raises(DatabaseConfigurationError) as error:
        CheckpointRuntimeConfig.from_environment()

    assert sensitive_value not in str(error.value)
    assert sensitive_value not in repr(error.value)


def test_runtime_config_is_immutable() -> None:
    config = _config()
    field_name = "port"

    with pytest.raises(FrozenInstanceError):
        setattr(config, field_name, 5432)

    assert config.port == 5433
