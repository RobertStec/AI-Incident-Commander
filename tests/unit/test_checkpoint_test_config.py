"""Unit coverage of the shared checkpoint integration-test configuration."""

import importlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Protocol, cast

import pytest

from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import DatabaseConfigurationError


class _TestConfigModule(Protocol):
    """Typed boundary for importing a test-only sibling module."""

    def checkpoint_tests_enabled(self) -> bool: ...

    def load_checkpoint_test_config(self) -> CheckpointRuntimeConfig: ...

    def build_checkpoint_worker_environment(
        self, config: CheckpointRuntimeConfig
    ) -> dict[str, str]: ...


@pytest.fixture
def config_module(monkeypatch: pytest.MonkeyPatch) -> _TestConfigModule:
    integration_dir = Path(__file__).resolve().parents[1] / "integration"
    monkeypatch.syspath_prepend(str(integration_dir))
    return cast(_TestConfigModule, importlib.import_module("_checkpoint_test_config"))


@pytest.fixture
def configured_environment(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> dict[str, str]:
    values = {
        "AIC_CHECKPOINT_DB_HOST": "127.0.0.1",
        "AIC_CHECKPOINT_DB_PORT": "5433",
        "AIC_CHECKPOINT_DB_NAME": "incident_commander",
        "AIC_CHECKPOINT_DB_USER": "aic_checkpoint_runtime",
        "AIC_CHECKPOINT_DB_PASSWORD_FILE": str(tmp_path / "not-created.secret"),
        "AIC_CHECKPOINT_DB_SSLROOTCERT": str(tmp_path / "not-created.crt"),
        "AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS": "5",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("RUN_DB_CHECKPOINT_TESTS", "1")
    # Deliberately present an alternative credential source: it must never be used.
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://incident_commander:synthetic-admin@localhost:5433/incident_commander",
    )
    return values


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1"])
def test_load_accepts_local_runtime_configuration(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    host: str,
) -> None:
    monkeypatch.setenv("AIC_CHECKPOINT_DB_HOST", host)

    assert config_module.checkpoint_tests_enabled() is True
    config = config_module.load_checkpoint_test_config()

    assert config == CheckpointRuntimeConfig(
        host=host,
        port=5433,
        database="incident_commander",
        username="aic_checkpoint_runtime",
        password_file=Path(configured_environment["AIC_CHECKPOINT_DB_PASSWORD_FILE"]),
        sslrootcert=Path(configured_environment["AIC_CHECKPOINT_DB_SSLROOTCERT"]),
        connect_timeout_seconds=5,
    )
    # Loading configuration must not require reading either file.
    assert not config.password_file.exists()
    assert not config.sslrootcert.exists()


@pytest.mark.parametrize("opt_in", [None, "", "0", "true", "1 "])
def test_load_requires_exact_opt_in_before_loading_configuration(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    opt_in: str | None,
) -> None:
    if opt_in is None:
        monkeypatch.delenv("RUN_DB_CHECKPOINT_TESTS", raising=False)
    else:
        monkeypatch.setenv("RUN_DB_CHECKPOINT_TESTS", opt_in)
    monkeypatch.delenv("AIC_CHECKPOINT_DB_HOST")

    assert config_module.checkpoint_tests_enabled() is False
    with pytest.raises(DatabaseConfigurationError, match="explicit opt-in"):
        config_module.load_checkpoint_test_config()


@pytest.mark.parametrize(
    "missing_variable",
    [
        "AIC_CHECKPOINT_DB_HOST",
        "AIC_CHECKPOINT_DB_PORT",
        "AIC_CHECKPOINT_DB_NAME",
        "AIC_CHECKPOINT_DB_USER",
        "AIC_CHECKPOINT_DB_PASSWORD_FILE",
        "AIC_CHECKPOINT_DB_SSLROOTCERT",
        "AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS",
    ],
)
def test_load_rejects_missing_runtime_configuration_without_admin_fallback(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    missing_variable: str,
) -> None:
    monkeypatch.delenv(missing_variable)

    with pytest.raises(DatabaseConfigurationError, match=missing_variable):
        config_module.load_checkpoint_test_config()


@pytest.mark.parametrize(
    "host",
    ["postgres", "example.test", "192.0.2.1", "127.0.0.2", "LOCALHOST"],
)
def test_load_rejects_endpoints_outside_exact_local_allowlist(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    host: str,
) -> None:
    monkeypatch.setenv("AIC_CHECKPOINT_DB_HOST", host)

    with pytest.raises(DatabaseConfigurationError, match="local incident_commander database"):
        config_module.load_checkpoint_test_config()


@pytest.mark.parametrize("database", ["postgres", "another_database"])
def test_load_rejects_other_databases(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    database: str,
) -> None:
    monkeypatch.setenv("AIC_CHECKPOINT_DB_NAME", database)

    with pytest.raises(DatabaseConfigurationError, match="local incident_commander database"):
        config_module.load_checkpoint_test_config()


@pytest.mark.parametrize("username", ["incident_commander", "another_role"])
def test_load_rejects_administrative_and_other_roles(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    username: str,
) -> None:
    monkeypatch.setenv("AIC_CHECKPOINT_DB_USER", username)

    with pytest.raises(DatabaseConfigurationError, match="dedicated runtime database role"):
        config_module.load_checkpoint_test_config()


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("AIC_CHECKPOINT_DB_PORT", "0"),
        ("AIC_CHECKPOINT_DB_PORT", "5433.0"),
        ("AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS", "31"),
        ("AIC_CHECKPOINT_DB_PASSWORD_FILE", "relative.secret"),
        ("AIC_CHECKPOINT_DB_SSLROOTCERT", "relative.crt"),
    ],
)
def test_load_preserves_runtime_model_validation(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
) -> None:
    monkeypatch.setenv(variable, value)

    with pytest.raises(DatabaseConfigurationError):
        config_module.load_checkpoint_test_config()


def test_load_does_not_expose_rejected_database_name(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canary = "synthetic_sensitive_canary"
    monkeypatch.setenv("AIC_CHECKPOINT_DB_NAME", canary)

    with pytest.raises(DatabaseConfigurationError) as error:
        config_module.load_checkpoint_test_config()

    assert canary not in str(error.value)


def test_worker_environment_is_exact_allowlist_and_does_not_mutate_parent(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    canary = "synthetic-worker-environment-canary"
    for name in (
        "POSTGRES_PASSWORD",
        "POSTGRES_PASSWORD_FILE",
        "AIC_POSTGRES_CLUSTER_ADMIN_PASSWORD_FILE",
        "AIC_CHECKPOINT_ADMIN_DB_PASSWORD_FILE",
        "PGPASSWORD",
        "PGHOSTADDR",
        "PGSERVICE",
        "SSLKEYLOGFILE",
        "OPENAI_API_KEY",
        "LANGSMITH_API_KEY",
        "AIC_CHECKPOINT_DB_FUTURE_SETTING",
        "PATH",
        "HOME",
        "PYTHONPATH",
        "PYTHONHOME",
        "LD_PRELOAD",
        "HTTP_PROXY",
        "UNRELATED_SETTING",
    ):
        monkeypatch.setenv(name, canary)
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    config = config_module.load_checkpoint_test_config()
    before = dict(os.environ)

    result = config_module.build_checkpoint_worker_environment(config)

    assert result == {
        **configured_environment,
        "RUN_DB_CHECKPOINT_TESTS": "1",
        "LC_ALL": "C.UTF-8",
        "PYTHONUTF8": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANGSMITH_TRACING": "false",
        "LANGCHAIN_TRACING_V2": "false",
    }
    assert canary not in repr(result)
    if dict(os.environ) != before:
        pytest.fail("Worker environment builder modified the parent environment.")
    assert not config.password_file.exists()
    assert not config.sslrootcert.exists()


def test_worker_environment_returns_independent_mappings(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
) -> None:
    config = config_module.load_checkpoint_test_config()
    first = config_module.build_checkpoint_worker_environment(config)
    first["AIC_CHECKPOINT_DB_PORT"] = "1"
    second = config_module.build_checkpoint_worker_environment(config)
    assert second["AIC_CHECKPOINT_DB_PORT"] == configured_environment["AIC_CHECKPOINT_DB_PORT"]
    assert first is not second


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("AIC_CHECKPOINT_DB_HOST", "localhost"),
        ("AIC_CHECKPOINT_DB_PORT", "5434"),
        ("AIC_CHECKPOINT_DB_PASSWORD_FILE", "/synthetic-other-secret"),
        ("AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS", "6"),
    ],
)
def test_worker_environment_rejects_configuration_drift(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    variable: str,
    value: str,
) -> None:
    config = config_module.load_checkpoint_test_config()
    monkeypatch.setenv(variable, value)
    with pytest.raises(DatabaseConfigurationError, match="differs from parent"):
        config_module.build_checkpoint_worker_environment(config)


def test_worker_environment_requires_opt_in_at_launch(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = config_module.load_checkpoint_test_config()
    monkeypatch.delenv("RUN_DB_CHECKPOINT_TESTS")
    with pytest.raises(DatabaseConfigurationError, match="explicit opt-in"):
        config_module.build_checkpoint_worker_environment(config)


def test_worker_environment_rejects_missing_runtime_setting(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = config_module.load_checkpoint_test_config()
    monkeypatch.delenv("AIC_CHECKPOINT_DB_USER")
    with pytest.raises(DatabaseConfigurationError, match="AIC_CHECKPOINT_DB_USER"):
        config_module.build_checkpoint_worker_environment(config)


def test_worker_environment_rejects_wrong_config_type(
    config_module: _TestConfigModule,
) -> None:
    with pytest.raises(DatabaseConfigurationError, match="Dedicated checkpoint runtime"):
        config_module.build_checkpoint_worker_environment(cast("CheckpointRuntimeConfig", None))


@pytest.mark.skipif(sys.platform != "linux", reason="Checkpoint recovery targets Linux/WSL")
def test_worker_environment_reaches_real_subprocess_without_inherited_secrets(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PGPASSWORD", "synthetic-password-canary")
    monkeypatch.setenv("POSTGRES_PASSWORD", "synthetic-legacy-password-canary")
    monkeypatch.setenv("POSTGRES_PASSWORD_FILE", "/synthetic/container-admin.secret")
    monkeypatch.setenv(
        "AIC_POSTGRES_CLUSTER_ADMIN_PASSWORD_FILE", "/synthetic/cluster-admin.secret"
    )
    monkeypatch.setenv("AIC_CHECKPOINT_ADMIN_DB_PASSWORD_FILE", "/synthetic/migrator.secret")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-api-canary")
    config = config_module.load_checkpoint_test_config()
    environment = config_module.build_checkpoint_worker_environment(config)

    completed = subprocess.run(
        [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"],
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=10,
        check=False,
    )
    assert completed.returncode == 0, "Worker environment probe failed."
    assert json.loads(completed.stdout) == environment


@pytest.mark.skipif(sys.platform != "linux", reason="Checkpoint recovery targets Linux/WSL")
def test_real_worker_imports_with_minimal_environment(
    config_module: _TestConfigModule,
    configured_environment: dict[str, str],
) -> None:
    config = config_module.load_checkpoint_test_config()
    environment = config_module.build_checkpoint_worker_environment(config)
    worker = Path(__file__).resolve().parents[1] / "integration" / "_checkpoint_restart_worker.py"
    # No arguments: the real worker must import successfully, then reject the CLI
    # before any connection or secret-file read. Do not expose raw child output.
    completed = subprocess.run(
        [sys.executable, str(worker)],
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    if completed.returncode != 1:
        pytest.fail("Worker CLI probe returned an unexpected exit code.")
    expected = (
        "Expected phase, thread_id, incident_id, trace_path and optional structured scenario."
    )
    if completed.stderr.strip() != expected:
        pytest.fail("Worker CLI probe did not reach argument validation.")
    assert not config.password_file.exists()
    assert not config.sslrootcert.exists()
