"""Shared, opt-in configuration policy for local checkpoint integration tests.

This test-only module is also imported by the standalone recovery worker.
It neither reads secret contents nor opens database connections.
"""

import os

from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import DatabaseConfigurationError

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_TEST_DATABASE = "incident_commander"


def checkpoint_tests_enabled() -> bool:
    """Require the exact explicit opt-in; callers decide how to report disabled tests."""
    return os.environ.get("RUN_DB_CHECKPOINT_TESTS") == "1"


def load_checkpoint_test_config() -> CheckpointRuntimeConfig:
    """Load dedicated runtime config restricted to the local test target.

    Never fall back to administrative DATABASE_URL. The runtime config model
    enforces the dedicated role and validates the remaining connection fields.
    The secure runtime lifecycle is responsible for authenticating the session.
    """
    if not checkpoint_tests_enabled():
        raise DatabaseConfigurationError("Checkpoint database tests require explicit opt-in.")

    config = CheckpointRuntimeConfig.from_environment()

    if config.host not in _LOCAL_HOSTS or config.database != _TEST_DATABASE:
        raise DatabaseConfigurationError(
            "Checkpoint database tests require the local incident_commander database."
        )

    return config


def build_checkpoint_worker_environment(config: CheckpointRuntimeConfig) -> dict[str, str]:
    """Build a fresh, minimal environment for the standalone recovery worker.

    Require the same explicit local configuration as the parent. Never copy
    ambient credentials, driver options, Python paths or tracing settings.
    Only secret references (not secret contents) cross this boundary.
    The caller must launch the worker with an absolute Python executable.
    """
    if type(config) is not CheckpointRuntimeConfig:
        raise DatabaseConfigurationError("Dedicated checkpoint runtime configuration is required.")

    if load_checkpoint_test_config() != config:
        raise DatabaseConfigurationError("Checkpoint worker configuration differs from parent.")

    return {
        "RUN_DB_CHECKPOINT_TESTS": "1",
        "AIC_CHECKPOINT_DB_HOST": config.host,
        "AIC_CHECKPOINT_DB_PORT": str(config.port),
        "AIC_CHECKPOINT_DB_NAME": config.database,
        "AIC_CHECKPOINT_DB_USER": config.username,
        "AIC_CHECKPOINT_DB_PASSWORD_FILE": str(config.password_file),
        "AIC_CHECKPOINT_DB_SSLROOTCERT": str(config.sslrootcert),
        "AIC_CHECKPOINT_DB_CONNECT_TIMEOUT_SECONDS": str(config.connect_timeout_seconds),
        "LC_ALL": "C.UTF-8",
        "PYTHONUTF8": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANGSMITH_TRACING": "false",
        "LANGCHAIN_TRACING_V2": "false",
    }
