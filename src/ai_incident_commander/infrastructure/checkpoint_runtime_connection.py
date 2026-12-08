"""Build a dedicated, fail-closed PostgreSQL checkpoint runtime conninfo."""

from pydantic import SecretStr

from ai_incident_commander.infrastructure.checkpoint_connection_policy import (
    build_secure_checkpoint_conninfo,
    validate_checkpoint_environment,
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


def validate_checkpoint_runtime_environment() -> None:
    """Reject ambient PostgreSQL settings without mutating process state."""
    validate_checkpoint_environment(purpose="runtime")


def create_checkpoint_runtime_conninfo(config: CheckpointRuntimeConfig) -> SecretStr:
    """Build explicit connection parameters; do not connect or cache credentials.

    The caller must unwrap the result only at the connection boundary and
    must not log it. The CA is a trusted deployment-managed file; libpq
    validates it during connection establishment.
    """
    if type(config) is not CheckpointRuntimeConfig:
        raise DatabaseConfigurationError("Dedicated checkpoint runtime configuration is required.")

    validate_checkpoint_runtime_environment()
    password = read_checkpoint_password(config.password_file)
    return build_secure_checkpoint_conninfo(config, password=password)
