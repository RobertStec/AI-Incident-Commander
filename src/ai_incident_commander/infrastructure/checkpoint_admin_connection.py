"""Build dedicated, fail-closed PostgreSQL checkpoint administrative conninfo."""

from pydantic import SecretStr

from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_connection_policy import (
    build_secure_checkpoint_conninfo,
    validate_checkpoint_environment,
)
from ai_incident_commander.infrastructure.checkpoint_password_file import (
    read_checkpoint_password,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)


def validate_checkpoint_admin_environment() -> None:
    """Reject ambient PostgreSQL settings without mutating process state."""
    validate_checkpoint_environment(purpose="administrative")


def create_checkpoint_admin_conninfo(config: CheckpointAdminConfig) -> SecretStr:
    """Read the migrator credential and build explicit connection parameters.

    This function does not connect, cache credentials or authorize DDL.
    Only the administrative lifecycle may unwrap conninfo at its connection
    boundary, after rechecking the environment. Never log the result's value.
    """
    if type(config) is not CheckpointAdminConfig:
        raise DatabaseConfigurationError(
            "Dedicated checkpoint administrative configuration is required."
        )

    validate_checkpoint_admin_environment()
    password = read_checkpoint_password(config.password_file)
    return build_secure_checkpoint_conninfo(config, password=password)
