"""Explicit configuration boundary for the PostgreSQL checkpoint runtime."""

from dataclasses import dataclass
from pathlib import Path
from typing import Self

from ai_incident_commander.infrastructure.checkpoint_config_validation import (
    is_valid_checkpoint_database,
    is_valid_checkpoint_host,
    required_checkpoint_environment_integer,
    required_checkpoint_environment_value,
    validate_checkpoint_absolute_path,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)

_RUNTIME_USERNAME = "aic_checkpoint_runtime"
_ENV_PREFIX = "AIC_CHECKPOINT_DB_"


@dataclass(frozen=True, slots=True)
class CheckpointRuntimeConfig:
    """Validated, immutable configuration for checkpoint runtime access.

    This model stores secret references, not secret contents.
    Construction performs no filesystem or network I/O.
    """

    host: str
    port: int
    database: str
    username: str
    password_file: Path
    sslrootcert: Path
    connect_timeout_seconds: int

    def __post_init__(self) -> None:
        if not is_valid_checkpoint_host(self.host):
            raise DatabaseConfigurationError(
                "Checkpoint runtime host must be a single DNS name or IP address."
            )

        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise DatabaseConfigurationError(
                "Checkpoint runtime port must be an integer between 1 and 65535."
            )

        if not is_valid_checkpoint_database(self.database):
            raise DatabaseConfigurationError("Checkpoint runtime database name is invalid.")

        if self.username != _RUNTIME_USERNAME:
            raise DatabaseConfigurationError(
                "Checkpoint runtime requires the dedicated runtime database role."
            )

        validate_checkpoint_absolute_path(
            self.password_file,
            field_name="Checkpoint runtime password file",
        )

        validate_checkpoint_absolute_path(
            self.sslrootcert,
            field_name="Checkpoint runtime CA certificate",
        )

        if (
            type(self.connect_timeout_seconds) is not int
            or not 2 <= self.connect_timeout_seconds <= 30
        ):
            raise DatabaseConfigurationError(
                "Checkpoint runtime connect timeout must be an integer between 2 and 30 seconds."
            )

    @classmethod
    def from_environment(cls) -> Self:
        """Load dedicated runtime configuration without credential fallback."""
        return cls(
            host=required_checkpoint_environment_value("HOST", prefix=_ENV_PREFIX),
            port=required_checkpoint_environment_integer("PORT", prefix=_ENV_PREFIX),
            database=required_checkpoint_environment_value("NAME", prefix=_ENV_PREFIX),
            username=required_checkpoint_environment_value("USER", prefix=_ENV_PREFIX),
            password_file=Path(
                required_checkpoint_environment_value("PASSWORD_FILE", prefix=_ENV_PREFIX)
            ),
            sslrootcert=Path(
                required_checkpoint_environment_value("SSLROOTCERT", prefix=_ENV_PREFIX)
            ),
            connect_timeout_seconds=required_checkpoint_environment_integer(
                "CONNECT_TIMEOUT_SECONDS", prefix=_ENV_PREFIX
            ),
        )
