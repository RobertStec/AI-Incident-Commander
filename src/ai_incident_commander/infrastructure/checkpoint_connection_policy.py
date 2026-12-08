"""Internal connection policy shared by checkpoint administration and runtime."""

import os
from typing import Literal

from psycopg import Error
from psycopg.conninfo import make_conninfo
from pydantic import SecretStr

from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)


def validate_checkpoint_environment(*, purpose: Literal["runtime", "administrative"]) -> None:
    """Reject ambient PostgreSQL settings without mutating process state.

    Both checkpoint processes reserve the PG prefix for libpq. Their
    environments must remain stable throughout connection establishment.
    """
    if any(name.startswith("PG") or name == "SSLKEYLOGFILE" for name in os.environ):
        raise DatabaseConfigurationError(
            f"Checkpoint {purpose} forbids ambient PostgreSQL or TLS key logging settings."
        )


def build_secure_checkpoint_conninfo(
    config: CheckpointRuntimeConfig | CheckpointAdminConfig,
    *,
    password: SecretStr,
) -> SecretStr:
    """Build conninfo using the fixed checkpoint connection policy.

    This is an internal primitive, not a role authorization boundary. The
    role-specific caller must validate its exact config type and read its own
    file-backed credential after checking the environment. The environment is
    checked again here and must also be checked at the connection boundary.
    No caller-controlled libpq options or application names are accepted.
    """
    purpose: Literal["runtime", "administrative"]
    if type(config) is CheckpointRuntimeConfig:
        purpose = "runtime"
        application_name = "aic-checkpoint-runtime"
    elif type(config) is CheckpointAdminConfig:
        purpose = "administrative"
        application_name = "aic-checkpoint-admin"
    else:
        raise DatabaseConfigurationError("Dedicated checkpoint configuration is required.")

    validate_checkpoint_environment(purpose=purpose)

    try:
        conninfo = make_conninfo(
            host=config.host,
            port=config.port,
            dbname=config.database,
            user=config.username,
            password=password.get_secret_value(),
            passfile="/dev/null",
            sslmode="verify-full",
            sslrootcert=str(config.sslrootcert),
            ssl_min_protocol_version="TLSv1.2",
            sslnegotiation="postgres",
            sslcertmode="disable",
            require_auth="scram-sha-256",
            channel_binding="require",
            gssencmode="disable",
            connect_timeout=config.connect_timeout_seconds,
            application_name=application_name,
            options="-csearch_path=langgraph_checkpoint",
        )
    except Error:
        # Do not expose a driver diagnostic that may contain credentials.
        pass
    else:
        return SecretStr(conninfo)

    # Raise outside the handler to avoid retaining the driver exception.
    raise DatabaseConfigurationError(f"Unable to build secure checkpoint {purpose} connection.")
