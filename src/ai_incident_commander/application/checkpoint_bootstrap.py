"""Lifecycle boundaries for the LangGraph PostgreSQL checkpoint store.

Schema setup/migrations are intentionally NOT performed at application startup.
Each saver owns a Psycopg connection only for its context's lifetime.
"""

from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager

from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from psycopg import AsyncConnection
from psycopg import Error as PsycopgError

from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)
from ai_incident_commander.infrastructure.checkpoint_admin_connection import (
    create_checkpoint_admin_conninfo,
    validate_checkpoint_admin_environment,
)
from ai_incident_commander.infrastructure.checkpoint_admin_security import (
    CheckpointAdminSecurityError,
    verify_checkpoint_admin_session,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_connection import (
    create_checkpoint_runtime_conninfo,
    validate_checkpoint_runtime_environment,
)
from ai_incident_commander.infrastructure.checkpoint_runtime_security import (
    CheckpointRuntimeSecurityError,
    verify_checkpoint_runtime_session,
)


class CheckpointAdminConnectionError(RuntimeError):
    """Opening the dedicated checkpoint administrative connection failed."""


class CheckpointRuntimeConnectionError(RuntimeError):
    """Opening the dedicated checkpoint runtime connection failed."""


@asynccontextmanager
async def _open_postgres_checkpoint_saver(
    conninfo: str,
) -> AsyncGenerator[AsyncPostgresSaver]:
    """Own the connection and configure the shared secure serializer."""
    serializer = JsonPlusSerializer(
        pickle_fallback=False,
        allowed_json_modules=None,
        allowed_msgpack_modules=None,
    )

    async with AsyncPostgresSaver.from_conn_string(
        conninfo,
        serde=serializer,
    ) as saver:
        yield saver


@asynccontextmanager
async def postgres_checkpoint_schema_lifespan(
    *,
    config: CheckpointAdminConfig,
) -> AsyncGenerator[AsyncPostgresSaver]:
    """Open a dedicated checkpoint administrative connection.

    The caller must supply explicit administrative configuration.
    Credentials are loaded for each new connection and are never logged.
    The actual session is verified before the saver is exposed.
    Schema setup is never automatic; the caller must explicitly request it.

    The process environment must remain stable throughout connection
    establishment.
    """
    conninfo = create_checkpoint_admin_conninfo(config)

    async with AsyncExitStack() as stack:
        validate_checkpoint_admin_environment()

        try:
            saver = await stack.enter_async_context(
                _open_postgres_checkpoint_saver(
                    conninfo.get_secret_value(),
                )
            )
        except PsycopgError:
            # Driver diagnostics may contain sensitive connection details.
            pass
        else:
            connection = saver.conn
            if not isinstance(connection, AsyncConnection):
                raise CheckpointAdminSecurityError(
                    "Checkpoint administrative requires a dedicated PostgreSQL connection."
                )
            await verify_checkpoint_admin_session(connection, config=config)
            yield saver
            return

        # Do not retain the driver exception as implicit exception context.
        raise CheckpointAdminConnectionError("Unable to open checkpoint administrative connection.")


@asynccontextmanager
async def postgres_checkpoint_runtime_lifespan(
    *,
    config: CheckpointRuntimeConfig,
) -> AsyncGenerator[AsyncPostgresSaver]:
    """Open a dedicated checkpoint runtime connection.

    The caller must supply explicit runtime configuration.
    Credentials are loaded for each new connection and are never logged.
    The actual session is verified before the saver is exposed.
    Schema setup is intentionally excluded from this lifecycle.

    The process environment must remain stable throughout connection
    establishment.
    """
    conninfo = create_checkpoint_runtime_conninfo(config)

    async with AsyncExitStack() as stack:
        validate_checkpoint_runtime_environment()

        try:
            saver = await stack.enter_async_context(
                _open_postgres_checkpoint_saver(
                    conninfo.get_secret_value(),
                )
            )
        except PsycopgError:
            # Driver diagnostics may contain sensitive connection details.
            pass
        else:
            connection = saver.conn
            if not isinstance(connection, AsyncConnection):
                raise CheckpointRuntimeSecurityError(
                    "Checkpoint runtime requires a dedicated PostgreSQL connection."
                )
            await verify_checkpoint_runtime_session(connection, config=config)
            yield saver
            return

        # Do not retain the driver exception as implicit exception context.
        raise CheckpointRuntimeConnectionError("Unable to open checkpoint runtime connection.")
