"""Explicit administrative setup for LangGraph PostgreSQL checkpoint tables.

This operation may execute DDL and LangGraph-managed schema migrations. It must
never be called as part of normal application startup or request handling.
"""

from ai_incident_commander.application.checkpoint_bootstrap import (
    postgres_checkpoint_schema_lifespan,
)
from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)


class CheckpointSchemaChangeNotConfirmedError(ValueError):
    """Checkpoint schema changes were not explicitly requested."""


async def initialize_postgres_checkpoint_schema(
    *,
    config: CheckpointAdminConfig,
    apply_schema_changes: bool = False,
) -> None:
    """Apply LangGraph's checkpoint schema migrations only when explicitly enabled.

    The caller must supply dedicated migrator configuration and opt into DDL.
    The deployment owner must serialize schema changes and quiesce incompatible
    runtime workloads before applying migrations.
    This function does not manage Alembic and is not an authorization boundary;
    enforce operational permissions and database privileges outside this API.
    """
    if apply_schema_changes is not True:
        raise CheckpointSchemaChangeNotConfirmedError(
            "Checkpoint schema setup requires explicit apply_schema_changes=True."
        )

    async with postgres_checkpoint_schema_lifespan(config=config) as saver:
        await saver.setup()
