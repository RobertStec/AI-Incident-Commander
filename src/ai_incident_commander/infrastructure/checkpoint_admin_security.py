"""Fail-closed verification of a dedicated checkpoint administrative session."""

import asyncio

from psycopg import AsyncConnection
from psycopg import Error as PsycopgError
from psycopg.pq import TransactionStatus
from psycopg.rows import DictRow, tuple_row

from ai_incident_commander.infrastructure.checkpoint_admin_config import (
    CheckpointAdminConfig,
)

_VERIFICATION_TIMEOUT_SECONDS = 5
_CHECK_NAMES = (
    "session identity",
    "effective identity",
    "database identity",
    "TLS transport",
    "schema resolution",
    "role attributes",
    "role memberships",
    "database privileges",
    "schema privileges",
    "schema ownership",
    "relation ownership and kind",
)

# Return only booleans. Never return credentials, role names or server diagnostics.
# Qualify catalog objects so the probe does not depend on the session search_path.
_SESSION_CHECK_SQL = """
SELECT
    session_user = %s,
    current_user = %s,
    pg_catalog.current_database() = %s,
    EXISTS (
        SELECT 1 FROM pg_catalog.pg_stat_ssl AS s
        WHERE s.pid = pg_catalog.pg_backend_pid()
          AND s.ssl
          AND s.version IN ('TLSv1.2', 'TLSv1.3')
          AND s.bits >= 128
    ) AND pg_catalog.inet_client_addr() IS NOT NULL,
    pg_catalog.current_setting('search_path') = 'langgraph_checkpoint'
        AND pg_catalog.current_schemas(false)
            = ARRAY['langgraph_checkpoint']::pg_catalog.name[]
        AND pg_catalog.pg_my_temp_schema() = 0,
    EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles AS r
        WHERE r.rolname = current_user
          AND r.rolcanlogin
          AND NOT r.rolsuper
          AND NOT r.rolcreatedb
          AND NOT r.rolcreaterole
          AND NOT r.rolinherit
          AND NOT r.rolreplication
          AND NOT r.rolbypassrls
    ),
    NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS m
        JOIN pg_catalog.pg_roles AS r ON r.oid = m.member
        WHERE r.rolname = current_user
    ),
    pg_catalog.has_database_privilege(pg_catalog.current_database(), 'CONNECT')
        AND NOT pg_catalog.has_database_privilege(pg_catalog.current_database(), 'CREATE')
        AND NOT pg_catalog.has_database_privilege(pg_catalog.current_database(), 'TEMPORARY'),
    pg_catalog.has_schema_privilege('langgraph_checkpoint', 'USAGE')
        AND pg_catalog.has_schema_privilege('langgraph_checkpoint', 'CREATE')
        AND NOT pg_catalog.has_schema_privilege('public', 'USAGE')
        AND NOT pg_catalog.has_schema_privilege('public', 'CREATE'),
    EXISTS (
        SELECT 1 FROM pg_catalog.pg_namespace AS n
        WHERE n.nspname = 'langgraph_checkpoint'
          AND pg_catalog.pg_get_userbyid(n.nspowner) = current_user
    ),
    NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class AS c
        JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
        WHERE n.nspname = 'langgraph_checkpoint'
          AND (
              pg_catalog.pg_get_userbyid(c.relowner) <> current_user
              OR (
                  c.relname IN (
                      'checkpoints', 'checkpoint_writes',
                      'checkpoint_blobs', 'checkpoint_migrations'
                  ) AND c.relkind <> 'r'
              )
          )
    )
"""


class CheckpointAdminSecurityError(RuntimeError):
    """The administrative session could not be verified against its security policy."""


async def verify_checkpoint_admin_session(
    connection: AsyncConnection[DictRow],
    *,
    config: CheckpointAdminConfig,
) -> None:
    """Verify the actual session before exposing it to the application.

    The caller owns the connection, must close it on failure and must not
    share it with other tasks until this check succeeds. This read-only
    probe does not replace server-side authorization or TLS authentication.
    The schema must already exist and belong to the migrator. An empty schema
    is allowed for initial setup; existing relations must belong to the
    migrator. This is not a full cluster ACL or schema integrity audit.
    """
    if type(config) is not CheckpointAdminConfig:
        raise CheckpointAdminSecurityError("Dedicated administrative configuration is required.")

    if not connection.autocommit or connection.info.transaction_status != TransactionStatus.IDLE:
        raise CheckpointAdminSecurityError(
            "Administrative session must be idle and in autocommit mode."
        )

    try:
        async with asyncio.timeout(_VERIFICATION_TIMEOUT_SECONDS):
            async with connection.cursor(row_factory=tuple_row) as cursor:
                await cursor.execute(
                    _SESSION_CHECK_SQL,
                    (config.username, config.username, config.database),
                )
                row: tuple[object, ...] | None = await cursor.fetchone()
    except (PsycopgError, TimeoutError):
        # Avoid exposing raw driver diagnostics or connection parameters.
        pass
    else:
        if row is None or len(row) != len(_CHECK_NAMES):
            raise CheckpointAdminSecurityError(
                "Invalid administrative session verification result."
            )

        failed = tuple(
            name for name, value in zip(_CHECK_NAMES, row, strict=True) if value is not True
        )
        if failed:
            raise CheckpointAdminSecurityError(
                "Administrative session security policy rejected: " + ", ".join(failed) + "."
            )
        return

    raise CheckpointAdminSecurityError("Unable to verify checkpoint administrative session.")
