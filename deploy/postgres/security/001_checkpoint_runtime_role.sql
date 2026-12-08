-- Provision the dedicated checkpoint runtime role.
-- Run explicitly using an authorized database administrator.
-- This script intentionally contains no credentials.
-- Authentication must be configured separately.

BEGIN;

DO $$
BEGIN
    IF current_database() <> 'incident_commander' THEN
        RAISE EXCEPTION
            'Unexpected database for checkpoint role provisioning.';
    END IF;
END
$$;

CREATE ROLE aic_checkpoint_runtime
    NOLOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

GRANT CONNECT
    ON DATABASE incident_commander
    TO aic_checkpoint_runtime;

GRANT USAGE
    ON SCHEMA langgraph_checkpoint
    TO aic_checkpoint_runtime;

GRANT SELECT, INSERT, UPDATE, DELETE
    ON TABLE
        langgraph_checkpoint.checkpoints,
        langgraph_checkpoint.checkpoint_writes
    TO aic_checkpoint_runtime;

GRANT SELECT, INSERT, DELETE
    ON TABLE langgraph_checkpoint.checkpoint_blobs
    TO aic_checkpoint_runtime;

COMMIT;
