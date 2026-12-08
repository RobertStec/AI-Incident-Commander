-- Restrict default PUBLIC privileges in the dedicated AIC cluster.
-- Run explicitly using an authorized database administrator.
-- Existing and future application roles require explicit grants.

BEGIN;

DO $$
BEGIN
    IF current_database() <> 'incident_commander' THEN
        RAISE EXCEPTION
            'Unexpected database for PUBLIC privilege hardening.';
    END IF;

    IF current_user <> 'incident_commander' THEN
        RAISE EXCEPTION
            'Unexpected administrator for PUBLIC privilege hardening.';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'aic_checkpoint_runtime'
          AND NOT rolcanlogin
          AND NOT rolsuper
    ) THEN
        RAISE EXCEPTION
            'Expected inactive checkpoint runtime role is missing.';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolcanlogin
          AND rolname <> 'incident_commander'
    ) THEN
        RAISE EXCEPTION
            'Unexpected login roles require privilege impact review.';
    END IF;
END
$$;

REVOKE CONNECT, TEMPORARY
    ON DATABASE incident_commander
    FROM PUBLIC;

REVOKE CONNECT
    ON DATABASE postgres, template1
    FROM PUBLIC;

REVOKE USAGE
    ON SCHEMA public
    FROM PUBLIC;

DO $$
BEGIN
    IF NOT has_database_privilege(
        'aic_checkpoint_runtime',
        'incident_commander',
        'CONNECT'
    ) THEN
        RAISE EXCEPTION
            'Checkpoint runtime lost required database access.';
    END IF;

    IF has_database_privilege(
        'aic_checkpoint_runtime',
        'incident_commander',
        'TEMPORARY'
    ) THEN
        RAISE EXCEPTION
            'Unexpected temporary table privileges.';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_database
        WHERE datallowconn
          AND datname <> 'incident_commander'
          AND has_database_privilege(
              'aic_checkpoint_runtime',
              oid,
              'CONNECT'
          )
    ) THEN
        RAISE EXCEPTION
            'Unexpected access to another database.';
    END IF;

    IF has_schema_privilege(
        'aic_checkpoint_runtime',
        'public',
        'USAGE'
    ) THEN
        RAISE EXCEPTION
            'Unexpected access to public schema.';
    END IF;

    IF NOT has_schema_privilege(
        'aic_checkpoint_runtime',
        'langgraph_checkpoint',
        'USAGE'
    ) THEN
        RAISE EXCEPTION
            'Checkpoint runtime lost required schema access.';
    END IF;
END
$$;

COMMIT;
