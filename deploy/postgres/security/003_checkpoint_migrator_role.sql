-- One-time provisioning for the dedicated AIC PostgreSQL 16 cluster.
-- Execute with psql -X -v ON_ERROR_STOP=1 -f <file> in a fresh session
-- as incident_commander, against the incident_commander database.
-- Serialize all administrative changes externally during provisioning.
-- No credentials, LOGIN activation, ownership transfer or schema grants.
-- An existing migrator is an error, not a request to repair that role.

BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

DO $preflight$
BEGIN
    IF current_database() <> 'incident_commander'
        OR current_user <> 'incident_commander'
        OR session_user <> 'incident_commander'
        OR NOT EXISTS (
            SELECT 1 FROM pg_roles
            WHERE rolname = current_user AND rolsuper AND rolcanlogin
        )
    THEN
        RAISE EXCEPTION 'Unexpected provisioning database or administrator.';
    END IF;

    IF current_setting('server_version_num')::integer / 10000 <> 16 THEN
        RAISE EXCEPTION 'PostgreSQL major version requires provisioning review.';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'aic_checkpoint_migrator'
    ) THEN
        RAISE EXCEPTION 'Checkpoint migrator already exists; manual review required.';
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolcanlogin AND rolname <> 'incident_commander'
    ) THEN
        RAISE EXCEPTION 'Unexpected active login role.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_authid
        WHERE rolname = 'aic_checkpoint_runtime'
          AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
          AND NOT rolcreaterole AND NOT rolinherit AND NOT rolreplication
          AND NOT rolbypassrls AND rolpassword IS NULL
    ) THEN
        RAISE EXCEPTION 'Expected inactive restricted runtime role is missing.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_namespace
        WHERE nspname = 'langgraph_checkpoint'
          AND pg_get_userbyid(nspowner) = 'incident_commander'
    ) OR NOT EXISTS (
        SELECT 1 FROM pg_namespace WHERE nspname = 'public'
    ) THEN
        RAISE EXCEPTION 'Unexpected schema topology.';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_default_acl) THEN
        RAISE EXCEPTION 'Unexpected custom default privileges; review required.';
    END IF;
END
$preflight$;

CREATE ROLE aic_checkpoint_migrator
    NOLOGIN
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS
    PASSWORD NULL;

GRANT CONNECT ON DATABASE incident_commander TO aic_checkpoint_migrator;

DO $postflight$
DECLARE
    role_name name;
    table_name text;
    privilege_name text;
    expected boolean;
BEGIN
    -- Verify both identities, including the absence of incoming memberships.
    FOREACH role_name IN ARRAY ARRAY[
        'aic_checkpoint_runtime', 'aic_checkpoint_migrator'
    ]::name[] LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_authid AS r
            WHERE r.rolname = role_name
              AND NOT r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolcreatedb
              AND NOT r.rolcreaterole AND NOT r.rolinherit AND NOT r.rolreplication
              AND NOT r.rolbypassrls AND r.rolpassword IS NULL
              AND NOT EXISTS (
                  SELECT 1 FROM pg_auth_members AS m
                  WHERE m.member = r.oid OR m.roleid = r.oid
              )
        ) THEN
            RAISE EXCEPTION 'Restricted role attributes or memberships rejected: %', role_name;
        END IF;

        IF NOT has_database_privilege(role_name, current_database(), 'CONNECT')
            OR has_database_privilege(role_name, current_database(), 'CONNECT WITH GRANT OPTION')
            OR has_database_privilege(role_name, current_database(), 'CREATE')
            OR has_database_privilege(role_name, current_database(), 'TEMPORARY')
            OR EXISTS (
                SELECT 1 FROM pg_database AS d
                WHERE d.datallowconn AND d.datname <> current_database()
                  AND has_database_privilege(role_name, d.oid, 'CONNECT')
            )
        THEN
            RAISE EXCEPTION 'Restricted role database privileges rejected: %', role_name;
        END IF;

        IF has_schema_privilege(role_name, 'public', 'USAGE')
            OR has_schema_privilege(role_name, 'public', 'CREATE')
            OR has_schema_privilege(role_name, 'langgraph_checkpoint', 'CREATE')
            OR has_schema_privilege(role_name, 'langgraph_checkpoint', 'USAGE WITH GRANT OPTION')
            OR has_schema_privilege(role_name, 'langgraph_checkpoint', 'USAGE')
                IS DISTINCT FROM (role_name = 'aic_checkpoint_runtime')
        THEN
            RAISE EXCEPTION 'Restricted role schema privileges rejected: %', role_name;
        END IF;

        -- Check exact effective table privileges and reject extra column grants.
        FOREACH table_name IN ARRAY ARRAY[
            'checkpoints', 'checkpoint_writes', 'checkpoint_blobs', 'checkpoint_migrations'
        ] LOOP
            IF NOT EXISTS (
                SELECT 1 FROM pg_class AS c
                JOIN pg_namespace AS n ON n.oid = c.relnamespace
                WHERE n.nspname = 'langgraph_checkpoint'
                  AND c.relname = table_name AND c.relkind = 'r'
                  AND pg_get_userbyid(c.relowner) = 'incident_commander'
            ) THEN
                RAISE EXCEPTION 'Unexpected checkpoint table: %', table_name;
            END IF;

            FOREACH privilege_name IN ARRAY ARRAY[
                'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'
            ] LOOP
                expected := role_name = 'aic_checkpoint_runtime' AND (
                    (table_name IN ('checkpoints', 'checkpoint_writes')
                        AND privilege_name IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))
                    OR (table_name = 'checkpoint_blobs'
                        AND privilege_name IN ('SELECT', 'INSERT', 'DELETE'))
                );
                IF has_table_privilege(
                    role_name, format('%I.%I', 'langgraph_checkpoint', table_name), privilege_name
                ) IS DISTINCT FROM expected
                    OR has_table_privilege(
                        role_name, format('%I.%I', 'langgraph_checkpoint', table_name),
                        privilege_name || ' WITH GRANT OPTION'
                    )
                THEN
                    RAISE EXCEPTION 'Checkpoint table privileges rejected: %, %, %',
                        role_name, table_name, privilege_name;
                END IF;

                IF privilege_name IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') THEN
                    IF has_any_column_privilege(
                        role_name, format('%I.%I', 'langgraph_checkpoint', table_name), privilege_name
                    ) IS DISTINCT FROM expected
                        OR has_any_column_privilege(
                            role_name, format('%I.%I', 'langgraph_checkpoint', table_name),
                            privilege_name || ' WITH GRANT OPTION'
                        )
                    THEN
                        RAISE EXCEPTION 'Checkpoint column privileges rejected: %, %, %',
                            role_name, table_name, privilege_name;
                    END IF;
                END IF;
            END LOOP;
        END LOOP;
    END LOOP;
END
$postflight$;

COMMIT;
