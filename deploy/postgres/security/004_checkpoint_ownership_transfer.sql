-- One-time ownership transfer for the dedicated AIC PostgreSQL 16 cluster.
-- Run only after 003 succeeds, in a fresh psql session with ON_ERROR_STOP=1.
-- Stop checkpoint consumers and serialize all administrative changes externally.
-- Validate in an isolated clone before applying to the working database.
-- No credentials, LOGIN activation, broad ownership reassignment or ACL repair.

BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

DO $transfer$
DECLARE
    phase integer;
    expected_owner name;
    role_name name;
    table_name text;
    privilege_name text;
    expected boolean;
    schema_oid oid;
BEGIN
    IF current_database() <> 'incident_commander'
        OR current_user <> 'incident_commander'
        OR session_user <> 'incident_commander'
        OR current_setting('server_version_num')::integer / 10000 <> 16
        OR NOT EXISTS (
            SELECT 1 FROM pg_roles WHERE rolname = current_user AND rolsuper
        )
    THEN
        RAISE EXCEPTION 'Unexpected transfer database, administrator or version.';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles
               WHERE rolcanlogin AND rolname <> 'incident_commander')
        OR EXISTS (SELECT 1 FROM pg_default_acl)
    THEN
        RAISE EXCEPTION 'Unexpected login topology or custom default privileges.';
    END IF;

    SELECT oid INTO STRICT schema_oid FROM pg_namespace
    WHERE nspname = 'langgraph_checkpoint';

    -- Acquire locks in a fixed order; retained until transaction end.
    LOCK TABLE ONLY langgraph_checkpoint.checkpoint_blobs,
        ONLY langgraph_checkpoint.checkpoint_migrations,
        ONLY langgraph_checkpoint.checkpoint_writes,
        ONLY langgraph_checkpoint.checkpoints IN ACCESS EXCLUSIVE MODE;

    -- Apply the same security checks before and after the ownership change.
    FOR phase IN 1..2 LOOP
        expected_owner := CASE WHEN phase = 1 THEN 'incident_commander'
                               ELSE 'aic_checkpoint_migrator' END;

        IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE oid = schema_oid
                       AND pg_get_userbyid(nspowner) = expected_owner)
            OR EXISTS (SELECT 1 FROM pg_proc WHERE pronamespace = schema_oid)
            OR EXISTS (SELECT 1 FROM pg_type WHERE typnamespace = schema_oid
                       AND typtype <> 'c' AND typelem = 0)
        THEN
            RAISE EXCEPTION 'Unexpected checkpoint schema ownership or objects.';
        END IF;

        -- Reject unknown relations, wrong owners, RLS or unexpected table kinds.
        IF (SELECT count(*) FROM pg_class WHERE relnamespace = schema_oid) <> 11
            OR EXISTS (
                SELECT 1 FROM pg_class AS c WHERE c.relnamespace = schema_oid
                AND (pg_get_userbyid(c.relowner) <> expected_owner
                    OR c.relrowsecurity OR c.relforcerowsecurity
                    OR NOT ((c.relkind = 'r' AND c.relname IN (
                        'checkpoints', 'checkpoint_writes', 'checkpoint_blobs', 'checkpoint_migrations'))
                    OR (c.relkind = 'i' AND c.relname IN (
                        'checkpoints_pkey', 'checkpoints_thread_id_idx',
                        'checkpoint_writes_pkey', 'checkpoint_writes_thread_id_idx',
                        'checkpoint_blobs_pkey', 'checkpoint_blobs_thread_id_idx',
                        'checkpoint_migrations_pkey'))))
            )
            OR EXISTS (
                SELECT 1 FROM pg_inherits AS h JOIN pg_class AS c
                ON c.oid IN (h.inhrelid, h.inhparent)
                WHERE c.relnamespace = schema_oid
            )
            OR EXISTS (
                SELECT 1 FROM pg_depend AS d JOIN pg_class AS c ON c.oid = d.objid
                WHERE d.classid = 'pg_class'::regclass AND d.deptype = 'e'
                  AND c.relnamespace = schema_oid
            )
        THEN
            RAISE EXCEPTION 'Unexpected checkpoint relation topology.';
        END IF;

        IF (SELECT count(*) FROM pg_index AS x
            JOIN pg_class AS i ON i.oid = x.indexrelid
            JOIN pg_class AS t ON t.oid = x.indrelid
            WHERE i.relnamespace = schema_oid AND t.relnamespace = schema_oid
              AND x.indisvalid AND x.indisready AND x.indislive
              AND (i.relname = t.relname || '_pkey'
                   OR (t.relname <> 'checkpoint_migrations'
                       AND i.relname = t.relname || '_thread_id_idx'))) <> 7
        THEN
            RAISE EXCEPTION 'Unexpected checkpoint index mapping or state.';
        END IF;

        FOREACH role_name IN ARRAY ARRAY[
            'aic_checkpoint_runtime', 'aic_checkpoint_migrator'
        ]::name[] LOOP
            IF NOT EXISTS (
                SELECT 1 FROM pg_authid AS r WHERE r.rolname = role_name
                  AND NOT r.rolcanlogin AND NOT r.rolsuper AND NOT r.rolcreatedb
                  AND NOT r.rolcreaterole AND NOT r.rolinherit AND NOT r.rolreplication
                  AND NOT r.rolbypassrls AND r.rolpassword IS NULL
                  AND NOT EXISTS (SELECT 1 FROM pg_auth_members AS m
                                  WHERE m.member = r.oid OR m.roleid = r.oid)
            ) THEN
                RAISE EXCEPTION 'Unexpected restricted role: %', role_name;
            END IF;

            IF NOT has_database_privilege(role_name, current_database(), 'CONNECT')
                OR has_database_privilege(role_name, current_database(), 'CONNECT WITH GRANT OPTION')
                OR has_database_privilege(role_name, current_database(), 'CREATE')
                OR has_database_privilege(role_name, current_database(), 'TEMPORARY')
                OR EXISTS (SELECT 1 FROM pg_database AS d WHERE d.datallowconn
                           AND d.datname <> current_database()
                           AND has_database_privilege(role_name, d.oid, 'CONNECT'))
                OR has_schema_privilege(role_name, 'public', 'USAGE')
                OR has_schema_privilege(role_name, 'public', 'CREATE')
            THEN
                RAISE EXCEPTION 'Unexpected database or public schema privileges: %', role_name;
            END IF;

            IF has_schema_privilege(role_name, schema_oid, 'USAGE') IS DISTINCT FROM
                (role_name = 'aic_checkpoint_runtime' OR phase = 2)
                OR has_schema_privilege(role_name, schema_oid, 'CREATE') IS DISTINCT FROM
                (role_name = 'aic_checkpoint_migrator' AND phase = 2)
                OR (role_name = 'aic_checkpoint_runtime' AND
                    has_schema_privilege(role_name, schema_oid, 'USAGE WITH GRANT OPTION'))
            THEN
                RAISE EXCEPTION 'Unexpected checkpoint schema privileges: %', role_name;
            END IF;

            FOREACH table_name IN ARRAY ARRAY[
                'checkpoints', 'checkpoint_writes', 'checkpoint_blobs', 'checkpoint_migrations'
            ] LOOP
                FOREACH privilege_name IN ARRAY ARRAY[
                    'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER'
                ] LOOP
                    expected := (role_name = 'aic_checkpoint_migrator' AND phase = 2)
                        OR (role_name = 'aic_checkpoint_runtime' AND (
                            (table_name IN ('checkpoints', 'checkpoint_writes')
                             AND privilege_name IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))
                            OR (table_name = 'checkpoint_blobs'
                                AND privilege_name IN ('SELECT', 'INSERT', 'DELETE'))));
                    IF has_table_privilege(role_name,
                        format('%I.%I', 'langgraph_checkpoint', table_name), privilege_name)
                        IS DISTINCT FROM expected
                        OR (NOT (role_name = 'aic_checkpoint_migrator' AND phase = 2)
                            AND has_table_privilege(role_name,
                                format('%I.%I', 'langgraph_checkpoint', table_name),
                                privilege_name || ' WITH GRANT OPTION'))
                    THEN
                        RAISE EXCEPTION 'Unexpected table privileges: %, %, %',
                            role_name, table_name, privilege_name;
                    END IF;
                    IF privilege_name IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') THEN
                        IF has_any_column_privilege(role_name,
                            format('%I.%I', 'langgraph_checkpoint', table_name), privilege_name)
                            IS DISTINCT FROM expected
                            OR (NOT (role_name = 'aic_checkpoint_migrator' AND phase = 2)
                                AND has_any_column_privilege(role_name,
                                    format('%I.%I', 'langgraph_checkpoint', table_name),
                                    privilege_name || ' WITH GRANT OPTION'))
                        THEN
                            RAISE EXCEPTION 'Unexpected column privileges: %, %, %',
                                role_name, table_name, privilege_name;
                        END IF;
                    END IF;
                END LOOP;
            END LOOP;
        END LOOP;

        IF phase = 1 THEN
            ALTER SCHEMA langgraph_checkpoint OWNER TO aic_checkpoint_migrator;
            ALTER TABLE ONLY langgraph_checkpoint.checkpoint_blobs OWNER TO aic_checkpoint_migrator;
            ALTER TABLE ONLY langgraph_checkpoint.checkpoint_migrations OWNER TO aic_checkpoint_migrator;
            ALTER TABLE ONLY langgraph_checkpoint.checkpoint_writes OWNER TO aic_checkpoint_migrator;
            ALTER TABLE ONLY langgraph_checkpoint.checkpoints OWNER TO aic_checkpoint_migrator;
        END IF;
    END LOOP;
END
$transfer$;

COMMIT;
