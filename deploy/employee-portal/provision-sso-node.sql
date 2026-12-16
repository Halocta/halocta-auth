-- Run with psql -XqAt -v ON_ERROR_STOP=1 -v target='sso/node-id'.
-- Redirect stdout to a new owner-only file. Only an assigned, unprovisioned
-- role can be installed. Existing database credentials are never rotated here.
BEGIN;
SELECT db_role::text AS login FROM public.sso_node_roles
 WHERE target=:'target' AND enabled FOR UPDATE
\gset
SELECT replace(gen_random_uuid()::text || gen_random_uuid()::text,'-','') AS password
\gset
SELECT format('CREATE ROLE %I LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L IN ROLE halocta_sso_runtime', :'login', :'password')
\gexec
COMMIT;
SELECT format('user=%s password=%s', :'login', :'password');
