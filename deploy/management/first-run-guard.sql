-- The caller wraps this check, migrations and initial account in one transaction.
SELECT pg_advisory_xact_lock(1928003152, 1);
SELECT set_config('halocta.install_id', :'install_id', true) AS installation \gset
SELECT set_config('halocta.install_state', :'install_state', true) AS state \gset
SELECT to_regclass('halocta_private.installation') IS NULL AS fresh \gset
DO $$
BEGIN
 IF to_regclass('halocta_private.installation') IS NULL THEN
   IF current_setting('halocta.install_state') <> 'pending' THEN
     RAISE EXCEPTION 'Restore the database for this initialized deployment';
   END IF;
   IF EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace)
      OR to_regnamespace('halocta_private') IS NOT NULL
      OR EXISTS (SELECT FROM pg_roles WHERE rolname IN ('halocta_management','halocta_sso_runtime')) THEN
     RAISE EXCEPTION 'First installation requires a dedicated empty database';
   END IF;
 ELSIF NOT EXISTS (SELECT FROM halocta_private.installation WHERE id=current_setting('halocta.install_id')) THEN
   RAISE EXCEPTION 'Database belongs to another deployment';
 END IF;
END $$;
\if :fresh
CREATE SCHEMA halocta_private;
REVOKE ALL ON SCHEMA halocta_private FROM PUBLIC;
CREATE TABLE halocta_private.installation (id text PRIMARY KEY);
INSERT INTO halocta_private.installation VALUES (:'install_id');
\endif
