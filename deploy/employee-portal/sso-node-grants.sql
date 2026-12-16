-- Apply as a database administrator after schema.sql.
DO $$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='halocta_sso_runtime') THEN
   CREATE ROLE halocta_sso_runtime NOLOGIN;
 END IF;
END $$;
GRANT USAGE ON SCHEMA public TO halocta_sso_runtime;
GRANT EXECUTE ON FUNCTION public.sso_runtime_allowed(), public.sso_runtime_hello(text),
 public.sso_state_put(text,bytea,jsonb,timestamptz) TO halocta_sso_runtime;
GRANT SELECT, DELETE ON public.sso_auth_state TO halocta_sso_runtime;
GRANT SELECT, INSERT ON public.sso_runtime_audit TO halocta_sso_runtime;
GRANT USAGE ON SEQUENCE public.sso_runtime_audit_id_seq TO halocta_sso_runtime;
GRANT SELECT ON public.sso_runtime_directory,public.sso_runtime_apps,public.sso_runtime_saml_metadata,public.sso_runtime_provider,
 public.sso_runtime_federation TO halocta_sso_runtime;
GRANT EXECUTE ON FUNCTION public.sso_attempt_locked(bytea),public.sso_attempt_failed(bytea) TO halocta_sso_runtime;
