-- Installed transactionally by the database owner. Only known application
-- objects are granted; future tables acquire no implicit application grants.
SET LOCAL search_path = pg_catalog, public;
DO $$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='halocta_management') THEN
   CREATE ROLE halocta_management LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   COMMENT ON ROLE halocta_management IS 'Halocta management runtime (installer managed)';
 ELSIF NOT EXISTS (
   SELECT FROM pg_roles r WHERE rolname='halocta_management'
   AND shobj_description(r.oid,'pg_authid')='Halocta management runtime (installer managed)'
   AND rolcanlogin AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
   AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid)
 ) THEN
   RAISE EXCEPTION 'Existing halocta_management role conflicts with the runtime role';
 END IF;
END $$;
-- psql receives a SCRAM verifier, never the application password.
ALTER ROLE halocta_management PASSWORD :'api_verifier';
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO halocta_management;
GRANT CONNECT, TEMPORARY ON DATABASE halocta TO halocta_management;
GRANT SELECT, INSERT, UPDATE, DELETE ON
 users, devices, policies, admin_accounts, admin_sessions, admin_roles, admin_role_bindings, admin_role_sites, command_sets, tacacs_profiles,
 radius_profiles, time_ranges, endpoints, identity_sources, settings, certificates,
 device_groups, endpoint_groups, user_groups, log_targets, identity_sequences, sites,
 site_accounting_targets, site_portal_apps, site_portal_profile_apps, site_dhcp_networks, site_dhcp_ha_keys, site_dhcp_observations, site_dhcp_samples, site_dhcp_retirements, nodes, management_profiles, node_event_progress,
 radius_site_sessions, ad_members, radius_disconnects, oui_prefixes, certificate_templates,
 certificate_requests, certificate_preparations, https_services, https_service_members,
 https_certificate_assets, https_certificate_versions,
 node_software_updates, directory_users, mfa_accounts, wireless_device_leases,
 sso_applications, intermediate_ca_requests TO halocta_management;
GRANT SELECT, INSERT, UPDATE ON site_portal_grants, sso_provider_settings, sso_adfs, sso_node_roles TO halocta_management;
GRANT SELECT, INSERT, DELETE ON site_portal_passes TO halocta_management;
GRANT SELECT, UPDATE ON management_node_placement, management_host, oui_updates TO halocta_management;
GRANT SELECT, INSERT ON config_versions, config_backups, admin_audit, acct_tacacs, acct_radius,
 authn_logs, authz_logs TO halocta_management;
GRANT SELECT ON deployment_global_site, sso_cluster_trust, sso_runtime_audit TO halocta_management;
-- The management reader can inspect events. SSO's trust check still governs
-- both reads and writes from runtime nodes. Never grant the API session state.
ALTER POLICY sso_cluster ON sso_runtime_audit TO halocta_sso_runtime;
DROP POLICY IF EXISTS management_event_reader ON sso_runtime_audit;
CREATE POLICY management_event_reader ON sso_runtime_audit FOR SELECT TO halocta_management USING (true);
DO $$
DECLARE seq regclass;
BEGIN
 FOR seq IN SELECT d.objid::regclass FROM pg_depend d JOIN pg_class s ON s.oid=d.objid AND s.relkind='S'
   WHERE d.classid='pg_class'::regclass AND d.refclassid='pg_class'::regclass AND d.deptype IN ('a','i')
   AND d.refobjsubid > 0 AND has_table_privilege('halocta_management', d.refobjid,'INSERT')
 LOOP EXECUTE format('GRANT USAGE ON SEQUENCE %s TO halocta_management',seq); END LOOP;
END $$;
