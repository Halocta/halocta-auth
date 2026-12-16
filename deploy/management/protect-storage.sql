-- Run in one transaction after schema.sql. Only the database service has
-- this read-only key mount. Logical dumps cannot contain the wrapping key.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
CREATE SCHEMA IF NOT EXISTS halocta_private;
REVOKE ALL ON SCHEMA halocta_private FROM PUBLIC;
SET LOCAL search_path=pg_catalog,pg_temp;
CREATE OR REPLACE FUNCTION halocta_private.key_for(scope text) RETURNS text
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE master text := pg_read_file('/run/secrets/halocta-storage-key');
BEGIN
 IF master !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'Invalid Halocta storage key'; END IF;
 RETURN encode(public.hmac(convert_to(scope,'UTF8'),decode(master,'hex'),'sha256'),'hex');
END $$;
REVOKE ALL ON FUNCTION halocta_private.key_for(text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION public.halocta_write_text(scope text,value text) RETURNS text
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN value='' THEN '' ELSE 'HC1:' || encode(public.pgp_sym_encrypt(value,halocta_private.key_for('text:'||scope),
 'cipher-algo=aes256,compress-algo=0,s2k-mode=0'),'hex') END
$$;
CREATE OR REPLACE FUNCTION public.halocta_read_text(scope text,value text) RETURNS text
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT CASE WHEN value='' THEN '' ELSE public.pgp_sym_decrypt(decode(substr(value,5),'hex'),halocta_private.key_for('text:'||scope)) END
$$;
CREATE OR REPLACE FUNCTION public.halocta_write_backup(value bytea) RETURNS bytea
LANGUAGE sql VOLATILE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT '\x48434231'::bytea || public.pgp_sym_encrypt_bytea(value,halocta_private.key_for('backup'),
 'cipher-algo=aes256,compress-algo=0,s2k-mode=0')
$$;
CREATE OR REPLACE FUNCTION public.halocta_read_backup(value bytea) RETURNS bytea
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.pgp_sym_decrypt_bytea(substr(value,5),halocta_private.key_for('backup'))
$$;
REVOKE ALL ON FUNCTION public.halocta_write_text(text,text),public.halocta_read_text(text,text),
 public.halocta_write_backup(bytea),public.halocta_read_backup(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.halocta_write_text(text,text),public.halocta_read_text(text,text),
 public.halocta_write_backup(bytea),public.halocta_read_backup(bytea) TO halocta_management;
CREATE TABLE IF NOT EXISTS halocta_private.storage_version (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), key_check text NOT NULL
);
DO $$
BEGIN
 LOCK TABLE halocta_private.storage_version IN EXCLUSIVE MODE;
 IF EXISTS (SELECT FROM halocta_private.storage_version) THEN
   IF (SELECT key_check FROM halocta_private.storage_version) IS DISTINCT FROM halocta_private.key_for('installation-check') THEN
     RAISE EXCEPTION 'Restore the matching storage key before upgrading this database';
   END IF;
   RETURN;
 END IF;
 -- All pre-migration values are plaintext, even a user-entered key beginning with HC1:.
 LOCK TABLE public.devices, public.identity_sources, public.management_profiles, public.site_accounting_targets, public.config_backups IN ACCESS EXCLUSIVE MODE;
 UPDATE public.devices SET radius_secret=public.halocta_write_text('radius:'||name,radius_secret),
   tacacs_key=public.halocta_write_text('tacacs:'||name,tacacs_key),
   tacacs_key_prev=public.halocta_write_text('tacacs:'||name,tacacs_key_prev)
 WHERE radius_secret<>'' OR tacacs_key<>'' OR tacacs_key_prev<>'';
 UPDATE public.identity_sources SET bind_password=public.halocta_write_text('ldap:'||name,bind_password) WHERE bind_password<>'';
 UPDATE public.management_profiles SET password=public.halocta_write_text('profile:'||name,password),
   enable_password=public.halocta_write_text('enable:'||name,enable_password) WHERE password<>'' OR enable_password<>'';
 UPDATE public.site_accounting_targets SET secret=public.halocta_write_text('forward:'||id,secret) WHERE secret<>'';
 ALTER TABLE public.site_accounting_targets ADD CONSTRAINT halocta_forward_secret CHECK (secret='' OR secret ~ '^HC1:[0-9a-f]{100,}$');
 UPDATE public.config_backups SET document_size=octet_length(document),document=public.halocta_write_backup(document);
 ALTER TABLE public.devices ADD CONSTRAINT halocta_device_secrets CHECK (
   (radius_secret='' OR radius_secret ~ '^HC1:[0-9a-f]{100,}$') AND
   (tacacs_key='' OR tacacs_key ~ '^HC1:[0-9a-f]{100,}$') AND
   (tacacs_key_prev='' OR tacacs_key_prev ~ '^HC1:[0-9a-f]{100,}$'));
 ALTER TABLE public.identity_sources ADD CONSTRAINT halocta_directory_secret CHECK (
   bind_password='' OR bind_password ~ '^HC1:[0-9a-f]{100,}$');
 ALTER TABLE public.management_profiles ADD CONSTRAINT halocta_profile_secrets CHECK (
   (password='' OR password ~ '^HC1:[0-9a-f]{100,}$') AND
   (enable_password='' OR enable_password ~ '^HC1:[0-9a-f]{100,}$'));
 ALTER TABLE public.config_backups ADD CONSTRAINT halocta_backup_encrypted CHECK (
   substr(document,1,4)=decode('48434231','hex') AND octet_length(document)>40 AND document_size IS NOT NULL);
 INSERT INTO halocta_private.storage_version(key_check) VALUES(halocta_private.key_for('installation-check'));
END $$;

-- Separate marker lets an interrupted/repeated installation resume exactly once.
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='public.users'::regclass AND conname='halocta_user_secrets') THEN RETURN; END IF;
 LOCK TABLE public.users, public.mfa_accounts, public.sso_adfs, public.site_portal_apps, public.tacacs_profiles IN ACCESS EXCLUSIVE MODE;
 UPDATE public.users SET nt_hash=public.halocta_write_text('nt:'||username,nt_hash),
   mfa_secret=public.halocta_write_text('local-factor:'||username,mfa_secret) WHERE nt_hash<>'' OR mfa_secret<>'';
 UPDATE public.mfa_accounts SET active_secret=public.halocta_write_text('factor:'||jsonb_build_array(source,principal)::text,active_secret),
   staged_secret=public.halocta_write_text('factor:'||jsonb_build_array(source,principal)::text,staged_secret),
   pending_secret=public.halocta_write_text('pending:'||jsonb_build_array(source,principal)::text,pending_secret)
   WHERE active_secret<>'' OR staged_secret<>'' OR pending_secret<>'';
 UPDATE public.site_portal_apps SET secret=public.halocta_write_text('portal:'||provider,secret) WHERE secret<>'';
 UPDATE public.sso_adfs SET client_secret=public.halocta_write_text('federation',client_secret) WHERE client_secret<>'';
 UPDATE public.tacacs_profiles SET enable_password=public.halocta_write_text('shell:'||name,enable_password) WHERE enable_password<>'';
 ALTER TABLE public.users ADD CONSTRAINT halocta_user_secrets CHECK (
   (nt_hash='' OR nt_hash ~ '^HC1:[0-9a-f]{100,}$') AND (mfa_secret='' OR mfa_secret ~ '^HC1:[0-9a-f]{100,}$'));
 ALTER TABLE public.mfa_accounts ADD CONSTRAINT halocta_factor_secrets CHECK (
   (active_secret='' OR active_secret ~ '^HC1:[0-9a-f]{100,}$') AND
   (pending_secret='' OR pending_secret ~ '^HC1:[0-9a-f]{100,}$') AND
   (staged_secret='' OR staged_secret ~ '^HC1:[0-9a-f]{100,}$'));
 ALTER TABLE public.site_portal_apps ADD CONSTRAINT halocta_portal_secret CHECK (secret='' OR secret ~ '^HC1:[0-9a-f]{100,}$');
 ALTER TABLE public.sso_adfs ADD CONSTRAINT halocta_federation_secret CHECK (client_secret='' OR client_secret ~ '^HC1:[0-9a-f]{100,}$');
 ALTER TABLE public.tacacs_profiles ADD CONSTRAINT halocta_shell_secret CHECK (enable_password='' OR enable_password ~ '^HC1:[0-9a-f]{100,}$');
END $$;

-- Separate from the old site-application marker: an upgraded installation
-- can already have encrypted the default portal before this table existed.
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='public.site_portal_profile_apps'::regclass AND conname='halocta_portal_profile_secret') THEN RETURN; END IF;
 LOCK TABLE public.site_portal_profile_apps IN ACCESS EXCLUSIVE MODE;
 UPDATE public.site_portal_profile_apps SET secret=public.halocta_write_text('portal-profile:'||portal_id||':'||provider,secret);
 ALTER TABLE public.site_portal_profile_apps ADD CONSTRAINT halocta_portal_profile_secret CHECK (secret ~ '^HC1:[0-9a-f]{100,}$');
END $$;

-- DHCP HA seeds are generated as unpadded base64url; they cannot begin with HC1:.
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='public.site_dhcp_ha_keys'::regclass AND conname='halocta_dhcp_secret') THEN RETURN; END IF;
 LOCK TABLE public.site_dhcp_ha_keys IN ACCESS EXCLUSIVE MODE;
 UPDATE public.site_dhcp_ha_keys SET secret=public.halocta_write_text('dhcp-ha:'||key_id,secret) WHERE secret !~ '^HC1:';
 ALTER TABLE public.site_dhcp_ha_keys ADD CONSTRAINT halocta_dhcp_secret CHECK (secret ~ '^HC1:[0-9a-f]{100,}$');
END $$;

-- The only cleartext values supported during migration are Argon2id verifiers.
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='public.site_portal_passes'::regclass AND conname='halocta_portal_pass_secret') THEN RETURN; END IF;
 LOCK TABLE public.site_portal_passes IN ACCESS EXCLUSIVE MODE;
 UPDATE public.site_portal_passes SET password_hash=public.halocta_write_text('portal-pass:'||id::text,password_hash)
   WHERE starts_with(password_hash,'$argon2id$');
 ALTER TABLE public.site_portal_passes ADD CONSTRAINT halocta_portal_pass_secret CHECK (password_hash ~ '^HC1:[0-9a-f]{100,}$');
END $$;
