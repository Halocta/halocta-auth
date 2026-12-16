-- Standalone upgrade for an existing Portal database. Run as the database
-- owner in one transaction. Keep this block in sync with schema.sql.
DO $portal_profiles$
DECLARE
    saved jsonb;
    profile jsonb;
    profiles jsonb := '[]';
    scope_id text;
    assigned text[] := '{}';
    changed boolean := false;
BEGIN
    -- Same lock as store.configWriteLock, including application writes.
    PERFORM pg_advisory_xact_lock(1380014401);
    CREATE TABLE IF NOT EXISTS public.site_portal_profile_apps (
        site text NOT NULL REFERENCES public.sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
        portal_id text NOT NULL CHECK (portal_id ~ '^[0-9a-f]{32}$'),
        provider text NOT NULL,
        organization text NOT NULL,
        client_id text NOT NULL,
        secret text NOT NULL CHECK (secret <> ''),
        PRIMARY KEY (site, portal_id, provider),
        CHECK (provider IN ('wecom','teams') OR
               (provider = 'wechat' AND organization = '' AND client_id ~ '^wx[0-9a-f]{16}$'))
    );
    REVOKE ALL ON public.site_portal_profile_apps FROM PUBLIC;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname='halocta_management') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON public.site_portal_profile_apps TO halocta_management;
    END IF;
    -- A managed database already has the encryption adapter installed. Fresh
    -- installations add this constraint when protect-storage.sql runs.
    IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='public.site_portal_apps'::regclass
               AND conname='halocta_portal_secret')
       AND NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='public.site_portal_profile_apps'::regclass
               AND conname='halocta_portal_profile_secret') THEN
        ALTER TABLE public.site_portal_profile_apps ADD CONSTRAINT halocta_portal_profile_secret
            CHECK (secret ~ '^HC1:[0-9a-f]{100,}$');
    END IF;

    SELECT value INTO saved FROM public.settings WHERE section='portal' FOR UPDATE;
    IF saved IS NULL OR jsonb_typeof(saved->'portals') IS DISTINCT FROM 'array' THEN
        RETURN;
    END IF;
    FOR profile IN SELECT value FROM jsonb_array_elements(saved->'portals') LOOP
        scope_id := profile->>'app_scope';
        IF coalesce(scope_id, '') = '' THEN
            scope_id := replace(gen_random_uuid()::text, '-', '');
            profile := jsonb_set(profile, '{app_scope}', to_jsonb(scope_id));
            -- Give each existing portal an independent copy of the site
            -- credentials it previously used. Never overwrite a later edit.
            INSERT INTO public.site_portal_profile_apps(site,portal_id,provider,organization,client_id,secret)
                SELECT site, scope_id, provider, organization, client_id,
                       public.halocta_write_text('portal-profile:'||scope_id||':'||provider,
                           public.halocta_read_text('portal:'||provider,secret))
                FROM public.site_portal_apps WHERE secret <> '';
            changed := true;
        END IF;
        IF scope_id !~ '^[0-9a-f]{32}$' OR scope_id = ANY(assigned) THEN
            RAISE EXCEPTION 'Invalid or duplicate Portal application scope';
        END IF;
        assigned := array_append(assigned, scope_id);
        profiles := profiles || jsonb_build_array(profile);
    END LOOP;
    IF changed THEN
        UPDATE public.settings SET value=jsonb_set(saved, '{portals}', profiles), updated_at=now()
            WHERE section='portal';
        INSERT INTO public.config_versions(version,changelog)
            SELECT coalesce(max(version),0)+1,'separate named portal applications'
            FROM public.config_versions;
    END IF;
END $portal_profiles$;
