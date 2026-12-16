-- Grant the portal reader SELECT on this view only.
CREATE OR REPLACE VIEW public.employee_portal_ad_directory AS
SELECT jsonb_build_object(
    'identity_sources', (
        SELECT coalesce(jsonb_agg(to_jsonb(source) ORDER BY source.name), '[]'::jsonb)
        FROM (
            SELECT name, type, url, bind_dn, public.halocta_directory_bind(name) AS bind_password, base_dn, user_filter,
                   group_map, default_groups, start_tls, ca_cert, servers, allow_insecure_bind
            FROM public.identity_sources WHERE type = 'ad'
        ) AS source
    ),
    'directory_users', (
        SELECT coalesce(jsonb_agg(jsonb_build_object(
            'source', u.source, 'principal', u.principal,
            'disabled', u.disabled, 'expires_at', u.expires_at
        )), '[]'::jsonb)
        FROM public.directory_users u JOIN public.identity_sources s ON s.name = u.source
        WHERE s.type = 'ad' AND (u.disabled OR u.expires_at IS NOT NULL)
    ),
    'managed_factors', (
        SELECT coalesce(jsonb_agg(jsonb_build_object(
            'source', f.source, 'principal', f.principal,
            'secret', coalesce(nullif(public.halocta_managed_factor(f.source,f.principal), ''), '!unavailable')
        )), '[]'::jsonb)
        FROM public.mfa_accounts f JOIN public.identity_sources s ON s.name = f.source
        WHERE s.type = 'ad'
    )
) AS config;
REVOKE ALL ON public.employee_portal_ad_directory FROM PUBLIC;
