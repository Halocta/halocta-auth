-- Apply as database owner in one transaction. Keep in sync with schema.sql.
-- These records are revocable Portal permissions, never permanent memberships.
-- Before rolling back a service, disable device access and revoke its grants.
-- Older services ignore this table. Retain it for history and pending expiry.
CREATE TABLE IF NOT EXISTS public.site_portal_grants (
    site text NOT NULL REFERENCES public.sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    id text NOT NULL CHECK (id ~ '^[0-9a-f]{32}$'),
    portal text NOT NULL,
    network text NOT NULL CHECK (network ~ '^[0-9a-f]{64}$'),
    mac text NOT NULL,
    version bigint NOT NULL,
    issuing_node text NOT NULL,
    issuing_node_created timestamptz NOT NULL,
    owner_key text NOT NULL CHECK (owner_key = '' OR owner_key ~ '^[0-9a-f]{64}$'),
    flow text NOT NULL,
    method text NOT NULL,
    actor text NOT NULL,
    subject text NOT NULL,
    source text NOT NULL,
    sponsor_sid text NOT NULL,
    endpoint_group text NOT NULL,
    policy text NOT NULL,
    device_limit integer NOT NULL CHECK (device_limit >= 0),
    minutes integer NOT NULL CHECK (minutes BETWEEN 1 AND 43200),
    remember_minutes integer NOT NULL CHECK (remember_minutes BETWEEN 0 AND minutes),
    limit_until timestamptz,
    state text NOT NULL CHECK (state IN ('reserved','active','revoked','expired','stale')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    remember_until timestamptz CHECK (remember_until <= expires_at),
    PRIMARY KEY (site, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS site_portal_grants_binding
    ON public.site_portal_grants(site,portal,network,mac) WHERE state IN ('reserved','active');
CREATE INDEX IF NOT EXISTS site_portal_grants_owner
    ON public.site_portal_grants(site,portal,owner_key,version,expires_at)
    WHERE owner_key <> '' AND state IN ('reserved','active');
CREATE INDEX IF NOT EXISTS site_portal_grants_station
    ON public.site_portal_grants(site,portal,mac,created_at DESC,id);
REVOKE ALL ON public.site_portal_grants FROM PUBLIC;
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='halocta_management') THEN
   GRANT SELECT, INSERT, UPDATE ON public.site_portal_grants TO halocta_management;
 END IF;
END $$;
