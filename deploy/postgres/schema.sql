-- Halocta Auth configuration schema, M1 subset of docs/design.md section 5.1.
-- Applied by psql or the integration test; migrations tooling lands with
-- the admin-api in M1.

CREATE TABLE IF NOT EXISTS config_versions (
    version    bigint PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now(),
    changelog  text
);

CREATE TABLE IF NOT EXISTS users (
    username      text PRIMARY KEY,
    full_name     text NOT NULL DEFAULT '',
    groups        text[] NOT NULL DEFAULT '{}',
    password_hash text NOT NULL,              -- argon2id PHC string
    disabled      boolean NOT NULL DEFAULT false,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS devices (
    name       text PRIMARY KEY,
    ip         text NOT NULL,                 -- exact IP or CIDR
    groups     text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policies (
    name     text PRIMARY KEY,
    priority integer NOT NULL,
    enabled  boolean NOT NULL DEFAULT true,
    match    jsonb   NOT NULL DEFAULT '{}',
    allow    boolean NOT NULL DEFAULT true,
    outputs  jsonb   NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS acct_tacacs (
    ts         timestamptz NOT NULL,
    node_id    text        NOT NULL,
    protocol   text        NOT NULL,
    session_id bigint      NOT NULL,
    kind       text        NOT NULL,
    username   text        NOT NULL,
    port       text        NOT NULL DEFAULT '',
    rem_addr   text        NOT NULL DEFAULT '',
    cmd        text        NOT NULL DEFAULT '',
    args       text[]      NOT NULL DEFAULT '{}'
) PARTITION BY RANGE (ts);

-- Monthly partitions; M4 replaces manual partitions with pg_partman or a
-- scheduled job. Add further months as needed.
CREATE TABLE IF NOT EXISTS acct_tacacs_2026_11 PARTITION OF acct_tacacs
    FOR VALUES FROM ('2026-11-01') TO ('2026-12-01');
CREATE TABLE IF NOT EXISTS acct_tacacs_2026_12 PARTITION OF acct_tacacs
    FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');
CREATE TABLE IF NOT EXISTS acct_tacacs_2027_01 PARTITION OF acct_tacacs
    FOR VALUES FROM ('2027-01-01') TO ('2027-02-01');

CREATE INDEX IF NOT EXISTS acct_tacacs_user_ts_idx ON acct_tacacs (username, ts);
-- Accounting records name the device they belong to.
ALTER TABLE acct_tacacs ADD COLUMN IF NOT EXISTS nas_ip text NOT NULL DEFAULT '';

-- Management plane (admin-api, docs/design.md section 8.3): accounts hold
-- argon2id hashes, sessions store only the SHA-256 of the bearer token.
CREATE TABLE IF NOT EXISTS admin_accounts (
    username      text PRIMARY KEY,
    password_hash text NOT NULL,
    role          text NOT NULL DEFAULT 'admin',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash bytea PRIMARY KEY,
    username   text NOT NULL REFERENCES admin_accounts (username) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS admin_audit (
    ts       timestamptz NOT NULL DEFAULT now(),
    username text NOT NULL,
    action   text NOT NULL,
    detail   jsonb
);

-- M2 additions: credential mirror for MS-CHAPv2 and RADIUS shared secrets
-- (envelope encryption per docs/design.md section 8.1 arrives in M4).
ALTER TABLE users   ADD COLUMN IF NOT EXISTS nt_hash       text NOT NULL DEFAULT '';
ALTER TABLE users   ADD COLUMN IF NOT EXISTS mfa_secret    text NOT NULL DEFAULT '';
-- IANA time zone of the user; time ranges set to the user's zone use it.
ALTER TABLE users   ADD COLUMN IF NOT EXISTS tz            text NOT NULL DEFAULT '';

-- Reusable authorization entities (M5): command sets, profiles, time
-- ranges referenced from policies by name.
CREATE TABLE IF NOT EXISTS command_sets (
    name           text PRIMARY KEY,
    description    text NOT NULL DEFAULT '',
    default_action text NOT NULL DEFAULT 'deny',
    entries        jsonb NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS tacacs_profiles (
    name            text PRIMARY KEY,
    description     text NOT NULL DEFAULT '',
    priv_lvl        integer,
    command_set     text NOT NULL DEFAULT '',
    idle_timeout    text NOT NULL DEFAULT '',
    session_timeout text NOT NULL DEFAULT '',
    args            text[] NOT NULL DEFAULT '{}',
    enable_password text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS radius_profiles (
    name            text PRIMARY KEY,
    description     text NOT NULL DEFAULT '',
    vlan            text NOT NULL DEFAULT '',
    session_timeout text NOT NULL DEFAULT '',
    filter_id       text NOT NULL DEFAULT ''
);
ALTER TABLE radius_profiles ADD COLUMN IF NOT EXISTS vendor_attributes jsonb NOT NULL DEFAULT '{}';
ALTER TABLE radius_profiles ADD COLUMN IF NOT EXISTS network_grant jsonb NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS time_ranges (
    name       text PRIMARY KEY,
    weekdays   text[] NOT NULL DEFAULT '{}',
    start_time text NOT NULL,
    end_time   text NOT NULL,
    tz         text NOT NULL DEFAULT ''
);

-- Endpoint registry for MAB (docs/design.md RADIUS access domain):
-- dumb terminals authenticate by MAC instead of credentials.
CREATE TABLE IF NOT EXISTS endpoints (
    mac         text PRIMARY KEY,  -- normalized aa:bb:cc:dd:ee:ff
    name        text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    groups      text[] NOT NULL DEFAULT '{}',
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Authentication attempt logs (success and failure), monthly partitions.
CREATE TABLE IF NOT EXISTS authn_logs (
    ts       timestamptz NOT NULL,
    node_id  text        NOT NULL,
    protocol text        NOT NULL,
    username text        NOT NULL,
    nas_ip   text        NOT NULL DEFAULT '',
    port     text        NOT NULL DEFAULT '',
    rem_addr text        NOT NULL DEFAULT '',
    method   text        NOT NULL DEFAULT '',
    result   text        NOT NULL,
    reason   text        NOT NULL DEFAULT ''
) PARTITION BY RANGE (ts);

CREATE TABLE IF NOT EXISTS authn_logs_2026_11 PARTITION OF authn_logs
    FOR VALUES FROM ('2026-11-01') TO ('2026-12-01');
CREATE TABLE IF NOT EXISTS authn_logs_2026_12 PARTITION OF authn_logs
    FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');
CREATE TABLE IF NOT EXISTS authn_logs_2027_01 PARTITION OF authn_logs
    FOR VALUES FROM ('2027-01-01') TO ('2027-02-01');

CREATE INDEX IF NOT EXISTS authn_logs_user_ts_idx ON authn_logs (username, ts);
CREATE INDEX IF NOT EXISTS authn_logs_result_ts_idx ON authn_logs (result, ts);

-- External directories (docs/design.md section 4.2), resolved live at
-- authentication time; secrets get envelope encryption in the M4 pass.
CREATE TABLE IF NOT EXISTS identity_sources (
    name           text PRIMARY KEY,
    type           text NOT NULL DEFAULT 'ldap',
    url            text NOT NULL,
    bind_dn        text NOT NULL DEFAULT '',
    bind_password  text NOT NULL DEFAULT '',
    base_dn        text NOT NULL DEFAULT '',
    user_filter    text NOT NULL DEFAULT '(uid=%s)',
    group_map      jsonb   NOT NULL DEFAULT '{}',
    default_groups text[] NOT NULL DEFAULT '{}',
    start_tls      boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE identity_sources ADD COLUMN IF NOT EXISTS start_tls boolean NOT NULL DEFAULT false;
ALTER TABLE identity_sources ADD COLUMN IF NOT EXISTS allow_insecure_bind boolean NOT NULL DEFAULT false;
ALTER TABLE identity_sources ADD COLUMN IF NOT EXISTS ca_cert   text NOT NULL DEFAULT '';
-- The other places the same directory answers: the domain's controllers
-- at the other sites, each saying which site it is local to.
ALTER TABLE identity_sources ADD COLUMN IF NOT EXISTS servers jsonb NOT NULL DEFAULT '[]';
DO $$
BEGIN
 IF EXISTS (SELECT FROM information_schema.columns WHERE table_schema='public'
            AND table_name='identity_sources' AND column_name='site_overrides') THEN
   UPDATE identity_sources SET servers = servers || coalesce((
     SELECT jsonb_agg(jsonb_build_object('name','server-'||kv.key,'url',kv.value->>'url','site',kv.key) ORDER BY kv.key)
     FROM jsonb_each(site_overrides) kv), '[]'::jsonb)
   WHERE site_overrides <> '{}'::jsonb;
   ALTER TABLE identity_sources DROP COLUMN site_overrides;
 END IF;
END $$;
-- The address a source had at each site before it had servers (section
-- 6.4) is turned into the server it was when the management node starts
-- (store.MigrateSourceOverrides), and that column dropped there: it has
-- to be read before it goes.
-- LDAP endpoint transport compatibility for older node binaries.
DO $ldap_transport$
BEGIN
 PERFORM pg_advisory_xact_lock(1380014401);
 WITH modes AS (
   SELECT name, type IN ('ldap','ad') AND NOT start_tls
     AND url ~* '^ldap://[^/@?#[:space:]]+/?$'
     AND NOT EXISTS (
       SELECT FROM jsonb_array_elements(CASE WHEN jsonb_typeof(servers)='array' THEN servers ELSE '[]'::jsonb END) AS alt
       WHERE coalesce(alt->>'url','') !~* '^ldap://[^/@?#[:space:]]+/?$'
     ) AS plain FROM identity_sources
 ), changed AS (
   UPDATE identity_sources s SET allow_insecure_bind=m.plain FROM modes m
   WHERE s.name=m.name AND s.allow_insecure_bind IS DISTINCT FROM m.plain RETURNING s.name
 )
 INSERT INTO config_versions(version,changelog)
 SELECT (SELECT coalesce(max(version),0)+1 FROM config_versions), 'directory endpoint transport compatibility'
 WHERE EXISTS (SELECT FROM changed);
END $ldap_transport$;
-- End LDAP endpoint transport compatibility.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS radius_secret text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key     text NOT NULL DEFAULT '';
-- One inventory asset can own multiple independently keyed AAA addresses.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS parent_device text REFERENCES devices(name) DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS vdom text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS address_description text NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS auth_protocols text[];
CREATE INDEX IF NOT EXISTS devices_parent_idx ON devices(parent_device) WHERE parent_device IS NOT NULL;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS vendor         text NOT NULL DEFAULT '';
-- Keys (docs/design.md section 3.3): when each was set — NULL when it was
-- set before this was kept — and, for TACACS+, the key before the current
-- one while the device is moved over to it.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_set_at      timestamptz;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_prev        text        NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_prev_until  timestamptz;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_switched_at timestamptz;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_saved_at    timestamptz;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS radius_secret_set_at   timestamptz;
-- How the writing of a new key into the device is going (section 3.3):
-- why the last try failed, how many there were, and when.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_error        text        NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_attempts     integer     NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tacacs_key_tried_at     timestamptz;
-- How the platform logs in to the device to change its key. No secret in
-- it: the account is a management profile.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS management             jsonb       NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS acct_radius (
    ts             timestamptz NOT NULL,
    node_id        text        NOT NULL,
    nas_ip         text        NOT NULL DEFAULT '',
    nas_identifier text        NOT NULL DEFAULT '',
    username       text        NOT NULL DEFAULT '',
    session_id     text        NOT NULL DEFAULT '',
    status         text        NOT NULL,          -- start | stop | update
    framed_ip      text        NOT NULL DEFAULT '',
    session_time   bigint      NOT NULL DEFAULT 0,
    input_octets   bigint      NOT NULL DEFAULT 0,
    output_octets  bigint      NOT NULL DEFAULT 0,
    attrs          jsonb       NOT NULL DEFAULT '{}'
) PARTITION BY RANGE (ts);

CREATE TABLE IF NOT EXISTS acct_radius_2026_11 PARTITION OF acct_radius
    FOR VALUES FROM ('2026-11-01') TO ('2026-12-01');
CREATE TABLE IF NOT EXISTS acct_radius_2026_12 PARTITION OF acct_radius
    FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');
CREATE TABLE IF NOT EXISTS acct_radius_2027_01 PARTITION OF acct_radius
    FOR VALUES FROM ('2027-01-01') TO ('2027-02-01');

CREATE INDEX IF NOT EXISTS acct_radius_user_ts_idx ON acct_radius (username, ts);

INSERT INTO config_versions (version, changelog) VALUES (1, 'schema created')
    ON CONFLICT (version) DO NOTHING;

-- Platform management tables (admins beyond bootstrap, certificates,
-- organizational groups, log targets, settings sections).
CREATE TABLE IF NOT EXISTS settings (
    section    text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS certificates (
    name       text PRIMARY KEY,
    type       text NOT NULL,                 -- eap | admin | portal | node | ca
    subject    text NOT NULL DEFAULT '',
    issuer     text NOT NULL DEFAULT '',
    not_after  timestamptz,
    cert_pem   text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS device_groups (
    name        text PRIMARY KEY,
    parent      text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS endpoint_groups (
    name        text PRIMARY KEY,
    parent      text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS user_groups (
    name        text PRIMARY KEY,
    parent      text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT ''
);
-- IANA time zone shared by the group's members (inherited by members
-- without a zone of their own).
ALTER TABLE user_groups ADD COLUMN IF NOT EXISTS tz text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS log_targets (
    name      text PRIMARY KEY,
    type      text NOT NULL,                  -- syslog
    host      text NOT NULL,
    port      int  NOT NULL DEFAULT 514,
    transport text NOT NULL DEFAULT 'udp',    -- udp | tcp
    severity  text NOT NULL DEFAULT 'info',
    enabled   boolean NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS identity_sequences (
    name        text PRIMARY KEY,
    description text NOT NULL DEFAULT '',
    sources     text[] NOT NULL DEFAULT '{}'
);

ALTER TABLE certificates ADD COLUMN IF NOT EXISTS key_pem text NOT NULL DEFAULT '';

-- Command sets seeded at startup (network-operator, network-admin).
ALTER TABLE command_sets ADD COLUMN IF NOT EXISTS builtin boolean NOT NULL DEFAULT false;
ALTER TABLE command_sets ADD COLUMN IF NOT EXISTS platform text NOT NULL DEFAULT '';
ALTER TABLE tacacs_profiles ADD COLUMN IF NOT EXISTS builtin boolean NOT NULL DEFAULT false;

ALTER TABLE admin_accounts ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'local';

-- Authorization decisions (exec grant + per-command permit/deny).
CREATE TABLE IF NOT EXISTS authz_logs (
    ts        timestamptz NOT NULL,
    node_id   text        NOT NULL DEFAULT '',
    protocol  text        NOT NULL,
    username  text        NOT NULL,
    nas_ip    text        NOT NULL DEFAULT '',
    device    text        NOT NULL DEFAULT '',
    port      text        NOT NULL DEFAULT '',
    rem_addr  text        NOT NULL DEFAULT '',
    kind      text        NOT NULL,
    cmd       text        NOT NULL DEFAULT '',
    result    text        NOT NULL,
    reason    text        NOT NULL DEFAULT '',
    policy    text        NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS authz_logs_user_ts_idx ON authz_logs (username, ts);
CREATE INDEX IF NOT EXISTS authz_logs_cmd_ts_idx ON authz_logs (cmd text_pattern_ops, ts);
CREATE INDEX IF NOT EXISTS authz_logs_result_ts_idx ON authz_logs (result, ts);
-- An exec permit records what it granted (priv-lvl, shell role).
ALTER TABLE authz_logs ADD COLUMN IF NOT EXISTS detail text NOT NULL DEFAULT '';

-- ── Distributed deployment (docs/design-distributed.md) ────────────────────

-- Log tables are partitioned by month and the partitions are created by
-- hand. A DEFAULT partition on each keeps a row from being refused — and
-- so lost — for a month none was created for.
CREATE TABLE IF NOT EXISTS acct_tacacs_default PARTITION OF acct_tacacs DEFAULT;
CREATE TABLE IF NOT EXISTS acct_radius_default PARTITION OF acct_radius DEFAULT;
CREATE TABLE IF NOT EXISTS authn_logs_default  PARTITION OF authn_logs DEFAULT;

-- The site an event came from; empty on a single-node deployment.
ALTER TABLE acct_tacacs ADD COLUMN IF NOT EXISTS site text NOT NULL DEFAULT '';
ALTER TABLE authn_logs  ADD COLUMN IF NOT EXISTS site text NOT NULL DEFAULT '';
ALTER TABLE acct_radius ADD COLUMN IF NOT EXISTS site text NOT NULL DEFAULT '';
-- Which identity source let the user in (docs/design-distributed.md, 7.1).
ALTER TABLE authn_logs ADD COLUMN IF NOT EXISTS endpoint_info jsonb;
ALTER TABLE acct_radius ADD COLUMN IF NOT EXISTS endpoint_info jsonb;
ALTER TABLE endpoints ADD COLUMN IF NOT EXISTS device_type text NOT NULL DEFAULT '';
ALTER TABLE authn_logs  ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT '';
-- A login sent with the key before the device's current one, and the
-- platform address the device sent to.
ALTER TABLE authn_logs  ADD COLUMN IF NOT EXISTS key_used text NOT NULL DEFAULT '';
ALTER TABLE authn_logs  ADD COLUMN IF NOT EXISTS server   text NOT NULL DEFAULT '';
ALTER TABLE authz_logs  ADD COLUMN IF NOT EXISTS site text NOT NULL DEFAULT '';

-- A site is a location with its own authentication nodes and, later, its
-- own identity-source chain (settings).
CREATE TABLE IF NOT EXISTS sites (
    name        text PRIMARY KEY,
    description text NOT NULL DEFAULT '',
    settings    jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE sites ADD COLUMN IF NOT EXISTS previous_names text[] NOT NULL DEFAULT '{}';

-- Administrative permissions belong to this instance, not the configuration
-- replicated to network nodes. Assigned sites are explicit, even when an
-- administrator selected all current sites. Recreating a site grants nothing.
CREATE TABLE IF NOT EXISTS admin_roles (
    id text PRIMARY KEY CHECK (id ~ '^custom_[0-9a-f]{32}$'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    description text NOT NULL DEFAULT '',
    permissions text[] NOT NULL CHECK (cardinality(permissions) > 0),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
CREATE UNIQUE INDEX IF NOT EXISTS admin_role_name_ci ON admin_roles(lower(name));
CREATE TABLE IF NOT EXISTS admin_role_bindings (
    username text PRIMARY KEY REFERENCES admin_accounts(username) ON DELETE CASCADE,
    role_id text NOT NULL REFERENCES admin_roles(id) ON DELETE RESTRICT,
    global_access boolean NOT NULL DEFAULT false,
    portals text[] NOT NULL DEFAULT '{}',
    valid_until timestamptz
);
CREATE INDEX IF NOT EXISTS admin_role_bindings_role ON admin_role_bindings(role_id);
CREATE TABLE IF NOT EXISTS admin_role_sites (
    username text NOT NULL REFERENCES admin_role_bindings(username) ON DELETE CASCADE,
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    PRIMARY KEY (username,site)
);
REVOKE ALL ON admin_roles, admin_role_bindings, admin_role_sites FROM PUBLIC;

-- The management node keeps its identity when its site changes or is deleted.
CREATE TABLE IF NOT EXISTS management_node_placement (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    site text REFERENCES sites(name) ON UPDATE CASCADE ON DELETE SET NULL
);
INSERT INTO management_node_placement (singleton) VALUES (true)
ON CONFLICT (singleton) DO NOTHING;

-- Older inventory has no confirmed owning site.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS site text REFERENCES sites(name) ON UPDATE CASCADE ON DELETE RESTRICT;

CREATE TABLE IF NOT EXISTS site_accounting_targets (
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL,
    kind text NOT NULL,
    address inet NOT NULL,
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    secret text NOT NULL,
    enabled boolean NOT NULL,
    groups text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (site,id),
    UNIQUE(site,address,port),
    UNIQUE(site,name)
);

CREATE TABLE IF NOT EXISTS site_portal_apps (
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    provider text NOT NULL,
    organization text NOT NULL,
    client_id text NOT NULL,
    secret text NOT NULL,
    PRIMARY KEY (site, provider)
);
-- Existing installations only allow WeCom and Teams. Personal WeChat
-- website applications have an AppID but no enterprise identifier.
ALTER TABLE site_portal_apps DROP CONSTRAINT IF EXISTS site_portal_apps_provider_check,
    ADD CONSTRAINT site_portal_apps_provider_check CHECK (
        provider IN ('wecom','teams') OR
        (provider = 'wechat' AND organization = '' AND client_id ~ '^wx[0-9a-f]{16}$')
    );

-- A node is one authentication machine. It holds no secret here except
-- hashes: of the one-time enrollment token until it enrolls, then of its
-- node token.
CREATE TABLE IF NOT EXISTS nodes (
    id             text PRIMARY KEY,
    name           text NOT NULL DEFAULT '',
    site           text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    enroll_hash    text NOT NULL DEFAULT '',
    enroll_expires timestamptz,
    token_hash     text NOT NULL DEFAULT '',
    services       text[] NOT NULL DEFAULT '{}',
    version        text NOT NULL DEFAULT '',
    config_version bigint NOT NULL DEFAULT 0,
    last_seen      timestamptz,
    status         jsonb NOT NULL DEFAULT '{}'::jsonb,
    disabled       boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE nodes ADD COLUMN IF NOT EXISTS service_revision bigint NOT NULL DEFAULT 0;

-- Accounts the platform logs in to devices with, to change their keys
-- for them (docs/design.md section 3.3). The passwords are write-only.
CREATE TABLE IF NOT EXISTS management_profiles (
    name            text PRIMARY KEY,
    username        text NOT NULL,
    password        text NOT NULL DEFAULT '',
    enable_password text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now()
);

-- The newest event the management node has acknowledged, per node and
-- kind: a resent batch is recognised by its sequence numbers.
--
-- It belongs to its node. A node that is deleted and registered again
-- under the same id starts its numbering over, and its first events must
-- not be taken for ones already received — which silently drops them.
CREATE TABLE IF NOT EXISTS node_event_progress (
    node text   NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    kind text   NOT NULL,
    seq  bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (node, kind)
);
-- Databases made before the reference existed: drop what no node owns,
-- then tie the rest to its node.
DELETE FROM node_event_progress WHERE node NOT IN (SELECT id FROM nodes);
ALTER TABLE node_event_progress DROP CONSTRAINT IF EXISTS node_event_progress_node_fkey;
ALTER TABLE node_event_progress
    ADD CONSTRAINT node_event_progress_node_fkey
    FOREIGN KEY (node) REFERENCES nodes(id) ON DELETE CASCADE;

CREATE TABLE IF NOT EXISTS radius_site_sessions (
    id          bigserial PRIMARY KEY,
    node        text NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    nas         text NOT NULL,
    session_id  text NOT NULL,
    username    text NOT NULL,
    port        text NOT NULL DEFAULT '',
    started_at  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    active      boolean NOT NULL,
    UNIQUE (node, nas, session_id)
);
ALTER TABLE radius_site_sessions ADD COLUMN IF NOT EXISTS endpoint_info jsonb;
CREATE INDEX IF NOT EXISTS radius_site_sessions_seen_idx ON radius_site_sessions (last_seen);

-- Upgrade existing databases with still-recent accounting. An existing
-- projection wins, including a session already ended by a Disconnect-ACK.
INSERT INTO radius_site_sessions (node, nas, session_id, username, port, started_at, last_seen, active)
SELECT a.node_id, a.nas_ip, a.session_id, a.username, COALESCE(a.attrs->>'NAS-Port',''),
       a.ts - make_interval(secs => LEAST(GREATEST(a.session_time, 0), 2147483647)),
       a.ts, a.status <> 'stop'
FROM (
    SELECT DISTINCT ON (r.node_id, r.nas_ip, r.session_id) r.*
    FROM acct_radius r JOIN nodes n ON n.id = r.node_id AND n.site = r.site
    WHERE r.ts > now() - interval '25 hours' AND r.ts >= n.created_at
      AND r.site <> '' AND r.nas_ip <> '' AND r.session_id <> ''
      AND r.status IN ('start', 'update', 'stop')
    ORDER BY r.node_id, r.nas_ip, r.session_id, r.ts DESC
) a
ON CONFLICT (node, nas, session_id) DO NOTHING;

-- Associate a legacy live session only with a single, unambiguous successful login.
WITH candidates AS (
    SELECT s.id, a.endpoint_info,
           count(*) OVER (PARTITION BY s.id) AS count
    FROM radius_site_sessions s
    JOIN authn_logs a ON a.node_id=s.node AND a.nas_ip=s.nas AND a.port=s.port
        AND a.username=s.username AND a.protocol='radius' AND a.result='success'
        AND a.ts BETWEEN s.started_at - interval '2 seconds' AND s.started_at
    WHERE s.active AND s.endpoint_info IS NULL AND s.port <> '' AND s.username <> ''
      AND s.last_seen > now() - interval '25 hours'
      AND NOT EXISTS (SELECT 1 FROM radius_site_sessions other WHERE other.id<>s.id
          AND other.node=s.node AND other.nas=s.nas AND other.port=s.port AND other.username=s.username
          AND other.started_at BETWEEN s.started_at - interval '2 seconds' AND s.started_at + interval '2 seconds')
)
UPDATE radius_site_sessions s SET endpoint_info=c.endpoint_info || '{"observation":"authentication"}'::jsonb
FROM candidates c WHERE c.id=s.id AND c.count=1 AND c.endpoint_info->>'mac' IS NOT NULL;

-- One observed member and at most one short-lived admin action per node/join point.
CREATE TABLE IF NOT EXISTS ad_members (
    node text NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    member text NOT NULL,
    info jsonb NOT NULL,
    seen timestamptz NOT NULL DEFAULT now(),
    ticket text NOT NULL DEFAULT '',
    target jsonb,
    phase text NOT NULL DEFAULT '',
    result text NOT NULL DEFAULT '',
    expires_at timestamptz,
    PRIMARY KEY (node, member)
);

CREATE TABLE IF NOT EXISTS radius_disconnects (
    id           bigserial PRIMARY KEY,
    node         text NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    session      bigint NOT NULL,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','acked','failed','expired')),
    error        text NOT NULL DEFAULT '',
    expires_at   timestamptz NOT NULL DEFAULT now() + interval '60 seconds'
);
ALTER TABLE radius_disconnects ADD COLUMN IF NOT EXISTS claim_token text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX IF NOT EXISTS radius_disconnects_claim_idx ON radius_disconnects (node, claim_token) WHERE claim_token <> '';
CREATE INDEX IF NOT EXISTS radius_disconnects_node_pending_idx ON radius_disconnects (node, id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS radius_disconnects_session_idx ON radius_disconnects (session, id DESC);
CREATE INDEX IF NOT EXISTS radius_disconnects_expiry_idx ON radius_disconnects (expires_at);

-- Management-only IEEE MAC assignment registry.
CREATE TABLE IF NOT EXISTS oui_prefixes (
    prefix text PRIMARY KEY,
    organization text NOT NULL
);
CREATE TABLE IF NOT EXISTS oui_updates (
    id boolean PRIMARY KEY CHECK (id),
    automatic boolean NOT NULL DEFAULT true,
    interval_days integer NOT NULL DEFAULT 7 CHECK (interval_days IN (1,7,30)),
    next_run timestamptz NOT NULL DEFAULT now(),
    last_attempt timestamptz,
    last_success timestamptz,
    last_source text NOT NULL DEFAULT '',
    last_error text NOT NULL DEFAULT '',
    entries integer NOT NULL DEFAULT 0
);
INSERT INTO oui_updates(id) VALUES (true) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS certificate_templates (
    name text PRIMARY KEY,
    revision integer NOT NULL,
    profile jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS certificate_requests (
    id text PRIMARY KEY,
    requester text NOT NULL,
    owner_name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    template_name text NOT NULL REFERENCES certificate_templates(name),
    revision integer NOT NULL,
    issuer_digest text NOT NULL,
    draft jsonb NOT NULL,
    csr text NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','issued','rejected','withdrawn')),
    reviewer text NOT NULL DEFAULT '',
    reviewed_at timestamptz,
    reason text NOT NULL DEFAULT '',
    certificate jsonb,
    cert_pem text NOT NULL DEFAULT '',
    chain_pem text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS certificate_requests_requester ON certificate_requests(requester,created_at);
-- Short-lived proof that the managed enrollment endpoint generated this public key.
CREATE TABLE IF NOT EXISTS certificate_preparations (
    digest text PRIMARY KEY,
    requester text NOT NULL,
    owner_name text NOT NULL,
    template_name text NOT NULL REFERENCES certificate_templates(name),
    revision integer NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '1 hour'
);

-- Only nodes that have registered a local HTTPS listener can receive a publication.
CREATE TABLE IF NOT EXISTS https_services (
    name text PRIMARY KEY,
    request_id text REFERENCES certificate_requests(id),
    generation bigint NOT NULL DEFAULT 0,
    key_blob text NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS https_service_members (
    service text NOT NULL REFERENCES https_services(name),
    node text NOT NULL,
    verify_name text NOT NULL,
    seen_at timestamptz NOT NULL DEFAULT now(),
    generation bigint NOT NULL DEFAULT 0,
    observed text NOT NULL DEFAULT '',
    expires timestamptz,
    result text NOT NULL DEFAULT 'idle',
    PRIMARY KEY(service,node)
);
ALTER TABLE https_service_members ADD COLUMN IF NOT EXISTS subject text NOT NULL DEFAULT '';
ALTER TABLE https_service_members ADD COLUMN IF NOT EXISTS issuer text NOT NULL DEFAULT '';
ALTER TABLE https_service_members ADD COLUMN IF NOT EXISTS port integer NOT NULL DEFAULT 443;
ALTER TABLE certificate_preparations ADD COLUMN IF NOT EXISTS delivery text NOT NULL DEFAULT '';
ALTER TABLE certificate_preparations ADD COLUMN IF NOT EXISTS service_key text NOT NULL DEFAULT '';
ALTER TABLE certificate_requests ADD COLUMN IF NOT EXISTS service_key text NOT NULL DEFAULT '';

-- A service selects an asset and an exact version. An internal renewal appends a
-- version to the same asset. External certificates have no enrollment request.
DO $$
BEGIN
    -- The compatibility pointer can disappear with enrollment history. The
    -- service still has the certificate snapshot, key and configured version.
    IF EXISTS (SELECT FROM pg_constraint WHERE conrelid='https_services'::regclass
        AND conname='https_services_request_id_fkey' AND confdeltype<>'n') THEN
        ALTER TABLE https_services DROP CONSTRAINT https_services_request_id_fkey;
        ALTER TABLE https_services ADD CONSTRAINT https_services_request_id_fkey
            FOREIGN KEY(request_id) REFERENCES certificate_requests(id) ON DELETE SET NULL;
    END IF;
END $$;
CREATE TABLE IF NOT EXISTS https_certificate_assets (
    id text PRIMARY KEY,
    source text NOT NULL CHECK (source IN ('internal','external')),
    inventory_name text REFERENCES certificates(name) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS https_certificate_versions (
    asset_id text NOT NULL REFERENCES https_certificate_assets(id) ON DELETE CASCADE,
    version integer NOT NULL CHECK (version > 0),
    request_id text UNIQUE REFERENCES certificate_requests(id) ON DELETE SET NULL,
    leaf_pem text NOT NULL,
    chain_pem text NOT NULL,
    root_pem text NOT NULL DEFAULT '',
    issuer_digest text NOT NULL DEFAULT '',
    fingerprint text NOT NULL,
    display_name text NOT NULL,
    service_scope text NOT NULL DEFAULT '',
    protected_key text NOT NULL DEFAULT '' CHECK (protected_key='' OR protected_key LIKE 'ENC1:%'),
    PRIMARY KEY(asset_id,version)
);
ALTER TABLE https_certificate_versions ADD COLUMN IF NOT EXISTS revoked boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS https_revoked_fingerprint ON https_certificate_versions(fingerprint) WHERE revoked;
CREATE INDEX IF NOT EXISTS https_version_successor ON https_certificate_versions (('REN-' || md5(request_id))) WHERE request_id IS NOT NULL;
ALTER TABLE https_services ADD COLUMN IF NOT EXISTS certificate_id text;
ALTER TABLE https_services ADD COLUMN IF NOT EXISTS certificate_version integer;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname='https_service_certificate_version' AND conrelid='https_services'::regclass) THEN
        ALTER TABLE https_services ADD CONSTRAINT https_service_certificate_version
            FOREIGN KEY(certificate_id,certificate_version) REFERENCES https_certificate_versions(asset_id,version) MATCH FULL;
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS https_bound_certificate ON https_services(certificate_id,certificate_version) WHERE certificate_id IS NOT NULL;
ALTER TABLE https_service_members ADD COLUMN IF NOT EXISTS attempted_generation bigint NOT NULL DEFAULT 0;
ALTER TABLE https_service_members ADD COLUMN IF NOT EXISTS failure_code text NOT NULL DEFAULT '';

-- The issuing transaction and older API processes both publish the immutable
-- snapshot before any listener can select it. The enrollment ID is provenance.
CREATE OR REPLACE FUNCTION register_signed_https_version(r certificate_requests) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    asset text;
    revision integer;
    is_revoked boolean := coalesce(r.certificate->>'status'='revoked' OR
        r.certificate @> '{"revocation":{"state":"revoked","evidence":"verified"}}',false);
BEGIN
    IF r.state<>'issued' OR r.draft->>'kind' IS DISTINCT FROM 'https' THEN RETURN; END IF;
    IF EXISTS (SELECT FROM https_certificate_versions WHERE request_id=r.id) THEN
        UPDATE https_certificate_versions SET revoked=is_revoked WHERE request_id=r.id AND revoked<>is_revoked;
        RETURN;
    END IF;
    IF r.id LIKE 'REN-%' THEN
        SELECT v.asset_id,v.version+1 INTO asset,revision FROM https_certificate_versions v
          WHERE v.request_id IS NOT NULL AND 'REN-' || md5(v.request_id)=r.id;
    END IF;
    IF asset IS NOT NULL THEN
        PERFORM 1 FROM https_certificate_assets WHERE id=asset FOR UPDATE;
    ELSE
        asset := 'int-' || gen_random_uuid()::text;
        revision := 1;
        INSERT INTO https_certificate_assets(id,source) VALUES(asset,'internal');
    END IF;
    INSERT INTO https_certificate_versions(asset_id,version,request_id,leaf_pem,chain_pem,issuer_digest,
        fingerprint,display_name,service_scope,protected_key,revoked)
    VALUES(asset,revision,r.id,r.cert_pem,r.chain_pem,r.issuer_digest,coalesce(r.certificate->>'fingerprint',''),
        coalesce(r.draft->>'name',''),coalesce(r.draft->>'delivery',''),
        CASE WHEN r.service_key LIKE 'ENC1:%' AND (r.draft->>'holdKey'='true' OR coalesce(r.draft->>'delivery','')<>'')
             THEN r.service_key ELSE '' END,is_revoked);
END $$;

CREATE OR REPLACE FUNCTION sync_signed_https_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM register_signed_https_version(NEW);
    RETURN NEW;
END $$;

-- Rebuild imported historical renewal chains in predecessor order, even when
-- wall clocks on different issuers disagreed. Replays leave existing IDs intact.
DO $$
DECLARE r certificate_requests;
BEGIN
    LOCK TABLE certificate_requests IN SHARE ROW EXCLUSIVE MODE;
    CREATE OR REPLACE TRIGGER signed_https_version AFTER INSERT OR UPDATE OF state,certificate ON certificate_requests
    FOR EACH ROW WHEN (NEW.state='issued' AND NEW.draft->>'kind'='https') EXECUTE FUNCTION sync_signed_https_version();
    IF EXISTS (SELECT FROM certificate_requests q WHERE q.state='issued' AND q.draft->>'kind'='https'
               AND NOT EXISTS (SELECT FROM https_certificate_versions v WHERE v.request_id=q.id)) THEN
        FOR r IN
            WITH RECURSIVE signed AS (
                SELECT id, 'REN-' || md5(id) AS successor FROM certificate_requests WHERE state='issued' AND draft->>'kind'='https'
            ), lineage AS (
                SELECT s.id,s.successor,1 AS depth FROM signed s WHERE NOT EXISTS (SELECT FROM signed p WHERE p.successor=s.id)
                UNION ALL SELECT child.id,child.successor,p.depth+1 FROM lineage p JOIN signed child ON child.id=p.successor
            )
            SELECT q.* FROM lineage l JOIN certificate_requests q ON q.id=l.id
            WHERE NOT EXISTS (SELECT FROM https_certificate_versions v WHERE v.request_id=q.id) ORDER BY l.depth,q.id
        LOOP PERFORM register_signed_https_version(r); END LOOP;
    END IF;
END $$;

UPDATE https_certificate_versions v SET revoked=true FROM certificate_requests r
  WHERE v.request_id=r.id AND NOT v.revoked AND (r.certificate->>'status'='revoked'
    OR r.certificate @> '{"revocation":{"state":"revoked","evidence":"verified"}}');

-- Keep request-based writers from earlier releases working during a rolling update.
CREATE OR REPLACE FUNCTION sync_legacy_https_binding() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.request_id IS NOT NULL THEN
        SELECT v.asset_id,v.version INTO STRICT NEW.certificate_id,NEW.certificate_version
          FROM https_certificate_versions v WHERE v.request_id=NEW.request_id;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER legacy_https_binding BEFORE INSERT OR UPDATE OF request_id ON https_services
FOR EACH ROW WHEN (NEW.request_id IS NOT NULL) EXECUTE FUNCTION sync_legacy_https_binding();

UPDATE https_services s SET certificate_id=v.asset_id,certificate_version=v.version
  FROM https_certificate_versions v WHERE s.certificate_id IS NULL AND v.request_id=s.request_id;
UPDATE https_certificate_versions v SET protected_key=s.key_blob FROM https_services s
  WHERE s.certificate_id=v.asset_id AND s.certificate_version=v.version AND v.service_scope=s.name
    AND v.protected_key='' AND s.key_blob LIKE 'ENC1:%';

CREATE TABLE IF NOT EXISTS node_software_updates (
    node text PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    job text NOT NULL,
    digest text NOT NULL,
    state text NOT NULL CHECK (state IN ('queued','applying','installed','rolled_back','failed')),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Administrative directory references carry no credentials or authentication policy.
CREATE TABLE IF NOT EXISTS directory_users (
    source text NOT NULL REFERENCES identity_sources(name) ON DELETE CASCADE CHECK (source <> 'local'),
    principal text NOT NULL,
    username text NOT NULL,
    login_name text NOT NULL,
    PRIMARY KEY (source, principal)
);

-- Managed authenticator credentials are independent of AD password accounts.
CREATE TABLE IF NOT EXISTS mfa_accounts (
    source text NOT NULL,
    principal text NOT NULL,
    username text NOT NULL,
    local_account text REFERENCES users(username) ON DELETE CASCADE,
    directory_source text REFERENCES identity_sources(name) ON DELETE CASCADE,
    active_secret text NOT NULL DEFAULT '',
    staged_secret text NOT NULL DEFAULT '',
    phase text NOT NULL DEFAULT 'waiting' CHECK (phase IN ('waiting','active','preparing','retiring')),
    revision bigint NOT NULL DEFAULT 0,
    invite_hash bytea UNIQUE,
    session_hash bytea UNIQUE,
    pending_secret text NOT NULL DEFAULT '',
    expires_at timestamptz,
    attempts int NOT NULL DEFAULT 0,
    PRIMARY KEY(source, principal),
    CHECK ((source='local' AND local_account=principal AND local_account IS NOT NULL AND directory_source IS NULL)
       OR (source<>'local' AND directory_source=source AND directory_source IS NOT NULL AND local_account IS NULL))
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS expires_at timestamptz;
ALTER TABLE directory_users ADD COLUMN IF NOT EXISTS disabled boolean NOT NULL DEFAULT false;
ALTER TABLE directory_users ADD COLUMN IF NOT EXISTS expires_at timestamptz;

-- Also applies to installations created before manual authenticator revocation.
ALTER TABLE mfa_accounts DROP CONSTRAINT IF EXISTS mfa_accounts_phase_check,
    ADD CONSTRAINT mfa_accounts_phase_check CHECK (phase IN ('waiting','active','preparing','retiring','revoked'));

ALTER TABLE users ADD COLUMN IF NOT EXISTS email text NOT NULL DEFAULT '';
ALTER TABLE directory_users ADD COLUMN IF NOT EXISTS email text NOT NULL DEFAULT '';
ALTER TABLE directory_users ADD COLUMN IF NOT EXISTS email_manual boolean NOT NULL DEFAULT false;

ALTER TABLE mfa_accounts ADD COLUMN IF NOT EXISTS confirmed_session_hash bytea;
CREATE UNIQUE INDEX IF NOT EXISTS mfa_confirmed_session_idx ON mfa_accounts(confirmed_session_hash) WHERE confirmed_session_hash IS NOT NULL;

-- Manual configuration exports retained for download by management administrators.
CREATE TABLE IF NOT EXISTS config_backups (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL,
    created_by text NOT NULL,
    config_version bigint NOT NULL,
    document bytea NOT NULL
);

ALTER TABLE config_backups ADD COLUMN IF NOT EXISTS document_size integer;

-- Reservations are shared by the RADIUS nodes. The NAS enforces the
-- accompanying Session-Timeout even if accounting is unavailable.
CREATE TABLE IF NOT EXISTS wireless_device_leases (
    source text NOT NULL,
    account text NOT NULL,
    mac text NOT NULL,
    token uuid NOT NULL UNIQUE,
    expires timestamptz NOT NULL,
    PRIMARY KEY (source, account, mac)
);
CREATE INDEX IF NOT EXISTS wireless_device_leases_expiry ON wireless_device_leases(expires);

-- OIDC registrations are management-plane data, outside node snapshots.
CREATE TABLE IF NOT EXISTS sso_applications (
    id text PRIMARY KEY,
    registration jsonb NOT NULL CHECK (registration ? 'id' AND registration->>'id' = id),
    secret_sha256 text NOT NULL CHECK (secret_sha256 ~ '^[a-f0-9]{64}$')
);

CREATE TABLE IF NOT EXISTS sso_provider_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    issuer text NOT NULL
);

CREATE TABLE IF NOT EXISTS sso_adfs (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    config jsonb NOT NULL,
    client_secret text NOT NULL,
    revision bigint NOT NULL
);
REVOKE ALL ON public.sso_adfs FROM PUBLIC;

-- SSO runtime roles and cluster state. Each service instance authenticates as
-- a separate database login. Site-agent tokens have no privileges here.
CREATE TABLE IF NOT EXISTS sso_node_roles (
 target text PRIMARY KEY,
 site_node text REFERENCES nodes(id) ON DELETE CASCADE,
 db_role name NOT NULL UNIQUE,
 enabled boolean NOT NULL DEFAULT false,
 last_seen timestamptz,
 key_fingerprint text NOT NULL DEFAULT '',
 CHECK (site_node IS NULL OR target='site/' || site_node)
);
-- Physical identity and service intent for the host running the management API.
CREATE TABLE IF NOT EXISTS management_host (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    hostname text NOT NULL DEFAULT '',
    agent_node text UNIQUE REFERENCES nodes(id) ON DELETE RESTRICT,
    protocols text[] NOT NULL DEFAULT '{}' CHECK (protocols <@ ARRAY['tacacs','radius']::text[]),
    revision bigint NOT NULL DEFAULT 0,
    applied bigint NOT NULL DEFAULT 0,
    worker_seen timestamptz,
    apply_error text NOT NULL DEFAULT ''
);
INSERT INTO management_host(singleton) VALUES(true) ON CONFLICT DO NOTHING;
ALTER TABLE sso_node_roles ADD COLUMN IF NOT EXISTS on_management_host boolean NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION protect_local_agent_placement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF pg_trigger_depth()>1 AND OLD.site IS NOT NULL
       AND NOT EXISTS (SELECT FROM sites WHERE name=OLD.site)
       AND EXISTS (SELECT FROM sites WHERE name=NEW.site) THEN
        RETURN NEW;
    END IF;
    IF NEW.site IS DISTINCT FROM OLD.site AND (
        EXISTS(SELECT FROM management_host WHERE agent_node IS NOT NULL)
        OR EXISTS(SELECT FROM sso_node_roles WHERE on_management_host AND enabled)
    ) THEN
        RAISE EXCEPTION 'The local service agent belongs to this site'
            USING ERRCODE='23514', CONSTRAINT='local_host_placement';
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER local_agent_placement BEFORE UPDATE OF site ON management_node_placement
FOR EACH ROW EXECUTE FUNCTION protect_local_agent_placement();

-- A deployment owns exactly one global site. Seed it once and keep later placement choices.
CREATE TABLE IF NOT EXISTS deployment_global_site (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE RESTRICT
);
DO $$
DECLARE initial_site text;
BEGIN
    LOCK TABLE deployment_global_site IN SHARE ROW EXCLUSIVE MODE;
    IF NOT EXISTS (SELECT FROM deployment_global_site) THEN
        SELECT coalesce((SELECT site FROM management_node_placement WHERE singleton), 'global') INTO initial_site;
        INSERT INTO sites(name) VALUES(initial_site) ON CONFLICT DO NOTHING;
        INSERT INTO deployment_global_site(site) VALUES(initial_site);
        UPDATE management_node_placement SET site=initial_site WHERE singleton AND site IS NULL;
    END IF;
END $$;

-- Protect direct bootstrap and administrative writes with the same site rule.
CREATE OR REPLACE FUNCTION enforce_global_sso_assignment() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE owner_site text;
BEGIN
    IF NEW.enabled THEN
        IF NEW.target = 'management' OR NEW.on_management_host THEN
            SELECT site INTO owner_site FROM management_node_placement WHERE singleton FOR UPDATE;
        ELSIF NEW.site_node IS NOT NULL THEN
            SELECT site INTO owner_site FROM nodes WHERE id=NEW.site_node FOR SHARE;
        ELSIF NEW.target LIKE 'sso/%' THEN
            RETURN NEW; -- Dedicated sign-in instances belong to the global site.
        END IF;
        IF NOT EXISTS (SELECT FROM deployment_global_site WHERE site=owner_site) THEN
            RAISE EXCEPTION 'Single sign-on is available only at the global site'
                USING ERRCODE='23514', CONSTRAINT='sso_global_site_only';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER sso_global_assignment BEFORE INSERT OR UPDATE OF target,site_node,enabled ON sso_node_roles
FOR EACH ROW EXECUTE FUNCTION enforce_global_sso_assignment();

CREATE OR REPLACE FUNCTION protect_sso_node_placement() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE node_target text;
BEGIN
    IF pg_trigger_depth()>1 AND OLD.site IS NOT NULL
       AND NOT EXISTS (SELECT FROM sites WHERE name=OLD.site)
       AND EXISTS (SELECT FROM sites WHERE name=NEW.site) THEN
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME='nodes' THEN node_target:='site/' || OLD.id; ELSE node_target:='management'; END IF;
    IF NEW.site IS DISTINCT FROM OLD.site
       AND NOT EXISTS (SELECT FROM deployment_global_site WHERE site=NEW.site)
       AND EXISTS (SELECT FROM sso_node_roles WHERE target=node_target AND enabled) THEN
        RAISE EXCEPTION 'Disable single sign-on before moving this node out of the global site'
            USING ERRCODE='23514', CONSTRAINT='sso_placement_in_use';
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER management_sso_placement BEFORE UPDATE OF site ON management_node_placement
FOR EACH ROW EXECUTE FUNCTION protect_sso_node_placement();
CREATE OR REPLACE TRIGGER site_node_sso_placement BEFORE UPDATE OF site ON nodes
FOR EACH ROW EXECUTE FUNCTION protect_sso_node_placement();

-- Older deployments used NO ACTION for site key updates. Preserve their delete rules.
DO $$
DECLARE fk record;
BEGIN
    FOR fk IN SELECT conrelid::regclass AS rel, conname, pg_get_constraintdef(oid) AS definition
              FROM pg_constraint WHERE contype='f' AND confrelid='sites'::regclass AND confupdtype='a'
              AND conrelid IN ('devices'::regclass,'nodes'::regclass,'site_accounting_targets'::regclass,
                               'site_portal_apps'::regclass,'management_node_placement'::regclass,'deployment_global_site'::regclass)
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I, ADD CONSTRAINT %I %s',fk.rel,fk.conname,fk.conname,
                       replace(fk.definition,'REFERENCES sites(name)','REFERENCES sites(name) ON UPDATE CASCADE'));
    END LOOP;
END $$;

CREATE TABLE IF NOT EXISTS sso_cluster_trust (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 fingerprint text NOT NULL CHECK(fingerprint ~ '^[0-9a-f]{64}$')
);
CREATE TABLE IF NOT EXISTS sso_auth_state (
 kind text NOT NULL,key bytea NOT NULL,value jsonb NOT NULL,expires_at timestamptz NOT NULL,
 PRIMARY KEY(kind,key)
);
CREATE INDEX IF NOT EXISTS sso_auth_expiry ON sso_auth_state(kind,expires_at);
CREATE TABLE IF NOT EXISTS sso_runtime_audit (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(),
 source text NOT NULL, principal text NOT NULL, username text NOT NULL, action text NOT NULL, result text NOT NULL
);
CREATE INDEX IF NOT EXISTS sso_runtime_owner ON sso_runtime_audit(source,principal,at DESC);
CREATE OR REPLACE FUNCTION sso_runtime_allowed() RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path=pg_catalog,public AS $$
 SELECT EXISTS(SELECT 1 FROM public.sso_node_roles r JOIN public.sso_cluster_trust t ON t.fingerprint=r.key_fingerprint
 LEFT JOIN public.nodes n ON n.id=r.site_node WHERE r.db_role=session_user AND r.enabled AND (r.site_node IS NULL OR NOT n.disabled))
$$;
CREATE OR REPLACE FUNCTION sso_runtime_hello(fp text) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 UPDATE public.sso_node_roles SET last_seen=now(),key_fingerprint=fp WHERE db_role=session_user AND (last_seen IS NULL OR last_seen < now()-interval '10 seconds' OR key_fingerprint<>fp);
 RETURN public.sso_runtime_allowed();
END $$;
ALTER TABLE sso_auth_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_runtime_audit ENABLE ROW LEVEL SECURITY;
DO $$ BEGIN
 IF NOT EXISTS(SELECT FROM pg_policies WHERE schemaname='public' AND tablename='sso_auth_state' AND policyname='sso_cluster') THEN
 CREATE POLICY sso_cluster ON sso_auth_state USING ((SELECT public.sso_runtime_allowed())) WITH CHECK ((SELECT public.sso_runtime_allowed())); END IF;
 IF NOT EXISTS(SELECT FROM pg_policies WHERE schemaname='public' AND tablename='sso_runtime_audit' AND policyname='sso_cluster') THEN
 CREATE POLICY sso_cluster ON sso_runtime_audit USING ((SELECT public.sso_runtime_allowed())) WITH CHECK ((SELECT public.sso_runtime_allowed())); END IF;
END $$;
CREATE OR REPLACE FUNCTION sso_state_put(k text,h bytea,v jsonb,exp timestamptz) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF NOT public.sso_runtime_allowed() OR k NOT IN ('session','code','access','flow','saml-replay','saml-session','federation','mfa','totp') OR octet_length(h)<>32 OR exp<=now() OR exp>now()+interval '1 hour' THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(1397968690,hashtext(k));
 DELETE FROM public.sso_auth_state WHERE kind=k AND expires_at<=now();
 IF (SELECT count(*) FROM public.sso_auth_state WHERE kind=k)>=8192 THEN RETURN false; END IF;
 INSERT INTO public.sso_auth_state(kind,key,value,expires_at) VALUES(k,h,v,exp) ON CONFLICT DO NOTHING;
 RETURN FOUND;
END $$;
-- Standalone development databases retain their existing storage format. The
-- managed installer replaces these four adapters within its encryption migration.
-- Reapplying schema.sql must never replace an installed encryption adapter.
DO $$
BEGIN
 IF to_regprocedure('public.halocta_write_text(text,text)') IS NULL THEN
   CREATE FUNCTION public.halocta_write_text(scope text, value text) RETURNS text LANGUAGE sql IMMUTABLE STRICT AS 'SELECT $2';
   CREATE FUNCTION public.halocta_read_text(scope text, value text) RETURNS text LANGUAGE sql IMMUTABLE STRICT AS 'SELECT $2';
   CREATE FUNCTION public.halocta_write_backup(value bytea) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT AS 'SELECT $1';
   CREATE FUNCTION public.halocta_read_backup(value bytea) RETURNS bytea LANGUAGE sql IMMUTABLE STRICT AS 'SELECT $1';
 END IF;
END $$;

-- A registered SSO node or an explicitly granted standalone directory reader
-- can resolve only real AD sources. Neither needs access to the device keys.
CREATE OR REPLACE FUNCTION public.halocta_directory_bind(source_name text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.halocta_read_text('ldap:' || i.name, i.bind_password)
 FROM public.identity_sources i WHERE i.name=source_name AND i.type='ad'
 AND (public.sso_runtime_allowed()
      OR has_table_privilege(session_user, 'public.identity_sources','SELECT')
      OR coalesce(has_table_privilege(session_user,to_regclass('public.employee_portal_ad_directory'),'SELECT'),false))
$$;
-- Accessors for the SSO projections check the login identity before reading
-- one designated field. A node never receives the general decryption function.
CREATE OR REPLACE FUNCTION public.halocta_local_factor(account text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.halocta_read_text('local-factor:'||username,mfa_secret) FROM public.users WHERE username=account
 AND (public.sso_runtime_allowed() OR has_table_privilege(session_user,'public.users','SELECT'))
$$;
CREATE OR REPLACE FUNCTION public.halocta_managed_factor(src text,subject text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.halocta_read_text('factor:'||jsonb_build_array(source,principal)::text,active_secret)
 FROM public.mfa_accounts WHERE source=src AND principal=subject
 AND (public.sso_runtime_allowed() OR has_table_privilege(session_user,'public.mfa_accounts','SELECT')
   OR coalesce(has_table_privilege(session_user,to_regclass('public.employee_portal_ad_directory'),'SELECT'),false))
$$;
CREATE OR REPLACE FUNCTION public.halocta_federation_secret() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT public.halocta_read_text('federation',client_secret) FROM public.sso_adfs WHERE singleton
 AND (public.sso_runtime_allowed() OR has_table_privilege(session_user,'public.sso_adfs','SELECT'))
$$;
CREATE OR REPLACE VIEW sso_runtime_directory WITH (security_barrier=true) AS
SELECT jsonb_build_object(
 'users',(SELECT coalesce(jsonb_agg(jsonb_build_object('username',username,'hash',password_hash,'groups',groups,'disabled',disabled,'expires_at',expires_at,'mfa_secret',public.halocta_local_factor(username))),'[]') FROM users),
 'identity_sources',(SELECT coalesce(jsonb_agg(to_jsonb(i) || jsonb_build_object('bind_password',public.halocta_directory_bind(i.name))),'[]') FROM identity_sources i WHERE type='ad'),
 'directory_users',(SELECT coalesce(jsonb_agg(jsonb_build_object('source',source,'principal',principal,'disabled',disabled,'expires_at',expires_at)),'[]') FROM directory_users WHERE disabled OR expires_at IS NOT NULL),
 'managed_factors',(SELECT coalesce(jsonb_agg(jsonb_build_object('source',source,'principal',principal,'secret',coalesce(nullif(public.halocta_managed_factor(source,principal),''),'!unavailable'))),'[]') FROM mfa_accounts)
 ) AS config WHERE public.sso_runtime_allowed();
CREATE OR REPLACE VIEW sso_runtime_saml_metadata WITH (security_barrier=true) AS
 SELECT id,coalesce(registration->>'metadata_xml','') AS metadata_xml FROM sso_applications
 WHERE public.sso_runtime_allowed() AND registration->>'protocol'='saml';
CREATE OR REPLACE VIEW sso_runtime_apps WITH (security_barrier=true) AS SELECT id,registration,secret_sha256 FROM sso_applications WHERE public.sso_runtime_allowed() AND registration->'enabled'='true'::jsonb;
CREATE OR REPLACE VIEW sso_runtime_provider WITH (security_barrier=true) AS SELECT issuer FROM sso_provider_settings WHERE public.sso_runtime_allowed();
CREATE OR REPLACE VIEW sso_runtime_federation WITH (security_barrier=true) AS SELECT config,revision,public.halocta_federation_secret() AS client_secret FROM sso_adfs WHERE public.sso_runtime_allowed();
REVOKE ALL ON FUNCTION sso_runtime_hello(text),sso_runtime_allowed(),sso_state_put(text,bytea,jsonb,timestamptz) FROM PUBLIC;
CREATE TABLE IF NOT EXISTS sso_login_attempts (
 key bytea PRIMARY KEY, failures integer NOT NULL, window_end timestamptz NOT NULL, locked_until timestamptz
);
CREATE INDEX IF NOT EXISTS sso_attempt_expiry ON sso_login_attempts(window_end);
CREATE OR REPLACE FUNCTION sso_attempt_locked(h bytea) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $$
 SELECT NOT public.sso_runtime_allowed() OR EXISTS(SELECT FROM public.sso_login_attempts WHERE key=h AND locked_until>now())
$$;
CREATE OR REPLACE FUNCTION sso_attempt_failed(h bytea) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF NOT public.sso_runtime_allowed() OR octet_length(h)<>32 THEN RETURN; END IF;
 DELETE FROM public.sso_login_attempts WHERE window_end<=now() AND coalesce(locked_until,window_end)<=now();
 INSERT INTO public.sso_login_attempts AS a(key,failures,window_end) VALUES(h,1,now()+interval '5 minutes')
 ON CONFLICT(key) DO UPDATE SET failures=a.failures+1,locked_until=CASE WHEN a.failures+1>=5 THEN now()+interval '15 minutes' END
 WHERE a.locked_until IS NULL OR a.locked_until<=now();
END $$;
REVOKE ALL ON FUNCTION sso_attempt_locked(bytea),sso_attempt_failed(bytea) FROM PUBLIC;

-- Offline-root enrollment. Only the intermediate private key enters Halocta Auth,
-- encrypted with the management PKI passphrase until it moves to certificates.
CREATE TABLE IF NOT EXISTS intermediate_ca_requests (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 root_pem text NOT NULL,
 csr text NOT NULL,
 encrypted_key text NOT NULL,
 activated_pem text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS intermediate_ca_pending_name ON intermediate_ca_requests(name) WHERE activated_pem='';

-- Site DHCP control plane. Additive migration for previously enrolled sites/nodes.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS dhcp_revision bigint NOT NULL DEFAULT 0;
ALTER TABLE radius_site_sessions ADD COLUMN IF NOT EXISTS framed_ip inet;

CREATE TABLE IF NOT EXISTS site_dhcp_networks (
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    id text NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    settings jsonb NOT NULL,
    primary_node text REFERENCES nodes(id),
    standby_node text REFERENCES nodes(id),
    max_lease_seconds integer NOT NULL DEFAULT 0,
    PRIMARY KEY (site, id)
);
CREATE TABLE IF NOT EXISTS site_dhcp_ha_keys (
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    primary_node text NOT NULL,
    standby_node text NOT NULL,
    key_id uuid NOT NULL,
    secret text NOT NULL,
    PRIMARY KEY (site, primary_node, standby_node)
);
CREATE TABLE IF NOT EXISTS site_dhcp_retirements (
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE RESTRICT,
    network text NOT NULL,
    revision bigint NOT NULL,
    node text NOT NULL REFERENCES nodes(id) ON DELETE RESTRICT,
    subnet cidr NOT NULL,
    lease_seconds integer NOT NULL,
    acknowledged_at timestamptz,
    PRIMARY KEY(site, network, revision, node)
);
CREATE TABLE IF NOT EXISTS site_dhcp_observations (
    site text NOT NULL,
    network text NOT NULL,
    generation bigint NOT NULL,
    mac text NOT NULL,
    node text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    observation jsonb NOT NULL,
    PRIMARY KEY (site, network, mac),
    FOREIGN KEY (site, network) REFERENCES site_dhcp_networks(site, id) ON UPDATE CASCADE ON DELETE CASCADE
);
-- Preserve evidence as observed, even when a later renewal replaces the live row.
-- Keep only the metadata used by authentication history, with the scope as it was.
CREATE TABLE IF NOT EXISTS site_dhcp_samples (
    site text NOT NULL,
    network text NOT NULL,
    generation bigint NOT NULL,
    mac text NOT NULL,
    sampled_at timestamptz NOT NULL,
    observation jsonb NOT NULL,
    network_cidr cidr NOT NULL,
    nas_ips jsonb,
    PRIMARY KEY (site,mac,sampled_at,network,generation)
);
CREATE INDEX IF NOT EXISTS site_dhcp_samples_time ON site_dhcp_samples(sampled_at);
CREATE OR REPLACE FUNCTION halocta_sample_dhcp() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,public AS $$
BEGIN
    IF NEW.observation->>'confidence'='inferred' OR nullif(NEW.observation->>'hostname','') IS NOT NULL THEN
        INSERT INTO public.site_dhcp_samples(site,network,generation,mac,sampled_at,observation,network_cidr,nas_ips)
        SELECT NEW.site, NEW.network, NEW.generation, NEW.mac, NEW.last_seen, NEW.observation,
               (n.settings->>'cidr')::cidr,n.settings->'nas_ips'
          FROM public.site_dhcp_networks n
         WHERE (n.site,n.id,n.generation)=(NEW.site,NEW.network,NEW.generation)
        ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER halocta_sample_dhcp AFTER INSERT OR UPDATE OF last_seen ON site_dhcp_observations
FOR EACH ROW EXECUTE FUNCTION halocta_sample_dhcp();
INSERT INTO site_dhcp_samples(site,network,generation,mac,sampled_at,observation,network_cidr,nas_ips)
 SELECT d.site,d.network,d.generation,d.mac,d.last_seen,d.observation,(n.settings->>'cidr')::cidr,n.settings->'nas_ips'
 FROM site_dhcp_observations d JOIN site_dhcp_networks n
   ON (n.site,n.id,n.generation)=(d.site,d.network,d.generation)
 WHERE d.last_seen>now()-interval '30 days' AND (d.observation->>'confidence'='inferred' OR nullif(d.observation->>'hostname','') IS NOT NULL)
 ON CONFLICT DO NOTHING;
CREATE INDEX IF NOT EXISTS dhcp_observations_time ON site_dhcp_observations (last_seen);
CREATE INDEX IF NOT EXISTS dhcp_observations_site_time ON site_dhcp_observations (site, last_seen DESC);
CREATE INDEX IF NOT EXISTS dhcp_observations_site_mac ON site_dhcp_observations (site, mac);
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='halocta_management') THEN
   GRANT SELECT,INSERT,UPDATE,DELETE ON site_dhcp_networks,site_dhcp_ha_keys,site_dhcp_observations,site_dhcp_samples,site_dhcp_retirements TO halocta_management;
 END IF;
END $$;

-- Visitor credentials belong to a single site and never enter the user or
-- administrator directories. A stable per-issuance key survives site renames.
CREATE TABLE IF NOT EXISTS site_portal_passes (
    site text NOT NULL REFERENCES sites(name) ON UPDATE CASCADE ON DELETE CASCADE,
    username text NOT NULL CHECK (username ~ '^[a-zA-Z0-9_.@-]{1,64}$'),
    id uuid NOT NULL UNIQUE,
    password_hash text NOT NULL CHECK (password_hash <> ''),
    minutes integer NOT NULL CHECK (minutes BETWEEN 1 AND 1440),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    PRIMARY KEY (site,username)
);
REVOKE ALL ON site_portal_passes FROM PUBLIC;
DO $$
BEGIN
 IF EXISTS (SELECT FROM pg_roles WHERE rolname='halocta_management') THEN
   GRANT SELECT, INSERT, DELETE ON site_portal_passes TO halocta_management;
 END IF;
END $$;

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
