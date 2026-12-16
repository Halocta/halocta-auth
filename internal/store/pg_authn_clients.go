package store

const radiusIPv4Pattern = `'^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$'`
const invalidRadiusFirstOctet = `'^(0|127|22[4-9]|23[0-9]|24[0-9]|25[0-5])[.]'`

// Keep the original event identity. Access-Accept often precedes address
// assignment. Only associate accounting for the same successful login, on
// the same NAS, node, site and station. A subsequent login ends its window.
const authAccountingClient = ` LEFT JOIN LATERAL (
 SELECT min(r.framed_ip) AS ip
 FROM acct_radius r
 CROSS JOIN LATERAL (SELECT CASE WHEN r.status='start' THEN r.ts
    ELSE r.ts - LEAST(GREATEST(r.session_time,0),90000)*interval '1 second' END AS began) episode
 WHERE a.protocol='radius' AND a.result='success' AND a.username<>'' AND a.nas_ip<>''
   AND nullif(a.endpoint->>'mac','') IS NOT NULL
   AND r.username=a.username AND r.site=a.site AND r.node_id=a.node_id AND r.nas_ip=a.nas_ip
   AND r.session_id<>'' AND r.endpoint_info->>'mac'=a.endpoint->>'mac'
   AND (nullif(a.endpoint->>'ssid','') IS NULL OR nullif(r.endpoint_info->>'ssid','') IS NULL
        OR r.endpoint_info->>'ssid'=a.endpoint->>'ssid')
   AND r.ts >= a.ts AND r.ts <= a.ts + interval '25 hours'
   AND (r.status='start' OR (r.status IN ('update','stop') AND r.session_time BETWEEN 1 AND 90000))
   AND episode.began BETWEEN a.ts AND a.ts + interval '30 seconds'
   AND NOT EXISTS (SELECT FROM authn_logs later WHERE later.protocol='radius' AND later.result='success'
       AND later.username=a.username AND later.site=a.site AND later.node_id=a.node_id AND later.nas_ip=a.nas_ip
       AND later.endpoint_info->>'mac'=a.endpoint->>'mac' AND later.ts>a.ts AND later.ts<=episode.began)
   AND r.framed_ip<>r.nas_ip AND r.framed_ip ~ ` + radiusIPv4Pattern + `
   AND r.framed_ip !~ ` + invalidRadiusFirstOctet + `
 HAVING count(DISTINCT r.framed_ip)=1
) accounting ON true `

// The fingerprint sample can outlive the packet that refreshed this row.
// Use the row's observation time for hostname and the sample time for fingerprint.
const liveDHCPEvidence = `site_dhcp_observations d JOIN site_dhcp_networks net
 ON (net.site,net.id,net.generation)=(d.site,d.network,d.generation)`

// Choose the first sample after authentication, or the most recent earlier
// sample. A later renewal cannot replace the hostname of an earlier login.
// The outer join still rejects ambiguous scopes and unrelated NAS addresses.
const sampledDHCPEvidence = `(
 SELECT DISTINCT ON (s.network,s.generation)
   s.site,s.mac,s.network,s.generation,s.last_seen,s.first_seen,s.network_cidr,s.nas_ips,
   -- A hostname-only packet can precede the fingerprint. Take a matching
   -- fingerprint only within the same hostname, scope and time window.
   first_value(s.observation) OVER (
      PARTITION BY s.network,s.generation,s.network_cidr,s.nas_ips,s.observation->>'hostname'
      ORDER BY (s.observation->>'confidence'='inferred' AND
        (s.observation->>'fingerprint_at')::timestamptz BETWEEN a.ts-interval '1 hour' AND a.ts+interval '2 minutes')
        DESC NULLS LAST,s.fallback,(s.last_seen>=a.ts) DESC,abs(extract(epoch FROM s.last_seen-a.ts))
   ) AS observation
 FROM (
   SELECT site,mac,network,generation,observation,sampled_at AS last_seen,sampled_at AS first_seen,
          network_cidr,nas_ips,false AS fallback
   FROM site_dhcp_samples
   WHERE site=a.site AND mac=a.endpoint->>'mac' AND a.client_ip IS NOT NULL
     AND sampled_at BETWEEN a.ts-interval '1 hour' AND a.ts+interval '2 minutes'
   UNION ALL
   -- A pre-migration row can still carry an older fingerprint, even if
   -- the original hostname has been overwritten by a newer observation.
   SELECT d.site,d.mac,d.network,d.generation,d.observation,d.last_seen,d.first_seen,
          (net.settings->>'cidr')::cidr,net.settings->'nas_ips',true
   FROM ` + liveDHCPEvidence + `
   WHERE d.site=a.site AND d.mac=a.endpoint->>'mac' AND a.client_ip IS NOT NULL
     AND d.first_seen <= a.ts+interval '2 minutes' AND d.last_seen >= a.ts-interval '1 hour'
 ) s
 ORDER BY s.network,s.generation,s.fallback,(s.last_seen>=a.ts) DESC,abs(extract(epoch FROM s.last_seen-a.ts))
 ) d CROSS JOIN LATERAL (SELECT jsonb_build_object('cidr',d.network_cidr::text,'nas_ips',d.nas_ips) AS settings) net`

const authHistoricalDHCP = ` LEFT JOIN LATERAL (
 SELECT (jsonb_agg(jsonb_strip_nulls(jsonb_build_object('network',d.network,'generation',d.generation,
    'hostname',evidence.hostname,'platform',evidence.fingerprint->'platform','confidence',evidence.fingerprint->'confidence',
    'evidence',evidence.fingerprint->'evidence','device_type',evidence.fingerprint->'device_type','os_family',evidence.fingerprint->'os_family',
    'parameter_list',evidence.fingerprint->'parameter_list','vendor_class',evidence.fingerprint->'vendor_class',
    'fingerprint_at',evidence.fingerprint->'fingerprint_at')))->0) AS profile
 FROM ` + sampledDHCPEvidence + `
 CROSS JOIN LATERAL (SELECT
   CASE WHEN d.last_seen BETWEEN a.ts - interval '1 hour' AND a.ts + interval '2 minutes'
     THEN nullif(btrim(d.observation->>'hostname'),'') END AS hostname,
   CASE WHEN d.observation->>'confidence'='inferred'
     AND (d.observation->>'fingerprint_at')::timestamptz BETWEEN a.ts - interval '1 hour' AND a.ts + interval '2 minutes'
     THEN d.observation END AS fingerprint
 ) evidence
 WHERE a.protocol='radius' AND a.client_ip IS NOT NULL AND d.site=a.site AND d.mac=a.endpoint->>'mac'
   AND (evidence.hostname IS NOT NULL OR evidence.fingerprint IS NOT NULL)
   AND d.first_seen <= a.ts + interval '2 minutes' AND d.last_seen >= a.ts - interval '1 hour'
   AND (COALESCE(jsonb_array_length(NULLIF(net.settings->'nas_ips','null'::jsonb)),0)=0 OR net.settings->'nas_ips' ? a.nas_ip)
   AND CASE WHEN a.client_ip ~ ` + radiusIPv4Pattern + `
    THEN a.client_ip::inet <<= (net.settings->>'cidr')::cidr ELSE false END
 HAVING count(*)=1
) dhcp ON true `
