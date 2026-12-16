-- The portal supplies the source and canonical account from its verified session.
CREATE OR REPLACE FUNCTION public.employee_portal_network_events(directory text, account text, first_seen timestamptz)
RETURNS TABLE(at timestamptz, label text, outcome text, site text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT l.ts,
 CASE WHEN l.protocol='tacacs' THEN '设备管理登录'
      WHEN coalesce(l.endpoint_info->>'ssid','') != '' OR lower(l.endpoint_info->>'port_type') IN ('wireless-802.11','19') THEN '无线接入'
      WHEN lower(l.endpoint_info->>'port_type') IN ('ethernet','15') THEN '有线接入'
      WHEN lower(l.endpoint_info->>'port_type') IN ('virtual','5') AND l.reason ~* '(^|[^[:alnum:]])(ssl[ _-]*)?vpn([^[:alnum:]]|$)' THEN 'VPN 接入'
      ELSE 'RADIUS 认证' END,
 CASE WHEN l.result='success' THEN 'success' ELSE 'denied' END, l.site
 FROM public.authn_logs l
 WHERE l.ts >= greatest(now()-interval '30 days',first_seen)
 AND directory <> 'local' AND directory <> '' AND l.source=directory AND lower(l.username)=lower(account)
 AND (l.protocol='radius' OR (l.protocol='tacacs' AND l.method IN ('ascii','pap')))
 ORDER BY l.ts DESC LIMIT 30
$$;
REVOKE ALL ON FUNCTION public.employee_portal_network_events(text,text,timestamptz) FROM PUBLIC;
