// Queries stay scoped to their originating instance. NAS addresses and policy
// names can legitimately be identical on two management platforms.
import type { DeviceAddress } from "./deviceAddresses";
export type LogDevice = DeviceAddress;
export type LogInstance = {
  id: string;
  name: string;
  devices: LogDevice[];
  policies: string[];
};
type Reader = { get(path: string): Promise<any> };
export async function authenticationInstances(api: Reader,includeConfig=true) {
  const { sources } = await api.get("/v1/access/sources");
  return Promise.all(
    (sources as { id: string; name: string }[]).map(
      async (source): Promise<LogInstance> => {
        if(!includeConfig)return {...source,devices:[],policies:[]};
        const config = await api
          .get("/v1/access/" + source.id + "/configuration")
          .catch(() => null);
        return {
          ...source,
          devices: config?.devices || [],
          policies: (config?.policies || []).map(
            (p: { name: string }) => p.name,
          ),
        };
      },
    ),
  );
}

export async function authenticationLogs(
  api: Reader,
  sources: LogInstance[],
  filters: URLSearchParams,
  search: string,
  resource: "authlog" | "authzlog" | "acct" = "authlog",
):Promise<{events:Record<string,unknown>[];failed:string[];available:boolean}> {
  if(resource==="authlog" && filters.get("protocol")==="all"){
    const protocols=(filters.has("nas_ip") || filters.has("access_type"))?["radius","tacacs"]:["radius","tacacs","sso"];
    const batches=await Promise.all(protocols.map(protocol=>{
      const params=new URLSearchParams(filters);
      params.set("protocol",protocol);
      return authenticationLogs(api,sources,params,search,resource);
    }));
    const events=batches.flatMap(batch=>batch.events).sort((a,b)=>Date.parse(String(b.time))-Date.parse(String(a.time)));
    return {events:events.slice(0,Number(filters.get("limit")||200)),failed:[...new Set(batches.flatMap(batch=>batch.failed))],available:batches.some(batch=>batch.available)};
  }
  const reads = sources.flatMap(source => {
      const query = new URLSearchParams(filters);
      const term = search.toLowerCase();
      const registered = !filters.has("nas_ip") && term && filters.get("protocol")!=="sso" ? source.devices.filter(d =>
        [d.name, d.parent_device, d.ip.replace(/\/(32|128)$/, "")].some(value => value?.toLowerCase() === term)) : [];
      const endpoints = registered.length ? registered : [undefined];
      return endpoints.map(device => {
        const params = new URLSearchParams(query);
        const ip = device?.ip.replace(/\/(32|128)$/, "");
        if (ip && !ip.includes("/")) params.set("nas_ip", ip);
        else if (term) params.set("q", device?.name || search);
        return {source:source.id, path:"/v1/access/" + source.id + "/" + resource + "?" + params};
      });
  });
  const results = await Promise.allSettled(reads.map(async ({source,path}) => {
    const data = await api.get(path);
    return (data.events || []).map((event: Record<string, unknown>) => ({...event, instance:source}));
  }));
  const events: Record<string, unknown>[] = [];
  const failed = new Set<string>();
  results.forEach((result, index) => {
    if (result.status === "fulfilled") events.push(...result.value);
    else failed.add(reads[index].source);
  });
  events.sort(
    (a, b) => Date.parse(String(b.time)) - Date.parse(String(a.time)),
  );
  return {
    events: events.slice(0, Number(filters.get("limit") || 200)),
    failed: [...failed],
    available: results.some(result => result.status === "fulfilled"),
  };
}
