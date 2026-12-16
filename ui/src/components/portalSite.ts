import type { PortalAPI } from "./PortalApplications";

type Site = { name: string; global?: boolean };

// Keep the account directory, credential checks, application editor and
// deployment defaults on the same site. Explicit targets never fall back.
export function defaultPortalSite(sites: Site[], management?: string) {
  if (management && sites.some(s => s.name === management)) return management;
  return sites.find(s => s.global)?.name || sites.map(s => s.name).filter(Boolean).sort()[0] || "";
}

export async function readPortalSites(request: PortalAPI, delegated=false) {
  const [catalog, inventory] = await Promise.all([
    request.get<{sites: Site[]}>("/v1/sites"),
    delegated ? undefined : request.get<{management?: {site?: string}}>("/v1/nodes").catch(() => undefined),
  ]);
  const sites = catalog.sites ?? [];
  return {
    names: sites.map(s => s.name),
    preferred: defaultPortalSite(sites, inventory?.management?.site),
  };
}
