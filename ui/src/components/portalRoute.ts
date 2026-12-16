import type { PortalSection } from "./PortalCatalog";

export type PortalArea = "flows" | "domains" | "access" | "bundle" | "devices";
export type PortalRoute = {
  area: PortalArea;
  site: string;
  profile: string | null;
  create: boolean;
  copy: string | null;
  section: PortalSection;
  state: string | null;
};

// Old page and preview bookmarks now open within a specific portal.
export function readPortalRoute(hash = window.location.hash): PortalRoute {
  const [path, raw] = hash.split("?");
  const params = new URLSearchParams(raw);
  const tab = params.get("tab");
  const legacyApps = path === "#/apps" || tab === "apps";
  if (legacyApps) {
    return {area: "flows", site: params.get("site") || "", profile: "default",
      create: false, copy: null, section: "apps", state: null};
  }
  const area = path === "#/general-settings" && params.get("view") === "guest-ingress" ? "domains"
    : path === "#/devices" || tab === "devices" ? "devices"
    : tab === "access" || tab === "bundle" ? tab : "flows";
  const state = params.get("state");
  const section = params.get("section");
  const preview = state !== null || params.has("mode") || section === "preview";
  return {
    area,
    site: params.get("site") || "",
    profile: params.get("profile") ?? (tab === "page" || preview || section === "apps" ? "default" : null),
    create: params.has("create") || params.has("copy"),
    copy: params.get("copy"),
    section: preview ? "preview" : tab === "page" ? "appearance"
      : section === "flows" || section === "general" || section === "security" || section === "appearance" || section === "apps" || section === "grants" ? section
      : params.has("create") || params.has("copy") ? "general" : "flows",
    state,
  };
}

export function portalEditorHash(
  profile: string | null, section: PortalSection, scene: string, site: string, copy?: string | null,
) {
  const params = new URLSearchParams(profile !== null ? {profile: profile || "default"} : copy ? {copy} : {create: "1"});
  if (section !== "flows" || profile === null) params.set("section", section);
  if (section === "preview") params.set("state", scene);
  if (site) params.set("site", site);
  return "#/portal?" + params;
}
