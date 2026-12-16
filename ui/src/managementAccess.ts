import { createContext, useContext } from "react";
import { childRoutes, workspaces } from "./navigation";

export type Administrator = {
  username?:string; role:string; role_name?:string; permissions?:string[];
  sites?:string[]; portals?:string[]; global_access?:boolean; valid_until?:string;
};

export const builtins = ["super_admin","admin","policy_admin","operator","auditor"];
export function permissionPage(page:string) {
  return page==="logs" || page==="tacacs-logs" ? "authentication-log" : page;
}

// The server supplies effective permissions after scope checks. Older servers
// return a role alone. Only known built-ins may use the legacy menu in that case.
export function managementAccess(me:Administrator) {
  const custom=!builtins.includes(me.role);
  const full=me.role==="admin" || me.role==="super_admin";
  const permissions = new Set(me.permissions || []);
  const allow = (page:string, action="view") => full ||
    (!custom && me.permissions===undefined && action==="view") ||
    permissions.has(permissionPage(page)+"."+action);
  const canOpen=(page:string)=>page==="directory" || allow(page);
  const guestSessions=full || (custom && allow("active-sessions") && allow("portal","grants"));
  const allowed=(label:string)=>allow(childRoutes[label]);
  const menu=workspaces.map(group=>({
    ...group, pages:group.pages.filter(allowed),
    sections:group.sections?.map(section=>({...section,pages:section.pages.filter(allowed)})).filter(section=>section.pages.length),
  })).filter(group=>group.pages.length);
  const home=menu.length ? childRoutes[menu[0].pages[0]] : "directory";
  return {custom,full,allow,canOpen,guestSessions,menu,home,me};
}

export const AccessContext=createContext(managementAccess({role:""}));
export function useAccess(){ return useContext(AccessContext) }
