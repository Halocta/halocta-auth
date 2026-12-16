import { useEffect, useState } from "react";
import { getLang, t } from "../consoleI18n";
import { useAccess } from "../managementAccess";
import { PortalGrants } from "./PortalGrants";
import { readPortalChoices } from "./RoleManagement";
import type { PortalAPI } from "./PortalApplications";

// A delegated operator works with the filtered portal summary only. Mounting
// the configuration editor would require access to unrelated global settings.
export function ScopedPortals({api}:{api:PortalAPI}){
  const {me,allow}=useAccess();
  const en=getLang()==="en";
  const [choices,setChoices]=useState<Awaited<ReturnType<typeof readPortalChoices>>>();
  const [scope,setScope]=useState("");
  const [site,setSite]=useState("");
  const [error,setError]=useState(""),[attempt,retry]=useState(0);
  useEffect(()=>{
    let active=true;
    setError("");setChoices(undefined);
    readPortalChoices(api).then(items=>{
      if(!active)return;
      const list=items.filter(item=>me.portals?.includes(item.id));
      setChoices(list);setScope(list[0]?.id||"");
    }).catch(e=>{if(active)setError(String(e.message||e))});
    return ()=>{active=false};
  },[api,me.portals,attempt]);
  const selected=choices?.find(x=>x.id===scope);
  return <div className="role-page">
    <header><div><h1>{t("Portal management")}</h1>
      <p>{en?"Portals assigned to your role.":"仅显示授权范围内的门户。"}</p></div>
      <button className="button secondary" onClick={()=>retry(attempt+1)}>{t("Refresh")}</button></header>
    {error?<p role="alert">{error}</p>:!choices?<p role="status">{t("Loading…")}</p>:!selected?
      <p role="alert">{en?"No assigned portals are available.":"没有可用的授权门户。"}</p>:<>
      <section className="panel"><div className="role-controls"><label>{en?"Portal":"门户"}
        <select value={scope} onChange={e=>{setSite("");setScope(e.target.value)}}>
          {choices.map(c=><option value={c.id} key={c.id}>{c.name}</option>)}
        </select></label><code>/portal/{selected.path}</code></div></section>
      {allow("portal","grants")&&<PortalGrants key={scope} request={api} english={en} site={site}
        portal={selected.path} appsDirty={false} onSelect={setSite} canRevoke={allow("portal","revoke")} delegated/>}
    </>}
  </div>
}
