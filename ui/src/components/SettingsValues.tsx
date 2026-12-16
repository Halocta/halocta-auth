import {useState} from "react";
import type {useFieldValidation} from "./FormValidation";

export function SettingsValues({json,change,english,validation}: {json:string; change:(next:string)=>void; english:boolean; validation:ReturnType<typeof useFieldValidation>}) {
  const tr=(zh:string,en:string)=>english?en:zh;
  const [advanced,setAdvanced]=useState(false);
  const [newKey,setNewKey]=useState("");
  let values:Record<string,unknown>|null=null;
  try {
    const parsed=JSON.parse(json);
    if(parsed && !Array.isArray(parsed) && typeof parsed==="object")values=parsed;
  } catch { /* The JSON editor keeps unfinished input until it is valid. */ }
  function update(key:string,value:unknown) {
    if (values) change(JSON.stringify({...values,[key]:value},null,2));
  }
  const entries=Object.entries(values??{});
  const key=newKey.trim();
  const exists=!!values && Object.prototype.hasOwnProperty.call(values,key);
  return <div className="editor-section business-settings-values">
    <nav className="business-segment" aria-label={tr("配置编辑方式","Configuration editor")}>
      <button type="button" aria-pressed={!advanced} disabled={!values} onClick={()=>setAdvanced(false)}>{tr("配置项","Fields")}</button>
      <button type="button" aria-pressed={advanced} onClick={()=>setAdvanced(true)}>JSON</button>
    </nav>
    {advanced?<label><span>JSON</span><textarea {...validation.field("settings-json")} rows={12} value={json} spellCheck={false} onChange={e=>change(e.target.value)} aria-invalid={!values}/>{validation.error("settings-json")}</label>:<>
      {entries.map(([name,val])=><label key={name}><span>{name}</span>
        {typeof val==="boolean"?<select value={String(val)} onChange={e=>update(name,e.target.value==="true")}><option value="true">{tr("是","True")}</option><option value="false">{tr("否","False")}</option></select>
          :typeof val==="string"?<input value={val} onChange={e=>update(name,e.target.value)}/>
          :typeof val==="number"?<input type="number" step="any" defaultValue={val} required onChange={e=>{if(Number.isFinite(e.target.valueAsNumber))update(name,e.target.valueAsNumber);}}/>
          :<><code>{JSON.stringify(val)}</code><button type="button" className="link-button" onClick={()=>setAdvanced(true)}>{tr("在 JSON 中编辑","Edit in JSON")}</button></>}
      </label>)}
      <div className="business-add-field"><label><span>{tr("新配置项名称","New field name")}</span><input value={newKey} onChange={e=>setNewKey(e.target.value)}/></label>
        <button type="button" className="button secondary" disabled={!key || exists} onClick={()=>{update(key,"");setNewKey("");}}>{tr("添加配置项","Add field")}</button></div>
      {exists&&<small>{tr("名称已存在。","This field already exists.")}</small>}
    </>}
  </div>;
}
