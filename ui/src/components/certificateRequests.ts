import { consoleFetch } from "../browserSession";
import type examples from "./certificateExamples.json";

export type InventoryCertificate = typeof examples[number] & {
  revocation?: {state:"unknown"|"revoked"|"unlisted"; evidence?:string; updatedAt?:string; source?:string; checkedAt?:string; revokedAt?:string; reason?:string};
  assetId?:string; managed?:boolean; services?:string[]; legacyName?:string; enrollment?: "managed"|"csr";
  requester?:string; owner?:string; reviewer?:string; requestId?:string; requestedAt?:string; reviewedAt?:string;
};
export type HTTPSMember = {subject:string;issuer:string;port:number;pending:boolean;expectedSubject:string;expires?:string;service:string;node:string;verifyName:string;seen:string;generation:number;desired:number;observed:string;expected:string;result:string;failureCode?:string;attemptedGeneration?:number};
export type RequestDraft = Pick<InventoryCertificate,"name"|"kind"|"binding"|"san"|"issuer"|"template"|"key"|"signature"|"eku"|"enrollment"> & {
  owner:string; days:number; note:string; subjectDN?:string; delivery?:string; holdKey?:boolean; originService?:string;
};
export type CertificateRequest = {
  id:string; requester:string; at:string; draft:RequestDraft;
  state:"pending"|"issued"|"rejected"|"withdrawn"; reviewer?:string; reviewedAt?:string; reason?:string;
  certificate?:InventoryCertificate;
};
export type RequestPerson = {account:string;label:string;email?:string;upn?:string};
async function response(path:string,body?:unknown,options?:{method:string;headers:Record<string,string>}) {
  const res=await consoleFetch("/v1/"+path,{
    method:options?.method??(body===undefined?"GET":"POST"),cache:"no-store",
    headers:{"Content-Type":"application/json",...options?.headers},
    body:body===undefined?undefined:JSON.stringify(body)
  });
  if(!res.ok){const data=await res.json().catch(()=>({}));throw Object.assign(new Error(data.error||res.statusText),{status:res.status});}
  return res;
}
export async function certificateAPI<T>(path:string,body?:unknown):Promise<T>{
  return (await response(path,body)).json();
}
export function readRequests(){return certificateAPI<CertificateRequest[]>("certificate-requests");}
export function saveFile(content:Blob,filename:string){
  const url=URL.createObjectURL(content),link=document.createElement("a");
  link.href=url;link.download=filename;document.body.appendChild(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}
export async function deleteCertificate(name:string,fingerprint:string) {
  await response("certificates/"+encodeURIComponent(name),undefined,{method:"DELETE",headers:{"If-Match":'"'+fingerprint+'"'}});
}

export async function downloadOfflineCATool(platform: "windows" | "bash" = "bash") {
  if (platform === "windows") {
    const res = await response("certificate-authorities/offline-tool?platform=windows");
    saveFile(await res.blob(), "halocta-offline-ca.exe");
    return;
  }
  const {script} = await certificateAPI<{script: string}>("certificate-authorities/offline-tool");
  saveFile(new Blob([script], {type: "text/x-shellscript"}), "offline-ca.sh");
}

export async function downloadCertificate(id:string,chain=false,legacy=false){
  const path=(legacy?"certificates/":"certificate-requests/")+encodeURIComponent(id)+"/download"+(chain?"?chain=1":"");
  const res=await response(path);
  saveFile(await res.blob(),id.replace(/[^\p{L}\p{N}. _-]/gu,"_")+(chain?"-chain.pem":".crt"));
}
