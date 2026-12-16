import type {InventoryCertificate as Certificate} from "./certificateRequests";

export const oneDay=86_400_000;

export function validity(c:Certificate,now=Date.now()):"active"|"soon"|"expired"|"unknown"|"future" {
  const start=Date.parse(c.start), end=Date.parse(c.end);
  if(!Number.isFinite(start)||!Number.isFinite(end)||end<start) return "unknown";
  if(now<start) return "future";
  if(now>=end) return "expired";
  return end-now<=30*oneDay ? "soon" : "active";
}
export function revocation(c:Certificate):"unknown"|"revoked"|"unlisted" {
  const r=c.revocation;
  if(r?.evidence!=="verified" || !r.source || !Number.isFinite(Date.parse(r.checkedAt || ""))) return "unknown";
  return r.state==="revoked" || r.state==="unlisted" ? r.state : "unknown";
}
export function priority(c:Certificate,now=Date.now()) {
  if(revocation(c)==="revoked") return 0;
  return {expired:1,soon:2,future:3,unknown:4,active:5}[validity(c,now)];
}
