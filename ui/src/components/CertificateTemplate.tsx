import { useEffect, useRef, useState, type FormEvent } from "react";
import { CloseOutlined, SafetyCertificateOutlined } from "@ant-design/icons";
import { byteLength, integerInRange } from "../validation";
import { useFieldValidation } from "./FormValidation";

type Translate = (zh: string, en: string) => string;
export type IssuerChoice = { name: string; key: string };
export type CertificateProfile = {
  revision?: number; name: string; purpose: string; issuer: string; key: string; identity: string; days: number; renew: number;
  organization?:string; orgUnit?:string; scenario?: string; allowedKeys?: string[]; signature?: string;
  functions?: CertificateFunction[]; dnsNames?: string[]; ipAddresses?: string[]; autoRenew?: boolean; enrollment?: Enrollment;
};

export const certificateFunctions = {
  serverAuth: ["TLS 服务端认证", "TLS server authentication"],
  clientAuth: ["TLS 客户端认证", "TLS client authentication"],
  codeSigning: ["代码签名", "Code signing"],
  emailProtection: ["安全电子邮件（S/MIME）", "Secure email (S/MIME)"],
} as const;
type CertificateFunction = keyof typeof certificateFunctions;
type Enrollment = "csr" | "managed" | "choice";
const functionIds = Object.keys(certificateFunctions) as CertificateFunction[];
function defaultFunction(purpose: string): CertificateFunction {
  if (purpose === "server") return "serverAuth";
  if (purpose === "publisher") return "codeSigning";
  if (purpose === "mail") return "emailProtection";
  return "clientAuth";
}
export function selectedFunctions(profile: CertificateProfile): CertificateFunction[] {
  return profile.functions ?? [defaultFunction(profile.purpose)];
}
export function functionLabel(id: CertificateFunction, t: Translate) {
  return t(certificateFunctions[id][0], certificateFunctions[id][1]);
}
export { isIPAddress as validServiceIP } from "../validation";
export function validDomain(name: string) {
  const labels = name.split(".");
  return name.length <= 253 && labels.length > 1 && !/^\d+\.\d+\.\d+\.\d+$/.test(name)
    && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}
function enrollmentLabel(mode: Enrollment, t: Translate) {
  if (mode==="choice") return t("申请时选择","Choose when requesting");
  return mode === "csr" ? t("申请方生成密钥并提交 CSR","Requester generates key and submits CSR") : t("平台代生成密钥并申请签发","Platform generates key and requests issuance");
}

const groups = [
  { id: "signing", zh: "签名与邮件", en: "Signing and email" },
  { id: "web", zh: "Web 与应用", en: "Web and applications" },
  { id: "access", zh: "网络接入", en: "Network access" },
  { id: "mtls", zh: "服务间双向 TLS", en: "Service-to-service mutual TLS" },
];
const scenarios = [
  { id: "https", group: "web", purpose: "server", zh: "Web / HTTPS 服务器", en: "Web / HTTPS server", maps: ["web-dns","web-dns-ip"] },
  { id: "web-client", group: "web", purpose: "user", zh: "Web 用户客户端证书认证", en: "Web user client certificate authentication", maps: ["user-upn","user-email","user-id"] },
  { id: "radius", group: "access", purpose: "server", zh: "RADIUS 服务身份", en: "RADIUS server identity", maps: ["node-dns","node-fqdn"] },
  { id: "vpn-server", group: "access", purpose: "server", zh: "SSL VPN 网关", en: "SSL VPN gateway", maps: ["gateway-dns","gateway-dns-ip"] },
  { id: "wifi-user", group: "access", purpose: "user", zh: "员工 Wi-Fi 接入", en: "Employee Wi-Fi access", maps: ["user-upn","user-email","user-id"] },
  { id: "vpn-user", group: "access", purpose: "user", zh: "员工 VPN 接入", en: "Employee VPN access", maps: ["user-upn","user-email","user-id"] },
  { id: "wired-device", group: "access", purpose: "device", zh: "公司设备有线接入", en: "Corporate wired access", maps: ["asset-uri","asset-dns"] },
  { id: "wifi-device", group: "access", purpose: "device", zh: "公司设备无线接入", en: "Corporate wireless access", maps: ["asset-uri","asset-dns"] },
  { id: "api-server", group: "mtls", purpose: "server", zh: "API / mTLS 服务端认证", en: "API / mTLS server authentication", maps: ["service-dns","service-dns-uri"] },
  { id: "publisher", group:"signing", purpose:"publisher", zh:"软件发布签名", en:"Software publisher signing", maps:["publisher-id"] },
  { id: "smime", group:"signing", purpose:"mail", zh:"企业安全邮件", en:"Enterprise secure email", maps:["user-email"] },
  { id: "api-client", group: "mtls", purpose: "workload", zh: "API / mTLS 客户端认证", en: "API / mTLS client authentication", maps: ["workload-uri","workload-dns"] },
];
function recommendedMapping(scenario: typeof scenarios[number]) {
  return scenario.maps.find(id=>id==="web-dns-ip"||id==="gateway-dns-ip") ?? scenario.maps[0];
}
export function templateScenarioGroup(p: CertificateProfile) {
  return (scenarios.find(s=>s.id===p.scenario) ?? scenarios.find(s=>s.purpose===p.purpose && s.maps.includes(p.identity)))?.group;
}
export function templateScenarioNames(t:Translate) {
  return Object.fromEntries(scenarios.map(s=>[s.id,t(s.zh,s.en)]));
}
const identities = [
  { id:"publisher-id", zh:"发布者登记名称 → 主体名称", en:"Registered publisher → Subject name" },
  { id: "web-dns", zh: "网站域名与 IP → DNS + IP SAN", en: "Website names and IP addresses → DNS + IP SAN" },
  { id: "web-dns-ip", zh: "网站域名与 IP → DNS + IP SAN", en: "Website names and IP addresses → DNS + IP SAN" },
  { id: "node-dns", zh: "认证服务域名 → DNS SAN", en: "Authentication service domain → DNS SAN" },
  { id: "node-fqdn", zh: "节点完整域名 → DNS SAN", en: "Node FQDN → DNS SAN" },
  { id: "gateway-dns", zh: "网关域名与 IP → DNS + IP SAN", en: "Gateway names and IP addresses → DNS + IP SAN" },
  { id: "gateway-dns-ip", zh: "网关域名与 IP → DNS + IP SAN", en: "Gateway names and IP addresses → DNS + IP SAN" },
  { id: "user-id", zh: "内部用户名 → URI SAN", en: "Internal username → URI SAN" },
  { id: "user-upn", zh: "目录用户主体名 → UPN SAN", en: "Directory principal name → UPN SAN" },
  { id: "user-email", zh: "目录电子邮箱 → Email SAN", en: "Directory email → Email SAN" },
  { id: "asset-uri", zh: "资产唯一标识 → URI SAN", en: "Asset identifier → URI SAN" },
  { id: "asset-dns", zh: "资产完整域名 → DNS SAN", en: "Asset FQDN → DNS SAN" },
  { id: "service-dns", zh: "服务登记域名 → DNS SAN", en: "Registered service domain → DNS SAN" },
  { id: "service-dns-uri", zh: "服务域名与服务标识 → DNS + URI SAN", en: "Service domain and identifier → DNS + URI SAN" },
  { id: "workload-uri", zh: "调用方服务标识 → URI SAN", en: "Calling service identifier → URI SAN" },
  { id: "workload-dns", zh: "调用方登记域名 → DNS SAN", en: "Calling service domain → DNS SAN" },
];
const publicKeys = ["RSA 2048", "RSA 3072", "RSA 4096", "ECDSA P-256", "ECDSA P-384"];
const validityDays = [30, 60, 90, 180, 365];
const renewalDays = [7, 14, 30, 60, 90];


function signatureOptions(issuer?: IssuerChoice) {
  if (issuer?.key.startsWith("RSA ")) return ["RSA / SHA-256", "RSA / SHA-384", "RSA-PSS / SHA-256", "RSA-PSS / SHA-384"];
  if (issuer?.key === "ECDSA P-256") return ["ECDSA / SHA-256"];
  if (issuer?.key === "ECDSA P-384") return ["ECDSA / SHA-384"];
  return [];
}

export function ProfileSummary({profile, t}:{profile:CertificateProfile;t:Translate}) {
  const scenario = scenarios.find(s => s.id === profile.scenario);
  const identity = identities.find(i => i.id === profile.identity);
  const items = [
    [t("模板名称","Template name"),profile.name],
    ...(scenario ? [[t("应用场景","Scenario"),t(scenario.zh,scenario.en)]] : []),
    [t("签发机构","Issuing authority"),profile.issuer || "—"],
    [t("扩展密钥用途","Extended key usage"),selectedFunctions(profile).join(" · ") || "—"],
    ...(profile.organization?[[t("组织 O","Organization O"),profile.organization]]:[]),
    ...(profile.orgUnit?[[t("部门 OU","Organizational unit OU"),profile.orgUnit]]:[]),
    [t("身份映射","Identity mapping"),identity ? t(identity.zh,identity.en) : profile.identity],
    ...(profile.enrollment ? [[t("密钥与申请方式","Key generation and enrollment"),enrollmentLabel(profile.enrollment,t)]] : []),
    [t("允许的公钥算法","Allowed public keys"),(profile.allowedKeys || [profile.key]).join(" · ")],
    [t("默认公钥算法","Default public key"),profile.key],
    ...(profile.signature ? [[t("CA 签名方案","CA signature scheme"),profile.signature]] : []),
    ...(profile.scenario==="https"?[[t("自动续签","Automatic renewal"), profile.autoRenew?t("已开启","Enabled"):t("已关闭","Off")]]:[]),
    [t("有效期 / 续期窗口","Validity / renewal window"),t(`${profile.days} 天 / 到期前 ${profile.renew} 天`,`${profile.days} days / ${profile.renew} days before expiry`)],
  ];
  return <dl className="ca-profile-summary">{items.map(([k,v])=><div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>;
}

// Older preview templates stored a display label instead of a mapping identifier.
export function normalizeRequestProfile(p:CertificateProfile):CertificateProfile {
  const aliases:Record<string,string>={"User SAN":"user-upn","Asset ID":"asset-uri"};
  const mapped=p.identity==="DNS SAN"&&p.purpose==="server"
    ? (scenarios.find(s=>s.id===p.scenario)?.maps[0]||"node-dns")
    : aliases[p.identity]||p.identity;
  return {...p,identity:mapped,enrollment:p.enrollment||"csr"};
}

export function requestSetupIssue(p:CertificateProfile,t:Translate):string {
  if(!identities.some(i=>i.id===p.identity))return t("此模板需要配置身份映射。","Configure an identity mapping for this template.");
  return "";
}

export function CertificateTemplate({issuers, existing, initial, defaultScenario, t, close, save}:{
  issuers: IssuerChoice[]; existing: CertificateProfile[]; initial?:CertificateProfile; defaultScenario?:string; t: Translate;
  close(): void; save(profile:CertificateProfile): Promise<void>;
}) {
  const ref=useRef<HTMLDialogElement>(null);
  const stageHeading=useRef<HTMLHeadingElement>(null);
  const [step,setStep]=useState(0);
  const move=(n:number)=>{setStep(n);requestAnimationFrame(()=>{stageHeading.current?.focus();ref.current?.querySelector(".ca-template-body")?.scrollTo(0,0);});};
  const preset=scenarios.find(s=>s.id===(initial?.scenario??defaultScenario))
    || scenarios.find(s=>s.purpose===initial?.purpose&&s.maps.includes(initial.identity))
    || scenarios.find(s=>s.purpose===initial?.purpose)
    || scenarios[0];
  const [scenarioId,setScenarioId]=useState(preset.id);
  const [customName,setCustomName]=useState<string|null>(initial?.name??null);
  const [issuerName,setIssuerName]=useState(initial?.issuer||issuers[0]?.name||"");
  const [identity,setIdentity]=useState(initial&&preset.maps.includes(initial.identity)?initial.identity:recommendedMapping(preset));
  const [functions,setFunctions]=useState<CertificateFunction[]>(initial?selectedFunctions(initial):[defaultFunction(preset.purpose)]);
  const [organization,setOrganization]=useState(initial?.organization||"");
  const [orgUnit,setOrgUnit]=useState(initial?.orgUnit||"");
  const [autoRenew,setAutoRenew]=useState(initial?.autoRenew??false);
  const [enrollment,setEnrollment]=useState<Enrollment>(initial?.enrollment||(preset.id==="https"?"choice":"csr"));
  const [allowed,setAllowed]=useState(initial?(initial.allowedKeys||[initial.key]):["RSA 2048","RSA 3072"]);
  const [defaultKey,setDefaultKey]=useState(initial?.key||"RSA 2048");
  const [signature,setSignature]=useState(initial?.signature||signatureOptions(issuers.find(a=>a.name===issuerName))[0]||"");
  const [days,setDays]=useState(initial?.days??90), [renew,setRenew]=useState(initial?.renew??30);
  const [error,setError]=useState("");
  const scenario=scenarios.find(s=>s.id===scenarioId)!;
  const matching=identities.filter(i=>scenario.maps.includes(i.id));
  const signatures=signatureOptions(issuers.find(a=>a.name===issuerName));
  const base=t(scenario.zh,scenario.en);
  let suggested=base;
  for(let n=2;existing.some(p=>p.name===suggested);n++) suggested=base+" ("+n+")";
  const profile:CertificateProfile={organization:organization.trim(),orgUnit:orgUnit.trim(),revision:initial?.revision||0,functions, autoRenew:scenarioId==="https"&&functions.length===1&&functions[0]==="serverAuth"&&autoRenew, enrollment, name:(customName??suggested).trim(), purpose:scenario.purpose, scenario:scenarioId, issuer:issuerName, identity, allowedKeys:allowed, key:defaultKey, signature, days, renew};
  useEffect(()=>{const el=ref.current!;el.showModal();return()=>el.close();},[]);
  function chooseScenario(id:string){
    const next=scenarios.find(s=>s.id===id);
    if(!next)return;
    const recommended=[defaultFunction(next.purpose)];
    setIdentity(next.maps.includes(identity)?identity:recommendedMapping(next));
    setFunctions(recommended);
    if(!initial) setEnrollment(id==="https"?"choice":"csr");
    setScenarioId(id);setError("");
  }
  function toggleFunction(id:CertificateFunction){
    setFunctions(functionIds.filter(f=>f===id?!functions.includes(f):functions.includes(f)));
  }
  const missingFunction=!functions.length;
  function toggleKey(key:string){
    const next=publicKeys.filter(k=>k===key?!allowed.includes(k):allowed.includes(k));
    if(!next.length)return;
    if(!next.includes(defaultKey)) setDefaultKey(next[0]);
    setAllowed(next);
  }
  const [saving,setSaving]=useState(false);
  const validation = useFieldValidation(() => step === 0 ? {
    name: (!profile.name || byteLength(profile.name)>160) ? t("模板名称须为 1 至 160 字节。","Enter a template name of 1 to 160 bytes.")
      : existing.some(p=>p.name===profile.name&&p.name!==initial?.name) && t("模板名称已被使用。","This template name already exists."),
    functions: missingFunction && t("至少选择一项证书功能。","Select at least one certificate function."),
    organization: ([...organization.trim()].length>64 || /\p{Cc}/u.test(organization.trim())) &&
      t("组织名称最多 64 个字符，且不能含控制字符。","Enter an organization of up to 64 characters without control characters."),
    orgUnit: ([...orgUnit.trim()].length>64 || /\p{Cc}/u.test(orgUnit.trim())) &&
      t("部门名称最多 64 个字符，且不能含控制字符。","Enter an organizational unit of up to 64 characters without control characters."),
  } : {
    issuer: !issuers.some(issuer=>issuer.name===issuerName) && t("请选择可签发的 CA。","Select a CA that can issue certificates."),
    signature: !signatures.includes(signature) && t("请选择与 CA 匹配的签名方案。","Select a signature scheme supported by the CA."),
    key: !allowed.includes(defaultKey) && t("请从允许的算法中选择默认公钥算法。","Choose a default key from the allowed algorithms."),
    days: !integerInRange(days,1,3650) && t("有效期须为 1 至 3650 天。","Enter a validity period from 1 to 3650 days."),
    renew: (!integerInRange(renew, profile.autoRenew?1:0, days-1)) &&
      (profile.autoRenew ? t("自动续签需要至少 1 天且早于到期的续期窗口。","Automatic renewal needs a positive renewal window shorter than the validity period.")
        : t("续期窗口须短于有效期。","The renewal window must be shorter than the validity period.")),
  });
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();
    if(saving || !validation.check(e.currentTarget)) return;
    if(step===0){setError("");move(1);return;}
    setSaving(true);setError("");try{await save(profile);}catch(e){setError(String(e));}finally{setSaving(false);}
  }
  const options=(values:string[])=>values.map(v=><option key={v} value={v}>{v}</option>);
  return <dialog ref={ref} className="ca-dialog ca-template-dialog" aria-labelledby="ca-template-title" onCancel={event=>{event.preventDefault();if(!saving)close();}}>
    <form noValidate onSubmit={submit}><header><SafetyCertificateOutlined/><h2 id="ca-template-title">{initial?t("编辑证书模板","Edit certificate template"):t("新建证书模板","New certificate template")}</h2><button type="button" disabled={saving} onClick={close} aria-label={t("关闭","Close")}><CloseOutlined/></button></header>
    <div className="gov-stephead"><span>{t("第 "+(step+1)+" 步，共 2 步","Step "+(step+1)+" of 2")}</span><h3 ref={stageHeading} tabIndex={-1}>{step===0?t("定义业务用途","Define the business use"):t("设置签发规则","Set issuance rules")}</h3></div>
    <div className="ca-template-body"><div className="ca-form ca-template-form">
      {step===0?<fieldset><legend className="gov-sr">{t("用途与身份","Purpose and identity")}</legend>
        <label>{t("应用场景","Scenario")}<select aria-label={t("应用场景","Scenario")} value={scenarioId} disabled={defaultScenario==="https"} onChange={e=>chooseScenario(e.target.value)}>{groups.map(g=><optgroup key={g.id} label={t(g.zh,g.en)}>{scenarios.filter(s=>s.group===g.id).map(s=><option key={s.id} value={s.id}>{t(s.zh,s.en)}</option>)}</optgroup>)}</select></label>
        <label>{t("模板名称","Template name")}<input {...validation.field("name")} readOnly={!!initial} value={customName??suggested} maxLength={160} required onChange={e=>{setCustomName(e.target.value);setError("");}}/>{validation.error("name")}</label>
        {!initial&&customName!==null&&<button className="ca-link" type="button" onClick={()=>{setCustomName(null);setError("");}}>{t("恢复自动命名","Use suggested name")}</button>}
        {defaultScenario==="https"?<p className="gov-fixed-purpose">{t("证书将用于 HTTPS 服务端身份验证。签发的证书可绑定到受管入口。","This template authenticates HTTPS servers. Issued certificates can be assigned to managed endpoints.")}</p>:<fieldset {...validation.field("functions")} tabIndex={-1} className="ca-key-set ca-functions"><legend>{t("证书功能（可多选）","Certificate functions (select multiple)")}</legend>
          <p className="ca-choice-note">{t("切换应用场景会载入推荐功能。","Selecting another scenario loads its suggested functions.")}</p>
          <div className="ca-feature-grid">{functionIds.map(id=><label key={id}><input type="checkbox" checked={functions.includes(id)} disabled={defaultScenario==="https"&&id==="serverAuth"} onChange={()=>toggleFunction(id)}/><span>{functionLabel(id,t)}<small>{id}</small></span></label>)}</div>
          {validation.error("functions")}
          {scenario.id==="radius"&&functions.length>1&&<p className="ca-choice-note">{t("现有 Halocta Auth RADIUS 节点仅接受单一 serverAuth 用途的服务证书。","Current Halocta Auth RADIUS nodes accept server certificates with serverAuth as their only EKU.")}</p>}
        </fieldset>}
        {scenario.id==="https"||scenario.id==="vpn-server"?<p className="ca-choice-note">{t("可申请域名或 IP 地址。","Requests accept DNS names or IP addresses.")}</p>:<label>{t("身份映射","Identity mapping")}<select aria-label={t("身份映射","Identity mapping")} value={identity} onChange={e=>setIdentity(e.target.value)}>{matching.map(i=><option value={i.id} key={i.id}>{t(i.zh,i.en)}</option>)}</select></label>}
        <details className="gov-profile-review" open={initial?.organization||initial?.orgUnit?true:undefined}><summary>{t("自定义证书主体（可选）","Customize the certificate subject (optional)")}</summary>
          <p className="ca-choice-note">{/dns|fqdn/.test(identity)?t("申请人填写主要访问地址作为 CN，并将它与附加地址一起写入 SAN。","Each requester enters a primary address for the CN and includes it with any additional addresses in the SAN."):t("CN 按此模板的身份映射在申请时确定。","The identity mapping determines the CN for each request.")}</p>
          <div className="ca-pair"><label>{t("组织 O（可选）","Organization O (optional)")}<input {...validation.field("organization")} maxLength={128} value={organization} onChange={e=>setOrganization(e.target.value)}/>{validation.error("organization")}</label>
          <label>{t("部门 OU（可选）","Organizational unit OU (optional)")}<input {...validation.field("orgUnit")} maxLength={128} value={orgUnit} onChange={e=>setOrgUnit(e.target.value)}/>{validation.error("orgUnit")}</label></div>
        </details>
      </fieldset>:<>
      <fieldset><legend>{t("密钥与申请方式","Key generation and enrollment")}</legend>
        {((scenarioId==="https"||enrollment==="choice"?["choice","csr","managed"]:["csr","managed"]) as Enrollment[]).map(mode=><label className="ca-enrollment" key={mode}><input type="radio" name="enrollment" value={mode} checked={enrollment===mode} onChange={()=>setEnrollment(mode)}/><span>{enrollmentLabel(mode,t)}</span></label>)}
        <p className="ca-choice-note">{enrollment==="choice"?t("申请时可上传服务端 CSR，或由平台生成并下载私钥。","Upload a service CSR or generate and download a key at request time."):enrollment==="csr"?t("私钥由申请设备保管，CA 签署其公钥。","The requester keeps the private key. The CA signs its public key."):t("私钥需要安全交付给使用方；此方式不提供设备硬件绑定。","The private key must be delivered securely. This mode does not provide hardware device binding.")}</p>
      </fieldset>
      <fieldset><legend>{t("签发与算法","Issuer and algorithms")}</legend>
        <div className="ca-pair"><label>{t("签发机构","Issuing authority")}<select {...validation.field("issuer")} aria-label={t("签发机构","Issuing authority")} required value={issuerName} onChange={e=>{setIssuerName(e.target.value);const schemes=signatureOptions(issuers.find(a=>a.name===e.target.value));setSignature(schemes.includes(signature)?signature:schemes[0]||"");}}>{issuerName&&!issuers.some(a=>a.name===issuerName)&&<option disabled value={issuerName}>{issuerName} · {t("不可用","Unavailable")}</option>}{issuers.map(a=><option key={a.name}>{a.name}</option>)}</select>{validation.error("issuer")}</label>
        <label>{t("CA 签名方案","CA signature scheme")}<select {...validation.field("signature")} aria-label={t("CA 签名方案","CA signature scheme")} required value={signature} onChange={e=>setSignature(e.target.value)}>{options(signatures)}</select>{validation.error("signature")}</label></div>
        <fieldset className="ca-key-set"><legend>{t("允许的公钥算法（可多选）","Allowed public keys (select multiple)")}</legend><div className="ca-key-options">{publicKeys.map(k=><label key={k}><input type="checkbox" checked={allowed.includes(k)} disabled={allowed.length===1&&allowed[0]===k} onChange={()=>toggleKey(k)}/>{k}</label>)}</div></fieldset>
        <label>{t("默认公钥算法","Default public key")}<select {...validation.field("key")} aria-label={t("默认公钥算法","Default public key")} value={defaultKey} onChange={e=>setDefaultKey(e.target.value)}>{options(allowed)}</select>{validation.error("key")}</label>
      </fieldset>
      <fieldset><legend>{t("生命周期","Certificate lifetime")}</legend><div className="ca-pair">
        <label>{t("有效期","Validity")}<select {...validation.field("days")} aria-label={t("有效期","Validity")} value={days} onChange={e=>{const value=Number(e.target.value);setDays(value);if(renew>=value)setRenew(Math.max(0,...renewalDays.filter(d=>d<value)));}}>{[...new Set([days,...validityDays])].sort((a,b)=>a-b).map(v=><option value={v} key={v}>{t(v+" 天",v+" days")}</option>)}</select>{validation.error("days")}</label>
        <label>{t("续期窗口","Renewal window")}<select {...validation.field("renew")} aria-label={t("续期窗口","Renewal window")} value={renew} onChange={e=>setRenew(Number(e.target.value))}>{[...new Set([renew,...renewalDays.filter(v=>v<days)])].sort((a,b)=>a-b).map(v=><option value={v} key={v}>{t(v+" 天",v+" days")}</option>)}</select>{validation.error("renew")}</label></div>
      {scenarioId==="https"&&functions.length===1&&functions[0]==="serverAuth"&&<label className="ca-check"><input type="checkbox" checked={autoRenew} onChange={e=>setAutoRenew(e.target.checked)}/>{t("在续期窗口内自动续签（沿用已审批的公钥和地址）","Automatically renew with the approved public key and addresses")}</label>}
        {profile.autoRenew&&<small>{t("适用于此版本模板签发的证书。到期前生成新的公开证书，原私钥继续使用；已绑定的入口自动加载新证书，手动交付时从申请详情下载新链。","Applies to certificates issued under this template revision. Managed endpoints load the renewed certificate automatically. For manual delivery, download the renewed chain.")}</small>}
      </fieldset><details className="gov-profile-review"><summary>{t("核对全部模板参数","Review all template settings")}</summary><ProfileSummary profile={profile} t={t}/></details></>}
    </div></div>
    {error&&<p className="ca-template-error" role="alert">{error}</p>}
    <footer>{step===1 && <button type="button" className="button secondary" disabled={saving} onClick={()=>{validation.reset();setError("");move(0);}}>{t("上一步","Back")}</button>}<button type="button" className="button secondary" disabled={saving} onClick={close}>{t("取消","Cancel")}</button><button type="submit" className="button primary" disabled={saving}>{step===0?t("下一步","Continue"):t("保存模板","Save template")}</button></footer></form>
  </dialog>;
}
