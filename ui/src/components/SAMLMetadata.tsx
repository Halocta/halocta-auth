import {UploadOutlined, FileTextOutlined} from "@ant-design/icons";
import {useId, useMemo, useRef, useState} from "react";
import { byteLength, httpsURL } from "../validation";
import type { useFieldValidation } from "./FormValidation";

type Props = {
  value: string;
  upstream?: boolean;
  onBusy: (busy: boolean) => void;
  onChange: (xml: string) => void;
  tr: (zh: string, en: string) => string;
  validation: ReturnType<typeof useFieldValidation>;
};
const ns = "urn:oasis:names:tc:SAML:2.0:metadata";
const descriptor = (xml: string) => new DOMParser().parseFromString(xml, "application/xml").documentElement;
const bindingPrefix = "urn:oasis:names:tc:SAML:2.0:bindings:";

export function samlMetadataIssue(xml: string, upstream: boolean, tr: Props["tr"]): string {
  const invalid = tr("请选择有效且未过期的单实体 SAML 元数据（最大 512 KiB）。", "Choose valid, unexpired SAML metadata for a single entity (up to 512 KiB).");
  if (byteLength(xml) > 512 * 1024) return invalid;
  const root = descriptor(xml);
  const expiry = (element: Element) => {
    const value = element.getAttribute("validUntil");
    return value !== null && !(Date.parse(value) > Date.now());
  };
  if (root.localName !== "EntityDescriptor" || !root.getAttribute("entityID")?.trim() || expiry(root)) return invalid;
  const roleName = upstream ? "IDPSSODescriptor" : "SPSSODescriptor";
  const roles = Array.from(root.children).filter(el => el.localName === roleName);
  if (roles.length !== 1 || expiry(roles[0]) || !roles[0].getAttribute("protocolSupportEnumeration")?.split(/\s+/).includes("urn:oasis:names:tc:SAML:2.0:protocol")) {
    return upstream ? tr("元数据须包含一个有效的 SAML 2.0 IdP。", "Metadata must contain one valid SAML 2.0 IdP.")
      : tr("元数据须包含一个有效的 SAML 2.0 SP。", "Metadata must contain one valid SAML 2.0 SP.");
  }
  const endpoint = upstream ? "SingleSignOnService" : "AssertionConsumerService";
  const binding = bindingPrefix + (upstream ? "HTTP-Redirect" : "HTTP-POST");
  const services = Array.from(roles[0].children).filter(el => el.localName === endpoint && el.getAttribute("Binding") === binding);
  const hasHTTPS = (service: Element) => !!httpsURL(service.getAttribute("Location") || "");
  if (upstream) {
    const hasSigningCert = Array.from(roles[0].children).some(el => el.localName === "KeyDescriptor" &&
      (!el.getAttribute("use") || el.getAttribute("use") === "signing") &&
      Array.from(el.getElementsByTagNameNS("*", "X509Certificate")).some(cert => cert.textContent?.trim()));
    if (!services[0] || !hasHTTPS(services[0]) || !hasSigningCert)
      return tr("IdP 元数据须包含签名证书和 HTTPS Redirect 登录地址。", "IdP metadata must include a signing certificate and an HTTPS Redirect sign-in URL.");
  } else if (!services.length || !services.every(hasHTTPS)) {
    return tr("应用元数据须包含 HTTPS HTTP-POST ACS 地址。", "Service provider metadata must include an HTTPS ACS URL using the HTTP-POST binding.");
  }
  return "";
}

export function SAMLMetadata({value, upstream, onBusy, onChange, tr, validation}: Props) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [filename,setFilename]=useState("");
  const [error, setError] = useState("");
  const [reading,setReading] = useState(false);
  const endpoint = upstream ? "SingleSignOnService" : "AssertionConsumerService";
  const document = useMemo(()=>value ? descriptor(value) : null,[value]);
  const binding = upstream ? "HTTP-Redirect" : "HTTP-POST";
  const service = document && Array.from(document.getElementsByTagNameNS(ns, endpoint)).find(el => el.getAttribute("Binding")?.endsWith(":" + binding));
  async function read(file?: File) {
    if (!file || reading) return;
    onBusy(true);setReading(true);
    try {
      if (file.size > 512 * 1024) throw new Error(tr("文件最大为 512 KB","Maximum file size is 512 KB"));
      const xml = await file.text();
      const issue = samlMetadataIssue(xml, !!upstream, tr);
      if (issue) throw new Error(issue);
      onChange(xml);
      setFilename(file.name);
      setError("");
    } catch (e) {setError(e instanceof Error ? e.message : String(e))} finally {onBusy(false);setReading(false)}
  }
  const title=upstream ? tr("身份提供方元数据","Identity provider metadata") : tr("应用 SP 元数据","Application SP metadata");
  return <div className="span-all saml-import">
    <div className="sso-file-row"><FileTextOutlined aria-hidden="true"/>
      <div><label htmlFor={id}>{title}</label><small>{filename || (value?tr("已配置，可替换文件","Configured. Choose a file to replace it."):tr("XML 文件，最大 512 KB","XML file, up to 512 KB"))}</small></div>
      <button {...validation.field("metadata")} type="button" className="button secondary compact" disabled={reading} onClick={()=>input.current?.click()}><UploadOutlined/>{value?tr("替换文件","Replace file"):tr("选择文件","Choose file")}</button>
      <input id={id} ref={input} hidden type="file" accept=".xml,text/xml,application/xml,application/samlmetadata+xml" onChange={e=>{void read(e.currentTarget.files?.[0]);e.currentTarget.value=""}}/>
    </div>
    {validation.error("metadata")}
    {document && <dl><dt>Entity ID</dt><dd>{document.getAttribute("entityID")}</dd><dt>{upstream ? tr("登录地址","Sign-in URL") : "ACS"}</dt><dd>{service?.getAttribute("Location") || "—"}</dd></dl>}
    {error && <p className="warning-banner" role="alert">{error}</p>}
  </div>;
}
