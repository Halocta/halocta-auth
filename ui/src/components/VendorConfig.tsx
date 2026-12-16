import {useMemo} from "react";
import {CodeBlock} from "./CodeBlock";
import {platformOf, type VendorBlock, type VendorTarget, vendorGuide} from "../vendorConfig";
import {isDHCPIPv4, isHostname, isIPAddress} from "../validation";
import {validAddressRange} from "../deviceAddresses";

// VendorConfig is the device's vendor configuration: for each of its
// authentication addresses, the commands that make the device send the
// protocols that address serves to the platform, from that address.
export function VendorConfig({vendor, targets, server, onServer, english, t, editGeneral, portalDevice}: {
  vendor: string;
  portalDevice?: string;
  targets: VendorTarget[];
  // A template substitution only. Management access does not establish
  // which address is reachable from this device's authentication network.
  server: string;
  onServer: (value: string) => void;
  english: boolean;
  editGeneral: () => void;
  // t translates the guide's notes, whose text is its key.
  t: (text: string) => string;
}) {
  const tr = (zh: string, en: string) => (english ? en : zh);
  const platform = platformOf(vendor);
  const ipv4Only = platform === "cisco";
  const address = server.trim();
  const ipv6 = address.includes(":") && isIPAddress(address) && address !== "::" && address !== "::1";
  const hostname = isHostname(address) && !/(^|\.)(?:[0-9]+|localhost)$/i.test(address);
  const valid = !address || isDHCPIPv4(address) || (!ipv4Only && (ipv6 || hostname));
  const guide = useMemo(() => vendorGuide(vendor, targets, valid ? address : ""), [vendor, targets, address, valid]);
  const general = <button type="button" className="button secondary compact" onClick={editGeneral}>{tr("返回基本信息", "Back to general information")}</button>;
  if (!platform) return <div className="vendor-config">
    <h3>{tr("设备端命令预览", "Device command preview")}</h3>
    <p className="section-help">{vendor
      ? tr("暂未提供此厂商的命令模板。请按设备文档设置认证服务。", "No command template is available for this vendor. Follow the device documentation to configure authentication.")
      : tr("要预览命令，请先在基本信息中选择厂商。登记设备可以跳过此项。", "Choose a vendor in General to preview commands. You can register the device without this step.")}</p>
    {general}
  </div>;
  if (["aruba","unifi","ruijie","cisco-wlc"].includes(guide.platform)) return <div className="vendor-config">
    <h3>{tr("设备 Portal 与 RADIUS", "Device Portal and RADIUS")}</h3>
    <p className="section-help">{tr("访客认证沿用已保存的 RADIUS 地址和密钥。需要设备跳转指引或外置登录页时，可打开 Portal 跳转配置。", "Guest authentication uses the saved RADIUS source and secret. Open Portal redirect settings for device instructions or external sign-in pages.")}</p>
    <p><a href={"#/devices?view=portal" + (portalDevice ? "&" + new URLSearchParams({ device: portalDevice }) : "")} target="_blank" rel="noopener">{tr("在新标签页打开 Portal 跳转配置", "Open Portal redirect settings in a new tab")} ↗</a></p>
    {general}
  </div>;
  if (!targets.length || targets.some(target => !validAddressRange(target.ip.trim()))) return <div className="vendor-config">
    <h3>{tr("设备端命令预览", "Device command preview")}</h3>
    <p className="section-help">{tr("请在基本信息中填写有效的认证地址，并选择 RADIUS 或 TACACS+。", "Enter a valid source address and choose RADIUS or TACACS+ under General.")}</p>
    {general}
  </div>;
  // A note speaks of the address and its VDOM it is written for, and of the
  // names the block writes. An address written under a full-length mask is
  // said as the address.
  const said = (note: string, target: VendorTarget, block: VendorBlock) =>
    t(note)
      .replace("{ip}", target.ip.trim().replace(/\/(32|128)$/, ""))
      .replace("{vdom}", target.vdom)
      .replace("{protocol}", block.protocol === "radius" ? "RADIUS" : "TACACS+")
      .replace("{earlier}", block.earlier ?? "")
      .replace("{group}", block.group ?? "");
  const titles = {
    tacacs: tr("TACACS+ · 管理员登录与命令授权", "TACACS+ · administrator login and command authorization"),
    radius: tr("RADIUS · 网络接入与管理员登录", "RADIUS · network access and administrator login"),
  };
  const keyState = (set: boolean) => (set ? tr("已配置", "on record") : tr("未配置", "not yet"));
  return <div className="vendor-config">
    <h3>{tr("设备端命令预览", "Device command preview")}</h3>
    <p className="section-help">
      {tr(
        "保存设备不会下发命令。请按认证地址核对协议、默认端口和设备版本，替换尖括号内的参数和共享密钥后再在设备上执行。",
        "Saving the device does not apply these commands. Check each source address, protocol, default port and software version. Replace all bracketed parameters and key placeholders before use.",
      )}
    </p>
    <div className="field-grid vendor-basis">
      <label className={valid ? "" : "invalid"}>
        <span>{tr("认证服务地址（可选）", "Authentication server (optional)")}</span>
        <input value={server} spellCheck={false} autoComplete="off" aria-label={tr("认证服务地址", "Authentication server")}
          placeholder="<AAA_SERVER>" aria-invalid={!valid} aria-describedby="vendor-server-hint" onChange={(e) => onServer(e.target.value)}/>
        <small id="vendor-server-hint" role={valid ? undefined : "alert"}>
          {!valid ? ipv4Only
            ? tr("此模板使用 address ipv4，请填写 IPv4 地址或留空。", "This template uses address ipv4. Enter an IPv4 address or leave blank.")
            : tr("请输入有效的节点 IP 或主机名，去掉协议、端口和路径。", "Enter the node IP or hostname without scheme, port or path.")
            : tr("仅替换本次预览中的 <AAA_SERVER>。请使用设备能访问的认证节点地址，留空可稍后自行替换。",
              "Replaces <AAA_SERVER> in this preview only. Use an authentication node reachable from the device or leave blank to fill in later.")}
        </small>
      </label>
      <dl className="vendor-ports">
        {targets.some(target => target.protocols.includes("tacacs")) && <div><dt>TACACS+</dt><dd>49/TCP</dd></div>}
        {targets.some(target => target.protocols.includes("radius")) && <div><dt>RADIUS</dt><dd>{tr("1812、1813/UDP", "1812 and 1813/UDP")}</dd></div>}
      </dl>
    </div>
    {guide.targets.map(({target, blocks}, at) => <section className="vendor-target" key={target.ip + at} aria-label={tr("认证地址", "Address") + " " + target.ip}>
      <header className="vendor-target-head">
        <span className="vendor-index" aria-hidden="true">{at + 1}</span>
        <code className="vendor-ip">{target.ip}</code>
        {target.description && <span className="vendor-desc">{target.description}</span>}
        <dl className="vendor-facts">
          {target.vdom && <div><dt>VDOM/VRF</dt><dd>{target.vdom}</dd></div>}
          {blocks.some((b) => b.protocol === "tacacs") && <div><dt>TACACS+ {tr("密钥", "key")}</dt><dd>{keyState(target.tacacsKey)}</dd></div>}
          {blocks.some((b) => b.protocol === "radius") && <div><dt>RADIUS {tr("密钥", "key")}</dt><dd>{keyState(target.radiusKey)}</dd></div>}
        </dl>
      </header>
      {blocks.map((block) => <div className="vendor-block" key={block.protocol}>
        <CodeBlock title={titles[block.protocol]} command={block.command} english={english}/>
        {block.notes.length > 0 && <ul className="vendor-notes">{block.notes.map((note) => <li key={note}>{said(note, target, block)}</li>)}</ul>}
      </div>)}
    </section>)}
    {guide.notes.length > 0 && <>
      <h4 className="vendor-notes-title">{t("Notes for this platform")}</h4>
      <ul className="vendor-notes">{guide.notes.map((note) => <li key={note}>{t(note)}</li>)}</ul>
    </>}
  </div>;
}
