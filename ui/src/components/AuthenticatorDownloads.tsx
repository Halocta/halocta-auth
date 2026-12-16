import stores from "../../../internal/adminapi/assets/authenticator-downloads.json";
import downloadQR from "./authenticator-download.png";

export const downloadInstructions = [
  "请先安装 privacyIDEA Authenticator。",
  "Android（Google Play） " + stores.android,
  "iPhone（App Store） " + stores.ios,
].join("\n");

export function AuthenticatorDownloads() {
  return <section className="authenticator-downloads" aria-label="下载验证器">
    <strong>先安装 privacyIDEA Authenticator</strong>
    <div><a href={stores.android} target="_blank" rel="noreferrer">Android · Google Play</a>
      <a href={stores.ios} target="_blank" rel="noreferrer">iPhone · App Store</a></div>
    <details><summary>用手机扫码下载</summary>
      <img src={downloadQR} width="156" height="156" alt="privacyIDEA 官方下载页二维码"/>
    </details>
  </section>;
}
