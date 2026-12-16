import { consoleFetch } from "../browserSession";
import {useState} from "react";

export function NodeUpgradeDownload({node,english}:{node:string;english:boolean}) {
  const [downloading,setDownloading] = useState(false);
  const [error,setError] = useState("");
  const upgradeName = "halocta-" + node + "-upgrade.run";
  async function downloadUpgrade() {
    setDownloading(true);
    setError("");
    try {
      const response = await consoleFetch("/v1/nodes/" + encodeURIComponent(node) + "/installer", {
        method: "POST", headers: {"Content-Type":"application/json"},
        body: JSON.stringify({upgrade:true}),
      });
      if (!response.ok) throw new Error((await response.json()).error || response.statusText);
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url; link.download = upgradeName; document.body.appendChild(link); link.click(); link.remove();
      setTimeout(() => URL.revokeObjectURL(url),30000);
    } catch(e) { setError(String(e)); }
    finally { setDownloading(false); }
  }
  return <div>
    <button type="button" className="button secondary compact" disabled={downloading} onClick={downloadUpgrade}>
      {downloading ? (english ? "Downloading…" : "正在下载…") : (english ? "Download node upgrade" : "下载节点升级包")}
    </button>
    {error && <small role="alert">{error}</small>}
  </div>;
}
