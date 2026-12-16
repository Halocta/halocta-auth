// Terminal text is parsed locally. Only reviewed inventory changes are submitted.
export type AP = { name: string; controller: string; site: string; reported_name?: string; bssids?: string[] };
export type Platform = "huawei" | "aruba" | "cisco" | "fortigate";
export type Translate = (zh: string, en: string) => string;
export type Detected = { name: string; reported: string; radios: Set<string>; lines: number[] };
export type Proposal = { source: Detected; before?: AP; after: AP; added: string[]; status: "new" | "updated" | "same" | "conflict"; reason: string };
export const platforms: Record<Platform, string> = {
  huawei: "Huawei WLAN AC · V200R006+", aruba: "Aruba Mobility Controller · AOS 8", cisco: "Cisco Catalyst 9800 · IOS XE 16.10+", fortigate: "FortiGate / FortiAP · FortiOS 7.x",
};

export function mac(text: string) {
  if (!/^(?:(?:[\da-f]{2}:){5}[\da-f]{2}|(?:[\da-f]{2}-){5}[\da-f]{2}|(?:[\da-f]{4}\.){2}[\da-f]{4}|(?:[\da-f]{4}-){2}[\da-f]{4}|[\da-f]{12})$/i.test(text)) return "";
  return text.toLowerCase().replace(/[:.\-]/g, "").match(/../g)!.join(":");
}

function terminalLines(text: string) {
  return text.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "").replace(/\r\n?/g, "\n").split("\n");
}

function fortiInventory(text: string, t: Translate) {
  type WTP = { serial: string; name: string; vfid: string; ip: string; line: number };
  const wtps: WTP[] = [];
  let current: WTP | undefined;
  terminalLines(text).forEach((raw, i) => {
    const field = /^\s*([\w ]+?)\s*:\s*(.*?)\s*$/.exec(raw);
    if (!field) return;
    const [, key, value] = field;
    if (key === "WTP vd") {
      const ids = /,\s*(\d+)-([\w-]+)/.exec(value);
      current = { serial: ids?.[2] || "", name: "", vfid: ids?.[1] || "", ip: "", line: i + 1 };
      wtps.push(current);
    } else if (current) {
      if (key === "id" && !current.serial) current.serial = value;
      if (key === "name" && !current.name) current.name = value;
      if (key === "vfid") current.vfid = value;
      if (key === "local IPv4 addr") current.ip = value.split(/\s/)[0];
      if (/^(LLDP|Radio \d+)$/i.test(key)) current = undefined;
    }
  });
  if (!wtps.length || wtps.some(w => !w.serial)) throw Error(t("WTP 输出缺少可识别的设备段或序列号。","The WTP output lacks a device block or serial number."));
  return wtps;
}

export function parseOutput(platform: Platform, output: string, inventory: string, t: Translate): Detected[] {
  const groups = new Map<string, Detected>();
  const byAddress = new Map<string, string>();
  const nameOwners = new Map<string, string>();
  const observedIds = new Map<string, string>();
  const issues: string[] = [];
  let header = false, inTable = false, ap = "";
  let pendingCiscoCommand = 0;
  function issue(n: number, why: string) {
    if (issues.length < 6) issues.push(t(`第 ${n} 行`,`Line ${n}`) + " · " + why);
  }
  function add(name: string, reported: string, radio: string, n: number) {
    if (!name || /[\x00-\x1f]/.test(name) || new TextEncoder().encode(name).length > 253) {
      issue(n, t("无效的 AP 名称","Invalid AP name")); return;
    }
    const value = mac(radio);
    if (radio && (!value || value === "00:00:00:00:00:00" || (parseInt(value.slice(0,2),16) & 1))) {
      issue(n, t("无效的 BSSID","Invalid BSSID")); return;
    }
    const group = groups.get(name) || { name, reported, radios: new Set<string>(), lines: [] as number[] };
    if (value) group.radios.add(value);
    group.lines.push(n);
    groups.set(name, group);
  }
  if (platform === "fortigate") {
    const wtps = fortiInventory(inventory, t);
    for (const w of wtps) {
      const name = w.name || w.serial;
      if (nameOwners.has(name) && nameOwners.get(name) !== w.serial) throw Error(t("WTP 表中多个 AP 使用相同名称。","Several WTPs share the same name."));
      nameOwners.set(name,w.serial);
      const key = w.vfid + "/" + w.ip;
      if (w.ip && w.ip !== "0.0.0.0") {
        if (byAddress.has(key) && byAddress.get(key) !== name) throw Error(t("WTP 地址重复，无法确定 BSSID 归属。","Duplicate WTP address; BSSID ownership is ambiguous."));
        byAddress.set(key, name);
      }
    }
  }
  terminalLines(output).forEach((raw, i) => {
    const s = raw.trim(), n = i + 1;
    if (!s || /^[-=\s]+$/.test(s)) return;
    if (/--\s*more\s*--/i.test(s)) { issue(n,t("请复制完整的分页输出。","Copy complete output without pager markers.")); return; }
    if (platform === "cisco") {
      const cmd = /^(?:[^\s#>]*[#>]\s*)?show ap name (\S+) wlan dot11 (?:24ghz|5ghz|6ghz)\s*$/i.exec(s);
      if (cmd) {
        if (pendingCiscoCommand) issue(pendingCiscoCommand,t("命令后缺少支持的 WLAN 表头。","No supported WLAN header after command."));
        pendingCiscoCommand = n;
        ap = cmd[1]; inTable = false; return;
      }
      if (/^(?:\S+[#>]|show\s)/i.test(s)) { ap = ""; inTable = false; return; }
      if (/^WLAN ID\s+Interface\s+BSSID$/i.test(s)) {
        pendingCiscoCommand = 0;
        if (!ap || ap.includes("<")) issue(n,t("请保留含真实 AP 名称的命令行。","Include the command line with the actual AP name."));
        header = inTable = true; return;
      }
      if (inTable && /^\d+\s/.test(s)) {
        const fields = s.split(/\s+/);
        if (fields.length !== 3 || !ap) issue(n,t("无法识别 WLAN 行。","Unrecognized WLAN row."));
        else add(ap, ap, fields[2], n);
        return;
      }
    } else if (platform === "huawei") {
      if (/^AP ID\s+AP name\s+RfID\s+WID\s+BSSID\s+Status\s+Auth type\s+STA\s+SSID$/i.test(s)) { header = inTable = true; return; }
      if (inTable && /^\d+\s/.test(s)) {
        const row = /^(\d+)\s+(.+?)\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+.+?\s+\d+\s+.+$/.exec(s);
        if (!row) issue(n,t("无法识别 VAP 行。","Unrecognized VAP row."));
        else {
          if (observedIds.has(row[2]) && observedIds.get(row[2]) !== row[1]) issue(n,t("同名 AP 有多个 ID。","The AP name has multiple IDs."));
          observedIds.set(row[2], row[1]); add(row[2],row[2],row[3],n);
        }
        return;
      }
    } else if (platform === "aruba") {
      if (/^bss\s+ess\s+port\s+ip\s+.*cur-cl\s+ap name\s+in-t\(s\)/i.test(s)) { header = inTable = true; return; }
      if (inTable && mac(s.split(/\s+/)[0])) {
        // Anchor the variable-width ESS name on the port/IP and the AP name on the idle timer.
        const row = /^(\S+)\s+.+?\s+\S+\s+(?:\d{1,3}(?:\.\d{1,3}){3}|[a-f\d]*:[a-f\d:]+)\s+\S+\s+\S+\s+\S+\s+\d+\s+(.+?)\s+\d+\s+\S+(?:\s|$)/i.exec(s);
        if (!row) issue(n,t("无法定位 AP 名称列。","Cannot locate the AP name column."));
        else add(row[2],row[2],row[1],n);
        return;
      }
    } else {
      if (/^bssid\s+ssid\s+intf\s+vfid:ip-port\s+rId\s+wId$/i.test(s)) { header = inTable = true; return; }
      if (inTable && mac(s.split(/\s+/)[0])) {
        const row = /^(\S+)\s+.+?\s+\S+\s+ws\s*\((\d+)-([\d.]+):\d+\)\s+\d+\s+\d+$/.exec(s);
        const name = row && byAddress.get(row[2]+"/"+row[3]);
        if (!row || !name) issue(n,t("无法用 VDOM 和地址唯一关联 WTP。","Cannot match a WTP by VDOM and address."));
        else add(name, nameOwners.get(name) === name ? "" : name, row[1], n);
        return;
      }
    }
    if (!inTable) return;
    if (/^(?:Total\s*:|Num APs:|Num Associations:|Channel followed|Flags:|\S+[#>]$|<[^>]+>$)/i.test(s)) { inTable = false; return; }
    issue(n,t("表格行格式不符，请检查命令和输出。","Unexpected table row; check the command and output."));
  });
  if (pendingCiscoCommand) issue(pendingCiscoCommand,t("命令后缺少支持的 WLAN 表头。","No supported WLAN header after command."));
  if (issues.length) throw Error(issues.join("\n"));
  if (!header || !groups.size) throw Error(t("未找到支持的表头和 AP 数据行。请按上方命令复制原始输出。","No supported table header and AP rows found. Paste the original output of the listed command."));
  return [...groups.values()];
}

export function planImport(controller: string, found: Detected[], inventory: AP[], t: Translate): Proposal[] {
  const owned = inventory.filter(a => a.controller === controller);
  const names = new Map(owned.filter(a => a.reported_name).map(a => [a.reported_name, a]));
  const allNames = new Set(inventory.map(a => a.name));
  const radios = new Map(owned.flatMap(a => (a.bssids || []).map(b => [mac(b), a] as const)));
  const claims = new Map<string, number>();
  for (const group of found) for (const b of group.radios) claims.set(b,(claims.get(b)||0)+1);
  const proposals = found.map<Proposal>(source => {
    const matches = new Set([...source.radios].map(b => radios.get(b)).filter((a): a is AP => !!a));
    const named = names.get(source.reported);
    if (named) matches.add(named);
    const before = matches.size === 1 ? [...matches][0] : undefined;
    let reason = "";
    if (matches.size > 1 || [...source.radios].some(b => claims.get(b)! > 1) ||
        (before?.reported_name && source.reported && before.reported_name !== source.reported)) {
      reason = t("上报名称或 BSSID 指向不同资产，请核对。","Reported name or BSSID points to conflicting assets.");
    }
    let name = before?.name || source.name;
    if (!before && allNames.has(name)) name = controller + "/" + source.name;
    if (!before && allNames.has(name)) reason = t("资产名称已被占用。","Inventory name already in use.");
    allNames.add(name);
    const known = new Set((before?.bssids || []).map(mac));
    const added = [...source.radios].filter(b => !known.has(b));
    const after: AP = { name, site: before?.site || "", controller, reported_name: before?.reported_name || source.reported, bssids: [...(before?.bssids || []), ...added] };
    const status = reason ? "conflict" : !before ? "new" : added.length || after.reported_name !== (before.reported_name || "") ? "updated" : "same";
    return { source, before, after, added, status, reason };
  });
  const matchedAssets = new Set<string>();
  const ambiguousAssets = new Set<string>();
  for (const {before} of proposals) {
    if (!before) continue;
    if (matchedAssets.has(before.name)) ambiguousAssets.add(before.name);
    matchedAssets.add(before.name);
  }
  for (const proposal of proposals) {
    if (proposal.before && ambiguousAssets.has(proposal.before.name)) {
      proposal.status = "conflict";
      proposal.reason = t("多台上报 AP 匹配了同一条登记记录。","Multiple reported APs match the same registered asset.");
    }
  }
  return proposals;
}
