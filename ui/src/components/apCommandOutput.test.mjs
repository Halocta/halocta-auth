import assert from 'node:assert/strict';
import test from 'node:test';
import { parseOutput, planImport } from './apCommandOutput.ts';

const en = (_, text) => text;
const parse = (vendor, output, wtp = '') => parseOutput(vendor, output, wtp, en);
const huaweiHeader = 'AP ID AP name RfID WID BSSID Status Auth type STA SSID';
const ciscoHeader = 'WLAN ID Interface BSSID';
const wtp = 'WTP vd : root, 0-FPTEST1 MP00\nname : Lobby\nlocal IPv4 addr : 192.0.2.4';
const vap = 'bssid ssid intf vfid:ip-port rId wId\n02:00:00:00:00:01 Lab Lab ws (0-192.0.2.4:5246) 0 1';
const radio = '02:00:00:00:00:01';

test('vendor tables identify the AP and normalize its radio address', () => {
  const examples = [
    ['huawei', huaweiHeader+'\n1 Lobby 0 1 0200-0000-0001 ON WPA2 0 Lab'],
    ['aruba', 'bss ess port ip phy type ch/EIRP/max-EIRP cur-cl ap name in-t(s) tot-t\n'+radio+' Office WiFi N/A 192.0.2.4 a-HE ap 36/12 0 Lobby 0 1d:1h'],
    ['cisco', 'WLC#show ap name Lobby wlan dot11 5ghz\n'+ciscoHeader+'\n1 mgmt 0200.0000.0001'],
    ['fortigate', vap, wtp],
  ];
  for (const [vendor, text, inv] of examples) {
    const [a] = parse(vendor,text,inv);
    assert.equal(a.reported, 'Lobby', vendor);
    assert.deepEqual([...a.radios], [radio], vendor);
  }
});

test('incomplete Cisco and unidentified FortiGate output cannot import partial results', () => {
  assert.throws(() => parse('cisco', ciscoHeader+'\n1 mgmt 0200.0000.0001'), /actual AP name/);
  assert.throws(() => parse('cisco', 'WLC#show ap name Lobby wlan dot11 5ghz\n'+ciscoHeader+'\n1 mgmt 0200.0000.0001\nWLC#show ap name Second wlan dot11 5ghz\nUnexpected fields'), /header after command/);
  assert.throws(() => parse('fortigate', vap, wtp.replace('192.0.2.4','192.0.2.5')), /match a WTP/);
  assert.throws(() => parse('huawei', huaweiHeader+'\n1 Lobby 0 1 0200-0000-0001 ON wpa 0 Lab\n-- More --'), /pager/);
});

test('preview preserves the site and missing identifiers and flags ambiguous old assets', () => {
  const source = parse('huawei', huaweiHeader+'\n1 Lobby 0 1 0200-0000-0001 ON WPA2 0 Lab\n2 Floor2 0 1 0200-0000-0002 ON WPA2 0 Lab');
  const existing = { name:'asset',controller:'AC',site:'East',bssids:[radio,'02:00:00:00:00:02'] };
  const result = planImport('AC',source,[existing],en);
  assert.deepEqual(result.map(r=>r.status), ['conflict','conflict']);
  const [change] = planImport('AC',source.slice(0,1),[existing],en);
  assert.equal(change.status,'updated');
  assert.equal(change.after.site,'East');
  assert.deepEqual(change.after.bssids,existing.bssids);
  assert.equal(planImport('AC',source.slice(0,1),[change.after],en)[0].status,'same');
});
