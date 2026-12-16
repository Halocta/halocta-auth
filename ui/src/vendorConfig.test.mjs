import assert from 'node:assert/strict';
import test from 'node:test';
import { platformOf, vendorGuide } from './vendorConfig.ts';

const server = '192.0.2.10';
const target = (ip, protocols, extra = {}) => ({
  ip, protocols, description: '', vdom: '', radiusKey: true, tacacsKey: true, ...extra,
});
const blocksOf = (vendor, targets) => vendorGuide(vendor, targets, server).targets.flatMap((t) => t.blocks);
const block = (vendor, targets, protocol) => blocksOf(vendor, targets).find((b) => b.protocol === protocol);
// The block of the second address for a protocol.
const second = (vendor, targets, protocol) => blocksOf(vendor, targets).filter((b) => b.protocol === protocol)[1];

test('the CLI must match the hardware, with no fallback to IOS for unregistered vendors or web controllers', () => {
  assert.equal(platformOf('cisco-asa'), 'cisco-asa');
  assert.equal(platformOf('FortiGate'), 'fortinet');
  assert.equal(platformOf('Juniper'), 'juniper');
  assert.equal(platformOf('junos'), 'juniper');
  assert.equal(platformOf('nxos'), 'cisco-nxos');
  assert.equal(platformOf('unknown'), '');
  for (const vendor of ["aruba","unifi","ruijie","cisco-wlc",""]) {
    assert.equal(platformOf(vendor), vendor);
    assert.deepEqual(blocksOf(vendor, [target('192.0.2.5', ['radius','tacacs'])]), []);
  }
});

test('a blank authentication server leaves a visible placeholder for every protocol', () => {
  for (const vendor of ['cisco', 'fortinet']) {
    const guide = vendorGuide(vendor, [target('192.0.2.3', ['radius', 'tacacs'])], ' ');
    for (const { command } of guide.targets[0].blocks) assert.match(command, /<AAA_SERVER>/);
  }
});

test('an address gets the commands of the protocols it serves, and only those', () => {
  const guide = vendorGuide('fortinet', [target('192.0.2.20', ['radius'], { vdom: 'office' }), target('192.0.2.21', ['tacacs'])], server);
  assert.deepEqual(guide.targets.map((t) => t.blocks.map((b) => b.protocol)), [['radius'], ['tacacs']]);
  assert.match(guide.targets[0].blocks[0].command, /config user radius\n    edit "halocta-192-0-2-20"\n        set server "192.0.2.10"\n        set secret RADIUS-KEY/);
  assert.match(guide.targets[1].blocks[0].command, /config user tacacs\+\n    edit "halocta-192-0-2-21"\n/);
  // The administrator is configured with the address that serves TACACS+.
  assert.match(guide.targets[1].blocks[0].command, /^config system admin\n/);
});

test('with several addresses each has a server object of its own, and a FortiGate is configured in the address\'s VDOM', () => {
  const two = [target('192.0.2.20', ['tacacs'], { vdom: 'office' }), target('192.0.2.21', ['tacacs'], { vdom: 'ops' })];
  const guide = vendorGuide('fortinet', two, server);
  assert.match(guide.targets[0].blocks[0].command, /end\nconfig vdom\n    edit office\nconfig user tacacs\+\n    edit "halocta-192-0-2-20"/);
  // The VDOM is left again, so that nothing after it lands inside it.
  assert.ok(guide.targets[0].blocks[0].command.endsWith('\nend'));
  assert.match(guide.targets[1].blocks[0].command, /^config vdom\n    edit ops\nconfig user tacacs\+\n    edit "halocta-192-0-2-21"/);
  // The administrator belongs to no VDOM: it is configured first, once.
  assert.match(guide.targets[0].blocks[0].command, /^config system admin\n    edit <admin>\n        set accprofile-override enable\n        set remote-group "Halocta-TACACS-192-0-2-20"\n    next\nend\n/);
  assert.equal(block('cisco', two, 'tacacs').command.split('\n')[2], 'tacacs server HALOCTA-192-0-2-20');
  assert.match(vendorGuide('huawei', two, server).targets[1].blocks[0].command, /hwtacacs server template halocta-192-0-2-21\n/);
  assert.equal(guide.targets[0].target.ip, '192.0.2.20');
});

test('a FortiGate with one address in a VDOM is configured there too, with the plain names', () => {
  const one = [target('192.0.2.20', ['radius'], { vdom: 'HOME1' })];
  const { command, notes } = vendorGuide('fortinet', one, server).targets[0].blocks[0];
  assert.match(command, /^config vdom\n    edit HOME1\nconfig user radius\n    edit "halocta"\n/);
  assert.ok(command.endsWith('\nend'));
  assert.ok(!command.includes('config system admin'));
  assert.ok(!command.includes('source-ip'));
  assert.ok(notes.includes('{vdom} is the VDOM or VRF on record for this address; change it where the device names it differently.'));
});

test('one address keeps the plain names every guide has always used', () => {
  const one = [target('192.0.2.20', ['tacacs', 'radius'])];
  assert.match(block('cisco', one, 'tacacs').command, /\ntacacs server HALOCTA\n/);
  assert.match(block('cisco-nxos', one, 'tacacs').command, /^feature tacacs\+\ntacacs-server host 192.0.2.10 key TACACS-KEY\n/);
  assert.match(block('cisco-asa', one, 'tacacs').command, /^aaa-server HALOCTA protocol tacacs\+\naaa-server HALOCTA \(<interface>\) host 192.0.2.10\n key TACACS-KEY\n/);
  assert.match(block('huawei', one, 'tacacs').command, /^hwtacacs enable\nhwtacacs server template halocta\n/);
  assert.match(block('h3c', one, 'tacacs').command, /^hwtacacs scheme halocta\n primary authentication 192.0.2.10\n/);
  assert.match(block('fortinet', one, 'tacacs').command, /config user tacacs\+\n    edit "halocta"\n/);
  assert.doesNotMatch(block('fortinet', one, 'tacacs').command, /config vdom|source-ip/);
});

test('where an address serves both, administrators log in by TACACS+ and the RADIUS line for it stands commented', () => {
  const both = [target('192.0.2.20', ['tacacs', 'radius'])];
  assert.match(block('cisco', both, 'radius').command, /\n!aaa authentication login default group HALOCTA local$/);
  assert.match(block('cisco', both, 'tacacs').command, /\naaa authentication login default group HALOCTA local\n/);
  assert.match(block('cisco-nxos', both, 'radius').command, /\n! aaa authentication login default group HALOCTA$/);
  assert.match(block('huawei', both, 'radius').command, /\n# domain default_admin\n/);
  assert.match(block('h3c', both, 'radius').command, /\n# authentication login radius-scheme halocta local$/);
  assert.match(block('juniper', both, 'radius').command, /authentication-order \[ tacplus radius password \]/);
  // An ASA names the server groups of both protocols in one list.
  assert.match(block('cisco-asa', both, 'radius').command, /\n! aaa authentication ssh console HALOCTA-RADIUS LOCAL\n/);
  assert.match(block('cisco-asa', both, 'radius').command, /^aaa-server HALOCTA-RADIUS protocol radius\n/);
  assert.ok(block('cisco', both, 'radius').notes.some((note) => /log in to this device by TACACS\+/.test(note)));
  // By RADIUS alone, the line is a command.
  const radius = [target('192.0.2.20', ['radius'])];
  assert.match(block('cisco', radius, 'radius').command, /\naaa authentication login default group HALOCTA local$/);
  assert.match(block('cisco-asa', radius, 'radius').command, /\naaa authentication ssh console HALOCTA LOCAL\n/);
  assert.match(block('h3c', radius, 'radius').command, /\n authentication login radius-scheme halocta local$/);
  assert.match(block('juniper', radius, 'radius').command, /authentication-order \[ radius password \]/);
});

test('the source address is the authentication address, and a network entry says so', () => {
  const one = [target('192.0.2.20', ['tacacs', 'radius'])];
  assert.match(block('huawei', one, 'tacacs').command, / hwtacacs server source-ip 192.0.2.20\n/);
  assert.match(block('huawei', one, 'radius').command, / radius-server source ip 192.0.2.20\n/);
  assert.match(block('h3c', one, 'tacacs').command, /\n source-ip 192.0.2.20\n/);
  assert.match(block('juniper', one, 'tacacs').command, /source-address 192.0.2.20\n/);
  assert.match(block('fortinet', [target('192.0.2.20', ['tacacs']), target('192.0.2.21', ['radius'])], 'tacacs').command, /set key TACACS-KEY\n        set source-ip 192.0.2.20\n/);
  const net = vendorGuide('huawei', [target('192.0.2.0/24', ['tacacs', 'radius'])], server);
  assert.match(net.targets[0].blocks[0].command, /source-ip <source address>/);
  assert.ok(net.targets[0].blocks[0].notes.some((note) => note.startsWith('Replace <source address>')));
  // A network has no interface to send from: the administrator names one.
  assert.match(net.targets[0].blocks[1].command, / radius-server source interface <interface>\n/);
  // The address is put into the note where it is shown.
  assert.ok(net.targets[0].blocks[1].notes.includes('Replace <interface> with the interface whose address is {ip}: the platform knows this device by that address.'));
});

test('an address written under a full-length mask is the address itself', () => {
  const masked = [target('192.0.2.20/32', ['tacacs']), target('2001:db8::20/128', ['tacacs'])];
  const blocks = blocksOf('huawei', masked);
  assert.match(blocks[0].command, / hwtacacs server source-ip 192\.0\.2\.20\n/);
  // The second address is the alternative: its lines are commented, with its own address.
  assert.match(blocks[1].command, /\n#  hwtacacs server source-ip 2001:db8::20\n/);
  assert.match(blocks[0].command, /hwtacacs server template halocta-192-0-2-20\n/);
  assert.ok(blocks[0].notes.includes('Replace TACACS-KEY with this address\'s TACACS+ key.'));
  // Nothing is left for the administrator to put in: the address is known.
  assert.ok(!blocks[0].notes.some((note) => note.startsWith('Replace <source address>')));
  // A network is still a network.
  assert.match(vendorGuide('huawei', [target('192.0.2.0/24', ['tacacs'])], server).targets[0].blocks[0].command, /source-ip <source address>/);
});

test('what is the administrator\'s to put in is said once each, from the block itself', () => {
  const both = [target('192.0.2.20', ['tacacs', 'radius'])];
  const ios = block('cisco', both, 'radius').notes;
  assert.equal(ios.filter((note) => note.startsWith('Replace <interface>')).length, 1);
  assert.ok(ios.includes("Replace RADIUS-KEY with this address's RADIUS secret."));
  const asa = block('cisco-asa', both, 'tacacs').notes;
  assert.deepEqual(asa.filter((note) => /<interface>/.test(note)), ['Replace <interface> with the name of the interface whose address is {ip}: the device sends from the interface named here.']);
  const missing = block('cisco', [target('192.0.2.20', ['radius'], { radiusKey: false })], 'radius').notes;
  assert.ok(missing.includes('This address has no RADIUS secret yet: enter one under General information.'));
  assert.ok(block('cisco', [target('192.0.2.20', ['radius'], { radiusKey: false })], 'radius').notes.every((note) => !note.includes('Replace RADIUS-KEY')));
});

test('an address without an address, or serving no protocol, gets no commands', () => {
  const guide = vendorGuide('cisco', [target('  ', ['tacacs']), target('192.0.2.20', []), target('192.0.2.21', ['radius'])], server);
  assert.deepEqual(guide.targets.map((t) => t.target.ip), ['192.0.2.21']);
  // It is the only one with an address: it takes the plain names.
  assert.match(guide.targets[0].blocks[0].command, /radius server HALOCTA\n/);
});

test('every platform writes both protocols, in ASCII, naming the server and the key placeholder', () => {
  for (const platform of ['cisco', 'cisco-nxos', 'cisco-asa', 'huawei', 'h3c', 'juniper', 'fortinet', 'f5']) {
    for (const [protocol, key] of [['tacacs', 'TACACS-KEY'], ['radius', 'RADIUS-KEY']]) {
      const { command, notes } = block(platform, [target('192.0.2.20', [protocol])], protocol);
      assert.ok(command.includes(server) && command.includes(key), `${platform} ${protocol}`);
      assert.ok(notes.some((note) => note.includes(key)), `${platform} ${protocol} notes`);
      assert.ok(command.split('\n').every((line) => /^[\x20-\x7e]*$/.test(line) && !line.endsWith(' ')), `${platform} ${protocol} is printable ASCII without trailing blanks`);
    }
    assert.ok(vendorGuide(platform, [], server).notes.length > 0, `${platform} has notes`);
  }
  assert.match(block('cisco-nxos', [target('192.0.2.20', ['radius'])], 'radius').command, /radius-server host 192.0.2.10 key RADIUS-KEY auth-port 1812 acct-port 1813 authentication accounting\n/);
  assert.match(block('f5', [target('192.0.2.20', ['radius'])], 'radius').command, /^tmsh create auth radius-server halocta server 192.0.2.10 secret RADIUS-KEY\ntmsh create auth radius system-auth servers add \{ halocta \}\ntmsh modify auth source \{ type radius \}/);
  assert.match(block('f5', [target('192.0.2.20', ['tacacs'])], 'tacacs').command, /^tmsh create auth tacacs system-auth protocol ip secret TACACS-KEY servers add \{ 192.0.2.10 \}\ntmsh modify auth source \{ type tacacs \}\n/);
});

test('a VDOM or VRF on record is written where the platform has a place for it', () => {
  const one = [target('192.0.2.20', ['tacacs', 'radius'], { vdom: 'office' })];
  assert.match(block('cisco', one, 'tacacs').command, /ip tacacs source-interface <interface>\n ip vrf forwarding office\n/);
  assert.match(block('cisco-nxos', one, 'radius').command, /source-interface <interface>\n use-vrf office\n/);
  assert.match(block('huawei', one, 'tacacs').command, / hwtacacs server source-ip 192.0.2.20\n hwtacacs server vpn-instance office\n/);
  assert.match(block('h3c', one, 'tacacs').command, / primary authentication 192.0.2.10 49 vpn-instance office\n/);
  assert.doesNotMatch(block('h3c', one, 'tacacs').command, /^vpn-instance/m);
  assert.match(block('juniper', one, 'tacacs').command, /routing-instance office/);
  assert.doesNotMatch(block('cisco-asa', one, 'tacacs').command, /office/);
});

test('where the method lists take several server groups, they name every address in turn', () => {
  const two = [target('192.0.2.20', ['tacacs'], { vdom: 'office' }), target('192.0.2.21', ['tacacs'], { vdom: 'ops' })];
  for (const [vendor, login] of [
    ['cisco', 'aaa authentication login default group HALOCTA-192-0-2-20 group HALOCTA-192-0-2-21 local'],
    ['cisco-nxos', 'aaa authentication login default group HALOCTA-192-0-2-20 HALOCTA-192-0-2-21'],
  ]) {
    for (const at of [0, 1]) {
      const { command, notes } = blocksOf(vendor, two).filter((b) => b.protocol === 'tacacs')[at];
      assert.ok(command.includes('\n' + login + '\n'), `${vendor} address ${at}`);
      assert.ok(notes.some((note) => note.startsWith('The method lists name every address')), `${vendor} address ${at}`);
      assert.ok(command.split('\n').every((line) => !/^[!#]/.test(line) || line === '!'), `${vendor} address ${at} has nothing commented`);
    }
    // Each address's group is in its own VRF.
    assert.ok(blocksOf(vendor, two)[1].command.includes('ops'));
    assert.ok(blocksOf(vendor, two)[0].command.includes('office'));
  }
  assert.match(block('cisco', two, 'tacacs').command, /\naaa accounting commands 15 default start-stop group HALOCTA-192-0-2-20 group HALOCTA-192-0-2-21$/);
});

test('where the device uses one address for a protocol at a time, the first address stands and a later one is the alternative', () => {
  const two = [target('192.0.2.20', ['tacacs']), target('192.0.2.21', ['tacacs', 'radius'])];
  // Nothing could stand beside the first address's lines: they are all commented.
  for (const vendor of ['huawei', 'h3c', 'juniper', 'f5']) {
    const later = second(vendor, two, 'tacacs');
    assert.ok(later.command.split('\n').every((line) => line.startsWith('# ')), `${vendor}: every line commented`);
    // A BIG-IP sends from whatever reaches the platform: its block names no source address.
    if (vendor !== 'f5') assert.ok(later.command.includes('source-ip 192.0.2.21') || later.command.includes('source-address 192.0.2.21'), `${vendor}: the lines are this address's`);
    assert.ok(later.notes.includes('The device uses {earlier} for {protocol} at a time: these lines stand as the alternative. To send from this address instead, take the comment character off them and put it on the lines of {earlier}.'), `${vendor} note`);
    // The first address's block stands as written: its first line is a command, and its source address is on record uncommented.
    assert.doesNotMatch(blocksOf(vendor, two)[0].command, /^[!#]/, `${vendor}: the first address stands`);
    if (vendor !== 'f5') assert.match(blocksOf(vendor, two)[0].command, /source-(?:ip|address) 192\.0\.2\.20\n/, `${vendor}: the first address is this device's`);
  }
  // The second address's RADIUS is the only one: nothing stands before it.
  assert.match(block('huawei', two, 'radius').command, /^radius-server template halocta-192-0-2-21\n/);
  assert.match(block('juniper', two, 'radius').command, /^set system radius-server 192.0.2.10 secret "RADIUS-KEY"\n/);
  // An ASA's server groups can stand beside each other: only the method lists are left out.
  const asa = second('cisco-asa', two, 'tacacs');
  assert.match(asa.command, /^aaa-server HALOCTA-192-0-2-21 protocol tacacs\+\naaa-server HALOCTA-192-0-2-21 \(<interface>\) host 192.0.2.10\n key TACACS-KEY\n timeout 5\n/);
  assert.ok(asa.command.split('\n').slice(4).every((line) => line.startsWith('! ')));
  assert.match(asa.command, /\n! no aaa authentication ssh console LOCAL\n/);
  assert.ok(asa.notes.some((note) => note.startsWith('The device uses {earlier} for {protocol} at a time: the lines commented here switch to this address.')));
  // A FortiGate administrator is in one remote group: the first address's.
  const fortigate = second('fortinet', two, 'tacacs');
  assert.ok(!fortigate.command.includes('config system admin'));
  assert.match(fortigate.command, /^config user tacacs\+\n    edit "halocta-192-0-2-21"\n/);
  assert.ok(fortigate.notes.includes('Administrators log in through {earlier}: to have them come from this address instead, set remote-group to {group} in the administrator\'s configuration.'));
  assert.match(fortigate.command, /edit "Halocta-TACACS-192-0-2-21"/);
});

test('a long address keeps the object names short enough for every platform', () => {
  const two = [target('2001:db8:85a3:8a2e:370:7334:1:20', ['tacacs']), target('192.0.2.21', ['tacacs'])];
  const { command } = vendorGuide('cisco', two, server).targets[0].blocks[0];
  const name = command.split('\n')[2].split(' ')[2];
  assert.ok(name.startsWith('HALOCTA-'), name);
  assert.ok(name.length <= 31, `${name} is ${name.length} characters`);
  assert.match(command, new RegExp(`\\naaa group server tacacs\\+ ${name}\\n`));
  assert.ok(second('cisco', two, 'tacacs').command.includes(`aaa authentication login default group ${name} group HALOCTA-192-0-2-21 local`));
});
