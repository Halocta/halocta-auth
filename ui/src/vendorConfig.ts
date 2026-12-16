// vendorConfig is what an administrator pastes on a device so that it sends
// its RADIUS and TACACS+ requests to the platform from one of its
// authentication addresses: the commands for the device's platform, for each
// address, for the protocols that address serves.
//
// The commands are ASCII and ready to paste. What is the administrator's to
// put in stands between angle brackets (<interface>) or is a key placeholder
// (RADIUS-KEY); the notes beside a block say what each one is, and are
// written from what the block contains. A command behind a comment character
// is an alternative, left out on purpose.
//
// A device with several authentication addresses has a server object of its
// own for each. Where the platform's method lists take several server groups
// (Cisco IOS, NX-OS) every address is configured and the device tries them
// in turn. Where it uses one address for a protocol at a time, the first
// address's lines stand and a later address's are commented as the
// alternative.

export type Protocol = "radius" | "tacacs";

export type VendorTarget = {
  ip: string; // the authentication address as the editor holds it
  description: string;
  vdom: string; // the VDOM, VRF or VPN instance the address lives in, when known
  protocols: Protocol[];
  radiusKey: boolean; // a RADIUS secret is on record for this address
  tacacsKey: boolean;
};

// A block's notes are said in English and hold {ip}, {vdom}, {protocol},
// {earlier} and {group} for what is filled in where they are shown.
export type VendorBlock = {
  protocol: Protocol;
  command: string;
  notes: string[];
  group?: string;
  earlier?: string; // the address in use, where this block is the alternative
};
export type VendorGuide = {
  platform: string;
  targets: { target: VendorTarget; blocks: VendorBlock[] }[];
  notes: string[];
};

// A device without an identified platform must never receive IOS commands.
const PORTAL_PLATFORMS = ["aruba", "unifi", "ruijie", "cisco-wlc"];
const PLATFORMS = ["cisco", "cisco-nxos", "cisco-asa", "huawei", "h3c", "juniper", "fortinet", "f5"];

export function platformOf(vendor: string): string {
  const v = vendor.trim().toLowerCase();
  if (v === "fortigate") return "fortinet";
  if (v === "cisco-ios") return "cisco";
  if (v === "nxos") return "cisco-nxos";
  if (v === "huawei-vrp") return "huawei";
  if (v === "aruba-instant") return "aruba";
  if (v === "ubiquiti") return "unifi";
  if (v.startsWith("junos")) return "juniper";
  return PLATFORMS.includes(v) || PORTAL_PLATFORMS.includes(v) ? v : "";
}

// host: the address an entry names — itself, or itself under a mask that
// leaves it one address (/32, /128) — and "" for a network.
function host(ip: string): string {
  const value = ip.trim().replace(/\/(32|128)$/, "");
  return value && !value.includes("/") ? value : "";
}

// The address an entry stands for in a name: the address, or the network as
// it is written.
const named = (ip: string) => host(ip) || ip.trim();

type Plan = {
  server: string;
  name: string; // the server object's name for this address
  ip: string;
  vdom: string;
  both: boolean; // the address serves RADIUS as well as TACACS+
  many: boolean; // the device has several authentication addresses
  protocol: Protocol;
  // The server groups of every address serving the protocol, in their order —
  // what a method list names where it takes several.
  groups: string[];
  // An earlier address is the one in use for the protocol: what is left out
  // on a platform that uses one address for a protocol at a time. Nothing is
  // left out where the method lists take several groups.
  alternative: boolean;
  earlier: string; // that address
};

type PlanOf = (protocol: Protocol) => Plan;

type Draft = {
  protocol: Protocol;
  command: string;
  notes?: string[];
  group?: string; // the user group the block names, for a note to speak of
};
type Drafts = Partial<Record<Protocol, Draft>>;

const serves = (t: VendorTarget, protocol: Protocol) => t.protocols.includes(protocol);

// The name the platform's objects take on the device: the plain one for a
// device with one address, the address added where there are several, so that
// each has a server object of its own. The address is kept to its last 23
// characters, for the platforms that limit the name.
function objectName(lower: boolean, many: boolean, ip: string): string {
  const digits = ip.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return (lower ? "halocta" : "HALOCTA") + (many ? "-" + digits.slice(-23) : "");
}

const source = (p: Plan) => p.ip || "<source address>";
const vrf = (p: Plan) => (p.vdom ? `\n ip vrf forwarding ${p.vdom}` : "");
const useVrf = (p: Plan) => (p.vdom ? `\n use-vrf ${p.vdom}` : "");

// What the notes beside a block say on behalf of every platform.
const AAA_ON = "aaa new-model is needed once; when AAA is already on, the line changes nothing.";
const IN_TURN =
  "The method lists name every address, in their order: when the first cannot be reached, the device tries the next.";
const SWITCH =
  "The device uses {earlier} for {protocol} at a time: these lines stand as the alternative. To send from this address instead, take the comment character off them and put it on the lines of {earlier}.";
const SWITCH_LINES =
  "The device uses {earlier} for {protocol} at a time: the lines commented here switch to this address. To use it, take the comment character off them and put it on the lines of {earlier}.";

// pasted: a block as it is pasted. Where an earlier address is the one in
// use for the protocol and none of this one's lines could stand beside it,
// every line is commented: the alternative.
const pasted = (command: string, p: Plan): string =>
  p.alternative ? command.split("\n").map((line) => "# " + line).join("\n") : command;

// The Cisco server groups of every address serving the protocol, as a method
// list names them.
const groups = (p: Plan) => p.groups.map((name) => "group " + name).join(" ");

// ─── Cisco IOS / IOS-XE ───

function ciscoIOS(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  if (serves(t, "tacacs")) {
    const p = plan("tacacs");
    out.tacacs = {
      protocol: "tacacs",
      command: `aaa new-model
!
tacacs server ${p.name}
 address ipv4 ${p.server}
 key TACACS-KEY
 timeout 5
!
aaa group server tacacs+ ${p.name}
 server name ${p.name}
 ip tacacs source-interface <interface>${vrf(p)}
!
aaa authentication login default ${groups(p)} local
aaa authorization exec default ${groups(p)} local
aaa authorization commands 15 default ${groups(p)} local
aaa accounting exec default start-stop ${groups(p)}
aaa accounting commands 1 default start-stop ${groups(p)}
aaa accounting commands 15 default start-stop ${groups(p)}`,
      notes: [AAA_ON, ...(p.many ? [IN_TURN] : [])],
    };
  }
  if (serves(t, "radius")) {
    const p = plan("radius");
    out.radius = {
      protocol: "radius",
      command: `aaa new-model
!
radius server ${p.name}
 address ipv4 ${p.server} auth-port 1812 acct-port 1813
 key RADIUS-KEY
 timeout 5
 retransmit 2
!
aaa group server radius ${p.name}
 server name ${p.name}
 ip radius source-interface <interface>${vrf(p)}
!
! 802.1X and MAC authentication
aaa authentication dot1x default ${groups(p)}
aaa authorization network default ${groups(p)}
aaa accounting dot1x default start-stop ${groups(p)}
aaa accounting network default start-stop ${groups(p)}
!
! Administrator login over SSH
${p.both ? "!" : ""}aaa authentication login default ${groups(p)} local`,
      notes: [
        "Keep the 802.1X lines only where the device authenticates network access by RADIUS.",
        AAA_ON,
        ...(p.many ? [IN_TURN] : []),
      ],
    };
  }
  return out;
}

// ─── Cisco NX-OS ───

function ciscoNXOS(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  // An NX-OS method list takes the group names in a row, and falls back to
  // the local accounts by itself.
  const listed = (p: Plan) => p.groups.join(" ");
  if (serves(t, "tacacs")) {
    const p = plan("tacacs");
    out.tacacs = {
      protocol: "tacacs",
      command: `feature tacacs+
tacacs-server host ${p.server} key TACACS-KEY
tacacs-server timeout 5
aaa group server tacacs+ ${p.name}
 server ${p.server}
 source-interface <interface>${useVrf(p)}
aaa authentication login default group ${listed(p)}
aaa authorization commands default group ${listed(p)} local
aaa accounting exec default start-stop group ${listed(p)}
aaa accounting commands 15 default start-stop group ${listed(p)}`,
      notes: p.many ? [IN_TURN] : [],
    };
  }
  if (serves(t, "radius")) {
    const p = plan("radius");
    out.radius = {
      protocol: "radius",
      command: `feature radius
radius-server host ${p.server} key RADIUS-KEY auth-port 1812 acct-port 1813 authentication accounting
radius-server timeout 5
aaa group server radius ${p.name}
 server ${p.server}
 source-interface <interface>${useVrf(p)}
aaa authentication dot1x default group ${listed(p)}
! Administrator login
${p.both ? "! " : ""}aaa authentication login default group ${listed(p)}`,
      notes: p.many ? [IN_TURN] : [],
    };
  }
  return out;
}

// ─── Cisco ASA ───

function ciscoASA(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  if (serves(t, "tacacs")) {
    const p = plan("tacacs");
    // The method lists say which server group the device goes to: where an
    // earlier address is in use, they are commented here.
    const use = (line: string) => (p.alternative ? "! " + line : line);
    out.tacacs = {
      protocol: "tacacs",
      command: [
        `aaa-server ${p.name} protocol tacacs+`,
        `aaa-server ${p.name} (<interface>) host ${p.server}`,
        " key TACACS-KEY",
        " timeout 5",
        use(`aaa accounting ssh console ${p.name}`),
        use(`aaa accounting enable console ${p.name}`),
        use(`aaa accounting command ${p.name}`),
        use(`aaa authorization command ${p.name} LOCAL`),
        use("aaa authorization exec authentication-server auto-enable"),
        use("no aaa authentication ssh console LOCAL"),
        use(`aaa authentication ssh console ${p.name} LOCAL`),
      ].join("\n"),
      notes: p.alternative ? [SWITCH_LINES] : [],
    };
  }
  if (serves(t, "radius")) {
    const p = plan("radius");
    // An ASA names the server groups of both protocols in one list: where an
    // address serves both, its RADIUS group says so in its name.
    const name = p.name + (p.both ? "-RADIUS" : "");
    const use = (line: string) => (p.alternative ? "! " + line : line);
    out.radius = {
      protocol: "radius",
      command: [
        `aaa-server ${name} protocol radius`,
        `aaa-server ${name} (<interface>) host ${p.server}`,
        " key RADIUS-KEY",
        " authentication-port 1812",
        " accounting-port 1813",
        " timeout 5",
        "!",
        "! Administrator login over SSH",
        `${p.both || p.alternative ? "! " : ""}aaa authentication ssh console ${name} LOCAL`,
        "!",
        "! SSL VPN and AnyConnect: the connection profile in use",
        use("tunnel-group <profile> general-attributes"),
        use(` authentication-server-group ${name}`),
        use(` accounting-server-group ${name}`),
      ].join("\n"),
      notes: [
        "Leave the tunnel-group part out where the device does not terminate remote-access VPN.",
        ...(p.alternative ? [SWITCH_LINES] : []),
      ],
    };
  }
  return out;
}

// ─── Huawei VRP ───

function huawei(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  if (serves(t, "tacacs")) {
    const p = plan("tacacs");
    out.tacacs = {
      protocol: "tacacs",
      command: pasted(
        [
          "hwtacacs enable",
          `hwtacacs server template ${p.name}`,
          ` hwtacacs server authentication ${p.server}`,
          ` hwtacacs server authorization ${p.server}`,
          ` hwtacacs server accounting ${p.server}`,
          ` hwtacacs server source-ip ${source(p)}`,
          ...(p.vdom ? [` hwtacacs server vpn-instance ${p.vdom}`] : []),
          " hwtacacs server shared-key cipher TACACS-KEY",
          "quit",
          "aaa",
          " authentication-scheme tacacs",
          "  authentication-mode hwtacacs local",
          " authorization-scheme tacacs",
          "  authorization-mode hwtacacs local",
          "  authorization-cmd 3 hwtacacs",
          " accounting-scheme tacacs",
          "  accounting-mode hwtacacs",
          "  recording-scheme halocta-rec",
          `  recording-mode hwtacacs ${p.name}`,
          "  cmd recording-scheme halocta-rec",
          " domain default_admin",
          "  authentication-scheme tacacs",
          "  accounting-scheme tacacs",
          "  authorization-scheme tacacs",
          `  hwtacacs server ${p.name}`,
          "quit",
          "commit",
          "#",
          "# S series (VRP V200R005 and earlier) take the older syntax:",
          `# hwtacacs-server template ${p.name}`,
          `#  hwtacacs-server authentication ${p.server} shared-key cipher TACACS-KEY`,
          `#  hwtacacs-server authorization ${p.server} shared-key cipher TACACS-KEY`,
          `#  hwtacacs-server accounting ${p.server} shared-key cipher TACACS-KEY`,
          "# aaa",
          "#  authorization-scheme tacacs",
          "#   authorization-mode hwtacacs local",
          "#   authorization-cmd 15 hwtacacs",
        ].join("\n"),
        p,
      ),
      notes: p.alternative ? [SWITCH] : [],
    };
  }
  if (serves(t, "radius")) {
    const p = plan("radius");
    // domain default is for users of the network; default_admin for
    // administrators — left out where TACACS+ logs them in.
    const mark = p.both ? "#" : "";
    out.radius = {
      protocol: "radius",
      command: pasted(
        [
          `radius-server template ${p.name}`,
          ` radius-server authentication ${p.server} 1812`,
          ` radius-server accounting ${p.server} 1813`,
          " radius-server shared-key cipher RADIUS-KEY",
          // The address the device sends from is the one on record; a network
          // entry leaves the interface to the administrator.
          p.ip ? ` radius-server source ip ${p.ip}` : " radius-server source interface <interface>",
          ...(p.vdom ? [` radius-server vpn-instance ${p.vdom}`] : []),
          " radius-server retransmit 2",
          "quit",
          "aaa",
          ` authentication-scheme ${p.name}`,
          "  authentication-mode radius",
          ` accounting-scheme ${p.name}`,
          "  accounting-mode radius",
          " domain default",
          `  authentication-scheme ${p.name}`,
          `  accounting-scheme ${p.name}`,
          `  radius-server ${p.name}`,
          `${mark} domain default_admin`,
          `${mark}  authentication-scheme ${p.name}`,
          `${mark}  accounting-scheme ${p.name}`,
          `${mark}  radius-server ${p.name}`,
          "quit",
          "dot1x enable",
        ].join("\n"),
        p,
      ),
      notes: [
        "domain default is for users authenticating network access (802.1X, MAC authentication); domain default_admin is for administrators logging in to the device.",
        ...(p.alternative ? [SWITCH] : []),
      ],
    };
  }
  return out;
}

// ─── H3C Comware ───

function h3c(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  // A server is reached through a VPN instance by naming it on the server's
  // line, after the port.
  const vpn = (p: Plan, port: string) => (p.vdom ? ` ${port} vpn-instance ${p.vdom}` : "");
  if (serves(t, "tacacs")) {
    const p = plan("tacacs");
    out.tacacs = {
      protocol: "tacacs",
      command: pasted(
        [
          `hwtacacs scheme ${p.name}`,
          ` primary authentication ${p.server}${vpn(p, "49")}`,
          ` primary authorization ${p.server}${vpn(p, "49")}`,
          ` primary accounting ${p.server}${vpn(p, "49")}`,
          " key authentication cipher TACACS-KEY",
          " key authorization cipher TACACS-KEY",
          " key accounting cipher TACACS-KEY",
          ` source-ip ${source(p)}`,
          "quit",
          "domain system",
          ` authentication login hwtacacs-scheme ${p.name} local`,
          ` authorization login hwtacacs-scheme ${p.name} local`,
          ` authorization command hwtacacs-scheme ${p.name} local`,
          ` accounting login hwtacacs-scheme ${p.name}`,
          ` accounting command hwtacacs-scheme ${p.name}`,
        ].join("\n"),
        p,
      ),
      notes: p.alternative ? [SWITCH] : [],
    };
  }
  if (serves(t, "radius")) {
    const p = plan("radius");
    out.radius = {
      protocol: "radius",
      command: pasted(
        [
          `radius scheme ${p.name}`,
          ` primary authentication ${p.server}${vpn(p, "1812")}`,
          ` primary accounting ${p.server}${vpn(p, "1813")}`,
          " key authentication cipher RADIUS-KEY",
          " key accounting cipher RADIUS-KEY",
          ` source-ip ${source(p)}`,
          "quit",
          "domain system",
          ` authentication lan-access radius-scheme ${p.name} local`,
          ` accounting lan-access radius-scheme ${p.name}`,
          "#",
          "# Administrator login over SSH",
          `${p.both ? "#" : ""} authentication login radius-scheme ${p.name} local`,
        ].join("\n"),
        p,
      ),
      notes: [
        "lan-access is for 802.1X and MAC authentication users; the last line is for administrators logging in to the device.",
        ...(p.alternative ? [SWITCH] : []),
      ],
    };
  }
  return out;
}

// ─── Juniper Junos ───

function juniper(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  // Junos knows a server by its address: one address to send from, and one
  // port, for each.
  const lines = (p: Plan, kind: string, port: string, key: string) => [
    `set system ${kind} ${p.server} secret "${key}"`,
    `set system ${kind} ${p.server} source-address ${source(p)}`,
    `set system ${kind} ${p.server} port ${port}`,
    ...(p.vdom ? [`set system ${kind} ${p.server} routing-instance ${p.vdom}`] : []),
  ];
  if (serves(t, "tacacs")) {
    const p = plan("tacacs");
    out.tacacs = {
      protocol: "tacacs",
      command: pasted(
        [
          ...lines(p, "tacplus-server", "49", "TACACS-KEY"),
          "set system authentication-order [ tacplus password ]",
          "set system accounting events [ login change-log interactive-commands ]",
          `set system accounting destination tacplus server ${p.server}`,
        ].join("\n"),
        p,
      ),
      notes: p.alternative ? [SWITCH] : [],
    };
  }
  if (serves(t, "radius")) {
    const p = plan("radius");
    out.radius = {
      protocol: "radius",
      command: pasted(
        [
          ...lines(p, "radius-server", "1812", "RADIUS-KEY"),
          `set system authentication-order [ ${p.both ? "tacplus " : ""}radius password ]`,
        ].join("\n"),
        p,
      ),
      notes: [
        "These lines are for administrators logging in to the device; 802.1X on EX, QFX and MX switches names the same server under protocols dot1x.",
        ...(p.alternative ? [SWITCH] : []),
      ],
    };
  }
  return out;
}

// ─── FortiGate ───

function fortinet(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  // Server objects belong to a VDOM: the block says which one on record, and
  // leaves it again, so that the next block starts where it should. The
  // administrator belongs to none, and is configured in the global context.
  const enter = (p: Plan) => (p.vdom ? `config vdom\n    edit ${p.vdom}\n` : "");
  const leave = (p: Plan) => (p.vdom ? "\nend" : "");
  const named = (p: Plan, kind: string) => `Halocta-${kind}${p.many ? "-" + p.name.slice("halocta-".length) : ""}`;
  // With one address the FortiGate sends from the address of the outgoing
  // interface, which is the one on record; with several each is said.
  const src = (p: Plan) => (p.many ? `\n        set source-ip ${source(p)}` : "");
  const sourceNote = (p: Plan) =>
    p.many ? ["source-ip needs FortiOS 7.0 or later; without it the FortiGate sends from the address of the outgoing interface."] : [];
  if (serves(t, "tacacs")) {
    const p = plan("tacacs");
    // An administrator is in one remote group: the first address's.
    const admin = p.alternative
      ? ""
      : `config system admin
    edit <admin>
        set accprofile-override enable
        set remote-group "${named(p, "TACACS")}"
    next
end
`;
    out.tacacs = {
      protocol: "tacacs",
      group: named(p, "TACACS"),
      command: `${admin}${enter(p)}config user tacacs+
    edit "${p.name}"
        set authorization enable
        set authen-type pap
        set server "${p.server}"
        set key TACACS-KEY${src(p)}
    next
end
config user group
    edit "${named(p, "TACACS")}"
        set member "${p.name}"
    next
end${leave(p)}`,
      notes: [
        ...(p.alternative
          ? ["Administrators log in through {earlier}: to have them come from this address instead, set remote-group to {group} in the administrator's configuration."]
          : []),
        ...sourceNote(p),
      ],
    };
  }
  if (serves(t, "radius")) {
    const p = plan("radius");
    out.radius = {
      protocol: "radius",
      group: named(p, "RADIUS"),
      command: `${enter(p)}config user radius
    edit "${p.name}"
        set server "${p.server}"
        set secret RADIUS-KEY
        set auth-type auto
        set timeout 5${src(p)}
    next
end
config user group
    edit "${named(p, "RADIUS")}"
        set member "${p.name}"
    next
end${leave(p)}`,
      notes: [
        "auth-type auto suits PAP; set ms_chap_v2 where the identity source answers MS-CHAPv2.",
        "SSL VPN, 802.1X and wireless guests authenticate by the user group: choose {group} there.",
        ...sourceNote(p),
      ],
    };
  }
  return out;
}

// ─── F5 BIG-IP ───

function f5(t: VendorTarget, plan: PlanOf): Drafts {
  const out: Drafts = {};
  // One system-auth configuration serves the BIG-IP: one address to send
  // from.
  const role = [
    "Administrators get the rights of a remote role: map the group or attributes the platform answers (F5-LTM-User-Role) with auth remote-role.",
  ];
  if (serves(t, "tacacs"))
    out.tacacs = {
      protocol: "tacacs",
      command: pasted(
        [
          `tmsh create auth tacacs system-auth protocol ip secret TACACS-KEY servers add { ${plan("tacacs").server} }`,
          "tmsh modify auth source { type tacacs }",
          "tmsh save sys config",
        ].join("\n"),
        plan("tacacs"),
      ),
      notes: [...role, ...(plan("tacacs").alternative ? [SWITCH] : [])],
    };
  if (serves(t, "radius"))
    out.radius = {
      protocol: "radius",
      command: pasted(
        [
          `tmsh create auth radius-server ${plan("radius").name.toLowerCase()} server ${plan("radius").server} secret RADIUS-KEY`,
          `tmsh create auth radius system-auth servers add { ${plan("radius").name.toLowerCase()} }`,
          "tmsh modify auth source { type radius }",
          "tmsh save sys config",
        ].join("\n"),
        plan("radius"),
      ),
      notes: [...role, ...(plan("radius").alternative ? [SWITCH] : [])],
    };
  return out;
}

const WRITERS: Record<string, (t: VendorTarget, plan: PlanOf) => Drafts> = {
  cisco: ciscoIOS,
  "cisco-nxos": ciscoNXOS,
  "cisco-asa": ciscoASA,
  huawei,
  h3c,
  juniper,
  fortinet,
  f5,
};

// blockNotes says what a block leaves to the administrator, read off the
// block itself, then what is particular to it.
function blockNotes(target: VendorTarget, plan: Plan, draft: Draft): string[] {
  const { command, protocol } = draft;
  const said: string[] = [];
  if (command.includes("(<interface>)"))
    said.push("Replace <interface> with the name of the interface whose address is {ip}: the device sends from the interface named here.");
  else if (command.includes("<interface>"))
    said.push("Replace <interface> with the interface whose address is {ip}: the platform knows this device by that address.");
  if (command.includes("<source address>"))
    said.push("Replace <source address> with the address the device sends this address's requests from.");
  if (command.includes("<profile>")) said.push("Replace <profile> with the connection profile remote users connect by.");
  if (command.includes("<admin>")) said.push("Replace <admin> with the remote administrator that logs in by TACACS+.");
  if (command.includes("RADIUS-KEY"))
    said.push(
      target.radiusKey
        ? "Replace RADIUS-KEY with this address's RADIUS secret."
        : "This address has no RADIUS secret yet: enter one under General information.",
    );
  if (command.includes("TACACS-KEY"))
    said.push(
      target.tacacsKey
        ? "Replace TACACS-KEY with this address's TACACS+ key."
        : "This address has no TACACS+ key yet: enter one under General information.",
    );
  if (plan.vdom && command.includes(plan.vdom))
    said.push("{vdom} is the VDOM or VRF on record for this address; change it where the device names it differently.");
  if (protocol === "radius" && plan.both)
    said.push("Administrators log in to this device by TACACS+: the commented line is for logging in by RADIUS instead.");
  return [...said, ...(draft.notes ?? [])];
}

// vendorGuide is the configuration for each of a device's authentication
// addresses that has an address and serves a protocol, in their order.
export function vendorGuide(vendor: string, targets: VendorTarget[], server: string): VendorGuide {
  const platform = platformOf(vendor);
  if (!platform || PORTAL_PLATFORMS.includes(platform)) return {platform, notes: [], targets: []};
  const write = WRITERS[platform];
  const served = targets.filter((target) => target.ip.trim() && target.protocols.length > 0);
  const many = served.length > 1;
  const lower = ["huawei", "h3c", "fortinet"].includes(platform);
  const names = served.map((target) => objectName(lower, many, named(target.ip)));
  return {
    platform,
    notes: PLATFORM_NOTES[platform] ?? [],
    targets: served.map((target, at) => {
      const plan: PlanOf = (protocol) => {
        // The addresses that serve the protocol: the first is the one in
        // use where the platform uses one at a time.
        const using = served.filter((other) => serves(other, protocol));
        return {
          server: server.trim() || "<AAA_SERVER>",
          name: names[at],
          ip: host(target.ip),
          vdom: target.vdom.trim(),
          both: serves(target, "radius") && serves(target, "tacacs"),
          many,
          protocol,
          groups: using.map((other) => names[served.indexOf(other)]),
          alternative: using[0] !== target,
          earlier: named(using[0].ip),
        };
      };
      const drafts = write(target, plan);
      return {
        target,
        blocks: [drafts.tacacs, drafts.radius]
          .filter((draft): draft is Draft => !!draft)
          .map((draft) => {
            const p = plan(draft.protocol);
            return { ...draft, earlier: p.alternative ? p.earlier : undefined, notes: blockNotes(target, p, draft) };
          }),
      };
    }),
  };
}

// What to look out for on each platform once the configuration is on, keyed
// by platform.
const PLATFORM_NOTES: Record<string, string[]> = {
  cisco: [
    "The local account lets you in when the platform cannot be reached. When the platform refuses a login the device does not fall back to it, so an emergency account belongs on the platform as well.",
    "Without “aaa authorization commands 15” the command rules have no effect.",
    "Level-1 commands are neither authorized nor accounted unless “aaa authorization commands 1” and “aaa accounting commands 1” are configured too; then let enable and exit through in the command rule group, or lower-level users cannot reach privileged mode.",
  ],
  "cisco-nxos": [
    "The authentication method list takes the group alone; “group HALOCTA local” is refused. When the platform cannot be reached the device falls back to its local accounts.",
    "Accounting method lists take no local fallback.",
    "Users logging in are given the network-operator role: network-admin is not subject to command authorization, so it is not given out.",
  ],
  "cisco-asa": [
    "(<interface>) is the interface the device reaches the platform through: change it to yours.",
    "A method list holds one entry per method. Adding HALOCTA where LOCAL already stands is refused with “Range already exists” and the command is ignored: take the old entry off first.",
    "“aaa authorization exec” takes no server group, only authentication-server. With auto-enable, a user the platform answers priv-lvl 15 for lands in privileged mode under their own name; without it every user lands at level 1.",
    "The order matters: accounting and authorization first, the login authentication last. Keep a local session open as the way back until a TACACS+ login has worked, and do not write memory before that.",
    "When the platform cannot be reached the local admin still logs in and reaches privileged mode. Once the platform is back the device takes a while to use it again (reactivation-mode depletion, deadtime 10); “test aaa-server authentication HALOCTA host <server> username <user> password <password>” tells whether the platform itself answers.",
    "Command accounting does not report show commands. With “aaa accounting enable console” on, entering and leaving privileged mode are reported as well, on line 0.",
    "terminal pager and enable are not in the command rules by default: let them through in the command rule group when they are needed.",
  ],
  huawei: [
    "Command accounting goes through a recording scheme (recording-scheme with cmd recording-scheme): this version has no accounting-cmd command.",
    "Without authorization-cmd the device authorizes no command by command, and level-3 users are not held to the command rules at all.",
    "A user the platform answers priv-lvl 3 or above for gets level 3 on the device: that is why authorization-cmd 3 is configured.",
    "The local management account is level 3 too: when the platform cannot be reached it can log in but run no command. Keep an emergency account at another level, 15 for instance.",
    "When the platform refuses a login the device does not fall back to local authentication, so the emergency account belongs on the platform as well.",
    "The device sends the user name with its domain (user@default_admin); the platform matches on the name without the suffix.",
  ],
  h3c: [
    "The domain lines give login users the scheme with a local fallback: without “local” a device that cannot reach the platform lets no one in.",
    "Command authorization and accounting are their own lines (authorization command, accounting command): without them the command rules have no effect.",
    "Comware 5 writes the scheme as “hwtacacs-server” in one word and binds the domain with “authentication default”.",
  ],
  juniper: [
    "When the platform cannot be reached the device falls back to the local password, and it does so when the platform refuses a login as well: the emergency account belongs on the platform too.",
    "Commands are authorized by the platform only while interactive commands are accounted to the TACACS+ server: the accounting lines above are what makes command rules hold.",
    "source-address is one of the device's own addresses: with routing instances, it is the one that reaches the platform.",
  ],
  fortinet: [
    "A remote administrator gets the profile the platform answers only with accprofile-override enable and the remote group; otherwise the profile of the local administrator applies.",
    "The policy for this device is to answer a TACACS+ login with a profile that carries admin_prof: FortiGate takes the profile from that argument.",
    "TACACS+ and RADIUS server objects belong to a VDOM: a device with several is configured in each of them.",
    "auth-type is to match the identity source: pap for PAP, ms_chap_v2 for MS-CHAPv2.",
  ],
  f5: [
    "Administrators get the rights of a remote role: map the group or attributes the platform answers (F5-LTM-User-Role) with auth remote-role.",
    "Keep a local administrator session open until a remote login has worked.",
  ],
};
