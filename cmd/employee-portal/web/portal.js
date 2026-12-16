const el = (id) => document.getElementById(id);
const api = "/employee/api/";
const ssoFlow = new URLSearchParams(location.search).get("sso");
const continuingSSO =
  typeof ssoFlow === "string" && /^[A-Za-z0-9_-]{43}$/.test(ssoFlow);

if (continuingSSO) {
  document.title = "应用登录 · Halocta Portal";
  document.querySelector(".entry-copy h1").textContent = "登录企业应用";
  document.querySelector(".entry-copy p:last-child").textContent = "使用获准访问该应用的账号登录。";
  document.querySelectorAll(".ssid-tag").forEach(tag => tag.hidden=true);
  el("open-qr").hidden = true;
}
const preferred = /Android/i.test(navigator.userAgent) ? "android" : "apple";
let checkingCode = false,
  editing = null,
  currentUser = "";
const platforms = { apple: "Apple", android: "Android" };
const fmtDate = (v, clock = false) =>
  new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    ...(clock ? { hour: "2-digit", minute: "2-digit", hour12: false } : {}),
  }).format(new Date(v));
function text(tag, content, cls = "") {
  const n = document.createElement(tag);
  n.textContent = content;
  if (cls) n.className = cls;
  return n;
}
function action(label, fn) {
  const b = text("button", label, "text");
  b.type = "button";
  b.onclick = fn;
  return b;
}
let adfsSource="";
const sections = {
  apps: ["应用目录", "打开此账号获准使用的企业应用。"],
  devices: ["我的设备", "为设备领取无线证书，或管理已登记设备的接入权限。"],
  events: ["接入记录", "查看本人近期的门户活动和网络认证结果。"],
  identity: ["账号信息", "查看此账号的目录和本次登录使用的认证方式。"],
};
let available = [];
let activity = [];
let homeVersion = 0;
function showSection(focus = false) {
  if (!currentUser || !available.length) return;
  const requested = location.hash.slice(1).replace(/-card$/, "");
  const selected = available.includes(requested) ? requested : available[0];
  for (const name of Object.keys(sections)) {
    const link = el(name + "-nav");
    link.hidden = !available.includes(name);
    if (name === selected) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
    el(name + "-card").hidden = name !== selected;
  }
  el("page-head").dataset.panel = selected;
  el("page-title").textContent = sections[selected][0];
  el("page-desc").textContent = sections[selected][1];
  document.title = sections[selected][0] + " · 员工门户";
  if (focus) el("page-title").focus({preventScroll:true});
}
window.addEventListener("hashchange", () => showSection(true));
el("desk-nav").addEventListener("click", (event) => {
  const link = event.target.closest("a");
  if (!link || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
  event.preventDefault();
  if (location.hash !== link.hash) history.pushState(null, "", link.hash);
  showSection(true);
});
function maskPassword(show = false) {
  el("password").type = show ? "text" : "password";
  el("reveal").textContent = show ? "隐藏" : "显示";
  el("reveal").setAttribute("aria-label", show ? "隐藏密码" : "显示密码");
  el("reveal").setAttribute("aria-pressed", String(show));
}
el("reveal").onclick = () => maskPassword(el("password").type === "password");
function loginMethod(){
  const federated=Boolean(adfsSource)&&el("source").value===adfsSource&&!checkingCode;
  el("adfs-signin").hidden=!federated;
  el("signin").hidden=federated;
  el("user").closest("label").hidden = el("password-field").hidden = federated;
  el("user").disabled = el("password").disabled = federated || checkingCode;
}
el("source").onchange=loginMethod;
el("adfs-signin").onclick=()=>location.assign("/employee/federation/adfs/start"+(continuingSSO?"?sso="+encodeURIComponent(ssoFlow):""));
function step(code) {
  checkingCode = code;
  maskPassword();
  el("password-step").hidden = code;
  el("code-step").hidden = !code;
  el("source").disabled = el("user").disabled = el("password").disabled = code;
  el("otp").disabled = !code;
  el("otp").required = code;
  el("otp").value = "";
  el("login-title").textContent = code ? "验证身份" : continuingSSO ? "应用登录" : "员工登录";
  el("login-hint").textContent = code
    ? "请输入验证器中为此工作账号显示的六位数字。"
    : el("source").options.length > 1 ? "选择账号目录，然后使用工作账号登录。" : "使用工作账号继续。";
  el("signin").textContent = code ? "验证并登录" : continuingSSO ? "登录应用" : "登录门户";
  el("back").hidden = !code;
  el("login-error").textContent = "";
  loginMethod();
  if (code) {
    el("password").value = "";
    el("otp").focus();
  }
}
function loggedOut() {
  currentUser = "";
  homeVersion++;
  activity = [];
  available = [];
  for (const id of ["device-list", "events", "directory", "identity-user", "account", "assurance", "avatar", "desk-error"]) el(id).replaceChildren();
  el("event-filter").value = "";
  el("retry-home").hidden = true;
  catalogVersion++;
  catalog = [];
  el("app-search").value = "";
  el("apps-list").replaceChildren();
  el("desk-nav").hidden = el("apps-card").hidden = el("app-search-box").hidden = true;
  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  el("desk").hidden = el("logout").hidden = true;
  el("entry").hidden = false;
  step(false);
  el("password").value = "";
}
async function send(path, body) {
  const res = await fetch(api + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return res;
}
el("login").onsubmit = async (e) => {
  e.preventDefault();
  el("signin").disabled = true;
  el("login-error").textContent = "";
  try {
    const res = checkingCode
      ? await send("verify", { code: el("otp").value })
      : await send("login", {
          source: el("source").value,
          user: el("user").value.trim(),
          password: el("password").value,
        });
    if (res.status === 428) {
      step(true);
      return;
    }
    if (!res.ok) {
      if (res.status === 410) step(false);
      throw Error((await res.text()).trim());
    }
    el("password").value = el("otp").value = "";
    if (continuingSSO) {
      location.replace(
        "/employee/oidc/resume?flow=" + encodeURIComponent(ssoFlow),
      );
      return;
    }
    history.replaceState(null,"","/employee/" + location.hash);
    await bootstrap();
  } catch (e) {
    el("login-error").textContent = e.message;
  } finally {
    el("signin").disabled = false;
  }
};
el("back").onclick = () => {
  const url=new URL(location.href);url.searchParams.delete("adfs_step");history.replaceState(null,"",url);
  step(false);
  el("password").focus();
};
function drawDevice(d) {
  const wrap = text("div", "", "device"),
    row = text("div", "", "row"),
    title = text("div", ""),
    actions = text("div", "", "device-actions");
  title.append(
    text("strong", d.name),
    text("small", (platforms[d.platform] || d.platform) + " · 有效期至 " + fmtDate(d.expires)),
  );
  const remaining = Date.parse(d.expires) - Date.now();
  const status = d.revoked
    ? "已吊销"
    : remaining <= 0
      ? "已过期"
      : remaining < 2 * 86400000
        ? "即将到期"
        : "有效";
  row.append(
    title,
    text("span", status, status === "有效" ? "status" : status === "即将到期" ? "status warn" : "status danger"),
  );
  wrap.append(row);
  if (!d.revoked) {
    const revoke = action("吊销", () => manage(d, "revoke"));
    revoke.classList.add("danger");
    actions.append(
      action("重新领证", () => setup(d)),
      action("修改名称", () => manage(d, "rename")),
      revoke,
    );
    wrap.append(actions);
  }
  return wrap;
}
function drawEvent(v) {
  const row = text("div", "", "event row"),
    left = text("div", "");
  left.append(
    text("strong", v.label),
    text("small", fmtDate(v.at, true) + (v.site ? " · " + v.site : "")),
  );
  row.append(
    left,
    text(
      "span",
      { success: "成功", denied: "未通过", revoked: "已吊销" }[v.result] ||
        v.result,
      v.result === "success" ? "status" : "status danger",
    ),
  );
  return row;
}
function renderEvents() {
  const filter = el("event-filter").value;
  const visible = filter ? activity.filter(v => v.result === filter) : activity;
  el("event-count").textContent = visible.length + " 条记录";
  const empty = text("div", "", "empty");
  empty.append(text("p", filter ? "没有符合此结果的接入记录。" : "暂无接入记录。"));
  if (filter) empty.append(action("查看全部记录", () => {
    el("event-filter").value = "";
    renderEvents();
    el("event-filter").focus();
  }));
  el("events").replaceChildren(...(visible.length ? visible.map(drawEvent) : [empty]));
}
el("event-filter").onchange = renderEvents;
async function home() {
  if (!currentUser) return;
  const version = ++homeVersion;
  const res = await fetch(api + "home");
  if (version !== homeVersion) return;
  if (res.status === 401) {
    loggedOut();
    el("login-error").textContent = "会话已过期，请重新登录。";
    return;
  }
  if (!res.ok) throw Error("个人工作台暂时无法加载，请刷新重试。");
  const v = await res.json(),
    devices = v.devices || [],
    events = v.events || [];
  if (version !== homeVersion) return;
  activity = events;
  el("directory").textContent = v.source === "local" ? "本地账号" : v.source;
  el("device-list").replaceChildren(
    ...(devices.length
      ? devices.map(drawDevice)
      : [text("p", "还没有设备证书。选择「添加设备」为第一台设备配置无线接入。", "empty")]),
  );
  renderEvents();
  const expiring = devices.filter(
    (d) =>
      !d.revoked &&
      Date.parse(d.expires) > Date.now() &&
      Date.parse(d.expires) < Date.now() + 2 * 86400000,
  ).length;
  el("welcome-info").textContent = expiring
    ? expiring + " 台设备的证书即将到期，请在设备旁选择「重新领证」。"
    : "";
  el("network-note").hidden = !v.networkError;
  el("network-note").textContent = v.networkError
    ? "网络认证记录暂时不可用，下方显示门户活动。"
    : "";
  el("desk-error").textContent = "";
  el("retry-home").hidden = true;
}
let ssoOnly=false;
function reloadHome() {
 if(ssoOnly)return Promise.resolve();
  const request = home(), version = homeVersion;
  return request.catch((e) => {
    if (version !== homeVersion) return;
    el("desk-error").textContent = e.message;
    el("retry-home").hidden = false;
  });
}
async function bootstrap() {
  const res = await fetch(api + "session");
  if (!res.ok) throw Error("无法连接用户目录，请刷新重试。");
  const s = await res.json();
  ssoOnly=Boolean(s.sso_only);
  el("retry-session").hidden = true;
  el("signin").disabled = false;
  if(ssoOnly){
    document.querySelector(".entry-copy h1").textContent="登录企业应用";
    document.querySelector(".entry-copy p:last-child").textContent="使用获准访问该应用的账号登录。";
    el("directory").textContent=s.source||"";
  }
  document.querySelectorAll(".ssid-tag").forEach(tag=>tag.hidden=continuingSSO || ssoOnly || !s.ssid);
  adfsSource=s.adfs_source||"";
  el("source").replaceChildren(
    ...s.sources.map(
      (k) => new Option(k === "local" ? "本地账号" : "域账号 · " + k, k),
    ),
  );
  el("source-label").hidden = s.sources.length < 2;
  document.querySelectorAll(".ssid").forEach((x) => (x.textContent = s.ssid));
  if(new URLSearchParams(location.search).get("adfs_step")==="1"){
    loggedOut();step(true);return;
  }
  if (continuingSSO) {
    loggedOut();
    el("login-hint").textContent = "登录后将返回发起请求的应用。";
    el("user").value = s.user || "";
    return;
  }
  if (!s.user) {
    loggedOut();
    return;
  }
  currentUser = s.user;
  el("entry").hidden = true;
  el("desk").hidden = el("logout").hidden = false;
  el("identity-user").textContent = el("account").textContent = s.user;
  el("avatar").textContent = Array.from(s.user)[0]?.toUpperCase() || "";
  el("directory").textContent = s.source === "local" ? "本地账号" : s.source || "—";
  el("desk-nav").hidden = false;
  available = [...(s.sso ? ["apps"] : []), ...(ssoOnly ? [] : ["devices", "events"]), "identity"];
  el("app-search-box").hidden = !s.sso;
  showSection();
  el("assurance").textContent = s.federated ? (s.second ? "AD FS + 验证器" : "AD FS") : s.second ? "密码 + 验证器" : "账号密码";
  await Promise.all([reloadHome(), s.sso ? loadApps() : Promise.resolve()]);
}
let catalog = [], catalogVersion = 0;
function renderApps() {
  const query = el("app-search").value.trim().toLocaleLowerCase();
  const results = catalog.filter(app => (app.name + " " + new URL(app.url).hostname).toLocaleLowerCase().includes(query));
  const list = el("apps-list");
  el("apps-status").textContent = query ? "找到 " + results.length + " 个应用" : catalog.length + " 个可用应用";
  list.replaceChildren(...results.map(app => {
    const link = document.createElement("a");
    link.className = "app-link";
    link.href = app.url;
    const badge = text("span", "", "app-symbol");
    badge.setAttribute("aria-hidden","true");
    const letters = app.name.trim().match(/^[A-Za-z]{1,2}/)?.[0].toUpperCase() || Array.from(app.name.trim())[0] || "•";
    badge.textContent = letters;
    if(app.icon){
      const image = document.createElement("img");
      image.alt=""; image.width=38; image.height=38; image.src=app.icon;
      image.onerror=()=>image.remove();
      badge.append(image);
    }
    const info = text("span","","app-info");
    info.append(text("strong",app.name),text("small",new URL(app.url).hostname));
    const arrow = text("span","↗","app-arrow"); arrow.setAttribute("aria-hidden","true");
    link.append(badge,info,arrow);
    return link;
  }));
  if (!results.length) {
    const empty=text("div","","app-empty");
    empty.append(text("p",query ? "没有找到匹配的应用。" : "当前账号暂无可用应用。"));
    if(query)empty.append(action("清除搜索",()=>{el("app-search").value="";renderApps();el("app-search").focus()}));
    list.append(empty);
  }
}
el("app-search").addEventListener("input",renderApps);
document.addEventListener("keydown",e=>{
  if(e.key!=="/" || e.ctrlKey || e.metaKey || e.altKey || e.isComposing || e.target.closest("input,textarea,select,[contenteditable],dialog") || el("desk").hidden || el("apps-card").hidden || el("app-search-box").hidden)return;
  e.preventDefault();el("app-search").focus();
});
async function loadApps() {
  const version=++catalogVersion;
  catalog=[];
  el("app-search").disabled=true;
  el("apps-list").replaceChildren();
  el("apps-status").textContent="正在加载应用…";
  try {
    const res=await fetch(api+"applications");
    if(version!==catalogVersion)return;
    if(res.status===401){loggedOut();el("login-error").textContent="会话已过期，请重新登录。";return;}
    if(!res.ok)throw Error();
    const apps=await res.json();
    if(version!==catalogVersion)return;
    catalog=apps;
    el("app-search").disabled=false;
    renderApps();
  } catch {
    if(version!==catalogVersion)return;
    el("apps-status").textContent="";
    const row=text("div","","app-empty");
    row.append(text("p","应用目录暂时无法加载。"),action("重试",loadApps));
    el("apps-list").replaceChildren(row);
  }
}
function updatePlatform() {
  const apple = el("platform").value === "apple";
  el("download").action = api + "download/" + el("platform").value;
  el("details").textContent = apple
    ? "使用 Safari 下载后，在系统设置中安装。设备会在安装时领证，凭据 10 分钟内有效。"
    : "使用 geteduroam 打开配置。文件包含个人凭据，导入后请删除。";
}
function setup(d) {
  el("setup-title").textContent = d ? "重新领取设备证书" : "添加设备";
  el("name").value = d?.name || "";
  el("name").readOnly = !!d;
  el("device-id").value = d?.id || "";
  el("platform").value = d?.platform || preferred;
  el("platform").disabled = !!d;
  el("download-note").textContent = "";
  updatePlatform();
  el("setup").showModal();
}
el("download").onsubmit = async (e) => {
  const apple = el("platform").value === "apple";
  if (apple) {
    el("download-note").textContent =
      "安装并完成领证后，返回工作台刷新即可查看。";
    return;
  }
  e.preventDefault();
  const btn = e.submitter || el("download").querySelector("button.primary");
  btn.disabled = true;
  try {
    const res = await fetch(el("download").action, {
      method: "POST",
      body: new URLSearchParams(new FormData(el("download"))),
    });
    if (!res.ok) throw Error((await res.text()).trim());
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = "Halocta-WiFi.eap-config";
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    el("setup").close();
  } catch (e) {
    el("download-note").textContent = e.message;
  } finally {
    btn.disabled = false;
  }
};
function manage(d, op) {
  editing = { d, op };
  const rename = op === "rename";
  el("new-label").hidden = !rename;
  el("new-name").required = rename;
  el("new-name").value = d.name;
  el("manage-title").textContent = rename ? "修改设备名称" : "吊销设备证书";
  el("manage-hint").textContent = rename
    ? ""
    : d.name + " 的有效证书将加入吊销列表。接入服务器更新并校验该列表后生效。";
  el("save").textContent = rename ? "保存名称" : "确认吊销";
  el("save").className = rename ? "primary" : "primary danger";
  el("manage-error").textContent = "";
  el("manage").showModal();
  if (rename) { el("new-name").focus(); el("new-name").select(); }
  else el("manage").querySelector(".dialog-actions [data-close]").focus();
}
el("manage-form").onsubmit = async (e) => {
  e.preventDefault();
  el("save").disabled = true;
  try {
    const res = await send(
      "devices/" + encodeURIComponent(editing.d.id) + "/" + editing.op,
      { name: el("new-name").value.trim() },
    );
    if (!res.ok) throw Error((await res.text()).trim());
    el("manage").close();
    await reloadHome();
  } catch (e) {
    el("manage-error").textContent = e.message;
  } finally {
    el("save").disabled = false;
  }
};
el("logout").onclick = async () => {
  try {
    const res = await send("logout", {});
    if (!res.ok) throw Error();
    location.replace("/employee/");
  } catch {
    el("desk-error").textContent = "退出失败，请重试。";
  }
};
el("enroll").onclick = () => setup(null);
el("retry-home").onclick = reloadHome;
el("refresh").onclick = async () => {
  const button = el("refresh");
  button.disabled = true;
  button.textContent = "刷新中…";
  try { await reloadHome(); }
  finally { button.textContent = "刷新"; button.disabled = false; }
};
el("guide").onclick = () => el("help").showModal();
el("open-qr").onclick = () => el("qr").showModal();
document
  .querySelectorAll("[data-close]")
  .forEach((x) => (x.onclick = () => x.closest("dialog").close()));
el("setup").addEventListener("close", reloadHome);
el("platform").onchange = updatePlatform;
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && currentUser) reloadHome();
});
async function connect() {
  el("retry-session").disabled = true;
  try { await bootstrap(); }
  catch (e) {
    el("login-error").textContent = e.message;
    el("retry-session").hidden = false;
  } finally { el("retry-session").disabled = false; }
}
el("retry-session").onclick = connect;
connect();
