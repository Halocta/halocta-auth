(async () => {
  const status = document.querySelector("#status");
  const scan = document.querySelector("#scan");
  function ready(message) {
    scan.disabled = false;
    status.textContent = message;
  }
  try {
    const { app, media } = window.microsoftTeams;
    await app.initialize();
    ready("");
    scan.onclick = () => {
      scan.disabled = true;
      status.textContent = "等待扫描二维码…";
      try {
        media.scanBarCode(async (error, value) => {
          if (error || !value) {
            ready("扫描未完成。请允许使用相机，并在 Teams 移动端重试。");
            return;
          }
          let target;
          try {
            target = new URL(value);
            if (target.origin !== location.origin || !/^\/portal\/(?:[a-z0-9][a-z0-9_-]{0,62}\.)?[A-Za-z0-9_-]{32}$/.test(target.pathname)) {
              throw new Error("invalid ticket");
            }
          } catch {
            ready("二维码与此站点不匹配。请扫描终端接入页上显示的二维码。");
            return;
          }
          try {
            status.textContent = "正在打开终端确认页…";
            await app.openLink(target.origin + target.pathname);
            ready("确认页已打开。请核对终端后继续。");
          } catch {
            ready("无法打开确认页，请重新扫描。");
          }
        }, { timeOutIntervalInSec: 30 });
      } catch {
        ready("无法打开相机，请在支持扫码的 Teams 移动端重试。");
      }
    };
  } catch {
    status.textContent = "请从 Teams 移动端的企业网络接入应用打开此页面。";
  }
})();
