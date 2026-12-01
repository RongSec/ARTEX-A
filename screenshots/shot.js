// _shot.js —— 用本机 Chrome 的 CDP 给部署好的 ARTEX 截图（无需 Playwright）。
//
//   node screenshots/shot.js <输出png> <路径> [宽] [高] [整页]
//
// 为什么要自己写：内置浏览器截图接口对 4K 页面返回 >10MiB 直接失败；
// 而 Chrome headless + CDP 能指定 viewport、裁切、整页，图还可控。
const { spawn } = require("child_process");
const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");

const CHROME = "C:/Program Files/Google/Chrome/Application/chrome.exe";
const BASE = process.env.ARTEX_BASE || "http://127.0.0.1:8801";
const TOKEN = process.env.ARTEX_TOKEN || "";
const OUT = process.argv[2];
const ROUTE = process.argv[3] || "/dashboard";
const W = Number(process.argv[4] || 1440);
const H = Number(process.argv[5] || 900);
const FULL = process.argv[6] === "full";
const WAIT = Number(process.env.ARTEX_WAIT || 3500);

if (!OUT) {
  console.error("usage: node _shot.js <out.png> <route> [w] [h] [full]");
  process.exit(1);
}
if (!TOKEN) {
  console.error("ARTEX_TOKEN 为空");
  process.exit(1);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function getJSON(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        let b = "";
        res.on("data", (c) => (b += c));
        res.on("end", () => {
          try {
            resolve(JSON.parse(b));
          } catch (e) {
            reject(e);
          }
        });
      })
      .on("error", reject);
  });
}

async function main() {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "artex-shot-"));
  const chrome = spawn(
    CHROME,
    [
      "--headless=new",
      "--disable-gpu",
      "--hide-scrollbars",
      "--no-first-run",
      "--no-default-browser-check",
      "--remote-debugging-port=9333",
      `--user-data-dir=${profile}`,
      `--window-size=${W},${H}`,
      "about:blank",
    ],
    { stdio: "ignore", detached: false },
  );

  // 等 CDP 起来
  let ver = null;
  for (let i = 0; i < 50; i++) {
    try {
      ver = await getJSON("http://127.0.0.1:9333/json/version");
      break;
    } catch {
      await sleep(200);
    }
  }
  if (!ver) throw new Error("Chrome CDP 未就绪");

  const ws = new WebSocket(ver.webSocketDebuggerUrl);
  await new Promise((res, rej) => {
    ws.onopen = res;
    ws.onerror = rej;
  });

  let seq = 0;
  const pending = new Map();
  ws.onmessage = (ev) => {
    let msg;
    try {
      msg = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolve(msg.result);
    }
  };
  const send = (method, params = {}, sessionId) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      pending.set(id, { resolve, reject });
      ws.send(JSON.stringify({ id, method, params, sessionId }));
    });

  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  const S = (m, p) => send(m, p, sessionId);

  await S("Page.enable");
  await S("Runtime.enable");
  await S("Emulation.setDeviceMetricsOverride", {
    width: W,
    height: H,
    deviceScaleFactor: 1,
    mobile: false,
  });

  // 1) 先落 localStorage/cookie（登录态），再进业务页
  await S("Page.navigate", { url: `${BASE}/login` });
  await sleep(1200);
  await S("Runtime.evaluate", {
    expression: `localStorage.setItem('artex_token', ${JSON.stringify(TOKEN)});
      document.cookie = 'artex_token=' + encodeURIComponent(${JSON.stringify(TOKEN)}) + '; path=/; max-age=86400; SameSite=Lax';`,
  });

  await S("Page.navigate", { url: `${BASE}${ROUTE}` });
  await sleep(WAIT); // 等首屏数据（任务列表 1000+ 条时接口慢）

  const shot = await S("Page.captureScreenshot", {
    format: "png",
    captureBeyondViewport: FULL,
    ...(FULL ? {} : { clip: { x: 0, y: 0, width: W, height: H, scale: 1 } }),
  });
  fs.writeFileSync(OUT, Buffer.from(shot.data, "base64"));
  console.log(`saved ${OUT} ${(fs.statSync(OUT).size / 1024).toFixed(0)}KB`);

  ws.close();
  chrome.kill();
  await sleep(300);
  try {
    fs.rmSync(profile, { recursive: true, force: true });
  } catch {}
}

main().catch((e) => {
  console.error("FAIL:", e.message);
  process.exit(1);
});
