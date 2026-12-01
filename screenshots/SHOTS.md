# README 截图

README「逐项说明」里的图都在这里，全部取自真实部署实例（目标与漏洞已脱敏）。
**改了 UI 就要换图**——没有截图的功能等于没写。

## 怎么重新截

用本机 Chrome 的无头模式 + CDP，不依赖 Playwright：

```bash
# 1) 拿 token（部署机上的管理员账号）
ARTEX_BASE=http://<部署地址>:8801   # 先导出，脚本默认 127.0.0.1
TOK=$(curl -s -X POST http://<部署地址>:8801/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"ARTEX","password":"<口令>"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')

# 2) 截图（node 18+ 自带 WebSocket；Windows 下要关掉 MSYS 路径转换）
MSYS_NO_PATHCONV=1 ARTEX_TOKEN="$TOK" node screenshots/shot.js \
  screenshots/dashboard.png /dashboard 1440 1100

# 整页（长页面用 full）
MSYS_NO_PATHCONV=1 ARTEX_TOKEN="$TOK" node screenshots/shot.js \
  screenshots/task-test-assets.png "/function/tasks/detail?id=225&tab=overview" 1200 900 full
```

脚本做的事：起一个临时 Chrome（`--headless=new`，独立 user-data-dir）→ 打开 `/login`
写 `localStorage.artex_token` → 进目标路由 → 等 3.5s 让接口/图表渲染完 → `Page.captureScreenshot`。
退出前会关掉 Chrome 并删临时目录。

## 选图原则

- 一张图只讲一件事：图里能看清「这个功能长什么样」，不要塞三个页面。
- 涉及数据的图用真实跑出来的数据，别用空态。
- 出现真实客户资产/IP 时先脱敏（换 `example.com` / `192.0.2.x`）。
