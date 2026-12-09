# V9-DOCKER：自带排版引擎与中文字体的单镜像。
#   web   → Next 静态导出（web/out）
#   build → 把 out 嵌进 Go 单二进制（-tags embedui）
#   final → debian + LibreOffice(Writer) + Noto CJK + Windows 常用中文字体
#
# 不声明 `# syntax=` 外部 frontend：部署机 Docker Hub 直连受限，只走
# daemon.json 的 registry mirror 拉基础镜像，避免额外拉 dockerfile:1。
#
# 构建上下文必须是仓库根（本文件在 docker/ 下）：
#   docker build -f docker/Dockerfile -t artex:local .
# compose 已在 docker/docker-compose.yml 里配好 context: ..

# ---------- 1. Go 单二进制（内嵌预构建前端 out/）----------
# 2026-12-09：部署机跑 npm ci 连续两次 exit 146（OOM），改为本地 `next build` 后
# 把 out 传上来直接用；镜像构建不再依赖 Node 工具链，也不再联网装依赖。
FROM golang:1.26 AS build
# 国内网络默认走 goproxy.cn（--build-arg GOPROXY= 可切回官方源）。
ARG GOPROXY=https://goproxy.cn,direct
# 版本号编进二进制（不传则显示 dev，用户反馈"系统版本是 dev"就是这里漏了）。
ARG VERSION=dev
ENV GOPROXY=${GOPROXY}
WORKDIR /src
# 预构建前端产物（本地 next build 的 out）直接落到 embed 目录
COPY web/out ./server/webui/dist
COPY go.mod go.sum ./
# go.mod 里有 `replace github.com/Autumn-27/norma => ./third_party/norma`
# （vendored 依赖）。必须先把 third_party 拷进来再 download，否则
# `go mod download` 会报 reading third_party/norma/go.mod: no such file
# ——2026-12-04 用 GitHub 源码构建时暴露（历史本地构建都有 third_party，
# 掩盖了这个顺序 bug）。
COPY third_party ./third_party
RUN go mod download
COPY . .
# 前端产物已在上方 COPY web/out 落到 server/webui/dist，供 -tags embedui 内嵌。
ENV CGO_ENABLED=0 \
    GOOS=linux
RUN go build -trimpath -tags embedui -ldflags "-s -w -X main.version=${VERSION}" -o /out/artex ./cmd/artex

# ---------- 3. 运行阶段：基于 artex-base 工具底座（2026-12-08 统一） ----------
# base 已包含：apt-core/apt-tools 全部包、LibreOffice+中文字体、Node20+Playwright、
# NetExec、hostbin 15 件（nuclei/httpx/naabu/notify/interactsh/gitleaks/feroxbuster/
# subfinder/katana/dnsx/tlsx/chisel/ffuf/amass/dalfox）、uv/cryptography、nikto/dirsearch/
# wafw00f/bloodhound-python/evil-winrm/searchsploit/radare2。
# 应用镜像只负责：拷二进制 + skills + 元数据。发版不再重装任何工具。
FROM artex-base:20261210
ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    HOME=/app \
    ARTEX_LISTEN_ADDR=:8787

WORKDIR /app

# 补装 base 构建中可能失败的 pip 渗透工具（不阻断）
RUN pip install --no-cache-dir --break-system-packages dirsearch wafw00f || \
    echo "WARN: dirsearch/wafw00f 补装失败" >&2
# evil-winrm 是 Ruby 工具（不在 PyPI），需要 ruby + gem。
RUN (apt-get update && apt-get install -y --no-install-recommends ruby rubygems \
       && gem install evil-winrm --no-document 2>/dev/null) 2>/dev/null || \
    echo "WARN: evil-winrm 不可用（Ruby 环境缺失）" >&2

COPY --from=build /out/artex /app/artex
COPY skills/ /app/skills/
RUN mkdir -p /app/data && chmod +x /app/artex

# 数据目录（SQLite 残留 / 报告 docx / run.log / jwt.key）
VOLUME ["/app/data"]
EXPOSE 8787

# 容器内健康检查：/api/health 免鉴权，返回 {"ok":true}。
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=5 \
  CMD curl -fsS "http://127.0.0.1${ARTEX_LISTEN_ADDR}/api/health" || exit 1

ENTRYPOINT ["/app/artex"]
CMD ["-addr", ":8787", "-data", "/app/data", "-proxy", ""]
ENV PATH=/app/data/hostbin:$PATH
