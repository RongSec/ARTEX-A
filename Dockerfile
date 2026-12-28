# syntax=docker/dockerfile:1
#
# 应用镜像（不在镜像里编译）：只放**预编译好的 Linux 单二进制**与内置技能。
#
# 底座（工具 / 字体 / Chromium / LibreOffice）在 artex-base 里，见
# docker/base/Dockerfile。这样改业务代码只重建最后三层（约 40MB），
# 不再把 6GB 的 apt 层重烧一遍。
#
# 本地手动构建：
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
#   docker build -t artex:local .
#
# 底座换了要同步改 ARG 的默认值（或构建时传 --build-arg BASE_IMAGE=...）。
# 钉 tag 而不是 latest：老版本镜像必须永远对应它发布时那套工具，
# 否则回滚回去会出现「版本旧了、工具却是新的」这种不可复现状态。
ARG BASE_IMAGE=rongsec/artex-base:20261228b
FROM ${BASE_IMAGE}

ARG TARGETARCH

# 预编译好的对应架构二进制（dist/amd64/artex 或 dist/arm64/artex）
COPY --chmod=0755 dist/${TARGETARCH}/artex /app/artex
# 运行时隔离沙箱 fail-closed 依赖 bubblewrap；底座 20261209 未内置，在应用层显式安装，
# 保证 amd64/arm64 正式发布镜像都带 /usr/bin/bwrap，避免 planner/worker 因缺少运行时整体 blocked。
# 仅使用 Debian 主源更新，绕过底座的 metasploit/nodesource 外部源（arm64 QEMU 下其 InRelease 会导致 apt 失败）。
RUN set -eux; \
    mkdir -p /tmp/apt-src; \
    cp /etc/apt/sources.list.d/debian.sources /tmp/apt-src/debian.sources; \
    : > /tmp/apt-src/sources.list; \
    apt-get -o Dir::Etc::sourcelist=/tmp/apt-src/sources.list -o Dir::Etc::sourceparts=/tmp/apt-src update; \
    apt-get -o Dir::Etc::sourcelist=/tmp/apt-src/sources.list -o Dir::Etc::sourceparts=/tmp/apt-src install -y --no-install-recommends bubblewrap; \
    rm -rf /var/lib/apt/lists/* /tmp/apt-src; \
    bwrap --version
# 守护启动脚本：进程退出后按退出码决定是否重新拉起。
# 它同时负责把 SIGTERM 转发给 artex —— docker stop 只把信号发给 PID 1，
# 不转发的话 artex 收不到、做不了优雅关闭，10 秒后被 SIGKILL 硬杀。
COPY --chmod=0755 start.sh /app/start.sh
COPY skills/ /app/skills/
# 内置渗透/逆向 MCP 脚本（镜像自包含，不依赖把仓库目录挂进容器）：
# 容器启动时 db/mcp_seed.go 会按固定路径在 mcp_servers 表播种并授权给 agent。
RUN mkdir -p /opt/artex-mcp /app/payloads/webshell /app/data/oob
COPY --chmod=0755 nuclei/nuclei_mcp.py /opt/artex-mcp/nuclei_mcp.py
COPY --chmod=0755 oob/oob_mcp.py /opt/artex-mcp/oob_mcp.py
COPY --chmod=0755 recon/recon_mcp.py /opt/artex-mcp/recon_mcp.py
COPY recon/subs.txt /opt/artex-mcp/subs.txt
COPY --chmod=0755 webpath/webpath_mcp.py /opt/artex-mcp/webpath_mcp.py
COPY --chmod=0755 webshell/webshell_mcp.py /opt/artex-mcp/webshell_mcp.py
# data/ 持久化点（任务工作区、模板、报告、hostbin、pyenv）
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
