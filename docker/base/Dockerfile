#
# artex-base —— 运行底座：工具、字体、浏览器、排版引擎。
#
# 为什么单独一个镜像（而不是塞在应用镜像里）：
#   应用镜像每次发版都要重建。这些层（apt 包、LibreOffice、Chromium、nuclei 等）
#   跟业务代码毫无关系，却要在 CI 里重烧一遍；GitHub 的 gha 缓存上限 10GB，
#   多架构镜像层一超就被淘汰，于是每次发版都冷构建（实测 hs.8 用了 190 分钟，
#   其中 189 分钟在装这些和代码无关的东西）。
#   拆出来后：这一层只在「工具清单/字体/取工具脚本」变动时重建，日常发版
#   只需拉它 + 拷 40MB 二进制。层按 digest 复用，用户端不会多占磁盘。
#
# 什么时候必须改 docker/base/TAG 并重建：
#   docker/apt-core.txt、docker/apt-tools.txt、docker/fonts/、docker/hostbin/fetch.sh
#   任何一处变动。TAG 是应用镜像钉住 base 的依据，不 bump 的话老应用镜像
#   会悄悄用上新底座，回滚就不可复现了。
#
# 构建（CI 用 .github/workflows/base.yml，本地验证）：
#   docker build -f docker/base/Dockerfile -t artex-base:test .
#   docker build -f docker/base/Dockerfile --build-arg TARGETARCH=arm64 ...
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# 国内构建默认走阿里云 Debian 镜像（--build-arg APT_MIRROR= 可切回官方源）。
ARG APT_MIRROR=mirrors.aliyun.com
ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# 常用工具：ripgrep / curl / vim，加一批 recon 常备件。
# 包清单在 docker/apt-core.txt：与 hosttools/catalog.go 的 preinstalled 基线对齐，
# 改这里必须同步改那边，否则页面会把「镜像没装」说成「断网可用」。
# 工具层清单在 docker/apt-tools.txt：那批包体积大、装失败也不该拖垮构建，
# 所以单独循环安装（见下）。
COPY docker/apt-core.txt docker/apt-tools.txt /tmp/
RUN set -eux; \
    if [ -n "${APT_MIRROR}" ]; then \
      for f in /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources; do \
        if [ -f "$f" ]; then sed -i "s|deb.debian.org|${APT_MIRROR}|g" "$f"; fi; \
      done; \
    fi; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl ripgrep vim git jq unzip iputils-ping inetutils-telnet \
      tzdata fontconfig \
      $(grep -v '^#' /tmp/apt-core.txt | grep -v '^$' | tr '\n' ' '); \
    rm -rf /var/lib/apt/lists/*

# ---- 工具层：hashcat / hydra / john / medusa / gdb / binwalk / exiftool / awscli /
#      xfreerdp / file / strings / psql（约 350MB）----
# 逐件装而不是一次装完：某个包名在 bookworm 里不存在时只跳过这一件。
# 过去把整批包塞进一条 apt-get，nikto 一个不存在的名字就把整个镜像构建搞挂了。
# 每个 apt RUN 自带 update + 清 lists：把 update 留到下一个 RUN 的话，
# 上一层里的包索引会永久留在镜像里（约 40MB 白占）。
RUN set -eux; \
    apt-get update; \
    while IFS='|' read -r cmd pkg note; do \
      case "$cmd" in ''|\#*) continue ;; esac; \
      if command -v "$cmd" >/dev/null 2>&1; then echo "工具层: $cmd 已随基础层就位"; continue; fi; \
      if apt-get install -y --no-install-recommends "$pkg"; then \
        echo "工具层: $cmd ← $pkg"; \
      else \
        echo "WARN 工具层: $pkg 安装失败，已跳过（run.sh 启动时会再试一次）" >&2; \
      fi; \
    done < /tmp/apt-tools.txt; \
    rm -rf /var/lib/apt/lists/*

# ---- 排版层：docx → PDF 的引擎（约 450MB）----
# 为什么必须在镜像里：PDF 预览是「报告」功能的一部分，不是可选工具。
# 缺 soffice 时 server/preview_pdf.go 会降级成 HTML 预览（接口带
# X-Preview-Fidelity: approximate），排版细节全丢——标题字号、表格边框、
# 仿宋字形在 HTML 里都还原不出来。之前的 Hub 镜像就缺这一层，
# 只有 docker/Dockerfile 本地构建版才有，导致同一个版本两种能力。
# 只装 Writer（不装整套 LibreOffice，省约 400MB）。
# fonts-noto-cjk 兜底 CJK；docker/fonts 里的仿宋/黑体/宋体/Times 让模板字体
# 真正能被认到（fc-cache 必须重跑，否则 soffice 看不到）。
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      libreoffice-writer fonts-noto-cjk fonts-dejavu-core; \
    rm -rf /var/lib/apt/lists/*
COPY docker/fonts/ /usr/share/fonts/truetype/win/
RUN set -eux; \
    fc-cache -f; \
    HOME=/tmp soffice --version; \
    for f in simfang simhei simsun "times new roman"; do fc-list | grep -qi "$f"; done; \
    echo "排版层就绪：soffice + 仿宋/黑体/宋体/Times"

# Node 从 NodeSource 装 24.x：bookworm 自带 apt nodejs 太旧；Playwright 要求 >=20，
# REA（rea-agents 7.2.0）要求 ^22.23.4 || ^24.22.1。
RUN set -eux; \
    curl -fsSL https://deb.nodesource.com/setup_24.x | bash -; \
    apt-get install -y --no-install-recommends nodejs; \
    rm -rf /var/lib/apt/lists/*; \
    node -v; npm -v
# docx 报告渲染依赖：report/docxgen.go 用子进程 python 调 python-docx。
# 缺这个包时整条 docx 管线会静默回退成 Markdown 桩——生产容器实测就是缺的，
# 页面看着「生成了报告」，产物却不是 docx。版本钉住，避免上游破坏兼容。
RUN pip install --no-cache-dir "python-docx==1.1.2" \
    && python3 -c "import docx; print('python-docx', docx.__version__)"
# 基础 Python 工具链（2026-12-08 用户底线：容器内必须具备 uv + cryptography）。
RUN pip install --no-cache-dir --break-system-packages uv cryptography \
    && uv --version && python3 -c "import cryptography; print('cryptography', cryptography.__version__)"

# 预装 Playwright MCP 与 CLI（全局），运行时不再 npx 联网下载。
# @playwright/mcp：browser MCP 直接 `npx @playwright/mcp`（已全局装好，无需 -y/@latest）。
# @playwright/cli：提供 playwright-cli，装完顺带 --help 验证可执行。
# 再装 playwright（提供浏览器管理），装完用 --with-deps 预置 chromium 及其系统依赖，
# 这样容器内 MCP/CLI 首次启动即可用，不再联网下载浏览器。
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
# REA（Reverse Engineer Anything）CLI + MCP：固定 7.2.0，装到独立前缀 /opt/rea，
# 避免全局 npm 根路径随 Node 版本漂移（db/mcp_seed.go 按固定路径登记 MCP）。
RUN set -eux; \
    mkdir -p /opt/rea; \
    npm install -g --prefix /opt/rea rea-agents@7.2.0; \
    test -f /opt/rea/lib/node_modules/rea-agents/scripts/rea.mjs; \
    ln -sf /opt/rea/bin/rea /usr/local/bin/rea; \
    ln -sf /opt/rea/bin/rea-agents /usr/local/bin/rea-agents; \
    rea --version; \
    npm cache clean --force
# NetExec（nxc）：AD / 横向移动的核心工具。
# 为什么烘进底座而不是让页面装：它不在 PyPI（项目 404），依赖里 certipy / impacket /
# oscrypto 三个都写死成 git+https://github.com/...。受限网络下实测三步全挂：
# PyPI 找不到包 → 换 GitHub 源码包 → poetry-dynamic-versioning 要 .git → 再换
# git clone → TLS 被中断。装一次要碰运气，不如构建时装好（约 60MB）。
# 版本钉死 v1.4.0：v1.5.x 把 certipy 换成 Pennyw0rth 的 fork，但那个包的
# metadata 名是 certipy-nxc，PyPI 上的项目名仍是 certipy-ad，pip 25 直接判
# 「certipy-ad (unavailable)」——构建必挂（实测两次）。v1.4.0 只有 impacket /
# oscrypto / pynfsclient 三个 git 依赖，能正常装。升级前先在 CI 试装。
# 注意 `nxc --version | head -1`：首次运行会建 ~/.nxc 并返回 1，不接管道
# 会让整层构建判失败（实测装是成功的，只是退出码非 0）。
# 只在 amd64 装 NetExec：arm64 上 aardwolf 已改成 Rust 扩展，没有 wheel，
# 要为它拉一套 Rust 工具链（约 500MB + 数分钟编译），为一件工具不值当。
# arm64 镜像照常发布，只是宿主环境页不把 nxc 标成「应内置」（见 catalog.go）。
RUN set -eux; \
    if [ "${TARGETARCH}" = "amd64" ]; then \
      # 2026-12-09：部署机到 GitHub 的 git 拉取不稳定（构建实测 early EOF / TLS 中断）。
      # NetExec 装失败不该拖垮整个底座，失败只告警，由页面「宿主环境」补装或另行导入。
      pip install --no-cache-dir --break-system-packages \
        "git+https://github.com/Pennyw0rth/NetExec@v1.4.0" || \
        echo "WARN: NetExec 安装失败（GitHub 不可达），稍后可用页面补装" >&2; \
      nxc --version 2>/dev/null | head -1 || true; \
    else \
      echo "arm64: 跳过 NetExec（aardwolf 需 Rust 工具链）"; \
    fi

# ---- 预置探测工具层（nuclei / httpx / subfinder / katana / dnsx / tlsx / chisel / ffuf …
#      共 9 件，约 380MB）----
# 二进制由 docker/hostbin/fetch.sh 在构建前现取，不入库；CI 会为 amd64 与 arm64
# 各取一份放进 docker/hostbin/<arch>/。这里按 TARGETARCH 选择对应目录。
COPY docker/hostbin/ /tmp/hostbin/
RUN set -eux; \
    dir="/tmp/hostbin/${TARGETARCH}"; \
    if [ -d "$dir" ]; then \
      for f in "$dir"/*; do \
        case "$f" in *VERSIONS.txt) continue ;; esac; \
        install -m 0755 "$f" "/usr/local/bin/$(basename "$f")"; \
      done; \
      echo "工具层(${TARGETARCH}): $(ls -1 "$dir" | grep -v VERSIONS.txt | tr '\n' ' ')"; \
    else \
      echo "WARN: docker/hostbin/${TARGETARCH} 不存在；本镜像不含 nuclei 等工具，需在「宿主环境」页安装" >&2; \
    fi; \
    rm -rf /tmp/hostbin; \
    for b in nuclei httpx subfinder katana dnsx tlsx chisel; do \
      if command -v "$b" >/dev/null 2>&1; then "$b" -version 2>&1 | head -1 || true; fi; \
    done

# ---- 逐件补齐遗漏工具层（2026-12-08 用户底线：镜像内置工具要全）----
# nikto 在 bookworm 无 apt 包（Kali 源才有）→ git clone 源码跑；
# dirsearch/wafw00f/bloodhound-python/evil-winrm → pip 装能装的那部分；
# searchsploit/radare2/kubectl/docker/metasploit/SecLists 按可用性装，装不上打 WARN 不阻断。
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends nikto 2>/dev/null || \
      (apt-get install -y --no-install-recommends git >/dev/null 2>&1; \
       git clone --depth 1 https://github.com/sullo/nikto /opt/nikto 2>/dev/null && \
       ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto) || \
      echo "WARN: nikto 不可用" >&2; \
    pip install --no-cache-dir --break-system-packages dirsearch wafw00f bloodhound-python evil-winrm 2>/dev/null || \
      echo "WARN: 部分 pip 渗透工具安装失败" >&2; \
    apt-get install -y --no-install-recommends radare2 kubectl 2>/dev/null || echo "WARN: radare2/kubectl 不可用" >&2; \
    rm -rf /var/lib/apt/lists/*
# searchsploit（exploitdb）
RUN git clone --depth 1 https://gitlab.com/exploit-database/exploitdb /opt/exploitdb 2>/dev/null && \
    ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit && \
    ln -sf /opt/exploitdb /usr/share/exploitdb || echo "WARN: searchsploit 不可用" >&2

# ---- 全量工具补齐层（2026-12-08 用户底线：catalog 55 项全对齐）----
# impacket：pip（secretsdump.py 一族）
RUN pip install --no-cache-dir --break-system-packages impacket \
    && command -v secretsdump.py && echo "[+] impacket OK"
# radare2：bookworm 无包，官方脚本装
RUN (git clone --depth 1 https://github.com/radareorg/radare2 /tmp/r2 \
       && /tmp/r2/sys/install.sh >/dev/null 2>&1 \
       && command -v r2 && echo "[+] radare2 OK" \
       && rm -rf /tmp/r2) || echo "WARN: radare2 安装失败" >&2
# ligolo-ng：release 下载（agent/proxy 二进制，v0.9.3 覆盖 amd64/arm64）
RUN set -eux; \
    case "${TARGETARCH}" in amd64) larch=amd64 ;; arm64) larch=arm64 ;; *) larch="" ;; esac; \
    if [ -n "$larch" ]; then \
      mkdir -p /tmp/ligolo; \
      curl -fsSL --retry 2 --max-time 300 -o /tmp/ligolo-agent.tar.gz \
        "https://github.com/nicocha30/ligolo-ng/releases/download/v0.9.3/ligolo-ng_agent_0.9.3_linux_${larch}.tar.gz"; \
      curl -fsSL --retry 2 --max-time 300 -o /tmp/ligolo-proxy.tar.gz \
        "https://github.com/nicocha30/ligolo-ng/releases/download/v0.9.3/ligolo-ng_proxy_0.9.3_linux_${larch}.tar.gz"; \
      tar -xzf /tmp/ligolo-agent.tar.gz -C /tmp/ligolo; \
      tar -xzf /tmp/ligolo-proxy.tar.gz -C /tmp/ligolo; \
      install -m0755 "$(find /tmp/ligolo -maxdepth 2 -type f -name agent | head -1)" /usr/local/bin/ligolo-agent; \
      install -m0755 "$(find /tmp/ligolo -maxdepth 2 -type f -name proxy | head -1)" /usr/local/bin/ligolo-proxy; \
      rm -rf /tmp/ligolo /tmp/ligolo-*.tar.gz; \
      echo "[+] ligolo-ng v0.9.3 OK"; \
    fi
# evil-winrm：需要 ruby + gem
RUN (apt-get update && apt-get install -y --no-install-recommends ruby rubygems \
       && gem install evil-winrm --no-document >/dev/null 2>&1 \
       && command -v evil-winrm && echo "[+] evil-winrm OK") || echo "WARN: evil-winrm 安装失败" >&2
# docker CLI（容器内只装客户端，跑不了 daemon，但 hosttools 体检算 present）
RUN (apt-get update && apt-get install -y --no-install-recommends docker.io 2>/dev/null \
       && command -v docker && echo "[+] docker CLI OK") || echo "WARN: docker CLI 安装失败" >&2
# kubectl：官方静态二进制
RUN (curl -fsSL --retry 2 --max-time 300 -o /usr/local/bin/kubectl \
       https://dl.k8s.io/release/v1.30.5/bin/linux/amd64/kubectl \
       && chmod +x /usr/local/bin/kubectl && echo "[+] kubectl OK") || echo "WARN: kubectl 安装失败" >&2
# SecLists 字典（约 2.5G，git clone 到 /usr/share/seclists）
RUN (git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/seclists \
       && echo "[+] SecLists OK ($(ls /usr/share/seclists | wc -l) 项)") || echo "WARN: SecLists 克隆失败" >&2
# nuclei 模板：显式 -ud 到固定目录。
# 2026-12-09 修：以前裸跑 `nuclei -update-templates`，构建期 HOME=/root 而运行期
# HOME=/app/data/home，两边路径对不上；而且那句 `|| ls` 让「0 个文件」也算成功（假成功）。
# 现在落到 /app/nuclei-templates 并校验文件数 > 0，run.sh 启动时负责拷进数据卷。
RUN (nuclei -update-templates -ud /app/nuclei-templates >/dev/null 2>&1; \
       n=$(find /app/nuclei-templates -name "*.yaml" 2>/dev/null | wc -l); \
       if [ "$n" -gt 0 ]; then echo "[+] nuclei 模板 $n 个"; \
       else echo "WARN: nuclei 模板为空（网络受限），run.sh 首次启动会重试" >&2; fi) || true
# metasploit：夜间安装器（GB 级，失败不阻断——体积太大按需另装也行）
RUN (curl -fsSL --retry 2 --max-time 600 -o /tmp/msfinstall.sh \
       https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb \
       && bash /tmp/msfinstall.sh >/dev/null 2>&1 \
       && command -v msfconsole && echo "[+] metasploit OK") || echo "WARN: metasploit 安装失败（体积大，可用页面装）" >&2

# ---- 逆向 / 非 Web 材料工具链（2026-12-28 与测试机对齐）----
# JDK 25 + Ghidra 12.2 + jadx 1.5.7 + jadx-headless-mcp 0.8.0 + unblob + apktool/aapt。
# 这些是 APP/二进制/固件类非 Web 材料审计与 REA MCP 的硬依赖，必须烘进底座，
# 否则生产容器只有 Web 工具层（测试机手工装的那批工具生产全缺）。
RUN set -eux; \
    case "${TARGETARCH}" in amd64) jarch=x64 ;; arm64) jarch=aarch64 ;; *) echo "unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; esac; \
    curl -fsSL --retry 3 --max-time 900 -o /tmp/jdk25.tar.gz \
      "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_${jarch}_linux_hotspot_25.0.5.1_2.tar.gz"; \
    rm -rf /opt/jdk-25; mkdir -p /opt/jdk-25; \
    tar -xzf /tmp/jdk25.tar.gz -C /opt/jdk-25 --strip-components=1; \
    rm -f /tmp/jdk25.tar.gz; \
    /opt/jdk-25/bin/java -version 2>&1 | head -3
# jadx + jadx-headless-mcp（REA 的 android/jadx 工具族）。jar 固定 sha256 校验。
RUN set -eux; \
    mkdir -p /opt/tools; \
    curl -fsSL --retry 3 --max-time 600 -o /tmp/jadx.zip \
      "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip"; \
    rm -rf /opt/jadx; mkdir -p /opt/jadx; \
    unzip -q -o /tmp/jadx.zip -d /opt/jadx; rm -f /tmp/jadx.zip; \
    printf '#!/bin/sh\nexport JAVA_HOME=/opt/jdk-25\nexec /opt/jadx/bin/jadx "$@"\n' > /usr/local/bin/jadx; \
    chmod 0755 /usr/local/bin/jadx; \
    /usr/local/bin/jadx --version; \
    curl -fsSL --retry 3 --max-time 600 -o /opt/tools/jadx-headless-mcp-0.8.0-all.jar \
      "https://github.com/1013503897/jadx-headless-mcp/releases/download/v0.8.0/jadx-headless-mcp-0.8.0-all.jar"; \
    echo "4b9a01c23845c123c217840182d2b5f2c26a7ca20dec3d08810b310fc80a2372  /opt/tools/jadx-headless-mcp-0.8.0-all.jar" | sha256sum -c -
# Ghidra 12.2 PUBLIC（REA analysis provider=ghidra）。
RUN set -eux; \
    curl -fsSL --retry 3 --max-time 1800 -o /tmp/ghidra.zip \
      "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"; \
    rm -rf /opt/ghidra; mkdir -p /opt/ghidra; \
    unzip -q -o /tmp/ghidra.zip -d /opt/ghidra; rm -f /tmp/ghidra.zip; \
    GDIR="$(find /opt/ghidra -maxdepth 1 -mindepth 1 -type d | head -1)"; \
    test -n "$GDIR"; ln -sfn "$GDIR" /opt/ghidra-current; \
    sed -i 's/^MAXMEM=.*/MAXMEM=1536M/' "$GDIR/support/launch.properties" 2>/dev/null || true; \
    test -x "$GDIR/support/analyzeHeadless"; \
    echo "[+] Ghidra OK: $GDIR"
# unblob（固件/镜像解包，REA firmware 工具族依赖）：与测试机同版本 26.11.26。
RUN pip install --no-cache-dir --break-system-packages "unblob==26.11.26" \
    && command -v unblob && unblob --version
# apktool + aapt（Android APK 解码/打包）。Debian bookworm 主源有包。
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends apktool aapt; \
    rm -rf /var/lib/apt/lists/*; \
    apktool --version; \
    aapt version
# radare2：bookworm 无 apt 包，源码编译在 CI 中也失败；改用官方 static release 6.0.4
# （amd64/arm64 均有静态产物，不依赖宿主 glibc/共享库）。与测试机的 r2/radare2 对齐。
RUN set -eux; \
    case "${TARGETARCH}" in amd64) rarch=amd64 ;; arm64) rarch=arm64 ;; *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; esac; \
    curl -fsSL --retry 3 --max-time 300 -o /tmp/r2-static.tar.xz \
      "https://github.com/radareorg/radare2/releases/download/6.0.4/radare2-6.0.4-static-${rarch}.tar.xz"; \
    mkdir -p /tmp/r2-static; \
    python3 -c "import tarfile; tarfile.open('/tmp/r2-static.tar.xz').extractall('/tmp/r2-static')"; \
    rm -f /tmp/r2-static.tar.xz; \
    R2BIN="$(find /tmp/r2-static -type f -name r2 | head -1)"; \
    test -n "$R2BIN"; \
    R2PREFIX="$(dirname "$(dirname "$R2BIN")")"; \
    cp -a "$R2PREFIX"/. /usr/local/; \
    rm -rf /tmp/r2-static; \
    command -v r2; r2 -v | head -2; \
    for b in r2 radare2 rabin2 rasm2 radiff2 rahash2 rafind2; do command -v "$b" >/dev/null || { echo "missing $b" >&2; exit 1; }; done

WORKDIR /app
