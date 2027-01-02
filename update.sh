#!/usr/bin/env bash
# ARTEX 更新脚本（宿主机侧）——升级、回滚、离线导入的唯一入口。
#
# 为什么从程序里搬到脚本：页面一键更新只能替换容器里的 /app/artex 一个文件。
# ① `docker compose up -d` 重建容器就退回镜像自带的版本（假成功）；
# ② 换不掉基础镜像里的 LibreOffice / apt 工具层 / Playwright（版本号上去了、
#    能力没上去，比不升级更难查）；③ 回滚要旧镜像 tag + 数据库快照，进程内做不到。
# 脚本能做的正是这三件：拉完整镜像、更新前 pg_dump、失败自动退回上一个 tag。
#
# 用法：
#   ./update.sh                 查看当前版本与可用命令
#   ./update.sh check           查询 GitHub 最新正式版，与当前镜像比较
#   ./update.sh to [tag]        升级到指定 tag（省略则用最新正式版；仅备份镜像/配置元数据）
#   ./update.sh rollback [tag]  回滚到上一版本（或指定 tag）
#        --with-db              回滚时连同数据库一起恢复（会覆盖现有数据）
#        --no-backup            跳过更新前备份（数据库很大、已有独立备份时用）
#   ./update.sh backup          显式做一次完整备份（镜像/配置 + 数据库快照并校验）
#   ./update.sh list            本地镜像 + 备份列表
#   ./update.sh import <file>   离线导入镜像（tar / tar.gz）并切换
#   ./update.sh local           源码部署：拉代码 + 重新编译，替换 ./artex
#   ./update.sh watch           页面一键更新的宿主侧助手（轮询 state/update-bus/）
#
# 备份内容（backups/<时间戳>/）：
#   image.txt   更新前的镜像引用与 digest（回滚靠它）
#   env.bak     docker/.env（含数据库口令，权限 0600）
#   config.json 裸机部署的配置文件（存在才备）
#   db.dump     pg_dump -Fc 全库快照（宿主机或容器里任一有 pg_dump 即可）
#   db.dump.ok  pg_restore --list 校验通过的标记
#
# 数据库备份口径（2027-01-01）：
#   - 只有【在线更新】分支（watch 调用 to --online）会自动触发数据库快照；
#     手动 `to` 只备份镜像/配置元数据，显式 `backup` 才做完整库备份；
#   - 快照在更新/迁移前完成，必须通过 pg_restore --list 校验，失败则中止在线更新；
#   - 在线更新成功、健康检查与数据库探活都通过后，才按 ARTEX_BACKUP_KEEP（默认 1）
#     轮转旧的已校验在线备份；失败/未通过时保留备份用于回滚，不立即删除。
#
# 环境变量：
#   ARTEX_COMPOSE    compose 文件，默认 docker/docker-compose.hs.yml
#   ARTEX_MIRRORS    镜像加速前缀，空格分隔，默认 "docker.1ms.run"
#                    （生产机实测 Docker Hub 直连会超时，1ms.run 可用）
#   ARTEX_BACKUP_KEEP 在线更新成功后保留的已校验数据库备份份数，默认 1
#   ARTEX_BACKUP_MIN_FREE_GB 在线更新备份前要求的最小磁盘剩余 GB，默认 5
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
# 只有一个部署形态；网络按系统选（Linux=host，Docker Desktop=bridge+映射），
# 与 run.sh 保持同一套判断。以前「没有 .env 就退回根目录那份 compose」，
# 结果同一台机器上两个容器并存，升级脚本管的是其中一个。
case "$(uname -s)" in
  Darwin|MINGW*|MSYS*|CYGWIN*) PROFILE=desktop ;;
  *)                           PROFILE=host ;;
esac
COMPOSE="${ARTEX_COMPOSE:-$ROOT/docker/docker-compose.hs.yml}"
[ -f "$COMPOSE" ] || COMPOSE="$ROOT/docker/docker-compose.yml"
ENV_FILE="$(dirname "$COMPOSE")/.env"
STATE_FILE="$(dirname "$COMPOSE")/.update-state"
BACKUP_ROOT="$ROOT/backups"
REPO_API="https://api.github.com/repos/RongSec/ARTEX-A/releases/latest"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask()  { local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

compose() {
  local args=(-f "$COMPOSE" --profile "$PROFILE")
  [ "${EMBEDDED_DB:-1}" != "0" ] && args+=(--profile db)
  docker compose "${args[@]}" "$@"
}

# ── 环境 ─────────────────────────────────────────────────
load_env() {
  [ -f "$ENV_FILE" ] || die "未找到 $ENV_FILE —— 首次部署请先运行 ./run.sh（会自动初始化）"
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
  # 机密统一在 .env：GitHub token 用于版本查询与拉镜像，只有一个来源。
  GITHUB_TOKEN="${GITHUB_TOKEN:-${ARTEX_GITHUB_TOKEN:-}}"
  EMBEDDED_DB="${ARTEX_EMBEDDED_DB:-1}"
  SERVICE="artex-$PROFILE"
  local d="${ARTEX_DATA_DIR:-./data}"
  case "$d" in /*) DATA_DIR="$d" ;; *) DATA_DIR="$(cd "$(dirname "$COMPOSE")" && pwd)/${d#./}" ;; esac
  local sd="${ARTEX_STATE_DIR:-./state}"
  case "$sd" in /*) STATE_DIR="$sd" ;; *) STATE_DIR="$(cd "$(dirname "$COMPOSE")" && pwd)/${sd#./}" ;; esac
  CONTAINER="${ARTEX_CONTAINER_NAME:-artex-a}"
  PORT="${ARTEX_LISTEN_ADDR:-:8801}"
  PORT="${PORT##*:}"
  if [ "$PROFILE" = "desktop" ] && [ -n "${ARTEX_HTTP_PORT:-}" ]; then PORT="$ARTEX_HTTP_PORT"; fi
  REF="${ARTEX_IMAGE:-rongsec/artex-a:latest}"
  # 拆 repo 与 tag：最后一个路径段里含 ':' 才说明带了 tag
  local last="${REF##*/}"
  if [ "$last" != "${last%%:*}" ]; then
    IMAGE_REPO="${REF%:*}"; IMAGE_TAG="${REF##*:}"
  else
    IMAGE_REPO="$REF"; IMAGE_TAG="latest"
  fi
}

health_ok() {
  local r
  r="$(curl -fsS --max-time 3 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)"
  printf '%s' "$r" | grep -q '"ok":true'
}

# 读运行中容器的版本：/api/health 未认证响应为防指纹不返回 version，宿主机
# 匿名 curl 解析不到版本。优先取运行容器实际使用的镜像 tag，其次看镜像的
# OCI version 标签，最后兼容旧容器可能返回 version 的 health 响应。
version_of() {
  local ref tag label r
  ref="$(docker inspect -f '{{.Config.Image}}' "$CONTAINER" 2>/dev/null || true)"
  tag="${ref##*:}"
  case "$tag" in
    v[0-9]*.[0-9]*.[0-9]*) printf '%s' "$tag"; return 0 ;;
  esac
  label="$(docker inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$CONTAINER" 2>/dev/null || true)"
  case "$label" in
    v[0-9]*.[0-9]*.[0-9]*) printf '%s' "$label"; return 0 ;;
  esac
  r="$(curl -fsS --max-time 3 "http://127.0.0.1:${PORT}/api/health" 2>/dev/null || true)"
  tag="$(printf '%s' "$r" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')"
  [ -n "$tag" ] || return 1
  printf '%s' "$tag"
}

# ── 版本查询 ─────────────────────────────────────────────
latest_tag() {
  command -v curl >/dev/null 2>&1 || { warn "缺少 curl，无法查询 GitHub"; return 1; }
  local auth=() json
  [ -n "${GITHUB_TOKEN:-}" ] && auth=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
  # 先完整拉取再解析，避免 set -o pipefail 下 grep -m1 提前关管道让 curl 报 23。
  json="$(curl -fsSL --max-time 30 "${auth[@]}" "$REPO_API")" || return 1
  printf '%s' "$json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

# ── 镜像操作 ─────────────────────────────────────────────
# Docker Hub 直连在国内不是「快速失败」而是「连接挂住」：docker pull 会安静重试
# 十几分钟，屏幕上什么都不动，用户以为卡死。先花 5 秒问一下 /v2/：
# 401 算可达（未认证本来就该 401），000/空算不可达，直接跳过直连。
hub_reachable() {
  command -v curl >/dev/null 2>&1 || return 0
  local code
  code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' https://registry-1.docker.io/v2/ 2>/dev/null || true)"
  [ -n "$code" ] && [ "$code" != "000" ]
}

pull_image() { # $1=tag
  local tag="$1" m
  local ref="${IMAGE_REPO}:${tag}"
  if docker image inspect "$ref" >/dev/null 2>&1; then
    ok "本地已有 $ref（跳过拉取）"; return 0
  fi
  if hub_reachable; then
    info "拉取 $ref …"
    if docker pull "$ref"; then return 0; fi
    warn "直连失败，改走加速源 …"
  else
    warn "Docker Hub 直连不可达，走加速源 …"
  fi
  for m in ${ARTEX_MIRRORS:-docker.1ms.run}; do
    if docker pull "$m/$ref"; then
      docker tag "$m/$ref" "$ref"
      ok "已从 $m 拉取并重命名为 $ref"
      return 0
    fi
  done
  return 1
}

write_ref() { # $1=tag  → 写回 .env 的 ARTEX_IMAGE
  local ref="${IMAGE_REPO}:$1"
  if grep -q '^ARTEX_IMAGE=' "$ENV_FILE"; then
    sed -i.bak "s|^ARTEX_IMAGE=.*|ARTEX_IMAGE=${ref}|" "$ENV_FILE" && rm -f "$ENV_FILE.bak"
  else
    printf '\nARTEX_IMAGE=%s\n' "$ref" >> "$ENV_FILE"
  fi
  # 关键：load_env 是 `set -a` 把 .env 导进环境的，export 过的变量优先级高于
  # compose 自己读 .env。只改文件不改这里，compose 插值拿到的还是旧 tag，
  # 于是判定「无需重建」→ 健康检查仍是旧版本 → 升级和回滚都变成假动作。
  ARTEX_IMAGE="$ref"; export ARTEX_IMAGE
  REF="$ref"; IMAGE_TAG="$1"
}

wait_health() { # $1=期望 tag（可空），$2=超时秒
  local expect="${1:-}" timeout="${2:-120}" i=0 v want_id has_id
  want_id=""
  if [ -n "$expect" ]; then
    want_id="$(docker image inspect -f '{{.Id}}' "${IMAGE_REPO}:${expect}" 2>/dev/null || true)"
  fi
  while [ "$i" -lt "$timeout" ]; do
    if health_ok; then
      v="$(version_of 2>/dev/null || true)"
      if [ -n "$expect" ]; then
        has_id="$(docker inspect -f '{{.Image}}' "$CONTAINER" 2>/dev/null || true)"
        if [ -n "$want_id" ] && [ "$has_id" != "$want_id" ]; then
          warn "容器镜像还不是目标 ${expect}（当前 ${has_id:0:12}，目标 ${want_id:0:12}），继续等待容器重建…"
          sleep 2; i=$((i + 2)); continue
        fi
        if [ "${v#v}" != "${expect#v}" ]; then
          warn "版本与目标 ${expect} 不一致（当前 ${v:-未知}）——可能容器没重建，或拉到的是同名旧镜像"
          return 1
        fi
      fi
      ok "健康检查通过，运行版本：${v:-未知}"
      return 0
    fi
    sleep 2; i=$((i + 2))
  done
  warn "等待健康检查超时（${timeout}s）"
  return 1
}

compose_up() {
  # 新镜像可能带新的内置技能。技能目录在挂载卷里，先播种再起容器，
  # 否则应用启动时扫到的是空目录（老版本把技能烘在镜像层，升级后就不见了）。
  # 失败不阻断升级：技能缺失不影响主流程，之后还能 ./run.sh seed-skills 补。
  bash "$ROOT/run.sh" seed-skills >/dev/null 2>&1 || true
  compose up -d --remove-orphans
}

# ── 备份 ─────────────────────────────────────────────────
# 只备份镜像/配置等回滚元数据（不碰数据库）。手动 to 与在线 to 都需要。
backup_meta() { # $1=目录
  local dir="$1"
  mkdir -p "$dir"; chmod 700 "$dir"

  {
    echo "ref=$REF"
    echo "digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$REF" 2>/dev/null || echo unknown)"
    echo "time=$(date '+%F %T')"
  } > "$dir/image.txt"

  cp -f "$ENV_FILE" "$dir/env.bak" 2>/dev/null && chmod 600 "$dir/env.bak" || true
  for c in "$ROOT/config.json" "$DATA_DIR/config.json"; do
    [ -f "$c" ] && cp -f "$c" "$dir/config.json" 2>/dev/null || true
  done
}

# 数据库快照 + 完整性校验（只允许在线更新分支与显式 backup 调用）。
# 任一环节失败都返回非 0，调用方必须中止更新/明确报错，不能假装「备过」。
backup_db() { # $1=目录
  local dir="$1"
  local dump="$dir/db.dump"
  mkdir -p "$dir" 2>/dev/null || true
  rm -f "$dump" "$dir/db.dump.ok" "$dir/db.dump.sha256" "$dir/pg_dump.err" "$dir/pg_restore.err"

  if [ -z "${ARTEX_PG_DSN:-}" ]; then
    warn "ARTEX_PG_DSN 为空，无法做数据库备份"
    return 1
  fi

  # pg_dump 优先用宿主机的（生产机装了原生 PostgreSQL 18），其次用容器里的
  # （镜像内置 postgresql-client）。
  if command -v pg_dump >/dev/null 2>&1; then
    info "pg_dump（宿主机）→ $dump"
    if ! pg_dump "$ARTEX_PG_DSN" -Fc -f "$dump" >/dev/null 2>"$dir/pg_dump.err"; then
      warn "pg_dump 失败（详见 $dir/pg_dump.err）"
      rm -f "$dump"
      return 1
    fi
  elif docker exec "$CONTAINER" sh -c 'command -v pg_dump >/dev/null 2>&1' 2>/dev/null; then
    info "pg_dump（容器内）→ $dump"
    if ! docker exec "$CONTAINER" pg_dump "$ARTEX_PG_DSN" -Fc > "$dump" 2>"$dir/pg_dump.err"; then
      warn "容器内 pg_dump 失败（详见 $dir/pg_dump.err）"
      rm -f "$dump"
      return 1
    fi
  else
    warn "找不到 pg_dump，无法做数据库备份"
    return 1
  fi
  if [ ! -s "$dump" ]; then
    warn "pg_dump 产物为空：$dump"
    rm -f "$dump"
    return 1
  fi

  # 完整性校验：pg_restore --list 能读出归档目录才算有效备份（防止截断/损坏）。
  if command -v pg_restore >/dev/null 2>&1; then
    if ! pg_restore --list "$dump" >/dev/null 2>"$dir/pg_restore.err"; then
      warn "pg_restore --list 校验失败（详见 $dir/pg_restore.err）"
      rm -f "$dump"
      return 1
    fi
  elif docker exec -i "$CONTAINER" sh -c 'command -v pg_restore >/dev/null 2>&1' 2>/dev/null; then
    if ! docker exec -i "$CONTAINER" pg_restore --list < "$dump" >/dev/null 2>"$dir/pg_restore.err"; then
      warn "容器内 pg_restore --list 校验失败（详见 $dir/pg_restore.err）"
      rm -f "$dump"
      return 1
    fi
  else
    warn "找不到 pg_restore，无法校验数据库备份完整性"
    rm -f "$dump"
    return 1
  fi

  sha256sum "$dump" > "$dir/db.dump.sha256" 2>/dev/null || true
  umask 077
  {
    echo "validated_at=$(date '+%F %T')"
    echo "size_bytes=$(wc -c < "$dump" | tr -d ' ')"
  } > "$dir/db.dump.ok"
  chmod 600 "$dump" "$dir/db.dump.ok" "$dir/db.dump.sha256" 2>/dev/null || true
  ok "数据库已备份并校验（$(du -h "$dump" | cut -f1)）"
  return 0
}

# 显式/完整备份（手动 ./update.sh backup 使用）：元数据 + 数据库快照。
backup() { # $1=目录
  local dir="$1"
  backup_meta "$dir"
  backup_db "$dir"
}

# 在线更新备份前检查磁盘剩余空间，避免 pg_dump 写满根分区。
# 仅按固定阈值不够：库里已有 38GB 快照时，剩余 23GB 看似高于 5GB 默认阈值，
# 却仍会被下一份全量快照写满。这里以已有最大 db.dump 估算本次所需空间，
# 并要求额外保留 ARTEX_BACKUP_MIN_FREE_GB 余量。
ensure_backup_free_space() {
  local min_gb="${ARTEX_BACKUP_MIN_FREE_GB:-5}"
  case "$min_gb" in ''|*[!0-9]*) min_gb=5 ;; esac
  mkdir -p "$BACKUP_ROOT" 2>/dev/null || true
  local avail_kb
  avail_kb="$(df -Pk "$BACKUP_ROOT" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  [ -n "$avail_kb" ] || return 0
  case "$avail_kb" in *[!0-9]*) return 0 ;; esac
  local max_dump_kb=0 f sz
  for f in "$BACKUP_ROOT"/*/db.dump; do
    [ -f "$f" ] || continue
    sz="$(du -sk "$f" 2>/dev/null | awk '{print $1}' || true)"
    case "$sz" in ''|*[!0-9]*) continue ;; esac
    [ "$sz" -gt "$max_dump_kb" ] && max_dump_kb="$sz"
  done
  local reserve_kb=$((min_gb * 1024 * 1024))
  local need_kb=$((max_dump_kb + reserve_kb))
  if [ "$avail_kb" -lt "$need_kb" ]; then
    local avail_gb=$((avail_kb / 1024 / 1024))
    local need_gb=$(((need_kb + 1024 * 1024 - 1) / 1024 / 1024))
    die "备份目录剩余 ${avail_gb}GB，低于预估所需 ${need_gb}GB（已有最大快照 $((max_dump_kb / 1024 / 1024))GB + 保留余量 ${min_gb}GB），已中止在线更新（清理旧备份或调整 ARTEX_BACKUP_MIN_FREE_GB）"
  fi
  info "备份前磁盘剩余 $((avail_kb / 1024 / 1024))GB（预估需要 $((need_kb / 1024 / 1024))GB，含已有快照 $((max_dump_kb / 1024 / 1024))GB + 余量 ${min_gb}GB）"
}

# 在线更新成功后轮转旧的已校验在线备份：保留最新 ARTEX_BACKUP_KEEP 份
# （当前这次刚成功升级对应的备份始终受保护），手动 backup 与失败尝试留下的
# 备份不在此清理范围。只在健康检查+数据库探活都通过之后调用。
prune_online_backups() { # $1=当前 BACKUP_DIR
  local current="${1:-}" keep="${ARTEX_BACKUP_KEEP:-1}"
  case "$keep" in ''|*[!0-9]*) warn "ARTEX_BACKUP_KEEP 非法：$keep，按 1 处理"; keep=1 ;; esac
  if [ "$keep" -lt 1 ]; then keep=1; fi
  [ -d "$BACKUP_ROOT" ] || return 0
  local list="" d
  for d in "$BACKUP_ROOT"/*/; do
    [ -d "$d" ] || continue
    d="${d%/}"
    [ -f "$d/upgrade.txt" ] && grep -qx 'online=1' "$d/upgrade.txt" 2>/dev/null || continue
    [ -s "$d/db.dump" ] && [ -f "$d/db.dump.ok" ] || continue
    list="${list}${d}"$'\n'
  done
  [ -n "$list" ] || return 0
  local kept=0
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    if [ "$d" = "$current" ]; then
      kept=$((kept + 1))
      continue
    fi
    if [ "$kept" -lt "$keep" ]; then
      kept=$((kept + 1))
      continue
    fi
    # 只删除 BACKUP_ROOT 下、带 online=1 标记的旧在线备份，绝不碰手动备份。
    case "$d" in
      "$BACKUP_ROOT"/*)
        if [ -d "$d" ] && [ -f "$d/upgrade.txt" ] && grep -qx 'online=1' "$d/upgrade.txt" 2>/dev/null; then
          if rm -rf -- "$d"; then info "已轮转旧在线备份：$d"; else warn "清理旧备份失败：$d"; fi
        fi
        ;;
      *) warn "跳过非备份目录：$d" ;;
    esac
  done < <(printf '%s' "$list" | sort -r)
}

# 数据库探活：健康检查通过后确认 DB 也能连上（health 接口本身不查库）。
wait_db() { # $1=超时秒
  local timeout="${1:-30}" i=0
  [ -n "${ARTEX_PG_DSN:-}" ] || { info "ARTEX_PG_DSN 为空，跳过数据库探活"; return 0; }
  while [ "$i" -lt "$timeout" ]; do
    if command -v psql >/dev/null 2>&1; then
      if psql "$ARTEX_PG_DSN" -Atqc 'SELECT 1' >/dev/null 2>&1; then
        ok "数据库探活通过"
        return 0
      fi
    elif docker exec "$CONTAINER" sh -c 'command -v psql >/dev/null 2>&1' 2>/dev/null; then
      if docker exec "$CONTAINER" psql "$ARTEX_PG_DSN" -Atqc 'SELECT 1' >/dev/null 2>&1; then
        ok "数据库探活通过"
        return 0
      fi
    else
      info "找不到 psql，跳过数据库探活（以 /api/health 为准）"
      return 0
    fi
    sleep 2; i=$((i + 2))
  done
  warn "数据库探活超时（${timeout}s）"
  return 1
}

save_state() { # $1=prev_ref  $2=new_ref  $3=backup_dir
  umask 077
  cat > "$STATE_FILE" <<EOF
PREV_REF=$1
CUR_REF=$2
BACKUP_DIR=$3
TIME=$(date '+%F %T')
EOF
  chmod 600 "$STATE_FILE"
}

# ── 主流程 ───────────────────────────────────────────────
cmd_check() {
  load_env
  local cur="$IMAGE_TAG" latest
  printf '当前镜像 : %s\n' "$REF"
  version_of >/dev/null 2>&1 && printf '运行版本 : %s\n' "$(version_of)" || printf '运行版本 : 服务未响应\n'
  if ! latest="$(latest_tag)"; then
    die "查询 GitHub 失败（内网？可在部署机设 https_proxy 后重试）"
  fi
  printf '最新发布 : %s\n\n' "$latest"
  if [ "$cur" = "$latest" ]; then
    ok "已是最新版本"
  else
    info "有新版本。升级：./update.sh to $latest"
  fi
}

cmd_to() {
  local tag="" no_backup=0 online=0 a
  for a in "$@"; do
    case "$a" in
      --no-backup) no_backup=1 ;;
      --online) online=1 ;;
      -*) die "未知参数 $a" ;;
      *) if [ -z "$tag" ]; then tag="$a"; else die "多余参数 $a（用法：./update.sh to [tag]）"; fi ;;
    esac
  done
  load_env

  [ -n "$tag" ] || { info "查询最新正式版…"; tag="$(latest_tag)" || die "查询 GitHub 失败，请显式指定 tag"; }
  [ "$tag" = "$IMAGE_TAG" ] && { ok "当前已是 $tag，无需更新"; return 0; }

  info "升级 $IMAGE_TAG → $tag"

  local prev="$REF"
  local dir="" reuse=""
  if [ "$no_backup" = "1" ]; then
    if [ "$online" = "1" ]; then
      die "--online 在线更新不允许 --no-backup（数据库快照是升级/回滚的安全前提）"
    fi
    warn "--no-backup：跳过备份"
  elif [ "$online" = "1" ]; then
    # 在线更新分支：更新前必须做数据库快照（且通过 pg_restore --list 校验）。
    # 上一次同源→同目标升级如果失败并回滚，已有一个校验通过的备份，复用它避免
    # 大库反复 pg_dump 挤爆磁盘。
    for f in "$BACKUP_ROOT"/*/upgrade.txt; do
      [ -f "$f" ] || continue
      local d; d="$(dirname "$f")"
      if [ -s "$d/db.dump" ] && [ -f "$d/db.dump.ok" ] \
         && grep -qx "from=$prev" "$f" && grep -qx "to=$tag" "$f"; then
        if [ -z "$reuse" ] || [ "$d" -nt "$reuse" ]; then reuse="$d"; fi
      fi
    done
    if [ -n "$reuse" ]; then
      dir="$reuse"
      info "复用上次在线更新同源同目标的已校验备份 → $dir"
    else
      dir="$BACKUP_ROOT/$(date '+%Y%m%d-%H%M%S')"
      ensure_backup_free_space
      info "在线更新：先备份数据库与回滚元数据 → $dir"
      backup_meta "$dir"
      if ! backup_db "$dir"; then
        die "在线更新前数据库备份失败/校验未通过，已中止更新（未拉镜像、未改 .env、未重建容器）"
      fi
    fi
    mkdir -p "$dir"
    umask 077
    printf 'from=%s\nto=%s\nonline=1\ntime=%s\n' "$prev" "$tag" "$(date '+%F %T')" > "$dir/upgrade.txt"
  else
    # 手动 to：只备份镜像/配置元数据；数据库快照只由在线更新分支（或手动
    # ./update.sh backup）触发，避免手动升级误打 38GB 大库备份。
    dir="$BACKUP_ROOT/$(date '+%Y%m%d-%H%M%S')"
    info "备份镜像/配置元数据 → $dir（数据库快照仅在线更新分支触发；需要时手动 ./update.sh backup）"
    backup_meta "$dir"
    mkdir -p "$dir"
    umask 077
    printf 'from=%s\nto=%s\nonline=0\ntime=%s\n' "$prev" "$tag" "$(date '+%F %T')" > "$dir/upgrade.txt"
  fi

  pull_image "$tag" || die "拉取 ${IMAGE_REPO}:${tag} 失败。离线环境请用 ./update.sh import <镜像tar>"

  write_ref "$tag"
  info "重建容器…"
  # 大库首次升级可能执行结构性迁移（例如 40GB llm_records_default 搬到日分区），
  # 单事务复制可能需要几分钟到几十分钟，不能沿用 120 秒健康检查超时。
  if compose_up && wait_health "$tag" 1800 && wait_db 30; then
    save_state "$prev" "$REF" "$dir"
    if [ "$online" = "1" ]; then
      prune_online_backups "$dir"
    fi
    ok "已升级到 $tag"
    if [ -x "$ROOT/run.sh" ]; then
      info "重建容器会丢掉容器可写层里的 apt 工具，跑一次工具自愈…"
      ARTEX_COMPOSE="$COMPOSE" bash "$ROOT/run.sh" ensure || warn "工具自愈未全部成功，稍后可重跑 ./run.sh ensure"
    fi
    return 0
  fi

  warn "升级失败，自动回滚到 $prev"
  write_ref "${prev##*:}"
  compose_up || true
  # 回滚时旧容器可能还有被强杀进程遗留的数据库迁移事务持有 schema 锁，
  # 放宽等待时间；超过后仍失败则提示检查 pg_stat_activity。
  wait_health "" 300 || warn "回滚后健康检查仍未通过，请查看 ./run.sh logs 与 pg_stat_activity"
  die "已回滚。原因见上方日志与 ${dir:-未备份}"
}

cmd_rollback() {
  local target="" with_db=0
  for a in "$@"; do
    case "$a" in
      --with-db) with_db=1 ;;
      -*) die "未知参数 $a" ;;
      *) target="$a" ;;
    esac
  done
  load_env

  local prev="" backup_dir=""
  if [ -f "$STATE_FILE" ]; then
    # shellcheck disable=SC1090
    . "$STATE_FILE"
    prev="${PREV_REF:-}"; backup_dir="${BACKUP_DIR:-}"
  fi
  [ -n "$target" ] || target="${prev##*:}"
  [ -n "$target" ] || die "没有可回滚的目标。用法：./update.sh rollback <tag>（./update.sh list 看本地镜像）"

  local ref="${IMAGE_REPO}:${target}"
  docker image inspect "$ref" >/dev/null 2>&1 || die "本地没有 $ref。先 docker pull 或 ./update.sh import"

  info "回滚 $IMAGE_TAG → $target"
  write_ref "$target"
  compose_up || true
  wait_health "$target" 120 || die "回滚后健康检查未通过，查看 ./run.sh logs"
  ok "已回滚到 $target"

  if [ "$with_db" = "1" ]; then
    [ -n "$backup_dir" ] && [ -f "$backup_dir/db.dump" ] || die "找不到备份快照（$backup_dir/db.dump）"
    warn "即将用 $backup_dir/db.dump 覆盖当前数据库（--clean --if-exists）"
    [ "$(ask '确认恢复数据库? (y/N)' n)" = y ] || { info "已跳过数据库恢复"; return 0; }
    if command -v pg_restore >/dev/null 2>&1; then
      pg_restore --clean --if-exists -d "$ARTEX_PG_DSN" "$backup_dir/db.dump"
    else
      docker exec -i "$CONTAINER" pg_restore --clean --if-exists -d "$ARTEX_PG_DSN" < "$backup_dir/db.dump"
    fi
    ok "数据库已恢复"
    info "重启使缓存失效：./run.sh restart"
  else
    info "数据库未动。旧版本可能读不懂新版写入的表结构，必要时加 --with-db 重跑"
  fi
}

cmd_backup() {
  load_env
  local dir="$BACKUP_ROOT/$(date '+%Y%m%d-%H%M%S')"
  backup_meta "$dir"
  if ! backup_db "$dir"; then
    die "数据库备份失败 → $dir"
  fi
  ok "备份完成 → $dir"
}

cmd_list() {
  load_env
  printf '\033[1m本地镜像\033[0m（%s）\n' "$IMAGE_REPO"
  docker images "$IMAGE_REPO" --format '  {{.Tag}}\t{{.Size}}\t{{.CreatedSince}}' | sort -V || true
  printf '\n\033[1m备份\033[0m（%s）\n' "$BACKUP_ROOT"
  if [ -d "$BACKUP_ROOT" ]; then
    for d in "$BACKUP_ROOT"/*/; do
      [ -d "$d" ] || continue
      printf '  %s  %s%s\n' "$(basename "$d")" \
        "$(sed -n 's/^ref=//p' "$d/image.txt" 2>/dev/null)" \
        "$([ -f "$d/db.dump" ] && echo "  (含数据库快照)")"
    done
  else
    printf '  （暂无）\n'
  fi
  printf '\n当前：%s\n' "$REF"
}

cmd_import() {
  local f="${1:-}"
  [ -n "$f" ] && [ -f "$f" ] || die "用法：./update.sh import <镜像tar|tar.gz>"
  load_env
  info "导入 $f …"
  case "$f" in
    *.gz|*.tgz) gzip -dc "$f" | docker load ;;
    *) docker load -i "$f" ;;
  esac
  printf '\n导入后的镜像：\n'
  docker images --format '  {{.Repository}}:{{.Tag}}' | grep -F "${IMAGE_REPO##*/}" || true
  local tag; tag="$(ask '要切换到哪个 tag' '')"
  [ -n "$tag" ] || { info "未指定 tag，仅导入未切换"; return 0; }
  docker image inspect "${IMAGE_REPO}:${tag}" >/dev/null 2>&1 || \
    docker tag "$(ask '本地镜像引用（repo:tag）' '')" "${IMAGE_REPO}:${tag}" 2>/dev/null || \
    die "本地没有 ${IMAGE_REPO}:${tag}，请先 docker tag 成这个名字"
  write_ref "$tag"
  compose_up
  wait_health "$tag" 120 || die "切换后健康检查未通过"
  ok "已切换到 $tag"
}

cmd_local() {
  command -v go >/dev/null 2>&1 || die "未检测到 Go（>=1.26）：https://go.dev/dl/"
  cd "$ROOT"
  if [ -d .git ] && command -v git >/dev/null 2>&1; then
    info "拉取最新代码（--ff-only）…"
    git pull --ff-only || warn "git pull 未快进，沿用当前代码"
  fi
  if command -v npm >/dev/null 2>&1; then
    info "重建前端静态产物…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "编译内嵌单二进制…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn "未检测到 npm：编译**不内嵌前端**的后端"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok "编译完成 → $ROOT/artex（重启服务后生效）"
}

# ── 页面一键更新的宿主侧助手 ─────────────────────────────
# 容器内服务把请求写到 $STATE_DIR/update-bus/request（挂在 /app/state/update-bus），
# 本进程轮询到后调用同一份 update.sh to，完成备份、拉镜像、重建容器与失败回滚；
# 状态写 status，页面再通过 /api/update/status 读取。容器被重建不影响助手。
write_bus_status() { # $1=state $2=target $3=from $4=request_id $5=message $6=started
  local state="$1" target="$2" from="$3" rid="$4" msg="$5" started="$6"
  [ -n "$started" ] || started="$(date '+%Y-%m-%dT%H:%M:%S%z')"
  local tmp="$STATE_DIR/update-bus/status.tmp"
  {
    printf 'state=%s\n' "$state"
    printf 'target=%s\n' "$target"
    printf 'from=%s\n' "$from"
    printf 'request_id=%s\n' "$rid"
    printf 'message=%s\n' "$msg"
    printf 'started_at=%s\n' "$started"
    printf 'updated_at=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')"
  } > "$tmp"
  mv -f "$tmp" "$STATE_DIR/update-bus/status"
}

cmd_watch() {
  load_env
  local bus="$STATE_DIR/update-bus"
  mkdir -p "$bus"
  chmod 700 "$bus" 2>/dev/null || true
  local pidfile="$bus/watcher.pid"
  if [ -f "$pidfile" ]; then
    local oldpid; oldpid="$(cat "$pidfile" 2>/dev/null || true)"
    if [ -n "$oldpid" ] && [ "$oldpid" != "$$" ] && kill -0 "$oldpid" 2>/dev/null; then
      info "更新助手已在运行（PID $oldpid）"
      return 0
    fi
  fi
  echo "$$" > "$pidfile"
  trap 'rm -f "$pidfile"' EXIT
  info "更新助手已启动（PID $$），监听 $bus"
  while true; do
    printf '%s\n' "$(date +%s)" > "$bus/heartbeat.tmp" 2>/dev/null && mv -f "$bus/heartbeat.tmp" "$bus/heartbeat" 2>/dev/null || true
    if [ -f "$bus/request" ] && [ ! -f "$bus/running" ]; then
      if ! mv -f "$bus/request" "$bus/running" 2>/dev/null; then
        sleep 1
        continue
      fi
      local rid="" target=""
      while IFS='=' read -r k v; do
        case "$k" in
          id) rid="$v" ;;
          target) target="$v" ;;
        esac
      done < "$bus/running"
      if ! printf '%s' "$target" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
        write_bus_status "failed" "$target" "" "$rid" "非法版本号：$target" ""
        rm -f "$bus/running"
        sleep 1
        continue
      fi
      local from started rc=0
      from="$(version_of 2>/dev/null || echo "$IMAGE_TAG")"
      started="$(date '+%Y-%m-%dT%H:%M:%S%z')"
      : > "$bus/update.log"
      write_bus_status "running" "$target" "$from" "$rid" "正在备份数据库、拉取镜像并重建容器…" "$started"
      info "收到页面更新请求：$target（请求 $rid）"
      # --online：只有页面一键在线更新这个分支触发更新前数据库快照与校验。
      bash "$0" to "$target" --online >> "$bus/update.log" 2>&1 || rc=$?
      if [ "$rc" -eq 0 ]; then
        write_bus_status "done" "$target" "$from" "$rid" "已升级到 $target" "$started"
        info "页面更新完成：$target"
      else
        write_bus_status "failed" "$target" "$from" "$rid" "更新失败（退出码 $rc），请查看更新日志" "$started"
        warn "页面更新失败：$target（退出码 $rc）"
      fi
      rm -f "$bus/running"
    fi
    sleep 2
  done
}

cmd_help() {
  # 打印文件头的注释块：从第 2 行到 `set -euo pipefail` 之前。
  sed -n '2,/^set -euo/{
    /^set -euo/d
    p
  }' "$0"
  printf '\n'
  if [ -f "$ENV_FILE" ]; then load_env; printf '当前镜像：%s\n' "$REF"; fi
}

case "${1:-help}" in
  check)    shift || true; cmd_check "$@" ;;
  to|update) shift || true; cmd_to "$@" ;;
  rollback) shift || true; cmd_rollback "$@" ;;
  backup)   shift || true; cmd_backup "$@" ;;
  list|ls)  shift || true; cmd_list "$@" ;;
  import)   shift || true; cmd_import "$@" ;;
  local)    shift || true; cmd_local "$@" ;;
  watch)    shift || true; cmd_watch "$@" ;;
  help|-h|--help) cmd_help ;;
  *) die "未知命令：$1（可用：check / to / rollback / backup / list / import / local / watch）" ;;
esac
