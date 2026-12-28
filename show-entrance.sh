#!/usr/bin/env bash
# =============================================================================
# 查看 / 找回平台安全入口
#
# 「平台安全」页开启页面伪装与安全入口后，直接访问根地址只会看到 IIS 404；
# 忘记随机入口路径时，在部署机项目目录运行本脚本即可从数据库读取当前入口。
#
# 用法：
#   ./show-entrance.sh                 # 自动识别部署方式（本机 DSN / config.json / Docker）
#   ./show-entrance.sh --host 1.2.3.4  # 指定输出地址中的主机名或 IP
#   ./show-entrance.sh --port 8801     # 指定平台端口（默认 8801）
#   ./show-entrance.sh --dsn postgres://user:pass@host:5432/artex
#   ./show-entrance.sh --mode docker   # 强制从 Docker 数据库容器读取
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
HOST="${ARTEX_PUBLIC_HOST:-}"
PORT="${ARTEX_PORT:-8801}"
DSN="${ARTEX_PG_DSN:-}"
MODE="${ARTEX_MODE:-}"
CONTAINER="${ARTEX_DB_CONTAINER:-}"

die() { echo "错误：$*" >&2; exit 1; }

usage() {
  sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)   HOST="${2:-}"; shift 2 ;;
    --port)   PORT="${2:-}"; shift 2 ;;
    --dsn)    DSN="${2:-}"; shift 2 ;;
    --mode)   MODE="${2:-}"; shift 2 ;;
    -c|--container) CONTAINER="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) die "未知参数：$1（-h 查看用法）" ;;
  esac
done

SQL="SELECT COALESCE(value::jsonb->>'enabled','false') || E'\t' || COALESCE(value::jsonb->>'entrance_path','') FROM settings WHERE key='platform_security'"

# 兼容 test 机/本地二进制部署：从同目录 run_artex.sh 读取 DSN。
if [[ -z "$DSN" && -f "$ROOT/run_artex.sh" ]]; then
  DSN="$(sed -n "s/^export ARTEX_PG_DSN=['\"]\\([^'\"]*\\)['\"]/\\1/p" "$ROOT/run_artex.sh" | head -1)"
fi

# 兼容 config.json 配置（database.dsn 或分字段）。
if [[ -z "$DSN" && -f "$ROOT/config.json" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    DSN="$(python3 - "$ROOT/config.json" <<'PY'
import json, sys, urllib.parse
try:
    d = json.load(open(sys.argv[1], encoding="utf-8")).get("database", {})
except Exception:
    sys.exit(0)
if d.get("dsn"):
    print(d["dsn"]); sys.exit(0)
host = d.get("host") or "127.0.0.1"
port = d.get("port") or 5432
user = d.get("user") or ""
name = d.get("dbname") or ""
if not user or not name:
    sys.exit(0)
pw = d.get("password") or ""
auth = urllib.parse.quote(user, safe="")
if pw:
    auth += ":" + urllib.parse.quote(str(pw), safe="")
sslmode = d.get("sslmode") or "disable"
print(f"postgres://{auth}@{host}:{port}/{name}?sslmode={sslmode}")
PY
)"
  fi
fi

if [[ -z "$MODE" ]]; then
  if [[ -n "$DSN" ]]; then MODE="local"; else MODE="docker"; fi
fi

ROW=""
if [[ "$MODE" == "local" ]]; then
  [[ -n "$DSN" ]] || die "未找到数据库连接（可传 --dsn 或设置 ARTEX_PG_DSN）"
  command -v psql >/dev/null 2>&1 || die "本机未找到 psql，请安装 postgresql-client 或改用 --mode docker"
  ROW="$(psql "$DSN" -At -F $'\t' -c "$SQL" 2>/dev/null || true)"
else
  command -v docker >/dev/null 2>&1 || die "未找到 docker，且未提供 --dsn 本机数据库连接"
  if [[ -f "$ROOT/docker/.env" ]]; then
    # shellcheck disable=SC1091
    set -a; . "$ROOT/docker/.env"; set +a
  fi
  if [[ -f "$ROOT/.env" ]]; then
    # shellcheck disable=SC1091
    set -a; . "$ROOT/.env"; set +a
  fi
  CONTAINER="${CONTAINER:-${ARTEX_DB_CONTAINER:-artex-db}}"
  DUSER="${POSTGRES_USER:-artex}"
  DNAME="${POSTGRES_DB:-artex}"
  docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$CONTAINER" \
    || die "未找到运行中的数据库容器 $CONTAINER（请先运行 ./run.sh，或使用 --dsn）"
  ROW="$(docker exec "$CONTAINER" psql -U "$DUSER" -d "$DNAME" -At -F $'\t' -c "$SQL")"
fi

ENABLED="false"
ENTRANCE=""
if [[ -n "$ROW" ]]; then
  IFS=$'\t' read -r ENABLED ENTRANCE <<< "$ROW"
fi

if [[ -z "$HOST" ]]; then
  HOST="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  [[ -n "$HOST" ]] || HOST="127.0.0.1"
fi

if [[ "$ENABLED" == "true" && -n "$ENTRANCE" ]]; then
  echo "安全入口已开启"
  echo "入口路径：$ENTRANCE"
  echo "访问地址：http://$HOST:$PORT$ENTRANCE"
else
  echo "安全入口未开启（新用户默认不开启）"
  echo "直接访问：http://$HOST:$PORT/login"
  [[ -n "$ENTRANCE" ]] && echo "已保存的入口路径（当前未启用）：$ENTRANCE"
fi