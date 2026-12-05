#!/usr/bin/env bash
# 构建产物与缓存清理：每类只保留最近三版（2026-12-05 用户铁律）。
#
# 背景：2026-12-04 服务器 /root 堆了 60 个交叉编译二进制、50 个源码目录、
# 26GB buildkit 缓存，磁盘写满后 PostgreSQL 的 checkpoint 写坏，数据库只能重建。
#
# 用法：
#   ./scripts/prune-artifacts.sh            # 服务器（保留最近 3 版）
#   KEEP=3 ./scripts/prune-artifacts.sh     # 自定义保留份数
#   DRY=1 ./scripts/prune-artifacts.sh      # 只打印将删除什么，不执行
#
# 清理对象（每类 KEEP 份）：
#   1. rongsec/artex-a 的版本 tag（latest 永不删）
#   2. /root 下的 artex-hs-<ver> 交叉编译二进制
#   3. /root 下的 artex-src<ver> 源码副本目录
#   4. /root 下的 artex-*.tar.gz / pgdata-backup-*.tgz 备份包
#   5. buildkit 构建缓存（整体 prune；用时按需重建）
#   6. 悬空镜像（dangling）
set -euo pipefail

KEEP="${KEEP:-3}"
DRY="${DRY:-0}"
ROOT_DIR="${ROOT_DIR:-/root}"
IMG_REPO="${IMG_REPO:-rongsec/artex-a}"

run() {
  if [ "$DRY" = "1" ]; then
    echo "  [dry] $*"
  else
    eval "$@"
  fi
}

echo "== 1) 镜像 tag（保留最近 $KEEP 个版本 + latest）"
# 按创建时间倒序，跳过 latest，取第 KEEP+1 个之后的全部删除
mapfile -t tags < <(docker images "$IMG_REPO" --format '{{.Tag}}\t{{.CreatedAt}}' \
  | grep -v '^latest' | sort -k2 -r | awk '{print $1}')
if [ "${#tags[@]}" -gt "$KEEP" ]; then
  for t in "${tags[@]:$KEEP}"; do
    echo "  删除镜像 $IMG_REPO:$t"
    run "docker rmi '$IMG_REPO:$t' >/dev/null 2>&1 || true"
  done
else
  echo "  无需删除（$#tags 个版本 ≤ $KEEP）"
fi

echo "== 2) /root 下的交叉编译二进制（保留最近 $KEEP 个）"
mapfile -t bins < <(ls -1t "$ROOT_DIR"/artex-hs-* 2>/dev/null | grep -vE '\.(log|pid|tar\.gz)$' || true)
if [ "${#bins[@]}" -gt "$KEEP" ]; then
  for f in "${bins[@]:$KEEP}"; do
    echo "  删除 $f"
    run "rm -f '$f'"
  done
else
  echo "  无需删除"
fi

echo "== 3) /root 下的源码副本目录（保留最近 $KEEP 个）"
mapfile -t srcs < <(ls -1dt "$ROOT_DIR"/artex-src[0-9]* "$ROOT_DIR"/artex-deploy 2>/dev/null || true)
if [ "${#srcs[@]}" -gt "$KEEP" ]; then
  for d in "${srcs[@]:$KEEP}"; do
    echo "  删除 $d"
    run "rm -rf '$d'"
  done
else
  echo "  无需删除"
fi

echo "== 4) 备份包（保留最近 $KEEP 个）"
mapfile -t packs < <(ls -1t "$ROOT_DIR"/artex-*.tar.gz "$ROOT_DIR"/pgdata-backup-*.tgz "$ROOT_DIR"/artex-*keep* 2>/dev/null || true)
if [ "${#packs[@]}" -gt "$KEEP" ]; then
  for f in "${packs[@]:$KEEP}"; do
    echo "  删除 $f"
    run "rm -rf '$f'"
  done
else
  echo "  无需删除"
fi

echo "== 5) buildkit 构建缓存"
run "docker builder prune -af >/dev/null 2>&1 || true"

echo "== 6) 悬空镜像"
run "docker image prune -f >/dev/null 2>&1 || true"

echo "== 磁盘水位"
df -h / | tail -1
