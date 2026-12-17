#!/usr/bin/env bash
# 安裝系統層級 systemd unit（需要 sudo；由 Wei 手動執行，本 repo 的任何自動流程都不會執行它）。
#   sudo deploy/linux/install-systemd.sh [服務使用者，預設為 sudo 前的使用者]
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "請用 sudo 執行" >&2; exit 1; }
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
RUN_USER="${1:-${SUDO_USER:-}}"
[ -n "$RUN_USER" ] || { echo "請指定使用者（需在 docker 群組）" >&2; exit 1; }
id -nG "$RUN_USER" | tr ' ' '\n' | grep -qx docker || { echo "$RUN_USER 不在 docker 群組" >&2; exit 1; }
[ -f "$REPO_DIR/.env.intake.production" ] || { echo "缺少 $REPO_DIR/.env.intake.production" >&2; exit 1; }
for u in cheerpsy-intake.service cheerpsy-intake-healthcheck.service cheerpsy-intake-healthcheck.timer; do
  sed -e "s|@REPO_DIR@|$REPO_DIR|g" -e "s|@USER@|$RUN_USER|g" "$REPO_DIR/deploy/linux/$u" > "/etc/systemd/system/$u"
  chmod 644 "/etc/systemd/system/$u"
done
systemctl daemon-reload
systemctl enable docker
systemctl enable cheerpsy-intake.service cheerpsy-intake-healthcheck.timer
echo "已安裝並啟用（尚未啟動）。立即啟動：sudo systemctl start cheerpsy-intake.service cheerpsy-intake-healthcheck.timer"
