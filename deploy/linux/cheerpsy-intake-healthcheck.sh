#!/usr/bin/env bash
# 健康檢查（由 systemd timer 每 2 分鐘呼叫；形式與 cheerpsy-healthcheck.sh 相同，但只管 cheerpsy-intake）：
#   1. 先 `compose up -d`（不 build）確保容器存在 —— 容器被手動移除或 daemon 剛啟動時會補起來
#   2. 檢查 intake 容器的 Docker 健康狀態（Dockerfile 的 HEALTHCHECK → /healthz）
#   3. 連續 3 次失敗就 `compose restart intake`
# 只操作 compose 專案 cheerpsy-intake；不碰其他容器、不動 volume。
set -u
REPO_DIR="${CHEERPSY_INTAKE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
STATE_DIR="${CHEERPSY_INTAKE_STATE_DIR:-${XDG_RUNTIME_DIR:-/tmp}/cheerpsy-intake-health}"
MAX_FAILS="${CHEERPSY_INTAKE_MAX_FAILS:-3}"
SERVICE=intake
CONTAINER=cheerpsy-intake

cd "$REPO_DIR" || { echo "找不到 $REPO_DIR" >&2; exit 1; }
COMPOSE=(docker compose -p cheerpsy-intake -f "$REPO_DIR/docker-compose.yml")
mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"
log() { echo "$(date '+%F %T') $*"; }

# 1) 確保容器存在（只啟動缺少的；不 build、不加 --force-recreate）
"${COMPOSE[@]}" up -d --no-build >/dev/null 2>&1 || log "compose up -d 失敗（可能尚未 build 或缺少 .env.intake.production）"

# 2) 狀態：healthy 才算通過；starting 視為通過（寬限期內不計失敗）
status="$(docker inspect --format '{{if .State.Running}}{{if .State.Health}}{{.State.Health.Status}}{{else}}nohealthcheck{{end}}{{else}}notrunning{{end}}' "$CONTAINER" 2>/dev/null || echo missing)"
f="$STATE_DIR/$SERVICE.fails"
case "$status" in
  healthy|starting|nohealthcheck) rm -f "$f"; exit 0 ;;
esac

n=$(( $(cat "$f" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$f"
log "$CONTAINER 狀態=$status（連續失敗 $n/$MAX_FAILS）"
if [ "$n" -ge "$MAX_FAILS" ]; then
  log "重啟 $SERVICE"
  "${COMPOSE[@]}" restart "$SERVICE" && rm -f "$f"
fi
exit 0
