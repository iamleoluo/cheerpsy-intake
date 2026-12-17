# 初診個人資料表（apps/intake）

獨立於 Cheerpsy（apps/api、apps/web）的小系統：個案掃 QR code 填初診資料，工作人員登入檢視。
**不共用** Cheerpsy 的資料庫、帳號、程式碼或路由，也不 import 它們。

## 技術選擇
- FastAPI + Jinja2 伺服器端渲染（不需 Node，手機友善純 HTML/CSS）
- **獨立的 SQLite 檔**（預設 `data/intake.db`）：資料量小、單機、與正式 Postgres 完全隔離，備份只要複製檔案。可用 `INTAKE_DATABASE_URL` 換成別的 SQLAlchemy URL。
- 自己的帳號系統（bcrypt + 簽章 cookie + CSRF token），角色：admin／staff（行政）／therapist（心理師）

## 本機啟動
```bash
cd apps/intake
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
cp .env.example .env            # 修改 INTAKE_SECRET_KEY
set -a; . ./.env; set +a
.venv/bin/python cli.py create-user --username admin --role admin   # 建立第一個管理員（互動輸入密碼）
.venv/bin/uvicorn app.main:app_factory --factory --host 127.0.0.1 --port 3100
```
- 個案表單：http://127.0.0.1:3100/　　工作人員：http://127.0.0.1:3100/staff/
- 管理員登入後在「帳號」頁新增行政、心理師帳號。
- 測試：`.venv/bin/pytest`

## 環境變數（前綴 INTAKE_）
| 變數 | 說明 | 預設 |
|---|---|---|
| DATABASE_URL | 資料庫 | sqlite:///./data/intake.db |
| SECRET_KEY | 簽章 cookie 用，**上線必改** | 開發用不安全值 |
| PUBLIC_FORM_URL | QR code 編碼的網址 | http://127.0.0.1:3100/ |
| COOKIE_SECURE | 上線（HTTPS）設 1 | 0 |
| TRUST_PROXY | 在 Cloudflare/反向代理後設 1，才採用 CF-Connecting-IP／X-Forwarded-For 當來源 IP | 0 |
| RATE_LIMIT_MAX / RATE_LIMIT_WINDOW | 每 IP 在視窗（秒）內最多送出次數 | 5 / 600 |
| TURNSTILE_ENABLED / TURNSTILE_SITE_KEY / TURNSTILE_SECRET | Cloudflare Turnstile，開發關閉 | 0 |
| CLINIC_NAME | 表單抬頭 | 慈恩心理治療所 |

## 權限
- 公開端只有 `GET /`（表單）、`POST /submit`、`GET /thanks`、`/healthz`，沒有任何讀取／列表端點。
- 管理員／行政：全部資料、搜尋、標記已處理、指派心理師、CSV、列印、QR code；管理員另可管帳號、看存取紀錄。
- 心理師：只看指派給自己的；他人的資料一律回 404。
- 列表遮罩身分證號、手機中段、主訴；進入單筆（view）、列印、匯出、指派等都寫入存取紀錄。

## 子網址上線（僅文件，尚未部署）
1. 建置映像並以獨立 compose 專案執行（勿放進 Cheerpsy 的 compose）：
```yaml
# docker-compose.intake.yml
services:
  intake:
    build: ./apps/intake
    restart: unless-stopped
    env_file: ./apps/intake/.env.production   # 內含 SECRET_KEY、PUBLIC_FORM_URL=https://intake.<網域>/、COOKIE_SECURE=1、TRUST_PROXY=1、Turnstile
    volumes: [intake_data:/data]
    ports: ["127.0.0.1:8100:8100"]
volumes:
  intake_data:
```
2. Cloudflare Tunnel 的 ingress 加一條（放在 catch-all 之前）：
```yaml
  - hostname: intake.<網域>
    service: http://localhost:8100
```
並在 Cloudflare DNS 新增 `intake` 的 CNAME 指向該 Tunnel。
3. 啟用 Turnstile：建立 widget，填入 SITE_KEY／SECRET，`TURNSTILE_ENABLED=1`。
4. 建立第一個管理員：`docker compose -f docker-compose.intake.yml exec intake python cli.py create-user --username admin --role admin`
5. 備份 volume 內的 `intake.db`。頻率限制為單行程記憶體，請維持單一 worker。

## 已知限制／後續
- 鄉鎮市區為文字輸入（縣市為下拉），尚未內建全台行政區對照與郵遞區號自動帶入。
- 資料庫內個資未做欄位加密（依賴磁碟與主機權限）；可視需求再加。
- 尚無資料保存期限／刪除功能。
