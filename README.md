# cheerpsy-intake — 初診個人資料表

個案掃 QR code 填初診資料，工作人員登入檢視。**獨立於 Cheerpsy 主系統**（本 repo 原為其 `apps/intake`，已拆出並保留歷史）：
不共用資料庫、帳號、程式碼或路由。正式環境掛在 `https://cheerpsies.com/intake`。

## 技術
- FastAPI + Jinja2 伺服器端渲染；JS 只有 `app/static/*.js`（無 inline script，符合 CSP）。
- 獨立 SQLite（WAL）。正式環境在 named volume `cheerpsy-intake_intake_data`（`/data/intake.db`）。
- 帳號系統自有：bcrypt、伺服器端 session、CSRF token。

## 本機開發
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt   # 缺 ensurepip 時見下方備註
cp .env.example .env && set -a && . ./.env && set +a
.venv/bin/python cli.py create-user --username admin --role admin        # 互動輸入密碼
.venv/bin/uvicorn app.main:app_factory --factory --host 127.0.0.1 --port 3100
.venv/bin/pytest
```
開發環境（`INTAKE_ENV` 未設）：Turnstile 預設關閉；未提供加密金鑰時由 `INTAKE_SECRET_KEY` 推導（**僅供開發**）。
想模擬正式的子路徑：加 `INTAKE_BASE_PATH=/intake`，網址為 `http://127.0.0.1:3100/intake/`。
> 備註：若系統沒有 python3-venv／pip，可 `python3 -m venv --without-pip .venv` 再用 get-pip.py 裝進該 venv。

## 環境變數（前綴 INTAKE_）
| 變數 | 說明 | 預設 |
|---|---|---|
| ENV | `production` 會啟用嚴格檢查（見下） | development |
| BASE_PATH | 路徑前綴，如 `/intake`；其餘路徑一律 404 | 空 |
| PUBLIC_URL | QR code 編碼的網址 | http://127.0.0.1:3100/ |
| DATABASE_URL | 資料庫 | sqlite:///./data/intake.db |
| SECRET_KEY | 登入表單簽章；production ≥32 字元且不可為預設 | 開發用不安全值 |
| ENCRYPTION_KEY | Fernet 金鑰（可逗號分隔多把：第一把加密，其餘只解密） | 開發時推導 |
| HMAC_KEY | blind index／IP 雜湊用，≥32 字元 | 開發時推導 |
| TRUST_PROXY | 1：來源 IP 取 `CF-Connecting-IP`（production 必須為 1） | 0 |
| TURNSTILE_REQUIRED | production 預設 true；dev 預設 false | — |
| TURNSTILE_SITE_KEY / TURNSTILE_SECRET_KEY | Cloudflare Turnstile 金鑰 | 空 |
| GLOBAL_DAILY_LIMIT | 全站每個臺北日曆日成功儲存總數上限；超過後**非豁免 IP** 當天不再受理（顯示請聯絡診所）；0 = 停用 | 1000 |
| IP_ALLOWLIST | 逗號分隔的 IP／CIDR（IPv4／IPv6）；豁免全站每日上限與失敗封鎖；格式錯誤會拒絕啟動 | 空 |
| AUTO_ALLOW_SERVER_IP | 自動把「伺服器自己的公開 IP」視同白名單（診所 Wi-Fi 與伺服器同一個對外 IP） | production true／其餘 false |
| SERVER_IP_REFRESH | 重新查詢伺服器公開 IP 的間隔（秒） | 300 |
| FORM_FAIL_MAX / FORM_FAIL_WINDOW | 公開表單**失敗**的 POST（驗證錯誤、Turnstile、honeypot）：每 IP 視窗（秒）內達此數即暫時封鎖（豁免 IP 不受限） | 30 / 3600 |
| DAILY_LIMIT | 選用：每 IP 每個臺北日曆日成功儲存上限；0 = 停用。診所共用 IP，**建議維持 0** | 0 |
| RATE_LIMIT_MAX / RATE_LIMIT_WINDOW | 選用：每 IP 短時間窗內成功儲存上限；0 = 停用 | 0 / 600 |
| LOGIN_MAX_FAILURES | 員工登入：同帳號、同 IP 失敗幾次後鎖定 | 20 |
| LOGIN_LOCK_MINUTES | 鎖定分鐘數 | 15 |
| BACKUP_ENABLED / BACKUP_DIR / BACKUP_KEEP | 每日 SQLite 備份（production 預設開） | 0 / ./data/backups / 14 |
| CLINIC_NAME | 表單抬頭 | 慈恩心理治療所 |

**production 拒絕啟動**（fail closed，訊息只列變數名稱）：secret 缺少／預設／過短、加密或 HMAC 金鑰缺少或無效、
未設 TRUST_PROXY、Turnstile 為必要卻沒有金鑰。CLI 的 `--allow-weak` 在 production 也會被拒絕；production 密碼至少 12 碼。

## 安全措施摘要
- **加密儲存**：身分證號、出生日期、電話／手機、地址、e-mail、緊急通知人、主訴等整包以 Fernet 加密（`payload_enc`）；
  姓名與填表日期為明文以便搜尋。手機、身分證另存 HMAC blind index，搜尋為**完整比對**（手機 10 碼／完整證號；姓名可部分比對）。
- **登入**：依帳號與依 IP 各自計失敗，達 20 次（`LOGIN_MAX_FAILURES`）鎖 15 分鐘（帳號不存在也一樣）；鎖定到期後若再失敗會再鎖，持續暴力破解約每 15 分鐘只能試 1 次；
  **豁免 IP**（`IP_ALLOWLIST`、自動偵測的同網路 IP）不受「每 IP」鎖定，其失敗也不會讓該 IP 被鎖；「每帳號」鎖定對所有人（含豁免 IP）照常適用；
  session 存伺服器端，閒置 30 分鐘、絕對 12 小時；登入換新 session、登出即作廢；
  Cookie：Secure（production）、HttpOnly、SameSite=Strict、Path=/intake；登入表單有簽章 token；POST 皆需 CSRF token。
- **公開端**：只有送出；honeypot、Turnstile（production 強制，驗證失敗拒絕送出）。
  - 只有「成功儲存」的送出才計入額度；失敗的送出（驗證錯誤、Turnstile 重試）**不計入任何額度**。
  - **全站每日上限**（預設 1000，臺北 0 點重置）：當天成功儲存總數達上限後，非豁免 IP 不再受理並顯示「請聯絡診所」。
  - **失敗限制**：同一 IP 每小時約 30 次失敗 POST 才暫時封鎖。
  - **豁免 IP**（`IP_ALLOWLIST` 與自動偵測的同網路 IP）不受全站上限與失敗封鎖限制；豁免者成功儲存的份數仍計入全站總數。
  - 沒有每 IP 每日上限（`DAILY_LIMIT` 預設 0）。
- **同一個網路的自動偵測**：背景執行緒啟動時與每 `SERVER_IP_REFRESH` 秒（預設 300）向
  `https://www.cloudflare.com/cdn-cgi/trace`（備援 `https://1.1.1.1/cdn-cgi/trace`；IPv6 備援 `https://[2606:4700:4700::1111]/cdn-cgi/trace`）
  查詢伺服器自己的公開 IPv4（讀 `ip=` 行，強制走 IPv4），並嘗試 IPv6（取 /64 前綴）。來源 `CF-Connecting-IP` 等於該 IPv4、或在該 IPv6 /64 內即視同白名單。
  查詢逾時 5 秒、在背景執行，不影響請求；失敗保留最後一次成功值；**從未成功就沒有自動白名單**；只接受全球可路由的單播位址（私有／迴路／組播／保留位址拒絕）。
  容器預設 Docker bridge 網路沒有 IPv6 出口，只會偵測到 IPv4；若診所之後有 IPv6，需為 compose 網路啟用 IPv6 才能偵測 /64。
- **標頭**：CSP（允許 challenges.cloudflare.com 的 script／frame／connect）、HSTS、X-Frame-Options DENY、nosniff、
  Referrer-Policy no-referrer、Permissions-Policy；全部動態頁面 `Cache-Control: no-store`；無 /docs、/openapi.json；請求 body ≤64KB。
- **稽核**：登入成功／失敗／鎖定、登出、查看單筆、列印、匯出、指派、處理狀態、新增帳號；管理員在「存取紀錄」頁查看。
  容器關閉 access log（搜尋字串在 URL 內）。
- **備份**：app 內背景執行緒每 24 小時以 SQLite backup API 備份到 `/data/backups`，保留 14 份（權限 600；備份內仍是加密資料）。

## 子路徑上線（cheerpsies.com/intake）
tunnel 轉進來的請求**保留 `/intake` 前綴**；app 同時處理 `/intake` 與 `/intake/`（Next.js 會把 `/intake/` 308 成 `/intake`）。
1. 準備 repo 根目錄的 `.env.intake.production`（已 gitignore、chmod 600）。必填：`INTAKE_ENV=production`、`INTAKE_BASE_PATH=/intake`、
   `INTAKE_PUBLIC_URL=https://cheerpsies.com/intake/`、`INTAKE_TRUST_PROXY=1`、`INTAKE_DATABASE_URL=sqlite:////data/intake.db`、
   `INTAKE_SECRET_KEY`、`INTAKE_ENCRYPTION_KEY`、`INTAKE_HMAC_KEY`、Turnstile 兩個金鑰。
   產生金鑰：`python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"`；其餘用 `secrets.token_urlsafe(48)`。
2. 啟動（compose 專案名固定 `cheerpsy-intake`、容器 `cheerpsy-intake`、volume `intake_data`＝`cheerpsy-intake_intake_data`、只綁 `127.0.0.1:3101`；這三項不可改，否則資料與 tunnel 路由會斷）：
   ```bash
   docker compose -p cheerpsy-intake -f docker-compose.yml up -d --build
   ```
   容器以非 root（uid 10001）、唯讀根檔案系統、`cap_drop: ALL` 執行，只有 `/data` 可寫。
3. 建立管理員：
   ```bash
   docker compose -p cheerpsy-intake -f docker-compose.yml exec -T intake \
     python cli.py create-user --username admin --role admin --password-stdin < 密碼檔
   ```
4. Cloudflare Tunnel（需自行設定；放在主站 catch-all **之前**）：
   ```yaml
   - hostname: cheerpsies.com
     path: ^/intake(/.*)?$
     service: http://localhost:3101
   ```
5. **Turnstile**：在 Cloudflare 建 widget（網域 cheerpsies.com），把金鑰填入 `INTAKE_TURNSTILE_SITE_KEY`／`INTAKE_TURNSTILE_SECRET_KEY`，
   並把 `INTAKE_TURNSTILE_REQUIRED=false` 改為 `true`（或刪掉該行），然後 `docker compose ... up -d` 重建容器。
   在此之前表單**沒有**人機驗證，只靠頻率限制。
6. 注意 HSTS：回應含 `Strict-Transport-Security`，瀏覽器會對整個 `cheerpsies.com` 記住（未加 includeSubDomains）。

## 工作人員帳號
- 管理員登入後在「帳號」頁新增行政／心理師（production 密碼至少 12 碼）。
- 或用 CLI：`cli.py create-user --username X --role staff|therapist|admin --password-stdin`。
- 重設密碼並登出該帳號所有裝置：`cli.py set-password --username X --password-stdin`。
- 角色：admin／staff 看全部、搜尋、標記已處理、指派、CSV、列印、QR；admin 另有帳號與存取紀錄；
  therapist 只看指派給自己的，其他一律 404。

## 備份與還原
- 自動備份在 volume 內 `/data/backups/intake-YYYYmmdd-HHMMSS.db`。這與資料庫在同一個 volume，**請定期複製到主機以外**：
  `docker cp cheerpsy-intake:/data/backups ./intake-backups`（備份檔是加密資料，但仍請妥善保管；**金鑰要另外備份**，沒有金鑰就無法解密）。
- 立即備份：`docker compose -p cheerpsy-intake -f docker-compose.yml exec -T intake python cli.py backup`
- 還原：
  ```bash
  F="docker compose -p cheerpsy-intake -f docker-compose.yml"
  $F stop
  $F run --rm --no-deps intake sh -c 'cp /data/backups/intake-XXXX.db /data/intake.db && rm -f /data/intake.db-wal /data/intake.db-shm'
  $F start
  ```

## 更換金鑰
- **加密金鑰**：產生新金鑰，把 `INTAKE_ENCRYPTION_KEY` 改成 `新,舊`（逗號分隔）→ 重啟 →
  `cli.py rotate-keys`（用新金鑰重新加密全部資料）→ 確認後把舊金鑰從清單移除並重啟。
- **HMAC 金鑰**：改 `INTAKE_HMAC_KEY` → `cli.py reindex`（重建手機／身分證搜尋索引）→ 重啟。（每 IP 每日上限的歷史計數會歸零。）
- **SECRET_KEY**：直接更換並重啟，僅影響尚未送出的登入表單。
- 金鑰遺失＝資料無法解密。請把 env 檔另存到安全位置。

## 舊資料遷移（明文 → 加密）
舊版（無加密）資料庫：先備份，再 `cli.py migrate`（會自動產生 `*.pre-migrate-*.bak`（**含明文**，確認無誤後請刪除）、
轉換、`VACUUM` 並清除 WAL）。可重複執行；新格式會顯示「已是最新格式」。

## 表單
- **必填只有 9 項**（前後端一致，前端以 `required` 屬性＋「*」標示，伺服器端再驗證）：姓名、性別、出生年月日、電話（手機或宅電至少一項）、
  通訊地址（縣市、鄉鎮市區、街路、號；郵遞區號自動帶入）、身分證（未選國籍視同本國；外籍請選「外國」改填居留證／護照號碼）、
  緊急聯絡人姓名、緊急聯絡人電話（手機或宅電至少一項）、如何知道慈恩（可複選，至少一項）。其餘全部選填。
  另有個資蒐集告知的同意勾選（法律必要，非表單資料欄位），未勾選不能送出。
- 「主訴議題（簡單說明想與心理師聊的議題）」為單行文字（選填，最多 300 字）。
- **列印頁**（後台單筆 → 列印）：A4 單頁，最下方為空白的「SOAP紀錄」格子，用 flex 版面撐滿剩餘高度供手寫；只在列印頁出現。
  列印時請在瀏覽器關閉「頁首及頁尾」，並選 A4、邊界「預設」。
- 單選欄位皆為下拉選單；出生日期為民國年／月／日下拉（日數隨月份與閏年調整）。
- 縣市→鄉鎮市區連動，郵遞區號 3 碼自動帶入；資料在 `app/static/regions.json`（22 縣市、371 鄉鎮市區，隨專案提供、無外部 CDN）。
  伺服器端再次驗證縣市／鄉鎮市區／郵遞區號組合（「台」自動視為「臺」）。
- 手機版：單欄、控制項 ≥44px、輸入字級 16px、正確 inputmode／autocomplete、送出鈕固定於底部。

## 開機自動啟動、健康檢查、自動重啟
機制與正式環境 Cheerpsy 相同（docker 開機啟用 → systemd 開機 `compose up -d` → timer 每 2 分鐘檢查、連續 3 次失敗就重啟），只管 `cheerpsy-intake`。

| 層 | 內容 |
|---|---|
| 容器 | `restart: unless-stopped`；Dockerfile `HEALTHCHECK`（`/healthz`，30 秒一次） |
| 方案 A（需 sudo，與正式環境一致） | `deploy/linux/` 的 systemd unit／timer 與 `cheerpsy-intake-healthcheck.sh` |
| 方案 B（免 sudo，已加進 compose） | `autoheal` sidecar（`deploy/autoheal/autoheal.py`） |

**方案 A 安裝（Wei 以有 sudo 的帳號執行；腳本不會自動執行）**
```bash
sudo systemctl is-enabled docker            # 應為 enabled
sudo deploy/linux/install-systemd.sh cheerpsy   # 複製 unit 到 /etc/systemd/system、daemon-reload、enable
sudo systemctl start cheerpsy-intake.service cheerpsy-intake-healthcheck.timer
systemctl list-timers cheerpsy-intake-healthcheck.timer
journalctl -u cheerpsy-intake-healthcheck.service -n 20
```
健康檢查腳本先 `compose up -d --no-build` 確保容器存在，再看 `docker inspect` 的 health 狀態；連續 3 次非 healthy 才 `compose restart intake`。

**方案 B（免 sudo）**：`docker compose up -d --build` 會一併建置並啟動 `cheerpsy-intake-autoheal`。
docker 開機啟用 + `restart: unless-stopped`，所以 sidecar 開機後會自己回來，不需要使用者 systemd／linger。
- 只作用於「帶 label `cheerpsy.autoheal=intake` **且** compose 專案為 `cheerpsy-intake`」的容器，其他容器（含正式 Cheerpsy）不會被列出或重啟。
- 只呼叫 Docker API 的「列容器」與「重啟容器」；不建立、不 exec、不刪除。程式只有約 70 行標準函式庫，可自行審閱。
- sidecar 無網路（`network_mode: none`）、唯讀檔案系統、`cap_drop: ALL`、非 root（需 `DOCKER_GID`，預設 115；請確認 `getent group docker | cut -d: -f3`，不同請寫入 `.env`：`DOCKER_GID=…`）。
- **取捨**：掛載 `/var/run/docker.sock` 等同授予主機 root 等級的 Docker 控制權；label 過濾是 sidecar 程式的行為，不是 Docker 層級的權限限制。
  若不接受，可從 `docker-compose.yml` 刪除 `autoheal` 服務，改用方案 A（裝好方案 A 後兩者同時存在也無害）。
