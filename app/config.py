import base64
import hashlib
import os
from dataclasses import dataclass, field

DEFAULT_SECRET = "dev-only-insecure-secret"


class ConfigError(RuntimeError):
    """設定不安全／不完整。訊息只列變數名稱，不含任何值。"""


def _b(name: str, default: str = "0") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


def _norm_path(p: str) -> str:
    p = (p or "").strip().strip("/")
    return f"/{p}" if p else ""


@dataclass
class Settings:
    env: str = "development"
    database_url: str = "sqlite:///./data/intake.db"
    secret_key: str = DEFAULT_SECRET
    encryption_key: str = ""   # Fernet 金鑰；可用逗號分隔多把（第一把加密，其餘僅供解密）
    hmac_key: str = ""         # blind index 與 IP 雜湊用
    base_path: str = ""        # 例如 /intake
    public_url: str = "http://127.0.0.1:3100/"
    clinic_name: str = "慈恩心理治療所"
    cookie_secure: bool = False
    trust_proxy: bool = False  # True：來源 IP 取 CF-Connecting-IP
    # 公開表單。只有「成功儲存」的送出才計入各項額度；失敗／無效的送出不計。
    global_daily_limit: int = 1000  # 全站每個臺北（Asia/Taipei）日曆日成功儲存總數；超過後非豁免 IP 當天不再受理；0 = 停用
    daily_limit: int = 0            # 選用：每 IP 每個臺北日曆日成功儲存份數；0 = 停用（預設；診所共用 IP，不建議啟用）
    rate_limit_max: int = 0         # 選用：每 IP 短時間窗內成功儲存上限；0 = 停用（預設）
    rate_limit_window: int = 600
    ip_allowlist: str = ""          # 逗號分隔的 IP／CIDR；豁免全站每日上限與失敗封鎖
    auto_allow_server_ip: bool | None = None  # 自動把「伺服器自己的公開 IP」視同白名單；None → production 為 True
    server_ip_refresh: int = 300    # 公開 IP 重新查詢間隔（秒）
    form_fail_max: int = 30         # 失敗（驗證錯誤／Turnstile／honeypot）的 POST：每 IP 在視窗內超過此數才暫時封鎖
    form_fail_window: int = 3600
    # 員工登入：同帳號、同 IP 失敗達 login_max_failures 次（login_fail_window 內）即鎖 login_lock_minutes 分鐘
    login_max_failures: int = 20
    login_lock_minutes: int = 15
    login_fail_window: int = 3600
    turnstile_required: bool | None = None  # None → production 為 True、其餘 False
    turnstile_site_key: str = ""
    turnstile_secret_key: str = ""
    session_idle: int = 30 * 60
    session_absolute: int = 12 * 3600
    max_body_bytes: int = 64 * 1024
    backup_enabled: bool = False
    backup_dir: str = "./data/backups"
    backup_keep: int = 14
    backup_interval: int = 24 * 3600
    min_password_len: int = 10

    @property
    def production(self) -> bool:
        return self.env == "production"

    @property
    def turnstile_enforced(self) -> bool:
        if self.turnstile_required is None:
            return self.production
        return self.turnstile_required

    @property
    def auto_allow_enabled(self) -> bool:
        return self.production if self.auto_allow_server_ip is None else self.auto_allow_server_ip

    @property
    def allow_networks(self) -> list:
        from .netident import parse_networks
        return parse_networks(self.ip_allowlist)

    @property
    def session_cookie_secure(self) -> bool:
        return self.production or self.cookie_secure

    @property
    def cookie_path(self) -> str:
        return self.base_path or "/"

    def finalize(self, web: bool = True) -> "Settings":
        """正規化＋驗證。production 缺少／使用預設 secret 時拒絕啟動（fail closed）。"""
        self.base_path = _norm_path(self.base_path)
        if self.production:
            self.min_password_len = max(self.min_password_len, 12)
        problems = []
        try:
            self.allow_networks
        except ValueError:
            problems.append("INTAKE_IP_ALLOWLIST 含有無效的 IP／CIDR")
        if self.production:
            if self.secret_key == DEFAULT_SECRET or len(self.secret_key) < 32:
                problems.append("INTAKE_SECRET_KEY 缺少、為預設值或少於 32 字元")
            if not self.encryption_key:
                problems.append("INTAKE_ENCRYPTION_KEY 未設定")
            else:
                from cryptography.fernet import Fernet
                try:
                    for k in self.encryption_key.split(","):
                        Fernet(k.strip().encode())
                except Exception:
                    problems.append("INTAKE_ENCRYPTION_KEY 不是有效的 Fernet 金鑰")
            if len(self.hmac_key) < 32:
                problems.append("INTAKE_HMAC_KEY 未設定或少於 32 字元")
            if not self.trust_proxy:
                problems.append("INTAKE_TRUST_PROXY 必須為 1（容器位於 Cloudflare Tunnel 之後）")
            if self.database_url.startswith("sqlite") and ":memory:" in self.database_url:
                problems.append("INTAKE_DATABASE_URL 不可使用記憶體資料庫")
        if web and self.turnstile_enforced and not (self.turnstile_site_key and self.turnstile_secret_key):
            problems.append("Turnstile 為必要，但 INTAKE_TURNSTILE_SITE_KEY／INTAKE_TURNSTILE_SECRET_KEY 未設定"
                            "（確定要暫時不驗證請明確設 INTAKE_TURNSTILE_REQUIRED=false）")
        if problems:
            raise ConfigError("設定不安全，拒絕啟動：\n - " + "\n - ".join(problems))
        return self

    def derived_keys(self) -> tuple[str, str]:
        """非 production 且未提供金鑰時，由 secret_key 推導（僅供開發／測試）。"""
        enc, mac = self.encryption_key, self.hmac_key
        if not enc:
            enc = base64.urlsafe_b64encode(hashlib.sha256(b"enc|" + self.secret_key.encode()).digest()).decode()
        if not mac:
            mac = hashlib.sha256(b"mac|" + self.secret_key.encode()).hexdigest()
        return enc, mac

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        d = cls()
        tr = e("INTAKE_TURNSTILE_REQUIRED")
        return cls(
            env=e("INTAKE_ENV", d.env).strip().lower(),
            database_url=e("INTAKE_DATABASE_URL", d.database_url),
            secret_key=e("INTAKE_SECRET_KEY", d.secret_key),
            encryption_key=e("INTAKE_ENCRYPTION_KEY", ""),
            hmac_key=e("INTAKE_HMAC_KEY", ""),
            base_path=e("INTAKE_BASE_PATH", ""),
            public_url=e("INTAKE_PUBLIC_URL") or e("INTAKE_PUBLIC_FORM_URL", d.public_url),
            clinic_name=e("INTAKE_CLINIC_NAME", d.clinic_name),
            cookie_secure=_b("INTAKE_COOKIE_SECURE"),
            trust_proxy=_b("INTAKE_TRUST_PROXY"),
            rate_limit_max=int(e("INTAKE_RATE_LIMIT_MAX", d.rate_limit_max)),
            rate_limit_window=int(e("INTAKE_RATE_LIMIT_WINDOW", d.rate_limit_window)),
            daily_limit=int(e("INTAKE_DAILY_LIMIT", d.daily_limit)),
            global_daily_limit=int(e("INTAKE_GLOBAL_DAILY_LIMIT", d.global_daily_limit)),
            ip_allowlist=e("INTAKE_IP_ALLOWLIST", ""),
            auto_allow_server_ip=None if e("INTAKE_AUTO_ALLOW_SERVER_IP") is None else _b("INTAKE_AUTO_ALLOW_SERVER_IP"),
            server_ip_refresh=int(e("INTAKE_SERVER_IP_REFRESH", d.server_ip_refresh)),
            form_fail_max=int(e("INTAKE_FORM_FAIL_MAX", d.form_fail_max)),
            form_fail_window=int(e("INTAKE_FORM_FAIL_WINDOW", d.form_fail_window)),
            login_max_failures=int(e("INTAKE_LOGIN_MAX_FAILURES", d.login_max_failures)),
            login_lock_minutes=int(e("INTAKE_LOGIN_LOCK_MINUTES", d.login_lock_minutes)),
            turnstile_required=None if tr is None else tr.strip().lower() in ("1", "true", "yes", "on"),
            turnstile_site_key=e("INTAKE_TURNSTILE_SITE_KEY", ""),
            turnstile_secret_key=e("INTAKE_TURNSTILE_SECRET_KEY", ""),
            backup_enabled=_b("INTAKE_BACKUP_ENABLED", "1" if e("INTAKE_ENV", "").lower() == "production" else "0"),
            backup_dir=e("INTAKE_BACKUP_DIR", d.backup_dir),
            backup_keep=int(e("INTAKE_BACKUP_KEEP", d.backup_keep)),
        )
