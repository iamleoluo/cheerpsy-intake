import os
from dataclasses import dataclass


def _b(name: str, default: str = "0") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    database_url: str = "sqlite:///./data/intake.db"
    secret_key: str = "dev-only-insecure-secret"
    public_form_url: str = "http://127.0.0.1:3100/"
    clinic_name: str = "慈恩心理治療所"
    cookie_secure: bool = False
    trust_proxy: bool = False
    rate_limit_max: int = 5
    rate_limit_window: int = 600
    login_rate_max: int = 10
    login_rate_window: int = 900
    turnstile_enabled: bool = False
    turnstile_site_key: str = ""
    turnstile_secret: str = ""
    session_max_age: int = 8 * 3600

    @classmethod
    def from_env(cls) -> "Settings":
        e = os.environ.get
        d = cls()
        return cls(
            database_url=e("INTAKE_DATABASE_URL", d.database_url),
            secret_key=e("INTAKE_SECRET_KEY", d.secret_key),
            public_form_url=e("INTAKE_PUBLIC_FORM_URL", d.public_form_url),
            clinic_name=e("INTAKE_CLINIC_NAME", d.clinic_name),
            cookie_secure=_b("INTAKE_COOKIE_SECURE"),
            trust_proxy=_b("INTAKE_TRUST_PROXY"),
            rate_limit_max=int(e("INTAKE_RATE_LIMIT_MAX", d.rate_limit_max)),
            rate_limit_window=int(e("INTAKE_RATE_LIMIT_WINDOW", d.rate_limit_window)),
            turnstile_enabled=_b("INTAKE_TURNSTILE_ENABLED"),
            turnstile_site_key=e("INTAKE_TURNSTILE_SITE_KEY", ""),
            turnstile_secret=e("INTAKE_TURNSTILE_SECRET", ""),
        )
