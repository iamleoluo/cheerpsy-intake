import re

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models import User
from app.security import hash_password

VALID = {
    "consent": "1", "name": "王小明", "gender": "男", "nationality": "本國", "id_number": "A123456789",
    "birth_y": "80", "birth_m": "5", "birth_d": "20", "mobile": "0912345678",
    "home_area": "02", "home_phone": "23456789", "contact_time": "晚上", "email": "a@b.com",
    "postal": "106", "city": "台北市", "district": "大安區", "street": "忠孝東路", "section": "四",
    "number": "1", "floor": "5", "education": "大學", "marriage": "未婚", "occupation": "商",
    "ec_name": "王大明", "ec_relation": "父親", "ec_mobile": "0922333444",
    "referral": ["自行前來"], "complaint": "最近睡不好，很焦慮",
}
PW = "password12345"


def prod_settings(tmp_path, **kw):
    base = dict(env="production", database_url=f"sqlite:///{tmp_path}/p.db", secret_key="s" * 40,
                encryption_key=Fernet.generate_key().decode(), hmac_key="h" * 40, trust_proxy=True,
                base_path="/intake", public_url="https://cheerpsies.com/intake/",
                turnstile_required=False, rate_limit_max=0, daily_limit=0, auto_allow_server_ip=False)
    base.update(kw)
    return Settings(**base)


def seed_users(app):
    with app.state.sf() as db:
        for u, role in (("admin", "admin"), ("clerk", "staff"), ("t1", "therapist"), ("t2", "therapist")):
            db.add(User(username=u, display_name=u, role=role, password_hash=hash_password(PW)))
        db.commit()


def make_app(tmp_path, **kw):
    kw.setdefault("rate_limit_max", 1000)
    st = Settings(database_url=f"sqlite:///{tmp_path}/t.db", secret_key="test", **kw)
    app = create_app(st)
    seed_users(app)
    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


def B(app):
    return app.state.settings.base_path


def get_lt(c, base=""):
    return re.search(r'name="lt" value="([^"]+)"', c.get(f"{base}/staff/login").text).group(1)


def bad_login(c, username, password="wrong-password", base=""):
    return c.post(f"{base}/staff/login", data={"username": username, "password": password, "lt": get_lt(c, base)})


def login(app, username, password=PW, **client_kw):
    base = B(app)
    c = TestClient(app, follow_redirects=False, **client_kw)
    r = c.post(f"{base}/staff/login", data={"username": username, "password": password, "lt": get_lt(c, base)})
    assert r.status_code == 303, r.status_code
    return c


def csrf_of(c, base=""):
    html = c.get(f"{base}/staff/").text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


@pytest.fixture
def public(app):
    return TestClient(app, follow_redirects=False)


def submit(client, base="", **over):
    d = dict(VALID)
    d.update(over)
    return client.post(f"{base}/submit", data=d)
