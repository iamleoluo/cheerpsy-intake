import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db import make_session_factory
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


def make_app(tmp_path, **kw):
    st = Settings(database_url=f"sqlite:///{tmp_path}/t.db", secret_key="test", **kw)
    app = create_app(st)
    with app.state.sf() as db:
        for u, role in (("admin", "admin"), ("clerk", "staff"), ("t1", "therapist"), ("t2", "therapist")):
            db.add(User(username=u, display_name=u, role=role, password_hash=hash_password("password12345")))
        db.commit()
    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path, rate_limit_max=1000)


def login(app, username):
    c = TestClient(app, follow_redirects=False)
    r = c.post("/staff/login", data={"username": username, "password": "password12345"})
    assert r.status_code == 303
    return c


def csrf_of(c):
    # 從任一頁面取出 csrf token
    import re
    html = c.get("/staff/").text
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


@pytest.fixture
def public(app):
    return TestClient(app, follow_redirects=False)


def submit(client, **over):
    d = dict(VALID)
    d.update(over)
    return client.post("/submit", data=d)
