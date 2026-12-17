import json
import re

from fastapi.testclient import TestClient

from app import regions, schema
from tests.conftest import submit


def test_regions_data_complete():
    assert len(regions.REGIONS) == 22
    total = sum(len(v) for v in regions.REGIONS.values())
    assert total >= 360
    for city, ds in regions.REGIONS.items():
        assert ds, city
        for d, z in ds.items():
            assert re.fullmatch(r"\d{3}", z), (city, d, z)
    r = regions.REGIONS
    assert r["臺北市"]["大安區"] == "106" and r["新北市"]["板橋區"] == "220" and r["臺中市"]["西屯區"] == "407"
    assert r["高雄市"]["前鎮區"] == "806" and r["花蓮縣"]["花蓮市"] == "970" and r["連江縣"]["南竿鄉"] == "209"


def test_static_json_matches_python_data(app):
    c = TestClient(app)
    assert c.get("/static/regions.json").json() == regions.REGIONS


def test_check_combinations():
    assert regions.check("臺北市", "大安區", "106")[3] is None
    assert regions.check("台北市", "大安區", "")[:3] == ("臺北市", "大安區", "106")  # 台→臺、自動帶入
    assert regions.check("臺北市", "大安區", "220")[3]            # 區號不符
    assert regions.check("臺北市", "板橋區", "")[3]               # 區不屬於該縣市
    assert regions.check("火星市", "大安區", "106")[3]
    assert regions.check("", "", "")[3]


def test_server_validates_address_combo(app, public):
    from tests.conftest import B
    assert submit(public, city="新北市", district="大安區").status_code == 400
    assert submit(public, postal="220").status_code == 400
    assert submit(public, city="火星").status_code == 400
    r = submit(public, postal="")
    assert r.status_code == 303                                    # 空白 → 自動帶入 106
    with app.state.sf() as db:
        from app.models import Submission
        d = app.state.vault.decrypt(db.query(Submission).one().payload_enc)
    assert (d["city"], d["district"], d["postal"]) == ("臺北市", "大安區", "106")


def test_form_js_is_local_and_has_logic():
    js = open("app/static/form.js", encoding="utf-8").read()
    assert "http://" not in js and "https://" not in js
    for token in ("regions", "fixDays", "getDate", "postal"):
        assert token in js
