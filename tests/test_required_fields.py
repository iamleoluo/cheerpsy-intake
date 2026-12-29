"""必填欄位只有 9 項；主訴議題為單行；列印頁有 SOAP紀錄；舊資料仍可顯示。"""
import re
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import schema
from app.models import Submission, utcnow
from tests.conftest import VALID, csrf_of, login, make_app, submit

LABEL = "主訴議題（簡單說明想與心理師聊的議題）"
# 唯一的必填資料（postal 省略 → 由縣市／鄉鎮市區自動帶入；consent 是法律同意，不是表單資料欄位）
MIN = {"consent": "1", "name": "王小明", "gender": "男", "birth_y": "80", "birth_m": "5", "birth_d": "20",
       "mobile": "0912345678", "city": "臺北市", "district": "大安區", "street": "忠孝東路", "number": "1",
       "id_number": "A123456789", "ec_name": "王大明", "ec_mobile": "0922333444", "referral": ["自行前來"]}
REQUIRED_NAMES = {"name", "gender", "birth_y", "birth_m", "birth_d", "id_number", "city", "district", "postal",
                  "street", "number", "ec_name", "consent"}   # 有 required 屬性的欄位（電話／如何知道慈恩為群組）


def posts(client, **over):
    d = dict(MIN)
    d.update(over)
    return client.post("/submit", data=d)


def count(app):
    with app.state.sf() as db:
        return db.query(Submission).count()


# ------------------------------------------------------------------ 只填必填
def test_only_required_fields_can_be_submitted(app, public):
    r = posts(public)
    assert r.status_code == 303 and count(app) == 1
    with app.state.sf() as db:
        d = app.state.vault.decrypt(db.query(Submission).one().payload_enc)
    assert d["postal"] == "106" and d["city"] == "臺北市"                      # 區號自動帶入
    for k in ("nationality", "contact_time", "email", "education", "marriage", "occupation", "ec_relation",
              "complaint", "home_phone", "village", "section", "floor"):
        assert d[k] == "", k                                                  # 其他全部空白


MISSING = [  # (要拿掉的欄位, 錯誤訊息關鍵字)
    (["name"], "請填寫姓名"),
    (["gender"], "請選擇性別"),
    (["birth_y"], "出生日期"), (["birth_m"], "出生日期"), (["birth_d"], "出生日期"),
    (["birth_y", "birth_m", "birth_d"], "出生日期"),
    (["mobile"], "請填寫電話"),
    (["city"], "請選擇縣市"), (["district"], "請選擇鄉鎮市區"),
    (["street"], "請填寫街路"), (["number"], "請填寫號"),
    (["id_number"], "請填寫身分證字號"),
    (["ec_name"], "請填寫緊急聯絡人姓名"),
    (["ec_mobile"], "請填寫緊急聯絡人電話"),
    (["referral"], "如何知道慈恩"),
    (["consent"], "同意"),
]


@pytest.mark.parametrize("drop,msg", MISSING, ids=["+".join(d) for d, _ in MISSING])
def test_each_required_field_missing_is_rejected(app, public, drop, msg):
    d = {k: v for k, v in MIN.items() if k not in drop}
    r = public.post("/submit", data=d)
    assert r.status_code == 400 and msg in r.text
    assert count(app) == 0


def test_blank_strings_count_as_missing(app, public):
    for k in ("name", "id_number", "street", "number", "ec_name", "mobile", "ec_mobile"):
        assert posts(public, **{k: "   "}).status_code == 400, k
    assert count(app) == 0


def test_phone_either_mobile_or_home_for_both_people(app, public):
    r = posts(public, mobile="", home_area="02", home_phone="23456789")       # 本人只有宅電
    assert r.status_code == 303
    r = posts(public, ec_mobile="", ec_home_area="03", ec_home_phone="4567890")  # 緊急聯絡人只有宅電
    assert r.status_code == 303
    assert posts(public, mobile="", home_area="02", home_phone="").status_code == 400   # 只有區碼不算
    assert posts(public, ec_mobile="", ec_home_area="", ec_home_phone="").status_code == 400
    assert posts(public, mobile="12345").status_code == 400                   # 有填就要格式正確
    assert count(app) == 2


OPTIONAL = ["nationality", "contact_time", "contact_time_other", "email", "education", "marriage", "occupation",
            "occupation_other", "ec_relation", "ec_relation_other", "complaint", "home_area", "home_phone", "village",
            "section", "lane", "alley", "floor", "postal", "ec_home_area", "ec_home_phone"]


def test_every_optional_field_can_be_blank(app, public):
    full = dict(VALID, city="臺北市", village="某里", lane="10", alley="2", contact_time_other="", occupation_other="",
                ec_relation_other="", ec_home_area="03", ec_home_phone="4567890")
    assert public.post("/submit", data=full).status_code == 303                # 完整資料本身可送出
    pairs = {"home_area": {"home_area", "home_phone"}, "home_phone": {"home_area", "home_phone"},   # 區碼與號碼是一組
             "ec_home_area": {"ec_home_area", "ec_home_phone"}, "ec_home_phone": {"ec_home_area", "ec_home_phone"}}
    for k in OPTIONAL:                                                         # 逐一拿掉一個選填欄位（成組的一起拿掉）
        d = {a: b for a, b in full.items() if a not in pairs.get(k, {k})}
        assert public.post("/submit", data=d).status_code == 303, k
    assert public.post("/submit", data={a: b for a, b in full.items() if a != "home_area"}).status_code == 400   # 只缺區碼仍不完整
    d = {a: b for a, b in full.items() if a not in OPTIONAL}                   # 一次全拿掉
    assert public.post("/submit", data=d).status_code == 303


def test_other_option_without_text_is_allowed(app, public):
    r = posts(public, occupation="其他", ec_relation="其他", contact_time="其他")
    assert r.status_code == 303


def test_nationality_blank_uses_tw_id_rule_and_hints_foreign(app, public):
    assert posts(public, nationality="").status_code == 303
    r = posts(public, id_number="X1234567")                                   # 未選國籍＋護照格式
    assert r.status_code == 400 and "外國" in r.text
    assert posts(public, nationality="外國", id_number="X1234567").status_code == 303


# ------------------------------------------------------------------ 表單 HTML
class Collect(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields, self.labels, self._lab = [], {}, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("input", "select", "textarea"):
            self.fields.append((tag, a))
        if tag == "label":
            self._lab = a.get("for")

    def handle_data(self, data):
        if self._lab:
            self.labels[self._lab] = self.labels.get(self._lab, "") + data

    def handle_endtag(self, tag):
        if tag == "label":
            self._lab = None


def form_fields(public):
    p = Collect()
    html = public.get("/").text
    p.feed(html)
    return p, html


def test_form_required_attributes_exactly_the_nine(public):
    p, html = form_fields(public)
    req = {a.get("name") for t, a in p.fields if "required" in a}
    assert req == REQUIRED_NAMES
    for t, a in p.fields:                                                    # 其他全部選填：沒有 required
        if a.get("name") not in REQUIRED_NAMES:
            assert "required" not in a, a.get("name")
    # 群組型必填（手機或宅電至少一項、如何知道慈恩至少一項）：有 * 標記與說明
    for text in ("電話（手機或宅電，至少填一項）", "緊急聯絡人電話（手機或宅電，至少填一項）", "如何知道慈恩（可複選，至少勾一項）"):
        assert re.search(rf'class="f req"[^>]*>{re.escape(text)}', html), text
    assert "標示 <span class=\"req-star\">*</span> 為必填" in html


def test_complaint_is_single_line_text_input_with_exact_label(public):
    p, html = form_fields(public)
    c = [a for t, a in p.fields if a.get("name") == "complaint"]
    assert len(c) == 1 and c[0]["type"] == "text" and "required" not in c[0]
    assert [t for t, a in p.fields if a.get("name") == "complaint"] == ["input"]
    assert "<textarea" not in html
    assert p.labels[c[0]["id"]].strip() == LABEL
    assert "主訴摘要" not in html


def test_birth_date_stays_three_roc_selects(public):
    p, html = form_fields(public)
    sel = [a["name"] for t, a in p.fields if t == "select"]
    assert {"birth_y", "birth_m", "birth_d", "gender", "education", "city", "district"} <= set(sel)
    assert f'<option value="{schema_roc()}"' in html


def schema_roc():
    from datetime import datetime, timedelta, timezone
    return datetime.now(timezone(timedelta(hours=8))).year - 1911


def test_form_has_no_soap_box(public):
    assert "SOAP" not in public.get("/").text


# ------------------------------------------------------------------ 列印頁／詳細頁／CSV
def seed_min(public):
    assert posts(public).status_code == 303


def test_print_page_has_soap_box_and_new_labels(app, public):
    seed_min(public)
    c = login(app, "clerk")
    html = c.get("/staff/submissions/1/print").text
    assert re.search(r'<div class="soap"><div class="soap-title">SOAP紀錄<span class="soap-by">', html)
    assert "print.css" in html and LABEL in html and "主訴摘要" not in html and "如何知道慈恩" in html
    css = open("app/static/print.css", encoding="utf-8").read()
    assert "@page { size: A4; margin: 10mm; }" in css
    assert re.search(r"\.soap\s*\{[^}]*flex:\s*1 1 auto", css)                # 格子吃掉剩餘高度
    assert re.search(r"\.sheet\s*\{[^}]*min-height:\s*276mm", css)            # 頁面高度（A4 − 邊界 − 1mm）
    assert "SOAP" not in c.get("/staff/submissions/1").text                   # 詳細頁（螢幕）不放格子
    assert c.get("/static/print.css").status_code == 200


def test_detail_list_csv_use_new_complaint_label(app, public):
    posts(public, complaint="想聊工作壓力")
    c = login(app, "admin")
    assert LABEL in c.get("/staff/submissions/1").text
    assert LABEL in c.get("/staff/").text and "想聊工作壓力" not in c.get("/staff/").text   # 列表仍遮罩
    csv_text = c.get("/staff/export.csv").text
    assert LABEL in csv_text.splitlines()[0] and "想聊工作壓力" in csv_text


def test_home_phone_only_submission_displays_and_is_searchable(app, public):
    assert posts(public, mobile="", home_area="02", home_phone="23456789").status_code == 303
    c = login(app, "clerk")
    page = c.get("/staff/").text
    assert "0223●●●789" in page                                              # 列表以宅電遮罩顯示
    assert "王小明" in c.get("/staff/?q=0223456789").text                     # 宅電（區碼＋號碼）完整比對可搜尋
    assert c.get("/staff/submissions/1").status_code == 200
    assert c.get("/staff/submissions/1/print").status_code == 200


# ------------------------------------------------------------------ 既有資料
LEGACY = {  # 舊格式：全部欄位都有、主訴為長的多行文字、舊關係欄位
    "city": "臺北市", "district": "大安區", "postal": "106", "village": "", "street": "忠孝東路", "section": "四",
    "lane": "", "alley": "", "number": "1", "floor": "5", "birth_y": 80, "birth_m": 5, "birth_d": 20,
    "gender": "男", "nationality": "本國", "id_number": "A123456789", "mobile": "0912345678",
    "home_area": "02", "home_phone": "23456789", "contact_time": "晚上", "contact_time_other": "",
    "email": "a@b.com", "education": "大學", "marriage": "未婚", "occupation": "商", "occupation_other": "",
    "ec_name": "王大明", "ec_relation": "父親", "ec_relation_other": "", "ec_home_area": "", "ec_home_phone": "",
    "ec_mobile": "0922333444", "referral": ["自行前來", "親友介紹"],
    "complaint": "最近睡不好\n很焦慮\n" + "長文" * 500,
}


def add_legacy(app, data, name="舊個案"):
    v = app.state.vault
    with app.state.sf() as db:
        db.add(Submission(form_date=utcnow().date(), name=name, payload_enc=v.encrypt(data),
                          mobile_idx=v.blind("mobile", data.get("mobile", "")), id_idx=v.blind("id", "A123456789"),
                          consent_at=utcnow()))
        db.commit()


def test_existing_records_still_display_and_print(app):
    add_legacy(app, LEGACY)
    older = {k: v for k, v in LEGACY.items() if k not in ("contact_time_other", "occupation_other", "ec_relation_other",
                                                          "ec_home_area", "ec_home_phone", "home_area")}  # 更早期、缺新欄位
    add_legacy(app, older, "更舊個案")
    c = login(app, "admin")
    assert "舊個案" in c.get("/staff/").text
    for sid in (1, 2):
        d = c.get(f"/staff/submissions/{sid}")
        assert d.status_code == 200 and "最近睡不好" in d.text and LABEL in d.text and "親友介紹" in d.text
        p = c.get(f"/staff/submissions/{sid}/print")
        assert p.status_code == 200 and "最近睡不好" in p.text and "SOAP紀錄" in p.text and "父親" in p.text
    assert "舊個案" in c.get("/staff/export.csv").text
    assert "舊個案" in c.get("/staff/?q=0912345678").text
