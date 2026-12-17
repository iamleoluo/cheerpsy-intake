"""初診個人資料表：選項、驗證、顯示用欄位順序。"""
import re
from datetime import date

GENDERS = ["男", "女", "其他"]
NATIONALITIES = ["本國", "外國"]
CONTACT_TIMES = ["早上", "下午", "晚上", "其他"]
EDUCATIONS = ["不識字", "小學", "中學", "高中／職", "專科", "大學", "研究所以上"]
MARRIAGES = ["已婚", "未婚"]
OCCUPATIONS = ["軍", "公", "教", "商", "工", "農", "林", "漁", "牧", "製造業",
               "自由業", "運輸業", "服務業", "醫療業", "家管", "學生", "無", "其他"]
REFERRALS = ["親友介紹", "他院所轉介", "自行前來", "被指定治療所",
             "媒體（報紙電視廣播網路）", "本治療所員工推薦"]
from .regions import CITIES, REGIONS  # noqa: E402,F401
RELATIONS = ["父親", "母親", "配偶", "子女", "兄弟姊妹", "祖父母", "朋友", "同事", "其他"]

# 詳細頁／列印／CSV 的欄位順序： (key, 標籤)
EXPORT_FIELDS = [
    ("form_date", "填表日期"), ("name", "姓名"), ("birth", "出生日期"), ("gender", "性別"),
    ("nationality", "國籍"), ("id_number", "身分證號／居留證／護照號碼"),
    ("home_phone", "電話(宅)"), ("mobile", "電話(手機)"), ("contact_time", "最適聯絡時間"),
    ("address", "地址"), ("email", "e-mail"), ("education", "教育程度"), ("marriage", "婚姻"),
    ("occupation", "職業"), ("ec_name", "緊急通知人姓名"), ("ec_relation", "緊急通知人關係"),
    ("ec_home_phone", "緊急通知人電話(宅)"), ("ec_mobile", "緊急通知人電話(手機)"),
    ("referral", "就醫資訊"), ("complaint", "主訴摘要"),
]

ADDR_PARTS = [("village", "里"), ("street", ""), ("section", "段"), ("lane", "巷"),
              ("alley", "弄"), ("number", "號"), ("floor", "樓")]

_LETTER_VALUE = {c: v for c, v in zip("ABCDEFGHJKLMNPQRSTUVXYWZIO", range(10, 36))}


def valid_tw_id(s: str) -> bool:
    """本國身分證字號檢查碼。"""
    if not re.fullmatch(r"[A-Z][12]\d{8}", s):
        return False
    n = _LETTER_VALUE[s[0]]
    digits = [n // 10, n % 10] + [int(c) for c in s[1:]]
    weights = [1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1]
    return sum(d * w for d, w in zip(digits, weights)) % 10 == 0


def mask_id(s: str) -> str:
    if not s:
        return ""
    return s[:3] + "●" * max(len(s) - 5, 0) + s[-2:] if len(s) > 5 else "●" * len(s)


def mask_phone(s: str) -> str:
    return s[:4] + "●●●" + s[-3:] if len(s) >= 8 else s


def _digits(s: str) -> str:
    return re.sub(r"[\s\-()]", "", s or "")


def validate(form: dict, today: date) -> tuple[dict, dict]:
    """form：欄位名→字串（referral 為 list）。回傳 (cleaned, errors)。"""
    g = lambda k: (form.get(k) or "").strip() if isinstance(form.get(k), str) or form.get(k) is None else form.get(k)
    e: dict[str, str] = {}
    d: dict = {}

    def one_of(key, options, label, required=True):
        v = g(key)
        if not v and not required:
            d[key] = ""
            return
        if v not in options:
            e[key] = f"請選擇{label}"
        else:
            d[key] = v

    def text(key, label, maxlen, required=False):
        v = g(key)
        if required and not v:
            e[key] = f"請填寫{label}"
        elif len(v) > maxlen:
            e[key] = f"{label}太長"
        d[key] = v

    text("name", "姓名", 30, True)
    one_of("gender", GENDERS, "性別")
    one_of("nationality", NATIONALITIES, "國籍")

    # 出生日期（民國）
    try:
        y, m, dd = int(g("birth_y")), int(g("birth_m")), int(g("birth_d"))
        bd = date(y + 1911, m, dd)
        if not (1 <= y <= 150) or bd > today:
            raise ValueError
        d.update(birth_y=y, birth_m=m, birth_d=dd)
    except (ValueError, TypeError):
        e["birth"] = "請正確填寫出生日期（民國年月日）"

    # 身分證／居留證／護照
    idn = g("id_number").upper().replace(" ", "")
    if d.get("nationality") == "外國":
        if not re.fullmatch(r"[A-Z0-9]{6,20}", idn):
            e["id_number"] = "請填寫居留證或護照號碼（6–20 碼英數字）"
    elif d.get("nationality") == "本國":
        if not valid_tw_id(idn):
            e["id_number"] = "身分證字號格式不正確"
    d["id_number"] = idn

    # 電話
    mobile = _digits(g("mobile"))
    if not re.fullmatch(r"09\d{8}", mobile):
        e["mobile"] = "手機請填 10 碼，例如 0912345678"
    d["mobile"] = mobile
    for ak, nk, lab in (("home_area", "home_phone", "宅電"), ("ec_home_area", "ec_home_phone", "緊急聯絡人宅電")):
        a, n = _digits(g(ak)), _digits(g(nk))
        d[ak], d[nk] = a, n
        if a or n:
            if not (re.fullmatch(r"0\d{1,3}", a) and re.fullmatch(r"\d{5,8}", n)):
                e[nk] = f"{lab}請填區碼（如 02）與號碼"
    d["contact_time"] = g("contact_time")
    if d["contact_time"] not in CONTACT_TIMES:
        e["contact_time"] = "請選擇最適聯絡時間"
    text("contact_time_other", "其他聯絡時間", 50)
    if d["contact_time"] == "其他" and not d["contact_time_other"]:
        e["contact_time"] = "請填寫其他聯絡時間"
    if d["contact_time"] != "其他":
        d["contact_time_other"] = ""

    # 地址（縣市／鄉鎮市區／郵遞區號須吻合）
    from . import regions
    city, district, postal, rerr = regions.check(g("city"), g("district"), g("postal"))
    d.update(city=city, district=district, postal=postal)
    if rerr:
        e["district" if city in REGIONS else "city"] = rerr
        if "不符" in rerr:
            e["postal"] = rerr
    for k, _ in ADDR_PARTS:
        text(k, "地址欄位", 40)
    if not d.get("street") and "street" not in e:
        e["street"] = "請填寫街路"
    if not d.get("number") and "number" not in e:
        e["number"] = "請填寫號"

    # email
    email = g("email")
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 120:
        e["email"] = "e-mail 格式不正確"
    d["email"] = email

    one_of("education", EDUCATIONS, "教育程度")
    one_of("marriage", MARRIAGES, "婚姻")
    one_of("occupation", OCCUPATIONS, "職業")
    text("occupation_other", "職業（其他）", 30)
    if d.get("occupation") == "其他" and not d["occupation_other"]:
        e["occupation"] = "請填寫職業"
    if d.get("occupation") != "其他":
        d["occupation_other"] = ""

    text("ec_name", "緊急通知人姓名", 30, True)
    one_of("ec_relation", RELATIONS, "與緊急通知人的關係")
    text("ec_relation_other", "關係說明", 20)
    if d.get("ec_relation") == "其他" and not d["ec_relation_other"]:
        e["ec_relation"] = "請填寫關係"
    if d.get("ec_relation") != "其他":
        d["ec_relation_other"] = ""
    ec_mobile = _digits(g("ec_mobile"))
    d["ec_mobile"] = ec_mobile
    if not re.fullmatch(r"09\d{8}", ec_mobile) and not (d["ec_home_phone"] and "ec_home_phone" not in e):
        e["ec_mobile"] = "請填緊急通知人手機（或宅電）"

    refs = form.get("referral") or []
    if isinstance(refs, str):
        refs = [refs]
    if not refs or any(r not in REFERRALS for r in refs):
        e["referral"] = "請至少勾選一項就醫資訊"
    d["referral"] = [r for r in REFERRALS if r in refs]

    text("complaint", "主訴摘要", 2000, True)
    return d, e


def display_value(sub, key: str) -> str:
    """把 Submission 轉成顯示用字串（完整、不遮罩）。"""
    d = sub.data
    if key == "form_date":
        return sub.form_date.isoformat()
    if key == "name":
        return sub.name
    if key == "birth":
        return f"民國 {d['birth_y']} 年 {d['birth_m']} 月 {d['birth_d']} 日"
    if key == "home_phone":
        return f"({d.get('home_area', '')}) {d['home_phone']}" if d.get("home_phone") else ""
    if key == "ec_home_phone":
        return f"({d.get('ec_home_area', '')}) {d['ec_home_phone']}" if d.get("ec_home_phone") else ""
    if key == "mobile":
        return sub.mobile
    if key == "contact_time":
        return d.get("contact_time_other") and f"其他：{d['contact_time_other']}" or d.get("contact_time", "")
    if key == "occupation":
        return f"其他：{d.get('occupation_other', '')}" if d.get("occupation") == "其他" else d.get("occupation", "")
    if key == "ec_relation":
        return f"其他：{d.get('ec_relation_other', '')}" if d.get("ec_relation") == "其他" else d.get("ec_relation", "")
    if key == "address":
        parts = [d["postal"], d["city"], d["district"]]
        for k, suffix in ADDR_PARTS:
            if d.get(k):
                parts.append(d[k] + suffix if suffix and not d[k].endswith(suffix) else d[k])
        return "".join(parts)
    if key == "referral":
        return "、".join(d["referral"])
    return str(d.get(key, ""))
