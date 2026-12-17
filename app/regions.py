"""臺灣縣市／鄉鎮市區／3 碼郵遞區號（資料檔在 static/regions.json，隨專案提供，不使用外部 CDN）。"""
import json
from pathlib import Path

PATH = Path(__file__).parent / "static" / "regions.json"
REGIONS: dict[str, dict[str, str]] = json.loads(PATH.read_text(encoding="utf-8"))
CITIES = list(REGIONS)


def norm(s: str) -> str:
    return (s or "").strip().replace("台", "臺")


def check(city: str, district: str, postal: str) -> tuple[str, str, str, str | None]:
    """回傳 (city, district, postal, 錯誤訊息)。postal 空白時自動帶入；有填則必須吻合。"""
    city, district, postal = norm(city), norm(district), (postal or "").strip()
    if city not in REGIONS:
        return city, district, postal, "請選擇縣市"
    if district not in REGIONS[city]:
        return city, district, postal, "請選擇鄉鎮市區"
    z = REGIONS[city][district]
    if postal and postal != z:
        return city, district, postal, "郵遞區號與縣市／鄉鎮市區不符"
    return city, district, z, None
