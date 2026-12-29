"""伴侶案：姓名正規化與兩筆送件的配對判斷。

規則（姓名完全相等才算；不做模糊比對）：
- 正規化＝NFKC（全形空白、全形英數轉半形）＋去除前後空白＋連續空白縮成一個＋英文轉小寫。
- 本筆填了伴侶姓名 P：找「姓名＝P」的其他送件。剛好 1 筆 → 連結；0 筆 → 對方尚未填表；多筆 → 同名無法確定，不連結。
  若唯一那筆自己登記的伴侶姓名與本筆姓名不同，視為矛盾，不連結。
- 本筆沒填伴侶姓名：找「伴侶姓名＝本筆姓名」的其他送件（以 HMAC 索引比對）。剛好 1 筆、且本筆姓名在系統內唯一 → 連結；
  本筆姓名有同名多筆，或有多筆都指向此姓名 → 無法確定，不連結。
- 任一方填對方姓名即可（雙向）。絕不自動把不確定的人合併。
"""
import re
import unicodedata
from dataclasses import dataclass

from sqlalchemy import select

from .models import Submission


def norm_name(s: str) -> str:
    s = unicodedata.normalize("NFKC", s or "").strip()
    return re.sub(r"\s+", " ", s).casefold()


@dataclass
class Pairing:
    status: str  # none｜linked｜waiting｜unlinked
    message: str = ""
    other: Submission | None = None


def _partner_of(data: dict) -> str:
    return (data.get("partner_name") or "").strip() if data.get("couple_case") == "是" else ""


def compute(db, vault, sub: Submission, data: dict) -> Pairing:
    my_name = norm_name(sub.name)
    by_name: dict[str, list[int]] = {}
    for sid, nm in db.execute(select(Submission.id, Submission.name)):
        by_name.setdefault(norm_name(nm), []).append(sid)

    partner = _partner_of(data)
    if partner:
        cands = [i for i in by_name.get(norm_name(partner), []) if i != sub.id]
        if not cands:
            return Pairing("waiting", "對方尚未填表（或對方填寫的姓名與此處不一致），暫未連結")
        if len(cands) > 1:
            return Pairing("unlinked", f"系統內有 {len(cands)} 筆同名「{partner}」的送件，無法確定是哪一位，未連結")
        other = db.get(Submission, cands[0])
        o_partner = _partner_of(vault.decrypt(other.payload_enc))
        if o_partner and norm_name(o_partner) != my_name:
            return Pairing("unlinked", f"對方登記的伴侶姓名（{o_partner}）與本筆姓名不符，未連結")
        return Pairing("linked", "", other)

    rev = db.execute(select(Submission).where(Submission.partner_idx == vault.blind("partner", my_name),
                                              Submission.id != sub.id)).scalars().all()
    rev = [r for r in rev if norm_name(_partner_of(vault.decrypt(r.payload_enc))) == my_name]  # 解密核對
    if not rev:
        return Pairing("none")
    if len(rev) > 1:
        return Pairing("unlinked", f"有 {len(rev)} 筆送件都填寫伴侶為「{sub.name}」，無法確定，未連結")
    if len(by_name.get(my_name, [])) > 1:
        return Pairing("unlinked", f"系統內有多筆同名「{sub.name}」的送件，無法確定對方指的是哪一位，未連結")
    return Pairing("linked", "", rev[0])
