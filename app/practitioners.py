"""心理師／社工師名單的種子資料（只含姓名與職稱，不含任何個案資料）。

名稱形式：全名（與帳務總表、收支表一致）。職稱預設「心理師」，之後可在後台改成「社工師」。
種子只「補上不存在的姓名」：不會改已存在者的職稱、停用狀態，所以重複執行安全、也不會覆蓋後台的修改。
"""
from sqlalchemy import select

from .models import Practitioner

SEED_PRACTITIONERS = [
    "邱似齡", "邱惟雅", "呂孟育", "鄭幼毅", "陳慧苓", "劉柏宏", "葉邦彥", "黃慧婷", "羅紀萱", "林紀宇",
    "楊顯欽", "蔡孟潔", "邱意祺", "游子瑩", "賴憶嫺", "楊書翎", "魏啓倫", "林容蒂", "劉彥君", "潘柔靜",
]


def seed_practitioners(sf) -> tuple[int, int]:
    """回傳 (新增數, 已存在而略過數)。"""
    added = skipped = 0
    with sf() as db:
        have = set(db.execute(select(Practitioner.name)).scalars())
        for n in SEED_PRACTITIONERS:
            if n in have:
                skipped += 1
            else:
                db.add(Practitioner(name=n, title="心理師", active=True))
                added += 1
        db.commit()
    return added, skipped
