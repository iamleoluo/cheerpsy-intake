"""敏感欄位加密（Fernet）與 blind index（HMAC-SHA256）。"""
import hashlib
import hmac
import json

from cryptography.fernet import Fernet, MultiFernet


class Vault:
    def __init__(self, enc_keys: str, hmac_key: str):
        fs = [Fernet(k.strip().encode()) for k in enc_keys.split(",") if k.strip()]
        self._f = MultiFernet(fs)  # 第一把加密，全部可解密（金鑰輪替用）
        self._mac = hmac_key.encode()

    def encrypt(self, obj: dict) -> str:
        return self._f.encrypt(json.dumps(obj, ensure_ascii=False).encode()).decode()

    def decrypt(self, token: str) -> dict:
        return json.loads(self._f.decrypt(token.encode()))

    def rotate(self, token: str) -> str:
        return self._f.rotate(token.encode()).decode()

    def blind(self, label: str, value: str) -> str:
        """完整比對用的索引；label 區分用途（mobile／id／ip）。"""
        return hmac.new(self._mac, f"{label}|{value}".encode(), hashlib.sha256).hexdigest()
