"""來源 IP 的豁免判斷：手動白名單（IP／CIDR）＋自動偵測「伺服器自己的公開 IP」（同一個診所網路）。

豁免者不受「全站每日上限」與「失敗送出暫時封鎖」限制。
自動偵測的安全原則：查詢失敗保留最後一次成功值；從未成功＝沒有自動白名單（絕不把所有人當內部）；
只接受「全球可路由」的 IP（私有／迴路／保留位址一律拒絕）；查詢在背景執行緒進行，不影響請求處理。
"""
import ipaddress
import threading
import time
from typing import Callable

import httpx

TRACE_V4 = ["https://www.cloudflare.com/cdn-cgi/trace", "https://1.1.1.1/cdn-cgi/trace"]
TRACE_V6 = ["https://www.cloudflare.com/cdn-cgi/trace", "https://[2606:4700:4700::1111]/cdn-cgi/trace"]


def parse_networks(raw: str) -> list:
    """逗號分隔的 IP／CIDR → network 清單；格式錯誤丟 ValueError（啟動時 fail closed）。"""
    nets = []
    for part in (raw or "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def normalize_ip(s: str):
    try:
        ip = ipaddress.ip_address((s or "").strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def usable_public(ip, version: int) -> bool:
    """只接受全球可路由的單播位址（私有／迴路／保留／組播／未指定一律拒絕）。"""
    return ip is not None and ip.version == version and ip.is_global and not ip.is_multicast and not ip.is_unspecified


def parse_trace(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("ip="):
            return line[3:].strip()
    return None


def _fetch_family(family: int, timeout: float) -> str | None:
    urls, local = (TRACE_V4, "0.0.0.0") if family == 4 else (TRACE_V6, "::")
    for url in urls:
        try:
            # local_address 強制走指定的 IP 版本（沒有該版本的連線時會很快失敗）
            with httpx.Client(transport=httpx.HTTPTransport(local_address=local), timeout=timeout) as cl:
                r = cl.get(url)
            r.raise_for_status()
            ip = normalize_ip(parse_trace(r.text) or "")
            if usable_public(ip, family):
                return str(ip)
        except Exception:
            continue
    return None


def fetch_server_ips(timeout: float = 5.0) -> tuple[str | None, str | None]:
    """回傳 (公開 IPv4, 公開 IPv6)；查不到的為 None。"""
    return _fetch_family(4, timeout), _fetch_family(6, timeout)


class ServerNetwork:
    """伺服器目前的公開 IPv4，以及公開 IPv6 所在的 /64。執行緒安全。"""

    def __init__(self):
        self._lock = threading.Lock()
        self.v4: ipaddress.IPv4Address | None = None
        self.v6net: ipaddress.IPv6Network | None = None
        self.last_ok: float | None = None

    def refresh(self, lookup: Callable[[], tuple[str | None, str | None]]) -> bool:
        """執行一次查詢並更新；任何失敗都保留舊值。回傳這次是否取得至少一個有效值。"""
        try:
            v4, v6 = lookup()
        except Exception:
            return False
        got = False
        with self._lock:
            ip4 = normalize_ip(v4 or "")
            if usable_public(ip4, 4):
                if ip4 != self.v4:
                    print("[server-ip] IPv4 updated", flush=True)
                self.v4, got = ip4, True
            ip6 = normalize_ip(v6 or "")
            if usable_public(ip6, 6):
                net = ipaddress.ip_network(f"{ip6}/64", strict=False)
                if net != self.v6net:
                    print("[server-ip] IPv6 /64 updated", flush=True)
                self.v6net, got = net, True
            if got:
                self.last_ok = time.time()
        return got

    def contains(self, ip) -> bool:
        if ip is None:
            return False
        with self._lock:
            if ip.version == 4:
                return self.v4 is not None and ip == self.v4
            return self.v6net is not None and ip in self.v6net


def start_refresher(net: ServerNetwork, lookup, interval: int) -> threading.Thread:
    def loop():
        while True:
            net.refresh(lookup)
            time.sleep(interval)

    t = threading.Thread(target=loop, name="intake-server-ip", daemon=True)
    t.start()
    return t
