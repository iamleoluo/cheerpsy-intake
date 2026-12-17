"""最小 autoheal：只重啟「同時符合 label 與 compose 專案名」且 health=unhealthy 的容器。

- 只使用 Docker Engine API 三個動作：列出容器（GET /containers/json）、
  重啟（POST /containers/<id>/restart）。不建立、不 exec、不刪除、不碰 volume。
- 連續 AUTOHEAL_FAILS 次檢查皆 unhealthy 才重啟；重啟後計數歸零並給容器寬限時間。
- 只用標準函式庫，無網路連線（容器 network_mode: none），只透過 unix socket。
"""
import http.client
import json
import os
import socket
import sys
import time
import urllib.parse

SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")
LABEL = os.environ.get("AUTOHEAL_LABEL", "cheerpsy.autoheal=intake")
PROJECT = os.environ.get("AUTOHEAL_PROJECT", "cheerpsy-intake")
INTERVAL = int(os.environ.get("AUTOHEAL_INTERVAL", "30"))
FAILS = int(os.environ.get("AUTOHEAL_FAILS", "3"))
GRACE = int(os.environ.get("AUTOHEAL_GRACE", "60"))


class _Conn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=30)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect(SOCK)


def api(method, path):
    c = _Conn()
    try:
        c.request(method, path)
        r = c.getresponse()
        body = r.read()
        return r.status, body
    finally:
        c.close()


def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def candidates():
    flt = json.dumps({"label": [LABEL, f"com.docker.compose.project={PROJECT}"], "health": ["unhealthy"]})
    st, body = api("GET", "/containers/json?" + urllib.parse.urlencode({"filters": flt}))
    if st != 200:
        raise RuntimeError(f"list failed: HTTP {st}")
    return [(c["Id"], (c.get("Names") or ["?"])[0].lstrip("/")) for c in json.loads(body)]


def main():
    counts = {}
    log(f"autoheal 啟動：label={LABEL} project={PROJECT} 每 {INTERVAL}s 檢查，連續 {FAILS} 次 unhealthy 才重啟")
    while True:
        try:
            bad = dict(candidates())
            for cid in list(counts):
                if cid not in bad:
                    del counts[cid]
            for cid, name in bad.items():
                counts[cid] = counts.get(cid, 0) + 1
                log(f"{name} unhealthy（{counts[cid]}/{FAILS}）")
                if counts[cid] >= FAILS:
                    st, _ = api("POST", f"/containers/{cid}/restart?t=10")
                    log(f"重啟 {name}：HTTP {st}")
                    counts[cid] = 0
                    time.sleep(GRACE)
        except Exception as e:  # noqa: BLE001  連不上 socket 等：記錄後繼續
            log(f"錯誤：{type(e).__name__}: {e}")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main())
