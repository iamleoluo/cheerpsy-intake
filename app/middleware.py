"""純 ASGI middleware：安全標頭、請求 body 大小限制。"""


def build_csp() -> str:
    cf = "https://challenges.cloudflare.com"
    return "; ".join([
        "default-src 'self'",
        f"script-src 'self' {cf}",
        f"frame-src {cf}",
        f"connect-src 'self' {cf}",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ])


class SecurityHeaders:
    def __init__(self, app, static_prefix: str, hsts: bool):
        self.app, self.static_prefix, self.hsts = app, static_prefix, hsts
        self.base = [
            (b"content-security-policy", build_csp().encode()),
            (b"x-frame-options", b"DENY"),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"no-referrer"),
            (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()"),
            (b"cross-origin-opener-policy", b"same-origin"),
            (b"x-robots-tag", b"noindex, nofollow"),
        ]
        if hsts:
            self.base.append((b"strict-transport-security", b"max-age=31536000"))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        is_static = scope["path"].startswith(self.static_prefix + "/")

        async def send_wrap(msg):
            if msg["type"] == "http.response.start":
                headers = [(k, v) for k, v in msg.get("headers", [])
                           if k.lower() not in {h for h, _ in self.base} | {b"cache-control", b"server"}]
                headers += self.base
                headers.append((b"cache-control", b"public, max-age=300" if is_static else b"no-store"))
                msg = {**msg, "headers": headers}
            await send(msg)

        await self.app(scope, receive, send_wrap)


class _TooLarge(Exception):
    pass


class BodyLimit:
    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        cl = dict(scope["headers"]).get(b"content-length", b"")
        started = False

        async def send_wrap(msg):
            nonlocal started
            if msg["type"] == "http.response.start":
                started = True
            await send(msg)

        async def reject():
            await send({"type": "http.response.start", "status": 413,
                        "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
            await send({"type": "http.response.body", "body": "Request Entity Too Large".encode()})

        if cl.isdigit() and int(cl) > self.limit:
            return await reject()
        total = 0

        async def rcv():
            nonlocal total
            m = await receive()
            if m["type"] == "http.request":
                total += len(m.get("body", b""))
                if total > self.limit:
                    raise _TooLarge()
            return m

        try:
            await self.app(scope, rcv, send_wrap)
        except _TooLarge:
            if not started:
                await reject()
