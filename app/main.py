import csv
import hmac
import io
import ipaddress
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import httpx
import qrcode
from fastapi import APIRouter, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import couple, schema
from .backup import start_scheduler
from .config import Settings
from .crypto import Vault
from .db import make_session_factory, sqlite_path
from .middleware import BodyLimit, SecurityHeaders
from .netident import ServerNetwork, fetch_server_ips, normalize_ip, start_refresher
from .models import (ROLE_LABELS, ROLES, TITLES, AccessLog, AuthSession, LoginAttempt, Practitioner, Submission,
                     User, utcnow)
from .security import FailureLimiter, hash_password, new_token, token_hash, verify_password

BASE = Path(__file__).parent
TZ = timezone(timedelta(hours=8))
PAGE_SIZE = 30
COOKIE = "intake_session"
GENERIC_LOGIN_ERR = "帳號或密碼錯誤"
LOCKED_ERR = "嘗試次數過多，請稍後再試"


def local_dt(v):
    return v.replace(tzinfo=timezone.utc).astimezone(TZ).strftime("%Y-%m-%d %H:%M") if v else ""


class Rec:
    """解密後的單筆資料（名稱、日期為明文欄位，其餘來自加密 payload）。"""

    def __init__(self, sub: Submission, data: dict):
        self._s, self.data = sub, data

    @property
    def mobile(self) -> str:
        return self.data.get("mobile", "")

    @property
    def contact_phone(self) -> str:
        """列表／搜尋用的主要電話：手機優先，沒有手機則用宅電（區碼＋號碼）。"""
        d = self.data
        return d.get("mobile") or (d.get("home_area", "") + d.get("home_phone", ""))

    def __getattr__(self, k):
        return getattr(self._s, k)


def is_over_threshold(failure_times: list, threshold: int, lock_minutes: int, now) -> bool:
    """失敗達門檻後鎖 lock_minutes 分鐘（從最近一次失敗起算）。

    失敗次數以 login_fail_window 內為準，所以鎖定到期後若又失敗，會再鎖一次（約每 lock_minutes 只能再試一次），
    持續暴力破解的速度被壓到很低；正確登入則重置帳號的失敗計數。
    """
    return threshold > 0 and len(failure_times) >= threshold and now < failure_times[-1] + timedelta(minutes=lock_minutes)


def create_app(settings: Settings | None = None, server_ip_lookup=None) -> FastAPI:
    st = (settings or Settings.from_env()).finalize()
    base = st.base_path
    app = FastAPI(title="初診個人資料表", docs_url=None, redoc_url=None, openapi_url=None,
                  redirect_slashes=False)
    app.state.settings = st
    app.state.sf = make_session_factory(st.database_url)
    enc_key, mac_key = st.derived_keys()
    vault = app.state.vault = Vault(enc_key, mac_key)
    app.state.form_fail_limiter = FailureLimiter(st.form_fail_max, st.form_fail_window)
    app.state.clock = lambda: datetime.now(TZ)  # 測試可替換（Asia/Taipei）
    app.state.login_serializer = URLSafeTimedSerializer(st.secret_key, salt="intake-login-form")
    app.state.turnstile_verify = verify_turnstile  # 測試可替換
    allow_nets = st.allow_networks
    server_net = app.state.server_net = ServerNetwork()
    if st.auto_allow_enabled:  # 背景查詢，不會拖慢請求；從未成功前沒有自動白名單
        start_refresher(server_net, server_ip_lookup or fetch_server_ips, st.server_ip_refresh)
    dbp = sqlite_path(st.database_url)
    if st.backup_enabled and dbp:
        start_scheduler(dbp, st.backup_dir, st.backup_keep, st.backup_interval)

    tpl = Jinja2Templates(directory=str(BASE / "templates"))
    tpl.env.filters["ldt"] = local_dt
    tpl.env.globals.update(schema=schema, ROLE_LABELS=ROLE_LABELS, TITLES=TITLES, clinic=st.clinic_name, base=base)
    app.mount(base + "/static", StaticFiles(directory=str(BASE / "static")), name="static")
    app.add_middleware(BodyLimit, limit=st.max_body_bytes)
    app.add_middleware(SecurityHeaders, static_prefix=base + "/static", hsts=st.production)

    router = APIRouter()

    def get_db(request: Request):
        db = request.app.state.sf()
        try:
            yield db
        finally:
            db.close()

    def client_ip(request: Request) -> str:
        if st.trust_proxy:  # 容器只聽 127.0.0.1、位於 Cloudflare Tunnel 之後，CF-Connecting-IP 可信
            raw = (request.headers.get("cf-connecting-ip") or "").strip()
            try:
                return str(ipaddress.ip_address(raw))
            except ValueError:
                pass
        return request.client.host if request.client else "unknown"

    def is_exempt(ip: str) -> bool:
        """手動白名單，或（開關開啟時）等於伺服器自己的公開 IPv4／在其 IPv6 /64 內。"""
        addr = normalize_ip(ip)
        if addr is None:
            return False
        if any(addr in n for n in allow_nets if n.version == addr.version):
            return True
        return st.auto_allow_enabled and server_net.contains(addr)

    def now_tpe(request: Request | None = None) -> datetime:
        return app.state.clock()

    def today() -> date:
        return now_tpe().date()

    def day_start_utc() -> datetime:
        """今天（Asia/Taipei）0 點，換算成 UTC naive（資料庫存 UTC naive）。"""
        n = now_tpe()
        return datetime(n.year, n.month, n.day, tzinfo=TZ).astimezone(timezone.utc).replace(tzinfo=None)

    def render(request, name, _code=200, **ctx):
        return tpl.TemplateResponse(request, name, ctx, status_code=_code)

    def redirect(path: str) -> RedirectResponse:
        return RedirectResponse(base + path, 303)

    def audit(db, action, user_id=None, sid=None, detail="", ip=""):
        db.add(AccessLog(user_id=user_id, submission_id=sid, action=action, detail=detail[:200], ip=ip))

    def to_rec(sub: Submission) -> Rec:
        return Rec(sub, vault.decrypt(sub.payload_enc))

    # ---------------- 公開端：只能送出 ----------------
    def form_ctx(values=None, errors=None):
        v = values or {}
        city = schema_norm(v.get("city", ""))
        return dict(v=v, errors=errors or {}, today=today(), ts_on=st.turnstile_enforced,
                    ts_key=st.turnstile_site_key, roc_now=today().year - 1911,
                    districts=list(schema.REGIONS.get(city, {})))

    def schema_norm(s):
        from .regions import norm
        return norm(s)

    async def form_page(request: Request):
        return render(request, "form.html", **form_ctx())

    router.add_api_route("/", form_page, methods=["GET"], response_class=HTMLResponse)
    if base:
        app.add_api_route(base, form_page, methods=["GET"], response_class=HTMLResponse)

    @router.post("/submit", response_class=HTMLResponse)
    async def submit(request: Request, db: Session = Depends(get_db)):
        """限制策略：
        - 失敗的送出（驗證錯誤、Turnstile、honeypot）不計入任何成功額度，只進寬鬆的「失敗」限制（預設每 IP 每小時 30 次）。
        - 全站每日上限：同一臺北日曆日成功儲存總數達門檻後，非豁免 IP 當天不再受理。
        - 豁免 IP（白名單／自動偵測的同網路）不受全站上限與失敗封鎖限制。
        - 每 IP 每日／短時間窗上限為選用（預設停用）。
        - 額度檢查到寫入之間沒有 await，單一事件迴圈內不會被並發送出穿過。
        """
        ip = client_ip(request)
        raw = await request.form()
        exempt = is_exempt(ip)
        fl = request.app.state.form_fail_limiter
        if not exempt and fl.blocked(ip):  # 被封鎖期間的請求不再計失敗，封鎖會自然到期
            return render(request, "message.html", 429, title="操作過於頻繁",
                          msg="您的失敗送出次數過多，請稍後再試，或洽櫃台人員協助。")
        if not exempt and st.global_daily_limit > 0 and db.execute(
                select(func.count()).select_from(Submission).where(Submission.form_date == today())
        ).scalar_one() >= st.global_daily_limit:
            return render(request, "message.html", 429, title="今日線上填寫已額滿",
                          msg="很抱歉，今日線上填寫的份數已達上限，暫時無法受理。請直接聯絡診所，由工作人員協助您。")
        failed = (lambda: None) if exempt else (lambda: fl.fail(ip))
        if raw.get("website"):  # honeypot：假裝成功，但算一次失敗
            failed()
            return redirect("/thanks")
        values = {k: raw.get(k, "") for k in raw.keys() if k != "referral"}
        values["referral"] = raw.getlist("referral")
        if st.turnstile_enforced and not await request.app.state.turnstile_verify(
                st, raw.get("cf-turnstile-response", ""), ip):  # fail closed
            failed()
            return render(request, "form.html", 400, **form_ctx(values, {"_": "人機驗證失敗，請重新整理後再試"}))
        iph = vault.blind("ip", ip)
        if not exempt and st.daily_limit > 0:
            saved_today = db.execute(select(func.count()).select_from(Submission).where(
                Submission.ip_hash == iph, Submission.created_at >= day_start_utc())).scalar_one()
            if saved_today >= st.daily_limit:
                return render(request, "message.html", 429, title="今日送出次數已達上限",
                              msg="此網路今日已送出多份資料，請洽櫃台人員協助。")
        if not exempt and st.rate_limit_max > 0:
            recent = db.execute(select(func.count()).select_from(Submission).where(
                Submission.ip_hash == iph,
                Submission.created_at >= utcnow() - timedelta(seconds=st.rate_limit_window))).scalar_one()
            if recent >= st.rate_limit_max:
                return render(request, "message.html", 429, title="送出太頻繁",
                              msg="您送出的次數過多，請稍後再試，或洽櫃台人員協助。")
        if not raw.get("consent"):
            failed()
            return render(request, "form.html", 400,
                          **form_ctx(values, {"consent": "須勾選同意個資蒐集告知才能送出"}))
        data, errors = schema.validate(values, today())
        if errors:
            failed()
            return render(request, "form.html", 400, **form_ctx(values, errors))
        name = data.pop("name")
        db.add(Submission(created_at=now_tpe().astimezone(timezone.utc).replace(tzinfo=None),
                          form_date=today(), name=name, payload_enc=vault.encrypt(data),
                          mobile_idx=vault.blind("mobile", data["mobile"] or data["home_area"] + data["home_phone"]),
                          id_idx=vault.blind("id", data["id_number"]), ip_hash=iph,
                          partner_idx=vault.blind("partner", couple.norm_name(data["partner_name"]))
                          if data.get("partner_name") else None,
                          consent_at=utcnow()))
        db.commit()
        return redirect("/thanks")

    @router.get("/thanks", response_class=HTMLResponse)
    def thanks(request: Request):
        return render(request, "message.html", title="已收到", msg="已收到您的資料，請告知櫃台人員。謝謝！")

    @router.get("/healthz")
    def healthz():
        return {"ok": True}

    # ---------------- 工作人員端 ----------------
    class Ctx:
        def __init__(self, user, csrf):
            self.user, self.csrf = user, csrf

    def load_session(db: Session, token: str | None):
        if not token:
            return None
        s = db.execute(select(AuthSession).where(AuthSession.token_hash == token_hash(token))).scalar_one_or_none()
        if not s:
            return None
        now = utcnow()
        if (now - s.last_seen).total_seconds() > st.session_idle or \
                (now - s.created_at).total_seconds() > st.session_absolute:
            db.delete(s)
            db.commit()
            return None
        if (now - s.last_seen).total_seconds() > 30:
            s.last_seen = now
            db.commit()
        return s

    def current(request: Request, db: Session = Depends(get_db)) -> Ctx:
        s = load_session(db, request.cookies.get(COOKIE))
        user = db.get(User, s.user_id) if s else None
        if not user or not user.active:
            raise HTTPException(303, headers={"Location": base + "/staff/login"})
        return Ctx(user, s.csrf)

    async def check_csrf(request: Request, c: Ctx = Depends(current)) -> Ctx:
        form = await request.form()
        if not hmac.compare_digest(str(form.get("csrf") or ""), c.csrf):
            raise HTTPException(403, "CSRF 驗證失敗")
        return c

    def need_admin_or_staff(c: Ctx = Depends(current)) -> Ctx:
        if c.user.role not in ("admin", "staff"):
            raise HTTPException(403, "權限不足")
        return c

    def need_admin(c: Ctx = Depends(current)) -> Ctx:
        if c.user.role != "admin":
            raise HTTPException(403, "權限不足")
        return c

    def post_admin_staff(c: Ctx = Depends(check_csrf)) -> Ctx:
        return c  # 角色檢查在取得「可見資料」之後（require_staff_role），避免洩漏資料是否存在

    def require_staff_role(c: Ctx):
        if c.user.role not in ("admin", "staff"):
            raise HTTPException(403, "權限不足")

    def post_admin(c: Ctx = Depends(check_csrf)) -> Ctx:
        return need_admin(c)

    def visible_query(c: Ctx):
        q = select(Submission)
        if c.user.role == "therapist":
            q = q.where(Submission.assigned_to == c.user.id)
        return q

    def get_visible(db, c: Ctx, sid: int) -> Submission:
        sub = db.execute(visible_query(c).where(Submission.id == sid)).scalar_one_or_none()
        if not sub:
            raise HTTPException(404, "找不到資料")  # 無權限者與不存在一律 404
        return sub

    def staff_render(request, c, name, _code=200, **ctx):
        return render(request, name, _code, me=c.user, csrf=c.csrf, **ctx)

    @app.exception_handler(StarletteHTTPException)
    async def http_exc(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 303:
            return RedirectResponse(exc.headers["Location"], 303)
        msg = {404: "找不到資料"}.get(exc.status_code, str(exc.detail))
        return render(request, "message.html", exc.status_code, title=str(exc.status_code), msg=msg)

    # ---- 登入 ----
    def login_form(request, code=200, error=""):
        return render(request, "login.html", code, error=error,
                      lt=request.app.state.login_serializer.dumps(new_token()))

    @router.get("/staff/login", response_class=HTMLResponse)
    def login_page(request: Request):
        return login_form(request)

    def failures(db, col, value, window_start):
        return db.execute(select(LoginAttempt.at).where(col == value, LoginAttempt.success.is_(False),
                                                        LoginAttempt.at >= window_start)
                          .order_by(LoginAttempt.at)).scalars().all()

    def is_locked(db, username: str, ip: str) -> bool:
        now = utcnow()
        start = now - timedelta(seconds=st.login_fail_window)
        last_ok = db.execute(select(LoginAttempt.at).where(LoginAttempt.username == username,
                                                           LoginAttempt.success.is_(True))
                             .order_by(LoginAttempt.at.desc()).limit(1)).scalar_one_or_none()
        acct = failures(db, LoginAttempt.username, username, max(start, last_ok) if last_ok else start)
        # 帳號鎖定對所有人適用；「每 IP」鎖定不適用於豁免 IP（白名單／自動偵測的同網路），
        # 診所 Wi-Fi 共用一個對外 IP，員工互相打錯不該讓整間診所被鎖。
        groups = [acct]
        if not is_exempt(ip):
            groups.append(failures(db, LoginAttempt.ip, ip, start))
        return any(is_over_threshold(fl, st.login_max_failures, st.login_lock_minutes, now) for fl in groups)

    @router.post("/staff/login")
    def login(request: Request, username: str = Form(""), password: str = Form(""), lt: str = Form(""),
              db: Session = Depends(get_db)):
        ip = client_ip(request)
        username = username.strip()[:50]
        try:
            request.app.state.login_serializer.loads(lt, max_age=3600)
        except BadSignature:
            return login_form(request, 400, "頁面逾時，請重新輸入")
        if is_locked(db, username.lower(), ip):
            audit(db, "login_blocked", None, None, f"帳號:{username}", ip)
            db.commit()
            return login_form(request, 429, LOCKED_ERR)
        user = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
        ok = verify_password(password, user.password_hash if user else None) and bool(user and user.active)
        db.add(LoginAttempt(username=username.lower(), ip=ip, success=ok))
        if not ok:
            audit(db, "login_fail", user.id if user else None, None, f"帳號:{username}", ip)
            db.commit()
            return login_form(request, 401, GENERIC_LOGIN_ERR)
        old = request.cookies.get(COOKIE)  # 登入時更換 session：舊的一律作廢
        if old:
            for s in db.execute(select(AuthSession).where(AuthSession.token_hash == token_hash(old))).scalars():
                db.delete(s)
        token = new_token()
        db.add(AuthSession(token_hash=token_hash(token), user_id=user.id, csrf=new_token()))
        audit(db, "login_ok", user.id, None, "", ip)
        db.commit()
        r = redirect("/staff/")
        r.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=st.session_cookie_secure,
                     max_age=st.session_absolute, path=st.cookie_path)
        return r

    @router.post("/staff/logout")
    def logout(request: Request, c: Ctx = Depends(check_csrf), db: Session = Depends(get_db)):
        tok = request.cookies.get(COOKIE)
        for s in db.execute(select(AuthSession).where(AuthSession.token_hash == token_hash(tok or ""))).scalars():
            db.delete(s)
        audit(db, "logout", c.user.id, None, "", client_ip(request))
        db.commit()
        r = redirect("/staff/login")
        r.delete_cookie(COOKIE, path=st.cookie_path)
        return r

    # ---- 列表／搜尋 ----
    def filtered(db, c, q, d1, d2, status):
        stmt = visible_query(c)
        q = (q or "").strip()[:60]
        if q:
            esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            conds = [Submission.name.like(f"%{esc}%", escape="\\")]
            digits = re.sub(r"[\s\-]", "", q)
            if re.fullmatch(r"0\d{8,9}", digits):  # 手機 10 碼，或宅電（區碼＋號碼）
                conds.append(Submission.mobile_idx == vault.blind("mobile", digits))
            if re.fullmatch(r"[A-Za-z0-9]{6,20}", q):
                conds.append(Submission.id_idx == vault.blind("id", q.upper()))
            stmt = stmt.where(or_(*conds))
        for val, op in ((d1, "ge"), (d2, "le")):
            try:
                dv = date.fromisoformat(val) if val else None
            except ValueError:
                dv = None
            if dv:
                stmt = stmt.where(Submission.form_date >= dv if op == "ge" else Submission.form_date <= dv)
        if status == "todo":
            stmt = stmt.where(Submission.processed.is_(False))
        elif status == "done":
            stmt = stmt.where(Submission.processed.is_(True))
        return stmt.order_by(Submission.created_at.desc(), Submission.id.desc())

    def users_by_role(db, role):
        return db.execute(select(User).where(User.role == role, User.active.is_(True))
                          .order_by(User.display_name)).scalars().all()

    def user_names(db):
        return {u.id: u.display_name for u in db.execute(select(User)).scalars()}

    def practitioner_map(db):
        return {p.id: p for p in db.execute(select(Practitioner)).scalars()}

    def assignee_label(sub, pmap, users):
        """列表／明細用：心理師/社工師的顯示（職稱＋姓名）；舊的登入帳號指派則顯示帳號名稱。"""
        p = pmap.get(sub.practitioner_id)
        if p:
            return f"{p.title} {p.name}"
        if sub.assigned_to and users.get(sub.assigned_to):
            return f"{users[sub.assigned_to]}（登入帳號）"
        return ""

    def active_practitioners(db):
        return db.execute(select(Practitioner).where(Practitioner.active.is_(True))
                          .order_by(Practitioner.name)).scalars().all()

    @router.get("/staff/", response_class=HTMLResponse)
    @router.get("/staff", response_class=HTMLResponse)
    def listing(request: Request, q: str = "", d1: str = "", d2: str = "", status: str = "",
                page: int = 1, c: Ctx = Depends(current), db: Session = Depends(get_db)):
        page = max(page, 1)
        rows = db.execute(filtered(db, c, q, d1, d2, status).limit(PAGE_SIZE + 1)
                          .offset((page - 1) * PAGE_SIZE)).scalars().all()
        return staff_render(request, c, "list.html", rows=[to_rec(s) for s in rows[:PAGE_SIZE]],
                            more=len(rows) > PAGE_SIZE, page=page, q=q, d1=d1, d2=d2, status=status,
                            users=user_names(db), pmap=practitioner_map(db), label=assignee_label,
                            mask_id=schema.mask_id, mask_phone=schema.mask_phone)

    @router.get("/staff/submissions/{sid}", response_class=HTMLResponse)
    def detail(sid: int, request: Request, c: Ctx = Depends(current), db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        audit(db, "view", c.user.id, sid, "", client_ip(request))
        db.commit()
        rec = to_rec(sub)
        rows = [(lab, schema.display_value(rec, k)) for k, lab in schema.EXPORT_FIELDS]
        pmap = practitioner_map(db)
        users = user_names(db)
        pairing = couple.compute(db, vault, sub, rec.data)
        other_rec, other_visible = None, False
        if pairing.other is not None:
            other_rec = to_rec(pairing.other)
            other_visible = db.execute(visible_query(c).where(Submission.id == pairing.other.id)).first() is not None
        practitioners = active_practitioners(db)
        if sub.practitioner_id in pmap and not pmap[sub.practitioner_id].active:
            practitioners.append(pmap[sub.practitioner_id])  # 已停用者若仍是目前指派，下拉仍要能顯示
        return staff_render(request, c, "detail.html", sub=rec, rows=rows, practitioners=practitioners,
                            assignee=assignee_label(sub, pmap, users), pairing=pairing, other=other_rec,
                            other_visible=other_visible, label=assignee_label, pmap=pmap, users=users)

    @router.get("/staff/submissions/{sid}/print", response_class=HTMLResponse)
    def print_page(sid: int, request: Request, c: Ctx = Depends(current), db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        audit(db, "print", c.user.id, sid, "", client_ip(request))
        db.commit()
        rec = to_rec(sub)
        prac = db.get(Practitioner, sub.practitioner_id) if sub.practitioner_id else None
        return staff_render(request, c, "print.html", sub=rec, d=rec.data, prac=prac,
                            dv=lambda k: schema.display_value(rec, k))

    @router.post("/staff/submissions/{sid}/processed")
    def set_processed(sid: int, request: Request, done: str = Form("1"), c: Ctx = Depends(post_admin_staff),
                      db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        require_staff_role(c)
        sub.processed = done == "1"
        sub.processed_by = c.user.id if sub.processed else None
        sub.processed_at = utcnow() if sub.processed else None
        audit(db, "processed", c.user.id, sid, "已處理" if sub.processed else "取消已處理", client_ip(request))
        db.commit()
        return redirect(f"/staff/submissions/{sid}")

    @router.post("/staff/submissions/{sid}/assign")
    def assign(sid: int, request: Request, practitioner_id: str = Form(""), c: Ctx = Depends(post_admin_staff),
               db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        require_staff_role(c)
        before = sub.practitioner_id
        if practitioner_id:
            p = db.get(Practitioner, int(practitioner_id)) if practitioner_id.isdigit() else None
            if not p or (not p.active and p.id != before):
                raise HTTPException(400, "指派對象無效")
            sub.practitioner_id = p.id
            sub.assigned_to = p.user_id  # 有連結登入帳號才讓該帳號看得到
        else:
            sub.practitioner_id = None
            sub.assigned_to = None
        audit(db, "assign", c.user.id, sid, f"心理師/社工師 {before} → {sub.practitioner_id}", client_ip(request))
        db.commit()
        return redirect(f"/staff/submissions/{sid}")

    def neutralize(v: str) -> str:  # CSV 公式注入防護
        return "'" + v if v and v[0] in "=+-@\t\r" else v

    @router.get("/staff/export.csv")
    def export_csv(request: Request, q: str = "", d1: str = "", d2: str = "", status: str = "",
                   c: Ctx = Depends(need_admin_or_staff), db: Session = Depends(get_db)):
        rows = db.execute(filtered(db, c, q, d1, d2, status)).scalars().all()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([lab for _, lab in schema.EXPORT_FIELDS] + ["已處理"])
        for s in rows:
            rec = to_rec(s)
            w.writerow([neutralize(schema.display_value(rec, k)) for k, _ in schema.EXPORT_FIELDS]
                       + ["是" if s.processed else "否"])
        audit(db, "export", c.user.id, None, f"{len(rows)} 筆", client_ip(request))
        db.commit()
        return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="intake.csv"'})

    @router.get("/staff/qr", response_class=HTMLResponse)
    def qr_page(request: Request, c: Ctx = Depends(need_admin_or_staff)):
        return staff_render(request, c, "qr.html", url=st.public_url)

    @router.get("/staff/qr.png")
    def qr_png(c: Ctx = Depends(need_admin_or_staff)):
        img = qrcode.make(st.public_url, box_size=12, border=4,
                          error_correction=qrcode.constants.ERROR_CORRECT_M)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return Response(buf.getvalue(), media_type="image/png",
                        headers={"Content-Disposition": 'attachment; filename="intake-qr.png"'})

    @router.get("/staff/users", response_class=HTMLResponse)
    def users_page(request: Request, c: Ctx = Depends(need_admin), db: Session = Depends(get_db)):
        us = db.execute(select(User).order_by(User.id)).scalars().all()
        return staff_render(request, c, "users.html", users=us, roles=ROLES, error="", minlen=st.min_password_len)

    @router.post("/staff/users")
    def create_user(request: Request, username: str = Form(""), display_name: str = Form(""),
                    password: str = Form(""), role: str = Form(""), c: Ctx = Depends(post_admin),
                    db: Session = Depends(get_db)):
        username = username.strip()
        err = ""
        if not username or not display_name.strip() or role not in ROLES:
            err = "請完整填寫"
        elif len(password) < st.min_password_len:
            err = f"密碼至少 {st.min_password_len} 碼"
        elif db.execute(select(User).where(User.username == username)).first():
            err = "帳號已存在"
        if err:
            us = db.execute(select(User).order_by(User.id)).scalars().all()
            return staff_render(request, c, "users.html", 400, users=us, roles=ROLES, error=err,
                                minlen=st.min_password_len)
        db.add(User(username=username, display_name=display_name.strip(),
                    password_hash=hash_password(password), role=role))
        audit(db, "user_create", c.user.id, None, f"{username} ({role})", client_ip(request))
        db.commit()
        return redirect("/staff/users")

    # ---- 心理師/社工師名單（admin、staff 可管理；不是登入帳號）----
    def practitioners_view(request, c, db, error="", code=200):
        ps = db.execute(select(Practitioner).order_by(Practitioner.active.desc(), Practitioner.name)).scalars().all()
        return staff_render(request, c, "practitioners.html", code, practitioners=ps, titles=TITLES, error=error,
                            therapist_users=users_by_role(db, "therapist"))

    @router.get("/staff/practitioners", response_class=HTMLResponse)
    def practitioners_page(request: Request, c: Ctx = Depends(need_admin_or_staff), db: Session = Depends(get_db)):
        return practitioners_view(request, c, db)

    def clean_practitioner_form(db, name, title, user_id, exclude_id=None):
        name = " ".join((name or "").split())
        if not name or len(name) > 50:
            return None, "請填寫姓名（50 字以內）"
        if title not in TITLES:
            return None, "請選擇職稱"
        dup = db.execute(select(Practitioner).where(Practitioner.name == name)).scalar_one_or_none()
        if dup and dup.id != exclude_id:
            return None, "名單內已有相同姓名"
        uid = None
        if user_id:
            u = db.get(User, int(user_id)) if user_id.isdigit() else None
            if not u or u.role != "therapist":
                return None, "登入帳號無效"
            uid = u.id
        return (name, uid), ""

    @router.post("/staff/practitioners")
    def practitioner_create(request: Request, name: str = Form(""), title: str = Form(""), user_id: str = Form(""),
                            c: Ctx = Depends(post_admin_staff), db: Session = Depends(get_db)):
        require_staff_role(c)
        ok, err = clean_practitioner_form(db, name, title, user_id)
        if not ok:
            return practitioners_view(request, c, db, err, 400)
        p = Practitioner(name=ok[0], title=title, active=True, user_id=ok[1])
        db.add(p)
        db.flush()
        audit(db, "practitioner_edit", c.user.id, None, f"新增 {p.id} {title}", client_ip(request))
        db.commit()
        return redirect("/staff/practitioners")

    @router.post("/staff/practitioners/{pid}")
    def practitioner_update(pid: int, request: Request, name: str = Form(""), title: str = Form(""),
                            user_id: str = Form(""), active: str = Form("1"), c: Ctx = Depends(post_admin_staff),
                            db: Session = Depends(get_db)):
        require_staff_role(c)
        p = db.get(Practitioner, pid)
        if not p:
            raise HTTPException(404, "找不到資料")
        ok, err = clean_practitioner_form(db, name, title, user_id, exclude_id=p.id)
        if not ok:
            return practitioners_view(request, c, db, err, 400)
        p.name, p.title, p.user_id, p.active = ok[0], title, ok[1], active == "1"
        for s in db.execute(select(Submission).where(Submission.practitioner_id == p.id)).scalars():
            s.assigned_to = p.user_id  # 連結帳號變更時，同步已指派送件的可見性
        audit(db, "practitioner_edit", c.user.id, None, f"修改 {p.id} {title} {'啟用' if p.active else '停用'}",
              client_ip(request))
        db.commit()
        return redirect("/staff/practitioners")

    @router.get("/staff/access-log", response_class=HTMLResponse)
    def access_log(request: Request, c: Ctx = Depends(need_admin), db: Session = Depends(get_db)):
        logs = db.execute(select(AccessLog).order_by(AccessLog.id.desc()).limit(300)).scalars().all()
        return staff_render(request, c, "access_log.html", logs=logs, users=user_names(db))

    app.include_router(router, prefix=base)
    return app


async def verify_turnstile(st: Settings, token: str, ip: str) -> bool:
    if not token or not st.turnstile_secret_key:
        return False
    try:
        async with httpx.AsyncClient(timeout=5) as cl:
            r = await cl.post("https://challenges.cloudflare.com/turnstile/v0/siteverify",
                              data={"secret": st.turnstile_secret_key, "response": token, "remoteip": ip})
        return bool(r.json().get("success"))
    except Exception:
        return False


def app_factory() -> FastAPI:  # uvicorn --factory app.main:app_factory
    return create_app()
