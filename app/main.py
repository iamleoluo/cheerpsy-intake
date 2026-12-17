import csv
import io
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import httpx
import qrcode
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from . import schema
from .config import Settings
from .db import make_session_factory
from .models import ROLE_LABELS, ROLES, AccessLog, Submission, User
from .security import RateLimiter, SessionCodec, hash_password, verify_password

BASE = Path(__file__).parent
TZ = timezone(timedelta(hours=8))
PAGE_SIZE = 30
COOKIE = "intake_session"


def local_dt(v):
    return v.replace(tzinfo=timezone.utc).astimezone(TZ).strftime("%Y-%m-%d %H:%M") if v else ""


def create_app(settings: Settings | None = None) -> FastAPI:
    st = settings or Settings.from_env()
    app = FastAPI(title="初診個人資料表", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.settings = st
    app.state.sf = make_session_factory(st.database_url)
    app.state.submit_limiter = RateLimiter(st.rate_limit_max, st.rate_limit_window)
    app.state.login_limiter = RateLimiter(st.login_rate_max, st.login_rate_window)
    app.state.codec = SessionCodec(st.secret_key, st.session_max_age)
    app.state.turnstile_verify = verify_turnstile  # 測試可替換
    tpl = Jinja2Templates(directory=str(BASE / "templates"))
    tpl.env.filters["ldt"] = local_dt
    tpl.env.globals.update(schema=schema, ROLE_LABELS=ROLE_LABELS, clinic=st.clinic_name)
    app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

    def get_db(request: Request):
        db = request.app.state.sf()
        try:
            yield db
        finally:
            db.close()

    def client_ip(request: Request) -> str:
        if st.trust_proxy:
            h = request.headers
            ip = h.get("cf-connecting-ip") or (h.get("x-forwarded-for") or "").split(",")[0].strip()
            if ip:
                return ip
        return request.client.host if request.client else "unknown"

    def today() -> date:
        return datetime.now(TZ).date()

    def render(request, name, _code=200, **ctx):
        r = tpl.TemplateResponse(request, name, ctx, status_code=_code)
        r.headers["Cache-Control"] = "no-store"
        return r

    # ---------------- 公開端：只能送出 ----------------
    def form_ctx(values=None, errors=None):
        return dict(v=values or {}, errors=errors or {}, today=today(),
                    ts_on=st.turnstile_enabled, ts_key=st.turnstile_site_key)

    @app.get("/", response_class=HTMLResponse)
    def form_page(request: Request):
        return render(request, "form.html", **form_ctx())

    @app.post("/submit", response_class=HTMLResponse)
    async def submit(request: Request, db: Session = Depends(get_db)):
        raw = await request.form()
        if not request.app.state.submit_limiter.allow(client_ip(request)):
            return render(request, "message.html", 429, title="送出太頻繁",
                          msg="您送出的次數過多，請稍後再試，或洽櫃台人員協助。")
        if raw.get("website"):  # honeypot：假裝成功
            return RedirectResponse("/thanks", 303)
        if st.turnstile_enabled and not await request.app.state.turnstile_verify(
                st, raw.get("cf-turnstile-response", ""), client_ip(request)):
            return render(request, "form.html", 400, **form_ctx(dict(raw), {"_": "人機驗證失敗，請重試"}))
        values = {k: raw.get(k, "") for k in raw.keys() if k != "referral"}
        values["referral"] = raw.getlist("referral")
        if not raw.get("consent"):
            return render(request, "form.html", 400,
                          **form_ctx(values, {"consent": "須勾選同意個資蒐集告知才能送出"}))
        data, errors = schema.validate(values, today())
        if errors:
            return render(request, "form.html", 400, **form_ctx(values, errors))
        name, mobile = data.pop("name"), data.pop("mobile")
        db.add(Submission(form_date=today(), name=name, mobile=mobile, data=data,
                          consent_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db.commit()
        return RedirectResponse("/thanks", 303)

    @app.get("/thanks", response_class=HTMLResponse)
    def thanks(request: Request):
        return render(request, "message.html", title="已收到", msg="已收到您的資料，請告知櫃台人員。謝謝！")

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    # ---------------- 工作人員端 ----------------
    class Ctx:
        def __init__(self, user, csrf):
            self.user, self.csrf = user, csrf

    def current(request: Request, db: Session = Depends(get_db)) -> Ctx:
        s = request.app.state.codec.decode(request.cookies.get(COOKIE))
        user = db.get(User, s["uid"]) if s else None
        if not user or not user.active:
            raise HTTPException(303, headers={"Location": "/staff/login"})
        request.state.csrf = s["csrf"]
        return Ctx(user, s["csrf"])

    async def check_csrf(request: Request, c: Ctx = Depends(current)) -> Ctx:
        form = await request.form()
        if form.get("csrf") != c.csrf:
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
        return c  # 角色檢查在取得「可見資料」之後（見 require_staff_role），避免洩漏資料是否存在

    def require_staff_role(c: Ctx):
        if c.user.role not in ("admin", "staff"):
            raise HTTPException(403, "權限不足")

    def post_admin(c: Ctx = Depends(check_csrf)) -> Ctx:
        return need_admin(c)

    def log(db, c: Ctx, request, action, sid=None, detail=""):
        db.add(AccessLog(user_id=c.user.id, submission_id=sid, action=action,
                         detail=detail[:200], ip=client_ip(request)))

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

    @app.exception_handler(HTTPException)
    async def http_exc(request: Request, exc: HTTPException):
        if exc.status_code == 303:
            return RedirectResponse(exc.headers["Location"], 303)
        return render(request, "message.html", exc.status_code, title=str(exc.status_code), msg=str(exc.detail))

    @app.get("/staff/login", response_class=HTMLResponse)
    def login_page(request: Request):
        return render(request, "login.html", error="")

    @app.post("/staff/login")
    def login(request: Request, username: str = Form(""), password: str = Form(""),
              db: Session = Depends(get_db)):
        if not request.app.state.login_limiter.allow(client_ip(request)):
            return render(request, "login.html", 429, error="嘗試次數過多，請稍後再試")
        user = db.execute(select(User).where(User.username == username.strip())).scalar_one_or_none()
        if not user or not user.active or not verify_password(password, user.password_hash):
            return render(request, "login.html", 401, error="帳號或密碼錯誤")
        token, _ = request.app.state.codec.encode(user.id)
        r = RedirectResponse("/staff/", 303)
        r.set_cookie(COOKIE, token, httponly=True, samesite="lax", secure=st.cookie_secure,
                     max_age=st.session_max_age, path="/")
        return r

    @app.post("/staff/logout")
    def logout(c: Ctx = Depends(check_csrf)):
        r = RedirectResponse("/staff/login", 303)
        r.delete_cookie(COOKIE, path="/")
        return r

    def filtered(db, c, q, d1, d2, status):
        stmt = visible_query(c)
        q = (q or "").strip()
        if q:
            esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            stmt = stmt.where(or_(Submission.name.like(f"%{esc}%", escape="\\"),
                                  Submission.mobile.like(f"%{esc}%", escape="\\")))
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

    @app.get("/staff/", response_class=HTMLResponse)
    def listing(request: Request, q: str = "", d1: str = "", d2: str = "", status: str = "",
                page: int = 1, c: Ctx = Depends(current), db: Session = Depends(get_db)):
        page = max(page, 1)
        rows = db.execute(filtered(db, c, q, d1, d2, status).limit(PAGE_SIZE + 1)
                          .offset((page - 1) * PAGE_SIZE)).scalars().all()
        users = {u.id: u.display_name for u in db.execute(select(User)).scalars()}
        therapists = [u for u in users_by_role(db, "therapist")]
        return staff_render(request, c, "list.html", rows=rows[:PAGE_SIZE], more=len(rows) > PAGE_SIZE,
                            page=page, q=q, d1=d1, d2=d2, status=status, users=users,
                            therapists=therapists, mask_id=schema.mask_id, mask_phone=schema.mask_phone)

    def users_by_role(db, role):
        return db.execute(select(User).where(User.role == role, User.active.is_(True))
                          .order_by(User.display_name)).scalars().all()

    @app.get("/staff/submissions/{sid}", response_class=HTMLResponse)
    def detail(sid: int, request: Request, c: Ctx = Depends(current), db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        log(db, c, request, "view", sid)
        db.commit()
        rows = [(lab, schema.display_value(sub, k)) for k, lab in schema.EXPORT_FIELDS]
        return staff_render(request, c, "detail.html", sub=sub, rows=rows,
                            therapists=users_by_role(db, "therapist"),
                            users={u.id: u.display_name for u in db.execute(select(User)).scalars()})

    @app.get("/staff/submissions/{sid}/print", response_class=HTMLResponse)
    def print_page(sid: int, request: Request, c: Ctx = Depends(current), db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        log(db, c, request, "print", sid)
        db.commit()
        return staff_render(request, c, "print.html", sub=sub, d=sub.data, dv=lambda k: schema.display_value(sub, k))

    @app.post("/staff/submissions/{sid}/processed")
    def set_processed(sid: int, request: Request, done: str = Form("1"), c: Ctx = Depends(post_admin_staff),
                      db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        require_staff_role(c)
        sub.processed = done == "1"
        sub.processed_by = c.user.id if sub.processed else None
        sub.processed_at = datetime.now(timezone.utc).replace(tzinfo=None) if sub.processed else None
        log(db, c, request, "processed", sid, "已處理" if sub.processed else "取消已處理")
        db.commit()
        return RedirectResponse(f"/staff/submissions/{sid}", 303)

    @app.post("/staff/submissions/{sid}/assign")
    def assign(sid: int, request: Request, therapist_id: str = Form(""), c: Ctx = Depends(post_admin_staff),
               db: Session = Depends(get_db)):
        sub = get_visible(db, c, sid)
        require_staff_role(c)
        if therapist_id:
            t = db.get(User, int(therapist_id)) if therapist_id.isdigit() else None
            if not t or t.role != "therapist" or not t.active:
                raise HTTPException(400, "指派對象無效")
            sub.assigned_to = t.id
        else:
            sub.assigned_to = None
        log(db, c, request, "assign", sid, f"→ {sub.assigned_to}")
        db.commit()
        return RedirectResponse(f"/staff/submissions/{sid}", 303)

    def neutralize(v: str) -> str:  # CSV 公式注入防護
        return "'" + v if v and v[0] in "=+-@\t\r" else v

    @app.get("/staff/export.csv")
    def export_csv(request: Request, q: str = "", d1: str = "", d2: str = "", status: str = "",
                   c: Ctx = Depends(need_admin_or_staff), db: Session = Depends(get_db)):
        rows = db.execute(filtered(db, c, q, d1, d2, status)).scalars().all()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([lab for _, lab in schema.EXPORT_FIELDS] + ["已處理"])
        for s in rows:
            w.writerow([neutralize(schema.display_value(s, k)) for k, _ in schema.EXPORT_FIELDS]
                       + ["是" if s.processed else "否"])
        log(db, c, request, "export", None, f"{len(rows)} 筆")
        db.commit()
        return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="intake.csv"',
                                 "Cache-Control": "no-store"})

    @app.get("/staff/qr", response_class=HTMLResponse)
    def qr_page(request: Request, c: Ctx = Depends(need_admin_or_staff)):
        return staff_render(request, c, "qr.html", url=st.public_form_url)

    @app.get("/staff/qr.png")
    def qr_png(c: Ctx = Depends(need_admin_or_staff)):
        img = qrcode.make(st.public_form_url, box_size=12, border=4,
                          error_correction=qrcode.constants.ERROR_CORRECT_M)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return Response(buf.getvalue(), media_type="image/png",
                        headers={"Content-Disposition": 'attachment; filename="intake-qr.png"'})

    @app.get("/staff/users", response_class=HTMLResponse)
    def users_page(request: Request, c: Ctx = Depends(need_admin), db: Session = Depends(get_db)):
        us = db.execute(select(User).order_by(User.id)).scalars().all()
        return staff_render(request, c, "users.html", users=us, roles=ROLES, error="")

    @app.post("/staff/users")
    def create_user(request: Request, username: str = Form(""), display_name: str = Form(""),
                    password: str = Form(""), role: str = Form(""), c: Ctx = Depends(post_admin),
                    db: Session = Depends(get_db)):
        username = username.strip()
        err = ""
        if not username or not display_name.strip() or role not in ROLES:
            err = "請完整填寫"
        elif len(password) < 10:
            err = "密碼至少 10 碼"
        elif db.execute(select(User).where(User.username == username)).first():
            err = "帳號已存在"
        if err:
            us = db.execute(select(User).order_by(User.id)).scalars().all()
            return staff_render(request, c, "users.html", 400, users=us, roles=ROLES, error=err)
        db.add(User(username=username, display_name=display_name.strip(),
                    password_hash=hash_password(password), role=role))
        db.commit()
        return RedirectResponse("/staff/users", 303)

    @app.get("/staff/access-log", response_class=HTMLResponse)
    def access_log(request: Request, c: Ctx = Depends(need_admin), db: Session = Depends(get_db)):
        logs = db.execute(select(AccessLog).order_by(AccessLog.id.desc()).limit(300)).scalars().all()
        users = {u.id: u.display_name for u in db.execute(select(User)).scalars()}
        return staff_render(request, c, "access_log.html", logs=logs, users=users)

    return app


async def verify_turnstile(st: Settings, token: str, ip: str) -> bool:
    if not token:
        return False
    try:
        async with httpx.AsyncClient(timeout=5) as cl:
            r = await cl.post("https://challenges.cloudflare.com/turnstile/v0/siteverify",
                              data={"secret": st.turnstile_secret, "response": token, "remoteip": ip})
        return bool(r.json().get("success"))
    except Exception:
        return False


def app_factory() -> FastAPI:  # uvicorn --factory app.main:app_factory
    return create_app()
