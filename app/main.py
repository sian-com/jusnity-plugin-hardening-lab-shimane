"""教材用デモショップ（多層修正済みの構成）。

決済プラグイン demo_pay・管理画面 API・決済画面を持つ小さな EC サイト。データはすべて架空。
"""
import hashlib
import json
import pathlib
import secrets
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse

from common import error, get_conn, read_payload, record_event, safe_actor
from plugins.demo_pay import plugin as demo_pay

SERVICE_ID = "jusnity-ec-plugin-lab"
VARIANT = "hardened-solution"
APP_DIR = pathlib.Path(__file__).resolve().parent
CHECKOUT_TEMPLATE = APP_DIR / "templates" / "checkout.html"
# ビルド時に作る基準ハッシュ（root 所有・アプリの利用者からは書き込み不可）
INTEGRITY_MANIFEST = APP_DIR / "integrity_manifest.json"

CHECKOUT_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "Cache-Control": "no-store",
}
NO_STORE = {"Cache-Control": "no-store"}

app = FastAPI(title="Lab Shop Demo", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(demo_pay.router)


def json_no_store(content: dict) -> JSONResponse:
    return JSONResponse(content=content, headers=NO_STORE)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    return token


def require_admin(conn, authorization: Optional[str], target: str) -> Optional[dict]:
    """有効な管理者の、期限内で失効していないセッションだけを通す。結果を記録する。"""
    token = bearer_token(authorization)
    admin = None
    if token is not None:
        admin = conn.execute(
            """
            SELECT a.account_id, a.login_id
            FROM lab_admin_sessions s JOIN lab_accounts a ON a.account_id = s.account_id
            WHERE s.token_sha256 = %s
              AND s.revoked_at IS NULL
              AND s.expires_at > now()
              AND a.role = 'admin'
              AND a.status = 'active'
            """,
            (token_digest(token),),
        ).fetchone()
    if admin is None:
        record_event(conn, "admin_api", "anonymous", target, "denied_session")
    return admin


def expected_checkout_digest() -> Optional[str]:
    try:
        manifest = json.loads(INTEGRITY_MANIFEST.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = manifest.get("templates/checkout.html") if isinstance(manifest, dict) else None
    return value if isinstance(value, str) and len(value) == 64 else None


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_orders").fetchone()["n"]
    return {
        "status": "ok",
        "service": SERVICE_ID,
        "variant": VARIANT,
        "plugin": {"name": demo_pay.PLUGIN_NAME, "version": demo_pay.PLUGIN_VERSION},
        "orders_seeded": n,
    }


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>デモショップ</title></head>"
        "<body><h1>デモショップ（教材）</h1><p><a href='/checkout'>ご注文手続きへ</a></p></body></html>"
    )


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    expected = expected_checkout_digest()
    try:
        body = CHECKOUT_TEMPLATE.read_bytes()
    except OSError:
        body = b""
    if expected is None or hashlib.sha256(body).hexdigest() != expected:
        # 基準と違う決済画面は配信しない（改変された入力フォームを利用者に見せない）
        with get_conn() as conn:
            record_event(conn, "checkout_integrity", "system", "templates/checkout.html", "failed")
        return error(503, "integrity_check_failed", headers=NO_STORE)
    return HTMLResponse(body.decode("utf-8"), headers=CHECKOUT_HEADERS)


@app.post("/checkout/confirm", response_class=HTMLResponse)
def checkout_confirm():
    # 教材のため決済もカード情報の保存も行わない（送られた値は読まずに捨てる）
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>デモ</title></head>"
        "<body><p>デモのため決済は行いません。</p></body></html>",
        headers=NO_STORE,
    )


@app.post("/account/login")
async def account_login(request: Request):
    data = await read_payload(request)
    if not data or not isinstance(data.get("login_id"), str) or not isinstance(data.get("password"), str):
        return error(400, "invalid_input")
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT login_id, role FROM lab_accounts
            WHERE login_id = %s AND status = 'active' AND password_hash = crypt(%s, password_hash)
            """,
            (data["login_id"], data["password"]),
        ).fetchone()
    if not row:
        return error(401, "invalid_credentials")
    return {"status": "ok", "login_id": row["login_id"], "role": row["role"]}


@app.post("/admin/login")
async def admin_login(request: Request):
    data = await read_payload(request)
    if not data or not isinstance(data.get("login_id"), str) or not isinstance(data.get("password"), str):
        actor = safe_actor(data.get("login_id")) if isinstance(data, dict) else "anonymous"
        with get_conn() as conn:
            record_event(conn, "admin_login", actor, "admin_console", "failure")
        return error(400, "invalid_input", headers=NO_STORE)
    actor = safe_actor(data["login_id"])
    with get_conn() as conn:
        row = conn.execute(
            """
            SELECT account_id, login_id FROM lab_accounts
            WHERE login_id = %s AND role = 'admin' AND status = 'active'
              AND password_hash = crypt(%s, password_hash)
            """,
            (data["login_id"], data["password"]),
        ).fetchone()
        if not row:
            record_event(conn, "admin_login", actor, "admin_console", "failure")
            return error(401, "invalid_credentials", headers=NO_STORE)
        token = secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO lab_admin_sessions (account_id, token_sha256, expires_at) VALUES (%s, %s, now() + interval '30 minutes')",
            (row["account_id"], token_digest(token)),
        )
        conn.commit()
        record_event(conn, "admin_login", actor, "admin_console", "success")
    return json_no_store({"session_token": token, "login_id": row["login_id"]})


@app.get("/admin/api/orders")
def admin_orders(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = require_admin(conn, authorization, "orders")
        if not admin:
            return error(401, "authentication_required", headers=NO_STORE)
        rows = conn.execute(
            """
            SELECT order_code, customer_name, ship_pref, item_name, amount_yen, payment_method, card_last4,
                   to_char(ordered_at AT TIME ZONE 'Asia/Tokyo', 'YYYY-MM-DD"T"HH24:MI:SS"+09:00"') AS ordered_at
            FROM lab_orders ORDER BY order_id
            """
        ).fetchall()
        record_event(conn, "admin_api", admin["login_id"], "orders", "allowed")
    return json_no_store({"orders": rows})


@app.get("/admin/api/accounts")
def admin_accounts(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = require_admin(conn, authorization, "accounts")
        if not admin:
            return error(401, "authentication_required", headers=NO_STORE)
        rows = conn.execute(
            """
            SELECT login_id, role, status, created_via,
                   to_char(created_at AT TIME ZONE 'Asia/Tokyo', 'YYYY-MM-DD"T"HH24:MI:SS"+09:00"') AS created_at
            FROM lab_accounts WHERE role = 'admin' ORDER BY account_id
            """
        ).fetchall()
        record_event(conn, "admin_api", admin["login_id"], "accounts", "allowed")
    return json_no_store({"accounts": rows})


@app.put("/admin/api/templates/checkout")
def admin_update_checkout_template(authorization: Optional[str] = Header(default=None)):
    # 決済画面のファイルは画面から書き換えさせない（変更はリポジトリで行い、ビルドし直して配る）
    with get_conn() as conn:
        admin = require_admin(conn, authorization, "template:checkout")
        if not admin:
            return error(401, "authentication_required", headers=NO_STORE)
        record_event(conn, "admin_api", admin["login_id"], "template:checkout", "denied_template_editing_disabled")
    return error(403, "template_editing_disabled", headers=NO_STORE)


@app.post("/admin/api/plugins/demo_pay/{action}")
def admin_toggle_plugin(action: str, authorization: Optional[str] = Header(default=None)):
    if action not in ("enable", "disable"):
        return error(404, "not_found")
    with get_conn() as conn:
        admin = require_admin(conn, authorization, "plugin_toggle:demo_pay")
        if not admin:
            return error(401, "authentication_required", headers=NO_STORE)
        conn.execute(
            "UPDATE lab_settings SET setting_value = %s WHERE setting_key = 'plugin.demo_pay.enabled'",
            ("true" if action == "enable" else "false",),
        )
        conn.commit()
        record_event(conn, "admin_api", admin["login_id"], "plugin_toggle:demo_pay", "allowed")
    return json_no_store({"plugin": "demo_pay", "enabled": action == "enable"})
