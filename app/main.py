"""教材用デモショップ（脆弱性のある構成）。

決済プラグイン demo_pay・管理画面 API・決済画面を持つ小さな EC サイト。データはすべて架空。
"""
import hashlib
import pathlib
import secrets
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse

from common import error, get_conn, read_payload
from plugins.demo_pay import plugin as demo_pay

SERVICE_ID = "jusnity-ec-plugin-lab"
VARIANT = "vulnerable-main"
APP_DIR = pathlib.Path(__file__).resolve().parent
CHECKOUT_TEMPLATE = APP_DIR / "templates" / "checkout.html"

app = FastAPI(title="Lab Shop Demo", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(demo_pay.router)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    return token or None


def current_admin(conn, authorization: Optional[str]) -> Optional[dict]:
    token = bearer_token(authorization)
    if token is None:
        return None
    # 脆弱な点：セッションの期限・失効と、アカウントの状態（無効化）を確かめていない
    return conn.execute(
        """
        SELECT a.account_id, a.login_id
        FROM lab_admin_sessions s JOIN lab_accounts a ON a.account_id = s.account_id
        WHERE s.token_sha256 = %s AND a.role = 'admin'
        """,
        (token_digest(token),),
    ).fetchone()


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
    # 脆弱な点：ディスク上のテンプレートを確かめずにそのまま配信する（改変されていても気づかない）
    return HTMLResponse(CHECKOUT_TEMPLATE.read_text(encoding="utf-8"))


@app.post("/checkout/confirm", response_class=HTMLResponse)
def checkout_confirm():
    # 教材のため決済もカード情報の保存も行わない（送られた値は読まずに捨てる）
    return HTMLResponse(
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>デモ</title></head>"
        "<body><p>デモのため決済は行いません。</p></body></html>"
    )


@app.post("/account/login")
async def account_login(request: Request):
    data = await read_payload(request)
    if not data or not isinstance(data.get("login_id"), str) or not isinstance(data.get("password"), str):
        return error(400, "invalid_input")
    with get_conn() as conn:
        row = conn.execute(
            "SELECT login_id, role FROM lab_accounts WHERE login_id = %s AND password_hash = crypt(%s, password_hash)",
            (data["login_id"], data["password"]),
        ).fetchone()
    if not row:
        return error(401, "invalid_credentials")
    return {"status": "ok", "login_id": row["login_id"], "role": row["role"]}


@app.post("/admin/login")
async def admin_login(request: Request):
    data = await read_payload(request)
    if not data or not isinstance(data.get("login_id"), str) or not isinstance(data.get("password"), str):
        return error(400, "invalid_input")
    with get_conn() as conn:
        # 脆弱な点：role が admin でさえあれば、無効化されたアカウントでもログインできる
        row = conn.execute(
            """
            SELECT account_id, login_id FROM lab_accounts
            WHERE login_id = %s AND role = 'admin' AND password_hash = crypt(%s, password_hash)
            """,
            (data["login_id"], data["password"]),
        ).fetchone()
        if not row:
            return error(401, "invalid_credentials")
        token = secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO lab_admin_sessions (account_id, token_sha256, expires_at) VALUES (%s, %s, now() + interval '30 days')",
            (row["account_id"], token_digest(token)),
        )
    return {"session_token": token, "login_id": row["login_id"]}


@app.get("/admin/api/orders")
def admin_orders(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = current_admin(conn, authorization)
        if not admin:
            return error(401, "authentication_required")
        rows = conn.execute(
            """
            SELECT order_code, customer_name, ship_pref, item_name, amount_yen, payment_method, card_last4, ordered_at
            FROM lab_orders ORDER BY order_id
            """
        ).fetchall()
    return {"orders": rows}


@app.get("/admin/api/accounts")
def admin_accounts(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = current_admin(conn, authorization)
        if not admin:
            return error(401, "authentication_required")
        rows = conn.execute(
            "SELECT login_id, role, status, created_via, created_at FROM lab_accounts WHERE role = 'admin' ORDER BY account_id"
        ).fetchall()
    return {"accounts": rows}


@app.put("/admin/api/templates/checkout")
async def admin_update_checkout_template(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        admin = current_admin(conn, authorization)
    if not admin:
        return error(401, "authentication_required")
    data = await read_payload(request)
    if not data or not isinstance(data.get("content"), str):
        return error(400, "invalid_input")
    # 脆弱な点：管理画面から決済画面のファイルをそのまま書き換えられる
    CHECKOUT_TEMPLATE.write_text(data["content"], encoding="utf-8")
    return {"status": "updated", "bytes": len(data["content"].encode("utf-8"))}


@app.post("/admin/api/plugins/demo_pay/{action}")
def admin_toggle_plugin(action: str, authorization: Optional[str] = Header(default=None)):
    if action not in ("enable", "disable"):
        return error(404, "not_found")
    with get_conn() as conn:
        admin = current_admin(conn, authorization)
        if not admin:
            return error(401, "authentication_required")
        conn.execute(
            "UPDATE lab_settings SET setting_value = %s WHERE setting_key = 'plugin.demo_pay.enabled'",
            ("true" if action == "enable" else "false",),
        )
    return {"plugin": "demo_pay", "enabled": action == "enable"}
