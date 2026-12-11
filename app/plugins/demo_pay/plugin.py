"""架空の決済プラグイン demo_pay（v1.4.0）。

決済サービス側の購入者情報をショップの会員アカウントに連携する「会員連携」の入口を持つ。
教材用に作った仮の仕組みで、実在する製品の実装や脆弱性を写したものではない。
"""
from fastapi import APIRouter, Request

from common import error, get_conn, plugin_enabled, read_payload

PLUGIN_NAME = "demo_pay"
PLUGIN_VERSION = "1.4.0"

router = APIRouter(prefix="/plugin/demo-pay")

REQUIRED_FIELDS = ("login_id", "password", "display_name", "email")


@router.post("/member-sync")
async def member_sync(request: Request):
    with get_conn() as conn:
        if not plugin_enabled(conn, PLUGIN_NAME):
            return error(404, "plugin_disabled")

    data = await read_payload(request)
    if data is None:
        return error(400, "invalid_input")
    if any(not isinstance(data.get(k), str) or not data.get(k) for k in REQUIRED_FIELDS):
        return error(400, "invalid_input")

    # 脆弱な点1：決済画面のフォームに hidden で入れた account_role を「利用者は書き換えない値」と見なし、
    #            送られてきた値をそのまま権限として保存している（admin を送れば管理者になる）。
    role = str(data.get("account_role", "customer"))

    with get_conn() as conn:
        # 脆弱な点2：同じログインIDがあれば、パスワードと権限を上書きしてしまう（既存の管理者も乗っ取れる）。
        conn.execute(
            """
            INSERT INTO lab_accounts (login_id, password_hash, role, display_name, email, created_via)
            VALUES (%s, crypt(%s, gen_salt('bf', 8)), %s, %s, %s, 'plugin_member_sync')
            ON CONFLICT (login_id) DO UPDATE
              SET password_hash = EXCLUDED.password_hash,
                  role = EXCLUDED.role,
                  display_name = EXCLUDED.display_name,
                  email = EXCLUDED.email
            """,
            (data["login_id"], data["password"], role, data["display_name"], data["email"]),
        )
    return {"status": "synced", "login_id": data["login_id"]}
