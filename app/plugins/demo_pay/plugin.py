"""架空の決済プラグイン demo_pay（v1.4.1：修正版）。

決済サービス側の購入者情報をショップの会員アカウントに連携する「会員連携」の入口を持つ。
教材用に作った仮の仕組みで、実在する製品の実装や脆弱性を写したものではない。

v1.4.0 からの修正:
- 権限は送られてきた値を使わず、サーバー側で customer に固定する（hidden の account_role は廃止）
- 受け付ける項目を限定し、想定外の項目（account_role・role など）があれば拒否する
- 既存のログインIDは上書きしない（同じIDがあれば 409）
- 受付・拒否をセキュリティイベントとして記録する（パスワードは残さない）
"""
from fastapi import APIRouter, Request

from common import LOGIN_ID_RE, error, get_conn, plugin_enabled, read_payload, record_event, safe_actor

PLUGIN_NAME = "demo_pay"
PLUGIN_VERSION = "1.4.1"
EVENT_TARGET = "plugin:demo_pay"
ALLOWED_FIELDS = frozenset({"login_id", "password", "display_name", "email"})

router = APIRouter(prefix="/plugin/demo-pay")


def _valid(data: dict) -> bool:
    login_id, password = data.get("login_id"), data.get("password")
    display_name, email = data.get("display_name"), data.get("email")
    return (
        isinstance(login_id, str) and LOGIN_ID_RE.fullmatch(login_id) is not None
        and isinstance(password, str) and 8 <= len(password) <= 128
        and isinstance(display_name, str) and 1 <= len(display_name) <= 64
        and isinstance(email, str) and 3 <= len(email) <= 254 and email.count("@") == 1
    )


@router.post("/member-sync")
async def member_sync(request: Request):
    data = await read_payload(request)
    with get_conn() as conn:
        actor = safe_actor(data.get("login_id")) if data else "anonymous"
        if not plugin_enabled(conn, PLUGIN_NAME):
            record_event(conn, "plugin_member_sync", actor, EVENT_TARGET, "rejected_plugin_disabled")
            return error(404, "plugin_disabled")
        if data is None:
            record_event(conn, "plugin_member_sync", actor, EVENT_TARGET, "rejected_invalid_input")
            return error(400, "invalid_input")
        if set(data) - ALLOWED_FIELDS:
            record_event(conn, "plugin_member_sync", actor, EVENT_TARGET, "rejected_unexpected_field")
            return error(422, "unexpected_field")
        if not _valid(data):
            record_event(conn, "plugin_member_sync", actor, EVENT_TARGET, "rejected_invalid_input")
            return error(422, "invalid_input")

        created = conn.execute(
            """
            INSERT INTO lab_accounts (login_id, password_hash, role, status, display_name, email, created_via)
            VALUES (%s, crypt(%s, gen_salt('bf', 8)), 'customer', 'active', %s, %s, 'plugin_member_sync')
            ON CONFLICT (login_id) DO NOTHING
            RETURNING account_id
            """,
            (data["login_id"], data["password"], data["display_name"], data["email"]),
        ).fetchone()
        conn.commit()
        if created is None:
            record_event(conn, "plugin_member_sync", actor, EVENT_TARGET, "rejected_login_id_unavailable")
            return error(409, "login_id_unavailable")
        record_event(conn, "plugin_member_sync", actor, EVENT_TARGET, "accepted")
    return {"status": "synced", "login_id": data["login_id"]}
