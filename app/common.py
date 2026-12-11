"""デモショップとプラグインが共有する小さな部品（DB 接続・リクエスト本文の読み取り・設定の参照・セキュリティイベントの記録）。"""
import json
import os
import re
from typing import Optional
from urllib.parse import parse_qs

import psycopg
from psycopg.rows import dict_row
from fastapi import Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
LOGIN_ID_RE = re.compile(r"[a-z0-9_]{3,32}")


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def error(status: int, detail: str, headers: Optional[dict] = None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail}, headers=headers)


def _has_nul(obj) -> bool:
    if isinstance(obj, str):
        return "\x00" in obj
    if isinstance(obj, dict):
        return any(_has_nul(k) or _has_nul(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_has_nul(v) for v in obj)
    return False


async def read_payload(request: Request) -> Optional[dict]:
    """JSON とフォーム（application/x-www-form-urlencoded）の両方を辞書で返す。読めなければ None。"""
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    raw = await request.body()
    if len(raw) > 16_384 or b"\x00" in raw:
        return None
    if ctype == "application/json":
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) and not _has_nul(data) else None
    if ctype == "application/x-www-form-urlencoded":
        parsed = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        data = {k: v[-1] for k, v in parsed.items()}
        return data if not _has_nul(data) else None
    return None


def plugin_enabled(conn: psycopg.Connection, plugin_name: str) -> bool:
    row = conn.execute(
        "SELECT setting_value FROM lab_settings WHERE setting_key = %s",
        (f"plugin.{plugin_name}.enabled",),
    ).fetchone()
    return bool(row) and row["setting_value"] == "true"


def safe_actor(value) -> str:
    """記録に残す操作者の識別子。ログインIDの形をしていない値（パスワードの打ち間違いなど）は残さない。"""
    if value is None:
        return "anonymous"
    if isinstance(value, str) and LOGIN_ID_RE.fullmatch(value):
        return value
    return "invalid_login_id"


def record_event(conn: psycopg.Connection, event_type: str, actor_ref: str, target_ref: str, outcome: str) -> None:
    """セキュリティイベントを1行追記する。パスワード・トークン・カード情報は渡さない。"""
    conn.execute(
        "INSERT INTO lab_security_events (event_type, actor_ref, target_ref, outcome) VALUES (%s, %s, %s, %s)",
        (event_type[:64], actor_ref[:64], target_ref[:128], outcome[:64]),
    )
    conn.commit()
