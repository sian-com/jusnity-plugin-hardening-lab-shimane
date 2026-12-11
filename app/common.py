"""デモショップとプラグインが共有する小さな部品（DB 接続・リクエスト本文の読み取り・設定の参照）。"""
import json
import os
from typing import Optional
from urllib.parse import parse_qs

import psycopg
from psycopg.rows import dict_row
from fastapi import Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def error(status: int, detail: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": detail})


async def read_payload(request: Request) -> Optional[dict]:
    """JSON とフォーム（application/x-www-form-urlencoded）の両方を辞書で返す。読めなければ None。"""
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    raw = await request.body()
    if len(raw) > 16_384:
        return None
    if ctype == "application/json":
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None
    if ctype == "application/x-www-form-urlencoded":
        parsed = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
        return {k: v[-1] for k, v in parsed.items()}
    return None


def plugin_enabled(conn: psycopg.Connection, plugin_name: str) -> bool:
    row = conn.execute(
        "SELECT setting_value FROM lab_settings WHERE setting_key = %s",
        (f"plugin.{plugin_name}.enabled",),
    ).fetchone()
    return bool(row) and row["setting_value"] == "true"
