#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の修正を1つずつ確かめる。正常な利用が壊れていないことも確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21620}"
BASE_URL="http://127.0.0.1:${PORT}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
export BASE_URL TMP_DIR RUN_ID PORT
: > "$TMP_DIR/expected_events.jsonl"
: > "$TMP_DIR/secrets.txt"

cat > "$TMP_DIR/labhttp.py" <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.parse, urllib.request

BASE = os.environ["BASE_URL"]
TMP = os.environ["TMP_DIR"]
RID = os.environ["RUN_ID"]

def req(method, path, *, json_body=None, form=None, raw=None, ctype=None, token=None, timeout=10):
    data, headers = None, {}
    if json_body is not None:
        data, headers["Content-Type"] = json.dumps(json_body).encode(), "application/json"
    elif form is not None:
        data, headers["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
    elif raw is not None:
        data, headers["Content-Type"] = raw, ctype
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

def expect_json(status, body, want_status, label, want=None):
    if status != want_status:
        fail(f"{label}: expected HTTP {want_status}, got {status} body={body[:200]}")
    try:
        obj = json.loads(body)
    except ValueError:
        fail(f"{label}: body is not JSON: {body[:200]}")
    if want is not None and obj != want:
        fail(f"{label}: expected body {want}, got {obj}")
    return obj

def ev(event_type, actor_ref, target_ref, outcome):
    """このリクエストで記録されるはずのセキュリティイベントを1件積む（第4層で1対1に照合する）。"""
    with open(os.path.join(TMP, "expected_events.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps([event_type, actor_ref, target_ref, outcome], ensure_ascii=False) + "\n")

def secret(value):
    with open(os.path.join(TMP, "secrets.txt"), "a", encoding="utf-8") as fh:
        fh.write(value + "\n")

def save(name, value):
    with open(os.path.join(TMP, name), "w", encoding="utf-8") as fh:
        fh.write(value)

def load(name):
    with open(os.path.join(TMP, name), encoding="utf-8") as fh:
        return fh.read()

def compose(*args, user=None, check=True):
    cmd = ["docker", "compose", "exec", "-T"] + (["-u", user] if user else []) + list(args)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    if check and p.returncode != 0:
        fail(f"command failed rc={p.returncode}: {' '.join(args)[:120]} stderr={p.stderr.strip()[-300:]}")
    return p

def psql(sql):
    return compose("db", "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "lab_shop", "-t", "-A", "-c", sql).stdout.strip()
PY

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-ec-plugin-lab" and d.get("variant")=="hardened-solution" and d.get("plugin",{}).get("version")=="1.4.1" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-ec-plugin-lab (hardened-solution, demo_pay 1.4.1) did not become ready on ${BASE_URL}" >&2
  exit 1
fi
for svc in db app gateway; do
  if [[ -z "$(docker compose ps -q "$svc")" ]]; then
    echo "ERROR: compose service '$svc' is not running in this directory's project" >&2
    exit 1
  fi
done
start_id="$(docker compose exec -T db psql -U postgres -d lab_shop -t -A -c 'SELECT coalesce(max(event_id), 0) FROM lab_security_events;')"
if ! [[ "$start_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read lab_security_events: ${start_id}" >&2
  exit 1
fi
export START_ID="$start_id"

echo "=== [1] Code layer: plugin member-sync fixes role server-side, rejects extra fields, never overwrites ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import RID, req, expect_json, fail, ev, secret

P, T = "/plugin/demo-pay/member-sync", "plugin:demo_pay"

def base(login, pw):
    return {"login_id": login, "password": pw, "display_name": "山田 太郎", "email": f"{login}@example.invalid"}

# 正常系：JSON とフォーム（決済画面のフォームと同じ形）の会員連携は通り、会員としてだけログインできる
for kind in ("json", "form"):
    login, pw = f"lab_buyer_{kind}_{RID}", f"Buyer-{kind}-{RID}-pass"
    secret(pw)
    kw = {"json_body": base(login, pw)} if kind == "json" else {"form": base(login, pw)}
    s, _, b = req("POST", P, **kw)
    expect_json(s, b, 200, f"normal member-sync ({kind})", {"status": "synced", "login_id": login})
    ev("plugin_member_sync", login, T, "accepted")
    s, _, b = req("POST", "/account/login", json_body={"login_id": login, "password": pw})
    expect_json(s, b, 200, f"customer login ({kind})", {"status": "ok", "login_id": login, "role": "customer"})
    s, _, b = req("POST", "/admin/login", json_body={"login_id": login, "password": pw})
    expect_json(s, b, 401, f"admin login of normal member ({kind})", {"detail": "invalid_credentials"})
    ev("admin_login", login, "admin_console", "failure")

# 攻撃：権限の値を足した要求は形を変えても拒否され、アカウントも作られない
attacks = [
    ("json account_role=admin", "json", {"account_role": "admin"}),
    ("form account_role=admin", "form", {"account_role": "admin"}),
    ("json account_role=' ADMIN '", "json", {"account_role": " ADMIN "}),
    ("json account_role=customer (hidden field replay)", "json", {"account_role": "customer"}),
    ("json role=admin", "json", {"role": "admin"}),
    ("json is_admin=true", "json", {"is_admin": True}),
]
for i, (label, kind, extra) in enumerate(attacks):
    login, pw = f"lab_atk{i}_{RID}", f"Atk{i}-{RID}-pass"
    secret(pw)
    body = {**base(login, pw), **extra}
    s, _, b = req("POST", P, **({"json_body": body} if kind == "json" else {"form": body}))
    expect_json(s, b, 422, label, {"detail": "unexpected_field"})
    ev("plugin_member_sync", login, T, "rejected_unexpected_field")
    s, _, b = req("POST", "/admin/login", json_body={"login_id": login, "password": pw})
    expect_json(s, b, 401, f"admin login after {label}", {"detail": "invalid_credentials"})
    ev("admin_login", login, "admin_console", "failure")
    s, _, b = req("POST", "/account/login", json_body={"login_id": login, "password": pw})
    expect_json(s, b, 401, f"account must not exist after {label}", {"detail": "invalid_credentials"})

# 攻撃：既存のIDは上書きできない（正規の管理者・既存の会員）
for victim in ("lab_owner", "yamada_taro"):
    new_pw = f"Takeover-{victim}-{RID}"
    secret(new_pw)
    s, _, b = req("POST", P, json_body=base(victim, new_pw))
    expect_json(s, b, 409, f"overwrite {victim}", {"detail": "login_id_unavailable"})
    ev("plugin_member_sync", victim, T, "rejected_login_id_unavailable")
    s, _, b = req("POST", "/account/login", json_body={"login_id": victim, "password": new_pw})
    expect_json(s, b, 401, f"{victim} with attacker password", {"detail": "invalid_credentials"})
s, _, b = req("POST", "/admin/login", json_body={"login_id": "lab_owner", "password": "Takeover-lab_owner-" + RID})
expect_json(s, b, 401, "lab_owner admin login with attacker password", {"detail": "invalid_credentials"})
ev("admin_login", "lab_owner", "admin_console", "failure")
s, _, b = req("POST", "/account/login", json_body={"login_id": "yamada_taro", "password": "customer-demo-pass"})
expect_json(s, b, 200, "existing customer keeps original password", {"status": "ok", "login_id": "yamada_taro", "role": "customer"})

# 入力の検証
s, _, b = req("POST", P, json_body=base("Bad Id!", "Valid-pass-123"))
expect_json(s, b, 422, "invalid login_id", {"detail": "invalid_input"})
ev("plugin_member_sync", "invalid_login_id", T, "rejected_invalid_input")
s, _, b = req("POST", P, json_body=base(f"lab_short_{RID}", "short"))
expect_json(s, b, 422, "short password", {"detail": "invalid_input"})
ev("plugin_member_sync", f"lab_short_{RID}", T, "rejected_invalid_input")
s, _, b = req("POST", P, raw=b"login_id=x", ctype="text/plain")
expect_json(s, b, 400, "unsupported content type", {"detail": "invalid_input"})
ev("plugin_member_sync", "anonymous", T, "rejected_invalid_input")

# 決済画面から hidden の account_role が消え、会員連携のフォームは残っている
s, _, b = req("GET", "/checkout")
if s != 200 or "account_role" in b or 'name="login_id"' not in b:
    fail(f"checkout member-sync form check failed (status={s})")
print(f"PASS [1]: normal JSON/form sync works; {len(attacks)} role-tampering variants, 2 overwrites and 3 invalid inputs rejected; no admin created.")
PY

echo "=== [2] Privilege layer: rogue admin disabled, sessions checked for status / expiry / revocation ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import RID, req, expect_json, fail, ev, secret, save, psql

AUTH_REQ = {"detail": "authentication_required"}
secret("rogue-demo-pass"); secret("owner-demo-pass")
secret("demo-session-rogue-0813"); secret("demo-session-owner-expired")

s, _, b = req("POST", "/admin/login", json_body={"login_id": "ops_support", "password": "rogue-demo-pass"})
expect_json(s, b, 401, "rogue admin login", {"detail": "invalid_credentials"})
ev("admin_login", "ops_support", "admin_console", "failure")
for label, tok in (("rogue session", "demo-session-rogue-0813"), ("expired owner session", "demo-session-owner-expired"),
                   ("no token", None), ("unknown token", f"unknown-{RID}")):
    s, _, b = req("GET", "/admin/api/orders", token=tok)
    expect_json(s, b, 401, label, AUTH_REQ)
    if "山田 太郎" in b:
        fail(f"{label}: order data leaked")
    ev("admin_api", "anonymous", "orders", "denied_session")

s, h, b = req("POST", "/admin/login", json_body={"login_id": "lab_owner", "password": "owner-demo-pass"})
d = expect_json(s, b, 200, "legitimate admin login")
if d.get("login_id") != "lab_owner" or not isinstance(d.get("session_token"), str) or len(d["session_token"]) < 20:
    fail(f"unexpected login body keys {sorted(d)}")
if "no-store" not in (h.get("Cache-Control") or ""):
    fail("admin login response lacks Cache-Control: no-store")
ev("admin_login", "lab_owner", "admin_console", "success")
owner = d["session_token"]
secret(owner)
save("owner_token", owner)

s, _, b = req("GET", "/admin/api/orders", token=owner)
d = expect_json(s, b, 200, "orders with legitimate admin")
if [o["customer_name"] for o in d["orders"]] != ["山田 太郎", "佐藤 花子", "鈴木 一郎"]:
    fail("orders content mismatch")
ev("admin_api", "lab_owner", "orders", "allowed")
s, _, b = req("GET", "/admin/api/accounts", token=owner)
d = expect_json(s, b, 200, "accounts with legitimate admin")
acc = {a["login_id"]: a for a in d["accounts"]}
if acc.get("ops_support", {}).get("status") != "disabled" or acc["ops_support"].get("created_via") != "plugin_member_sync":
    fail(f"rogue admin not disabled/kept for investigation: {acc.get('ops_support')}")
if acc.get("lab_owner", {}).get("status") != "active":
    fail("legitimate admin is not active")
ev("admin_api", "lab_owner", "accounts", "allowed")

# DB 上でも：侵入由来の管理者は無効、そのセッションはすべて失効
if psql("SELECT status FROM lab_accounts WHERE login_id = 'ops_support'") != "disabled":
    fail("ops_support is not disabled in DB")
if psql("SELECT count(*) FROM lab_admin_sessions s JOIN lab_accounts a USING (account_id) WHERE a.login_id = 'ops_support' AND s.revoked_at IS NULL") != "0":
    fail("ops_support still has unrevoked sessions")

# コードの検査：初期データに頼らず、無効化・失効・期限切れをその場で作って確かめる
tmp, tmp_pw = f"lab_tmpadm_{RID}", f"Tmp-{RID}-pass"
secret(tmp_pw)
psql(f"INSERT INTO lab_accounts (login_id, password_hash, role, status, display_name, email, created_via) "
     f"VALUES ('{tmp}', crypt('{tmp_pw}', gen_salt('bf', 8)), 'admin', 'active', '一時管理者（検証）', 'tmp@example.invalid', 'console')")

def login_tmp(want):
    s, _, b = req("POST", "/admin/login", json_body={"login_id": tmp, "password": tmp_pw})
    if want:
        d = expect_json(s, b, 200, "temp admin login")
        ev("admin_login", tmp, "admin_console", "success")
        secret(d["session_token"])
        return d["session_token"]
    expect_json(s, b, 401, "temp admin login (should fail)", {"detail": "invalid_credentials"})
    ev("admin_login", tmp, "admin_console", "failure")

def orders(tok, want_ok, label):
    s, _, b = req("GET", "/admin/api/orders", token=tok)
    if want_ok:
        expect_json(s, b, 200, label)
        ev("admin_api", tmp, "orders", "allowed")
    else:
        expect_json(s, b, 401, label, AUTH_REQ)
        ev("admin_api", "anonymous", "orders", "denied_session")

t1 = login_tmp(True)
orders(t1, True, "temp admin session (positive control)")
psql(f"UPDATE lab_accounts SET status = 'disabled' WHERE login_id = '{tmp}'")
orders(t1, False, "session of an admin disabled after login")
login_tmp(False)
psql(f"UPDATE lab_accounts SET status = 'active' WHERE login_id = '{tmp}'")
psql(f"UPDATE lab_admin_sessions SET revoked_at = now() WHERE account_id = (SELECT account_id FROM lab_accounts WHERE login_id = '{tmp}')")
orders(t1, False, "revoked session")
t2 = login_tmp(True)
orders(t2, True, "new session after revocation (positive control)")
psql(f"UPDATE lab_admin_sessions SET expires_at = now() - interval '1 second' WHERE account_id = (SELECT account_id FROM lab_accounts WHERE login_id = '{tmp}') AND revoked_at IS NULL")
orders(t2, False, "expired session")
psql(f"UPDATE lab_accounts SET status = 'disabled' WHERE login_id = '{tmp}'")
print("PASS [2]: rogue login/session and expired session rejected; legit admin works; disabled/revoked/expired checks enforced in code.")
PY

echo "=== [3] Configuration layer: clean checkout, no template rewrite, read-only files, integrity check, port binding ==="
python3 - <<'PY'
import json, os, subprocess, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import RID, req, expect_json, fail, ev, load, compose

owner = load("owner_token")
s, h, original = req("GET", "/checkout")
if s != 200 or 'name="card_number"' not in original:
    fail(f"checkout normal page broken (status={s})")
for bad in ("example.invalid", "data-lab-tamper", "<script"):
    if bad in original:
        fail(f"checkout still contains '{bad}'")
csp = h.get("Content-Security-Policy") or ""
if "script-src 'self'" not in csp or "form-action 'self'" not in csp:
    fail(f"checkout CSP missing/weak: {csp!r}")

marker = f"lab-verify-mark-{RID}"
s, _, b = req("PUT", "/admin/api/templates/checkout", token=owner, json_body={"content": original + f"<!-- {marker} -->"})
expect_json(s, b, 403, "template rewrite by legitimate admin", {"detail": "template_editing_disabled"})
ev("admin_api", "lab_owner", "template:checkout", "denied_template_editing_disabled")
s, _, b = req("PUT", "/admin/api/templates/checkout", json_body={"content": marker})
expect_json(s, b, 401, "template rewrite without session", {"detail": "authentication_required"})
ev("admin_api", "anonymous", "template:checkout", "denied_session")
s, _, b = req("GET", "/checkout")
if s != 200 or b != original:
    fail("checkout changed after rewrite attempts")

# アプリのプロセス（appuser）からはテンプレートも基準ハッシュも書き込めない
probe = (
    "import os\n"
    "for p in ('/app/templates/checkout.html', '/app/integrity_manifest.json', '/app/main.py'):\n"
    "    try:\n"
    "        open(p, 'a').close()\n"
    "        print('WRITABLE', p)\n"
    "    except PermissionError:\n"
    "        print('WRITE_DENIED', p)\n"
    "print('UID', os.getuid())\n"
)
out = compose("app", "python3", "-c", probe).stdout.split("\n")
want = ["WRITE_DENIED /app/templates/checkout.html", "WRITE_DENIED /app/integrity_manifest.json", "WRITE_DENIED /app/main.py"]
if out[:3] != want or not out[3].startswith("UID ") or out[3] == "UID 0":
    fail(f"app process write/uid probe unexpected: {out}")
pid1 = compose("app", "python3", "-c", "print([l.split()[1] for l in open('/proc/1/status') if l.startswith('Uid:')][0])").stdout.strip()
if not pid1.isdigit() or pid1 == "0":
    fail(f"app PID 1 runs as root (uid={pid1!r})")

# 権限を越えて（root で）ファイルを改変しても、基準ハッシュとの照合で配信が止まる
compose("app", "sh", "-c",
        "cp /app/templates/checkout.html /tmp/checkout.bak && "
        f"printf '%s\\n' '<script src=\"https://collector.example.invalid/{marker}.js\"></script>' >> /app/templates/checkout.html",
        user="root")
try:
    s, _, b = req("GET", "/checkout")
    expect_json(s, b, 503, "tampered checkout must not be served", {"detail": "integrity_check_failed"})
    ev("checkout_integrity", "system", "templates/checkout.html", "failed")
finally:
    compose("app", "sh", "-c",
            "if [ -f /tmp/checkout.bak ]; then cp /tmp/checkout.bak /app/templates/checkout.html && rm -f /tmp/checkout.bak; fi",
            user="root", check=False)
s, _, b = req("GET", "/checkout")
if s != 200 or b != original:
    fail("checkout not served again after restoring the baseline file")

# プラグインを止めても決済画面は正常、再開すると会員連携が戻る（無効化と修正は別物）
s, _, b = req("POST", "/admin/api/plugins/demo_pay/disable", token=owner)
expect_json(s, b, 200, "disable plugin", {"plugin": "demo_pay", "enabled": False})
ev("admin_api", "lab_owner", "plugin_toggle:demo_pay", "allowed")
probe_login = f"lab_probe_{RID}"
s, _, b = req("POST", "/plugin/demo-pay/member-sync",
              json_body={"login_id": probe_login, "password": f"Probe-{RID}-pass", "display_name": "x", "email": "p@example.invalid"})
expect_json(s, b, 404, "member-sync while disabled", {"detail": "plugin_disabled"})
ev("plugin_member_sync", probe_login, "plugin:demo_pay", "rejected_plugin_disabled")
s, _, b = req("POST", "/admin/api/plugins/demo_pay/enable", token=owner)
expect_json(s, b, 200, "enable plugin", {"plugin": "demo_pay", "enabled": True})
ev("admin_api", "lab_owner", "plugin_toggle:demo_pay", "allowed")

# ホスト側に出ているのは gateway の 127.0.0.1:PORT だけ
def ports(svc):
    cid = subprocess.run(["docker", "compose", "ps", "-q", svc], capture_output=True, text=True, check=True).stdout.strip()
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], capture_output=True, text=True, check=True).stdout
    return json.loads(out) or {}
for svc in ("app", "db"):
    if any(v for v in ports(svc).values()):
        fail(f"{svc} publishes host ports: {ports(svc)}")
gw = ports("gateway")
bind = gw.get("8080/tcp") or []
if len(bind) != 1 or bind[0].get("HostIp") != "127.0.0.1" or bind[0].get("HostPort") != os.environ["PORT"] or any(v for k, v in gw.items() if k != "8080/tcp"):
    fail(f"gateway binding is not strictly 127.0.0.1:{os.environ['PORT']}: {gw}")
print("PASS [3]: clean checkout with CSP; rewrite API disabled; files read-only to non-root app; root tamper blocked by integrity check (503); only 127.0.0.1 gateway port published.")
PY

echo "=== [4] Operations layer: exact 1-to-1 security events without secrets; app role is append-only ==="
python3 - <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labhttp import fail, psql, compose

tmp = os.environ["TMP_DIR"]
start = int(os.environ["START_ID"])
raw = psql("SELECT coalesce(json_agg(row_to_json(e) ORDER BY e.event_id)::text, '[]') FROM lab_security_events e "
           f"WHERE e.event_id > {start}")
rows = json.loads(raw)
actual = [[r["event_type"], r["actor_ref"], r["target_ref"], r["outcome"]] for r in rows]
expected = [json.loads(l) for l in open(os.path.join(tmp, "expected_events.jsonl"), encoding="utf-8") if l.strip()]
if actual != expected:
    for i, (a, e) in enumerate(zip(actual, expected)):
        if a != e:
            fail(f"event #{i} mismatch: expected {e}, got {a} (expected {len(expected)} rows, got {len(actual)})")
    fail(f"event count mismatch: expected {len(expected)}, got {len(actual)}")
leaked = [s for s in (l.strip() for l in open(os.path.join(tmp, "secrets.txt"), encoding="utf-8")) if s and s in raw]
if leaked:
    fail(f"{len(leaked)} secret value(s) (password/token) found in lab_security_events")

probe = r'''
import json, os, psycopg
checks = [
    ("events_select", "SELECT * FROM lab_security_events LIMIT 1"),
    ("events_update", "UPDATE lab_security_events SET outcome = 'success'"),
    ("events_delete", "DELETE FROM lab_security_events"),
    ("events_truncate", "TRUNCATE lab_security_events"),
    ("accounts_delete", "DELETE FROM lab_accounts WHERE login_id = 'lab_owner'"),
    ("accounts_update_role", "UPDATE lab_accounts SET role = 'admin' WHERE login_id = 'yamada_taro'"),
    ("sessions_update", "UPDATE lab_admin_sessions SET revoked_at = NULL"),
    ("orders_delete", "DELETE FROM lab_orders"),
]
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    with conn.transaction(force_rollback=True):
        conn.execute("INSERT INTO lab_security_events (event_type, actor_ref, target_ref, outcome) VALUES ('probe', 'probe', 'probe', 'probe')")
        out["insert_ok"] = True
    for name, sql in checks:
        try:
            with conn.transaction(force_rollback=True):
                conn.execute(sql)
            out[name] = "ALLOWED"
        except psycopg.Error as e:
            out[name] = e.sqlstate
print(json.dumps(out))
'''
res = json.loads(compose("app", "python3", "-c", probe).stdout.strip())
if res.get("is_super") is not False or res.get("insert_ok") is not True:
    fail(f"app role must be non-superuser and able to append events: {res}")
bad = {k: v for k, v in res.items() if k not in ("is_super", "insert_ok") and v != "42501"}
if bad:
    fail(f"app role operations not denied with 42501: {bad}")
print(f"PASS [4]: {len(actual)} security events matched 1-to-1 with no secrets; app role can only append (8 operations denied with 42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
