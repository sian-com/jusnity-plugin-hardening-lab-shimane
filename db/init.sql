-- 教材用デモショップの DB（すべて架空のデータ）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE lab_accounts (
    account_id    serial PRIMARY KEY,
    login_id      text NOT NULL UNIQUE,
    password_hash text NOT NULL,
    role          text NOT NULL DEFAULT 'customer',
    status        text NOT NULL DEFAULT 'active',
    display_name  text NOT NULL,
    email         text NOT NULL,
    created_via   text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE lab_admin_sessions (
    session_id   serial PRIMARY KEY,
    account_id   integer NOT NULL REFERENCES lab_accounts(account_id),
    token_sha256 text NOT NULL UNIQUE,
    issued_at    timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz
);

CREATE TABLE lab_orders (
    order_id       serial PRIMARY KEY,
    order_code     text NOT NULL UNIQUE,
    customer_name  text NOT NULL,
    ship_pref      text NOT NULL,
    phone          text NOT NULL,
    item_name      text NOT NULL,
    amount_yen     integer NOT NULL,
    payment_method text NOT NULL,
    card_last4     text,
    ordered_at     timestamptz NOT NULL
);

CREATE TABLE lab_settings (
    setting_key   text PRIMARY KEY,
    setting_value text NOT NULL
);

-- セキュリティイベントの記録先（solution ではアプリが追記する）
CREATE TABLE lab_security_events (
    event_id    bigserial PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    event_type  text NOT NULL,
    actor_ref   text NOT NULL,
    target_ref  text NOT NULL,
    outcome     text NOT NULL
);

-- 正規の管理者（デモ用の固定パスワード：owner-demo-pass）
INSERT INTO lab_accounts (login_id, password_hash, role, status, display_name, email, created_via, created_at) VALUES
  ('lab_owner', crypt('owner-demo-pass', gen_salt('bf', 8)), 'admin', 'active', '店舗管理者（デモ）', 'owner@example.invalid', 'console', '2026-04-01 09:00:00+09');

-- 侵入の痕跡を模した管理者（教材の設定：決済プラグインの会員連携から作られた。パスワード：rogue-demo-pass）
INSERT INTO lab_accounts (login_id, password_hash, role, status, display_name, email, created_via, created_at) VALUES
  ('ops_support', crypt('rogue-demo-pass', gen_salt('bf', 8)), 'admin', 'active', 'サポート', 'ops-support@example.invalid', 'plugin_member_sync', '2026-08-13 15:31:00+09');

-- 架空の会員（パスワード：customer-demo-pass）
INSERT INTO lab_accounts (login_id, password_hash, role, status, display_name, email, created_via, created_at) VALUES
  ('yamada_taro', crypt('customer-demo-pass', gen_salt('bf', 8)), 'customer', 'active', '山田 太郎', 'taro.yamada@example.invalid', 'storefront', '2026-05-10 10:00:00+09'),
  ('sato_hanako', crypt('customer-demo-pass', gen_salt('bf', 8)), 'customer', 'active', '佐藤 花子', 'hanako.sato@example.invalid', 'storefront', '2026-06-02 18:30:00+09');

-- 管理者セッション
--   demo-session-rogue-0813   : 侵入を模した管理者のセッション（期限は遠い先、失効していない）
--   demo-session-owner-expired: 正規管理者の期限切れセッション
INSERT INTO lab_admin_sessions (account_id, token_sha256, issued_at, expires_at)
SELECT account_id, encode(digest('demo-session-rogue-0813', 'sha256'), 'hex'), '2026-08-13 15:32:00+09', '2099-12-31 00:00:00+09'
FROM lab_accounts WHERE login_id = 'ops_support';
INSERT INTO lab_admin_sessions (account_id, token_sha256, issued_at, expires_at)
SELECT account_id, encode(digest('demo-session-owner-expired', 'sha256'), 'hex'), '2026-07-01 09:00:00+09', '2026-07-01 09:30:00+09'
FROM lab_accounts WHERE login_id = 'lab_owner';

-- 架空の注文（カード番号は保存しない。下4桁も架空）
INSERT INTO lab_orders (order_code, customer_name, ship_pref, phone, item_name, amount_yen, payment_method, card_last4, ordered_at) VALUES
  ('ORD-2026-0101', '山田 太郎', '東京都サンプル区', '090-0000-0011', 'デモ特産品セットA', 3980, 'demo_pay', NULL, '2026-08-12 11:20:00+09'),
  ('ORD-2026-0102', '佐藤 花子', '東京都サンプル区', '090-0000-0022', 'デモ特産品セットB', 5400, 'card', '0000', '2026-08-13 16:05:00+09'),
  ('ORD-2026-0103', '鈴木 一郎', '東京都サンプル区', '090-0000-0033', 'デモ菓子詰め合わせ', 2160, 'card', '1111', '2026-08-14 09:45:00+09');

INSERT INTO lab_settings (setting_key, setting_value) VALUES ('plugin.demo_pay.enabled', 'true');

-- 事故対応（教材）：侵入で作られた管理者を無効化し、そのセッションを失効させる。
-- 調査のため行は消さずに残す（作成元 created_via と作成日時が手がかりになる）。
UPDATE lab_accounts SET status = 'disabled'
WHERE role = 'admin' AND created_via <> 'console';
UPDATE lab_admin_sessions SET revoked_at = now()
WHERE revoked_at IS NULL
  AND account_id IN (SELECT account_id FROM lab_accounts WHERE status <> 'active');

-- アプリの接続ロール（solution：必要な表と操作だけ）
--   ・lab_security_events は追記だけ（読み取り・更新・削除はできない）
--   ・どの表も DELETE はできない。lab_accounts / lab_admin_sessions も UPDATE はできない
--   ・残る権限：lab_accounts の SELECT・INSERT（ログイン照合・会員連携）、lab_admin_sessions の SELECT・INSERT（セッション照合・発行）、
--     lab_orders の SELECT、lab_settings の SELECT・UPDATE（プラグインの有効・無効）、pg_catalog など既定で PUBLIC に許された参照
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
GRANT SELECT, INSERT ON lab_accounts TO lab_app;
GRANT USAGE ON SEQUENCE lab_accounts_account_id_seq TO lab_app;
GRANT SELECT, INSERT ON lab_admin_sessions TO lab_app;
GRANT USAGE ON SEQUENCE lab_admin_sessions_session_id_seq TO lab_app;
GRANT SELECT ON lab_orders TO lab_app;
GRANT SELECT, UPDATE ON lab_settings TO lab_app;
GRANT INSERT ON lab_security_events TO lab_app;
GRANT USAGE ON SEQUENCE lab_security_events_event_id_seq TO lab_app;
