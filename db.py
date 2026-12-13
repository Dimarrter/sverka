# -*- coding: utf-8 -*-
"""
Хранилище данных (SQLite): аккаунты ChatGPT, аренды, пользователи, обработанные заказы.
Потокобезопасно: все операции сериализуются одним замком (FunPay-поток + asyncio-таймеры).
"""
import json
import sqlite3
import threading
import time
from contextlib import contextmanager

from config import DB_PATH

_lock = threading.RLock()


@contextmanager
def db():
    with _lock:
        conn = sqlite3.connect(DB_PATH, timeout=30)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def _columns(conn, table):
    return {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}


def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT DEFAULT '',
            mail_password TEXT DEFAULT '',      -- пароль приложения почты (IMAP), для кодов входа
            imap_host TEXT DEFAULT '',          -- пусто = определить по домену почты
            totp_secret TEXT DEFAULT '',        -- секрет 2FA (TOTP, как на 2fa.cn) — код считается ботом
            session_token TEXT DEFAULT '',      -- cookie __Secure-next-auth.session-token (для отзыва сессий)
            mode TEXT DEFAULT 'password',       -- password | cookie
            note TEXT DEFAULT '',
            enabled INTEGER NOT NULL DEFAULT 1,
            added_at REAL NOT NULL DEFAULT 0,
            quarantined INTEGER NOT NULL DEFAULT 0,   -- 1 = отзыв предыдущего доступа не подтверждён
            quarantine_reason TEXT DEFAULT '',
            quarantine_at REAL NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS users (
            tg_id INTEGER PRIMARY KEY,
            username TEXT DEFAULT '',
            funpay_user TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS rentals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id INTEGER NOT NULL,
            buyer_id INTEGER NOT NULL DEFAULT 0,
            buyer_name TEXT DEFAULT '',
            funpay_order_id TEXT UNIQUE NOT NULL,
            chat_id INTEGER NOT NULL DEFAULT 0,
            hours REAL NOT NULL,
            started_at REAL NOT NULL,
            ends_at REAL NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            code_sent INTEGER NOT NULL DEFAULT 0,
            code_sent_at REAL,
            code_source TEXT DEFAULT '',        -- '' | 'totp' | 'email' — откуда был выдан код
            warned INTEGER NOT NULL DEFAULT 0,
            kicked INTEGER NOT NULL DEFAULT 0,
            kick_ok INTEGER NOT NULL DEFAULT 0,
            ended_reason TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS seen_orders (
            order_id TEXT PRIMARY KEY,
            seen_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS pending_orders (
            order_id TEXT PRIMARY KEY,
            payload TEXT NOT NULL,
            reason TEXT DEFAULT '',
            created_at REAL NOT NULL,
            last_try REAL NOT NULL DEFAULT 0
        );
        """)
        # --- Миграции со старых версий проекта ---
        acc_cols = _columns(c, "accounts")
        for col, ddl in (
            ("mail_password", "TEXT DEFAULT ''"),
            ("imap_host", "TEXT DEFAULT ''"),
            ("totp_secret", "TEXT DEFAULT ''"),
            ("mode", "TEXT DEFAULT 'password'"),
            ("enabled", "INTEGER NOT NULL DEFAULT 1"),
            ("added_at", "REAL NOT NULL DEFAULT 0"),
            ("quarantined", "INTEGER NOT NULL DEFAULT 0"),
            ("quarantine_reason", "TEXT DEFAULT ''"),
            ("quarantine_at", "REAL NOT NULL DEFAULT 0"),
        ):
            if col not in acc_cols:
                c.execute(f"ALTER TABLE accounts ADD COLUMN {col} {ddl}")
        rent_cols = _columns(c, "rentals")
        if "tg_id" in rent_cols and "buyer_id" not in rent_cols:
            # старая таблица аренд (ручной режим Telegram) — сохраняем и создаём новую
            c.execute("ALTER TABLE rentals RENAME TO rentals_legacy")
            c.executescript("""
            CREATE TABLE rentals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id INTEGER NOT NULL,
                buyer_id INTEGER NOT NULL DEFAULT 0,
                buyer_name TEXT DEFAULT '',
                funpay_order_id TEXT UNIQUE NOT NULL,
                chat_id INTEGER NOT NULL DEFAULT 0,
                hours REAL NOT NULL,
                started_at REAL NOT NULL,
                ends_at REAL NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                code_sent INTEGER NOT NULL DEFAULT 0,
                code_sent_at REAL,
                code_source TEXT DEFAULT '',
                warned INTEGER NOT NULL DEFAULT 0,
                kicked INTEGER NOT NULL DEFAULT 0,
                kick_ok INTEGER NOT NULL DEFAULT 0,
                ended_reason TEXT DEFAULT ''
            );
            """)
        elif "buyer_id" not in rent_cols:
            for col, ddl in (
                ("buyer_id", "INTEGER NOT NULL DEFAULT 0"),
                ("buyer_name", "TEXT DEFAULT ''"),
                ("chat_id", "INTEGER NOT NULL DEFAULT 0"),
                ("code_sent", "INTEGER NOT NULL DEFAULT 0"),
                ("code_sent_at", "REAL"),
                ("code_source", "TEXT DEFAULT ''"),
                ("warned", "INTEGER NOT NULL DEFAULT 0"),
                ("kicked", "INTEGER NOT NULL DEFAULT 0"),
                ("kick_ok", "INTEGER NOT NULL DEFAULT 0"),
                ("ended_reason", "TEXT DEFAULT ''"),
            ):
                if col not in rent_cols:
                    c.execute(f"ALTER TABLE rentals ADD COLUMN {col} {ddl}")


# ---------------- Аккаунты ----------------

def add_account(email, password="", mail_password="", imap_host="", session_token="", mode="password",
                note="", totp_secret=""):
    """Добавляет аккаунт. Если email уже есть — обновляет переданные непустые поля."""
    with db() as c:
        row = c.execute("SELECT id FROM accounts WHERE email=?", (email,)).fetchone()
        if row:
            for col, val in (("password", password), ("mail_password", mail_password),
                             ("imap_host", imap_host), ("session_token", session_token),
                             ("mode", mode), ("note", note), ("totp_secret", totp_secret)):
                if val:
                    c.execute(f"UPDATE accounts SET {col}=? WHERE id=?", (val, row["id"]))
            return False
        c.execute(
            "INSERT INTO accounts(email,password,mail_password,imap_host,session_token,mode,note,"
            "added_at,totp_secret) VALUES(?,?,?,?,?,?,?,?,?)",
            (email, password, mail_password, imap_host, session_token, mode, note, time.time(),
             totp_secret),
        )
        return True


def update_account(email, **fields):
    allowed = {"password", "mail_password", "imap_host", "session_token", "mode", "note", "enabled",
               "totp_secret", "quarantined", "quarantine_reason", "quarantine_at"}
    sets = {k: v for k, v in fields.items() if k in allowed}
    if not sets:
        return False
    with db() as c:
        cur = c.execute(
            f"UPDATE accounts SET {','.join(k + '=?' for k in sets)} WHERE email=?",
            (*sets.values(), email),
        )
        return cur.rowcount > 0


def set_quarantine(email, on: bool, reason: str = ""):
    """Карантин аккаунта: выдача заблокирована, пока прекращение предыдущего доступа
    не подтверждено (успешный отзыв сессий ботом или действие администратора)."""
    with db() as c:
        cur = c.execute(
            "UPDATE accounts SET quarantined=?, quarantine_reason=?, quarantine_at=? WHERE email=?",
            (int(bool(on)), (reason or "")[:300] if on else "", time.time() if on else 0.0, email),
        )
        return cur.rowcount > 0


def remove_account(email):
    with db() as c:
        cur = c.execute(
            "DELETE FROM accounts WHERE email=? AND NOT EXISTS "
            "(SELECT 1 FROM rentals r WHERE r.account_id=accounts.id AND r.active=1)",
            (email,),
        )
        return cur.rowcount > 0


def list_accounts():
    with db() as c:
        return [dict(r) for r in c.execute("""
            SELECT a.*, (SELECT r.funpay_order_id FROM rentals r
                         WHERE r.account_id=a.id AND r.active=1 LIMIT 1) AS busy_order,
                   (SELECT r.ends_at FROM rentals r
                    WHERE r.account_id=a.id AND r.active=1 LIMIT 1) AS busy_until
            FROM accounts a ORDER BY a.id
        """)]


def free_account():
    """Первый включённый аккаунт без активной аренды, который реально можно выдать.

    Карантин (quarantined=1) — отзыв предыдущего доступа не подтверждён —
    такой аккаунт не выдаётся, пока админ не снимет карантин (/release)
    или бот не отзовёт сессии сам (/revoke).
    """
    with db() as c:
        row = c.execute("""
            SELECT a.* FROM accounts a
            WHERE a.enabled=1 AND COALESCE(a.quarantined,0)=0
              AND (a.password<>'' OR (a.mode='cookie' AND a.session_token<>''))
              AND NOT EXISTS (SELECT 1 FROM rentals r WHERE r.account_id=a.id AND r.active=1)
            ORDER BY a.id LIMIT 1
        """).fetchone()
        return dict(row) if row else None


def free_accounts_count():
    with db() as c:
        return c.execute("""
            SELECT count(*) FROM accounts a
            WHERE a.enabled=1 AND COALESCE(a.quarantined,0)=0
              AND (a.password<>'' OR (a.mode='cookie' AND a.session_token<>''))
              AND NOT EXISTS (SELECT 1 FROM rentals r WHERE r.account_id=a.id AND r.active=1)
        """).fetchone()[0]


def account_by_id(acc_id):
    with db() as c:
        row = c.execute("SELECT * FROM accounts WHERE id=?", (acc_id,)).fetchone()
        return dict(row) if row else None


def account_by_email(email):
    with db() as c:
        row = c.execute("SELECT * FROM accounts WHERE email=?", (email,)).fetchone()
        return dict(row) if row else None


# ---------------- Пользователи Telegram ----------------

def upsert_user(tg_id, username=""):
    with db() as c:
        c.execute("""
            INSERT INTO users(tg_id, username) VALUES(?, ?)
            ON CONFLICT(tg_id) DO UPDATE SET username=excluded.username
        """, (tg_id, username or ""))


# ---------------- Аренды ----------------

def create_rental(account_id, buyer_id, buyer_name, order_id, chat_id, hours, duration_seconds=None):
    """duration_seconds — точная длительность в секундах (секундные тест-лоты);
    если не задана — hours*3600. В hours всё равно пишется эквивалент в часах."""
    now = time.time()
    ends = now + (float(duration_seconds) if duration_seconds is not None else hours * 3600)
    with db() as c:
        cur = c.execute("""
            INSERT INTO rentals(account_id,buyer_id,buyer_name,funpay_order_id,chat_id,hours,
                                started_at,ends_at,active)
            VALUES(?,?,?,?,?,?,?,?,1)
        """, (account_id, buyer_id, buyer_name, order_id, chat_id, hours, now, ends))
        return cur.lastrowid


def rental_by_order(order_id):
    with db() as c:
        row = c.execute("SELECT * FROM rentals WHERE funpay_order_id=?", (order_id,)).fetchone()
        return dict(row) if row else None


def active_rental_by_buyer(buyer_id=None, buyer_name=None):
    with db() as c:
        if buyer_id:
            row = c.execute("SELECT * FROM rentals WHERE active=1 AND buyer_id=? ORDER BY ends_at DESC LIMIT 1",
                            (buyer_id,)).fetchone()
            if row:
                return dict(row)
        if buyer_name:
            row = c.execute("SELECT * FROM rentals WHERE active=1 AND buyer_name=? COLLATE NOCASE "
                            "ORDER BY ends_at DESC LIMIT 1", (buyer_name,)).fetchone()
            if row:
                return dict(row)
        return None


def active_rental_by_chat(chat_id):
    with db() as c:
        row = c.execute("SELECT * FROM rentals WHERE active=1 AND chat_id=? ORDER BY ends_at DESC LIMIT 1",
                        (chat_id,)).fetchone()
        return dict(row) if row else None


def extend_rental(rental_id, hours):
    with db() as c:
        c.execute("UPDATE rentals SET ends_at=ends_at+?, hours=hours+?, warned=0 WHERE id=?",
                  (hours * 3600, hours, rental_id))
        row = c.execute("SELECT * FROM rentals WHERE id=?", (rental_id,)).fetchone()
        return dict(row)


def mark_code_sent(rental_id, source: str = ""):
    """Помечает, что одноразовый код выдан. source: 'totp' (секрет 2FA) или 'email' (письмо)."""
    with db() as c:
        if source:
            c.execute("UPDATE rentals SET code_sent=1, code_sent_at=?, code_source=? WHERE id=?",
                      (time.time(), source, rental_id))
        else:
            c.execute("UPDATE rentals SET code_sent=1, code_sent_at=? WHERE id=?",
                      (time.time(), rental_id))


def reset_code_flag(rental_id):
    """Админский сброс: разрешить повторную выдачу кода (спорные ситуации)."""
    with db() as c:
        c.execute("UPDATE rentals SET code_sent=0 WHERE id=?", (rental_id,))


def mark_warned(rental_id):
    with db() as c:
        c.execute("UPDATE rentals SET warned=1 WHERE id=?", (rental_id,))


def finish_rental(rental_id, kicked, kick_ok, reason):
    with db() as c:
        c.execute("UPDATE rentals SET active=0, kicked=?, kick_ok=?, ended_reason=? WHERE id=?",
                  (int(kicked), int(kick_ok), reason, rental_id))


def due_rentals():
    with db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM rentals WHERE active=1 AND ends_at<=?", (time.time(),))]


def rentals_to_warn(seconds):
    with db() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM rentals WHERE active=1 AND warned=0 AND ends_at<=? AND ends_at>?",
            (time.time() + seconds, time.time()))]


def all_active_rentals():
    with db() as c:
        return [dict(r) for r in c.execute("""
            SELECT r.*, a.email FROM rentals r JOIN accounts a ON a.id=r.account_id
            WHERE r.active=1 ORDER BY r.ends_at
        """)]


def active_rentals_with_mail():
    """Активные аренды, у аккаунтов которых есть пароль приложения почты (для проверки безопасности)."""
    with db() as c:
        return [dict(r) for r in c.execute("""
            SELECT r.*, a.email, a.mail_password, a.imap_host
            FROM rentals r JOIN accounts a ON a.id=r.account_id
            WHERE r.active=1 AND COALESCE(a.mail_password,'')<>''
            ORDER BY r.id
        """)]


def recent_rentals(limit=15):
    with db() as c:
        return [dict(r) for r in c.execute("""
            SELECT r.*, a.email FROM rentals r JOIN accounts a ON a.id=r.account_id
            ORDER BY r.id DESC LIMIT ?
        """, (limit,))]


def stats():
    with db() as c:
        return {
            "accounts": c.execute("SELECT count(*) FROM accounts").fetchone()[0],
            "free": free_accounts_count(),
            "active": c.execute("SELECT count(*) FROM rentals WHERE active=1").fetchone()[0],
            "total": c.execute("SELECT count(*) FROM rentals").fetchone()[0],
            "hours": c.execute("SELECT COALESCE(SUM(hours),0) FROM rentals").fetchone()[0],
            "codes": c.execute("SELECT count(*) FROM rentals WHERE code_sent=1").fetchone()[0],
            "codes_totp": c.execute(
                "SELECT count(*) FROM rentals WHERE code_sent=1 AND code_source='totp'").fetchone()[0],
            "codes_email": c.execute(
                "SELECT count(*) FROM rentals WHERE code_sent=1 AND code_source='email'").fetchone()[0],
            "totp_accounts": c.execute(
                "SELECT count(*) FROM accounts WHERE COALESCE(totp_secret,'')<>''").fetchone()[0],
            "mail_accounts": c.execute(
                "SELECT count(*) FROM accounts WHERE COALESCE(mail_password,'')<>''").fetchone()[0],
            "no_code_accounts": c.execute("""
                SELECT count(*) FROM accounts
                WHERE COALESCE(totp_secret,'')='' AND COALESCE(mail_password,'')=''
                  AND mode<>'cookie'""").fetchone()[0],
            "kicked_ok": c.execute("SELECT count(*) FROM rentals WHERE kicked=1 AND kick_ok=1").fetchone()[0],
            "kick_fail": c.execute("SELECT count(*) FROM rentals WHERE kicked=1 AND kick_ok=0").fetchone()[0],
            "quarantined": c.execute("SELECT count(*) FROM accounts WHERE quarantined=1").fetchone()[0],
        }


# ---------------- Обработанные заказы FunPay ----------------

def mark_order_seen(order_id):
    """True, если заказ новый (раньше не видели)."""
    with db() as c:
        try:
            c.execute("INSERT INTO seen_orders(order_id, seen_at) VALUES(?,?)", (order_id, time.time()))
            return True
        except sqlite3.IntegrityError:
            return False


def is_order_seen(order_id):
    with db() as c:
        return c.execute("SELECT 1 FROM seen_orders WHERE order_id=?", (order_id,)).fetchone() is not None


# ---------------- Заказы, ждущие выдачи ----------------
def add_pending_order(order_id, payload: dict, reason: str = ""):
    """Сохраняет заказ, который не удалось выдать сразу (нет аккаунтов / не найден чат)."""
    with db() as c:
        c.execute("""
            INSERT INTO pending_orders(order_id, payload, reason, created_at, last_try)
            VALUES(?,?,?,?,0)
            ON CONFLICT(order_id) DO UPDATE SET
                payload=excluded.payload, reason=excluded.reason
        """, (order_id, json.dumps(payload, ensure_ascii=False), reason, time.time()))


def pending_orders():
    with db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM pending_orders ORDER BY created_at")]


def touch_pending_order(order_id):
    with db() as c:
        c.execute("UPDATE pending_orders SET last_try=? WHERE order_id=?", (time.time(), order_id))


def remove_pending_order(order_id):
    with db() as c:
        c.execute("DELETE FROM pending_orders WHERE order_id=?", (order_id,))


def pending_count():
    with db() as c:
        return c.execute("SELECT count(*) FROM pending_orders").fetchone()[0]
