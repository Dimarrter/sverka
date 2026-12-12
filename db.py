# -*- coding: utf-8 -*-
"""Хранилище данных (SQLite): аккаунты, аренды, пользователи."""
import sqlite3
import threading
import time
from contextlib import contextmanager

from config import DB_PATH

_lock = threading.Lock()


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with _lock, db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT DEFAULT '',
            session_token TEXT DEFAULT '',   -- cookie __Secure-next-auth.session-token (вариант "проще")
            note TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS users (
            tg_id INTEGER PRIMARY KEY,
            username TEXT DEFAULT '',
            funpay_user TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS rentals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tg_id INTEGER NOT NULL,
            account_id INTEGER NOT NULL,
            funpay_order_id TEXT DEFAULT '',
            started_at REAL NOT NULL,
            ends_at REAL NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            code TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS seen_orders (
            order_id TEXT PRIMARY KEY,
            seen_at REAL NOT NULL
        );
        """)


# ---------------- Accounts ----------------

def add_account(email, password="", session_token="", note=""):
    with _lock, db() as c:
        try:
            c.execute(
                "INSERT INTO accounts(email,password,session_token,note) VALUES(?,?,?,?)",
                (email, password, session_token, note),
            )
            return True
        except sqlite3.IntegrityError:
            return False


def remove_account(email):
    with _lock, db() as c:
        cur = c.execute("DELETE FROM accounts WHERE email=?", (email,))
        return cur.rowcount > 0


def list_accounts():
    with _lock, db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM accounts ORDER BY id")]


def free_account():
    """Возвращает аккаунт, который сейчас ни за кем не закреплён."""
    with _lock, db() as c:
        row = c.execute("""
            SELECT a.* FROM accounts a
            LEFT JOIN rentals r ON r.account_id=a.id AND r.active=1
            WHERE r.id IS NULL ORDER BY a.id LIMIT 1
        """).fetchone()
        return dict(row) if row else None


def account_by_id(acc_id):
    with _lock, db() as c:
        row = c.execute("SELECT * FROM accounts WHERE id=?", (acc_id,)).fetchone()
        return dict(row) if row else None


# ---------------- Users ----------------

def upsert_user(tg_id, username=""):
    with _lock, db() as c:
        c.execute("""
            INSERT INTO users(tg_id, username) VALUES(?, ?)
            ON CONFLICT(tg_id) DO UPDATE SET username=excluded.username
        """, (tg_id, username or ""))


# ---------------- Rentals ----------------

def create_rental(tg_id, account_id, minutes, funpay_order_id="", code=""):
    now = time.time()
    with _lock, db() as c:
        cur = c.execute("""
            INSERT INTO rentals(tg_id, account_id, funpay_order_id, started_at, ends_at, active, code)
            VALUES(?,?,?,?,?,1,?)
        """, (tg_id, account_id, funpay_order_id, now, now + minutes * 60, code))
        return cur.lastrowid


def active_rental(tg_id):
    with _lock, db() as c:
        row = c.execute("""
            SELECT * FROM rentals WHERE tg_id=? AND active=1 ORDER BY ends_at DESC LIMIT 1
        """, (tg_id,)).fetchone()
        return dict(row) if row else None


def extend_rental(rental_id, minutes):
    with _lock, db() as c:
        c.execute("UPDATE rentals SET ends_at=ends_at+? WHERE id=?", (minutes * 60, rental_id))


def deactivate_rental(rental_id):
    with _lock, db() as c:
        c.execute("UPDATE rentals SET active=0 WHERE id=?", (rental_id,))


def expired_rentals():
    with _lock, db() as c:
        rows = c.execute("SELECT * FROM rentals WHERE active=1 AND ends_at<=?", (time.time(),)).fetchall()
        return [dict(r) for r in rows]


def all_active_rentals():
    with _lock, db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM rentals WHERE active=1")]


# ---------------- Seen orders (FunPay) ----------------

def mark_order_seen(order_id):
    """True, если заказ новый (раньше не видели)."""
    with _lock, db() as c:
        try:
            c.execute("INSERT INTO seen_orders(order_id, seen_at) VALUES(?,?)", (order_id, time.time()))
            return True
        except sqlite3.IntegrityError:
            return False


def is_order_seen(order_id):
    with _lock, db() as c:
        return c.execute("SELECT 1 FROM seen_orders WHERE order_id=?", (order_id,)).fetchone() is not None
