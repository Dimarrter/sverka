"""Учёт продаж и ручного начала аренды. Хранятся только метки аккаунтов."""
import re
import time
from html import escape

from bs4 import BeautifulSoup
from aiogram.types import InlineKeyboardButton

import db


def init():
    with db.db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS stock(id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT UNIQUE);
        CREATE TABLE IF NOT EXISTS tariffs(hours INTEGER PRIMARY KEY, title TEXT UNIQUE);
        CREATE TABLE IF NOT EXISTS bookings(
            oid TEXT PRIMARY KEY, title TEXT, state TEXT, hours INTEGER,
            slot INTEGER, ends REAL, notified INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sale_alerts(id TEXT PRIMARY KEY, sent INTEGER);
        """)


def parse_sales(html):
    result = {}
    for row in BeautifulSoup(html, "html.parser").select("a.tc-item[href]"):
        match = re.fullmatch(r"(?:https://funpay\.com)?/orders/([A-Z0-9]+)/", row["href"])
        if not match:
            continue
        category = row.select_one(".order-desc .text-muted")
        title = row.select_one(".order-desc > div")
        state = row.select_one(".tc-status")
        result[match[1]] = None
        if category and title and state and re.search(r"\bchat\s*gpt\b", category.get_text(), re.I):
            result[match[1]] = (title.get_text(" ", strip=True), state.get_text(strip=True))
    if not result:
        raise ValueError("Нет данных продаж")
    return result


def duration(title, rules):
    if title.casefold() in rules:
        return rules[title.casefold()]
    values = re.findall(r"(?<![\d.,-])([1-5])\s*(?:ч(?:ас(?:а|ов)?)?|hours?|h)\b", title, re.I)
    return int(values[0]) if len(values) == 1 else None


def sync(sales):
    with db.db() as conn:
        rules = {r["title"]: r["hours"] for r in conn.execute("SELECT * FROM tariffs")}
        initial = not conn.execute("SELECT 1 FROM sale_alerts LIMIT 1").fetchone()
        for oid, data in reversed(sales.items()):
            added = conn.execute("INSERT OR IGNORE INTO sale_alerts VALUES (?,?)", (oid, int(initial)))
            if not data:
                continue
            title, state = data
            hours = duration(title, rules)
            if added.rowcount and not initial:
                conn.execute("INSERT INTO bookings(oid,title,state,hours) VALUES(?,?,?,?)",
                             (oid, title, state, hours))
            conn.execute("""UPDATE bookings SET state=?, hours=CASE WHEN ends IS NULL THEN ? ELSE hours END,
                            ends=CASE WHEN ?='Возврат' AND ends>? THEN ? ELSE ends END WHERE oid=?""",
                         (state, hours, state, time.time(), time.time(), oid))
        return [r[0] for r in conn.execute("SELECT id FROM sale_alerts WHERE sent=0 ORDER BY rowid")]


def button(label, page):
    return InlineKeyboardButton(text=label, callback_data="shop:" + page)


def save_input(mode, value):
    value = value.strip()
    with db.db() as conn:
        if mode == "add":
            if not re.fullmatch(r"[\w -]{1,28}", value):
                return "Введите короткую метку, например «Аккаунт 1».", "stock"
            changed = conn.execute("INSERT OR IGNORE INTO stock(label) VALUES(?)", (value,))
            return ("Метка добавлена." if changed.rowcount else "Такая метка уже есть."), "stock"
        if not 1 <= len(value) <= 300:
            return "Название должно содержать от 1 до 300 символов.", "rules"
        hours = int(mode[-1])
        conn.execute("DELETE FROM tariffs WHERE hours=? OR title=?", (hours, value.casefold()))
        if value != "-":
            conn.execute("INSERT INTO tariffs VALUES(?,?)", (hours, value.casefold()))
        return "Тариф сохранён.", "rules"


def panel(page):
    now = time.time()
    rows = []
    action, _, arg = page.partition(":")
    with db.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if action == "begin":
            slot = conn.execute("""SELECT * FROM stock WHERE id NOT IN
                (SELECT slot FROM bookings WHERE ends>? AND slot IS NOT NULL) ORDER BY id LIMIT 1""", (now,)).fetchone()
            if not slot:
                return "Нет свободных аккаунтов.", [[button("Аккаунты", "stock")]]
            updated = conn.execute("""UPDATE bookings SET slot=?, ends=?+hours*3600
                WHERE oid=? AND ends IS NULL AND hours BETWEEN 1 AND 5 AND state IN ('Оплачен','Закрыт')""",
                (slot["id"], now, arg))
            if not updated.rowcount:
                return "Заказ уже обработан или недоступен.", []
            page = "active"
        if action == "remove":
            conn.execute("DELETE FROM stock WHERE id=? AND NOT EXISTS (SELECT 1 FROM bookings WHERE slot=? AND ends>?)",
                         (arg, arg, now))
            page = "stock"
        if page == "stock":
            text = "<b>Аккаунты</b>\nНажмите свободную метку для удаления."
            rows.append([button("＋ Добавить аккаунт", "add")])
            for item in conn.execute("""SELECT s.*, b.oid FROM stock s LEFT JOIN bookings b
                                       ON s.id=b.slot AND b.ends>? LIMIT 40""", (now,)):
                if item["oid"]:
                    rows.append([button("🔴 " + item["label"], "active")])
                else:
                    rows.append([button("🟢 " + item["label"], f"confirm:{item['id']}")])
        elif action == "confirm":
            text = "Удалить свободную метку?"
            rows = [[button("Удалить", "remove:" + arg), button("Отмена", "stock")]]
        elif page == "add":
            text = "Введите метку аккаунта, например «Основной 1». Пароли и ключи не присылайте."
        elif page == "rules":
            text = "<b>Тарифы ChatGPT</b>\nБот ищет длительность в названии. Для исключения выберите срок и укажите точное название."
            rules = dict(conn.execute("SELECT hours,title FROM tariffs"))
            for h in range(1, 6):
                rows.append([button(f"{h} ч · " + rules.get(h, "по длительности")[:36], f"rule:{h}")])
        elif action == "rule":
            text = f"Пришлите название товара для {arg} ч, как в продажах FunPay. Для сброса отправьте дефис."
        elif page == "pending":
            text = "<b>Заказы ChatGPT</b>\nВыберите заказ для проверки."
            for order in conn.execute("""SELECT * FROM bookings WHERE ends IS NULL
                    AND state IN ('Оплачен','Закрыт') ORDER BY rowid DESC LIMIT 25"""):
                rows.append([button(f"#{order['oid']} · {order['hours'] or '?'} ч", "order:" + order["oid"])])
            if not rows:
                text += "\nНовых заказов нет."
            rows.append([button("Обновить", "pending")])
        elif action == "order":
            order = conn.execute("SELECT * FROM bookings WHERE oid=?", (arg,)).fetchone()
            if not order:
                return "Заказ не найден.", []
            text = f"<b>#{arg}</b>\n{escape(order['title'][:300])}\n{escape(order['state'])}"
            rows = [[InlineKeyboardButton(text="Проверить на FunPay ↗", url=f"https://funpay.com/orders/{arg}/")]]
            if order["hours"] and not order["ends"] and order["state"] in ("Оплачен", "Закрыт"):
                rows.append([button(f"Запустить таймер · {order['hours']} ч", "begin:" + arg)])
            else:
                rows.append([button("Тарифы", "rules")])
        elif page == "active":
            text = "<b>Активные аренды</b>"
            for r in conn.execute("""SELECT b.*,s.label FROM bookings b JOIN stock s ON s.id=b.slot
                                     WHERE ends>? ORDER BY ends LIMIT 40""", (now,)):
                text += f"\n#{r['oid']} · {escape(r['label'])} · {int((r['ends']-now+59)//60)} мин"
            if "\n" not in text:
                text += "\nАктивных таймеров нет."
            rows = [[button("Обновить", "active")]]
        elif page == "stats":
            total = conn.execute("SELECT count(*) FROM sale_alerts").fetchone()[0]
            text = f"<b>Статистика</b>\nПродаж в базе с учётом истории — {total}\n\nНовые заказы ChatGPT"
            for state, count in conn.execute("SELECT state,count(*) FROM bookings GROUP BY state"):
                text += f"\n{escape(state)} — {count}"
            for hours, count in conn.execute("SELECT hours,count(*) FROM bookings WHERE ends IS NOT NULL GROUP BY hours"):
                text += f"\nТаймеры на {hours} ч — {count}"
        else:
            return "Раздел недоступен.", []
    return text, rows
