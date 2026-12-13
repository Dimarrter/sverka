# -*- coding: utf-8 -*-
"""
Ядро аренды: автовыдача, одноразовый код, продление, завершение с отзывом сессий.
Вызывается из FunPay-потока (новые заказы/сообщения) и из asyncio-таймера (tick).
"""
import asyncio
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from html import escape

import db
import mailer
import openai_auth as oa
import totp
from config import (
    AUTO_DELIVERY, DEFAULT_RENT_MINUTES, EXTEND_SAME_BUYER, FUNPAY_TITLE_MAP,
    FUNPAY_TITLE_SECONDS, LOGIN_REVOKE_AT_END, MAX_RENT_HOURS, PENDING_RETRY_SECONDS,
    RENT_KEYWORDS, SECURITY_CHECK_MINUTES, TZ_OFFSET_HOURS, WARN_BEFORE_MINUTES,
)

log = logging.getLogger("engine")

HOURS_RE = re.compile(r"(?<![\d.,-])(\d{1,2})\s*(?:ч(?:ас(?:а|ов)?)?|hours?|h)\b", re.I)
CODE_WORDS = {"код", "!код", "/код", "code", "!code", "/code"}
TIME_WORDS = {"время", "!время", "/время", "сколько осталось", "осталось", "!осталось"}
HELP_WORDS = {"помощь", "!помощь", "/помощь", "help", "!help", "инструкция", "как войти"}


def _tz():
    return timezone(timedelta(hours=TZ_OFFSET_HOURS))


def tz_label():
    return "МСК" if TZ_OFFSET_HOURS == 3 else f"UTC+{TZ_OFFSET_HOURS}"


def fmt_ends(ts: float) -> str:
    return datetime.fromtimestamp(ts, _tz()).strftime("%d.%m %H:%M") + " " + tz_label()


from time_display import fmt_left


def parse_hours(description: str, amount: int = 1) -> float | None:
    """Длительность из названия лота: точное совпадение -> регулярка -> None."""
    title = description.strip().lower()
    hours = FUNPAY_TITLE_MAP.get(title)
    if hours is None:
        values = HOURS_RE.findall(description)
        if len(values) != 1:
            return None
        hours = int(values[0])
    hours = hours * max(1, amount or 1)
    if hours <= 0:
        return None
    return min(float(hours), float(MAX_RENT_HOURS))


def seconds_override(description: str, amount: int = 1) -> float | None:
    """Секундная длительность из карты FUNPAY_TITLE_SECONDS (тестовый/короткий лот).

    Срабатывает на точное совпадение названия (в нижнем регистре) или на ровно ОДИН
    подстроковый ключ — чтобы не перехватывать обычные лоты. Возвращает секунды."""
    if not FUNPAY_TITLE_SECONDS:
        return None
    title = (description or "").strip().lower()
    secs = FUNPAY_TITLE_SECONDS.get(title)
    if secs is None:
        hits = {v for k, v in FUNPAY_TITLE_SECONDS.items() if k and k in title}
        secs = hits.pop() if len(hits) == 1 else None
    if secs is None or secs <= 0:
        return None
    return float(secs) * max(1, amount or 1)


def is_rental_lot(description: str, subcategory: str = "") -> bool:
    text = (description + " " + subcategory).lower()
    return any(k in text for k in RENT_KEYWORDS)


def parse_token_args(args: str) -> tuple[str, str] | None:
    """
    Аргументы /token: «email значение». Значение берётся целиком до конца строки:
    разрезанная cookie (__Secure-next-auth.session-token.0=...; .1=...) содержит
    пробелы и не должна резаться обычным split(). Лишние пробелы и переносы строк
    внутри значения схлопываются в один пробел — в cookie их быть не может.
    """
    parts = (args or "").split(None, 1)
    if len(parts) != 2:
        return None
    email_addr = parts[0].strip()
    token = " ".join(parts[1].split())
    if not email_addr or not token:
        return None
    return email_addr, token


# ---------------- Разбор строки аккаунта ----------------

_IMAP_HOST_RE = re.compile(
    r"^(?=.{4,253}$)[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)+$", re.I)


def _looks_like_session_token(value: str) -> bool:
    """Cookie/JWT-токен ChatGPT: префикс NextAuth, «eyJ…» (JWE) или просто очень длинная строка."""
    v = (value or "").strip()
    if not v:
        return False
    return (v.startswith("__Secure-next-auth.session-token") or v.startswith("eyJ")
            or len(v) >= 100)


def _looks_like_imap_host(value: str) -> bool:
    v = (value or "").strip()
    return bool(_IMAP_HOST_RE.match(v)) and "@" not in v


def parse_account_line(line: str) -> dict | None:
    """
    Разбирает одну строку списка аккаунтов (разделитель «|»).

    Поддерживаемые форматы:
      email|пароль_от_chatgpt|секрет_2fa.cn                       ← код входа считает сам бот (TOTP)
      email|пароль_от_chatgpt|пароль_приложения_почты[|imap_host][|session_token]   ← код из письма
      любые поля в любом порядке, если помечены префиксами:
        2fa: / totp: / mfa: — секрет 2FA,  mail: — пароль приложения почты,
        token: — session-token,  imap: — хост IMAP,  note: — пометка,  cookie / password — режим.

    Третье поле распознаётся автоматически: заглавный base32-ключ длиной >= 16
    (или строчный, но с цифрами 2-7) — это секрет 2FA; всё остальное — пароль почты,
    как в старом формате. Сомневаетесь — пишите префикс: «2fa:КЛЮЧ» или «mail:ПАРОЛЬ».

    Возвращает dict с полями db.add_account или None, если строка не похожа на аккаунт.
    """
    parts = [p.strip() for p in (line or "").split("|")]
    if len(parts) < 2 or "@" not in parts[0]:
        return None
    acc = {"email": parts[0], "password": parts[1], "mail_password": "", "imap_host": "",
           "session_token": "", "mode": "password", "note": "", "totp_secret": ""}
    slot = 0  # позиция для полей без явного префикса: 0 — почта, 1 — imap, 2 — токен, 3+ — пометка
    for value in parts[2:]:
        if not value:
            slot += 1  # пустое поле — намеренный пропуск позиции (…|mail||token)
            continue
        kind, body = totp.split_field_prefix(value)
        low = value.lower()
        # --- явные префиксы ---
        if kind == "totp":
            secret = totp.normalize_secret(body)
            if secret and totp.is_valid_secret(secret):
                acc["totp_secret"] = secret
            else:
                acc["note"] = (acc["note"] + "; " if acc["note"] else "") + "2FA-ключ не распознан"
            continue
        if kind == "mail":
            acc["mail_password"] = body
            continue
        if low.startswith(("token:", "cookie:")):
            acc["session_token"] = " ".join(value.split(":", 1)[1].split())
            continue
        if low.startswith("imap:") and _looks_like_imap_host(value.split(":", 1)[1]):
            acc["imap_host"] = value.split(":", 1)[1].strip().lower()
            continue
        if low.startswith("note:"):
            acc["note"] = value.split(":", 1)[1].strip()
            continue
        if low in ("cookie", "password"):
            acc["mode"] = low
            continue
        # --- распознавание по содержимому ---
        if _looks_like_session_token(value):
            acc["session_token"] = " ".join(value.split())
            continue
        if totp.looks_like_totp(value):
            acc["totp_secret"] = totp.normalize_secret(value)
            continue
        if _looks_like_imap_host(value):
            acc["imap_host"] = value.lower()
            continue
        # --- позиционный фолбэк (старый формат: почта → imap-хост → session-token) ---
        if slot == 1 and "." not in value:
            slot = 2  # imap-хост всегда с точкой; короткое значение скорее токен
        if slot == 0 and not acc["mail_password"]:
            acc["mail_password"] = value
        elif slot == 1 and not acc["imap_host"]:
            acc["imap_host"] = value.lower()
        elif slot == 2 and not acc["session_token"]:
            acc["session_token"] = " ".join(value.split())
        elif not acc["mail_password"]:
            acc["mail_password"] = value
        elif not acc["imap_host"]:
            acc["imap_host"] = value.lower()
        elif not acc["session_token"]:
            acc["session_token"] = " ".join(value.split())
        elif not acc["note"]:
            acc["note"] = value
        slot += 1
    return acc


def account_summary(acc: dict) -> str:
    """Человеческое описание распознанных полей — админ сразу видит, что понял бот."""
    bits = []
    if acc.get("totp_secret"):
        bits.append("2FA-ключ ✓")
    if acc.get("mail_password"):
        bits.append("почта ✓")
    if acc.get("imap_host"):
        bits.append("imap " + acc["imap_host"])
    if acc.get("session_token"):
        bits.append("token ✓")
    if acc.get("mode") and acc["mode"] != "password":
        bits.append("режим " + acc["mode"])
    if not acc.get("totp_secret") and not acc.get("mail_password") and acc.get("mode") != "cookie":
        bits.append("⚠️ код входа выдать не смогу (нет ни 2FA-ключа, ни пароля почты)")
    if acc.get("note"):
        bits.append("⚠️ " + acc["note"])
    return acc["email"] + (" · " + " · ".join(bits) if bits else "")


def save_parsed_account(acc: dict) -> bool:
    """Кладет разобранный аккаунт в базу. True — добавлен новый, False — обновлён существующий."""
    return db.add_account(acc["email"], acc["password"], acc["mail_password"], acc["imap_host"],
                          acc["session_token"], acc["mode"], acc["note"], acc["totp_secret"])


class RentalEngine:
    """
    notify_admin(text_html) — уведомление админу в Telegram (потокобезопасная обёртка).
    send_funpay(chat_id, text) — отправка сообщения в чат FunPay (блокирующая, с ретраями).
    resolve_chat(buyer_username) -> int — поиск чата FunPay по нику покупателя (0 = не найден).
    """

    def __init__(self, notify_admin, send_funpay, resolve_chat=None):
        self.notify_admin = notify_admin
        self.send_funpay = send_funpay
        self.resolve_chat = resolve_chat
        self._last_security_check = 0.0
        self._security_alerts = {}  # (rental_id, subject) -> True

    # ---------------- Выдача ----------------

    def on_new_order(self, order: dict, force: bool = False, retry_reason: str = "") -> str:
        """
        order: {id, description, price, buyer_id, buyer_name, amount, subcategory, chat_id, status}
        retry_reason — причина, по которой заказ лежит в очереди (чтобы не спамить
        покупателя и админа повторными тревогами при каждом тике).
        Возвращает краткий статус для лога.
        """
        oid = order["id"]
        if not force and not AUTO_DELIVERY:
            return "автовыдача выключена"
        if db.rental_by_order(oid):
            db.remove_pending_order(oid)
            return "заказ уже обработан"
        if "REFUND" in str(order.get("status") or "").upper():
            db.remove_pending_order(oid)
            return "заказ возвращён — выдача не требуется"
        if not force and not db.mark_order_seen(oid):
            return "заказ уже обработан"
        secs = seconds_override(order.get("description", ""), order.get("amount", 1))
        if secs is None and not is_rental_lot(order.get("description", ""), order.get("subcategory", "")):
            db.remove_pending_order(oid)
            return "не арендный лот"
        if secs is not None:
            hours = min(secs, MAX_RENT_HOURS * 3600.0) / 3600.0
        else:
            hours = parse_hours(order.get("description", ""), order.get("amount", 1))
        if hours is None:
            hours = DEFAULT_RENT_MINUTES / 60 if force else None
        if hours is None:
            self.notify_admin(f"⚠️ Заказ <a href='https://funpay.com/orders/{oid}/'>#{oid}</a>: "
                              f"не распознал длительность в «{escape(order.get('description', '')[:120])}». "
                              f"Выдайте вручную: /deliver {oid} или задайте FUNPAY_TITLE_MAP.")
            return "длительность не распознана"
        chat_id = order.get("chat_id") or 0
        buyer_id = order.get("buyer_id") or 0
        buyer_name = order.get("buyer_name") or ""

        # Продление: тот же покупатель докупает часы к своему активному аккаунту.
        if EXTEND_SAME_BUYER:
            active = db.active_rental_by_buyer(buyer_id, buyer_name)
            if active:
                updated = db.extend_rental(active["id"], hours)
                if chat_id:
                    self.send_funpay(chat_id, oa.extended_text(oid, hours, fmt_ends(updated["ends_at"])))
                db.remove_pending_order(oid)
                self.notify_admin(f"🔁 Продление: #{oid} · {escape(buyer_name)} · +{oa.hours_label(hours)} "
                                  f"(до {fmt_ends(updated['ends_at'])}).")
                return "продлено"

        # Без чата покупателя данные выдать некуда — сохраняем заказ и попробуем позже.
        if not chat_id and self.resolve_chat:
            chat_id = self.resolve_chat(buyer_name) or 0
            order["chat_id"] = chat_id
        if not chat_id:
            db.add_pending_order(oid, order, "no_chat")
            if retry_reason != "no_chat":
                self.notify_admin(f"⚠️ Заказ <a href='https://funpay.com/orders/{oid}/'>#{oid}</a> "
                                  f"({escape(buyer_name)}): не нашёл чат с покупателем — данные не отправлены. "
                                  f"Напишите покупателю первым или выполните /deliver {oid}.")
            return "не найден чат с покупателем"

        account = db.free_account()
        if not account:
            db.add_pending_order(oid, order, "no_accounts")
            if retry_reason != "no_accounts":
                self.send_funpay(chat_id, oa.no_accounts_text(oid))
                self.notify_admin(f"❗ Нет свободных аккаунтов! Заказ "
                                  f"<a href='https://funpay.com/orders/{oid}/'>#{oid}</a> "
                                  f"({oa.hours_label(hours)}, {escape(buyer_name)}) в очереди — выдастся автоматически, "
                                  f"как только появится свободный аккаунт (/import или /addacc).")
            return "нет свободных аккаунтов"

        db.create_rental(account["id"], buyer_id, buyer_name, oid, chat_id, hours,
                         duration_seconds=secs)
        db.remove_pending_order(oid)
        rental = db.rental_by_order(oid)
        if not self._deliver(rental, account):
            self.notify_admin(f"⚠️ Заказ <a href='https://funpay.com/orders/{oid}/'>#{oid}</a> "
                              f"доставка не подтверждена. Проверьте чат FunPay. "
                              f"Только если сообщения нет, используйте /resend {oid}.")
        code_mode = self._code_mode(account)
        code_note = {
            "totp": " Код 2FA выдам покупателю один раз по слову «код».",
            "email": " Код из письма выдам покупателю один раз по слову «код».",
            "cookie": " Вход по cookie — код покупателю не нужен.",
            "none": " ⚠️ Код входа выдать не смогу: нет ни 2FA-ключа, ни пароля приложения почты.",
        }[code_mode]
        warn = ""
        if not account.get("session_token"):
            if LOGIN_REVOKE_AT_END and account.get("password"):
                warn = (" ⚠️ Session-token нет — в конце аренды войду в аккаунт по логину/паролю "
                        "и закрою все сессии сам. Надёжнее всё равно: /token " +
                        escape(account["email"]) + " <token>.")
            else:
                warn = (" ⚠️ Session-token нет и вход по паролю недоступен — по окончании аренды "
                        "аккаунт уйдёт в карантин до ручного закрытия доступа. Добавьте: /token " +
                        escape(account["email"]) + " <token>.")
        self.notify_admin(f"🟢 Выдача: #{oid} · {escape(buyer_name)} · {oa.hours_label(hours)} · "
                          f"{escape(account['email'])} · до {fmt_ends(rental['ends_at'])}."
                          f"{code_note}{warn}")
        return f"выдан аккаунт {account['email']}"

    def retry_pending(self, force_now: bool = False) -> list[str]:
        """Повторяет выдачу заказов из очереди. Вызывается из tick() и после добавления аккаунтов."""
        delivered = []
        now = time.time()
        for p in db.pending_orders():
            if not force_now and now - (p.get("last_try") or 0) < PENDING_RETRY_SECONDS:
                continue
            db.touch_pending_order(p["order_id"])
            try:
                order = json.loads(p["payload"])
            except Exception:
                db.remove_pending_order(p["order_id"])
                continue
            if not order.get("chat_id") and self.resolve_chat:
                order["chat_id"] = self.resolve_chat(order.get("buyer_name", "")) or 0
            result = self.on_new_order(order, force=True, retry_reason=p.get("reason", ""))
            log.info("Повтор выдачи #%s: %s", p["order_id"], result)
            if result.startswith("выдан"):
                delivered.append(p["order_id"])
            elif result in ("не арендный лот", "заказ возвращён — выдача не требуется",
                            "заказ уже обработан", "продлено"):
                db.remove_pending_order(p["order_id"])
        return delivered

    @staticmethod
    def _code_mode(account: dict) -> str:
        """Как бот выдаёт одноразовый код входа: 'totp' | 'email' | 'none' | 'cookie'."""
        if account.get("mode") == "cookie":
            return "cookie"
        if (account.get("totp_secret") or "").strip():
            return "totp"
        if (account.get("mail_password") or "").strip():
            return "email"
        return "none"

    def _deliver(self, rental: dict, account: dict) -> bool:
        """Отправляет данные аккаунта в чат FunPay. True — сообщение ушло."""
        ends = fmt_ends(rental["ends_at"])
        if account.get("mode") == "cookie" and account.get("session_token"):
            text = oa.delivery_text_cookie(rental["funpay_order_id"], account["email"],
                                           account["session_token"], rental["hours"], ends)
        else:
            text = oa.delivery_text_password(rental["funpay_order_id"], account["email"],
                                             account["password"], rental["hours"], ends,
                                             code_mode=self._code_mode(account))
        return bool(self.send_funpay(rental["chat_id"], text))

    def admin_resend(self, order_id: str) -> str:
        """Повторно отправить данные аккаунта в чат FunPay (если первое сообщение не дошло)."""
        rental = db.rental_by_order(order_id)
        if not rental or not rental["active"]:
            return "Активная аренда по заказу не найдена."
        if not rental["chat_id"]:
            return "У аренды нет чата FunPay — отправлять некуда. Напишите покупателю первым."
        account = db.account_by_id(rental["account_id"])
        if not account:
            return "Аккаунт этой аренды не найден в базе."
        if self._deliver(rental, account):
            return f"✅ Данные по #{order_id} повторно отправлены в чат FunPay."
        return f"Не удалось отправить данные по #{order_id} — FunPay не принимает сообщения."

    # ---------------- Команды покупателя в чате FunPay ----------------

    def on_message(self, chat_id: int, author_id: int, author_name: str, text: str):
        rental = db.active_rental_by_chat(chat_id)
        if not rental:
            return
        if author_id and rental["buyer_id"] and author_id != rental["buyer_id"]:
            return
        if not author_id and author_name and rental["buyer_name"] \
                and author_name.lower() != rental["buyer_name"].lower():
            return
        cmd = text.strip().lower()
        oid = rental["funpay_order_id"]
        if cmd in CODE_WORDS or ("код" in cmd and len(cmd) <= 40):
            self._send_code(rental)
        elif cmd in TIME_WORDS or "сколько осталось" in cmd:
            left = rental["ends_at"] - time.time()
            self.send_funpay(chat_id, oa.time_text(oid, fmt_left(left), fmt_ends(rental["ends_at"])))
        elif cmd in HELP_WORDS:
            self.send_funpay(chat_id, oa.help_text(oid, fmt_ends(rental["ends_at"])))

    def _send_code(self, rental: dict, admin_override: bool = False) -> bool:
        """True — код входа реально отправлен покупателю."""
        oid = rental["funpay_order_id"]
        chat_id = rental["chat_id"]
        account = db.account_by_id(rental["account_id"])
        if not account:
            self.notify_admin(f"⚠️ Покупатель просит код по #{oid}, но аккаунт аренды "
                              f"(id={rental['account_id']}) не найден в базе.")
            return False
        if rental["code_sent"] and not admin_override:
            self.send_funpay(chat_id, oa.code_already_sent_text(oid))
            return False
        if account.get("mode") == "cookie":
            self.send_funpay(chat_id, "Для этого аккаунта вход по cookie — код не нужен. "
                                      "Следуйте инструкции из сообщения о выдаче.")
            return False
        # --- аккаунт с 2FA: код считается ботом по секретному ключу (как на 2fa.cn) ---
        secret = (account.get("totp_secret") or "").strip()
        if secret:
            code, left = totp.fresh_code(secret)
            if not code:
                self.send_funpay(chat_id, "Автоматическая выдача кода для этого аккаунта не настроена. "
                                          "Продавец уведомлён и поможет вручную.")
                self.notify_admin(f"⚠️ Покупатель просит код по #{oid}, но 2FA-ключ аккаунта "
                                  f"{escape(account['email'])} не распознан. Обновите ключ: "
                                  f"/totp {escape(account['email'])} &lt;ключ с 2fa.cn&gt;")
                return False
            # флаг «код выдан» ставим только после успешной отправки: если FunPay не принял
            # сообщение, покупатель сможет запросить код ещё раз (код всё равно одноразовый).
            if not self.send_funpay(chat_id, oa.code_text_totp(oid, code, left)):
                self.notify_admin(f"⚠️ Код 2FA по #{oid} посчитан, но отправить его в чат FunPay "
                                  f"не удалось. Повторите сразу: /code {oid} (код живёт ~30 секунд).")
                return False
            db.mark_code_sent(rental["id"], "totp")
            self.notify_admin(f"🔐 Код 2FA выдан по #{oid} ({escape(rental['buyer_name'])}), "
                              f"аккаунт {escape(account['email'])} · {totp.describe(secret)}. "
                              f"Повторно не выдаётся.")
            return True
        if not account.get("mail_password"):
            self.send_funpay(chat_id, "Автоматическая выдача кода для этого аккаунта не настроена. "
                                      "Продавец уведомлён и поможет вручную.")
            self.notify_admin(f"⚠️ Покупатель просит код по #{oid}, но у {escape(account['email'])} "
                              f"не задан ни 2FA-ключ, ни пароль приложения почты — код взять негде. "
                              f"Добавьте: /totp {escape(account['email'])} &lt;ключ&gt; или "
                              f"/addacc {escape(account['email'])}|пароль|2fa:КЛЮЧ.")
            return False
        # mailer сам отнимает IMAP_LOOKBACK_MINUTES от since_ts — второй раз вычитать не нужно,
        # иначе в чат может уйти код от прошлой аренды этого же аккаунта.
        info = mailer.fetch_openai_mail(
            account["email"], account["mail_password"], account.get("imap_host", ""),
            since_ts=rental["started_at"],
        )
        if info["error"]:
            self.send_funpay(chat_id, "Не удалось получить код автоматически. Продавец уведомлён.")
            self.notify_admin(f"⚠️ Ошибка почты {escape(account['email'])} по #{oid}: "
                              f"{escape(info['error'])}")
            return False
        if info["kind"] == "reset":
            # Покупатель (или кто-то) запросил сброс пароля — кода входа нет, сигнализируем админу.
            self.notify_admin(f"🚨 По аккаунту {escape(account['email'])} (заказ #{oid}, "
                              f"{escape(rental['buyer_name'])}) пришло письмо о СБРОСЕ ПАРОЛЯ. "
                              f"Похоже, покупатель пытается сменить пароль. Ссылка из письма никому не передана.")
            self.send_funpay(chat_id, "Код входа не найден. Смена данных аккаунта запрещена правилами аренды.")
            return False
        if info["kind"] == "login" and info["code"]:
            # флаг «код выдан» ставим только после успешной отправки:
            # если FunPay не принял сообщение, покупатель сможет запросить код ещё раз.
            if not self.send_funpay(chat_id, oa.code_text(oid, info["code"])):
                self.notify_admin(f"⚠️ Код входа по #{oid} получен из почты {escape(account['email'])}, "
                                  f"но отправить его в чат FunPay не удалось. Повторите: /code {oid}.")
                return False
            db.mark_code_sent(rental["id"], "email")
            self.notify_admin(f"🔐 Код входа выдан по #{oid} ({escape(rental['buyer_name'])}), "
                              f"аккаунт {escape(account['email'])}. Повторно не выдаётся.")
            return True
        self.send_funpay(chat_id, oa.code_unavailable_text())
        return False

    def admin_send_code(self, order_id: str) -> str:
        rental = db.rental_by_order(order_id)
        if not rental or not rental["active"]:
            return "Активная аренда по заказу не найдена."
        if self._send_code(rental, admin_override=True):
            return "Код отправлен в чат FunPay (админский режим). Покупателю он уходит один раз."
        return ("Код НЕ отправлен: битый 2FA-ключ, нет письма с кодом, почта недоступна, "
                "аккаунт в режиме cookie или FunPay не принял сообщение. "
                "Подробности — в логе/уведомлениях.")

    def admin_totp(self, email_addr: str, code: str = "") -> str:
        """
        /totp email — показать текущий код 2FA аккаунта (для ручной помощи покупателю);
        /totp email код — проверить, что сохранённый ключ рабочий.
        """
        account = db.account_by_email(email_addr)
        if not account:
            return "Аккаунт не найден: " + email_addr
        secret = (account.get("totp_secret") or "").strip()
        if code:
            if not secret:
                return (f"У {email_addr} нет 2FA-ключа — проверять нечего. "
                        f"Добавьте: /totp {email_addr} <ключ>")
            if totp.verify(secret, code):
                return f"✅ Ключ {email_addr} рабочий: код {code} подошёл."
            current, left = totp.fresh_code(secret, min_remaining=0, max_wait=0)
            return (f"❌ Код {code} не подошёл к ключу {email_addr}. Сейчас по этому ключу: "
                    f"{current} (ещё ~{left} с). Если и он не принимается — ключ сохранён неверно "
                    f"или 2FA на аккаунте перенастроена.")
        if not secret:
            return (f"У {email_addr} нет 2FA-ключа.\nДобавьте: /totp {email_addr} <ключ с 2fa.cn>\n"
                    f"или строкой: /addacc {email_addr}|пароль_от_chatgpt|2fa:КЛЮЧ")
        current, left = totp.fresh_code(secret, min_remaining=0, max_wait=0)
        return (f"🔐 {email_addr}\n2FA-ключ: {totp.describe(secret)}\n"
                f"Текущий код: {current} (действует ещё ~{left} с)\n"
                f"Покупателю код выдаётся один раз — по его слову «код» в чате FunPay.\n"
                f"Проверить ключ: /totp {email_addr} <код со страницы входа>")

    # ---------------- Завершение / отзыв ----------------

    @staticmethod
    def _mk_email_code_cb(account: dict | None):
        """Async-колбэк «достать свежий код из письма OpenAI» — для шага email-2FA
        при фолбэк-входе. None, если доступ к почте аккаунта не настроен."""
        if not account or not (account.get("mail_password") or "").strip():
            return None

        async def _get_code() -> str:
            info = await asyncio.to_thread(
                mailer.fetch_openai_mail, account["email"], account["mail_password"],
                account.get("imap_host", ""), since_ts=time.time() - 600)
            if info.get("kind") == "login" and info.get("code"):
                return info["code"]
            return ""
        return _get_code

    def _revoke_access(self, account: dict | None) -> tuple[bool, bool, str, str]:
        """Порядок подтверждений прекращения доступа. Возвращает (kicked, kick_ok, detail, via).

        Главное правило: отсутствие или недействительность СЕССИИ ВЛАДЕЛЬЦА — не
        доказательство, что завершена сессия ПОКУПАТЕЛЯ (покупатель может «выйти со
        всех устройств», сохранив свою авторизацию). Поэтому:
        1) отзыв сохранённым session-token;
        2) если не подтвердился — фолбэк: полноценный вход по логину/паролю
           (2FA — TOTP-ключ или код из письма), свежий токен, «выйти со всех устройств»;
        3) оба способа не дали подтверждения → kick_ok=False → карантин в _end_rental."""
        kicked = kick_ok = False
        detail, via = "", ""
        if account and account.get("session_token"):
            kicked = True
            kick_ok, detail = asyncio.run(oa.revoke_all_sessions(account["session_token"]))
            via = "session-token"
            if kick_ok:
                # токен отозван вместе со всеми сессиями — хранить его больше нельзя
                db.update_account(account["email"], session_token="")
        elif account:
            detail = "session-token не задан"
        else:
            detail = "аккаунт аренды не найден в базе"
        if account and not kick_ok and LOGIN_REVOKE_AT_END:
            if account.get("password"):
                login_ok, login_detail = asyncio.run(oa.login_and_revoke_all(
                    account["email"], account["password"],
                    (account.get("totp_secret") or "").strip(),
                    self._mk_email_code_cb(account)))
                detail = (detail + " | " if detail else "") + "вход под конец аренды: " + login_detail
                if login_ok:
                    kicked, kick_ok, via = True, True, "login+revoke"
                    # свежий токен «сгорел» вместе со всеми сессиями — в базе ему не место
                    db.update_account(account["email"], session_token="")
            else:
                detail += " | вход по паролю невозможен (пароль не сохранён — режим cookie?)"
        return kicked, kick_ok, detail, via

    def _end_rental(self, rental: dict, reason: str):
        account = db.account_by_id(rental["account_id"])
        oid = rental["funpay_order_id"]
        kicked, kick_ok, detail, via = self._revoke_access(account)
        db.finish_rental(rental["id"], kicked, kick_ok, reason)
        # --- Карантин: подтверждённый отзыв → аккаунт снова в выдаче; нет → блок ---
        if account:
            if kick_ok:
                if account.get("quarantined"):
                    db.set_quarantine(account["email"], False)
            else:
                db.set_quarantine(account["email"], True,
                                  "%s #%s: отзыв сессий не подтверждён — %s"
                                  % (reason, oid, detail[:180]))

        buyer_notified = True
        if rental["chat_id"]:
            if reason == "refund":
                text = oa.refund_text(oid)
            elif kick_ok:
                text = oa.expired_text(oid)
            else:
                text = oa.expired_manual_text(oid)
            buyer_notified = bool(self.send_funpay(rental["chat_id"], text))

        email_addr = account["email"] if account else "?"
        if reason == "refund":
            head = f"↩️ Возврат по #{oid}"
        else:
            head = f"⌛ Аренда #{oid} завершена"
        msg = (f"{head} · {escape(rental['buyer_name'])} · {escape(email_addr)}.\n"
               f"Отзыв сессий: {'✅ успешно' if kick_ok else '⚠️ НЕ выполнен'}"
               + (f" (через {via})" if via else "") + f" — {escape(detail)}.")
        if rental["chat_id"] and not buyer_notified:
            msg += ("\n⚠️ Сообщение покупателю в чат FunPay НЕ ушло — напишите ему вручную, "
                    "что аренда окончена.")
        elif not rental["chat_id"]:
            msg += "\n⚠️ Чат FunPay не сохранён — покупатель не уведомлён об окончании аренды."
        if kick_ok:
            msg += (f"\nВсе сессии аккаунта закрыты, старый session-token недействителен. "
                    f"Войдите в {escape(email_addr)} заново и обновите токен: "
                    f"/token {escape(email_addr)} &lt;новый token&gt;.\n"
                    f"Если старый пароль не подошёл — его мог сменить покупатель. "
                    f"Восстановите доступ через почту и выполните: "
                    f"/rotate {escape(email_addr)} &lt;новый пароль&gt;.")
        else:
            if "[access]" in (detail or "") and not oa.OPENAI_PROXY:
                msg += ("\n🌐 Причина — отказ доступа до проверки пароля: IP сервера закрыт для "
                        "OpenAI (для серверов в РФ это типичная ситуация). Задайте OPENAI_PROXY "
                        "в .env (http:// или socks5:// из разрешённого региона), перезапустите "
                        "бота и проверьте путь командой /proxy.")
            msg += ("\nЗакройте доступ вручную: chatgpt.com → Settings → Security → "
                    "Active sessions → Log out all (или смените пароль аккаунта). "
                    "Если смена пароля уже была — восстановите доступ через почту и выполните "
                    "/rotate &lt;email&gt; &lt;новый пароль&gt;."
                    "\n🚫 АККАУНТ В КАРАНТИНЕ: повторная выдача заблокирована, пока прекращение доступа "
                    "не подтверждено. /revoke " + escape(email_addr) +
                    " — бот сам войдёт по логину/паролю и отзовёт все сессии; /release " + escape(email_addr) +
                    " — снять карантин вручную (только если доступ закрыли сами).")
        code_state = "не выдавался"
        if rental.get("code_sent"):
            code_state = {
                "totp": "выдан покупателю один раз (2FA-код)",
                "email": "выдан покупателю один раз (код из письма)",
            }.get(rental.get("code_source") or "", "выдан покупателю один раз")
        msg += f"\nКод входа: {code_state}."
        if account and (account.get("totp_secret") or "").strip():
            msg += ("\n🔐 Аккаунт защищён 2FA: повторно код не выдаётся, поэтому войти заново "
                    "покупатель не сможет — секрет ключа хранится только у бота.")
        self.notify_admin(msg)
        log.info("rental %s ended (%s), kick_ok=%s: %s", oid, reason, kick_ok, detail)

    def on_refund(self, order_id: str):
        rental = db.rental_by_order(order_id)
        if rental and rental["active"]:
            self._end_rental(rental, "refund")

    def admin_release(self, email_addr: str) -> str:
        """Снять карантин вручную (админ сам закрыл доступ покупателю)."""
        account = db.account_by_email(email_addr)
        if not account:
            return "Аккаунт не найден: " + email_addr
        if not account.get("quarantined"):
            return "Аккаунт и не был в карантине: " + email_addr
        db.set_quarantine(email_addr, False)
        return ("🔓 Карантин снят: " + email_addr + ". Убедитесь, что доступ покупателя реально "
                "закрыт (logout all / смена пароля), и обновите токен: /token " + email_addr +
                " <новый token>.\nЕсли меняли пароль — сначала /rotate " + email_addr +
                " <новый пароль>.")

    def admin_revoke(self, email_addr: str) -> str:
        """Ручной запуск фолбэка: бот входит в аккаунт по логину/паролю и закрывает
        ВСЕ сессии; при подтверждении снимает карантин."""
        account = db.account_by_email(email_addr)
        if not account:
            return "Аккаунт не найден: " + email_addr
        if any(r["account_id"] == account["id"] for r in db.all_active_rentals()):
            return ("На аккаунте активная аренда — сначала завершите её (/end …), "
                    "иначе вход с отзывом выбросит и текущего покупателя.")
        if not account.get("password"):
            return ("Вход по паролю невозможен: пароля нет (режим cookie?). "
                    "Закройте сессии вручную и снимите карантин: /release " + email_addr)
        ok, detail = asyncio.run(oa.login_and_revoke_all(
            account["email"], account["password"],
            (account.get("totp_secret") or "").strip(),
            self._mk_email_code_cb(account), force=True))
        if ok:
            db.update_account(email_addr, session_token="")
            db.set_quarantine(email_addr, False)
            self.notify_admin("✅ Ручной отзыв сессий по " + escape(email_addr) +
                              " подтверждён: " + escape(detail[:250]) + ". Карантин снят.")
            return ("✅ Бот вошёл в аккаунт и закрыл ВСЕ сессии, карантин снят. "
                    "Обновите токен для следующей аренды: /token " + email_addr + " <token>.")
        return "❌ Подтвердить отзыв не удалось: " + detail[:300]

    def admin_end(self, order_id: str) -> str:
        rental = db.rental_by_order(order_id)
        if not rental or not rental["active"]:
            return "Активная аренда по заказу не найдена."
        self._end_rental(rental, "admin")
        return f"Аренда #{order_id} завершена, отзыв сессий выполнен по возможности."

    # ---------------- Таймер (вызывается каждые FUNPAY_POLL_INTERVAL секунд) ----------------

    def tick(self):
        try:
            self.retry_pending()
        except Exception:
            log.exception("retry_pending failed")
        now_ts = time.time()
        for rental in db.rentals_to_warn(WARN_BEFORE_MINUTES * 60):
            # Для коротких (секундных) лотов окно предупреждения — четверть срока,
            # минимум 30 с, иначе «10 минут до конца» приходит сразу после старта.
            window = min(WARN_BEFORE_MINUTES * 60.0,
                         max(30.0, float(rental["hours"]) * 900.0))
            if rental["ends_at"] > now_ts + window:
                continue
            db.mark_warned(rental["id"])
            if rental["chat_id"]:
                left_min = max(1, int((rental["ends_at"] - time.time()) // 60))
                self.send_funpay(rental["chat_id"], oa.warn_text(rental["funpay_order_id"], left_min))
        self.security_tick()
        for rental in db.due_rentals():
            try:
                self._end_rental(rental, "expired")
            except Exception as e:
                log.exception("expire failed for %s: %s", rental["funpay_order_id"], e)

    def security_tick(self):
        """Проверяет почту активных аренд: не пришло ли письмо о смене пароля."""
        if SECURITY_CHECK_MINUTES <= 0:
            return
        now = time.time()
        if now - self._last_security_check < SECURITY_CHECK_MINUTES * 60:
            return
        self._last_security_check = now
        active = db.active_rentals_with_mail()
        active_ids = {r["id"] for r in active}
        # не храним вечно ключи уже завершённых аренд
        for key in list(self._security_alerts):
            if key[0] not in active_ids:
                self._security_alerts.pop(key, None)
        for rental in active:
            try:
                info = mailer.fetch_openai_mail(
                    rental["email"], rental["mail_password"], rental.get("imap_host", ""),
                    since_ts=rental["started_at"],
                )
            except Exception as e:
                log.warning("security check failed for %s: %s", rental["email"], e)
                continue
            if info.get("error"):
                key = (rental["id"], "mail-error")
                if not self._security_alerts.get(key):
                    self._security_alerts[key] = True
                    self.notify_admin(
                        f"⚠️ Не смог проверить почту {escape(rental['email'])} "
                        f"(заказ #{escape(rental['funpay_order_id'])}): {escape(info['error'])}. "
                        f"Контроль попыток смены пароля по этой аренде не работает — "
                        f"проверьте пароль приложения почты."
                    )
                continue
            if info.get("kind") != "reset":
                continue
            subject = info.get("subject") or "password reset"
            key = (rental["id"], subject)
            if self._security_alerts.get(key):
                continue
            self._security_alerts[key] = True
            self.notify_admin(
                f"🚨 Покупатель <b>{escape(rental['buyer_name'])}</b> (заказ "
                f"<a href='https://funpay.com/orders/{rental['funpay_order_id']}/'>"
                f"#{rental['funpay_order_id']}</a>, аккаунт {escape(rental['email'])}) "
                f"запросил СБРОС/СМЕНУ ПАРОЛЯ: «{escape(subject[:120])}». "
                f"Ссылка из письма покупателю не передавалась. "
                f"Проверьте аккаунт и после аренды смените пароль: "
                f"/rotate {escape(rental['email'])} &lt;новый пароль&gt;."
            )

    # ---------------- Импорт списка аккаунтов ----------------

    @staticmethod
    def import_accounts_file(path, details: list | None = None) -> tuple[int, int]:
        """
        Импорт списка аккаунтов из файла. Строки:
          email|пароль_от_chatgpt|секрет_2fa.cn                       (код считает бот)
          email|пароль_от_chatgpt|пароль_приложения_почты[|imap_host][|session_token]
        details — если передан список, в него добавляются описания распознанных строк.
        """
        added = updated = 0
        try:
            lines = open(path, encoding="utf-8-sig").read().splitlines()
        except FileNotFoundError:
            return 0, 0
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            acc = parse_account_line(line)
            if not acc:
                log.warning("Пропущена строка аккаунта (формат): %s", line[:40])
                if details is not None:
                    details.append("⚠️ пропущено (формат): " + line[:40])
                continue
            is_new = save_parsed_account(acc)
            added += int(is_new)
            updated += int(not is_new)
            log.info("Аккаунт %s: %s", "+" if is_new else "~", account_summary(acc))
            if details is not None:
                details.append(("＋ " if is_new else "↻ ") + account_summary(acc))
        return added, updated


def add_accounts_text(text: str, details: list | None = None) -> tuple[int, int, int]:
    """
    Добавляет аккаунты из одной или нескольких строк. Возвращает (добавлено, обновлено, пропущено).
    Формат строки — см. parse_account_line (поддерживается и 2FA-ключ, и пароль почты).
    """
    added = updated = skipped = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        acc = parse_account_line(line)
        if not acc:
            skipped += 1
            if details is not None:
                details.append("⚠️ пропущено (формат): " + line[:40])
            continue
        is_new = save_parsed_account(acc)
        added += int(is_new)
        updated += int(not is_new)
        log.info("Аккаунт %s: %s", "+" if is_new else "~", account_summary(acc))
        if details is not None:
            details.append(("＋ " if is_new else "↻ ") + account_summary(acc))
    return added, updated, skipped
