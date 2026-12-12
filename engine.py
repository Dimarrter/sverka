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
from config import (
    AUTO_DELIVERY, DEFAULT_RENT_MINUTES, EXTEND_SAME_BUYER, FUNPAY_TITLE_MAP,
    MAX_RENT_HOURS, PENDING_RETRY_SECONDS, RENT_KEYWORDS,
    SECURITY_CHECK_MINUTES, TZ_OFFSET_HOURS, WARN_BEFORE_MINUTES,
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


def fmt_left(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, _ = divmod(rem, 60)
    if h:
        return f"{h} ч {m} мин"
    return f"{m} мин"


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
        if not is_rental_lot(order.get("description", ""), order.get("subcategory", "")):
            db.remove_pending_order(oid)
            return "не арендный лот"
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
                self.notify_admin(f"🔁 Продление: #{oid} · {escape(buyer_name)} · +{hours:g} ч "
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
                                  f"({hours:g} ч, {escape(buyer_name)}) в очереди — выдастся автоматически, "
                                  f"как только появится свободный аккаунт (/import или /addacc).")
            return "нет свободных аккаунтов"

        db.create_rental(account["id"], buyer_id, buyer_name, oid, chat_id, hours)
        db.remove_pending_order(oid)
        rental = db.rental_by_order(oid)
        if not self._deliver(rental, account):
            self.notify_admin(f"⚠️ Заказ <a href='https://funpay.com/orders/{oid}/'>#{oid}</a> "
                              f"({escape(buyer_name)}): аккаунт {escape(account['email'])} выдан, "
                              f"но сообщение с данными НЕ дошло до чата FunPay. "
                              f"Повторите отправку: /resend {oid} (или завершите аренду: /end {oid}).")
        warn = ""
        if not account.get("session_token"):
            warn = (" ⚠️ У аккаунта нет session-token — после аренды не смогу отозвать доступ "
                    "автоматически. Добавьте: /token " + escape(account["email"]) + " <token>.")
        self.notify_admin(f"🟢 Выдача: #{oid} · {escape(buyer_name)} · {hours:g} ч · "
                          f"{escape(account['email'])} · до {fmt_ends(rental['ends_at'])}.{warn}")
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

    def _deliver(self, rental: dict, account: dict) -> bool:
        """Отправляет данные аккаунта в чат FunPay. True — сообщение ушло."""
        ends = fmt_ends(rental["ends_at"])
        if account.get("mode") == "cookie" and account.get("session_token"):
            text = oa.delivery_text_cookie(rental["funpay_order_id"], account["email"],
                                           account["session_token"], rental["hours"], ends)
        else:
            text = oa.delivery_text_password(rental["funpay_order_id"], account["email"],
                                             account["password"], rental["hours"], ends)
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
        if not account.get("mail_password"):
            self.send_funpay(chat_id, "Автоматическая выдача кода для этого аккаунта не настроена. "
                                      "Продавец уведомлён и поможет вручную.")
            self.notify_admin(f"⚠️ Покупатель просит код по #{oid}, но у {escape(account['email'])} "
                              f"не задан пароль приложения почты. Задайте /addacc или смотрите почту вручную.")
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
            db.mark_code_sent(rental["id"])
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
            return "Код отправлен в чат FunPay (админский режим)."
        return ("Код НЕ отправлен: нет письма с кодом, почта недоступна, аккаунт в режиме cookie "
                "или FunPay не принял сообщение. Подробности — в логе/уведомлениях.")

    # ---------------- Завершение / отзыв ----------------

    def _end_rental(self, rental: dict, reason: str):
        account = db.account_by_id(rental["account_id"])
        oid = rental["funpay_order_id"]
        kicked, kick_ok, detail = False, False, ""
        if account and account.get("session_token"):
            kicked = True
            kick_ok, detail = asyncio.run(oa.revoke_all_sessions(account["session_token"]))
            if kick_ok:
                # токен отозван вместе со всеми сессиями — хранить его больше нельзя
                db.update_account(account["email"], session_token="")
        elif account:
            detail = "session-token не задан — отозвать автоматически нельзя"
        else:
            detail = "аккаунт аренды не найден в базе — отозвать автоматически нельзя"
        db.finish_rental(rental["id"], kicked, kick_ok, reason)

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
               f"Отзыв сессий: {'✅ успешно' if kick_ok else '⚠️ НЕ выполнен'} ({escape(detail)}).")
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
            msg += ("\nЗакройте доступ вручную: chatgpt.com → Settings → Security → "
                    "Active sessions → Log out all (или смените пароль аккаунта). "
                    "Если смена пароля уже была — восстановите доступ через почту и выполните "
                    "/rotate &lt;email&gt; &lt;новый пароль&gt;.")
        self.notify_admin(msg)
        log.info("rental %s ended (%s), kick_ok=%s: %s", oid, reason, kick_ok, detail)

    def on_refund(self, order_id: str):
        rental = db.rental_by_order(order_id)
        if rental and rental["active"]:
            self._end_rental(rental, "refund")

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
        for rental in db.rentals_to_warn(WARN_BEFORE_MINUTES * 60):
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
    def import_accounts_file(path) -> tuple[int, int]:
        """Формат строки: email|password|mail_app_password[|imap_host][|session_token]"""
        added = updated = 0
        try:
            lines = open(path, encoding="utf-8-sig").read().splitlines()
        except FileNotFoundError:
            return 0, 0
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 2 or "@" not in parts[0]:
                log.warning("Пропущена строка аккаунта (формат): %s", line[:40])
                continue
            email_addr, password = parts[0], parts[1]
            mail_password = parts[2] if len(parts) > 2 else ""
            imap_host = parts[3] if len(parts) > 3 else ""
            session_token = parts[4] if len(parts) > 4 else ""
            if db.add_account(email_addr, password, mail_password, imap_host, session_token):
                added += 1
            else:
                updated += 1
        return added, updated


def add_accounts_text(text: str) -> tuple[int, int, int]:
    """Добавляет аккаунты из одной или нескольких строк. Возвращает (добавлено, обновлено, пропущено)."""
    added = updated = skipped = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 2 or "@" not in parts[0]:
            skipped += 1
            continue
        email_addr, password = parts[0], parts[1]
        mail_password = parts[2] if len(parts) > 2 else ""
        imap_host = parts[3] if len(parts) > 3 else ""
        session_token = parts[4] if len(parts) > 4 else ""
        if db.add_account(email_addr, password, mail_password, imap_host, session_token):
            added += 1
        else:
            updated += 1
    return added, updated, skipped
