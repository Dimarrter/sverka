# -*- coding: utf-8 -*-
"""
FunPay-воркер на FunPayAPI: слушает заказы и сообщения, отправляет ответы.
Работает в отдельном потоке (библиотека синхронная). Ядро аренды — engine.RentalEngine.
"""
import logging
import re
import threading
import time
from datetime import datetime
from html import escape

from FunPayAPI import Runner, enums
from funpay_session import Account

import db
from config import (
    FUNPAY_GOLDEN_KEY, FUNPAY_PROXY, FUNPAY_REQUESTS_DELAY, FUNPAY_USER_AGENT,
)
from engine import is_rental_lot

log = logging.getLogger("funpay")


class FunPayWorker(threading.Thread):
    # «3 шт», «2 x», «2*», «4 ×» — количество в описании заказа (для расчёта длительности).
    # (?!\w) вместо \b: после «*» и «×» (не-буквенных символов) \b не срабатывает
    # и количество молча терялось; при этом «2x5» по-прежнему не считается количеством.
    AMOUNT_RE = re.compile(r"(\d{1,3})\s*(?:шт\.?|x|\*|×)(?!\w)", re.I)
    # Как часто можно тревожить админа об обрыве связи с FunPay (секунд).
    FAIL_NOTIFY_INTERVAL = 300

    def __init__(self, engine, notify_admin):
        super().__init__(daemon=True, name="funpay-worker")
        self.engine = engine
        self.notify_admin = notify_admin
        self.account: Account | None = None
        self._stop = threading.Event()
        self.last_ok = 0.0
        self.status = "запуск…"
        self._last_fail_notify = 0.0
        self._was_down = False

    # ---------------- отправка ----------------

    def send(self, chat_id: int | str, text: str) -> bool:
        if not chat_id:
            return False
        # A failed response parse can occur after the server saved the message.
        # Never replay a POST with an unknown outcome or log the message body.
        try:
            if self.account is None:
                raise RuntimeError("FunPay offline")
            self.account.send_message(chat_id, text)
            return True
        except Exception as exc:
            log.warning("FunPay chat %s: delivery unconfirmed (%s)",
                        chat_id, type(exc).__name__)
            self.notify_admin(f"⚠️ FunPay не подтвердил отправку в чат {chat_id}. "
                              "Проверьте чат перед ручной отправкой.")
        return False

    def resolve_chat(self, buyer_username: str) -> int:
        try:
            if self.account is None:
                return 0
            chat = self.account.get_chat_by_name(buyer_username, True)
            if chat:
                return chat.id
        except Exception as e:
            log.warning("resolve_chat(%s): %s", buyer_username, e)
        return 0

    def fetch_order(self, order_id: str) -> dict | None:
        """
        Полные данные заказа для ручной выдачи /deliver.
        FunPayAPI.Order (страница заказа) не содержит amount/price/subcategory_name —
        эти поля есть только у OrderShortcut из ленты заказов, поэтому количество
        разбираем из описания сами.
        """
        try:
            if self.account is None:
                log.warning("fetch_order(%s): FunPay ещё не подключён", order_id)
                return None
            o = self.account.get_order(order_id)
            description = getattr(o, "short_description", None) or getattr(o, "full_description", None) or ""
            amount = 1
            found = self.AMOUNT_RE.search(description)
            if found:
                amount = max(1, int(found.group(1)))
            subcategory = getattr(o, "subcategory", None)
            status = getattr(o, "status", None)
            return {
                "id": o.id,
                "description": description,
                "price": getattr(o, "sum", 0.0) or 0.0,
                "buyer_id": getattr(o, "buyer_id", 0) or 0,
                "buyer_name": getattr(o, "buyer_username", "") or "",
                "amount": amount,
                "subcategory": subcategory.name if subcategory is not None else "",
                "chat_id": self.resolve_chat(o.buyer_username),
                "status": getattr(status, "name", str(status)) if status is not None else "",
            }
        except Exception as e:
            log.warning("fetch_order(%s): %s", order_id, e)
            return None

    # ---------------- основной цикл ----------------

    def stop(self):
        self._stop.set()

    def run(self):
        while not self._stop.is_set():
            try:
                proxy = {"http": FUNPAY_PROXY, "https": FUNPAY_PROXY} if FUNPAY_PROXY else None
                self.account = Account(FUNPAY_GOLDEN_KEY, user_agent=FUNPAY_USER_AGENT,
                                       requests_timeout=15, proxy=proxy).get()
                runner = Runner(self.account)
                self.status = f"онлайн, продавец {self.account.username}"
                log.info("FunPay подключён: %s (id %s)", self.account.username, self.account.id)
                if self._was_down:
                    self._was_down = False
                    self._last_fail_notify = 0.0
                    self.notify_admin(f"✅ FunPay снова на связи: {escape(self.account.username)}. "
                                      f"Свободных аккаунтов: {db.free_accounts_count()}.")
                else:
                    self.notify_admin(f"🤖 FunPay-бот запущен: {escape(self.account.username)}. "
                                      f"Автовыдача включена, свободных аккаунтов: {db.free_accounts_count()}.")
                for event in runner.listen(requests_delay=FUNPAY_REQUESTS_DELAY):
                    if self._stop.is_set():
                        break
                    self.last_ok = time.time()
                    try:
                        self._handle_event(event)
                    except Exception:
                        log.exception("Ошибка обработки события %s", event.type)
            except Exception as e:
                self.status = f"ошибка: {type(e).__name__}"
                self.account = None
                log.warning("FunPay-воркер упал: %s. Переподключение через 20 с.", e)
                now = time.time()
                if now - self._last_fail_notify >= self.FAIL_NOTIFY_INTERVAL:
                    self._last_fail_notify = now
                    self._was_down = True
                    self.notify_admin(f"⚠️ FunPay-бот потерял соединение "
                                      f"({type(e).__name__}: {escape(str(e))}). "
                                      f"Переподключение каждые 20 с. Проверьте golden_key и User-Agent.")
                time.sleep(20)

    def _handle_event(self, event):
        et = event.type
        if et is enums.EventTypes.NEW_ORDER:
            order = event.order
            if order.status is not enums.OrderStatuses.PAID:
                return
            if db.is_order_seen(order.id):
                return
            chat_id = self.resolve_chat(order.buyer_username)
            result = self.engine.on_new_order({
                "id": order.id,
                "description": order.description,
                "price": order.price,
                "buyer_id": order.buyer_id,
                "buyer_name": order.buyer_username,
                "amount": order.amount or 1,
                "subcategory": order.subcategory_name or "",
                "chat_id": chat_id,
            })
            log.info("Заказ #%s (%s): %s", order.id, order.buyer_username, result)
        elif et is enums.EventTypes.INITIAL_ORDER:
            # заказы, существовавшие до запуска: помечаем просмотренными, чтобы не выдать задним числом,
            # но оплаченный арендный заказ без выдачи показываем админу
            order = event.order
            db.mark_order_seen(order.id)
            try:
                if (order.status is enums.OrderStatuses.PAID
                        and is_rental_lot(order.description or "", order.subcategory_name or "")
                        and not db.rental_by_order(order.id)):
                    age = 1e9
                    if order.date is not None:
                        age = (datetime.now() - order.date.replace(tzinfo=None)).total_seconds()
                    if age < 86400:
                        self.notify_admin(
                            f"ℹ️ Оплаченный заказ <a href='https://funpay.com/orders/{order.id}/'>"
                            f"#{order.id}</a> ({escape(order.buyer_username)}) не был выдан "
                            f"(бот был выключен). Выдайте вручную: /deliver {order.id}")
            except Exception:
                log.exception("INITIAL_ORDER check failed")
        elif et is enums.EventTypes.ORDER_STATUS_CHANGED:
            if event.order.status is enums.OrderStatuses.REFUNDED:
                self.engine.on_refund(event.order.id)
        elif et is enums.EventTypes.NEW_MESSAGE:
            msg = event.message
            if not msg.text or msg.by_bot:
                return
            if msg.author_id in (0, self.account.id):
                return
            self.engine.on_message(msg.chat_id, msg.author_id, msg.author or "", msg.text)
