# -*- coding: utf-8 -*-
"""
FunPay-воркер на FunPayAPI: слушает заказы и сообщения, отправляет ответы.
Работает в отдельном потоке (библиотека синхронная). Ядро аренды — engine.RentalEngine.
"""
import logging
import threading
import time
from datetime import datetime
from html import escape

from FunPayAPI import Account, Runner, enums

import db
from config import (
    FUNPAY_GOLDEN_KEY, FUNPAY_PROXY, FUNPAY_REQUESTS_DELAY, FUNPAY_USER_AGENT,
)
from engine import is_rental_lot

log = logging.getLogger("funpay")


class FunPayWorker(threading.Thread):
    def __init__(self, engine, notify_admin):
        super().__init__(daemon=True, name="funpay-worker")
        self.engine = engine
        self.notify_admin = notify_admin
        self.account: Account | None = None
        self._stop = threading.Event()
        self.last_ok = 0.0
        self.status = "запуск…"

    # ---------------- отправка ----------------

    def send(self, chat_id: int | str, text: str) -> bool:
        if not chat_id:
            return False
        for attempt in range(3):
            try:
                if self.account is None:
                    raise RuntimeError("аккаунт FunPay не инициализирован")
                self.account.send_message(chat_id, text)
                return True
            except Exception as e:
                log.warning("send_message(%s) попытка %s: %s", chat_id, attempt + 1, e)
                time.sleep(3 * (attempt + 1))
        self.notify_admin(f"❗ Не удалось отправить сообщение в чат FunPay {chat_id}. "
                          f"Текст: {text[:300]}")
        return False

    def resolve_chat(self, buyer_username: str) -> int:
        try:
            chat = self.account.get_chat_by_name(buyer_username, True)
            if chat:
                return chat.id
        except Exception as e:
            log.warning("resolve_chat(%s): %s", buyer_username, e)
        return 0

    def fetch_order(self, order_id: str) -> dict | None:
        """Полные данные заказа для ручной выдачи /deliver."""
        try:
            o = self.account.get_order(order_id)
            return {
                "id": o.id,
                "description": o.short_description or o.full_description or "",
                "price": o.sum,
                "buyer_id": o.buyer_id,
                "buyer_name": o.buyer_username,
                "amount": 1,
                "subcategory": o.subcategory.name if o.subcategory else "",
                "chat_id": self.resolve_chat(o.buyer_username),
                "status": o.status,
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
                self.notify_admin(f"🤖 FunPay-бот запущен: {self.account.username}. "
                                  f"Автовыдача включена, свободных аккаунтов: {db.free_accounts_count()}.")
                for event in runner.listen(requests_delay=FUNPAY_REQUESTS_DELAY):
                    if self._stop.is_set():
                        break
                    self.last_ok = time.time()
                    try:
                        self._handle(event)
                    except Exception:
                        log.exception("Ошибка обработки события %s", event.type)
            except Exception as e:
                self.status = f"ошибка: {type(e).__name__}"
                log.warning("FunPay-воркер упал: %s. Переподключение через 20 с.", e)
                self.notify_admin(f"⚠️ FunPay-бот потерял соединение ({type(e).__name__}: {e}). "
                                  f"Переподключение через 20 с. Проверьте golden_key и User-Agent.")
                time.sleep(20)

    def _handle(self, event):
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
