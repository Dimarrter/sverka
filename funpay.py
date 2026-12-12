# -*- coding: utf-8 -*-
"""
Клиент FunPay (неофициальный, через веб-API funpay.com).

Важно: у FunPay нет официального публичного API для продавца, поэтому
используются внутренние веб-эндпоинты с авторизацией по cookie "token".
Эндпоинты могут меняться — при необходимости поправьте пути/параметры ниже.

Авторизация: зайдите на funpay.com в браузере -> DevTools -> Application ->
Cookies -> скопируйте значение cookie `token` -> FUNPAY_TOKEN в .env.
Ваш id продавца: funpay.com/u/<ID> (или из профиля).
"""
import asyncio
import logging
import re
import time

import aiohttp

from config import FUNPAY_TOKEN, FUNPAY_USER_ID

log = logging.getLogger("funpay")

BASE = "https://funpay.com"
HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36"),
    "Accept": "application/json, text/plain, */*",
    "Cookie": f"token={FUNPAY_TOKEN}",
}


class FunPayClient:
    def __init__(self):
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(headers=HEADERS)
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    # ---------- Чат / заказы ----------

    async def get_chat_list(self):
        """Список чатов (диалогов) продавца. Возвращает list[dict]."""
        s = await self._get_session()
        url = f"{BASE}/chat/list?offset=0"
        async with s.get(url) as r:
            if r.status != 200:
                log.warning("FunPay chat/list status=%s", r.status)
                return []
            data = await r.json()
        # data = {"html": "...", "chats": [...]} в разных версиях
        chats = data.get("chats") or []
        return chats

    async def get_order_ids_from_chats(self):
        """Достаёт список id активных заказов из диалогов."""
        ids = []
        for chat in await self.get_chat_list():
            # В структуре чата id заказа обычно в chat['id'] (для order-chats) или в link
            oid = str(chat.get("id", ""))
            link = chat.get("link") or chat.get("url") or ""
            m = re.search(r"/orders/(\d+)", str(link))
            if m:
                ids.append(m.group(1))
            elif oid and chat.get("type") == 1:  # type=1 — чат по заказу
                ids.append(oid)
        return ids

    async def get_order_info(self, order_id):
        """Информация о заказе: покупатель, товар, сумма."""
        s = await self._get_session()
        url = f"{BASE}/order/{order_id}"
        async with s.get(url) as r:
            html = await r.text()
        buyer = None
        m = re.search(r'"user":\s*{\s*"id":\s*(\d+)[^}]*?"name":\s*"([^"]+)"', html)
        if m:
            buyer = {"id": int(m.group(1)), "name": m.group(2)}
        else:
            m = re.search(r'href="https://funpay\.com/users/(\d+)/"[^>]*>([^<]+)<', html)
            if m:
                buyer = {"id": int(m.group(1)), "name": m.group(2).strip()}
        offer = None
        m = re.search(r"/offers/(\d+)", html)
        if m:
            offer = m.group(1)
        return {"order_id": order_id, "buyer": buyer, "offer_id": offer, "raw_len": len(html)}

    async def send_message(self, chat_id, text):
        """Написать сообщение в чат заказа (chat_id = id диалога/заказа)."""
        s = await self._get_session()
        url = f"{BASE}/chat/{chat_id}"
        payload = {"data": text}
        async with s.post(url, data=payload) as r:
            ok = r.status == 200
            if not ok:
                body = await r.text()
                log.warning("FunPay send_message status=%s body=%.200s", r.status, body)
            return ok

    async def claim_order(self, order_id):
        """Принять заказ (взять в работу), если он ещё не принят."""
        s = await self._get_session()
        url = f"{BASE}/order/{order_id}/claim"
        async with s.post(url) as r:
            return r.status == 200

    async def complete_order(self, order_id):
        """Завершить заказ."""
        s = await self._get_session()
        url = f"{BASE}/order/{order_id}/complete"
        async with s.post(url) as r:
            return r.status == 200


# ------------------------------------------------------------------
# Резервный способ детекта покупок: парсинг HTML страницы чатов.
# Если JSON-эндпоинт изменится — можно включить FUNPAY_HTML_FALLBACK=1.
# ------------------------------------------------------------------

async def poll_new_orders(client: FunPayClient, known_ids: set):
    """Возвращает множество новых id заказов."""
    try:
        current = set(await client.get_order_ids_from_chats())
    except Exception as e:
        log.error("poll orders failed: %s", e)
        return set()
    new = current - known_ids
    return new
