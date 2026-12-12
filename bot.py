"""Telegram-меню и мониторинг продаж FunPay."""
import asyncio
import logging
import re
import time

from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.filters import Command, CommandObject, CommandStart
from html import escape

import aiohttp
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

import db
from config import (
    ADMIN_ID,
    BOT_TOKEN,
    DEFAULT_RENT_MINUTES,
    FUNPAY_POLL_INTERVAL,
    TELEGRAM_PROXY,
)
from funpay import FunPayClient
import ledger

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("bot")

bot = Bot(token=BOT_TOKEN, session=AiohttpSession(proxy=TELEGRAM_PROXY))
dp = Dispatcher()
router = Router()
dp.include_router(router)

fp = FunPayClient()

pending_input = None


def fmt_left(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h} ч {m} мин"
    return f"{m} мин {s} сек"


PROFILE = "https://funpay.com/users/22108625/"
OFFERS = {
    "82706264": "Пустой инвентарь",
    "82720825": "Украина",
}


def button(label, page):
    return InlineKeyboardButton(text=label, callback_data="shop:" + page)


def link(label, url):
    return InlineKeyboardButton(text=label, url=url)


async def prices():
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=6)) as session:
        async with session.get(PROFILE) as response:
            response.raise_for_status()
            page = await response.text()
    if "FastGoMarket" not in page:
        raise ValueError("Profile unavailable")
    result = {}
    for offer, body in re.findall(r'<a href="https://funpay.com/lots/offer\?id=(\d+)"[^>]*>(.*?)</a>', page, re.S):
        match = re.search(r'<div>([\d. ]+) <span class="unit">₽', body)
        if offer in OFFERS and match and "CS2 PRIME" in body:
            result[offer] = match[1].replace(".", ",") + " ₽"
    return result


async def screen(page, user, admin):
    rows = []
    if page == "home":
        text = "<b>FastGoMarket</b>\n\nВыберите товар или откройте свои покупки на FunPay."
        rows = [[button("🛍 Каталог", "catalog")],
                [link("Мои покупки ↗", "https://funpay.com/orders/"), button("Помощь", "help")],
                [button("⏳ Моя аренда", "rent")]]
        if admin:
            rows += [[button("＋ Добавить аккаунт", "add"), button("Мои аккаунты", "stock")],
                     [button("Заказы ChatGPT", "pending"), button("Тарифы", "rules")],
                     [button("Активные аренды", "active"), button("Статистика", "stats")],
                     [button("Продажи", "sales"), button("Связь с FunPay", "health")],
                     [button("Предпросмотр · ChatGPT Plus", "preview")]]
    elif page == "help":
        text = ("<b>Помощь с заказом</b>\n\nОткройте «Мои покупки», выберите заказ "
                "и напишите продавцу в чате. Укажите номер заказа и опишите вопрос.")
        rows = [[link("Мои покупки ↗", "https://funpay.com/orders/")], [link("Профиль продавца ↗", PROFILE)]]
    elif page == "rent":
        rental = db.active_rental(user)
        left = rental["ends_at"] - time.time() if rental else 0
        text = "<b>Моя аренда</b>\n\n" + (f"Осталось {fmt_left(left)}" if left > 0 else "Активных аренд нет.")
        rows = [[button("Обновить", "rent"), button("Помощь", "help")]]
    elif page == "sales" and admin:
        text = "<b>Последние продажи</b>\n\n" + escape(status)
        rows = [[link(f"Заказ #{oid} ↗", f"https://funpay.com/orders/{oid}/")] for oid in sales[:5]]
        rows.append([button("Обновить", "sales")])
    elif page == "health" and admin:
        text = f"<b>Мониторинг FunPay</b>\n\n{escape(status)}\nИнтервал проверки — {FUNPAY_POLL_INTERVAL} с."
        rows = [[button("Обновить", "health"), button("Продажи", "sales")]]
    elif page == "preview" and admin:
        text = (f"<b>ChatGPT Plus</b>  ·  Черновик\n\nАренда на {DEFAULT_RENT_MINUTES} мин\n"
                "Цена пока не указана\n\n<i>Виден только администратору. Лот ещё не опубликован.</i>")
    elif page == "catalog" or page in OFFERS:
        try:
            available = await prices()
        except (aiohttp.ClientError, TimeoutError, ValueError):
            text = "Не удалось обновить цены. Посмотрите предложения в профиле продавца."
            rows = [[link("FastGoMarket ↗", PROFILE)], [button("Повторить", page)]]
        else:
            if page == "catalog":
                text = "<b>Каталог  ·  CS2 Prime</b>\n\n" + ("Выберите вариант." if available else "Сейчас нет доступных вариантов.")
                rows = [[button(f"{OFFERS[key]} · {price}", key)] for key, price in available.items()]
                rows.append([button("Обновить цены", "catalog")])
            else:
                if page in available:
                    text = (f"<b>🎮 CS2 Prime</b>\n{OFFERS[page]}\n\n"
                            f"<b>{available[page]}</b>\n\nПолный доступ · Продажа\n"
                            "Продавец — FastGoMarket\n\n<i>Итоговую стоимость проверьте на FunPay.</i>")
                    rows = [[link("Открыть товар на FunPay ↗", f"https://funpay.com/lots/offer?id={page}")]]
                else:
                    text = "Товар сейчас недоступен."
                rows.append([button("‹ Каталог", "catalog"), button("Помощь", "help")])
    elif admin:
        text, rows = ledger.panel(page)
    else:
        text = "Раздел недоступен."
    if page != "home":
        rows.append([button("⌂ Главное меню", "home")])
    return dict(text=text, parse_mode="HTML", disable_web_page_preview=True,
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))


@router.message(CommandStart())
@router.message(Command("menu", "catalog", "sales", "status", "help"))
async def cmd_start(m: Message, command: CommandObject):
    global pending_input
    admin = m.chat.id == m.from_user.id == ADMIN_ID
    if admin:
        pending_input = None
    page = {"catalog": "catalog", "sales": "sales", "help": "help",
            "status": "health" if admin else "rent"}.get(command.command, "home")
    if command.command == "start":
        db.upsert_user(m.from_user.id, m.from_user.username or m.from_user.full_name)
    await m.answer(**await screen(page, m.from_user.id, admin))


@router.callback_query(F.data.startswith("shop:"))
async def navigate(query: CallbackQuery):
    await query.answer()
    if not isinstance(query.message, Message):
        return
    admin = query.message.chat.id == query.from_user.id == ADMIN_ID
    global pending_input
    page = query.data[5:]
    if admin:
        pending_input = page if page == "add" or page.startswith("rule:") else None
    view = await screen(page, query.from_user.id, admin)
    try:
        await query.message.edit_text(**view)
    except TelegramBadRequest as error:
        if "message is not modified" not in error.message:
            raise


@router.message(Command("link"))
async def cmd_link(m: Message):
    await m.answer("Привязка аккаунта FunPay недоступна в проверочном режиме.")


@router.message(Command("code"))
async def cmd_code(m: Message):
    await m.answer("Выдача данных для входа отключена.")


# ---------------------------------------------------------------- admin cmds

@router.message(Command("addacc", "accounts", "rentals", "stats"))
async def admin_command(m: Message, command: CommandObject):
    global pending_input
    if m.chat.id == m.from_user.id == ADMIN_ID:
        page = {"addacc": "add", "accounts": "stock", "rentals": "active", "stats": "stats"}[command.command]
        pending_input = page if page == "add" else None
        await m.answer(**await screen(page, ADMIN_ID, True))


@router.message(F.text)
async def admin_input(m: Message):
    global pending_input
    if m.chat.id != ADMIN_ID or m.from_user.id != ADMIN_ID or not pending_input or m.text.startswith("/"):
        return
    message, page = ledger.save_input(pending_input, m.text)
    pending_input = None
    view = await screen(page, ADMIN_ID, True)
    view["text"] = message + "\n\n" + view["text"]
    await m.answer(**view)


sales: list[str] = []
status = "Ожидаю ответ FunPay."


async def timer_watcher():
    while True:
        try:
            with db.db() as conn:
                expired = conn.execute("SELECT oid FROM bookings WHERE ends<=? AND notified=0", (time.time(),)).fetchall()
            for row in expired:
                await bot.send_message(ADMIN_ID, f"Таймер #{row['oid']} завершён. Проверьте доступ вручную.")
                with db.db() as conn:
                    conn.execute("UPDATE bookings SET notified=1 WHERE oid=?", (row["oid"],))
        except Exception as error:
            log.warning("Ошибка таймера %s", type(error).__name__)
        await asyncio.sleep(5)


async def funpay_watcher():
    global sales, status
    while True:
        try:
            orders = await fp.recent_sales()
            sales = list(orders)
            pending = ledger.sync(orders)
            status = f"FunPay доступен. Продаж на странице: {len(sales)}. Проверено в {time.strftime('%H:%M:%S')}."
            log.info(status)
            for order in pending:
                markup = None
                if orders.get(order):
                    markup = InlineKeyboardMarkup(inline_keyboard=[[button("Заказ ChatGPT", "order:" + order)]])
                await bot.send_message(ADMIN_ID, f"Новая продажа FunPay https://funpay.com/orders/{order}/",
                                       reply_markup=markup,
                                       disable_web_page_preview=True)
                with db.db() as conn:
                    conn.execute("UPDATE sale_alerts SET sent=1 WHERE id=?", (order,))
        except Exception as error:
            status = f"Ошибка проверки продаж или доставки уведомлений ({type(error).__name__}). Повтор через {FUNPAY_POLL_INTERVAL} с."
            log.warning(status)
        await asyncio.sleep(FUNPAY_POLL_INTERVAL)


async def main():
    db.init_db()
    ledger.init()
    timers = asyncio.create_task(timer_watcher())
    watcher = asyncio.create_task(funpay_watcher())
    try:
        await dp.start_polling(bot, close_bot_session=False)
    finally:
        watcher.cancel()
        timers.cancel()
        await asyncio.gather(watcher, timers, return_exceptions=True)
        await fp.close()
        await bot.session.close()


if __name__ == "__main__":
    asyncio.run(main())
