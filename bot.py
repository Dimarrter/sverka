# -*- coding: utf-8 -*-
"""
Telegram-бот аренды ChatGPT Plus через FunPay.

Логика:
1. Покупатель оформляет заказ на FunPay (аренда 1/2/3/4/5 часов).
2. Бот опрашивает FunPay и видит новый заказ.
3. Покупатель пишет боту /start (или /link <ник_на_funpay>) — связывает свой
   Telegram с аккаунтом FunPay. При совпадении ника покупателя заказа с
   привязанным tg_id создаётся аренда и закрепляется свободный аккаунт.
4. По команде /code бот выдаёт данные для входа (session-token — вход без
   пароля, покупатель физически не может сменить данные аккаунта).
5. Таймер аренды. По истечении: сессия отзывается (покупателя "выгоняет"),
   бот пишет сообщение в чат заказа на FunPay, аренда гасится. Повторный
   вход без новой покупки невозможен — кука больше не жива.
"""
import asyncio
import logging
import re
import time

from aiogram import Bot, Dispatcher, F, Router
from aiogram.filters import Command, CommandObject, CommandStart
from aiogram.types import Message

import db
from config import (
    ADMIN_ID,
    BOT_TOKEN,
    DEFAULT_RENT_MINUTES,
    FUNPAY_OFFERS,
    FUNPAY_POLL_INTERVAL,
)
from funpay import FunPayClient
from openai_auth import build_instructions, revoke_session

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
log = logging.getLogger("bot")

bot = Bot(token=BOT_TOKEN)
dp = Dispatcher()
router = Router()
dp.include_router(router)

fp = FunPayClient()

# runtime state
known_orders: set[str] = set()          # id заказов, которые уже обработаны/известны
tg_by_funpay_name: dict[str, int] = {}  # ник FunPay -> tg_id (привязка через /link)
order_chat: dict[str, str] = {}         # order_id -> chat_id (для ответов в чате)


# ---------------------------------------------------------------- helpers

def rent_minutes_for_offer(offer_id) -> int:
    """Длительность аренды по товару FunPay.
    1) Маппинг FUNPAY_OFFERS (id оффера -> минуты)
    2) Иначе — парсим название товара (архивная строка типа 'Аренда 3 часа')
    3) Иначе — DEFAULT_RENT_MINUTES
    """
    if offer_id and int(offer_id) in FUNPAY_OFFERS:
        return FUNPAY_OFFERS[int(offer_id)]
    return DEFAULT_RENT_MINUTES


def minutes_from_title(title: str) -> int | None:
    m = re.search(r"(\d+)\s*(ч|hour|час)", title or "", re.I)
    if m:
        return int(m.group(1)) * 60
    m = re.search(r"(\d+)\s*(м|min|мин)", title or "", re.I)
    if m:
        return int(m.group(1))
    return None


def fmt_left(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h} ч {m} мин"
    return f"{m} мин {s} сек"


async def notify_admin(text: str):
    if ADMIN_ID:
        try:
            await bot.send_message(ADMIN_ID, text)
        except Exception as e:
            log.warning("notify_admin failed: %s", e)


# ---------------------------------------------------------------- user cmds

@router.message(CommandStart())
async def cmd_start(m: Message):
    db.upsert_user(m.from_user.id, m.from_user.username or m.from_user.full_name)
    rental = db.active_rental(m.from_user.id)
    if rental:
        left = rental["ends_at"] - time.time()
        await m.answer(
            "🔁 У вас уже есть активная аренда!\n\n"
            "⏳ Осталось: " + fmt_left(left) + "\n"
            "Команда /code — данные для входа.\n"
            "Если вы ещё не привязали FunPay-ник, сделайте это: /link ваш_ник"
        )
        return
    await m.answer(
        "👋 Добро пожаловать! Это бот аренды ChatGPT Plus.\n\n"
        "1️⃣ Купите аренду на нашем магазине FunPay.\n"
        "2️⃣ Привяжите свой ник с FunPay командой:\n"
        "<code>/link ваш_ник_на_funpay</code>\n"
        "3️⃣ После обработки заказа бот сам пришлёт уведомление.\n"
        "4️⃣ /code — получить данные для входа.\n"
        "5️⃣ /status — статус аренды и остаток времени."
    )


@router.message(Command("link"))
async def cmd_link(m: Message, command: CommandObject):
    if not command.args:
        await m.answer("Использование: /link ваш_ник_на_funpay")
        return
    nick = command.args.strip().lower()
    tg_by_funpay_name[nick] = m.from_user.id
    db.upsert_user(m.from_user.id, m.from_user.username or m.from_user.full_name)
    with db.db() as c:
        c.execute("UPDATE users SET funpay_user=? WHERE tg_id=?", (nick, m.from_user.id))
    await m.answer(f"✅ Ник <code>{nick}</code> привязан к вашему Telegram.")
    # возможно заказ уже куплен до привязки
    asyncio.create_task(try_match_pending(nick, m.from_user.id))


@router.message(Command("code"))
async def cmd_code(m: Message):
    rental = db.active_rental(m.from_user.id)
    if not rental:
        await m.answer("❌ У вас нет активной аренды. Сначала купите товар на FunPay.")
        return
    if time.time() >= rental["ends_at"]:
        await m.answer("⛔ Срок аренды истёк. Продлите покупку на FunPay.")
        return
    acc = db.account_by_id(rental["account_id"])
    if not acc or not acc["session_token"]:
        await m.answer("⚠️ Аккаунт временно недоступен, напишите продавцу в чат заказа.")
        return
    text = build_instructions(acc["email"], acc["session_token"])
    await m.answer(text, disable_web_page_preview=True)
    await m.answer(
        f"⏳ До конца аренды: {fmt_left(rental['ends_at'] - time.time())}",
    )


@router.message(Command("status"))
async def cmd_status(m: Message):
    rental = db.active_rental(m.from_user.id)
    if not rental:
        await m.answer("У вас нет активной аренды.")
        return
    left = rental["ends_at"] - time.time()
    if left <= 0:
        await m.answer("Срок аренды истёк.")
        return
    await m.answer(f"⏳ Активная аренда. Осталось: {fmt_left(left)}\n/code — данные для входа.")


# ---------------------------------------------------------------- admin cmds

@router.message(Command("addacc"))
async def cmd_addacc(m: Message, command: CommandObject):
    if m.from_user.id != ADMIN_ID:
        return
    # /addacc email : password : session_token
    if not command.args or ":" not in command.args:
        await m.answer("Формат: /addacc email : пароль : session_token")
        return
    parts = [p.strip() for p in command.args.split(":", 2)]
    email = parts[0]
    password = parts[1] if len(parts) > 1 else ""
    token = parts[2] if len(parts) > 2 else ""
    ok = db.add_account(email, password, token)
    await m.answer("✅ Добавлен" if ok else "❌ Такой email уже есть")


@router.message(Command("delacc"))
async def cmd_delacc(m: Message, command: CommandObject):
    if m.from_user.id != ADMIN_ID:
        return
    if not command.args:
        await m.answer("Формат: /delacc email")
        return
    ok = db.remove_account(command.args.strip())
    await m.answer("🗑 Удалён" if ok else "❌ Не найден")


@router.message(Command("accounts"))
async def cmd_accounts(m: Message):
    if m.from_user.id != ADMIN_ID:
        return
    accs = db.list_accounts()
    if not accs:
        await m.answer("Список аккаунтов пуст. Добавьте: /addacc email : pass : token")
        return
    busy = {r["account_id"] for r in db.all_active_rentals()}
    lines = []
    for a in accs:
        mark = "🟢 св" if a["id"] not in busy else "🔴 зан"
        tok = "✅token" if a["session_token"] else "⚠️нет token"
        lines.append(f"{mark} #{a['id']} {a['email']} [{tok}]")
    await m.answer("\n".join(lines))


@router.message(Command("rentals"))
async def cmd_rentals(m: Message):
    if m.from_user.id != ADMIN_ID:
        return
    rows = db.all_active_rentals()
    if not rows:
        await m.answer("Активных аренд нет.")
        return
    lines = []
    for r in rows:
        left = fmt_left(r["ends_at"] - time.time())
        acc = db.account_by_id(r["account_id"])
        lines.append(f"tg:{r['tg_id']} → {acc['email'] if acc else '?'} | ⏳{left}")
    await m.answer("\n".join(lines))


@router.message(Command("extend"))
async def cmd_extend(m: Message, command: CommandObject):
    if m.from_user.id != ADMIN_ID:
        return
    # /extend <tg_id> <minutes>
    try:
        tg_id, mins = command.args.split()
        rental = db.active_rental(int(tg_id))
        db.extend_rental(rental["id"], int(mins))
        await m.answer(f"✅ Аренда продлена на {mins} мин")
    except Exception:
        await m.answer("Формат: /extend <tg_id> <минуты>")


# ---------------------------------------------------------------- matching

async def try_match_pending(funpay_nick: str, tg_id: int):
    """После /link — проверяем, нет ли необработанного заказа этого покупателя."""
    for order_id, info in list(pending_orders.items()):
        buyer = info.get("buyer") or {}
        if str(buyer.get("name", "")).lower() == funpay_nick:
            del pending_orders[order_id]
            await start_rental(order_id, info, tg_id)


pending_orders: dict[str, dict] = {}  # заказы, ждущие привязки покупателя


async def start_rental(order_id: str, info: dict, tg_id: int):
    buyer = info.get("buyer") or {}
    offer_id = info.get("offer_id")
    minutes = rent_minutes_for_offer(offer_id)

    acc = db.free_account()
    if not acc:
        msg = ("⚠️ Все аккаунты заняты. Ваш заказ принят в очередь — "
               "напишите /code позже, как только освободится аккаунт.")
        await bot.send_message(tg_id, msg)
        await fp.send_message(order_id, "Все аккаунты временно заняты, ожидайте освобождения.")
        pending_orders[order_id] = info  # повторим позже в watcher
        return

    db.create_rental(tg_id, acc["id"], minutes, funpay_order_id=order_id)
    await bot.send_message(
        tg_id,
        "🎉 Оплата получена! Аренда активирована.\n"
        f"⏳ Длительность: {minutes // 60 if minutes % 60 == 0 else minutes} "
        f"{'ч' if minutes % 60 == 0 else 'мин'}.\n"
        "Отправьте /code чтобы получить данные для входа.",
    )
    site_msg = (
        "Здравствуйте! Спасибо за покупку 🙏\n"
        f"Ваша аренда на {minutes} мин активирована.\n"
        "Все данные для входа выданы в Telegram-боте (@ваш_бот) командой /code.\n"
        "Если вы ещё не привязали ник — напишите боту /link ваш_ник."
    )
    await fp.send_message(order_id, site_msg)
    await notify_admin(f"🆕 Заказ {order_id}: аренда {minutes} мин → tg {tg_id}, acc {acc['email']}")


# ---------------------------------------------------------------- watchers

async def funpay_watcher():
    """Опрос новых заказов на FunPay."""
    global known_orders
    first = True
    while True:
        try:
            current = set(await fp.get_order_ids_from_chats())
            if first:
                known_orders = current
                first = False
            else:
                new = current - known_orders
                known_orders |= new
                for order_id in new:
                    asyncio.create_task(handle_new_order(order_id))
        except Exception as e:
            log.error("funpay_watcher: %s", e)
        await asyncio.sleep(FUNPAY_POLL_INTERVAL)


async def handle_new_order(order_id: str):
    try:
        info = await fp.get_order_info(order_id)
    except Exception as e:
        log.error("order info %s: %s", order_id, e)
        return
    buyer = info.get("buyer") or {}
    nick = str(buyer.get("name", "")).lower()
    log.info("New order %s buyer=%s offer=%s", order_id, nick, info.get("offer_id"))

    if not db.mark_order_seen(order_id):
        return  # уже обрабатывали

    tg_id = tg_by_funpay_name.get(nick)
    if not tg_id:
        # ищем в БД
        with db.db() as c:
            row = c.execute("SELECT tg_id FROM users WHERE lower(funpay_user)=?", (nick,)).fetchone()
            tg_id = row["tg_id"] if row else None

    if tg_id:
        await start_rental(order_id, info, tg_id)
    else:
        pending_orders[order_id] = info
        await fp.send_message(
            order_id,
            "Спасибо за покупку! Для автоматической выдачи доступа перейдите в наш "
            "Telegram-бот и выполните команду /link ваш_ник_на_funpay",
        )
        await notify_admin(f"⏳ Заказ {order_id} ({nick}) ждёт привязки Telegram.")


async def expiry_watcher():
    """Проверяет истёкшие аренды: отзыв сессии, уведомления."""
    while True:
        try:
            for r in db.expired_rentals():
                acc = db.account_by_id(r["account_id"])
                revoked = False
                if acc and acc["session_token"]:
                    revoked = await revoke_session(acc["session_token"])
                db.deactivate_rental(r["id"])

                await bot.send_message(
                    r["tg_id"],
                    "⛔ Время вашей аренды истекло. Сессия отозвана, доступ закрыт.\n"
                    "Продлить или купить заново: наш магазин на FunPay.",
                )
                if r["funpay_order_id"]:
                    await fp.send_message(
                        r["funpay_order_id"],
                        "⌛ Срок аренды истёк — доступ к аккаунту закрыт (сессия отозвана).\n"
                        "Спасибо за покупку! Будем рады видеть вас снова. "
                        "Если всё было хорошо — будем благодарны за отзыв 😉",
                    )
                await notify_admin(
                    f"⌛ Аренда #{r['id']} завершена (tg {r['tg_id']}). "
                    f"Отзыв сессии: {'OK' if revoked else 'НЕ УДАЛОСЬ — проверьте вручную!'}"
                )
        except Exception as e:
            log.error("expiry_watcher: %s", e)
        await asyncio.sleep(15)


# ---------------------------------------------------------------- main

async def main():
    db.init_db()
    # восстановление привязок из БД
    with db.db() as c:
        for row in c.execute("SELECT tg_id, funpay_user FROM users WHERE funpay_user != ''"):
            tg_by_funpay_name[row["funpay_user"].lower()] = row["tg_id"]
        for row in c.execute("SELECT order_id FROM seen_orders"):
            known_orders.add(row["order_id"])

    log.info("Bot starting...")
    await asyncio.gather(
        funpay_watcher(),
        expiry_watcher(),
        dp.start_polling(bot),
    )


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    finally:
        asyncio.run(fp.close())
