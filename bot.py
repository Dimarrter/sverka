# -*- coding: utf-8 -*-
"""
FastGoMarket · FunPay-автовыдача аренды ChatGPT Plus + Telegram-панель админа.

Что делает бот:
  * слушает FunPay (FunPayAPI): новый оплаченный заказ аренды -> мгновенная выдача
    логина/пароля (или cookie-сессии) в чат покупателя и запуск таймера;
  * команда «код» в чате FunPay -> ОДНОРАЗОВАЯ выдача кода входа в ChatGPT/Codex:
      - аккаунт с 2FA: код считается ботом по ключу из строки
        email|пароль_от_chatgpt|ключ_для_2fa.cn (TOTP, RFC 6238, см. totp.py);
      - аккаунт без 2FA: код достаётся из письма OpenAI по IMAP;
  * за N минут до конца — предупреждение; в конце — отзыв всех сессий ChatGPT
    («выйти со всех устройств») и сообщение «аренда окончена» в чат FunPay;
  * возврат заказа -> досрочное завершение с отзывом доступа;
  * Telegram (необязательно): каталог, учёт аккаунтов, ручные команды админа
    (/addacc, /totp, /token, /rotate, /code, /end, /deliver, /resend, /release, /revoke, /proxy, /stats…).

Запуск: python bot.py  (настройки в .env / .enc, список аккаунтов в accounts.txt).
"""
import asyncio
import logging
import re
import time
from html import escape

import aiohttp
from aiogram import Bot, Dispatcher, F, Router
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command, CommandObject, CommandStart
from aiogram.types import CallbackQuery, InlineKeyboardButton, InlineKeyboardMarkup, Message

import db
import engine as engine_mod
import openai_auth as oa
import totp
from config import (
    ACCOUNTS_FILE, ADMIN_ID, BOT_TOKEN, FUNPAY_GOLDEN_KEY, FUNPAY_POLL_INTERVAL,
    FUNPAY_USER_AGENT, TELEGRAM_PROXY, WARN_BEFORE_MINUTES,
)
from funpay import FunPayWorker
from runner_diagnostic import RunnerDiagnostic

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("bot")
logging.getLogger("FunPayAPI.runner").addFilter(RunnerDiagnostic())

# ---------------- уведомления админу ----------------

_loop: asyncio.AbstractEventLoop | None = None
bot: Bot | None = None
if BOT_TOKEN:
    bot = Bot(token=BOT_TOKEN, session=AiohttpSession(proxy=TELEGRAM_PROXY))
dp = Dispatcher()
router = Router()
dp.include_router(router)


def notify_admin(text_html: str):
    """Потокобезопасно: вызывается из FunPay-потока и таймеров."""
    log.info("ADMIN: %s", re.sub(r"<[^>]+>", "", text_html))
    if bot is None or _loop is None or not ADMIN_ID:
        return
    try:
        asyncio.run_coroutine_threadsafe(
            bot.send_message(ADMIN_ID, text_html, parse_mode="HTML", disable_web_page_preview=True),
            _loop,
        )
    except Exception as e:
        log.warning("notify_admin failed: %s", e)


worker = FunPayWorker(engine=None, notify_admin=notify_admin)  # engine подставим ниже
engine = engine_mod.RentalEngine(notify_admin=notify_admin, send_funpay=worker.send,
                                 resolve_chat=worker.resolve_chat)
worker.engine = engine

pending_input = None

PROFILE = "https://funpay.com/users/22108625/"
OFFERS = {
    "82706264": "Пустой инвентарь",
    "82720825": "Украина",
}
PRICE_PER_HOUR = 70

RENTAL_CARDS = {
    "gpt1": ("1 час", "Разобрать один вопрос или отредактировать короткий текст."),
    "gpt2": ("2 часа", "Подготовить план выступления и тезисы для слайдов."),
    "gpt3": ("3 часа", "Разобрать учебную тему и потренироваться на примерах."),
    "gpt4": ("4 часа", "Поработать над проектом от первого наброска до разбора деталей."),
    "gpt5": ("5 часов", "Собрать материалы, написать черновик и вычитать готовую работу."),
}


def button(label, page):
    return InlineKeyboardButton(text=label, callback_data="shop:" + page)


def link(label, url):
    return InlineKeyboardButton(text=label, url=url)


def fmt_left(seconds: float) -> str:
    return engine_mod.fmt_left(seconds)


async def prices():
    headers = {"User-Agent": FUNPAY_USER_AGENT, "Accept-Language": "ru,en;q=0.8"}
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=6),
                                     headers=headers) as session:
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


def rental_card(page):
    duration, example = RENTAL_CARDS[page]
    hours = int(page[-1])
    price = hours * PRICE_PER_HOUR
    free = db.free_accounts_count()
    avail = (f"🟢 <b>Аренда доступна</b> · свободных аккаунтов: {free}" if free
             else "🔴 <b>Все аккаунты сейчас заняты</b> — загляните позже")
    text = (
        "<b>✦ ChatGPT Plus</b>   ·   Аренда аккаунта\n\n"
        f"<blockquote><b>{duration}   ·   {price} ₽</b>\n{example}</blockquote>\n\n"
        f"{avail}\n\n"
        "Оплата и выдача — на FunPay. После оплаты бот сразу пришлёт данные в чат заказа.\n"
        "Команды в чате FunPay: <b>код</b> (один раз), <b>время</b>, <b>помощь</b>."
    )
    tabs = []
    for h, key in enumerate(RENTAL_CARDS, start=1):
        label = f"● {h} ч" if page == key else f"{h} ч"
        tabs.append(button(label, key))
    return text, [tabs, [link("Купить на FunPay ↗", PROFILE)], [button("‹ Каталог", "catalog")]]


async def screen(page, user, admin):
    rows = []
    now = time.time()
    if page == "home":
        text = "<b>FastGoMarket</b>\n\nВыберите товар или откройте свои покупки на FunPay."
        rows = [[button("🛍 Каталог", "catalog")],
                [link("Мои покупки ↗", "https://funpay.com/orders/"), button("Помощь", "help")]]
        if admin:
            rows += [[button("📦 Аккаунты", "stock"), button("＋ Добавить аккаунт", "add")],
                     [button("⏳ Активные аренды", "active"), button("📊 Статистика", "stats")],
                     [button("📡 Связь с FunPay", "health"), button("🌐 Путь до OpenAI", "openai")]]
    elif page == "help":
        text = ("<b>Помощь с заказом</b>\n\nАренда выдаётся автоматически в чате заказа на FunPay "
                "сразу после оплаты. Команды в чате: код · время · помощь.\n"
                "Если что-то пошло не так — откройте «Мои покупки», выберите заказ и напишите продавцу.")
        rows = [[link("Мои покупки ↗", "https://funpay.com/orders/")], [link("Профиль продавца ↗", PROFILE)]]
    elif page == "catalog":
        text = "<b>FastGoMarket  ·  Каталог</b>\n\nВыберите раздел для просмотра товаров."
        rows = [[button("✦ ChatGPT Plus · Аренда 1–5 ч", "gpt1")],
                [button("🎮 CS2 Prime · Покупка", "cs2")]]
    elif page in RENTAL_CARDS:
        text, rows = rental_card(page)
    elif page == "cs2" or page in OFFERS:
        try:
            available = await prices()
        except (aiohttp.ClientError, TimeoutError, ValueError):
            text = "Не удалось обновить цены. Посмотрите предложения в профиле продавца."
            rows = [[link("FastGoMarket ↗", PROFILE)], [button("Повторить", page)]]
        else:
            if page == "cs2":
                text = "<b>Каталог  ·  CS2 Prime</b>\n\n" + ("Выберите вариант." if available else "Сейчас нет доступных вариантов.")
                rows = [[button(f"{OFFERS[key]} · {price}", key)] for key, price in available.items()]
                rows.append([button("Обновить цены", "cs2"), button("‹ Каталог", "catalog")])
            else:
                if page in available:
                    text = (f"<b>🎮 CS2 Prime</b>\n{OFFERS[page]}\n\n"
                            f"<b>{available[page]}</b>\n\nПолный доступ · Продажа\n"
                            f"Продавец — FastGoMarket\n\n<i>Итоговую стоимость проверьте на FunPay.</i>")
                    rows = [[link("Открыть товар на FunPay ↗", f"https://funpay.com/lots/offer?id={page}")]]
                else:
                    text = "Товар сейчас недоступен."
                rows.append([button("‹ CS2 Prime", "cs2"), button("Помощь", "help")])
    elif page == "stock" and admin:
        text = "<b>📦 Аккаунты ChatGPT</b>\n🟢 свободен · 🔴 в аренде\n"
        for a in db.list_accounts():
            busy = a["busy_order"]
            mark = "🔴" if busy else ("🟢" if a["enabled"] else "⚪")
            if a.get("quarantined"):
                mark = "🚫"  # отзыв предыдущего доступа не подтверждён — выдача закрыта
            code = "2fa✓" if a.get("totp_secret") else ("почта✓" if a["mail_password"] else "код✗")
            tok = "token✓" if a["session_token"] else "token✗"
            line = f"{mark} {escape(a['email'])} · {a['mode']} · {code} · {tok}"
            if busy:
                line += f" · #{busy} до {engine_mod.fmt_ends(a['busy_until'])}"
            text += "\n" + line
        text += ("\n\nДобавление: <code>/addacc email|пароль_от_chatgpt|ключ_2fa.cn</code>"
                 "\nили <code>/addacc email|пароль|пароль_приложения_почты</code>"
                 "\n(можно вставить несколько строк сразу)."
                 "\nИли строками в accounts.txt и /import. Токен для отзыва: /token email token"
                 "\nКод 2FA аккаунта: /totp email · После аренды смените пароль: /rotate email пароль")
        rows = [[button("＋ Добавить", "add"), button("Обновить", "stock")], [button("Импорт accounts.txt", "import")]]
    elif page == "add" and admin:
        text = ("<b>＋ Добавление аккаунта</b>\n\nМожно вставить сразу список — один аккаунт в строке.\n\n"
                "<b>Аккаунт с 2FA</b> (код считает бот):\n"
                "<code>email|пароль_от_chatgpt|ключ_для_2fa.cn</code>\n\n"
                "<b>Аккаунт с кодом из письма</b>:\n"
                "<code>email|пароль|пароль_приложения_почты</code>\n"
                "опционально: <code>|imap_host|session_token</code>\n\n"
                "Третье поле распознаётся само: ключ 2FA — заглавные буквы/цифры 2-7 длиной 16+ "
                "(как показывает 2fa.cn). Если сомневаетесь — пометьте поле: "
                "<code>2fa:КЛЮЧ</code> или <code>mail:ПАРОЛЬ</code>.\n"
                "Код входа выдаётся покупателю <b>один раз</b> на заказ. "
                "Сообщение с данными будет удалено из чата.")
        rows = [[button("‹ Аккаунты", "stock")]]
    elif page == "active" and admin:
        rentals = db.all_active_rentals()
        text = "<b>⏳ Активные аренды</b>"
        for r in rentals:
            if r["code_sent"]:
                code_label = {"totp": "код выдан (2FA)", "email": "код выдан (письмо)"}.get(
                    r.get("code_source") or "", "код выдан")
            else:
                code_label = "код не выдан"
            text += (f"\n#{r['funpay_order_id']} · {escape(r['buyer_name'])} · {escape(r['email'])}"
                     f"\nосталось {fmt_left(r['ends_at'] - now)} · {code_label}")
            rows.append([button(f"⛔ Завершить #{r['funpay_order_id']}", "endconfirm:" + r["funpay_order_id"])])
        if not rentals:
            text += "\nАктивных аренд нет."
        rows.append([button("Обновить", "active")])
    elif page.startswith("endconfirm:") and admin:
        oid = page.split(":", 1)[1]
        text = f"Завершить аренду #{oid} сейчас и отозвать доступ?"
        rows = [[button("Да, завершить", "end:" + oid), button("Отмена", "active")]]
    elif page == "stats" and admin:
        s = db.stats()
        no_code = f" · ⚠️ без способа выдачи кода: {s['no_code_accounts']}" if s["no_code_accounts"] else ""
        text = (f"<b>📊 Статистика</b>\n\nАккаунтов: {s['accounts']} (свободно {s['free']})\n"
                f"· с ключом 2FA: {s['totp_accounts']} · с почтой: {s['mail_accounts']}{no_code}\n"
                f"Активных аренд: {s['active']}\nВсего аренд: {s['total']} · часов: {s['hours']:g}\n"
                f"Кодов выдано: {s['codes']} (2FA: {s['codes_totp']} · из письма: {s['codes_email']})\n"
                f"Отзывов сессий: ✅ {s['kicked_ok']} · ⚠️ вручную {s['kick_fail']}"
                f"\n🚫 В карантине: {s.get('quarantined', 0)} (/release email — снять, /revoke email — отозвать входом)")
        rows = [[button("Обновить", "stats")]]
    elif page == "openai" and admin:
        text = escape(await openai_report())
        rows = [[button("Обновить", "openai"), button("📡 Связь с FunPay", "health")]]
    elif page == "health" and admin:
        last = f"{int(now - worker.last_ok)} с назад" if worker.last_ok else "ещё не было"
        text = (f"<b>📡 Связь с FunPay</b>\n\nСтатус: {escape(worker.status)}\n"
                f"Последний успешный цикл: {last}\n"
                f"Свободных аккаунтов: {db.free_accounts_count()}\n"
                f"Заказов в очереди на выдачу: {db.pending_count()}\n"
                f"Проверка истёкших аренд каждые {FUNPAY_POLL_INTERVAL} с, "
                f"предупреждение за {WARN_BEFORE_MINUTES} мин.\n"
                f"OpenAI: {escape(oa.network_report())}")
        rows = [[button("Обновить", "health")]]
    elif page == "import" and admin:
        details: list = []
        added, updated = await asyncio.to_thread(
            lambda: engine_mod.RentalEngine.import_accounts_file(ACCOUNTS_FILE, details))
        delivered = await asyncio.to_thread(engine.retry_pending, True)
        text = (f"<b>Импорт accounts.txt</b>\nДобавлено: {added}, обновлено: {updated}.")
        if delivered:
            text += f"\nАвтовыдача из очереди: {', '.join('#' + o for o in delivered)}."
        if details:
            shown = details[:30]
            text += "\n\nРаспознано:\n" + "\n".join(escape(d) for d in shown)
            if len(details) > len(shown):
                text += f"\n… и ещё {len(details) - len(shown)}"
        rows = [[button("‹ Аккаунты", "stock")]]
    else:
        text = "Раздел недоступен."
    if page != "home":
        rows.append([button("⌂ Главное меню", "home")])
    return dict(text=text, parse_mode="HTML", disable_web_page_preview=True,
                reply_markup=InlineKeyboardMarkup(inline_keyboard=rows))


def is_admin(m: Message) -> bool:
    return m.chat.id == m.from_user.id == ADMIN_ID


# ---------------- команды ----------------

@router.message(CommandStart())
@router.message(Command("menu", "catalog", "help"))
async def cmd_start(m: Message, command: CommandObject):
    global pending_input
    if is_admin(m):
        pending_input = None
    page = {"catalog": "catalog", "help": "help"}.get(command.command, "home")
    if command.command == "start":
        db.upsert_user(m.from_user.id, m.from_user.username or m.from_user.full_name)
    await m.answer(**await screen(page, m.from_user.id, is_admin(m)))


@router.callback_query(F.data.startswith("shop:"))
async def navigate(query: CallbackQuery):
    await query.answer()
    if not isinstance(query.message, Message):
        return
    admin = query.message.chat.id == query.from_user.id == ADMIN_ID
    global pending_input
    page = query.data[5:]
    if page.startswith("end:") and admin:
        oid = page.split(":", 1)[1]
        result = await asyncio.to_thread(engine.admin_end, oid)
        await query.message.edit_text(escape(result), reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[[button("‹ Активные аренды", "active")]]))
        return
    if admin:
        pending_input = "add" if page == "add" else None
    view = await screen(page, query.from_user.id, admin)
    try:
        await query.message.edit_text(**view)
    except TelegramBadRequest as error:
        if "message is not modified" not in error.message:
            raise


async def add_accounts_and_report(m: Message, raw_text: str):
    """
    Добавляет аккаунты из текста (можно списком), удаляет сообщение с паролями/ключами
    и показывает, как бот распознал каждое поле: 2FA-ключ, почта, imap, token.
    """
    details: list = []
    added, updated, skipped = await asyncio.to_thread(
        lambda: engine_mod.add_accounts_text(raw_text, details))
    try:
        await m.delete()  # убираем сообщение с паролями и ключами 2FA
    except Exception:
        pass
    result = f"✅ Аккаунты: добавлено {added}, обновлено {updated}"
    if skipped:
        result += f", пропущено {skipped}"
    if added:
        delivered = await asyncio.to_thread(engine.retry_pending, True)
        if delivered:
            result += f". Автовыдача из очереди: {', '.join('#' + o for o in delivered)}"
    if details:
        shown = details[:30]
        result += "\n\nРаспознано:\n" + "\n".join(escape(d) for d in shown)
        if len(details) > len(shown):
            result += f"\n… и ещё {len(details) - len(shown)}"
    await m.answer(result[:4000], parse_mode="HTML")


@router.message(Command("addacc", "accounts", "rentals", "stats", "import", "health"))
async def admin_command(m: Message, command: CommandObject):
    global pending_input
    if not is_admin(m):
        return
    cmd = command.command
    if cmd == "addacc":
        args = (command.args or "").strip()
        if not args:
            pending_input = "add"
            await m.answer(**await screen("add", ADMIN_ID, True))
            return
        pending_input = None  # данные пришли в самой команде — режим ожидания не нужен
        await add_accounts_and_report(m, args)
        return
    pending_input = None
    page = {"accounts": "stock", "rentals": "active", "stats": "stats",
            "import": "import", "health": "health"}[cmd]
    await m.answer(**await screen(page, ADMIN_ID, True))


@router.message(Command("token"))
async def cmd_token(m: Message, command: CommandObject):
    if not is_admin(m):
        return
    parsed = engine_mod.parse_token_args(command.args or "")
    if not parsed:
        await m.answer("Формат: /token email session_token\n"
                       "Разрезанную cookie можно вставлять целиком, с пробелами:\n"
                       "/token email __Secure-next-auth.session-token.0=...; "
                       "__Secure-next-auth.session-token.1=...")
        return
    email_addr, token = parsed
    ok = db.update_account(email_addr, session_token=token)
    try:
        await m.delete()
    except Exception:
        pass
    await m.answer(("✅ Токен обновлён: " if ok else "Аккаунт не найден: ") + escape(email_addr))


@router.message(Command("totp", "otp"))
async def cmd_totp(m: Message, command: CommandObject):
    """
    Секрет 2FA (TOTP) — тот ключ, который вводят на 2fa.cn, чтобы получить код.
    /totp email        — показать текущий код аккаунта (ручная помощь покупателю);
    /totp email КЛЮЧ   — сохранить/обновить ключ;
    /totp email 123456 — проверить ключ кодом, который просит страница входа.
    """
    if not is_admin(m):
        return
    args = (command.args or "").split(None, 1)
    if not args:
        await m.answer("2FA-ключ (TOTP) — секрет, который вы вставляете на 2fa.cn, чтобы получить код.\n\n"
                       "/totp email — текущий код аккаунта\n"
                       "/totp email КЛЮЧ — сохранить/обновить ключ\n"
                       "/totp email 123456 — проверить ключ кодом со страницы входа\n\n"
                       "Аккаунт целиком: /addacc email|пароль_от_chatgpt|КЛЮЧ_2FA\n"
                       "Бот выдаёт этот код покупателю ОДИН раз на заказ.")
        return
    email_addr = args[0].strip()
    value = " ".join(args[1].split()) if len(args) > 1 else ""
    if not value or (value.isdigit() and len(value) in (6, 8)):
        result = await asyncio.to_thread(engine.admin_totp, email_addr, value)
        await m.answer(escape(result))
        return
    secret = totp.normalize_secret(value)
    if not totp.is_valid_secret(secret):
        await m.answer("Не похоже на ключ 2FA: нужны только буквы A-Z и цифры 2-7, длина от 16 "
                       "(например JBSWY3DPEHPK3PXP), либо ссылка otpauth://…\n"
                       "Если это пароль приложения почты — добавьте строкой: /addacc "
                       + escape(email_addr) + "|пароль|mail:" + escape(value))
        return
    ok = db.update_account(email_addr, totp_secret=secret)
    try:
        await m.delete()  # убираем сообщение с ключом
    except Exception:
        pass
    if not ok:
        await m.answer("Аккаунт не найден: " + escape(email_addr)
                       + "\nДобавьте целиком: /addacc " + escape(email_addr) + "|пароль|2fa:"
                       + escape(secret))
        return
    code, left = totp.fresh_code(secret, min_remaining=0, max_wait=0)
    await m.answer(f"✅ 2FA-ключ сохранён: {escape(email_addr)} · {escape(totp.describe(secret))}\n"
                   f"Текущий код: {code} (действует ещё ~{left} с)\n"
                   f"Покупателю код выдаётся один раз — по слову «код» в чате FunPay.")


@router.message(Command("rotate"))
async def cmd_rotate(m: Message, command: CommandObject):
    """Смена пароля аккаунта после аренды: новый пароль + сброс мёртвого токена + включение аккаунта."""
    if not is_admin(m):
        return
    args = (command.args or "").split(None, 1)
    if len(args) != 2:
        await m.answer("Формат: /rotate email новый_пароль — обновить пароль аккаунта и снова "
                       "включить его в выдачу. Используйте после каждой аренды, если покупатель "
                       "мог сменить пароль.")
        return
    email_addr, new_password = args[0].strip(), args[1].strip()
    ok = db.update_account(email_addr, password=new_password, session_token="", enabled=1, note="")
    if ok:
        db.set_quarantine(email_addr, False)  # смена пароля выбрасывает все сессии — доступ подтверждён
    try:
        await m.delete()
    except Exception:
        pass
    if ok:
        await m.answer(f"✅ Пароль обновлён, карантин снят, аккаунт снова в выдаче: {escape(email_addr)}.\n"
                       f"Не забудьте также обновить session-token: /token {escape(email_addr)} <token>")
    else:
        await m.answer("Аккаунт не найден: " + escape(email_addr))


@router.message(Command("release", "unquarantine"))
async def cmd_release(m: Message, command: CommandObject):
    """Снять карантин вручную: админ подтверждает, что доступ покупателя закрыт."""
    if not is_admin(m):
        return
    email_addr = (command.args or "").strip()
    if not email_addr:
        await m.answer("Формат: /release email — снять карантин (только если вы вручную закрыли "
                       "все сессии/сменили пароль покупателю).\n"
                       "/revoke email — бот сам войдёт в аккаунт по логину/паролю и отзовёт все сессии.")
        return
    result = await asyncio.to_thread(engine.admin_release, email_addr)
    await m.answer(escape(result))


@router.message(Command("revoke"))
async def cmd_revoke(m: Message, command: CommandObject):
    """Ручной запуск фолбэка: вход в аккаунт по логину/паролю → «выйти со всех устройств»."""
    if not is_admin(m):
        return
    email_addr = (command.args or "").strip()
    if not email_addr:
        await m.answer("Формат: /revoke email — бот войдёт в аккаунт по логину/паролю (код 2FA "
                       "возьмёт из TOTP-ключа или письма), закроет ВСЕ сессии и снимет карантин.")
        return
    await m.answer("Пытаюсь войти и отозвать все сессии…")
    result = await asyncio.to_thread(engine.admin_revoke, email_addr)
    await m.answer(escape(result))


@router.message(Command("proxy", "openai"))
async def cmd_proxy(m: Message, command: CommandObject):
    """Проверка пути до OpenAI: напрямую и через OPENAI_PROXY (секреты не показываются)."""
    if not is_admin(m):
        return
    await m.answer(escape(await openai_report()))


async def openai_report() -> str:
    """Один сетевой чат-запрос к chatgpt.com — только для админской диагностики."""
    try:
        return await asyncio.wait_for(oa.probe_openai(), timeout=90)
    except asyncio.TimeoutError:
        return ("Проверка не завершилась за 90 с: ни прямой путь, ни прокси не ответили. "
                "Сервер не имеет доступа к chatgpt.com — нужен рабочий OPENAI_PROXY.")
    except Exception as e:
        return f"Проверка не выполнена: {type(e).__name__}: {e}"


@router.message(Command("mode"))
async def cmd_mode(m: Message, command: CommandObject):
    if not is_admin(m):
        return
    args = (command.args or "").split()
    if len(args) != 2 or args[1] not in ("password", "cookie"):
        await m.answer("Формат: /mode email password|cookie")
        return
    ok = db.update_account(args[0], mode=args[1])
    await m.answer(("✅ Режим выдачи обновлён: " if ok else "Аккаунт не найден: ") + escape(args[0]))


@router.message(Command("removeacc"))
async def cmd_removeacc(m: Message, command: CommandObject):
    if not is_admin(m):
        return
    email_addr = (command.args or "").strip()
    ok = db.remove_account(email_addr)
    await m.answer(("✅ Удалён: " if ok else "Не удалён (нет такого или в аренде): ") + escape(email_addr))


@router.message(Command("deliver"))
async def cmd_deliver(m: Message, command: CommandObject):
    if not is_admin(m):
        return
    oid = (command.args or "").strip().lstrip("#")
    if not oid:
        await m.answer("Формат: /deliver ORDER_ID — ручная автовыдача по заказу FunPay.")
        return
    order = await asyncio.to_thread(worker.fetch_order, oid)
    if not order:
        await m.answer("Не удалось получить заказ с FunPay. Проверьте ID и соединение.")
        return
    result = await asyncio.to_thread(engine.on_new_order, order, True)
    await m.answer(f"Заказ #{escape(oid)}: {escape(result)}")


@router.message(Command("end"))
async def cmd_end(m: Message, command: CommandObject):
    if not is_admin(m):
        return
    oid = (command.args or "").strip().lstrip("#")
    result = await asyncio.to_thread(engine.admin_end, oid)
    await m.answer(escape(result))


@router.message(Command("code"))
async def cmd_code(m: Message, command: CommandObject):
    if not is_admin(m):
        return
    oid = (command.args or "").strip().lstrip("#")
    result = await asyncio.to_thread(engine.admin_send_code, oid)
    await m.answer(escape(result))


@router.message(Command("resend"))
async def cmd_resend(m: Message, command: CommandObject):
    """Повторно отправить данные аккаунта в чат FunPay, если первое сообщение не дошло."""
    if not is_admin(m):
        return
    oid = (command.args or "").strip().lstrip("#")
    if not oid:
        await m.answer("Формат: /resend ORDER_ID — повторно отправить данные аккаунта "
                       "в чат FunPay (если сообщение о выдаче не дошло до покупателя).")
        return
    result = await asyncio.to_thread(engine.admin_resend, oid)
    await m.answer(escape(result))


@router.message(F.text)
async def admin_input(m: Message):
    global pending_input
    if not is_admin(m) or not pending_input or m.text.startswith("/"):
        return
    if pending_input == "add":
        pending_input = None
        await add_accounts_and_report(m, m.text.strip())


# ---------------- фоновые задачи ----------------

async def rental_watcher():
    while True:
        try:
            await asyncio.to_thread(engine.tick)
        except Exception:
            log.exception("rental_watcher error")
        await asyncio.sleep(FUNPAY_POLL_INTERVAL)


async def main():
    global _loop
    if not FUNPAY_GOLDEN_KEY:
        raise SystemExit("Запуск остановлен: FUNPAY_GOLDEN_KEY не задан.")
    db.init_db()
    examples = {"example@gmail.com", "codex@mail.ru", "example@mail.ru", "example2@gmail.com"}
    data = ACCOUNTS_FILE.read_text(encoding="utf-8-sig").lower() if ACCOUNTS_FILE.is_file() else ""
    if any(email in data or db.account_by_email(email) for email in examples):
        raise SystemExit("Запуск остановлен: в файле или базе есть демонстрационные аккаунты. Проверьте оба источника.")
    added, updated = engine_mod.RentalEngine.import_accounts_file(ACCOUNTS_FILE)
    log.info("Аккаунты: +%s новых, %s обновлено. Свободно: %s", added, updated, db.free_accounts_count())
    _loop = asyncio.get_running_loop()
    worker.start()
    if bot is not None:
        watcher = asyncio.create_task(rental_watcher())
        try:
            await dp.start_polling(bot, close_bot_session=False)
        finally:
            watcher.cancel()
            worker.stop()
            await asyncio.gather(watcher, return_exceptions=True)
            await bot.session.close()
    else:
        log.info("BOT_TOKEN не задан — работаю только на FunPay (без Telegram-панели).")
        try:
            while True:
                await asyncio.to_thread(engine.tick)
                await asyncio.sleep(FUNPAY_POLL_INTERVAL)
        except (KeyboardInterrupt, asyncio.CancelledError):
            worker.stop()


if __name__ == "__main__":
    try:
        from contextlib import ExitStack
        import sys

        with ExitStack() as cleanup:
            if sys.platform == "win32":
                import ctypes
                set_state = ctypes.windll.kernel32.SetThreadExecutionState
                set_state.argtypes = [ctypes.c_uint]
                set_state.restype = ctypes.c_uint
                continuous = 0x80000000
                system_required = 0x00000001
                if set_state(continuous | system_required):
                    cleanup.callback(set_state, continuous)
                else:
                    log.warning("Windows denied the request to prevent idle sleep")
            asyncio.run(main())
    except KeyboardInterrupt:
        pass
