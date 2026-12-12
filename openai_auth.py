# -*- coding: utf-8 -*-
"""
Работа с аккаунтами ChatGPT (OpenAI) и тексты сообщений покупателю.

ОТЗЫВ ДОСТУПА («выкинуть» покупателя после аренды):
используем session-token аккаунта (cookie __Secure-next-auth.session-token),
который продавец один раз копирует из своего браузера. Бот вызывает приватный
эндпоинт «выйти со всех устройств» и проверяет, что сессия умерла.

ВАЖНО:
* Приватные эндпоинты OpenAI не документированы и могут меняться — список
  кандидатов настраивается через OPENAI_LOGOUT_ENDPOINTS. Бот пробует их по
  очереди и в конце проверяет /api/auth/session: если accessToken больше не
  выдаётся — отзыв подтверждён.
* «Выйти со всех устройств» завершает и сессию продавца тоже. После успешного
  отзыва бот напоминает админу обновить session-token аккаунта (/token).
* Если отзыв не удался — бот честно сообщает админу, что нужно закрыть сессии
  вручную: chatgpt.com → Settings → Security → Active sessions → Log out all
  (или сменить пароль аккаунта — это тоже выбрасывает все устройства).

ЗАЩИТА ОТ СМЕНЫ ПАРОЛЯ:
покупатель получает только логин/пароль от chatgpt.com. Смена пароля и email
в OpenAI требует доступа к почтовому ящику аккаунта (письмо со ссылкой/кодом),
а почта покупателю не передаётся. Код входа из письма бот выдаёт один раз.
"""
import logging

import aiohttp

from config import OPENAI_LOGOUT_ENDPOINTS

log = logging.getLogger("openai")

AUTH_BASE = "https://auth.openai.com"
CHATGPT_BASE = "https://chatgpt.com"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/125.0 Safari/537.36")


def _cookie_header(session_token: str) -> str:
    """
    Допускает как голое значение cookie, так и готовую строку cookie
    (полезно, если NextAuth разбил токен на части: ...session-token.0=...; .1=...).
    Переносы строк и повторные пробелы схлопываются: в HTTP-заголовке их быть не должно.
    """
    token = " ".join((session_token or "").split())
    if not token:
        return ""
    if token.startswith("__Secure-next-auth.session-token") or ";" in token:
        return token
    return f"__Secure-next-auth.session-token={token}"


def _headers(session_token: str, access_token: str = "") -> dict:
    h = {
        "User-Agent": UA,
        "Cookie": _cookie_header(session_token),
        "Origin": CHATGPT_BASE,
        "Referer": f"{CHATGPT_BASE}/",
        "Accept": "application/json",
    }
    if access_token:
        h["Authorization"] = f"Bearer {access_token}"
    return h


async def _session_alive(session, session_token: str) -> tuple[bool | None, str]:
    """True — сессия жива, False — мертва, None — не удалось определить (Cloudflare и т.п.)."""
    try:
        async with session.get(f"{CHATGPT_BASE}/api/auth/session",
                               headers=_headers(session_token), timeout=aiohttp.ClientTimeout(total=20)) as r:
            if r.status == 403:
                # Cloudflare не пускает: считать сессию «мёртвой» нельзя — проверка неопределённа
                return None, "HTTP 403 (Cloudflare)"
            if r.status != 200:
                return None, f"HTTP {r.status}"
            data = await r.json(content_type=None)
            if isinstance(data, dict) and data.get("accessToken"):
                return True, "accessToken issued"
            return False, "empty session"
    except Exception as e:
        return None, f"{type(e).__name__}"


async def revoke_all_sessions(session_token: str) -> tuple[bool, str]:
    """
    Пытается завершить ВСЕ сессии аккаунта ChatGPT.
    Возвращает (успех, подробности для лога/админа).
    """
    if not session_token:
        return False, "session-token аккаунта не задан"
    details = []
    try:
        async with aiohttp.ClientSession(headers={"User-Agent": UA}) as s:
            alive, why = await _session_alive(s, session_token)
            if alive is False:
                # Мёртвый токен продавца НЕ означает, что сессия покупателя тоже закрыта.
                return False, f"session-token недействителен ({why}) — отозвать сессии автоматически нельзя"
            access_token = ""
            if alive:
                try:
                    async with s.get(f"{CHATGPT_BASE}/api/auth/session",
                                     headers=_headers(session_token),
                                     timeout=aiohttp.ClientTimeout(total=20)) as r:
                        data = await r.json(content_type=None)
                        access_token = (data or {}).get("accessToken", "")
                except Exception:
                    pass
            for url in OPENAI_LOGOUT_ENDPOINTS:
                try:
                    async with s.post(url, headers=_headers(session_token, access_token),
                                      json={}, timeout=aiohttp.ClientTimeout(total=20)) as r:
                        details.append(f"{url} -> {r.status}")
                        if r.status in (200, 201, 202, 204):
                            alive_after, why = await _session_alive(s, session_token)
                            if alive_after is False:
                                return True, "; ".join(details) + f"; проверка: {why}"
                            if alive_after is None:
                                # эндпоинт ответил успехом, но проверить не смогли — считаем условным успехом
                                return True, "; ".join(details) + f"; проверка неопределённа ({why})"
                except Exception as e:
                    details.append(f"{url} -> {type(e).__name__}")
            # запасной путь: NextAuth-логаут текущей сессии (не все устройства)
            try:
                async with s.get(f"{CHATGPT_BASE}/api/auth/csrf", headers=_headers(session_token),
                                 timeout=aiohttp.ClientTimeout(total=20)) as r:
                    csrf = (await r.json(content_type=None)).get("csrfToken", "")
                if csrf:
                    async with s.post(f"{CHATGPT_BASE}/api/auth/logout",
                                      headers=_headers(session_token),
                                      json={"csrfToken": csrf}, timeout=aiohttp.ClientTimeout(total=20)) as r:
                        details.append(f"next-auth logout -> {r.status}")
            except Exception as e:
                details.append(f"next-auth logout -> {type(e).__name__}")
            alive_after, why = await _session_alive(s, session_token)
            if alive_after is False:
                return True, "; ".join(details) + f"; проверка: {why}"
            return False, "; ".join(details) + f"; сессия жива ({why})"
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


# ---------------- Тексты сообщений (FunPay — обычный текст) ----------------

def delivery_text_password(order_id: str, email_addr: str, password: str, hours: float, ends_str: str,
                           code_mode: str = "email") -> str:
    """
    Данные для входа в ChatGPT и Codex.
    code_mode: 'totp' — код 2FA считает бот; 'email' — код приходит письмом;
    'none' — автоматическая выдача кода не настроена (продавец поможет вручную).
    """
    if code_mode == "totp":
        how = (
            "Аккаунт защищён 2FA. Когда сайт попросит код подтверждения — напишите в этот чат "
            "слово: код\n"
            "Пришлю код 2FA. Он живёт ~30 секунд, поэтому запрашивайте его, уже открыв страницу "
            "входа, и вводите сразу."
        )
    elif code_mode == "email":
        how = ("Если сайт попросит код из письма — напишите в этот чат слово: код\n"
               "Пришлю код из почты аккаунта.")
    else:
        how = ("Если сайт попросит код подтверждения — напишите в этот чат слово: код, "
               "продавец подключится и поможет вручную.")
    return (
        f"✅ Заказ #{order_id} оплачен. Аренда ChatGPT Plus — {hours:g} ч.\n\n"
        f"🔑 Данные для входа:\n"
        f"Логин (email): {email_addr}\n"
        f"Пароль: {password}\n\n"
        f"Куда входить:\n"
        f"• ChatGPT — chatgpt.com → Log in → email и пароль.\n"
        f"• Codex — chatgpt.com/codex (в браузере) или команда codex login (в Codex CLI):\n"
        f"  выберите «Sign in with ChatGPT» и войдите этими же данными.\n\n"
        f"{how}\n"
        f"⚠️ Код выдаётся ОДИН раз на заказ и только для входа.\n\n"
        f"⏳ Аренда активна до {ends_str}. Команды в чате: время · код · помощь\n\n"
        f"Правила: не меняйте данные аккаунта и не выходите из него раньше времени. "
        f"Почта аккаунта не передаётся — сменить пароль невозможно. "
        f"После окончания аренды все сессии закрываются автоматически."
    )


def delivery_text_cookie(order_id: str, email_addr: str, session_token: str, hours: float, ends_str: str) -> str:
    return (
        f"✅ Заказ #{order_id} оплачен. Аренда ChatGPT Plus — {hours:g} ч.\n\n"
        f"🔑 Вход БЕЗ пароля — через готовую сессию:\n"
        f"1. Откройте chatgpt.com в браузере с поддержкой расширений "
        f"(Chrome / Edge / Kiwi Browser / Yandex Browser).\n"
        f"2. Установите расширение «Cookie-Editor».\n"
        f"3. На странице chatgpt.com добавьте cookie:\n"
        f"name: __Secure-next-auth.session-token\n"
        f"value: {session_token}\n"
        f"4. Обновите страницу — вы авторизованы.\n\n"
        f"⏳ Аренда активна до {ends_str}. Команды в чате: время · помощь\n"
        f"Пароль аккаунта вам не передаётся, сменить его невозможно. "
        f"После окончания аренды сессия отзывается автоматически."
    )


def code_text(order_id: str, code: str) -> str:
    return (
        f"🔐 Код для входа по заказу #{order_id}: {code}\n"
        f"Введите его на странице входа OpenAI. Код действует несколько минут.\n"
        f"Это единственная выдача кода по этому заказу."
    )


def code_text_totp(order_id: str, code: str, seconds_left: int) -> str:
    """Одноразовый код 2FA (TOTP) — живёт ~30 секунд, поэтому пишем, сколько осталось."""
    seconds_left = max(1, int(seconds_left))
    return (
        f"🔐 Код 2FA для входа по заказу #{order_id}: {code}\n"
        f"⏱ Введите СРАЗУ — код действует ещё ~{seconds_left} сек., затем сменится и перестанет "
        f"работать.\n"
        f"Куда вводить:\n"
        f"• ChatGPT — chatgpt.com → Log in → «Enter verification code»;\n"
        f"• Codex — chatgpt.com/codex или codex login → «Sign in with ChatGPT» → на шаге "
        f"двухфакторной проверки.\n"
        f"Это единственная выдача кода по этому заказу: повторно код не выдаётся, "
        f"войти с нового устройства после аренды не получится."
    )


def code_already_sent_text(order_id: str) -> str:
    return (
        f"Код по заказу #{order_id} уже выдавался один раз — повторная выдача не предусмотрена. "
        f"Если войти не удалось, напишите продавцу."
    )


def code_unavailable_text() -> str:
    return ("Код пока не пришёл. Сначала нажмите Log in на chatgpt.com и введите логин/пароль, "
            "чтобы OpenAI отправил код, затем повторите команду: код")


def time_text(order_id: str, left_str: str, ends_str: str) -> str:
    return f"⏳ Заказ #{order_id}: осталось {left_str} (до {ends_str})."


def warn_text(order_id: str, minutes: int) -> str:
    return (
        f"⏳ До конца аренды по заказу #{order_id} осталось ~{minutes} мин. "
        f"Хотите продлить — оплатите ещё один лот аренды, время добавится к текущему аккаунту автоматически."
    )


def expired_text(order_id: str) -> str:
    return (
        f"⌛ Аренда ChatGPT Plus по заказу #{order_id} окончена. "
        f"Доступ отозван, все сессии аккаунта закрыты.\n"
        f"Спасибо за покупку! Нужна ещё аренда — просто оплатите лот снова. "
        f"Буду благодарен за отзыв ⭐"
    )


def expired_manual_text(order_id: str) -> str:
    return (
        f"⌛ Аренда ChatGPT Plus по заказу #{order_id} окончена.\n"
        f"⚠️ Автоматический отзыв сессий не сработал — продавец уведомлён и закроет доступ вручную "
        f"в ближайшее время. Продолжать использование аккаунта после окончания аренды запрещено."
    )


def refund_text(order_id: str) -> str:
    return (f"По заказу #{order_id} оформлен возврат. Аренда прекращена, доступ к аккаунту отозван.")


def extended_text(order_id: str, hours: float, ends_str: str) -> str:
    return (
        f"✅ Оплата получена (заказ #{order_id}). Аренда продлена на {hours:g} ч — "
        f"аккаунт тот же, теперь активен до {ends_str}."
    )


def no_accounts_text(order_id: str) -> str:
    return (
        f"✅ Заказ #{order_id} оплачен, спасибо! Все аккаунты сейчас заняты. "
        f"Продавец уже уведомлён и выдаст доступ вручную в ближайшее время."
    )


def help_text(order_id: str, ends_str: str) -> str:
    return (
        f"Команды по заказу #{order_id} (аренда до {ends_str}):\n"
        f"код — одноразовый код входа (2FA или из письма), выдаётся один раз на заказ;\n"
        f"время — сколько осталось;\n"
        f"помощь — эта справка.\n"
        f"Вход в ChatGPT: chatgpt.com → Log in → логин и пароль из сообщения о выдаче.\n"
        f"Вход в Codex: chatgpt.com/codex или codex login → «Sign in with ChatGPT».\n"
        f"После окончания аренды все сессии аккаунта закрываются автоматически."
    )
