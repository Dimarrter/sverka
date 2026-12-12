# -*- coding: utf-8 -*-
"""
Работа с аккаунтами ChatGPT (OpenAI).

ДВА ПОДХОДА:

1) "Вариант проще" (рекомендуемый, реализован здесь):
   Вместо передачи логина/пароля (которые покупатель может поменять) выдаём
   покупателю СЕССИОННУЮ COOKIE (session-token) — готовый авторизованный вход
   в chatgpt.com. Покупатель не знает пароль и не может его сменить.
   По истечении аренды мы отзываем сессию на стороне OpenAI
   (logout со всех устройств), и кука перестаёт работать -> повторно зайти
   без новой покупки невозможно.

2) Логин+пароль + одноразовый код:
   Если у аккаунта включён 2FA/email-код, бот умеет принимать letter/код
   (заглушка под ваш почтовый ящик — см. fetch_login_code).

Отзыв сессии выполняется через эндпоинты auth.openai.com с той же сессионной
кукой: /api/auth/logout (завершает текущую сессию) + обесценивание refresh.
Если OpenAI изменит приватные эндпоинты — резервный способ: сменить пароль
аккаунта из админ-панели (это выбрасывает все сессии). Функция
revoke_session tries the API path and reports success/failure so the operator
can fall back to a manual password change.
"""
import logging

import aiohttp

log = logging.getLogger("openai")

AUTH_BASE = "https://auth.openai.com"
CHATGPT_BASE = "https://chatgpt.com"


async def revoke_session(session_token: str) -> bool:
    """
    Пытается завершить сессию ChatGPT по session-token куке.
    Возвращает True, если запрос прошёл успешно.
    """
    if not session_token:
        return False
    headers = {
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36"),
        "Cookie": f"__Secure-next-auth.session-token={session_token}",
        "Origin": CHATGPT_BASE,
        "Referer": f"{CHATGPT_BASE}/",
    }
    try:
        async with aiohttp.ClientSession(headers=headers) as s:
            # 1) Стандартный NextAuth-логаут (CSRF -> logout)
            async with s.get(f"{CHATGPT_BASE}/api/auth/csrf") as r:
                csrf = ""
                if r.status == 200:
                    data = await r.json()
                    csrf = data.get("csrfToken", "")
            if csrf:
                async with s.post(
                    f"{CHATGPT_BASE}/api/auth/logout",
                    json={"csrfToken": csrf},
                ) as r:
                    log.info("logout status=%s", r.status)
                    if r.status in (200, 204):
                        return True
            # 2) Запасной вариант: прямой логаут auth.openai.com
            async with s.post(f"{AUTH_BASE}/api/auth/logout") as r:
                log.info("auth.openai.com logout status=%s", r.status)
                return r.status in (200, 204)
    except Exception as e:
        log.error("revoke_session failed: %s", e)
        return False


def build_instructions(email: str, session_token: str) -> str:
    """Инструкция покупателю: как войти через cookie (без пароля)."""
    return (
        "🔑 ВХОД В ChatGPT Plus (аренда)\n\n"
        f"Email аккаунта: <code>{email}</code>\n\n"
        "Вход БЕЗ пароля — через готовую сессию:\n"
        "1. Откройте сайт <a href=\"https://chatgpt.com\">chatgpt.com</a> (лучше браузер, "
        "где можно ставить расширения; на телефоне — Kiwi Browser / Yandex Browser).\n"
        "2. Установите расширение для редактирования cookies, например «EditThisCookie» "
        "или «Cookie-Editor».\n"
        "3. Откройте расширение на странице chatgpt.com и добавьте cookie:\n"
        f"<pre>name: __Secure-next-auth.session-token\nvalue: {session_token}</pre>\n"
        "4. Обновите страницу — вы авторизованы. ✅\n\n"
        "⚠️ Не меняйте данные аккаунта — при нарушении аренда прекращается без возврата.\n"
        "🔒 После окончания аренды сессия отзывается автоматически, зайти повторно "
        "по этим данным будет нельзя."
    )


def build_password_instructions(email: str, password: str, code: str) -> str:
    """Старый вариант: логин/пароль + код подтверждения."""
    text = (
        "🔑 Данные для входа в ChatGPT Plus:\n\n"
        f"Email: <code>{email}</code>\n"
        f"Пароль: <code>{password}</code>\n"
    )
    if code:
        text += f"\nКод подтверждения для входа: <code>{code}</code>"
    return text
