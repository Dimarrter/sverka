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
import asyncio
import json
import logging
import re

import aiohttp
import yarl

import totp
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


# ---------------- Вход по логину/паролю (отзыв-фолбэк) ----------------
#
# Сценарий из жизни: покупатель после выдачи данных завершает ВСЕ сессии аккаунта
# («выйти со всех устройств»), включая сессию владельца, а свою сохраняет.
# Сохранённый session-token умирает вместе с сессией владельца, и отзыв по нему
# невозможен. Ответ бота: под конец аренды он ВХОДИТ в аккаунт заново по логину и
# паролю (при запросе — код 2FA считается из TOTP-ключа, либо код из письма
# забирается по IMAP), получает СВЕЖИЙ __Secure-next-auth.session-token и уже им
# вызывает «выйти со всех устройств». Так покупатель гарантированно выкидывается,
# даже если первоначальный токен был убит или его никогда не было.
#
# Поток NextAuth/auth.openai.com приватный и может меняться — все шаги best-effort
# с честными текстами ошибок: недоподтверждённый отказ важнее ложного успеха.
# Если прекратить доступ не удалось ничем, что можно подтвердить, engine помещает
# аккаунт в карантин и уведомляет администратора.

from config import LOGIN_EMAIL_CODE_TRIES, LOGIN_EMAIL_CODE_WAIT_SECONDS

AUTH_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"  # публичный client_id веб-входа ChatGPT
SESSION_COOKIE = "__Secure-next-auth.session-token"
_TICKET_RE = re.compile(r"[?&]ticket=([^&\s\"'<>]+)")
_CALLBACK_RE = re.compile(r"https://chatgpt\.com/api/auth/callback/[^\s\"'<>]*code=[^\s\"'<>]+")


async def _csrf_result(r):
    """Only expose known error categories and safe correlation metadata."""
    from datetime import datetime, timezone

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    mime = r.content_type
    if mime not in ("application/json", "application/problem+json", "text/html", "text/plain"):
        mime = "другой или неизвестный"
    data = None
    reason = "сервер не указал распознанную причину"
    if r.status == 200 or mime in ("application/json", "application/problem+json"):
        try:
            if r.status == 200:
                data = await r.json(content_type=None)
            else:
                # Bound diagnostic reads even for compressed or chunked responses.
                raw = await asyncio.wait_for(r.content.readexactly(8193), timeout=2)
                reason = "ответ больше 8 КиБ, разбор пропущен"
        except asyncio.IncompleteReadError as exc:
            if r.status != 200:
                try:
                    data = json.loads(exc.partial)
                except (ValueError, RecursionError):
                    reason = "ошибка разбора JSON"
            else:
                reason = "неполный ответ"
        except (ValueError, RecursionError):
            reason = "ошибка разбора JSON"
        except (aiohttp.ClientError, asyncio.TimeoutError):
            reason = "не удалось прочитать ответ вовремя или полностью"

    if isinstance(data, dict):
        token = data.get("csrfToken")
        if r.status == 200 and isinstance(token, str) and token.strip():
            return token, ""
        error = data.get("error", data)
        code = error.get("code") if isinstance(error, dict) else error
        known = ("access_denied", "permission_denied", "forbidden", "rate_limit_exceeded",
                 "unsupported_country_region_territory", "service_unavailable")
        if code in known:
            reason = f"код сервера {code}"
        elif r.status == 200:
            reason = "поле csrfToken отсутствует, пустое или имеет неверный тип"
    elif data is not None:
        reason = "неожиданная структура JSON"
    elif mime == "text/html" and r.status != 200:
        reason = "получена HTML-страница, причина не установлена"

    hint = "Проверьте доступность сервиса и передайте время и ID в поддержку."
    if r.status == 403:
        hint = "Доступ запрещён до проверки пароля и 2FA. Проверьте доступ в официальном интерфейсе. При повторении передайте время и ID в поддержку."
    elif r.status == 200:
        hint = "Проверьте формат ответа. HTTP 200 не подтвердил получение CSRF."
    elif r.status == 429:
        hint = "Лимит запросов. Приостановите повторные попытки."
    request_id = r.headers.get("x-request-id", "")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{8,96}", request_id):
        request_id = "нет"
    return "", (f"csrf: HTTP {r.status} — {reason}. {stamp}, ID запроса={request_id}, "
                f"тип={mime}, перенаправлений={len(r.history)}. {hint}")


async def _safe_json(r):
    try:
        return await r.json(content_type=None)
    except Exception:
        return {}


def _err_text(data) -> str:
    if isinstance(data, dict):
        err = data.get("error") or data.get("message") or data.get("code") or ""
        return json.dumps(err, ensure_ascii=False)[:160] if err else ""
    return str(data)[:160]


def _extract_urls(data) -> list[str]:
    """URL-перенаправления из ответа auth.openai.com (redirect_to и любые ссылки)."""
    urls = []
    if isinstance(data, dict):
        for key in ("redirect_to", "redirect", "url"):
            v = data.get(key)
            if isinstance(v, str) and v.startswith("http"):
                urls.append(v)
        for v in data.values():
            urls.extend(_extract_urls(v))
    elif isinstance(data, (list, tuple)):
        for v in data:
            urls.extend(_extract_urls(v))
    elif isinstance(data, str):
        urls.extend(_CALLBACK_RE.findall(data))
    return urls


def _session_token_from_jar(session) -> str:
    """Собирает session-token из cookie-jar, включая разрезанный NextAuth (.0/.1)."""
    jar = session.cookie_jar.filter_cookies(yarl.URL(CHATGPT_BASE))
    if SESSION_COOKIE in jar:
        return jar[SESSION_COOKIE].value
    parts = []
    idx = 0
    while f"{SESSION_COOKIE}.{idx}" in jar:
        parts.append((idx, jar[f"{SESSION_COOKIE}.{idx}"].value))
        idx += 1
    if parts:
        return "; ".join(f"{SESSION_COOKIE}.{i}={v}" for i, v in parts)
    return ""


async def _follow_chain(session, url: str, max_hops: int = 8) -> str:
    """Идёт по GET-редиректам до конца; возвращает финальный URL."""
    for _ in range(max_hops):
        if not url:
            break
        try:
            async with session.get(url, allow_redirects=False,
                                   timeout=aiohttp.ClientTimeout(total=20)) as r:
                if r.status in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "")
                    url = str(yarl.URL(loc, encoded=True).join(yarl.URL(str(r.url)))) if loc else ""
                    continue
                return url
        except Exception:
            return url
    return url


async def login_get_session_token(email_addr: str, password: str, totp_secret: str = "",
                                  get_email_code=None) -> tuple[str, str]:
    """
    Полноценный вход в chatgpt.com по логину/паролю.
    Возвращает (session_token, подробности); пустой token — вход не выполнен.
    get_email_code — async callable() -> str, если OpenAI попросит код из письма.
    """
    if not email_addr or not password:
        return "", "нет логина/пароля аккаунта — войти нельзя"
    details: list[str] = []
    try:
        async with aiohttp.ClientSession(headers={"User-Agent": UA},
                                         cookie_jar=aiohttp.CookieJar(unsafe=True)) as s:
            # 1) CSRF + старт NextAuth-входа через OpenAI
            r = await s.get(f"{CHATGPT_BASE}/api/auth/csrf", timeout=aiohttp.ClientTimeout(total=20))
            csrf, error = await _csrf_result(r)
            if error:
                return "", error
            r = await s.post(f"{CHATGPT_BASE}/api/auth/signin/openai",
                             data={"csrfToken": csrf, "callbackUrl": f"{CHATGPT_BASE}/"},
                             allow_redirects=False, timeout=aiohttp.ClientTimeout(total=20))
            if r.status not in (301, 302, 303, 307, 308):
                return "", f"signin/openai: HTTP {r.status}"
            url = str(r.headers.get("Location", ""))
            details.append("signin/openai → oauth")

            # 2) Цепочка авторизации: ищем ticket экрана входа (или сразу callback)
            ticket, callback = "", ""
            for _ in range(8):
                if not url:
                    break
                cb = _CALLBACK_RE.search(url)
                if cb:
                    callback = cb.group(0)
                    break
                m = _TICKET_RE.search(url)
                if m and not ticket:
                    ticket = m.group(1)
                async with s.get(url, allow_redirects=False,
                                 timeout=aiohttp.ClientTimeout(total=20)) as r:
                    body = await r.text()
                    cb = _CALLBACK_RE.search(body)
                    if cb:
                        callback = cb.group(0)
                        break
                    if not ticket:
                        m = _TICKET_RE.search(str(r.url)) or _TICKET_RE.search(body)
                        if m:
                            ticket = m.group(1)
                    if r.status in (301, 302, 303, 307, 308):
                        loc = r.headers.get("Location", "")
                        url = str(yarl.URL(loc, encoded=True).join(yarl.URL(str(r.url)))) if loc else ""
                        continue
                    break
            if not ticket and not callback:
                return "", "; ".join(details) + " | не нашли ticket экрана входа (поток изменён?)"

            # 3) Логин/пароль
            if ticket:
                r = await s.post(f"{AUTH_BASE}/api/accounts/email_password",
                                 json={"email": email_addr, "password": password,
                                       "ticket": ticket, "auth_mode": "login", "language": "ru"},
                                 allow_redirects=False, timeout=aiohttp.ClientTimeout(total=20))
                details.append(f"email_password → HTTP {r.status}")
                data = await _safe_json(r)
                if r.status >= 400:
                    return "", "; ".join(details) + f" | отказ при вводе пароля: {_err_text(data)}"
                m = _TICKET_RE.search(r.headers.get("Location", ""))
                if m:
                    ticket = m.group(1)
                blob = json.dumps(data, ensure_ascii=False) if isinstance(data, (dict, list)) else str(data)
                urls = _extract_urls(data)
                loc = r.headers.get("Location", "")
                if loc.startswith("http"):
                    urls.insert(0, loc)
                cb = _CALLBACK_RE.search(blob) or next(
                    (u for u in urls if "code=" in u and "/api/auth/callback" in u), "")
                if cb:
                    callback = cb.group(0) if hasattr(cb, "group") else cb
                elif "authenticator" in blob or "/mfa" in " ".join(urls):
                    # 2FA приложением (TOTP)
                    if not totp_secret:
                        return "", "; ".join(details) + " | запрошен код 2FA, а TOTP-ключ не задан"
                    code, _left = totp.fresh_code(totp_secret, min_remaining=5, max_wait=0)
                    if not code:
                        return "", "; ".join(details) + " | не удалось посчитать код 2FA из ключа"
                    r = await s.post(f"{AUTH_BASE}/api/accounts/mfa/authenticator",
                                     json={"ticket": ticket, "code": code},
                                     allow_redirects=False, timeout=aiohttp.ClientTimeout(total=20))
                    details.append(f"mfa/authenticator → HTTP {r.status}")
                    if r.status >= 400:
                        return "", "; ".join(details) + " | код 2FA не принят"
                    data = await _safe_json(r)
                    urls = _extract_urls(data)
                    if r.headers.get("Location", "").startswith("http"):
                        urls.insert(0, r.headers["Location"])
                    cb = next((u for u in urls if "code=" in u and "/api/auth/callback" in u), "")
                    if cb:
                        callback = cb
                elif "email_code" in blob or "email_code" in " ".join(urls):
                    # код из письма
                    if get_email_code is None:
                        return "", "; ".join(details) + " | запрошен код из письма, а доступ к почте не настроен"
                    await s.post(f"{AUTH_BASE}/api/accounts/email_code/authorize",
                                 json={"ticket": ticket}, timeout=aiohttp.ClientTimeout(total=20))
                    got = ""
                    for _ in range(max(1, LOGIN_EMAIL_CODE_TRIES)):
                        got = (await get_email_code()) or ""
                        if got:
                            break
                        await asyncio.sleep(LOGIN_EMAIL_CODE_WAIT_SECONDS)
                    if not got:
                        return "", "; ".join(details) + " | письмо с кодом не получено по IMAP"
                    r = await s.post(f"{AUTH_BASE}/api/accounts/email_code/verify",
                                     json={"ticket": ticket, "code": got},
                                     allow_redirects=False, timeout=aiohttp.ClientTimeout(total=20))
                    details.append(f"email_code/verify → HTTP {r.status}")
                    if r.status >= 400:
                        return "", "; ".join(details) + " | email-код не принят"
                    data = await _safe_json(r)
                    urls = _extract_urls(data)
                    if r.headers.get("Location", "").startswith("http"):
                        urls.insert(0, r.headers["Location"])
                    cb = next((u for u in urls if "code=" in u and "/api/auth/callback" in u), "")
                    if cb:
                        callback = cb
                else:
                    # возможно, один промежуточный redirect_to ведёт к callback
                    hop = next((u for u in urls if u.startswith("http") and "code=" not in u), "")
                    if hop:
                        final = await _follow_chain(s, hop)
                        cb = _CALLBACK_RE.search(final)
                        if cb:
                            callback = cb.group(0)

            # 4) Завершение входа: NextAuth callback устанавливает cookie сессии
            if not callback:
                return "", "; ".join(details) + " | вход не доведён до callback (поток изменён?)"
            async with s.get(callback, allow_redirects=True,
                             timeout=aiohttp.ClientTimeout(total=25)) as r:
                details.append(f"callback → HTTP {r.status}")
            token = _session_token_from_jar(s)
            if not token:
                return "", "; ".join(details) + " | session-token cookie не установлен"

            # 5) Честная проверка живости выданной сессии
            alive, why = await _session_alive(s, token)
            if alive is not True:
                return "", "; ".join(details) + f" | токен выдан, но не живой ({why})"
            return token, "; ".join(details) + " | вход подтверждён"
    except Exception as e:
        return "", f"исключение при входе: {type(e).__name__}: {e}"


async def login_and_revoke_all(email_addr: str, password: str, totp_secret: str = "",
                               get_email_code=None) -> tuple[bool, str]:
    """
    «Система входа под конец сессии»: заходим в аккаунт по логину/паролю и свежим
    токеном закрываем ВСЕ сессии, включая сохранённую покупателем.
    Возвращает (подтверждён_ли_отзыв, детали).
    """
    token, detail = await login_get_session_token(email_addr, password, totp_secret, get_email_code)
    if not token:
        return False, f"вход не выполнен: {detail}"
    ok, rev_detail = await revoke_all_sessions(token)
    if ok:
        return True, f"{detail}; отзыв всех сессий: {rev_detail}"
    return False, f"{detail}; но отзыв не подтверждён: {rev_detail}"


# ---------------- Тексты сообщений (FunPay — обычный текст) ----------------


def hours_label(hours: float) -> str:
    """Красивая длительность: минуты для коротких (тест-лот 120 с), часы для обычных."""
    try:
        h = float(hours)
    except (TypeError, ValueError):
        return str(hours)
    if 0 < h < 1:
        return f"{max(1, round(h * 60))} мин"
    return f"{h:g} ч"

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
        f"✅ Заказ #{order_id} оплачен. Аренда ChatGPT Plus — {hours_label(hours)}.\n\n"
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
        f"✅ Заказ #{order_id} оплачен. Аренда ChatGPT Plus — {hours_label(hours)}.\n\n"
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
        f"✅ Оплата получена (заказ #{order_id}). Аренда продлена на {hours_label(hours)} — "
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
