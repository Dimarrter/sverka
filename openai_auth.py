# -*- coding: utf-8 -*-
"""
Работа с аккаунтами ChatGPT (OpenAI) и тексты сообщений покупателю.

Завершение всех сессий подтверждает администратор в настройках ChatGPT.
Состояние отдельной cookie не подтверждает завершение остальных сессий.

ЗАЩИТА ОТ СМЕНЫ ПАРОЛЯ:
покупатель получает только логин/пароль от chatgpt.com. Смена пароля и email
в OpenAI требует доступа к почтовому ящику аккаунта (письмо со ссылкой/кодом),
а почта покупателю не передаётся. Код входа из письма бот выдаёт один раз.
"""
import asyncio
import contextvars
import json
import logging
import os
import re
import time
from datetime import datetime, timezone

import aiohttp
import yarl

try:
    from aiohttp_socks import (
        ProxyConnectionError as _SocksProxyConnectionError,
        ProxyError as _SocksProxyError,
        ProxyTimeoutError as _SocksProxyTimeoutError,
    )
    _NETWORK_ERRORS = (
        aiohttp.ClientError,
        asyncio.TimeoutError,
        OSError,
        _SocksProxyError,
        _SocksProxyConnectionError,
        _SocksProxyTimeoutError,
    )
except ImportError:
    _NETWORK_ERRORS = (aiohttp.ClientError, asyncio.TimeoutError, OSError)

_LAST_ACCESS_TOKEN: contextvars.ContextVar[str] = contextvars.ContextVar(
    "_openai_last_access_token", default=""
)
_LAST_REVOKE_STATE: contextvars.ContextVar[str] = contextvars.ContextVar(
    "_openai_last_revoke_state", default=""
)
_LAST_TOTP_USED: contextvars.ContextVar[str] = contextvars.ContextVar(
    "_openai_last_totp_used", default=""
)
_totp_sleep = asyncio.sleep


def reset_last_revoke_state() -> None:
    _LAST_REVOKE_STATE.set("")


def last_revoke_state() -> str:
    return _LAST_REVOKE_STATE.get("")


def is_session_dead_result(detail: str = "") -> bool:
    if _LAST_REVOKE_STATE.get("") == "session_dead":
        return True
    low = (detail or "").lower()
    return "недействителен" in low or "сессия неактивна" in low


def reset_last_totp_used() -> None:
    _LAST_TOTP_USED.set("")


def last_totp_used() -> str:
    return _LAST_TOTP_USED.get("")

import totp
from config import OPENAI_PROXY, OPENAI_TIMEOUT, PROXY_SCHEMES, OPENAI_LOGOUT_ENDPOINTS

log = logging.getLogger("openai")

AUTH_BASE = "https://auth.openai.com"
CHATGPT_BASE = "https://chatgpt.com"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/125.0 Safari/537.36")


class ProxyConfigError(RuntimeError):
    """
    OPENAI_PROXY задан, но применить его нельзя (битый адрес, неподдерживаемая схема,
    нет пакета aiohttp-socks). Это проблема конфига, а НЕ отказ сервиса: молча уйти
    напрямую при кривом прокси означало бы получить Cloudflare 403 и принять его за
    блокировку IP, хотя прокси просто не подключился.
    """


def _make_connector(proxy: str | None = None):
    """
    Коннектор через прокси (OPENAI_PROXY) для запросов к chatgpt.com / auth.openai.com,
    либо None — прямое соединение. Прокси нужен, когда сервер стоит там, откуда OpenAI
    не пускает даже на страницу входа (например, РФ: edge-защита отвечает 403 ДО
    проверки пароля и 2FA). Схемы: http://, https://, socks4://, socks5://, socks5h://.

    ВАЖНО: proxy=None — «возьми из конфига», а пустая строка — «идём напрямую»
    (иначе /probe не смог бы сравнить прямой путь с путём через прокси).
    """
    url = OPENAI_PROXY if proxy is None else proxy
    if not url:
        return None
    scheme = url.split("://", 1)[0].lower() + "://"
    if scheme not in PROXY_SCHEMES:
        raise ProxyConfigError(
            f"OPENAI_PROXY: схема {scheme}:// не поддерживается, ожидаем одну из "
            f"{', '.join(PROXY_SCHEMES)}")
    if "://" not in url or not url.split("://", 1)[1]:
        raise ProxyConfigError("OPENAI_PROXY: пустой адрес прокси")
    try:
        from aiohttp_socks import ProxyConnector
    except ImportError as e:
        raise ProxyConfigError(
            "OPENAI_PROXY требует пакет aiohttp-socks: pip install aiohttp-socks") from e
    try:
        return ProxyConnector.from_url(url)
    except Exception as e:                      # адрес развалился при разборе
        raise ProxyConfigError(f"OPENAI_PROXY: не применим ({type(e).__name__}: {str(e)[:80]})") from e


def _timeout() -> aiohttp.ClientTimeout:
    """Единый таймаут шага входа/отзыва: через дальний прокси 20 с бывает впритык."""
    return aiohttp.ClientTimeout(total=max(5, int(OPENAI_TIMEOUT or 25)))


# ---------------- Диагностика HTTP-ответов ----------------
# Категории отказов: определяют политику повторов и текст администратору.
# HTTP 403 НИКОГДА не считается успехом операции и не повторяется бесконечно.
CAT_OK = "ok"                # ответ пригоден (CSRF-токен получен)
CAT_ACCESS = "access"        # 401/403: ограничение доступа (edge-защита хоста или сервис)
CAT_RATE = "rate_limit"      # 429: лимит запросов
CAT_SERVER = "server"        # 5xx: ошибка сервиса
CAT_NETWORK = "network"      # таймаут, DNS, обрыв соединения
CAT_FORMAT = "format"        # ответ получен, но непригоден (нет CSRF/JSON)
CAT_UNKNOWN = "unknown"      # прочие коды (4xx без распознанной причины)

RETRYABLE_CATEGORIES = (CAT_NETWORK, CAT_SERVER, CAT_RATE)
MAX_TRANSIENT_RETRIES = int(os.getenv("OPENAI_MAX_TRANSIENT_RETRIES", "2"))
EDGE_COOLDOWN_SECONDS = int(os.getenv("OPENAI_EDGE_COOLDOWN_SECONDS", "900"))
BODY_DIAG_LIMIT = 16384  # bounded diagnostic read, байт
PAGE_READ_LIMIT = 262144  # потолок чтения oauth-страниц: ticket/code ищутся по всему HTML

# Маркеры HTML-страниц отказов: позволяют установить причину 403 безguesswork.
_HTML_MARKERS = (
    ("edge/cloudflare", ("just a moment", "cf-browser-verification", "cf_chl", "cloudflare",
                         "attention required", "error code: 10", "enable javascript and cookies",
                         "cf-turnstile", "challenge-platform", "you have been blocked",
                         "ray id", "ddos-guard",
                         # русскоязычные страницы Cloudflare / Turnstile
                         "внимание", "требуется проверка", "подтвердите", "доступ запрещён",
                         "доступ запрещен", "включите javascript", "момент", "проверка браузера",
                         "вы не робот", "проверьте, что вы не робот", "доступ заблокирован",
                         "проверка безопасности", "запрос заблокирован")),
    ("region", ("unsupported_country_region_territory", "country or region",
                "region is not supported", "vpn or proxy", "unsupported region",
                "регион не поддерживается", "недоступен в вашем регионе")),
    ("nextauth", ("csrftoken", "nextauth")),
    ("auth.openai", ("auth.openai.com", "auth0")),
)

_TITLE_RE = re.compile(r"<title[^>]*>([^<]{1,200})</title>", re.IGNORECASE | re.DOTALL)

_ID_RE = re.compile(r"[a-zA-Z0-9_-]{8,96}")
_CF_RAY_RE = re.compile(r"[a-f0-9]{16}-[a-z]{3}")
# Секреты в диагностических строках маскируются: длинные значения ключевых полей
# (ticket/code/token/cookie/password/...) и JWT-подобные последовательности.
_SECRET_RE = re.compile(
    r"(?i)\b(ticket|code|token|csrf[a-z]*|session[a-z_-]*|cookie|password|passwd|secret|"
    r"authorization|set-cookie|access[-_]?token)(\s*[:=]\s*)([^\s&,;\"']{12,})")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")

# Кулдаун после отказа edge-защиты хоста: повторные попытки входа не долбят сервис.
_EDGE_BLOCK = {"until": 0.0, "reason": ""}


def _proxy_label(proxy: str | None = None) -> str:
    """OPENAI_PROXY без логина/пароля — для логов и текстов админу."""
    url = proxy if proxy is not None else OPENAI_PROXY
    if not url:
        return "не задан"
    scheme, _, rest = url.partition("://")
    return f"{scheme}://" + rest.rpartition("@")[2]


def _network_label() -> str:
    """Как бот вообще до OpenAI стучится — в детали диагностики, чтобы не гадать."""
    return (f"через прокси {_proxy_label()}" if OPENAI_PROXY
            else "напрямую (OPENAI_PROXY не задан)")


def _utc_stamp(ts: float | None = None) -> str:
    dt = datetime.fromtimestamp(ts, timezone.utc) if ts else datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _redact(text: str) -> str:
    """Маскирует потенциальные секреты в диагностических строках (логи/детали)."""
    text = _JWT_RE.sub("<redacted>", text or "")
    return _SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", text)


def _safe_meta(r, body_len: int | None = None) -> dict:
    """Безопасные корреляционные метаданные: без cookie, токенов и заголовков авторизации."""
    req_id = r.headers.get("x-request-id", "")
    cf_ray = r.headers.get("cf-ray", "")
    return {
        "status": r.status,
        "type": r.content_type,
        "bytes": body_len if body_len is not None else r.headers.get("Content-Length", "?"),
        "req_id": req_id if _ID_RE.fullmatch(req_id) else "нет",
        "cf_ray": cf_ray if _CF_RAY_RE.fullmatch(cf_ray) else "нет",

        "redirects": len(r.history),
    }


def _meta_str(meta: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in meta.items())


async def _read_body_bounded(r, limit: int = BODY_DIAG_LIMIT) -> bytes:
    """Ограниченное чтение тела (диагностика): не более `limit` байт и 5 секунд."""
    try:
        return await asyncio.wait_for(r.content.read(limit), timeout=5)
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        if limit == PAGE_READ_LIMIT:
            raise
        return b""
    except Exception:
        return b""


def _title_of(body: bytes) -> str:
    """<title> страницы отказа — безопасная подсказка (в нём не бывает секретов)."""
    m = _TITLE_RE.search((body or b"").decode("utf-8", "replace"))
    return m.group(1).strip()[:80] if m else ""


def _html_diagnosis(body: bytes, headers=None, status: int | None = None) -> tuple[str, list[str]]:
    """Описывает маркеры страницы без вывода её содержимого."""
    text = (body or b"").decode("utf-8", "replace").lower()
    found = [name for name, marks in _HTML_MARKERS if any(m in text for m in marks)]
    title = bool(_title_of(body))
    if not text.strip() and not found:
        return "пустое тело ответа", found
    if "edge/cloudflare" in found:
        m = re.search(r"error code:?\s*(\d{3,4})|cloudflare\s*(?:error\s*)?(\d{3,4})", text)
        code = next((g for g in (m.groups() if m else ()) if g), "")
        reason = "страница с маркерами, связанными с edge-защитой (Cloudflare)"
        if code:
            reason += f", код {code}"
        if title:
            reason += ", заголовок страницы присутствует"
        return reason, found
    if "region" in found:
        reason = "страница содержит упоминание ограничения региона/VPN"
        if title:
            reason += ", заголовок страницы присутствует"
        return reason, found
    if "nextauth" in found or "auth.openai" in found:
        reason = "страница приложения авторизации без машинной причины отказа"
        if title:
            reason += ", заголовок страницы присутствует"
        return reason, found
    reason = "получена HTML-страница без распознанных маркеров причины"
    if title:
        reason += ", заголовок страницы присутствует"
    return reason, found


def _category_for(status: int, data, markers: list[str]) -> str:
    if status in (401, 403):
        return CAT_ACCESS
    if status == 429:
        return CAT_RATE
    if status >= 500:
        return CAT_SERVER
    if 200 <= status < 300:
        if status == 200 and isinstance(data, dict) and isinstance(data.get("csrfToken"), str) \
                and data["csrfToken"].strip():
            return CAT_OK
        return CAT_FORMAT
    return CAT_UNKNOWN


def _hint_for(cat: str) -> str:
    if cat == CAT_ACCESS:
        return "Сервис отказал в доступе. Проверьте сетевой путь (/proxy, OPENAI_PROXY)."
    if cat == CAT_RATE:
        return "Лимит запросов: попытки приостановлены до сброса лимита."
    if cat == CAT_SERVER:
        return "Ошибка сервиса: выполнено ограниченное число повторов с паузой, далее честный отказ."
    if cat == CAT_NETWORK:
        return "Сетевая ошибка: выполнено ограниченное число повторов с паузой, далее честный отказ."
    if cat == CAT_FORMAT:
        return "Ответ не содержит ожидаемых данных. Причина не установлена."
    return "Проверьте доступность сервиса и передайте время и ID в поддержку."


def _error_detail(status: int, headers, raw: bytes) -> tuple[str, str, list[str]]:
    """
    (причина, категория, маркеры) ошибочного ответа шага входа.

    Сначала пробуем JSON: у auth.openai.com заголовок Server: cloudflare стоит на
    всех ответах, поэтому 4xx с телом-ошибкой сервиса нельзя объявлять отказом
    edge-защиты — иначе админ получает «Cloudflare заблокировал» там, где OpenAI
    вернул внятный код (например, unsupported_country_region_territory).
    """
    mime = (headers.get("Content-Type") or "").lower() if headers else ""
    text = (raw or b"").decode("utf-8", "replace")
    if "json" in mime or text.lstrip()[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            data = None
        if data is not None:
            err = data.get("error") if isinstance(data, dict) else None
            code = ""
            if isinstance(err, dict):
                code = str(err.get("code") or err.get("message") or "")
            elif isinstance(err, str):
                code = err
            reason = f"код сервиса {code}" if code else (_err_text(data) or
                                                         "JSON-ответ без описания ошибки")
            return reason, _category_for(status, data, []), []
    reason, markers = _html_diagnosis(raw[:BODY_DIAG_LIMIT], headers, status)
    return reason, _category_for(status, None, markers), markers


def _edge_block_set(reason: str) -> None:
    _EDGE_BLOCK["until"] = time.time() + EDGE_COOLDOWN_SECONDS
    _EDGE_BLOCK["reason"] = _redact(reason)[:200]
    log.warning("openai: автоповторы входа приостановлены на %d с", EDGE_COOLDOWN_SECONDS)


def edge_cooldown_active() -> bool:
    return time.time() < _EDGE_BLOCK["until"]


def reset_edge_cooldown() -> None:
    _EDGE_BLOCK.update(until=0.0, reason="")


def _cooldown_text() -> str:
    return (f"вход приостановлен: ранее получен отказ доступа "
            f"({_EDGE_BLOCK['reason']}); автоповторы отключены до {_utc_stamp(_EDGE_BLOCK['until'])}. "
            f"Обновите session-token (/token) или закройте сессии вручную; "
            f"принудительная одиночная попытка — /revoke <email>.")


# ---------------- Проверка сетевого пути до OpenAI ----------------

_TRACE_RE = re.compile(r"^(ip|colo|loc|http|sliver)\s*=\s*(\S+)\s*$", re.M)

# Страны, откуда OpenAI не пускает на вход (список сервиса шире — это частые случаи).
BLOCKED_COUNTRIES = {"RU", "BY", "IR", "CN", "KP", "SY", "CU", "VE", "IQ", "LB", "YE", "AF", "MM"}


def _country_note(info: dict) -> str:
    """Строка «откуда мы»: страна выхода важна сильнее IP — через прокси должен быть не РФ."""
    loc = (info.get("loc") or "").upper()
    if not loc:
        return "страна выхода: не определена"
    if loc in BLOCKED_COUNTRIES:
        return f"страна выхода: ⛔ {loc} — OpenAI отсюда не пускает даже на вход"
    return f"страна выхода: ✅ {loc} (дата-центр {info.get('colo', '?')})"


async def _probe_path(proxy: str | None) -> list[str]:
    """Один путь (прямой или через прокси): чем отвечают cdn-cgi/trace и /api/auth/csrf."""
    label = f"через прокси {_proxy_label(proxy)}" if proxy else "напрямую (без прокси)"
    lines = [f"• {label}:"]
    try:
        connector = _make_connector(proxy or "")     # "" = явно прямой путь, не конфиг
    except ProxyConfigError as e:
        return lines + [f"  прокси неприменим: {e}"]
    try:
        async with aiohttp.ClientSession(headers={"User-Agent": UA}, connector=connector) as s:
            r, cat, err = await _request(s, "GET", f"{CHATGPT_BASE}/cdn-cgi/trace",
                                         retries=0, timeout=_timeout())
            if r is None:
                lines.append(f"  trace: недоступен — {_redact(err)} [{CAT_NETWORK}]")
            else:
                async with r:
                    raw = await _read_body_bounded(r, 4096)
                    tmeta = _safe_meta(r, len(raw))
                info = dict(_TRACE_RE.findall(raw.decode("utf-8", "replace")))
                if info:
                    lines.append(f"  trace: ip={info.get('ip', '?')} · {_country_note(info)}"
                                 " (это адрес, с которым OpenAI видит запрос)")
                    if (info.get("loc") or "").upper() == "RU":
                        lines.append("  ⚠️ выход из РФ: выберите в VPN-клиенте/группу прокси узел "
                                     "другой страны (Литва, Швеция, Нидерланды, США) и повторите /proxy")
                else:
                    reason, markers = _html_diagnosis(raw[:BODY_DIAG_LIMIT], r.headers, r.status)
                    lines.append(f"  trace: HTTP {r.status} [{cat}] — {reason}"
                                 + (f", маркеры={','.join(markers)}" if markers else "")
                                 + f", {_meta_str(tmeta)}")
            r, cat, err = await _request(s, "GET", f"{CHATGPT_BASE}/api/auth/csrf",
                                         retries=0, timeout=_timeout())
            if r is None:
                lines.append(f"  csrf: недоступен — {_redact(err)} [{CAT_NETWORK}]")
                return lines
            async with r:
                csrf, error = await _csrf_result(r, arm_cooldown=False)
            if csrf:
                lines.append("  csrf: ✅ получен — вход с этого пути возможен")
            else:
                lines.append("  csrf: ⛔ " + error.split(". ")[0])
                if cat == CAT_ACCESS and "edge/cloudflare" in (error.lower()):
                    lines.append("  вывод: edge-защита отклоняет запросы с этого пути — "
                                 "нужен прокси из региона, куда OpenAI пускает")
    except Exception as e:
        lines.append(f"  сбой проверки: {type(e).__name__}: {_redact(str(e))[:120]}")
    return lines


async def probe_openai() -> str:
    """
    Диагностика доступности OpenAI для админа (/proxy): сначала проверяет настроенный
    путь, а при отсутствии прокси — сразу говорит, что делать. Никаких секретов в вывод
    не попадает: только статусы, IP/датацентр и заголовок страницы.
    """
    paths = []
    if OPENAI_PROXY:
        paths.append(OPENAI_PROXY)
    paths.append(None)          # прямой путь — для сравнения
    blocks = [await _probe_path(p) for p in paths]
    out = ["📡 Путь до chatgpt.com"]
    for b in blocks:
        out += b
    out.append("")
    out.append(f"OPENAI_PROXY = {_proxy_label()}; таймаут шага {OPENAI_TIMEOUT} с; "
               f"{_network_label()}.")
    if edge_cooldown_active():
        out.append(f"⏳ {_cooldown_text()}")
    if not OPENAI_PROXY:
        out.append("Прокси не задан: если сервер в закрытом для OpenAI регионе (РФ и др.), "
                   "даже страница входа отвечает 403 — добавьте OPENAI_PROXY в .env "
                   "(http:// или socks5://, можно с логином/паролем) и перезапустите бота.")
    else:
        ok_proxied = any("csrf: ✅" in l for l in blocks[0])
        if ok_proxied:
            out.append("✅ Прокси работает: вход/отзыв будут идти через него.")
        else:
            out.append("⛔ Через прокси вход тоже не проходит: проверьте адрес/порт, "
                       "логи-пароль и что IP прокси не в заблокированном диапазоне.")
    return "\n".join(out)


def network_report() -> str:
    """Короткая строка про путь до OpenAI — для экрана /health."""
    state = "кулдаун до " + _utc_stamp(_EDGE_BLOCK["until"]) if edge_cooldown_active() else "нет блокировок"
    return f"Прокси OpenAI: {_proxy_label()} · состояние пути: {state}"



async def _request(session, method: str, url: str, *, retries: int = MAX_TRANSIENT_RETRIES,
                   **kw) -> tuple:
    """
    Один HTTP-шаг с ОГРАНИЧЕННЫМИ повторами только для переходящих категорий
    (сеть/5xx/429, с учётом Retry-After). 401/403 и ошибки формата НЕ повторяются —
    бесконечные повторные запросы исключены. Возвращает (response|None, категория, ошибка).
    Ответ возвращается открытым: тело читает вызывающий.
    """
    err = ""
    for attempt in range(retries + 1):
        try:
            r = await session.request(method, url, **kw)
        except _NETWORK_ERRORS as e:
            err = type(e).__name__
            name = type(e).__name__.lower()
            if OPENAI_PROXY and ("proxy" in name or "connector" in name or "timeout" in name):
                # без этого «proxy is dead» выглядит как блокировка OpenAI
                err += f" | сетевой путь через {_proxy_label()} не прошёл — проверьте прокси (/proxy)"
            cat = CAT_NETWORK
            r = None
        else:
            if r.status < 400:
                return r, CAT_OK, ""
            cat = _category_for(r.status, None, [])
        if cat in RETRYABLE_CATEGORIES and attempt < retries:
            pause = 30.0
            if r is not None and cat == CAT_RATE:
                try:
                    pause = min(30.0, max(1.0, float(r.headers.get("Retry-After", "5"))))
                except ValueError:
                    pause = 5.0
                r.release()
            elif r is not None:
                r.release()
            pause = min(pause, 2.0 * (2 ** attempt))
            log.warning("openai http: повтор %d/%d через %.0f с (%s -> %s)",
                        attempt + 1, retries, pause, method, cat)
            await asyncio.sleep(pause)
            continue
        if r is not None:
            return r, cat, ""
        return None, cat, _redact(err)
    return None, CAT_NETWORK, _redact(err)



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


def _is_edge_block_response(status: int, headers, raw: bytes) -> bool:
    """Отличает 403 от edge/Cloudflare HTML-блокировки от реального отказа сессии."""
    if status != 403:
        return False
    ctype = (headers.get("Content-Type", "") if headers else "").lower()
    server = (headers.get("Server", "") if headers else "").lower()
    if "html" in ctype:
        return True
    if raw:
        head = raw[:512].lstrip().lower()
        if head.startswith((b"<!doctype", b"<html")):
            return True
        _, markers = _html_diagnosis(raw, headers, status)
        if "edge/cloudflare" in markers:
            return True
    if ("cloudflare" in server or "ddos-guard" in server) and "json" not in ctype:
        return True
    return False


async def _session_alive(session, session_token: str) -> tuple[bool | None, str]:
    """
    True — сессия активна (выдан accessToken; сохраняется в _LAST_ACCESS_TOKEN),
    False — сессия недействительна/завершена (401, JSON 403, либо 200 JSON без accessToken),
    None — состояние неизвестно (edge/Cloudflare 403, сеть, не-JSON, 5xx).
    """
    _LAST_ACCESS_TOKEN.set("")
    try:
        async with session.get(f"{CHATGPT_BASE}/api/auth/session",
                               headers=_headers(session_token), timeout=_timeout()) as r:
            if r.status == 401:
                return False, "HTTP 401: accessToken не выдаётся"
            if r.status == 403:
                raw = await _read_body_bounded(r)
                if _is_edge_block_response(r.status, r.headers, raw):
                    return None, "HTTP 403 [access]: edge-блокировка, состояние сессии неизвестно"
                return False, "HTTP 403: accessToken не выдаётся"
            if r.status != 200:
                return None, f"HTTP {r.status} [{_category_for(r.status, None, [])}]"
            if r.content_type != "application/json":
                return None, "HTTP 200 [format]: ожидался JSON"
            data = await r.json()
            if not isinstance(data, dict):
                return None, "HTTP 200 [format]: ожидался JSON-объект"
            token = data.get("accessToken")
            if isinstance(token, str) and token.strip():
                _LAST_ACCESS_TOKEN.set(token.strip())
                return True, "accessToken issued"
            err_val = data.get("error")
            if isinstance(err_val, str) and err_val.strip():
                low_err = err_val.lower()
                if any(k in low_err for k in ("refresh", "session", "unauth", "expired", "token", "invalid")):
                    return False, f"HTTP 200: сессия недействительна ({_redact(err_val[:60])})"
                return None, f"HTTP 200 [format]: ошибка ответа ({_redact(err_val[:60])})"
            if data == {} or "user" in data or "expires" in data or "accessToken" in data:
                return False, "HTTP 200: сессия неактивна (accessToken не выдаётся)"
            return None, "HTTP 200 [format]: активность сессии не подтверждена"
    except ValueError:
        return None, "HTTP 200 [format]: некорректный JSON"
    except _NETWORK_ERRORS as e:
        return None, f"[network] {type(e).__name__}"
    except Exception as e:
        return None, f"{type(e).__name__}"


async def verify_session_token(session_token: str) -> tuple[bool | None, str]:
    """Проверяет работоспособность session-token в отдельной HTTP-сессии."""
    token = (session_token or "").strip()
    if not token:
        return False, "session-token пуст"
    try:
        connector = _make_connector()
    except ProxyConfigError as e:
        return None, f"конфиг прокси: {e}"
    timeout = aiohttp.ClientTimeout(total=max(5, int(OPENAI_TIMEOUT or 25)))
    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout,
                                         headers={"User-Agent": UA}) as s:
            return await _session_alive(s, token)
    except ProxyConfigError as e:
        return None, f"конфиг прокси: {e}"
    except _NETWORK_ERRORS as e:
        return None, f"[network] {type(e).__name__}"


INTERACTIVE_LOGIN_REQUIRED = (
    "Требуется интерактивный вход. Откройте https://chatgpt.com/ в браузере "
    "и войдите в аккаунт. Вход не подтверждает отзыв сессий."
)

LOGOUT_GUIDE = ("Автоматический отзыв не выполнялся. "
                "Войдите на https://chatgpt.com/ и откройте Settings → Security and login → Active sessions → Log out all. "
                "Завершение может занять до 30 минут. Проверьте активные сессии.")


def session_logout_notice(session_token: str = "") -> str:
    """Сохранённая cookie не доказывает актуальность сессии.

    >>> "не задан" in session_logout_notice("  ")
    True
    >>> "test-secret" not in session_logout_notice("test-secret")
    True
    >>> asyncio.run(revoke_all_sessions("test-secret"))[0]
    False
    >>> asyncio.run(login_and_revoke_all("test", "dummy", force=True))[0]
    False
    """
    state = ("Актуальность сохранённой сессии неизвестна"
             if (session_token or "").strip() else "session-token не задан")
    return state + ". " + LOGOUT_GUIDE


async def revoke_all_sessions(session_token: str) -> tuple[bool, str]:
    """
    «Выйти со всех устройств» сохранённым session-token:
      1) сначала проверяем действительность сессии через /api/auth/session (pre-check);
         если сессия уже мертва (покупатель выкинул бота) или состояние не подтверждено,
         logout не считается успешным;
      2) если сессия жива, отправляем POST на OPENAI_LOGOUT_ENDPOINTS с Cookie и Bearer
         accessToken, затем пост-проверкой /api/auth/session подтверждаем, что сессия закрыта.
    Возвращает (True, детали) только при подтверждённом переходе жива → закрыта.
    """
    _LAST_REVOKE_STATE.set("")
    _LAST_ACCESS_TOKEN.set("")
    token = (session_token or "").strip()
    if not token:
        _LAST_REVOKE_STATE.set("missing")
        return False, session_logout_notice("")
    connector = None
    try:
        connector = _make_connector()
    except ProxyConfigError as e:
        _LAST_REVOKE_STATE.set("proxy_error")
        return False, f"конфиг прокси: {e}"
    timeout = aiohttp.ClientTimeout(total=max(5, int(OPENAI_TIMEOUT or 25)))
    tried = []
    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout,
                                         headers={"User-Agent": UA}) as s:
            pre_alive, pre_why = await _session_alive(s, token)
            if pre_alive is False:
                _LAST_REVOKE_STATE.set("session_dead")
                return False, (
                    f"session-token недействителен до отзыва ({pre_why}) — "
                    "возможно, покупатель завершил все сессии, включая сессию бота. "
                    + LOGOUT_GUIDE
                )
            if pre_alive is None:
                _LAST_REVOKE_STATE.set("precheck_unknown")
                return False, (
                    f"не удалось подтвердить активность session-token перед отзывом ({pre_why}). "
                    + LOGOUT_GUIDE
                )
            access_token = _LAST_ACCESS_TOKEN.get("")
            for url in LOGOUT_ENDPOINTS:
                r, cat, err = await _request(
                    s, "POST", url, headers=_headers(token, access_token=access_token),
                    allow_redirects=False)
                if r is None:
                    tried.append(f"{url} → сеть: {err}")
                    continue
                async with r:
                    raw = await _read_body_bounded(r)
                    meta = _safe_meta(r, len(raw))
                    status = r.status
                if status < 400:
                    alive, why = await _session_alive(s, token)
                    if alive is False:
                        _LAST_REVOKE_STATE.set("revoked")
                        return True, (f"POST {url} → HTTP {status}; проверка: "
                                      f"accessToken не выдаётся ({why})")
                    if alive is None:
                        tried.append(f"{url} → HTTP {status}, но состояние сессии "
                                     f"не подтверждено: {why}")
                        continue
                    tried.append(f"{url} → HTTP {status}, сессия всё ещё активна")
                else:
                    reason, cat2, _m = _error_detail(status, r.headers, raw)
                    tried.append(f"{url} → HTTP {status} [{cat2}] — {reason}, {_meta_str(meta)}")
            alive, why = await _session_alive(s, token)
            _LAST_REVOKE_STATE.set("failed")
            detail = "; ".join(tried)[:600]
            return False, (f"ни один logout-эндпоинт не дал подтверждаемого результата: "
                           f"{detail}. Состояние сессии: {why}. " + LOGOUT_GUIDE)
    except ProxyConfigError as e:
        _LAST_REVOKE_STATE.set("proxy_error")
        return False, f"конфиг прокси: {e}"
    except _NETWORK_ERRORS as e:
        _LAST_REVOKE_STATE.set("network_error")
        return False, f"сеть при отзыве: {type(e).__name__} ({_network_label()})"


# Поток NextAuth/auth.openai.com приватный и может меняться — все шаги best-effort
# с честными текстами ошибок: недоподтверждённый отказ важнее ложного успеха.
# Если прекратить доступ не удалось ничем, что можно подтвердить, engine помещает
# аккаунт в карантин и уведомляет администратора.

from config import LOGIN_EMAIL_CODE_TRIES, LOGIN_EMAIL_CODE_WAIT_SECONDS

# Публичный client_id веб-входа ChatGPT. OpenAI их меняет; если резервный вход начнёт
# отвечать invalid_authorize_request — обновите значение в .env (OPENAI_AUTH_CLIENT_ID)
# или просто поймайте настоящий из редиректа signin/openai (бот делает это сам, см. _OAUTH_HINT).
AUTH_CLIENT_ID = os.getenv("OPENAI_AUTH_CLIENT_ID", "app_X8zY6vW2pQ9tR3dE7nK1jL5gH")
# Реальный authorize-URL отдаёт сам chatgpt.com в редиректе signin/openai — он
# привязан к cookie конкретной сессии входа, поэтому передаётся аргументом, а не
# хранится в модуле (иначе резервный вход повторял бы чужой state/nonce).
SESSION_COOKIE = "__Secure-next-auth.session-token"
# Список logout-эндпоинтов берётся из конфига (OPENAI_LOGOUT_ENDPOINTS); модульная
# псевдоним-переменная нужна тестам и /health, чтобы список можно было подменить.
LOGOUT_ENDPOINTS = OPENAI_LOGOUT_ENDPOINTS
_TICKET_RE = re.compile(r"[?&]ticket=([^&\s\"'<>]+)")
_CB_CACHE: dict[str, re.Pattern] = {}


def _callback_re() -> re.Pattern:
    """Regex callback-URL с code=; собирается от текущего CHATGPT_BASE (тестируемо)."""
    pat = re.escape(CHATGPT_BASE) + r"/api/auth/callback/[^\s\"'<>]*code=[^\s\"'<>]+"
    rx = _CB_CACHE.get(pat)
    if rx is None:
        rx = _CB_CACHE[pat] = re.compile(pat)
    return rx


async def _csrf_result(r, arm_cooldown: bool = True):
    """
    Разбор ответа /api/auth/csrf с установкой причины отказа по телу ответа
    (включая HTML при 403) и категорией ошибки в тексте: «csrf: HTTP 403 [access] — …».
    Возвращает (csrf_token, ошибка); категория нужна вызывающему для выбора
    резервного входа и политики повторов. В логи/тексты не попадают cookie,
    токены, пароли и коды 2FA (только безопасные метаданные и маркеры страницы).
    """
    mime = r.content_type
    meta = _safe_meta(r)
    data = None
    reason = "сервер не указал распознанную причину"
    markers: list[str] = []
    body = await _read_body_bounded(r)
    meta["bytes"] = len(body)
    if body:
        if mime in ("application/json", "application/problem+json") or r.status == 200:
            try:
                data = json.loads(body.decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                reason = "ошибка разбора JSON"
        if data is None and (mime == "text/html" or body.lstrip()[:1] == b"<"):
            # маркеры в теле + заголовки ответа: Server: cloudflare при 403 — edge-блок,
            # даже если страница (Turnstile / русская «Доступ запрещён») ничего не сообщает
            reason, markers = _html_diagnosis(body, r.headers, r.status)
        elif data is None and mime not in ("application/json", "application/problem+json"):
            reason = "ответ не содержит JSON"

    if isinstance(data, dict):
        token = data.get("csrfToken")
        if r.status == 200 and isinstance(token, str) and token.strip():
            return token, ""
        error = data.get("error", data)
        code = error.get("code") if isinstance(error, dict) else error
        known = ("access_denied", "permission_denied", "forbidden", "rate_limit_exceeded",
                 "unsupported_country_region_territory", "service_unavailable")
        if code in known:
            reason = f"код сервиса {code}"
        elif r.status == 200:
            reason = "поле csrfToken отсутствует, пустое или имеет неверный тип"
    elif data is not None:
        reason = "неожиданная структура JSON"

    cat = _category_for(r.status, data, markers)
    if cat == CAT_ACCESS and (mime == "text/html" or "edge/cloudflare" in markers
                              or "region" in markers) and arm_cooldown:
        # отказ edge-защиты/региона: повторные попытки входа бессмысленны и вредны
        # /probe вызывает проверку с arm_cooldown=False: диагностика пути не должна останавливать вход
        _edge_block_set(f"HTTP {r.status}: {reason}")
    msg = (f"csrf: HTTP {r.status} [{cat}] — {reason}. {_utc_stamp()}, {_meta_str(meta)}"
           + (f", маркеры={','.join(markers)}" if markers else "")
           + f". {_hint_for(cat)}")
    log.warning("openai diag: csrf HTTP %s [%s]", r.status, cat)
    return "", msg


async def _safe_json(r):
    try:
        return await r.json(content_type=None)
    except Exception:
        return {}


def _parse_json_bytes(raw: bytes):
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return None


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
        urls.extend(_callback_re().findall(data))
    return urls


def _next_url(base_url: str, loc: str) -> str:
    """
    Склеивает Location редиректа с текущим URL. ПОРЯДОК ВАЖЕН: URL(base).join(loc).
    Обратный вариант (URL(loc).join(base)) для относительного Location возвращает base,
    и цепочка зацикливается на первом же шаге: auth.openai.com в реальном потоке
    отвечает 302 Location: /log-in — бот вместо экрана входа снова и снова дёргал
    /oauth/authorize и никогда не находил ticket.
    """
    if not loc:
        return ""
    try:
        return str(yarl.URL(base_url).join(yarl.URL(loc, encoded=True)))
    except Exception:
        return loc if loc.startswith("http") else ""


def _session_token_from_cookies_map(cookies: dict[str, str]) -> str:
    """Собирает session-token из словаря cookie, включая разрезанный NextAuth (.0/.1)."""
    if SESSION_COOKIE in cookies and cookies[SESSION_COOKIE]:
        return cookies[SESSION_COOKIE]
    parts = []
    idx = 0
    while f"{SESSION_COOKIE}.{idx}" in cookies and cookies[f"{SESSION_COOKIE}.{idx}"]:
        parts.append((idx, cookies[f"{SESSION_COOKIE}.{idx}"]))
        idx += 1
    if parts:
        return "; ".join(f"{SESSION_COOKIE}.{i}={v}" for i, v in parts)
    return ""


def _session_token_from_jar(session) -> str:
    """Собирает session-token из cookie-jar, включая разрезанный NextAuth (.0/.1)."""
    jar = session.cookie_jar.filter_cookies(yarl.URL(CHATGPT_BASE))
    return _session_token_from_cookies_map({k: v.value for k, v in jar.items()})


def _session_token_from_responses(resp) -> str:
    """Резервно извлекает session-token из Set-Cookie ответа и его редиректов."""
    found: dict[str, str] = {}
    for hop in (*(getattr(resp, "history", ()) or ()), resp):
        for name, morsel in (getattr(hop, "cookies", None) or {}).items():
            if name == SESSION_COOKIE or name.startswith(SESSION_COOKIE + "."):
                if morsel.value:
                    found[name] = morsel.value
    return _session_token_from_cookies_map(found)


async def _follow_chain(session, url: str, max_hops: int = 8) -> str:
    """Идёт по GET-редиректам до конца; возвращает финальный URL."""
    for _ in range(max_hops):
        if not url:
            break
        try:
            async with session.get(url, allow_redirects=False,
                                   timeout=_timeout()) as r:
                if r.status in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "")
                    url = _next_url(str(r.url), loc)
                    continue
                return url
        except Exception:
            return url
    return url


def _missing_oauth(step, meta):
    return (f"{step}: HTTP {meta['status']} [format] — ticket/callback не найдены "
            f"в полученных данных, {_meta_str(meta)}. Причина не установлена.")


def _oauth_failure(step, status, headers, raw, meta):
    reason, cat, markers = _error_detail(status, headers, raw)
    if cat == CAT_ACCESS and ("edge/cloudflare" in markers or "region" in markers):
        _edge_block_set(f"{step} HTTP {status}")
    if not markers:
        reason = "запрос отклонён"
    return (f"{step}: HTTP {status} [{cat}] — {reason}, {_meta_str(meta)}"
            + (f", маркеры={','.join(markers)}" if markers else "") + f". {_hint_for(cat)}")




def _client_id_from(url: str) -> str:
    """client_id из настоящего authorize-URL, если сервис его показал."""
    m = re.search(r"[?&]client_id=([A-Za-z0-9_\-]+)", url or "")
    return m.group(1) if m else ""


async def _oauth_entry(s, authorize_url: str = "") -> tuple[str, str, str]:
    """
    Резервный вход: официально поддерживаемый OAuth authorize («Sign in with OpenAI»,
    публичный client_id веб-входа) напрямую на auth.openai.com — без шага
    chatgpt.com/api/auth/csrf, который может быть отклонён edge-защитой хоста.
    Те же запросы, что делает браузер; защитные механизмы не обходятся.
    Возвращает (ticket, callback, detail).
    """
    params = {
        "client_id": _client_id_from(authorize_url) or AUTH_CLIENT_ID,
        "response_type": "code",
        "redirect_uri": f"{CHATGPT_BASE}/api/auth/callback/openai",
        "scope": "openid profile email offline_access",
    }
    # точный URL, который только что выдал сам chatgpt.com, надёжнее собранного вручную
    url = authorize_url or str(yarl.URL(f"{AUTH_BASE}/oauth/authorize").with_query(params))
    detail = "oauth/authorize → "
    visited = set()
    for _ in range(8):
        if not url or url in visited:
            break
        visited.add(url)
        r, cat, err = await _request(s, "GET", url, allow_redirects=False)
        if r is None:
            return "", "", detail + f"{err} [{CAT_NETWORK}] ({_network_label()})"
        async with r:
            loc = r.headers.get("Location", "")
            # читаем страницу целиком (до PAGE_READ_LIMIT): ticket/callback могут быть
            # в разметке дальше первых 16 КБ, а для диагностики хватает и их
            raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
            status, headers = r.status, dict(r.headers)
            meta = _safe_meta(r, len(raw))
        body = raw.decode("utf-8", "replace")
        if status >= 400:
            return "", "", _oauth_failure("oauth/authorize", status, headers, raw, meta) + " — резервный вход не дал ticket/callback"
        cb = _callback_re().search(loc) or _callback_re().search(body)
        if cb:
            return "", cb.group(0), detail + "callback"
        m = _TICKET_RE.search(loc) or _TICKET_RE.search(str(r.url)) or _TICKET_RE.search(body)
        if m:
            return m.group(1), "", detail + "ticket"
        if status in (301, 302, 303, 307, 308):
            url = _next_url(str(r.url), loc)
            continue
        return "", "", _missing_oauth("oauth/authorize", meta)
    return "", "", detail + "[format]: цепочка прервана, нет ticket/callback"


def _form_action(body: str, hint: str = "") -> str:
    """
    POST-адрес шага входа, найденный в HTML. OpenAI рендерит формы вида
    <form ... action="/log-in/password" ...>. `hint` — подстрока, которой должен
    быть обязан соответствовать action (например "password"); если подсказка не
    найдена — возвращается первая /action из тела. Пустая строка — форма не распознана.
    """
    actions = re.findall(r'<form[^>]+action="([^"]+)"', body or "", re.IGNORECASE)
    if hint:
        for a in actions:
            if hint in a:
                return a
    for a in actions:
        if "/log-in" in a or "password" in a or "mfa" in a:
            return a
    return actions[0] if actions else ""


def _screen_of(body: str) -> str:
    """По разметке страницы определяет текущий шаг входа: password / mfa / unknown."""
    low = (body or "").lower()
    if "mfa" in low or "verification code" in low or "двухфактор" in low \
            or "two-factor" in low or "enter the code" in low:
        return "mfa"
    if 'type="password"' in low or "password" in low:
        return "password"
    return "unknown"


def _code_from_challenge(data) -> str:
    """Код email-верификации из JSON-ответа auth.openai.com (если сервис его показал)."""
    if isinstance(data, dict):
        for key in ("code", "verification_code", "otp"):
            v = data.get(key)
            if isinstance(v, str) and re.fullmatch(r"\d{4,8}", v.strip()):
                return v.strip()
    return ""


async def _next_totp_code(totp_secret: str, avoid_code: str = "") -> tuple[str, int]:
    """Генерирует свежий 2FA-код; при совпадении с avoid_code ждёт следующее 30-секундное окно."""
    secret = totp.normalize_secret(totp_secret)
    if not secret:
        return "", 0
    code, left = totp.fresh_code(secret)
    if code and avoid_code and code == avoid_code:
        wait_s = max(0.5, min(float(left if left else totp.seconds_left()) + 0.5,
                              float(totp.TOTP_PERIOD) + 1.0))
        log.info("TOTP: жду %.1f с до нового окна кода перед повторным входом", wait_s)
        await _totp_sleep(wait_s)
        code, left = totp.fresh_code(secret)
    return code, left


async def _login_chain(s, email_addr: str, password: str, totp_secret: str,
                       get_email_code, *, avoid_totp_code: str = "") -> tuple[str, str]:
    """
    Полная цепочка NextAuth → OAuth: csrf → signin/openai → authorize →
    email_password → (TOTP | код из письма) → callback → session-token из cookie-jar.
    Возвращает (session_token, detail); при неудаче token пустой и detail объясняет шаг.
    Best-effort: приватный поток может сменить разметку — тогда честная ошибка формата.
    """
    # 1. CSRF-токен NextAuth
    r, cat, err = await _request(s, "GET", f"{CHATGPT_BASE}/api/auth/csrf")
    if r is None:
        return "", f"csrf: {err} [{cat}] ({_network_label()})"
    async with r:
        csrf, err = await _csrf_result(r)
    if not csrf:
        return "", err

    # 2. signin/openai — редирект на реальный authorize (state/nonce живые)
    r, cat, err = await _request(
        s, "POST", f"{CHATGPT_BASE}/api/auth/signin/openai",
        data={"callbackUrl": f"{CHATGPT_BASE}/", "csrfToken": csrf, "json": "false"},
        headers={"Origin": CHATGPT_BASE, "Referer": f"{CHATGPT_BASE}/",
                 "Content-Type": "application/x-www-form-urlencoded"},
        allow_redirects=False)
    if r is None:
        return "", f"signin/openai: {err} [{cat}] ({_network_label()})"
    async with r:
        loc = r.headers.get("Location", "")
        raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
        meta = _safe_meta(r, len(raw))
        url = _next_url(str(r.url), loc) if r.status in (301, 302, 303, 307, 308) else ""
    if r.status >= 400:
        return "", _oauth_failure("signin/openai", r.status, r.headers, raw, meta)
    email_pw_url = ""
    if not url:
        authorize_url = ""
        body_signin = raw.decode("utf-8", "replace")
        try:
            signin_json = json.loads(body_signin) if body_signin.strip().startswith("{") else None
        except ValueError:
            signin_json = None
        if isinstance(signin_json, dict) and isinstance(signin_json.get("url"), str) and signin_json["url"].strip():
            url = _next_url(str(r.url), signin_json["url"].strip())
        else:
            m = re.search(r'(https://auth\.openai\.com/[^\s"\'<>]*authorize[^\s"\'<>]*)',
                          body_signin)
            if m:
                authorize_url = m.group(1)
            ticket, cb, detail = await _oauth_entry(s, authorize_url)
            if cb:
                return await _finish_with_callback(s, cb)
            if ticket:
                email_pw_url = f"{AUTH_BASE}/api/accounts/email_password?ticket={ticket}"
            else:
                return "", f"signin/openai: authorize-редирект не получен — {detail}"

    # 3–6. Идём по цепочке до email_password; ticket/callback ищем в теле и Location
    step_name = "authorize"
    visited = set()
    while url and url not in visited:
        visited.add(url)
        r, cat, err = await _request(s, "GET", url, allow_redirects=False)
        if r is None:
            return "", f"{step_name}: {err} [{cat}] ({_network_label()})"
        async with r:
            status = r.status
            headers = dict(r.headers)
            loc = headers.get("Location", "")
            raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
            meta = _safe_meta(r, len(raw))
            cur = str(r.url)
        body = raw.decode("utf-8", "replace")
        if status >= 400:
            return "", _oauth_failure(step_name, status, headers, raw, meta)
        cb = _callback_re().search(loc) or _callback_re().search(body)
        if cb:
            return await _finish_with_callback(s, cb.group(0))
        m = _TICKET_RE.search(loc) or _TICKET_RE.search(cur) or _TICKET_RE.search(body)
        if m and "email_password" not in (loc or cur):
            t = m.group(1)
            email_pw_url = f"{AUTH_BASE}/api/accounts/email_password?ticket={t}"
        if status in (301, 302, 303, 307, 308):
            nxt = _next_url(cur, loc)
            if "email_password" in nxt:
                email_pw_url = nxt
            step_name = "authorize→" + (nxt.split("?")[0].rsplit("/", 1)[-1] or "chain")
            url = nxt
            continue
        form = _form_action(body, "password")
        if form:
            email_pw_url = _next_url(cur, form)
            break
        screen = _screen_of(body)
        if screen == "password":
            email_pw_url = cur
            break
        return "", _missing_oauth(step_name, meta)

    if not email_pw_url:
        return "", ("цепочка oauth: страница ввода пароля не найдена "
                    "(нет ticket/form action). Причина не установлена.")

    # 7. Отправка логина/пароля
    r, cat, err = await _request(
        s, "POST", email_pw_url,
        json={"email": email_addr, "password": password, "screen_hint": "login"},
        headers={"Content-Type": "application/json", "Origin": AUTH_BASE,
                 "Referer": email_pw_url})
    if r is None:
        return "", f"email_password: {err} [{cat}] ({_network_label()})"
    async with r:
        status = r.status
        headers = dict(r.headers)
        raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
        meta = _safe_meta(r, len(raw))
        data = _parse_json_bytes(raw) if (r.content_type and "json" in r.content_type) else None
        loc = r.headers.get("Location", "")
    if status >= 400:
        reason, cat2, markers = _error_detail(status, headers, raw)
        return "", (f"email_password: HTTP {status} [{cat2}] — {reason}, {_meta_str(meta)}"
                    + f". {_hint_for(cat2)}")

    # 8. Следующий шаг: mfa / callback / redirect_to
    urls = _extract_urls(data) if data is not None else []
    body = raw.decode("utf-8", "replace")
    next_step = (loc or (urls[0] if urls else "")
                 or _form_action(body, "mfa") or _form_action(body, "password") or "")
    if next_step:
        next_step = _next_url(str(yarl.URL(email_pw_url)), next_step) \
            if next_step.startswith("/") else next_step
    cb = _callback_re().search(next_step) or _callback_re().search(body) or _callback_re().search(loc)
    if cb:
        return await _finish_with_callback(s, cb.group(0))

    needs_mfa = "mfa" in (next_step or "").lower() or _screen_of(body) == "mfa" \
        or "challenge" in (next_step or "").lower()
    if not needs_mfa:
        # пароля хватило: идём по оставшейся цепочке за callback
        if next_step:
            return await _follow_to_callback(s, next_step)
        return "", ("после email_password не найден ни callback, ни шаг 2FA "
                    "[format]. Причина не установлена.")

    # 9. 2FA: TOTP локально, иначе код из письма через колбэк
    code = ""
    via = ""
    if totp_secret:
        try:
            code, _left = await _next_totp_code(totp_secret, avoid_code=avoid_totp_code)
            if code:
                via = "TOTP"
                _LAST_TOTP_USED.set(code)
        except Exception:
            code = ""
    if not code and callable(get_email_code):
        for _ in range(max(1, LOGIN_EMAIL_CODE_TRIES)):
            try:
                code = await asyncio.wait_for(get_email_code(), timeout=LOGIN_EMAIL_CODE_WAIT_SECONDS * 2)
            except Exception:
                code = ""
            if code:
                via = "email"
                break
            await asyncio.sleep(LOGIN_EMAIL_CODE_WAIT_SECONDS)
    if not code:
        return "", ("шаг 2FA запрошен, но код недоступен: "
                    + ("нет TOTP-ключа и нет доступа к почте аккаунта"
                       if not get_email_code else "код из письма не получен"))

    mfa_url = next_step if ("mfa" in (next_step or "").lower()) else f"{AUTH_BASE}/api/accounts/mfa/authenticator"
    r, cat, err = await _request(
        s, "POST", mfa_url, json={"code": code},
        headers={"Content-Type": "application/json", "Origin": AUTH_BASE,
                 "Referer": mfa_url})
    if r is None:
        return "", f"mfa: {err} [{cat}] ({_network_label()})"
    async with r:
        status = r.status
        headers = dict(r.headers)
        raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
        meta = _safe_meta(r, len(raw))
        parsed_mfa = _parse_json_bytes(raw) if (r.content_type and "json" in r.content_type) else None
        data = parsed_mfa if isinstance(parsed_mfa, dict) else {}
        loc = r.headers.get("Location", "")
    if status >= 400:
        reason, cat2, markers = _error_detail(status, headers, raw)
        return "", (f"mfa ({via}): HTTP {status} [{cat2}] — {reason}, {_meta_str(meta)}"
                    + f". {_hint_for(cat2)}")
    cb = _callback_re().search(loc)
    if not cb and isinstance(data, dict):
        for u in _extract_urls(data):
            cb = _callback_re().search(u)
            if cb:
                break
    if not cb:
        chain_url = ""
        if isinstance(data, dict):
            us = _extract_urls(data)
            chain_url = us[0] if us else ""
        chain_url = chain_url or loc
        if chain_url:
            return await _follow_to_callback(s, chain_url)
        return "", _missing_oauth(f"mfa ({via})", meta)
    return await _finish_with_callback(s, cb.group(0))


async def _follow_to_callback(s, url: str) -> tuple[str, str]:
    """Идёт по GET-редиректам, пока в URL/теле не появится callback с code=; затем забирает токен."""
    visited = set()
    for _ in range(8):
        if not url or url in visited:
            break
        visited.add(url)
        r, cat, err = await _request(s, "GET", url, allow_redirects=False)
        if r is None:
            return "", f"callback-chain: {err} [{cat}] ({_network_label()})"
        async with r:
            status = r.status
            headers = dict(r.headers)
            loc = r.headers.get("Location", "")
            raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
            meta = _safe_meta(r, len(raw))
            cur = str(r.url)
        if status >= 400:
            return "", _oauth_failure("callback-chain", status, headers, raw, meta)
        cb = _callback_re().search(cur) or _callback_re().search(loc) \
            or _callback_re().search(raw.decode("utf-8", "replace"))
        if cb:
            return await _finish_with_callback(s, cb.group(0))
        if status in (301, 302, 303, 307, 308):
            url = _next_url(cur, loc)
            continue
        return "", _missing_oauth("callback-chain", meta)
    return "", "цепочка прервана: callback с code= не найден"


async def _finish_with_callback(s, callback_url: str) -> tuple[str, str]:
    """GET callback/openai?code=… — NextAuth выдаёт __Secure-next-auth.session-token."""
    r, cat, err = await _request(s, "GET", callback_url, allow_redirects=True)
    if r is None:
        return "", f"callback: {err} [{cat}] ({_network_label()})"
    async with r:
        meta = _safe_meta(r)
        token = _session_token_from_jar(s) or _session_token_from_responses(r)
    if token:
        return token, f"callback → HTTP {r.status}; session-token получен"
    return "", f"callback: HTTP {r.status} [{CAT_FORMAT}] — session-token в cookie не установлен, {_meta_str(meta)}"


async def login_get_session_token(email_addr: str, password: str, totp_secret: str = "",
                                  get_email_code=None, force: bool = False,
                                  avoid_totp_code: str = "") -> tuple[str, str]:
    """
    Полный автоматический вход по HTTP (CSRF → authorize → credentials → 2FA → callback)
    ради свежего session-token. Нужен, чтобы отозвать ВСЕ сессии, когда сохранённый
    токен мёртв или не задан, а также чтобы вернуть сессию боту после её удаления покупателем.
    Возвращает (token, detail); '' + честная ошибка при отказе любого шага.
    """
    _LAST_TOTP_USED.set("")
    if not force and edge_cooldown_active():
        return "", _cooldown_text()
    connector = None
    try:
        connector = _make_connector()
    except ProxyConfigError as e:
        return "", f"конфиг прокси: {e}"
    timeout = aiohttp.ClientTimeout(total=max(5, int(OPENAI_TIMEOUT or 25)))
    try:
        async with aiohttp.ClientSession(connector=connector, timeout=timeout,
                                         headers={"User-Agent": UA},
                                         cookie_jar=aiohttp.CookieJar(unsafe=True)) as s:
            return await _login_chain(
                s, email_addr, password, totp_secret, get_email_code,
                avoid_totp_code=avoid_totp_code,
            )
    except ProxyConfigError as e:
        return "", f"конфиг прокси: {e}"
    except _NETWORK_ERRORS as e:
        return "", f"сеть: {type(e).__name__} ({_network_label()})"


async def login_and_revoke_all(email_addr: str, password: str, totp_secret: str = "",
                               get_email_code=None, force: bool = False) -> tuple[bool, str]:
    """
    Резервный способ закрыть доступ: бот сам входит по логину/паролю (+2FA), получает
    свежий session-token и им отзывает все сессии (включая покупательскую).
    Успех=True только если отзыв подтверждён (accessToken перестал выдаваться).
    """
    token, detail = await login_get_session_token(email_addr, password, totp_secret,
                                                  get_email_code=get_email_code, force=force)
    used_totp = _LAST_TOTP_USED.get("")
    if not token:
        return False, f"вход не выполнен: {detail}"
    ok, rev_detail = await revoke_all_sessions(token)
    _LAST_TOTP_USED.set(used_totp)
    if ok:
        return True, f"вход выполнен ({detail}); отзыв всех сессий подтверждён: {rev_detail}"
    return False, (f"вход выполнен, но отзыв НЕ подтверждён: {rev_detail}. "
                   + LOGOUT_GUIDE)


async def restore_bot_session(email_addr: str, password: str, totp_secret: str = "",
                              get_email_code=None, force: bool = False,
                              avoid_totp_code: str = "") -> tuple[str, str]:
    """
    Повторный HTTP-вход по логину/паролю (+2FA) после подтверждённого logout_all,
    чтобы вернуть в базу бота живую сессию, удалённую покупателем.
    Перед возвратом проверяет, что новая сессия действительно активна.
    """
    token, detail = await login_get_session_token(
        email_addr, password, totp_secret,
        get_email_code=get_email_code, force=force,
        avoid_totp_code=avoid_totp_code,
    )
    if not token:
        return "", f"повторный вход не выполнен: {detail}"
    alive, why = await verify_session_token(token)
    if alive is True:
        return token, f"сессия восстановлена и подтверждена ({detail})"
    return "", f"токен получен, но проверка активности не прошла ({why})"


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
