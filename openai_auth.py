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
import os
import re
import time
from datetime import datetime, timezone

import aiohttp
import yarl

import totp
from config import OPENAI_LOGOUT_ENDPOINTS, OPENAI_PROXY, OPENAI_TIMEOUT, PROXY_SCHEMES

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
CAT_FORMAT = "format"        # ответ получен, но непригоден (нет CSRF/JSON, поток изменён)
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
        "server": (r.headers.get("Server", "") or "-")[:40],
        "redirects": len(r.history),
    }


def _meta_str(meta: dict) -> str:
    return ", ".join(f"{k}={v}" for k, v in meta.items())


async def _read_body_bounded(r, limit: int = BODY_DIAG_LIMIT) -> bytes:
    """Ограниченное чтение тела (диагностика): не более `limit` байт и 5 секунд."""
    try:
        return await asyncio.wait_for(r.content.read(limit), timeout=5)
    except Exception:
        return b""


def _title_of(body: bytes) -> str:
    """<title> страницы отказа — безопасная подсказка (в нём не бывает секретов)."""
    m = _TITLE_RE.search((body or b"").decode("utf-8", "replace"))
    return m.group(1).strip()[:80] if m else ""


def _html_diagnosis(body: bytes, headers=None, status: int | None = None) -> tuple[str, list[str]]:
    """
    Устанавливает причину отказа по маркерам HTML-страницы и заголовкам ответа.

    headers важен, когда тело не говорит ничего: страница-заглушка Turnstile или
    русскоязычная «Доступ запрещён» может не содержать ни одного из маркеров, но
    Server: cloudflare при 403 однозначно показывает, что отказала edge-защита
    хоста ДО приложения OpenAI (то есть запрос даже не дошёл до проверки пароля).
    Возвращает (причина, список маркеров).
    """
    text = (body or b"").decode("utf-8", "replace").lower()
    found = [name for name, marks in _HTML_MARKERS if any(m in text for m in marks)]
    title = _title_of(body)
    server = (headers.get("Server") if headers else "") or ""
    cf_ray = ""
    if headers:
        try:                                    # CF-Ray есть только у ответов Cloudflare
            cf_ray = headers.get("cf-ray", "") or ""
        except Exception:
            cf_ray = ""
    is_html = not text.strip() or text.lstrip()[:1] == "<" or "<html" in text[:2000]
    if not found and status is not None and status >= 400 and is_html \
            and ("cloudflare" in server.lower() or cf_ray):
        # Server: cloudflare / cf-ray бывают и у успешных ответов (весь OpenAI за Cloudflare),
        # поэтому вывод «отказала edge-защита» допустим только для ошибочного статуса.
        found = ["edge/cloudflare"]
    if not text.strip() and not found:
        return "пустое тело ответа", found
    if "edge/cloudflare" in found:
        m = re.search(r"error code:?\s*(\d{3,4})|cloudflare\s*(?:error\s*)?(\d{3,4})", text)
        code = next((g for g in (m.groups() if m else ()) if g), "")
        reason = "запрос отклонён edge-защитой хоста (Cloudflare) до приложения"
        if code:
            reason += f", код {code}"
        if title:
            reason += f", заголовок страницы: «{title}»"
        if not text.strip():
            reason += " (тело пустое — страница-заглушка не отдана целиком)"
        if cf_ray:
            reason += f", cf-ray {cf_ray.split('-')[0][:24]}"
        return reason, found
    if "region" in found:
        reason = "ограничение региона/VPN на стороне сервиса"
        if title:
            reason += f", заголовок страницы: «{title}»"
        return reason, found
    if "nextauth" in found or "auth.openai" in found:
        reason = "страница приложения авторизации без машинной причины отказа"
        if title:
            reason += f", заголовок страницы: «{title}»"
        return reason, found
    reason = ("получена HTML-страница без распознанных маркеров причины"
              + (f" (Server: {server[:24]})"
                 if server.strip() and server.strip() != "-" and (status is None or status >= 400)
                 else ""))
    if title:
        reason += f", заголовок страницы: «{title}»"
    return reason, found


def _category_for(status: int, data, markers: list[str]) -> str:
    if status in (401, 403):
        return CAT_ACCESS
    if status == 429:
        return CAT_RATE
    if status >= 500:
        return CAT_SERVER
    if status == 200:
        if isinstance(data, dict) and isinstance(data.get("csrfToken"), str) \
                and data["csrfToken"].strip():
            return CAT_OK
        return CAT_FORMAT
    return CAT_UNKNOWN


def _hint_for(cat: str) -> str:
    if cat == CAT_ACCESS:
        hint = ("Доступ запрещён ДО проверки пароля и 2FA: запрос отклонён защитой хоста или "
                "сервисом. Автоматические повторы приостановлены.")
        if not OPENAI_PROXY:
            hint += (" Если сервер стоит в регионе, закрытом для OpenAI (для chatgpt.com это, "
                     "в частности, РФ/Иран/Китай), задайте OPENAI_PROXY в .env — HTTP/SOCKS5 "
                     "прокси из разрешённого региона, после чего выполните /proxy для проверки.")
        else:
            hint += (f" Прокси задан (OPENAI_PROXY={_proxy_label()}): он не применён к этому "
                     "запросу либо сам заблокирован — выполните /proxy, чтобы увидеть, чем "
                     "отвечают прямой путь и путь через прокси.")
        hint += " При повторении передайте время и ID в поддержку."
        return hint
    if cat == CAT_RATE:
        return "Лимит запросов: попытки приостановлены до сброса лимита."
    if cat == CAT_SERVER:
        return "Ошибка сервиса: выполнено ограниченное число повторов с паузой, далее честный отказ."
    if cat == CAT_NETWORK:
        return "Сетевая ошибка: выполнено ограниченное число повторов с паузой, далее честный отказ."
    if cat == CAT_FORMAT:
        return ("Ответ получен, но CSRF-токен не извлечён: формат потока изменён или ответ "
                "не принадлежит сервису. Повторы бессмысленны.")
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
    log.warning("openai edge block: автоповторы входа приостановлены на %d с (%s)",
                EDGE_COOLDOWN_SECONDS, _EDGE_BLOCK["reason"])


def edge_cooldown_active() -> bool:
    return time.time() < _EDGE_BLOCK["until"]


def reset_edge_cooldown() -> None:
    _EDGE_BLOCK.update(until=0.0, reason="")


def _cooldown_text() -> str:
    return (f"вход приостановлен: edge-защита хоста ранее отклонила запрос "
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
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as e:
            err = f"{type(e).__name__}: {e}"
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
            log.warning("openai http: повтор %d/%d через %.0f с (%s %s -> %s)",
                        attempt + 1, retries, pause, method, yarl.URL(url).path, cat)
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


async def _session_alive(session, session_token: str) -> tuple[bool | None, str]:
    """True — сессия жива, False — мертва, None — не удалось определить (Cloudflare и т.п.)."""
    try:
        async with session.get(f"{CHATGPT_BASE}/api/auth/session",
                               headers=_headers(session_token), timeout=_timeout()) as r:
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
    details = [f"сеть: {_network_label()}"]
    try:
        connector = _make_connector()
    except ProxyConfigError as e:
        return False, f"отзыв не выполнялся: {e}"
    try:
        async with aiohttp.ClientSession(headers={"User-Agent": UA},
                                         connector=connector) as s:
            alive, why = await _session_alive(s, session_token)
            if alive is False:
                # Мёртвый токен продавца НЕ означает, что сессия покупателя тоже закрыта.
                return False, f"session-token недействителен ({why}) — отозвать сессии автоматически нельзя"
            access_token = ""
            if alive:
                try:
                    async with s.get(f"{CHATGPT_BASE}/api/auth/session",
                                     headers=_headers(session_token),
                                     timeout=_timeout()) as r:
                        data = await r.json(content_type=None)
                        access_token = (data or {}).get("accessToken", "")
                except Exception:
                    pass
            for url in OPENAI_LOGOUT_ENDPOINTS:
                try:
                    async with s.post(url, headers=_headers(session_token, access_token),
                                      json={}, timeout=_timeout()) as r:
                        details.append(f"{url} -> {r.status}")
                        if r.status in (200, 201, 202, 204):
                            alive_after, why = await _session_alive(s, session_token)
                            if alive_after is False:
                                return True, "; ".join(details) + f"; проверка: {why}"
                            if alive_after is None:
                                # Эндпоинт ответил успехом, но проверка убита edge-блокировкой:
                                # успех НЕ подтверждён (HTTP 403 не считается завершением операции).
                                return False, "; ".join(details) + \
                                    f"; проверка неопределённа ({why}) — отзыв НЕ подтверждён"
                except Exception as e:
                    details.append(f"{url} -> {type(e).__name__}")
            # запасной путь: NextAuth-логаут текущей сессии (не все устройства).
            # NextAuth принимает csrfToken в form-urlencoded теле — JSON-тело
            # приводило к гарантированному CSRF-отказу этого шага.
            try:
                async with s.get(f"{CHATGPT_BASE}/api/auth/csrf", headers=_headers(session_token),
                                 timeout=_timeout()) as r:
                    csrf, csrf_err = await _csrf_result(r)
                if csrf_err:
                    details.append("next-auth csrf -> " + csrf_err.split(". ")[0])
                if csrf:
                    async with s.post(f"{CHATGPT_BASE}/api/auth/logout",
                                      headers=_headers(session_token),
                                      data={"csrfToken": csrf, "callbackUrl": f"{CHATGPT_BASE}/"},
                                      timeout=_timeout()) as r:
                        details.append(f"next-auth logout -> {r.status}")
            except Exception as e:
                details.append(f"next-auth logout -> {type(e).__name__}")
            alive_after, why = await _session_alive(s, session_token)
            if alive_after is False:
                return True, "; ".join(details) + f"; проверка: {why}"
            if alive_after is None:
                return False, "; ".join(details) + \
                    f"; проверка неопределённа ({why}) — отзыв НЕ подтверждён"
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

# Публичный client_id веб-входа ChatGPT. OpenAI их меняет; если резервный вход начнёт
# отвечать invalid_authorize_request — обновите значение в .env (OPENAI_AUTH_CLIENT_ID)
# или просто поймайте настоящий из редиректа signin/openai (бот делает это сам, см. _OAUTH_HINT).
AUTH_CLIENT_ID = os.getenv("OPENAI_AUTH_CLIENT_ID", "app_X8zY6vW2pQ9tR3dE7nK1jL5gH")
# Реальный authorize-URL отдаёт сам chatgpt.com в редиректе signin/openai — он
# привязан к cookie конкретной сессии входа, поэтому передаётся аргументом, а не
# хранится в модуле (иначе резервный вход повторял бы чужой state/nonce).
SESSION_COOKIE = "__Secure-next-auth.session-token"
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
            reason = _redact(body.decode("utf-8", "replace")[:200]) or reason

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
    log.warning("openai diag: %s", _redact(msg))
    return "", msg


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
                                   timeout=_timeout()) as r:
                if r.status in (301, 302, 303, 307, 308):
                    loc = r.headers.get("Location", "")
                    url = _next_url(str(r.url), loc)
                    continue
                return url
        except Exception:
            return url
    return url


async def _nextauth_entry(s) -> tuple[str, str, list[str], str, str]:
    """
    Основной вход NextAuth: CSRF → signin/openai → цепочка редиректов до ticket/callback.
    Возвращает (ticket, callback, details, ошибка с категорией, authorize_url).
    authorize_url — настоящий адрес экрана входа из редиректа signin/openai: он нужен
    резервному входу, чтобы стартовать с того же URL, что и браузер (client_id, scope,
    state выдаёт сервис, угадать их из констант нельзя).
    """
    details: list[str] = []
    authorize = ""
    r, _cat, err = await _request(s, "GET", f"{CHATGPT_BASE}/api/auth/csrf",
                                  headers={"Accept": "application/json"})
    if r is None:
        return "", "", details, f"csrf: {err} [{CAT_NETWORK}]", authorize
    async with r:
        csrf, error = await _csrf_result(r)
    if error:
        return "", "", details, error, authorize
    r, _cat, err = await _request(s, "POST", f"{CHATGPT_BASE}/api/auth/signin/openai",
                                  data={"csrfToken": csrf, "callbackUrl": f"{CHATGPT_BASE}/"},
                                  allow_redirects=False)
    if r is None:
        return "", "", details, f"signin/openai: {err} [{CAT_NETWORK}]", authorize
    async with r:
        if r.status not in (301, 302, 303, 307, 308):
            raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
            reason, markers = _html_diagnosis(raw[:BODY_DIAG_LIMIT], r.headers, r.status)
            cat = _category_for(r.status, None, markers)
            if cat == CAT_ACCESS and ("edge/cloudflare" in markers or "region" in markers):
                _edge_block_set(f"signin/openai HTTP {r.status}: {reason}")
            return "", "", details, _redact(
                f"signin/openai: HTTP {r.status} [{cat}] — {reason}, {_meta_str(_safe_meta(r, len(raw)))}"
                + (f", маркеры={','.join(markers)}" if markers else "") + f". {_hint_for(cat)}"), authorize
        url = str(r.headers.get("Location", ""))
    authorize = url
    details.append("signin/openai → oauth")
    ticket, callback = "", ""
    for _ in range(8):
        if not url:
            break
        cb = _callback_re().search(url)
        if cb:
            callback = cb.group(0)
            break
        m = _TICKET_RE.search(url)
        if m and not ticket:
            ticket = m.group(1)
        r, _cat, err = await _request(s, "GET", url, allow_redirects=False, retries=0)
        if r is None:
            return ticket, callback, details, \
                f"цепочка oauth: {err} [{CAT_NETWORK}] ({_network_label()})", authorize
        async with r:
            raw = await _read_body_bounded(r, PAGE_READ_LIMIT)
            body = raw.decode("utf-8", "replace")
            status, headers = r.status, dict(r.headers)
            final_url = str(r.url)
            meta = _safe_meta(r, len(raw))
        cb = _callback_re().search(body) or _callback_re().search(url)
        if cb:
            callback = cb.group(0)
            break
        if not ticket:
            m = _TICKET_RE.search(final_url) or _TICKET_RE.search(body) or _TICKET_RE.search(url)
            if m:
                ticket = m.group(1)
        if status in (301, 302, 303, 307, 308):
            loc = headers.get("Location", "")
            url = _next_url(final_url, loc)
            continue
        if status < 400 and raw.lstrip()[:1] == b"<":
            # Страница входа получена, но ticket в разметке не найден: auth.openai.com
            # перешёл на SPA-экран, где ticket отдаётся внутренним API. Это смена потока
            # (format), а НЕ блокировка: кулдаун edge-защиты не включаем.
            return ticket, callback, details, (
                f"цепочка oauth: HTTP {status} [format] — экран входа получен, но ticket "
                f"в разметке не найден (поток авторизации OpenAI изменён), {_meta_str(meta)}. "
                "Автоматический вход сейчас невозможен: обновите session-token (/token) "
                "или закройте сессии вручную (chatgpt.com → Settings → Security)."), authorize
        # цепочка оборвалась на ошибочном ответе — ставим диагноз вместо «пусто»
        if status >= 400 or raw.lstrip()[:1] == b"<":
            reason, cat, markers = _error_detail(status, headers, raw)
            if cat == CAT_ACCESS and ("edge/cloudflare" in markers or "region" in markers):
                _edge_block_set(f"цепочка oauth HTTP {status}: {reason}")
            return ticket, callback, details, _redact(
                f"цепочка oauth: HTTP {status} [{cat}] — {reason}, {_meta_str(meta)}"
                + (f", маркеры={','.join(markers)}" if markers else "")
                + f". {_hint_for(cat)}"), authorize
        break
    return ticket, callback, details, "", authorize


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
    for _ in range(8):
        if not url:
            break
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
        cb = _callback_re().search(loc) or _callback_re().search(body)
        if cb:
            return "", cb.group(0), detail + "callback"
        m = _TICKET_RE.search(loc) or _TICKET_RE.search(str(r.url)) or _TICKET_RE.search(body)
        if m:
            return m.group(1), "", detail + "ticket"
        if status in (301, 302, 303, 307, 308):
            url = _next_url(str(r.url), loc)
            continue
        if status < 400 and raw.lstrip()[:1] == b"<":
            # дошли до экрана входа: auth.openai.com теперь отдаёт SPA, ticket отдаётся
            # внутренним API и в HTML его нет — это смена потока, а не блокировка
            return "", "", (detail + f"HTTP {status} [format]: экран входа получен, но ticket/"
                                     "callback в разметке не найдены (поток авторизации OpenAI "
                                     f"изменён), {_meta_str(meta)}. Автоматический вход сейчас "
                                     "невозможен: обновите session-token (/token) или закройте "
                                     "сессии вручную (chatgpt.com → Settings → Security).")
        # Молча вернуть «HTTP 403» нельзя: ставим диагноз по телу и заголовкам, как
        # на шаге csrf, иначе админ видит «причина не установлена» на резервном пути.
        if status >= 400 or raw.lstrip()[:1] == b"<":
            reason, cat, markers = _error_detail(status, headers, raw)
            if cat == CAT_ACCESS and ("edge/cloudflare" in markers or "region" in markers):
                _edge_block_set(f"oauth/authorize HTTP {status}: {reason}")
            return "", "", _redact(
                detail + f"HTTP {status} [{cat}]: {reason} — резервный вход не дал ticket/callback"
                + (f", маркеры={','.join(markers)}" if markers else "")
                + f", {_meta_str(meta)}. {_hint_for(cat)}")
        return "", "", detail + f"HTTP {status} [{_category_for(status, None, [])}]: " \
                                "резервный вход не дал ticket/callback"
    return "", "", detail + "цепочка прервана: ticket/callback не найдены"


async def login_get_session_token(email_addr: str, password: str, totp_secret: str = "",
                                  get_email_code=None, force: bool = False) -> tuple[str, str]:
    """
    Полноценный вход в chatgpt.com по логину/паролю.
    Возвращает (session_token, подробности); пустой token — вход не выполнен.
    get_email_code — async callable() -> str, если OpenAI попросит код из письма.
    force=True — одна попытка независимо от кулдауна edge-блокировки (ручной /revoke).
    Повторы внутри входа ограничены; при отказе edge-защиты (403 HTML) дальнейшие
    автоматические попытки приостанавливаются кулдауном, карантин снимает только админ.
    """
    if not email_addr or not password:
        return "", "нет логина/пароля аккаунта — войти нельзя"
    if not force and edge_cooldown_active():
        return "", _cooldown_text()
    try:
        connector = _make_connector()
    except ProxyConfigError as e:
        # конфигурация, а не блокировка: кулдаун edge-защиты НЕ включаем, иначе
        # одна опечатка в .env остановила бы автоматический отзыв на всех аккаунтах
        return "", f"вход не выполнялся: {e}"
    details: list[str] = [f"сеть: {_network_label()}"]
    try:
        async with aiohttp.ClientSession(headers={"User-Agent": UA},
                                         cookie_jar=aiohttp.CookieJar(unsafe=True),
                                         connector=connector) as s:
            # 1) Точка входа: NextAuth (CSRF + signin + цепочка). При отказе доступа
            #    (edge 403 HTML) или ошибке формата (поток изменён) — резервный вход
            #    через официально поддерживаемый OAuth authorize на auth.openai.com.
            ticket, callback = "", ""
            t1, c1, d1, e1, authorize = await _nextauth_entry(s)
            details.extend(d1)
            if e1 and ("[access]" in e1 or "[format]" in e1):
                t2, c2, d2 = await _oauth_entry(s, authorize)
                details.append("резервный вход oauth/authorize: " + d2)
                ticket, callback = t2, c2
                if not ticket and not callback:
                    return "", e1 + " | резервный вход не дал результата: " + d2
            elif e1:
                return "", e1
            else:
                ticket, callback = t1, c1
            if not ticket and not callback:
                return "", "; ".join(details) + " | не нашли ticket экрана входа (поток изменён?)"

            # 3) Логин/пароль
            if ticket:
                r = await s.post(f"{AUTH_BASE}/api/accounts/email_password",
                                 json={"email": email_addr, "password": password,
                                       "ticket": ticket, "auth_mode": "login", "language": "ru"},
                                 allow_redirects=False, timeout=_timeout())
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
                cb = _callback_re().search(blob) or next(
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
                                     allow_redirects=False, timeout=_timeout())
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
                                 json={"ticket": ticket}, timeout=_timeout())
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
                                     allow_redirects=False, timeout=_timeout())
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
                        cb = _callback_re().search(final)
                        if cb:
                            callback = cb.group(0)

            # 4) Завершение входа: NextAuth callback устанавливает cookie сессии
            if not callback:
                return "", "; ".join(details) + " | вход не доведён до callback (поток изменён?)"
            r, _cat, err = await _request(s, "GET", callback, allow_redirects=True, retries=0,
                                          timeout=_timeout())
            if r is None:
                return "", "; ".join(details) + f" | callback: {err} [{CAT_NETWORK}]"
            async with r:
                details.append(f"callback → HTTP {r.status}")
                if r.status in (401, 403):
                    # сессию с этой сети получить нельзя: честно отказываемся, повторы стоп
                    _edge_block_set(f"callback HTTP {r.status}")
                    return "", "; ".join(details) + \
                        (" | callback отклонён защитой хоста: завершить вход с этой сети "
                         "невозможно, session-token не получен (повторы приостановлены)")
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
                               get_email_code=None, force: bool = False) -> tuple[bool, str]:
    """
    «Система входа под конец сессии»: заходим в аккаунт по логину/паролю и свежим
    токеном закрываем ВСЕ сессии, включая сохранённую покупателем.
    Возвращает (подтверждён_ли_отзыв, детали).
    force=True — одна попытка независимо от кулдауна edge-блокировки (ручной /revoke).
    """
    token, detail = await login_get_session_token(email_addr, password, totp_secret,
                                                  get_email_code, force=force)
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
