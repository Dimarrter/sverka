# -*- coding: utf-8 -*-
"""
Одноразовые коды 2FA (TOTP) — тот же алгоритм, что на 2fa.cn, в Google Authenticator
и подобных сервисах: по секретному ключу каждые 30 секунд получается новый 6-значный код.

Зачем это боту:
  Аккаунты ChatGPT/Codex часто защищены двухфакторной аутентификацией. При входе сайт
  просит код из приложения-аутентификатора. Продавец добавляет такой аккаунт строкой
      email|пароль_от_chatgpt|секрет_для_2fa.cn
  и бот САМ считает код по секрету и отдаёт покупателю РОВНО ОДИН РАЗ на заказ.

Важно:
  * Внешние сервисы (2fa.cn и т.п.) НЕ вызываются и секрет никуда не отправляется —
    код считается локально по RFC 6238 (HMAC-SHA1). Зависимостей нет, только stdlib.
  * Код живёт ~30 секунд, поэтому бот выдаёт его по запросу покупателя и сразу пишет,
    сколько секунд осталось на ввод.
  * Секрет в строке аккаунта может быть как «голым» ключом (JBSWY3DPEHPK3PXP), так и
    ссылкой otpauth://totp/...?secret=... — обе формы принимаются.
"""
import base64
import hashlib
import hmac
import logging
import re
import struct
import time
from urllib.parse import parse_qs, unquote, urlparse

from config import TOTP_DIGITS, TOTP_MAX_WAIT_SECONDS, TOTP_MIN_REMAINING_SECONDS, TOTP_PERIOD

log = logging.getLogger("totp")

B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

# Явные префиксы поля — снимают любую неоднозначность при разборе строки аккаунта.
TOTP_PREFIXES = ("2fa:", "totp:", "mfa:", "otp:", "2fa.cn:", "ключ2fa:")
MAIL_PREFIXES = ("mail:", "imap:", "почта:", "mailpass:")

_NON_B32 = re.compile(r"[^A-Z2-7]")
_SPACE_DASH = re.compile(r"[\s\-_]+")


# ---------------- разбор и нормализация секрета ----------------

def split_field_prefix(value: str) -> tuple[str, str]:
    """
    Отделяет явный префикс поля.
    Возвращает (вид, значение), где вид: 'totp' | 'mail' | '' (префикса не было).
    """
    raw = (value or "").strip()
    low = raw.lower()
    for pref in TOTP_PREFIXES:
        if low.startswith(pref):
            return "totp", raw[len(pref):].strip()
    for pref in MAIL_PREFIXES:
        if low.startswith(pref):
            return "mail", raw[len(pref):].strip()
    return "", raw


def _pad_b32(secret: str) -> str:
    return secret + "=" * ((8 - len(secret) % 8) % 8)


def normalize_secret(value: str) -> str:
    """
    Приводит секрет к каноническому виду: только A-Z2-7, без пробелов/дефисов/паддинга.
    Понимает ссылку otpauth://totp/OpenAI:user@mail?secret=XXXX&issuer=OpenAI.
    Возвращает '' если извлечь нечего.
    """
    raw = (value or "").strip()
    if not raw:
        return ""
    if raw.lower().startswith("otpauth://"):
        try:
            query = urlparse(raw).query
            raw = (parse_qs(query).get("secret") or [""])[0]
            raw = unquote(raw)
        except Exception:
            return ""
    raw = _SPACE_DASH.sub("", raw).upper()
    raw = raw.rstrip("=")
    if not raw or _NON_B32.search(raw):
        return ""
    return raw


def is_valid_secret(value: str) -> bool:
    """Секрет реально декодируется в ключ нужной длины (>= 80 бит, как у OpenAI)."""
    secret = normalize_secret(value)
    if len(secret) < 16:
        return False
    try:
        key = base64.b32decode(_pad_b32(secret), casefold=False)
    except Exception:
        return False
    return len(key) >= 10


def looks_like_totp(value: str) -> bool:
    """
    Эвристика: это секрет 2FA (как на 2fa.cn), а не пароль приложения почты?

    Правила (важен порядок):
      1. явный префикс 2fa:/totp:/mail: — решает всё;
      2. ссылка otpauth:// — всегда секрет;
      3. строка В ВЕРХНЕМ регистре из A-Z2-7 длиной >= 16 — секрет
         (2fa.cn и аутентификаторы показывают ключ заглавными);
      4. строчные буквы принимаются секретом только если есть цифры 2-7
         или длина >= 26: пароли приложений Gmail («abcd efgh ijkl mnop») состоят
         из одних строчных букв и не должны попасть в секрет.
    """
    kind, body = split_field_prefix(value)
    if kind == "totp":
        return is_valid_secret(body)
    if kind == "mail":
        return False
    raw = (value or "").strip()
    if not raw:
        return False
    if raw.lower().startswith("otpauth://"):
        return is_valid_secret(raw)
    secret = normalize_secret(raw)
    if not is_valid_secret(secret):
        return False
    core = _SPACE_DASH.sub("", raw)
    if core == core.upper():
        return True
    if core == core.lower():
        return any(ch in "234567" for ch in core) or len(secret) >= 26
    return False  # смешанный регистр — больше похоже на пароль почты


# ---------------- генерация кода ----------------

def _hotp(key: bytes, counter: int, digits: int) -> str:
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def _key(secret: str) -> bytes:
    return base64.b32decode(_pad_b32(secret), casefold=False)


def code_at(secret: str, ts: float | None = None, digits: int = TOTP_DIGITS,
            period: int = TOTP_PERIOD) -> str:
    """Код, действующий в момент ts (по умолчанию сейчас). '' если секрет негодный."""
    normalized = normalize_secret(secret)
    if not normalized:
        return ""
    try:
        key = _key(normalized)
    except Exception:
        return ""
    counter = int((ts if ts is not None else time.time()) // period)
    return _hotp(key, counter, digits)


def seconds_left(ts: float | None = None, period: int = TOTP_PERIOD) -> int:
    """Сколько целых секунд осталось до смены кода."""
    now = ts if ts is not None else time.time()
    return int(period - (now % period))


def verify(secret: str, code: str, window: int = 1, ts: float | None = None,
           digits: int = TOTP_DIGITS, period: int = TOTP_PERIOD) -> bool:
    """Проверка кода с окном ±window шагов (для /totp и отладки)."""
    code = (code or "").strip()
    if not code:
        return False
    now = ts if ts is not None else time.time()
    for step in range(-window, window + 1):
        if hmac.compare_digest(code_at(secret, now + step * period, digits, period), code):
            return True
    return False


def fresh_code(secret: str, min_remaining: int = TOTP_MIN_REMAINING_SECONDS,
               max_wait: int = TOTP_MAX_WAIT_SECONDS) -> tuple[str, int]:
    """
    Код с запасом времени на ввод: если до смены кода осталось меньше min_remaining
    секунд, бот коротко ждёт начала нового окна (не дольше max_wait) — иначе покупатель
    получит код, который протухнет, пока он дойдёт до страницы входа.

    Возвращает (код, секунд_действия). Код '' — секрет негодный.
    """
    left = seconds_left()
    wait = min_remaining - left
    if 0 < wait <= max_wait:
        log.info("TOTP: жду %.1f с до нового окна кода", wait)
        time.sleep(wait + 0.05)
        left = seconds_left()
    return code_at(secret), left


def describe(secret: str) -> str:
    """Короткое описание секрета для отчётов админу (без полного ключа)."""
    normalized = normalize_secret(secret)
    if not normalized:
        return "ключ не распознан"
    masked = normalized[:4] + "…" + normalized[-4:] if len(normalized) > 8 else normalized
    return f"ключ {masked} ({len(normalized)} симв.)"
