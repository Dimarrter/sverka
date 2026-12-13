# -*- coding: utf-8 -*-
"""
Конфигурация бота.
Переменные окружения имеют приоритет над .enc и .env рядом с bot.py.
"""
import json
import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_DIR / ".enc")
load_dotenv(PROJECT_DIR / ".env")


def _bool(name: str, default: str = "1") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on", "да")


# --- Telegram (необязательно: без BOT_TOKEN бот работает только на FunPay) ---
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
TELEGRAM_PROXY = os.getenv("TELEGRAM_PROXY") or None
ADMIN_ID = int(os.getenv("ADMIN_ID") or os.getenv("ADMIN_IDS", "").split(",")[0].strip() or "0")

# --- FunPay ---
# golden_key берётся из cookie браузера, в котором выполнен вход на FunPay (см. README).
FUNPAY_GOLDEN_KEY = os.getenv("FUNPAY_GOLDEN_KEY", "")
# User-Agent ДОЛЖЕН совпадать с UA браузера, откуда взят golden_key, иначе FunPay разлогинит.
FUNPAY_USER_AGENT = os.getenv(
    "FUNPAY_USER_AGENT",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/125.0 Safari/537.36",
)
FUNPAY_PROXY = os.getenv("FUNPAY_PROXY") or None  # пример: http://user:pass@host:port
FUNPAY_REQUESTS_DELAY = float(os.getenv("FUNPAY_REQUESTS_DELAY", "6"))  # пауза между запросами Runner'а
FUNPAY_POLL_INTERVAL = int(os.getenv("FUNPAY_POLL_INTERVAL", "15"))  # секунд между проверками истёкших аренд

# Автоматическая выдача аккаунтов при оплате заказа.
AUTO_DELIVERY = _bool("AUTO_DELIVERY")
# Если тот же покупатель оплачивает ещё один лот во время активной аренды — продлевать его же аккаунт.
EXTEND_SAME_BUYER = _bool("EXTEND_SAME_BUYER")
# Слова-маркеры арендных лотов в описании заказа.
RENT_KEYWORDS = [s.strip().lower() for s in os.getenv("RENT_KEYWORDS", "chatgpt,chat gpt,gpt,гпт").split(",") if s.strip()]
# Точное название лота -> часы (если длительность не удаётся распознать из названия).
FUNPAY_TITLE_MAP = {k.strip().lower(): int(v) for k, v in json.loads(os.getenv("FUNPAY_TITLE_MAP", "{}")).items()}
# Длительность по умолчанию для ручной выдачи /deliver, если часы не распознаны.
DEFAULT_RENT_MINUTES = int(os.getenv("DEFAULT_RENT_MINUTES", "60"))
MAX_RENT_HOURS = int(os.getenv("MAX_RENT_HOURS", "12"))
# За сколько минут до конца предупреждать покупателя.
WARN_BEFORE_MINUTES = int(os.getenv("WARN_BEFORE_MINUTES", "10"))
# Часовой пояс для отображения времени окончания аренды (3 = МСК).
TZ_OFFSET_HOURS = int(os.getenv("TZ_OFFSET_HOURS", "3"))
# Как часто повторять выдачу заказов, ждущих аккаунтов (секунд).
PENDING_RETRY_SECONDS = int(os.getenv("PENDING_RETRY_SECONDS", "60"))
# Как часто проверять почту аккаунтов на письма о смене пароля во время аренды
# (0 = выключить проверку).
SECURITY_CHECK_MINUTES = int(os.getenv("SECURITY_CHECK_MINUTES", "10"))

# --- База данных ---
DB_PATH = PROJECT_DIR / (os.getenv("DB_PATH") or "bot.db")

# --- Аккаунты ChatGPT ---
# Файл со списком аккаунтов, импортируется при старте (формат в README и accounts.example.txt).
# Поддерживаются два способа выдачи кода входа:
#   email|пароль_chatgpt|секрет_2fa.cn          — код считается ботом (TOTP);
#   email|пароль_chatgpt|пароль_приложения_почты — код достаётся из письма (IMAP).
ACCOUNTS_FILE = PROJECT_DIR / (os.getenv("ACCOUNTS_FILE") or "accounts.txt")
IMAP_TIMEOUT = int(os.getenv("IMAP_TIMEOUT", "25"))
# Насколько глубоко смотреть почту при поиске кода (минуты до старта аренды).
IMAP_LOOKBACK_MINUTES = int(os.getenv("IMAP_LOOKBACK_MINUTES", "20"))

# --- Коды 2FA (TOTP, как на 2fa.cn) ---
# Длина кода и период обновления: OpenAI использует 6 цифр / 30 секунд.
TOTP_DIGITS = int(os.getenv("TOTP_DIGITS", "6"))
TOTP_PERIOD = int(os.getenv("TOTP_PERIOD", "30"))
# Если до смены кода осталось меньше N секунд — подождать нового окна, чтобы покупатель
# не получил код, который протухнет, пока он открывает страницу входа.
TOTP_MIN_REMAINING_SECONDS = int(os.getenv("TOTP_MIN_REMAINING_SECONDS", "12"))
# Максимальное время ожидания нового окна (секунд, не больше периода кода).
TOTP_MAX_WAIT_SECONDS = int(os.getenv("TOTP_MAX_WAIT_SECONDS", "12"))

# --- OpenAI: отзыв сессий («выйти со всех устройств») ---
# Приватные эндпоинты OpenAI могут меняться. Бот пробует их по очереди и проверяет результат.
# Если все варианты не сработали — бот сообщает админу, что сессии нужно закрыть вручную.
OPENAI_LOGOUT_ENDPOINTS = json.loads(os.getenv("OPENAI_LOGOUT_ENDPOINTS", json.dumps([
    "https://auth.openai.com/api/accounts/logout/all",
    "https://chatgpt.com/backend-api/accounts/logout_all",
    "https://auth.openai.com/api/accounts/sessions/logout_all",
])))
# Прокси для запросов к OpenAI (chatgpt.com / auth.openai.com).
# Нужен, если IP сервера бота заблокирован edge-защитой (Cloudflare 403).
# Поддерживаются HTTP(S) и SOCKS5: http://user:pass@host:port или socks5://user:pass@host:port
# Пустое значение = без прокси (прямое соединение).
OPENAI_PROXY = os.getenv("OPENAI_PROXY") or None)

# --- Тестовый/короткий лот: длительность В СЕКУНДАХ по названию ---
# Ключ — точное совпадение (или единственный подстроковый хит) названия заказа в
# нижнем регистре, значение — секунды. По умолчанию «Placeholder» = ровно 120 с
# (тестовый лот за 10 ₽, node=1355 offer=85044945). Существующие почасовые лоты
# не затрагиваются. Своё название задаётся в .env: FUNPAY_TITLE_SECONDS={"...":120}.
FUNPAY_TITLE_SECONDS = {str(k).strip().lower(): int(v) for k, v in json.loads(
    os.getenv("FUNPAY_TITLE_SECONDS", '{"placeholder": 120}')).items()}

# --- Вход в аккаунт под конец аренды (защита от «покупатель выкинул бота») ---
# Если отзыв по session-token НЕ подтверждён (токена нет / покупатель завершил
# сессию владельца, сохранив свою), бот выполняет полноценный вход по логину и
# паролю аккаунта (при необходимости — код 2FA из TOTP-ключа или из письма через
# IMAP) и сам закрывает ВСЕ сессии, включая покупательскую. Если прекратить
# доступ не удалось ни одним способом, подтвердить который можно, аккаунт
# автоматически уходит в карантин и НЕ выдаётся следующим покупателям, пока
# админ не закроет доступ вручную (/release) или бот не отзовёт сессии сам
# (/revoke). Отсутствие/смерть сессии владельца доказательством завершения
# сессии покупателя НЕ считается.
LOGIN_REVOKE_AT_END = _bool("LOGIN_REVOKE_AT_END")
# Ожидание кода из письма при входе (если OpenAI запросит email-код):
# сколько проверок почты и с каким интервалом (сек).
LOGIN_EMAIL_CODE_TRIES = int(os.getenv("LOGIN_EMAIL_CODE_TRIES", "4"))
LOGIN_EMAIL_CODE_WAIT_SECONDS = int(os.getenv("LOGIN_EMAIL_CODE_WAIT_SECONDS", "15"))

