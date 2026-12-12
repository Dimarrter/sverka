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
