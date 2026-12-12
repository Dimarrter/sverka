# -*- coding: utf-8 -*-
"""
Конфигурация бота.
Переменные окружения имеют приоритет над .enc и .env.
"""
import json
import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_DIR = Path(__file__).resolve().parent
load_dotenv(PROJECT_DIR / ".enc")
load_dotenv(PROJECT_DIR / ".env")

# --- Telegram ---
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
TELEGRAM_PROXY = os.getenv("TELEGRAM_PROXY") or None

# --- FunPay ---
# Личный токен FunPay берётся из cookies пользователя (см. README, раздел "Получение токена FunPay")
FUNPAY_GOLDEN_KEY = os.getenv("FUNPAY_GOLDEN_KEY", "")
FUNPAY_TOKEN = os.getenv("FUNPAY_TOKEN", "")  # cookie для старых конфигураций
FUNPAY_POLL_INTERVAL = int(os.getenv("FUNPAY_POLL_INTERVAL", "15"))  # секунд между проверками новых заказов

# --- База данных ---
DB_PATH = PROJECT_DIR / (os.getenv("DB_PATH") or "bot.db")

# --- Администратор ---
ADMIN_ID = int(os.getenv("ADMIN_ID") or os.getenv("ADMIN_IDS", "").split(",")[0].strip() or "0")

# --- ChatGPT / OpenAI (для "варианта проще": session-token вместо пароля) ---
# Как получить: открыть chatgpt.com в браузере арендного аккаунта ->
# DevTools (F12) -> Application/Хранилище -> Cookies -> скопировать значение cookie __Secure-next-auth.session-token
OPENAI_SESSION_TOKENS = [t for t in os.getenv("OPENAI_SESSION_TOKENS", "").split(",") if t.strip()]

# --- Настройки аренды по умолчанию (если товар на FunPay не описан в FUNPAY_OFFERS) ---
DEFAULT_RENT_MINUTES = int(os.getenv("DEFAULT_RENT_MINUTES", "60"))

# Маппинг: id товара/оффера на FunPay -> длительность аренды в минутах.
# Пример: {"123456789": 60, "123456790": 120, ...}
FUNPAY_OFFERS = {int(k): int(v) for k, v in json.loads(os.getenv("FUNPAY_OFFERS", "{}")).items()}
