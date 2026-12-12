# -*- coding: utf-8 -*-
"""
Конфигурация бота.
Все секреты читаются из переменных окружения (или .env файла).
"""
import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# --- Telegram ---
BOT_TOKEN = os.getenv("BOT_TOKEN", "")

# --- FunPay ---
# Личный токен FunPay берётся из cookies пользователя (см. README, раздел "Получение токена FunPay")
FUNPAY_TOKEN = os.getenv("FUNPAY_TOKEN", "")          # значение cookie "token" с funpay.com
FUNPAY_USER_ID = int(os.getenv("FUNPAY_USER_ID", "0"))  # ваш id продавца на FunPay
FUNPAY_POLL_INTERVAL = int(os.getenv("FUNPAY_POLL_INTERVAL", "15"))  # секунд между проверками новых заказов

# --- База данных ---
DB_PATH = os.getenv("DB_PATH", "bot.db")

# --- Администратор ---
ADMIN_ID = int(os.getenv("ADMIN_ID", "0"))

# --- ChatGPT / OpenAI (для "варианта проще": session-token вместо пароля) ---
# Как получить: открыть chatgpt.com в браузере арендного аккаунта ->
# DevTools (F12) -> Application/Хранилище -> Cookies -> скопировать значение cookie __Secure-next-auth.session-token
OPENAI_SESSION_TOKENS = [t for t in os.getenv("OPENAI_SESSION_TOKENS", "").split(",") if t.strip()]

# --- Настройки аренды по умолчанию (если товар на FunPay не описан в FUNPAY_OFFERS) ---
DEFAULT_RENT_MINUTES = int(os.getenv("DEFAULT_RENT_MINUTES", "60"))

# Маппинг: id товара/оффера на FunPay -> длительность аренды в минутах.
# Пример: {"123456789": 60, "123456790": 120, ...}
import json
FUNPAY_OFFERS = {int(k): int(v) for k, v in json.loads(os.getenv("FUNPAY_OFFERS", "{}")).items()}
