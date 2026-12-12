#!/usr/bin/env bash
# Быстрый запуск бота: ./start.sh   (смоук-тесты: ./start.sh test)
set -euo pipefail
cd "$(dirname "$0")"

if command -v python3 >/dev/null 2>&1; then PY=python3
elif command -v python >/dev/null 2>&1; then PY=python
else
  echo "[ОШИБКА] Python не найден. Установите python3 (3.11+) и пакет python3-venv."
  exit 1
fi

if [ ! -x venv/bin/python ]; then
  echo "[1/4] Создаю виртуальное окружение venv..."
  "$PY" -m venv venv
fi
VPY=venv/bin/python

if ! "$VPY" -c "import aiogram, aiohttp, dotenv, FunPayAPI" >/dev/null 2>&1; then
  echo "[2/4] Устанавливаю зависимости из requirements.txt..."
  "$VPY" -m pip install --disable-pip-version-check -q -r requirements.txt
fi

if [ ! -f .env ]; then
  cp .env.example .env
  echo "[3/4] Создан .env из примера — заполните FUNPAY_GOLDEN_KEY и FUNPAY_USER_AGENT!"
fi
if [ ! -f accounts.txt ]; then
  cp accounts.example.txt accounts.txt
  echo "[4/4] Создан accounts.txt из примера — добавьте аккаунты ChatGPT!"
fi

if ! "$VPY" - <<'PYEOF' >/dev/null 2>&1
import os
from dotenv import load_dotenv
load_dotenv('.enc')
load_dotenv('.env')
raise SystemExit(0 if os.getenv('FUNPAY_GOLDEN_KEY', '').strip() else 1)
PYEOF
then
  echo "[!] FUNPAY_GOLDEN_KEY не заполнен — автовыдача работать не будет. Откройте .env и впишите golden_key."
fi

if [ "${1:-}" = "test" ]; then
  echo
  echo "=== Смоук-тесты ==="
  exec "$VPY" tests/smoke_test.py
fi

echo
echo "=== Запуск бота. Остановка: Ctrl+C ==="
echo
exec "$VPY" bot.py
