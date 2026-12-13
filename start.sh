#!/usr/bin/env bash
# Быстрый запуск бота: ./start.sh   (смоук-тесты: ./start.sh test)
set -euo pipefail
cd "$(dirname "$0")"

# Подходит Python 3.10–3.13: aiogram 3.13.1 / pydantic-core 2.23.4 под 3.14 не собираются.
ok_py() {
  command -v "$1" >/dev/null 2>&1 &&
    "$1" -c "import sys; raise SystemExit(0 if (3,10) <= sys.version_info[:2] <= (3,13) else 1)" >/dev/null 2>&1
}

PY=""
for cand in python3.12 python3.11 python3.13 python3.10 python3 python; do
  if ok_py "$cand"; then PY="$cand"; break; fi
done
if [ -z "$PY" ]; then
  echo "[ОШИБКА] Нужен Python 3.10–3.13 (рекомендуется 3.12). Python 3.14 пока не подходит."
  echo "Debian/Ubuntu: sudo apt install python3.12 python3.12-venv"
  exit 1
fi
echo "Используемый Python: $("$PY" --version 2>&1)"

# пересоздаём venv, если он собран несовместимым Python
if [ -x venv/bin/python ] && ! venv/bin/python -c \
  "import sys; raise SystemExit(0 if (3,10) <= sys.version_info[:2] <= (3,13) else 1)" >/dev/null 2>&1; then
  echo "[!] venv создан несовместимым Python — пересоздаю..."
  rm -rf venv
fi
if [ ! -x venv/bin/python ]; then
  echo "[1/4] Создаю виртуальное окружение venv..."
  "$PY" -m venv venv
fi
VPY=venv/bin/python

if ! "$VPY" -c "import aiogram, aiohttp, dotenv, FunPayAPI, aiohttp_socks, bs4, socks" >/dev/null 2>&1; then
  echo "[2/4] Устанавливаю зависимости из requirements.txt..."
  "$VPY" -m pip install --disable-pip-version-check -q -r requirements.txt
fi

if [ ! -f .env ]; then
  cp .env.example .env
  echo "[3/4] Создан .env из примера — заполните FUNPAY_GOLDEN_KEY и FUNPAY_USER_AGENT!"
fi
if [ ! -f accounts.txt ]; then
  touch accounts.txt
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

# проверка пути до OpenAI (прокси + страна выхода): ./start.sh proxy
if [ "${1:-}" = "proxy" ]; then
  exec "$VPY" proxy_check.py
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
