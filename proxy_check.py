# -*- coding: utf-8 -*-
"""
Быстрая проверка пути до OpenAI без запуска бота: python proxy_check.py
Показывает страну выхода, IP и получает ли бот CSRF-токен напрямую и через OPENAI_PROXY.
Секреты в вывод не попадают.
"""
import asyncio
import logging
import sys

import openai_auth as oa


async def main() -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    print(await asyncio.wait_for(oa.probe_openai(), timeout=120))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except asyncio.TimeoutError:
        print("Проверка не завершилась за 120 с: ни прямой путь, ни прокси не ответили.")
        sys.exit(1)
