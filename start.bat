@echo off
chcp 65001 >nul
setlocal
set PYTHONUTF8=1
cd /d "%~dp0"
title FastGoMarket bot

rem --- ищем подходящий Python: 3.10-3.13 ---
rem (aiogram 3.13.1 / pydantic-core 2.23.4 под Python 3.14 не собираются)
set "PY="
for %%V in (3.12 3.11 3.13 3.10) do if not defined PY (
    py -%%V --version >nul 2>nul && set "PY=py -%%V"
)
if not defined PY (
    python -c "import sys; raise SystemExit(0 if (3,10) <= sys.version_info[:2] <= (3,13) else 1)" >nul 2>nul && set "PY=python"
)
if not defined PY (
    echo [ОШИБКА] Нужен Python 3.10-3.13 ^(рекомендуется 3.12^).
    echo Python 3.14 пока не подходит: под него нет готовых сборок aiogram/pydantic,
    echo а компиляция из исходников не работает.
    echo.
    echo Установка Python 3.12 ^(PowerShell^):  winget install -e --id Python.Python.3.12
    echo Или скачайте с https://www.python.org/downloads/release/python-31210/
    echo ^(при установке отметьте "Add python.exe to PATH"^).
    echo После установки запустите start.bat заново — он сам всё настроит.
    pause
    exit /b 1
)
echo Используемый Python:
%PY% --version

rem --- виртуальное окружение (пересоздаём, если venv собран несовместимым Python) ---
if exist "venv\Scripts\python.exe" (
    "venv\Scripts\python.exe" -c "import sys; raise SystemExit(0 if (3,10) <= sys.version_info[:2] <= (3,13) else 1)" >nul 2>nul
    if errorlevel 1 (
        echo [!] venv создан несовместимым Python — пересоздаю...
        rmdir /s /q venv
    )
)
if not exist "venv\Scripts\python.exe" (
    echo [1/4] Создаю виртуальное окружение venv...
    %PY% -m venv venv
    if errorlevel 1 goto :err
)
set "VPY=venv\Scripts\python.exe"

rem --- зависимости ---
"%VPY%" -c "import aiogram, aiohttp, dotenv, FunPayAPI, aiohttp_socks, bs4, socks" >nul 2>nul
if errorlevel 1 (
    echo [2/4] Устанавливаю зависимости из requirements.txt...
    "%VPY%" -m pip install --disable-pip-version-check -q -r requirements.txt
    if errorlevel 1 (
        echo [ОШИБКА] pip не смог установить зависимости. Проверьте интернет и запустите start.bat ещё раз.
        goto :err
    )
)

rem --- файлы настроек из примеров ---
if not exist ".env" (
    copy /y ".env.example" ".env" >nul
    echo [3/4] Создан .env из примера — заполните FUNPAY_GOLDEN_KEY и FUNPAY_USER_AGENT!
)
if not exist "accounts.txt" (
    type nul > "accounts.txt"
)

"%VPY%" -c "import os; from dotenv import load_dotenv; load_dotenv('.enc'); load_dotenv('.env'); raise SystemExit(0 if os.getenv('FUNPAY_GOLDEN_KEY','').strip() else 1)" >nul 2>nul
if errorlevel 1 (
    echo [!] FUNPAY_GOLDEN_KEY не заполнен — автовыдача работать не будет. Откройте .env и впишите golden_key.
)

rem --- проверка пути до OpenAI (прокси/страна выхода): start.bat proxy ---
if /i "%~1"=="proxy" (
    "%VPY%" proxy_check.py
    goto :finish
)

rem --- смоук-тесты: start.bat test ---
if /i "%~1"=="test" (
    echo.
    echo === Смоук-тесты ===
    "%VPY%" tests\smoke_test.py
    goto :finish
)

echo.
echo === Запуск бота. Остановка: Ctrl+C ===
echo.
"%VPY%" bot.py
if errorlevel 1 goto :err
pause
exit /b 0

:finish
exit /b %errorlevel%

:err
echo.
echo [ОШИБКА] Запуск не удался — смотрите сообщение выше.
pause
exit /b 1
