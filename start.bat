@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title FastGoMarket bot

rem --- ищем Python ---
set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
    where python >nul 2>nul && set "PY=python"
)
if not defined PY (
    echo [ОШИБКА] Python не найден.
    echo Установите Python 3.11+ с https://python.org и отметьте "Add python.exe to PATH".
    pause
    exit /b 1
)

rem --- виртуальное окружение ---
if not exist "venv\Scripts\python.exe" (
    echo [1/4] Создаю виртуальное окружение venv...
    %PY% -m venv venv
    if errorlevel 1 goto :err
)
set "VPY=venv\Scripts\python.exe"

rem --- зависимости ---
"%VPY%" -c "import aiogram, aiohttp, dotenv, FunPayAPI" >nul 2>nul
if errorlevel 1 (
    echo [2/4] Устанавливаю зависимости из requirements.txt...
    "%VPY%" -m pip install --disable-pip-version-check -q -r requirements.txt
    if errorlevel 1 goto :err
)

rem --- файлы настроек из примеров ---
if not exist ".env" (
    copy /y ".env.example" ".env" >nul
    echo [3/4] Создан .env из примера — заполните FUNPAY_GOLDEN_KEY и FUNPAY_USER_AGENT!
)
if not exist "accounts.txt" (
    copy /y "accounts.example.txt" "accounts.txt" >nul
    echo [4/4] Создан accounts.txt из примера — добавьте аккаунты ChatGPT!
)

"%VPY%" -c "import os; from dotenv import load_dotenv; load_dotenv('.enc'); load_dotenv('.env'); raise SystemExit(0 if os.getenv('FUNPAY_GOLDEN_KEY','').strip() else 1)" >nul 2>nul
if errorlevel 1 (
    echo [!] FUNPAY_GOLDEN_KEY не заполнен — автовыдача работать не будет. Откройте .env и впишите golden_key.
)

rem --- смоук-тесты: start.bat test ---
if /i "%~1"=="test" (
    echo.
    echo === Смоук-тесты ===
    "%VPY%" tests\smoke_test.py
    pause
    exit /b 0
)

echo.
echo === Запуск бота. Остановка: Ctrl+C ===
echo.
"%VPY%" bot.py
if errorlevel 1 goto :err
pause
exit /b 0

:err
echo.
echo [ОШИБКА] Запуск не удался — смотрите сообщение выше.
pause
exit /b 1
