# -*- coding: utf-8 -*-
"""
Получение писем OpenAI из почтового ящика аккаунта по IMAP.

Зачем: при входе в ChatGPT с нового устройства OpenAI шлёт на почту аккаунта
одноразовый 6-значный код. Бот достаёт его из ящика и отдаёт покупателю в чат
FunPay РОВНО ОДИН РАЗ на аренду. Доступ к самой почте покупателю не передаётся,
поэтому сменить пароль (сброс пароля приходит письмом на почту) он не может.

Нужен «пароль приложения» почты (не основной пароль):
  mail.ru  — imap.mail.ru,  пароль приложения в настройках безопасности;
  yandex   — imap.yandex.ru, пароль приложения (IMAP включён в настройках);
  gmail    — imap.gmail.com, App Password (нужна 2FA);
  rambler  — imap.rambler.ru.
Outlook/Hotmail с 2024 года отключил вход по паролю для IMAP — не используйте.
"""
import email
import email.header
import imaplib
import logging
import re
import time
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime

from config import IMAP_TIMEOUT, IMAP_LOOKBACK_MINUTES

log = logging.getLogger("mailer")

IMAP_HOSTS = {
    "gmail.com": "imap.gmail.com", "googlemail.com": "imap.gmail.com",
    "mail.ru": "imap.mail.ru", "bk.ru": "imap.mail.ru", "inbox.ru": "imap.mail.ru",
    "list.ru": "imap.mail.ru", "internet.ru": "imap.mail.ru",
    "yandex.ru": "imap.yandex.ru", "ya.ru": "imap.yandex.ru", "yandex.com": "imap.yandex.ru",
    "yandex.by": "imap.yandex.ru", "yandex.kz": "imap.yandex.ru",
    "rambler.ru": "imap.rambler.ru", "lenta.ru": "imap.rambler.ru", "autorambler.ru": "imap.rambler.ru",
    "yahoo.com": "imap.mail.yahoo.com",
    "icloud.com": "imap.mail.me.com", "me.com": "imap.mail.me.com",
    "outlook.com": "outlook.office365.com", "hotmail.com": "outlook.office365.com",
}

CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
RESET_WORDS = ("reset your password", "password reset", "reset password",
               "password changed", "password was changed", "password has been changed",
               "change your password", "change of password",
               "сброс пароля", "сбросить пароль", "восстановление пароля", "смена пароля",
               "пароль изменен", "пароль изменён", "пароль был изменен", "пароль был изменён",
               "пароль успешно изменен", "пароль успешно изменён")
LOGIN_WORDS = ("login code", "verification code", "verify your email", "your code",
               "код для входа", "код подтверждения", "проверочный код", "your chatgpt code",
               "sign-in code", "one-time code")


def imap_host_for(email_addr: str, override: str = "") -> str:
    if override:
        return override
    domain = email_addr.rsplit("@", 1)[-1].lower()
    return IMAP_HOSTS.get(domain, "imap." + domain)


def _decode(value: str) -> str:
    if not value:
        return ""
    parts = email.header.decode_header(value)
    out = []
    for data, enc in parts:
        if isinstance(data, bytes):
            out.append(data.decode(enc or "utf-8", errors="replace"))
        else:
            out.append(data)
    return " ".join(out)


def _body_text(msg) -> str:
    texts = []
    for part in msg.walk():
        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                payload = part.get_payload(decode=True)
                if payload:
                    texts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
            except Exception:
                continue
    text = "\n".join(texts)
    return re.sub(r"<[^>]+>", " ", text)


def fetch_openai_mail(email_addr: str, mail_password: str, imap_host: str = "",
                      since_ts: float | None = None) -> dict:
    """
    Ищет свежие письма OpenAI в INBOX.
    Возвращает {"kind": "login"|"reset"|None, "code": str, "subject": str, "error": str}.
    since_ts — не рассматривать письма старше этого момента (по умолчанию старт аренды - lookback).
    """
    result = {"kind": None, "code": "", "subject": "", "error": ""}
    if not mail_password:
        result["error"] = "Для ящика не задан пароль приложения (IMAP)."
        return result
    host = imap_host_for(email_addr, imap_host)
    cutoff = (since_ts or time.time()) - IMAP_LOOKBACK_MINUTES * 60
    conn = None
    try:
        conn = imaplib.IMAP4_SSL(host, 993, timeout=IMAP_TIMEOUT)
        conn.login(email_addr, mail_password)
        conn.select("INBOX", readonly=True)
        since_date = (datetime.utcfromtimestamp(cutoff) - timedelta(days=1)).strftime("%d-%b-%Y")
        status, data = conn.search(None, f'(SINCE "{since_date}")')
        if status != "OK":
            result["error"] = "IMAP search failed"
            return result
        ids = data[0].split()[-20:]  # последние 20 писем за период
        best = None
        for mid in reversed(ids):
            status, raw = conn.fetch(mid, "(RFC822)")
            if status != "OK" or not raw or not isinstance(raw[0], tuple):
                continue
            msg = email.message_from_bytes(raw[0][1])
            sender = (msg.get("From") or "").lower()
            if "openai" not in sender and "auth0" not in sender:
                continue
            try:
                mail_ts = parsedate_to_datetime(msg.get("Date")).timestamp()
            except Exception:
                mail_ts = time.time()
            if mail_ts < cutoff:
                continue
            subject = _decode(msg.get("Subject", ""))
            body = _body_text(msg)
            low = (subject + "\n" + body).lower()
            if any(w in low for w in RESET_WORDS):
                kind = "reset"
                code = ""
            else:
                codes = CODE_RE.findall(body) or CODE_RE.findall(subject)
                if not codes:
                    continue
                kind = "login"
                # код обычно стоит рядом со словом code/код — берём последний найденный
                code = codes[-1]
                if any(w in low for w in LOGIN_WORDS):
                    pass
            cand = {"kind": kind, "code": code, "subject": subject, "ts": mail_ts}
            # приоритет: самое свежее письмо; login важнее reset той же свежести
            if best is None or mail_ts >= best["ts"]:
                if best is None or mail_ts > best["ts"] or kind == "login":
                    best = cand
        if best:
            result.update(kind=best["kind"], code=best["code"], subject=best["subject"])
        return result
    except imaplib.IMAP4.error as e:
        result["error"] = f"IMAP: {e}"
        log.warning("IMAP error for %s: %s", email_addr, e)
        return result
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"
        log.warning("Mail fetch failed for %s: %s", email_addr, e)
        return result
    finally:
        if conn is not None:
            try:
                conn.logout()
            except Exception:
                pass
