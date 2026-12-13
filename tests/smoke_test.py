# -*- coding: utf-8 -*-
"""Смоук-тест логики аренды без реальных FunPay/OpenAI (всё на заглушках)."""
import asyncio
import os
import sys
import tempfile
import time

TMP = tempfile.mkdtemp()
os.environ["DB_PATH"] = os.path.join(TMP, "test.db")
# смоук-тест полностью офлайн: фолбэк «вход под конец аренды» не должен лезть в сеть
os.environ["LOGIN_REVOKE_AT_END"] = "0"
os.environ["BOT_TOKEN"] = ""
os.environ["FUNPAY_GOLDEN_KEY"] = "dummy"
os.environ["ACCOUNTS_FILE"] = os.path.join(TMP, "accounts.txt")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db  # noqa: E402
import engine as em  # noqa: E402
import mailer  # noqa: E402
import openai_auth as oa  # noqa: E402

# оригиналы: ниже файл подменяет сетовые функции на заглушки — в конце возвращаем,
# чтобы smoke_test, импортированный в один процесс с pytest-тестами, их не ломал.
ORIG = {name: getattr(oa, name) for name in
        ("revoke_all_sessions", "_session_alive", "login_and_revoke_all", "login_get_session_token")}

sent = []          # (chat_id, text)
admin_msgs = []


def send_funpay(chat_id, text):
    sent.append((chat_id, text))
    return True


def notify_admin(text):
    admin_msgs.append(text)


def last_text():
    return sent[-1][1]


ok = 0


def check(name, cond):
    global ok
    assert cond, "FAIL: " + name
    ok += 1
    print("ok -", name)


# --- парсинг длительности ---
check("parse 5 часов", em.parse_hours("✦ ChatGPT Plus • Аренда на 5 часов ⏳ , Аренда, Plus") == 5)
check("parse 1 час", em.parse_hours("ChatGPT Plus аренда 1 час") == 1)
check("parse amount x2", em.parse_hours("Аренда на 2 часа", amount=2) == 4)
check("parse unknown", em.parse_hours("ChatGPT Plus аренда") is None)
check("rental lot yes", em.is_rental_lot("✦ ChatGPT Plus • Аренда на 3 часа", "Аренда"))
check("rental lot no (CS2)", not em.is_rental_lot("CS2 PRIME пустой инвентарь", "CS2"))

# --- импорт аккаунтов ---
with open(os.environ["ACCOUNTS_FILE"], "w", encoding="utf-8") as f:
    f.write("# comment\nacc1@gmail.com|pass1|mailpass1||tok1\nacc2@mail.ru|pass2|mailpass2\n")
db.init_db()
added, updated = em.RentalEngine.import_accounts_file(os.environ["ACCOUNTS_FILE"])
check("import 2 accounts", added == 2 and updated == 0)
check("free count 2", db.free_accounts_count() == 2)

eng = em.RentalEngine(notify_admin, send_funpay)

# --- выдача ---
order1 = {"id": "AAA111", "description": "✦ ChatGPT Plus • Аренда на 3 часа ⏳ , Аренда, Plus",
          "price": 210, "buyer_id": 101, "buyer_name": "BuyerOne", "amount": 1,
          "subcategory": "Аренда", "chat_id": 5001}
res = eng.on_new_order(order1)
check("delivery ok", res.startswith("выдан"))
check("delivery text has creds", "acc1@gmail.com" in last_text() and "pass1" in last_text())
check("delivery text one-time code", "ОДИН раз" in last_text())
r1 = db.rental_by_order("AAA111")
check("rental 3h", abs(r1["ends_at"] - r1["started_at"] - 3 * 3600) < 2)
check("account busy", db.free_accounts_count() == 1)
check("double delivery blocked", eng.on_new_order(order1) == "заказ уже обработан")

# --- продление тем же покупателем ---
order_ext = dict(order1, id="AAA222", description="ChatGPT Plus • Аренда на 1 час")
res = eng.on_new_order(order_ext)
check("extension", res == "продлено")
r1b = db.rental_by_order("AAA111")
check("extended +1h", abs(r1b["ends_at"] - r1["ends_at"] - 3600) < 2)
check("extension text", "продлена" in last_text())

# --- одноразовый код ---
mailer.fetch_openai_mail = lambda *a, **k: {"kind": "login", "code": "123456", "subject": "code", "error": ""}
eng.on_message(5001, 101, "BuyerOne", "код")
check("code sent", "123456" in last_text())
check("code flag", db.rental_by_order("AAA111")["code_sent"] == 1)
eng.on_message(5001, 101, "BuyerOne", "!код")
check("code refused 2nd", "уже выдавался" in last_text())
eng.on_message(5001, 999, "Stranger", "код")
check("stranger ignored", "уже выдавался" in last_text())  # новых сообщений нет
eng.on_message(5001, 101, "BuyerOne", "время")
check("time cmd", "осталось" in last_text())
eng.on_message(5001, 101, "BuyerOne", "помощь")
check("help cmd", "Команды" in last_text())

# --- попытка сброса пароля ---
mailer.fetch_openai_mail = lambda *a, **k: {"kind": "reset", "code": "", "subject": "Reset your password", "error": ""}
db.reset_code_flag(r1["id"])
eng.on_message(5001, 101, "BuyerOne", "код")
check("reset alert admin", any("СБРОСЕ ПАРОЛЯ" in m for m in admin_msgs))
check("reset not forwarded", "Смена данных аккаунта запрещена" in last_text())

# --- завершение по таймеру с отзывом сессий ---
orig_revoke = oa.revoke_all_sessions
async def fake_revoke(token):
    return True, "fake logout ok"
oa.revoke_all_sessions = fake_revoke
with db.db() as c:
    c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() - 1, "AAA111"))
eng.tick()
check("expired msg", "окончена" in last_text() and "отозван" in last_text())
r1c = db.rental_by_order("AAA111")
check("rental inactive", r1c["active"] == 0 and r1c["kick_ok"] == 1)
check("account freed", db.free_accounts_count() == 2)
check("token refresh reminder", any("обновите токен" in m for m in admin_msgs))
check("token cleared after kick", db.account_by_email("acc1@gmail.com")["session_token"] == "")

# --- предупреждение перед концом ---
order2 = dict(order1, id="BBB111", buyer_id=202, buyer_name="BuyerTwo", chat_id=5002,
              description="ChatGPT Plus • Аренда на 1 час")
eng.on_new_order(order2)
with db.db() as c:
    c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() + 330, "BBB111"))
eng.tick()
check("warn sent", "осталось ~5 мин" in last_text())
check("warn once", db.rental_by_order("BBB111")["warned"] == 1)

# --- возврат ---
eng.on_refund("BBB111")
check("refund msg", "возврат" in last_text().lower())
check("refund ended", db.rental_by_order("BBB111")["active"] == 0)

# --- нет свободных аккаунтов ---
eng.on_new_order(dict(order1, id="CCC111", buyer_id=303, buyer_name="B3", chat_id=5003))
eng.on_new_order(dict(order1, id="CCC222", buyer_id=404, buyer_name="B4", chat_id=5004))
check("both busy", db.free_accounts_count() == 0)
eng.on_new_order(dict(order1, id="CCC333", buyer_id=505, buyer_name="B5", chat_id=5005))
check("no accounts text", "заняты" in last_text())
check("no accounts alert", any("Нет свободных аккаунтов" in m for m in admin_msgs))

# --- нераспознанная длительность ---
eng.on_new_order(dict(order1, id="DDD111", buyer_id=606, buyer_name="B6", chat_id=5006,
                      description="ChatGPT Plus аренда"))
check("unknown hours alert", any("не распознал длительность" in m for m in admin_msgs))

# --- админское завершение ---
res = eng.admin_end("CCC111")
check("admin end", "завершена" in res)

# --- миграция старой БД ---
old = os.path.join(TMP, "old.db")
import sqlite3
c = sqlite3.connect(old)
c.executescript("""
CREATE TABLE accounts(id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE NOT NULL,
 password TEXT DEFAULT '', session_token TEXT DEFAULT '', note TEXT DEFAULT '');
CREATE TABLE rentals(id INTEGER PRIMARY KEY AUTOINCREMENT, tg_id INTEGER NOT NULL,
 account_id INTEGER NOT NULL, funpay_order_id TEXT DEFAULT '', started_at REAL NOT NULL,
 ends_at REAL NOT NULL, active INTEGER NOT NULL DEFAULT 1, code TEXT DEFAULT '');
INSERT INTO accounts(email,password) VALUES('old@mail.ru','oldpass');
INSERT INTO rentals(tg_id,account_id,started_at,ends_at) VALUES(1,1,0,0);
""")
c.commit(); c.close()
import config
config.DB_PATH = old
db.DB_PATH = old
db.init_db()
accs = db.list_accounts()
check("migration accounts", accs and accs[0]["mail_password"] == "" and accs[0]["enabled"] == 1)
with db.db() as c:
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
check("migration rentals_legacy", "rentals_legacy" in tables)
check("migration new rentals works", db.create_rental(1, 1, "x", "ZZZ", 1, 1) > 0)

# --- тексты без HTML для FunPay ---
check("funpay texts plain", "<" not in oa.delivery_text_password("X", "e@mail", "p", 3, "18:00 МСК"))

# --- многострочное добавление аккаунтов ---
added, updated, skipped = em.add_accounts_text(
    "# коммент\nmulti1@x.com|pw1|mp1\nкривая строка\nmulti2@y.com|pw2|mp2|imap.yandex.ru|tok2")
check("multiline add", added == 2 and skipped == 1)
check("multiline fields", db.account_by_email("multi2@y.com")["session_token"] == "tok2")

# --- очередь заказов: нет аккаунтов -> автоотдача после добавления ---
config.DB_PATH = os.path.join(TMP, "pending.db")
db.DB_PATH = config.DB_PATH
db.init_db()
eng2 = em.RentalEngine(notify_admin, send_funpay, resolve_chat=lambda name: 0)
porder = {"id": "PEND1", "description": "ChatGPT Plus • Аренда на 2 часа", "price": 140,
          "buyer_id": 901, "buyer_name": "PendingBuyer", "amount": 1,
          "subcategory": "Аренда", "chat_id": 7001}
res = eng2.on_new_order(porder)
check("pending when no accounts", res == "нет свободных аккаунтов" and db.pending_count() == 1)
check("pending no-accounts text", "заняты" in last_text())
em.add_accounts_text("pend@x.com|pw|mp||tok")
delivered = eng2.retry_pending(force_now=True)
check("pending auto delivered", delivered == ["PEND1"])
check("pending rental created", db.rental_by_order("PEND1") is not None)
check("pending queue empty", db.pending_count() == 0)

# --- нет чата с покупателем -> тоже в очередь ---
porder2 = dict(porder, id="PEND2", buyer_id=902, buyer_name="Ghost", chat_id=0)
res = eng2.on_new_order(porder2)
check("pending when no chat", res == "не найден чат с покупателем" and db.pending_count() == 1)
db.remove_pending_order("PEND2")

# --- аккаунт без пароля не выдаётся ---
db.add_account("empty@x.com", "", "", "", "")
check("empty password not free", db.free_accounts_count() == 0)

# --- /rotate: новый пароль + сброс токена + включение ---
rotated = db.update_account("empty@x.com", password="newpass", session_token="", enabled=1)
acc = db.account_by_email("empty@x.com")
check("rotate updates", rotated and acc["password"] == "newpass" and acc["session_token"] == "")

# --- мёртвый session-token не считается успешным отзывом ---
oa.revoke_all_sessions = orig_revoke
async def dead_session(session, token):
    return False, "empty session"
oa._session_alive = dead_session
from unittest.mock import patch
with patch.object(oa, "LOGOUT_ENDPOINTS", []), patch.object(oa, "OPENAI_PROXY", None):
    ok2, detail2 = asyncio.run(oa.revoke_all_sessions("dead-token"))
check("dead token not success", ok2 is False and "недействителен" in detail2)

# --- cookie: голое значение и готовая строка ---
check("cookie wrap", oa._cookie_header("abc") == "__Secure-next-auth.session-token=abc")
check("cookie raw", oa._cookie_header(
    "__Secure-next-auth.session-token.0=a; __Secure-next-auth.session-token.1=b"
).startswith("__Secure-next-auth.session-token.0"))

# --- проверка почты на смену пароля во время аренды ---
mailer.fetch_openai_mail = lambda *a, **k: {
    "kind": "reset", "code": "", "subject": "Your password was changed", "error": ""}
before = len(admin_msgs)
eng2._last_security_check = 0
eng2.security_tick()
check("security alert", any("password was changed" in m.lower() for m in admin_msgs[before:]))

# --- /token: разрезанная cookie не режется (parse_token_args) ---
check("token args plain", em.parse_token_args("a@x.com eyJhbGciOi") == ("a@x.com", "eyJhbGciOi"))
check("token args split cookie", em.parse_token_args(
    "a@x.com __Secure-next-auth.session-token.0=aaa; __Secure-next-auth.session-token.1=bbb")
    == ("a@x.com", "__Secure-next-auth.session-token.0=aaa; __Secure-next-auth.session-token.1=bbb"))
check("token args newline cookie", em.parse_token_args(
    "a@x.com __Secure-next-auth.session-token.0=aaa;\n__Secure-next-auth.session-token.1=bbb")
    == ("a@x.com", "__Secure-next-auth.session-token.0=aaa; __Secure-next-auth.session-token.1=bbb"))
check("token args missing", em.parse_token_args("a@x.com") is None
      and em.parse_token_args("") is None and em.parse_token_args("a@x.com   ") is None)
check("cookie header normalizes", "\n" not in oa._cookie_header(
    "  __Secure-next-auth.session-token.0=a;\n .1=b  "))

# --- fetch_order: количество из описания (у FunPayAPI.Order нет amount) ---
import funpay as fp  # noqa: E402
w = fp.FunPayWorker(engine=None, notify_admin=notify_admin)
check("fetch_order guard no account", w.fetch_order("X") is None)


class FakeOrder:
    id = "ORD9"
    short_description = "✦ ChatGPT Plus • Аренда на 2 часа ⏳ , 3 шт"
    sum = 420.0
    buyer_id = 1301
    buyer_username = "AmountBuyer"
    subcategory = None
    status = None


class FakeAccount:
    def get_order(self, oid):
        return FakeOrder()


w.account = FakeAccount()
w.resolve_chat = lambda name: 9201
d = w.fetch_order("ORD9")
check("fetch_order amount from desc", d and d["amount"] == 3 and d["price"] == 420.0)
check("fetch_order status str", d["status"] == "" and d["subcategory"] == "")
check("fetch_order chat", d["chat_id"] == 9201 and d["buyer_name"] == "AmountBuyer")
check("amount x hours", em.parse_hours(d["description"], d["amount"]) == 6)


class FakeStatus:
    name = "REFUNDED"


class FakeSub:
    name = "Аренда"


class FakeOrder2(FakeOrder):
    status = FakeStatus()
    subcategory = FakeSub()


class FakeAccount2:
    def get_order(self, oid):
        return FakeOrder2()


w.account = FakeAccount2()
d2 = w.fetch_order("ORD9")
check("fetch_order status enum to str", d2["status"] == "REFUNDED" and d2["subcategory"] == "Аренда")
for desc, want in (("2 шт", 2), ("3 x", 3), ("2*", 2), ("4 ×", 4), ("2 шт.", 2),
                   ("без количества", 1), ("2x5", 1)):
    found = fp.FunPayWorker.AMOUNT_RE.search(desc)
    got = max(1, int(found.group(1))) if found else 1
    check(f"amount re {desc!r}", got == want)

# --- /resend: повторная отправка данных + честный отказ при недоставке ---
config.DB_PATH = os.path.join(TMP, "resend.db")
db.DB_PATH = config.DB_PATH
db.init_db()
em.add_accounts_text("resend1@x.com|pw|mp||tok\nresend2@x.com|pw|mp||tok")
eng_r = em.RentalEngine(notify_admin, send_funpay)
rorder = {"id": "RSND1", "description": "ChatGPT Plus • Аренда на 2 часа", "price": 140,
          "buyer_id": 1101, "buyer_name": "ResendBuyer", "amount": 1,
          "subcategory": "Аренда", "chat_id": 9001}
eng_r.on_new_order(rorder)
check("resend ok", "повторно отправлены" in eng_r.admin_resend("RSND1"))
check("resend unknown order", "не найдена" in eng_r.admin_resend("NOPE"))


def send_fail(chat_id, text):
    sent.append((chat_id, text))
    return False


eng_r.send_funpay = send_fail
check("resend fail honest", "Не удалось" in eng_r.admin_resend("RSND1"))
before = len(admin_msgs)
eng_r.on_new_order(dict(rorder, id="RSND2", buyer_id=1102, buyer_name="B2", chat_id=9002))
check("deliver fail alerts resend", any("/resend RSND2" in m for m in admin_msgs[before:]))

# --- код не помечается выданным, если FunPay не принял сообщение ---
mailer.fetch_openai_mail = lambda *a, **k: {"kind": "login", "code": "777777", "subject": "code", "error": ""}
eng_r.on_message(9001, 1101, "ResendBuyer", "код")
check("code flag stays 0 on fail", db.rental_by_order("RSND1")["code_sent"] == 0)
check("code fail admin hint", any("/code RSND1" in m for m in admin_msgs))
eng_r.send_funpay = send_funpay
eng_r.on_message(9001, 1101, "ResendBuyer", "код")
check("code retry delivered", "777777" in last_text()
      and db.rental_by_order("RSND1")["code_sent"] == 1)

# --- анти-спам очереди: повторные попытки не спамят покупателя и админа ---
config.DB_PATH = os.path.join(TMP, "antispam.db")
db.DB_PATH = config.DB_PATH
db.init_db()
eng_q = em.RentalEngine(notify_admin, send_funpay, resolve_chat=lambda name: 0)
qorder = {"id": "SPAM1", "description": "ChatGPT Plus • Аренда на 2 часа", "price": 140,
          "buyer_id": 1201, "buyer_name": "QueueBuyer", "amount": 1,
          "subcategory": "Аренда", "chat_id": 9101}
check("queue first notify", eng_q.on_new_order(qorder) == "нет свободных аккаунтов")
n_sent, n_admin = len(sent), len(admin_msgs)
eng_q.retry_pending(force_now=True)
eng_q.retry_pending(force_now=True)
check("queue repeat silent buyer", len(sent) == n_sent)
check("queue repeat silent admin", len(admin_msgs) == n_admin)
db.add_pending_order("NOTRENT", dict(qorder, id="NOTRENT", description="CS2 PRIME пустой инвентарь",
                                     subcategory="CS2"), "no_accounts")
db.add_pending_order("REF1", dict(qorder, id="REF1", status="REFUNDED"), "no_accounts")
eng_q.retry_pending(force_now=True)
check("queue cleaned non-rental/refund", db.pending_count() == 1)

# =====================================================================
#  2FA (TOTP): аккаунты формата email|пароль_от_chatgpt|ключ_для_2fa.cn
# =====================================================================
import totp as tt  # noqa: E402

SEC = "JBSWY3DPEHPK3PXP"          # тестовый ключ 2FA — такой же показывает 2fa.cn
RFC_SEC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # ASCII "12345678901234567890" из RFC 6238

# --- сам алгоритм: векторы RFC 6238 ---
check("rfc6238 vectors", all(
    tt.code_at(RFC_SEC, t, digits=8) == want for t, want in (
        (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
        (1234567890, "89005924"), (2000000000, "69279037"))))
check("code is 6 digits by default", len(tt.code_at(SEC)) == 6 and tt.code_at(SEC).isdigit())
check("seconds_left in window", 1 <= tt.seconds_left() <= 30)

# --- сверка с pyotp, если он стоит (в прод-зависимостях его нет — код считается на stdlib) ---
try:
    import pyotp as _pyotp
except ImportError:
    _pyotp = None
if _pyotp is not None:
    check("matches pyotp", all(_pyotp.TOTP(SEC).at(int(t)) == tt.code_at(SEC, t)
                               for t in (1700000000, 1750000000, 1800000000, time.time())))
else:
    print("-- pyotp не установлен, сверка с эталоном пропущена")

# --- нормализация и распознавание ключа ---
check("normalize otpauth url", tt.normalize_secret(
    "otpauth://totp/OpenAI:a@b.com?secret=jbswy3dpehpk3pxp&issuer=OpenAI") == SEC)
check("normalize spaces/lower", tt.normalize_secret(" jbsw y3dp ehpk 3pxp ") == SEC)
check("normalize garbage", tt.normalize_secret("пароль с пробелами") == "")
check("valid secret", tt.is_valid_secret(SEC) and not tt.is_valid_secret("ABC"))
check("detect uppercase secret", tt.looks_like_totp(SEC))
check("detect otpauth url", tt.looks_like_totp("otpauth://totp/x?secret=" + SEC))
check("detect gmail app password", not tt.looks_like_totp("abcd efgh ijkl mnop"))
check("detect mail password", not tt.looks_like_totp("mailAppPass789"))
check("detect short token", not tt.looks_like_totp("tok1"))
check("prefix 2fa wins", tt.looks_like_totp("2fa:" + SEC))
check("prefix mail wins", not tt.looks_like_totp("mail:" + SEC))
_codes = {tt.code_at(SEC, time.time() + s * 30) for s in (-1, 0, 1)}
_wrong = next(c for c in ("000000", "000001", "123456") if c not in _codes)
check("verify good code", tt.verify(SEC, tt.code_at(SEC)))
check("verify bad code", not tt.verify(SEC, _wrong))
check("describe masks secret", "JBSW…" in tt.describe(SEC) and SEC not in tt.describe(SEC))

# --- ожидание нового окна, чтобы код не протух у покупателя ---
_slept = []
_real_sleep = time.sleep
tt.time.sleep = lambda s: _slept.append(s)
try:
    tt.fresh_code(SEC, min_remaining=tt.seconds_left() + 5, max_wait=12)
    check("fresh_code waits new window", len(_slept) == 1 and 4.9 <= _slept[0] <= 5.2)
    _slept.clear()
    tt.fresh_code(SEC, min_remaining=tt.seconds_left() + 40, max_wait=12)
    check("fresh_code no endless wait", not _slept)
    _slept.clear()
    tt.fresh_code(SEC, min_remaining=0, max_wait=12)
    check("fresh_code no wait when asked", not _slept)
finally:
    tt.time.sleep = _real_sleep

# --- разбор строк аккаунтов ---
p = em.parse_account_line("two@x.com|Passw0rd|" + SEC)
check("parse 2fa format", p and p["totp_secret"] == SEC and p["password"] == "Passw0rd"
      and p["mail_password"] == "")
p = em.parse_account_line("old@x.com|pw|mailpass|imap.mail.ru|eyJhbGciOiJkaXIi.fake")
check("parse legacy 5 fields", p["mail_password"] == "mailpass" and p["imap_host"] == "imap.mail.ru"
      and p["session_token"].startswith("eyJ") and p["totp_secret"] == "")
p = em.parse_account_line("ph@x.com|pw|mailpass||tok1")
check("parse empty imap placeholder", p["session_token"] == "tok1" and p["imap_host"] == "")
p = em.parse_account_line("mix@x.com|pw|2fa:" + SEC + "|mailpass|imap.yandex.ru|tok2")
check("parse mixed prefixes", p["totp_secret"] == SEC and p["mail_password"] == "mailpass"
      and p["imap_host"] == "imap.yandex.ru" and p["session_token"] == "tok2")
p = em.parse_account_line("c@x.com||cookie|token:abc123")
check("parse cookie mode", p["mode"] == "cookie" and p["session_token"] == "abc123")
check("parse garbage line", em.parse_account_line("кривая строка") is None)
check("parse needs password field", em.parse_account_line("only@mail") is None)
check("summary shows 2fa", "2FA-ключ ✓" in em.account_summary(em.parse_account_line("s@x.com|pw|" + SEC)))
check("summary warns no code way",
      "код входа выдать не смогу" in em.account_summary(em.parse_account_line("n@x.com|pw")))

# --- выдача аренды 2FA-аккаунта и одноразовый код ---
config.DB_PATH = os.path.join(TMP, "totp.db")
db.DB_PATH = config.DB_PATH
db.init_db()
details = []
em.add_accounts_text("gpt2fa@x.com|Passw0rd!|" + SEC + "|token:eyJhbGciOiJkaXIi.fake", details)
em.add_accounts_text("nosec@x.com|pw|mailpass", details)
acc = db.account_by_email("gpt2fa@x.com")
check("totp saved", acc["totp_secret"] == SEC and acc["session_token"].startswith("eyJ"))
check("add details reported", any("2FA-ключ ✓" in d for d in details))
check("two accounts free", db.free_accounts_count() == 2)

eng_t = em.RentalEngine(notify_admin, send_funpay)
order_t = {"id": "TFA1", "description": "ChatGPT Plus • Аренда на 2 часа", "price": 140,
           "buyer_id": 2101, "buyer_name": "CodexBuyer", "amount": 1,
           "subcategory": "Аренда", "chat_id": 9501}
check("2fa delivery", eng_t.on_new_order(order_t).startswith("выдан"))
check("2fa delivery has creds", "gpt2fa@x.com" in last_text() and "Passw0rd!" in last_text())
check("2fa delivery mentions codex", "codex" in last_text().lower())
check("2fa delivery one-time code", "ОДИН раз" in last_text())
check("admin told code is 2fa", any("Код 2FA выдам покупателю один раз" in m for m in admin_msgs))

imap_calls = []


def imap_should_not_be_called(*a, **k):
    imap_calls.append(a)
    return {"kind": None, "code": "", "subject": "", "error": "IMAP не должен вызываться"}


mailer.fetch_openai_mail = imap_should_not_be_called
_orig_fresh = tt.fresh_code
tt.fresh_code = lambda secret, min_remaining=0, max_wait=0: (tt.code_at(secret), tt.seconds_left())
_expected = tt.code_at(SEC)
eng_t.on_message(9501, 2101, "CodexBuyer", "код")
check("totp code sent", _expected in last_text() or tt.code_at(SEC) in last_text())
check("totp code says seconds left", "сек" in last_text())
check("totp code says once", "единственная выдача" in last_text())
check("totp code without IMAP", not imap_calls)
r_t = db.rental_by_order("TFA1")
check("code marked totp", r_t["code_sent"] == 1 and r_t["code_source"] == "totp")
check("admin notified once-only", any("Повторно не выдаётся" in m for m in admin_msgs))
eng_t.on_message(9501, 2101, "CodexBuyer", "код")
check("totp code refused 2nd", "уже выдавался" in last_text())
eng_t.on_message(9501, 4242, "Stranger", "код")
check("stranger gets nothing new", "уже выдавался" in last_text())
check("admin override resend", "отправлен" in eng_t.admin_send_code("TFA1"))

# --- если FunPay не принял сообщение, код не считается выданным ---
eng_t.send_funpay = send_fail
db.reset_code_flag(r_t["id"])
_before = len(admin_msgs)
eng_t.on_message(9501, 2101, "CodexBuyer", "код")
check("totp flag stays 0 on fail", db.rental_by_order("TFA1")["code_sent"] == 0)
check("totp fail hint /code", any("/code TFA1" in m for m in admin_msgs[_before:]))
eng_t.send_funpay = send_funpay
_expected = tt.code_at(SEC)
eng_t.on_message(9501, 2101, "CodexBuyer", "код")
check("totp code delivered on retry",
      (_expected in last_text() or tt.code_at(SEC) in last_text())
      and db.rental_by_order("TFA1")["code_sent"] == 1)

# --- битый ключ: честный отказ, а не выдуманный код ---
db.update_account("gpt2fa@x.com", totp_secret="не-ключ")
db.reset_code_flag(db.rental_by_order("TFA1")["id"])
_before = len(admin_msgs)
eng_t.on_message(9501, 2101, "CodexBuyer", "код")
check("broken secret honest", "не настроена" in last_text())
check("broken secret admin hint", any("/totp gpt2fa@x.com" in m for m in admin_msgs[_before:]))
db.update_account("gpt2fa@x.com", totp_secret=SEC)
db.reset_code_flag(db.rental_by_order("TFA1")["id"])
eng_t.on_message(9501, 2101, "CodexBuyer", "код")
check("totp code after secret fix", db.rental_by_order("TFA1")["code_sent"] == 1)

# --- аккаунт вообще без способа выдать код ---
db.update_account("gpt2fa@x.com", enabled=0)
db.update_account("nosec@x.com", enabled=0)
em.add_accounts_text("nocode@x.com|pw")
r_no = em.RentalEngine(notify_admin, send_funpay)
_before = len(admin_msgs)
r_no.on_new_order(dict(order_t, id="TFA2", buyer_id=2102, buyer_name="NoCode", chat_id=9502))
check("no-code way warned at delivery", any("Код входа выдать не смогу" in m for m in admin_msgs[_before:]))
_before = len(admin_msgs)
r_no.on_message(9502, 2102, "NoCode", "код")
check("no-code way honest to buyer", "не настроена" in last_text())
check("no-code way admin alert", any("не задан ни 2FA-ключ" in m for m in admin_msgs[_before:]))
db.update_account("gpt2fa@x.com", enabled=1)
db.update_account("nosec@x.com", enabled=1)

# --- /totp: показать код, проверить ключ ---
out = eng_t.admin_totp("gpt2fa@x.com")
check("admin_totp shows code",
      (tt.code_at(SEC) in out or tt.code_at(SEC, time.time() - 30) in out) and "~" in out)
check("admin_totp verify good", "рабочий" in eng_t.admin_totp("gpt2fa@x.com", tt.code_at(SEC)))
check("admin_totp verify bad", "не подошёл" in eng_t.admin_totp("gpt2fa@x.com", _wrong))
check("admin_totp unknown email", "не найден" in eng_t.admin_totp("nope@x.com"))
check("admin_totp no secret", "нет 2FA-ключа" in eng_t.admin_totp("nosec@x.com"))
tt.fresh_code = _orig_fresh

# --- конец аренды: сессии отозваны, отчёт честный ---
revoked = []


async def revoke_totp(token):
    revoked.append(token)
    return True, "logout all ok"


oa.revoke_all_sessions = revoke_totp
with db.db() as c:
    c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() - 1, "TFA1"))
_before = len(admin_msgs)
eng_t.tick()
check("2fa rental ended msg", "окончена" in last_text() and "отозван" in last_text())
check("2fa session revoked", revoked and revoked[0].startswith("eyJ"))
check("2fa token cleared", db.account_by_email("gpt2fa@x.com")["session_token"] == "")
check("2fa report code source", any("2FA-код" in m for m in admin_msgs[_before:]))
check("2fa report protection", any("Аккаунт защищён 2FA" in m for m in admin_msgs[_before:]))
check("2fa account free again", db.free_accounts_count() == 2)
check("2fa stats", db.stats()["codes_totp"] >= 1 and db.stats()["totp_accounts"] == 1)

# --- тексты для FunPay остаются без HTML-разметки ---
check("totp texts plain", "<" not in oa.code_text_totp("X", "123456", 28)
      and "<" not in oa.delivery_text_password("X", "e@m", "p", 2, "18:00 МСК", code_mode="totp"))
check("help mentions codex", "codex" in oa.help_text("X", "18:00 МСК").lower())

# Нет токена при включённом резервном входе (HTTP 200 /log-in).
with patch.object(em, "LOGIN_REVOKE_AT_END", True), patch.object(oa, "login_and_revoke_all") as login:
    report = eng_t.admin_revoke("gpt2fa@x.com")
    login.assert_not_called()
    check("manual logout instructions", "Log out all" in report and "/release" in report)
    check("missing token keeps quarantine", db.account_by_email("gpt2fa@x.com")["quarantined"])
    check("manual release", "Карантин снят" in eng_t.admin_release("gpt2fa@x.com"))
    check("refund without confirmation", "не подтверждено" in oa.refund_text("X"))

print(f"\nALL {ok} CHECKS PASSED")

# --- боевые реализации обратно (см. ORIG выше) ---
for _name, _fn in ORIG.items():
    setattr(oa, _name, _fn)
assert oa.revoke_all_sessions is ORIG["revoke_all_sessions"]

