# -*- coding: utf-8 -*-
"""Смоук-тест логики аренды без реальных FunPay/OpenAI (всё на заглушках)."""
import asyncio
import os
import sys
import tempfile
import time

TMP = tempfile.mkdtemp()
os.environ["DB_PATH"] = os.path.join(TMP, "test.db")
os.environ["BOT_TOKEN"] = ""
os.environ["FUNPAY_GOLDEN_KEY"] = "dummy"
os.environ["ACCOUNTS_FILE"] = os.path.join(TMP, "accounts.txt")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db  # noqa: E402
import engine as em  # noqa: E402
import mailer  # noqa: E402
import openai_auth as oa  # noqa: E402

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

print(f"\nALL {ok} CHECKS PASSED")
