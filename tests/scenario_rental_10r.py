# -*- coding: utf-8 -*-
"""
Тестовый сценарий аренды «Placeholder» — 10 рублей, ровно 120 секунд.

Изолированный тест-харнес: боевые модули (db.py / engine.py / openai_auth.py)
работают КАК В ПРОДАКШЕНЕ, но в отдельной временной базе и с подменёнными сетевыми
функциями OpenAI (отзыв сессий и вход по логину/паролю — имитация по world.json).
Никаких реальных авторизаций, паролей и токенов: все данные фиктивные
(example.invalid / FAKE-* / fake-*), чат FunPay и Telegram админа — журнал на диске.

Проверяемые сценарии (все — реальным кодом бота на реальной арендной базе):
  TEST10R-01  отзыв по session-token подтверждён           → аренда закрыта, токен стёрт,
                                                            выдача аккаунта доступна снова
  TEST10R-02  покупатель завершил ВСЕ сессии (в т.ч. сессию
              владельца), свою сохранил; пароль у аккаунта
              покупатель тоже сменил → вход-фолбэк невозможен → kick_ok=0, аккаунт
              АВТОМАТИЧЕСКИ в карантине, не выдаётся дальше
  TEST10R-03  у аккаунта сессии владельца не было вовсе
              (нет session-token) и вход-фолбэк не подтверждён → карантин
  TEST10R-04  покупатель выкинул сессию владельца, НО пароль не менял:
              бот под конец аренды САМ вошёл по логину/паролю (TOTP), получил
              свежий токен и закрыл ВСЕ сессии → доступ подтверждён, карантина нет

Плюс: имитация оплаты лота «Placeholder» (10 ₽), длительность ровно 120 с через
боевой путь FUNPAY_TITLE_SECONDS, таймер и уведомления переживают РЕАЛЬНЫЕ
перезапуски процесса (фаза run запускается несколько раз новыми процессами),
команды админа /release и /revoke (engine.admin_release / admin_revoke).

Запуск из корня репозитория:  python tests/scenario_rental_10r.py
Артефакты последнего прогона: .scenario_rental_10r_last/ (bot.db, world.json,
journal.jsonl, summary.json). Код выхода 0 — все проверки пройдены.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

# ---------------- Параметры тестового лота (по ТЗ) ----------------
LOT_TITLE = "Placeholder"          # название лота
LOT_DESC = "Placeholder"           # описание лота
PRICE_RUB = 10                     # цена, ₽
DURATION_SECONDS = 120             # длительность — ровно 120 секунд

# Фиктивные данные: example.invalid (RFC 2606), пароли/токены — заведомо вымышленные.
ACCOUNTS = [
    # email, пароль, mail_password, totp_secret(фикт.), session-token, кейс
    ("placeholder-acc-1@example.invalid", "FAKE-PASS-001", "", "", "fake-st-1-ok",
     "отзыв по токону подтверждён"),
    ("placeholder-acc-2@example.invalid", "FAKE-PASS-002", "", "", "fake-st-2-killed",
     "покупатель выкинул сессию владельца + сменил пароль → карантин"),
    ("placeholder-acc-3@example.invalid", "FAKE-PASS-003", "", "", "",
     "сессии владельца не было + вход невозможен → карантин"),
    ("placeholder-acc-4@example.invalid", "FAKE-PASS-004", "", "FAKETOTPSECRETEXAMPLE123", "fake-st-4-killed",
     "покупатель выкинул сессию владельца, пароль живой → спас вход-фолбэком"),
]
LOTS = [
    {"id": "TEST10R-01", "buyer_id": 90001, "buyer_name": "TestBuyer-1", "chat_id": 9001},
    {"id": "TEST10R-02", "buyer_id": 90002, "buyer_name": "TestBuyer-2", "chat_id": 9002},
    {"id": "TEST10R-03", "buyer_id": 90003, "buyer_name": "TestBuyer-3", "chat_id": 9003},
    {"id": "TEST10R-04", "buyer_id": 90004, "buyer_name": "TestBuyer-4", "chat_id": 9004},
]

RUNDIR = Path(os.environ["SCEN_RUN_DIR"]) if os.environ.get("SCEN_RUN_DIR") else None


def _apply_env(rundir: Path):
    os.environ["DB_PATH"] = str(rundir / "bot.db")
    os.environ["BOT_TOKEN"] = ""
    os.environ["FUNPAY_GOLDEN_KEY"] = "dummy"
    os.environ["ACCOUNTS_FILE"] = str(rundir / "accounts.none.txt")
    # как в продакшене: лот «Placeholder» — секундный (боевая карта FUNPAY_TITLE_SECONDS)
    os.environ["FUNPAY_TITLE_SECONDS"] = '{"placeholder": 120}'
    os.environ["RENT_KEYWORDS"] = "placeholder"   # на случай, если карта пуста/переопределена
    os.environ["AUTO_DELIVERY"] = "1"
    os.environ["SECURITY_CHECK_MINUTES"] = "0"    # почты в тесте нет
    os.environ["FUNPAY_POLL_INTERVAL"] = "2"
    # фолбэк-вход включён — именно его и тестируем (сетевые функции подменены)
    os.environ["LOGIN_REVOKE_AT_END"] = "1"


def journal(event: str, **data):
    rec = {"ts": time.time(), "pid": os.getpid(), "event": event}
    rec.update(data)
    with open(RUNDIR / "journal.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def load_world() -> dict:
    p = RUNDIR / "world.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"tokens": {}, "logins": {}}


def save_world(w: dict):
    (RUNDIR / "world.json").write_text(json.dumps(w, ensure_ascii=False, indent=1), encoding="utf-8")


# ---------------- Заглушки внешнего мира ----------------

def make_transport():
    """Вместо FunPay/Telegram пишет в журнал (ничего не отправляется наружу)."""
    def send_funpay(chat_id, text):
        journal("chat_send", chat_id=int(chat_id or 0), text=text)
        return True

    def notify_admin(text):
        journal("admin_notify", text=text)
    return send_funpay, notify_admin


def install_fake_openai():
    """
    Детерминированная имитация двух сетевых возможностей openai_auth:
      * revoke_all_sessions(token) — «выйти со всех устройств» сохранённым токеном;
        если мир помечает, что покупатель убил и сессию владельца, токен мёртв → False.
      * login_and_revoke_all(email, ...) — вход по логину/паролю + отзыв свежим токеном;
        мир знает, жив ли пароль (покупатель мог его сменить).
    """
    import openai_auth as oa

    async def fake_revoke_all_sessions(session_token: str):
        w = load_world()
        entry = w["tokens"].get(session_token, {})
        if entry.get("owner_killed_by_buyer"):
            res = (False, "session-token недействителен (accessToken не выдаётся) — отзыв "
                          "подтвердить нельзя (имитация: покупатель завершил все сессии, "
                          "собственную сохранил)")
        else:
            res = (True, "POST https://imitation.local/logout/all -> 200; проверка: "
                         "accessToken не выдаётся (имитация)")
        journal("revoke_call", token=session_token, ok=res[0], detail=res[1])
        return res

    async def fake_login_and_revoke_all(email_addr, password, totp_secret="", get_email_code=None,
                                      force=False):   # engine передаёт force для ручного /revoke
        w = load_world()
        entry = w["logins"].get(email_addr, {})
        if entry.get("ok"):
            res = (True, f"вход по логину/паролю {'+TOTP ' if totp_secret else ''}(имитация) → "
                         f"свежий token; logout all → все сессии закрыты, включая сохранённую "
                         f"покупателем")
        else:
            res = (False, f"вход не выполнен: HTTP 401 bad_credentials (имитация: покупатель "
                          f"сменил пароль, восстановление доступа не автоматизировано)")
        journal("login_revoke_call", email=email_addr, ok=res[0], detail=res[1])
        return res

    oa.revoke_all_sessions = fake_revoke_all_sessions
    oa.login_and_revoke_all = fake_login_and_revoke_all


def build_engine():
    import engine as em
    send_funpay, notify_admin = make_transport()
    return em.RentalEngine(notify_admin, send_funpay, resolve_chat=lambda name: 0)


# ---------------- Фазы (каждая — отдельный процесс = перезапуск бота) ----------------

def phase_pay():
    """Имитация оплаты четырёх заказов по 10 ₽ и БОЕВАЯ выдача: тот же путь
    engine.on_new_order, что и у реального заказа FunPay (AUTO_DELIVERY, очередь,
    доставка в чат, уведомления). Длительность берётся из боевой секундной карты."""
    _apply_env(RUNDIR)
    import db
    db.init_db()
    for email, password, mail_password, totp_secret, token, purpose in ACCOUNTS:
        db.add_account(email, password, mail_password=mail_password, imap_host="",
                       session_token=token, mode="password",
                       note=f"ТЕСТ 10₽/120с · {purpose}", totp_secret=totp_secret)
    w = {"tokens": {a[4]: {"owner_killed_by_buyer": False} for a in ACCOUNTS if a[4]},
         # «пароль живой» только у acc-4 (там вход-фолбэк обязан спасти)
         "logins": {a[0]: {"ok": "пароль живой" in a[5]} for a in ACCOUNTS}}
    save_world(w)
    eng = build_engine()
    for lot, acc in zip(LOTS, ACCOUNTS):
        order = {"id": lot["id"], "description": LOT_TITLE, "subcategory": LOT_DESC,
                 "price": PRICE_RUB, "buyer_id": lot["buyer_id"], "buyer_name": lot["buyer_name"],
                 "amount": 1, "chat_id": lot["chat_id"], "status": "paid (имитация)"}
        journal("payment_simulated", order_id=lot["id"], price_rub=PRICE_RUB,
                title=LOT_TITLE, description=LOT_DESC, buyer=lot["buyer_name"])
        result = eng.on_new_order(order)  # БОЕВОЙ автопуть (без force)
        rental = db.rental_by_order(lot["id"])
        journal("delivered", order_id=lot["id"], engine_result=result, account=acc[0],
                started_at=rental["started_at"] if rental else None,
                ends_at=rental["ends_at"] if rental else None,
                duration=(rental["ends_at"] - rental["started_at"]) if rental else None)
    print("PAY_OK")


def phase_resume():
    """Перезапуск бота сразу после оплаты: состояние только в БД. Симулируем атаки:
    покупатели TEST10R-02 и TEST10R-04 завершают все сессии (в т.ч. сессию владельца);
    TEST10R-02 дополнительно меняет пароль (вход-фолбэк не спасёт)."""
    _apply_env(RUNDIR)
    import db
    db.init_db()
    active = db.all_active_rentals()
    journal("restart_snapshot", active=[(r["funpay_order_id"], round(r["ends_at"], 3))
                                        for r in active], active_count=len(active))
    w = load_world()
    for t in ("fake-st-2-killed", "fake-st-4-killed"):
        w["tokens"].setdefault(t, {})["owner_killed_by_buyer"] = True
    w["logins"]["placeholder-acc-2@example.invalid"]["ok"] = False  # пароль сменён покупателем
    save_world(w)
    journal("simulated_attack",
            orders=["TEST10R-02", "TEST10R-04"],
            action="покупатели завершили ВСЕ сессии, включая сессию владельца, сохранив свою; "
                   "TEST10R-02 сменил пароль (фиктивная имитация)")
    print(f"RESUME_OK active={len(active)}")


def phase_run(max_seconds: float):
    """Новый процесс = перезапуск: боевой таймер engine.tick() каждые 2 секунды,
    пока живы аренды или не исчерпан бюджет процесса. Завершение процесса — снова
    перезапуск; отсчёт продолжается по ends_at из базы."""
    _apply_env(RUNDIR)
    import db
    db.init_db()
    install_fake_openai()
    eng = build_engine()
    active = len(db.all_active_rentals())
    journal("timer_process_start", active_on_start=active)
    t_end = time.time() + max_seconds
    while active > 0 and time.time() < t_end:
        eng.tick()
        active = len(db.all_active_rentals())
        if active == 0:
            journal("timer_all_ended", at=time.time())
            break
        time.sleep(2)
    print(f"RUN_DONE active={active}")


def _load_journal_messages():
    chat, admin = [], []
    p = RUNDIR / "journal.jsonl"
    if not p.exists():
        return chat, admin
    for line in p.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if rec.get("event") == "chat_send":
            chat.append((rec.get("chat_id"), rec.get("text", "")))
        elif rec.get("event") == "admin_notify":
            admin.append(rec.get("text", ""))
    return chat, admin


def _chat_for(chat, chat_id, needle):
    for cid, text in reversed(chat):
        if cid == chat_id and needle in text:
            return text
    return ""


def phase_verify():
    """Свежий процесс: проверки боевого состояния после перезапусков и реакции на
    незавершённый доступ (карантин, /revoke, /release, повторная выдача)."""
    _apply_env(RUNDIR)
    import db
    install_fake_openai()
    eng = build_engine()
    db.init_db()
    checks = []

    def check(name, cond, details=""):
        checks.append({"name": name, "ok": bool(cond), "details": str(details)[:400]})
        journal("check", name=name, ok=bool(cond), details=str(details)[:400])

    rows = {lot["id"]: db.rental_by_order(lot["id"]) for lot in LOTS}
    accs = {a[0]: db.account_by_email(a[0]) for a in ACCOUNTS}

    # --- 1. Лот: боевая выдача, ровно 120 с, завершение по таймеру ---
    for oid, r in rows.items():
        check(f"{oid}: завершена по таймеру (expired)",
              r and r["active"] == 0 and r["ended_reason"] == "expired",
              f"active={r and r['active']} reason={r and r['ended_reason']}")
        check(f"{oid}: длительность ровно 120 с",
              r and abs((r["ends_at"] - r["started_at"]) - DURATION_SECONDS) < 0.5,
              r and r["ends_at"] - r["started_at"])

    chat, admin = _load_journal_messages()
    d1 = _chat_for(chat, 9001, "оплачен")
    check("TEST10R-01: выдача реальным кодом, длительность показана «2 мин»",
          d1 and "2 мин" in d1 and "placeholder-acc-1@example.invalid" in d1, (d1 or "")[:120])

    # --- 2. Отзыв: три способа подтверждения доступа ---
    r1, r2 = rows["TEST10R-01"], rows["TEST10R-02"]
    r3, r4 = rows["TEST10R-03"], rows["TEST10R-04"]
    check("TEST10R-01: отзыв по session-token подтверждён (kicked=1, kick_ok=1)",
          r1["kicked"] == 1 and r1["kick_ok"] == 1)
    check("TEST10R-02: покупатель выкинул сессию владельца → отзыв НЕ подтверждён (kick_ok=0)",
          r2["kicked"] == 1 and r2["kick_ok"] == 0)
    check("TEST10R-03: сессии владельца не было → НЕ подтверждён (kicked=0, kick_ok=0)",
          r3["kicked"] == 0 and r3["kick_ok"] == 0)
    check("TEST10R-04: вход-фолбэк спас: бот вошёл по паролю и закрыл все сессии",
          r4["kicked"] == 1 and r4["kick_ok"] == 1)

    # --- 3. Карантин: автоматический, только при неподтверждённом доступе ---
    check("TEST10R-02: аккаунт автоматически в карантине",
          accs["placeholder-acc-2@example.invalid"]["quarantined"] == 1,
          accs["placeholder-acc-2@example.invalid"]["quarantine_reason"])
    check("TEST10R-03: аккаунт автоматически в карантине",
          accs["placeholder-acc-3@example.invalid"]["quarantined"] == 1)
    check("TEST10R-01: подтверждённый отзыв — карантина нет",
          accs["placeholder-acc-1@example.invalid"]["quarantined"] == 0)
    check("TEST10R-04: отзыв входом — карантина нет",
          accs["placeholder-acc-4@example.invalid"]["quarantined"] == 0)
    check("TEST10R-04: мёртвые токены стёрты из базы (01 и 04)",
          accs["placeholder-acc-1@example.invalid"]["session_token"] == "" and
          accs["placeholder-acc-4@example.invalid"]["session_token"] == "")

    # --- 4. Уведомления ---
    m2 = _chat_for(chat, 9002, "окончена")
    m3 = _chat_for(chat, 9003, "окончена")
    m4 = _chat_for(chat, 9004, "окончена")
    check("TEST10R-02: покупателю — окончание + «отзыв не сработал»", "не сработал" in m2, m2[:120])
    check("TEST10R-03: покупателю — окончание + «отзыв не сработал»", "не сработал" in m3, m3[:120])
    check("TEST10R-04: покупателю — «доступ отозван» (подтверждено входом)",
          "Доступ отозван" in m4, m4[:120])
    check("TEST10R-02: админу — тревога + карантин + подсказка /revoke",
          any("TEST10R-02" in m and "КАРАНТИНЕ" in m and "/revoke" in m for m in admin))
    check("TEST10R-03: админу — тревога + карантин",
          any("TEST10R-03" in m and "КАРАНТИНЕ" in m for m in admin))
    check("TEST10R-04: админу — отзыв через login+revoke",
          any("TEST10R-04" in m and "login+revoke" in m and "✅" in m for m in admin))
    warns = [m for (cid, m) in chat if "До конца аренды" in m]
    check("Предупреждения об окончании (боевое окно для короткого лота) — по всем 4",
          len(warns) == 4, len(warns))

    # --- 5. ПОВТОРНАЯ ВЫДАЧА: карантированные аккаунты блокируются реальной логикой ---
    # Гасим подтверждённые acc-1 и acc-4 (выключением) — в пуле только спорные acc-2/acc-3.
    db.update_account("placeholder-acc-1@example.invalid", enabled=0)
    db.update_account("placeholder-acc-4@example.invalid", enabled=0)
    order = {"id": "TEST10R-05", "description": LOT_TITLE, "subcategory": LOT_DESC,
             "price": PRICE_RUB, "buyer_id": 90105, "buyer_name": "NextBuyer", "amount": 1,
             "chat_id": 9105, "status": "paid (имитация)"}
    journal("payment_simulated", order_id="TEST10R-05", price_rub=PRICE_RUB, title=LOT_TITLE,
            description=LOT_DESC, probe=True)
    res = eng.on_new_order(order)
    r5 = db.rental_by_order("TEST10R-05")
    check("ФИКС: карантированные acc-2/acc-3 НЕ выдаются — заказ встает в очередь",
          res == "нет свободных аккаунтов" and r5 is None and db.pending_count() >= 1,
          f"result={res} pending={db.pending_count()}")
    db.remove_pending_order("TEST10R-05")

    # acc-4 возвращаем (acc-1 держим выключенным): заказ должен получить именно
    # ИСПРАВЛЕННЫЙ вход-фолбэком аккаунт — доказательство, что карантин не вечен.
    db.update_account("placeholder-acc-4@example.invalid", enabled=1)
    order = dict(order, id="TEST10R-06", buyer_id=90106, buyer_name="NextBuyer-2", chat_id=9106)
    res = eng.on_new_order(order)
    r6 = db.rental_by_order("TEST10R-06")
    got = db.account_by_id(r6["account_id"])["email"] if r6 else None
    check("Аккаунт после успешного вход-фолбэка снова в обороте (выдан TEST10R-06)",
          got == "placeholder-acc-4@example.invalid", got)
    if r6:
        db.finish_rental(r6["id"], False, False, "probe-cleanup")

    # --- 6. Ручные инструменты админа: /revoke (вход по паролю) и /release ---
    w = load_world()
    w["logins"]["placeholder-acc-2@example.invalid"]["ok"] = True  # админ восстановил пароль
    save_world(w)
    msg = eng.admin_revoke("placeholder-acc-2@example.invalid")
    acc2 = db.account_by_email("placeholder-acc-2@example.invalid")
    check("/revoke: бот вошёл, отозвал сессии и сам снял карантин",
          "✅" in msg and acc2["quarantined"] == 0 and acc2["session_token"] == "", msg[:160])
    msg = eng.admin_release("placeholder-acc-3@example.invalid")
    acc3 = db.account_by_email("placeholder-acc-3@example.invalid")
    check("/release: карантин снят вручную", "🔓" in msg and acc3["quarantined"] == 0, msg[:160])

    ok = sum(1 for c in checks if c["ok"])
    summary = {"checks_total": len(checks), "checks_ok": ok, "checks": checks}
    (RUNDIR / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1),
                                         encoding="utf-8")
    print(f"VERIFY_OK {ok}/{len(checks)}")
    for c in checks:
        print(("ok  - " if c["ok"] else "FAIL- ") + c["name"] +
              (f" :: {c['details']}" if not c["ok"] else ""))
    if ok != len(checks):
        sys.exit(1)


# ---------------- Оркестратор ----------------

def run_all() -> int:
    rundir = Path(tempfile.mkdtemp(prefix="scenario_rental_10r."))
    print("Каталог теста:", rundir)
    env = dict(os.environ, SCEN_RUN_DIR=str(rundir), PYTHONIOENCODING="utf-8")

    def child(phase, *args):
        t0 = time.time()
        p = subprocess.run([sys.executable, str(HERE / "scenario_rental_10r.py"), "--phase", phase, *args],
                           env=env, capture_output=True, text=True, timeout=300)
        out = (p.stdout or "").strip().splitlines()
        print(f"[{phase}] {out[-1] if out else ''} за {time.time() - t0:.1f} c"
              + (f"\nSTDERR: {p.stderr[-700:]}" if p.returncode else ""))
        return p

    t0 = time.time()
    if child("pay").returncode:
        return 1
    child("resume")
    remaining = None
    for _ in range(5):
        p = child("run", "40")
        tail = (p.stdout or "").strip().splitlines()
        if tail and "RUN_DONE" in tail[-1]:
            remaining = int(tail[-1].split("active=")[1])
        if remaining == 0:
            break
    p = child("verify")
    total = time.time() - t0
    keep = REPO / ".scenario_rental_10r_last"
    keep.mkdir(exist_ok=True)
    for f in keep.iterdir():
        if f.is_file():
            f.unlink()
    for name in ("bot.db", "world.json", "journal.jsonl", "summary.json"):
        src = rundir / name
        if src.exists():
            (keep / name).write_bytes(src.read_bytes())
    print(f"\nОбщее время сценария: {total:.1f} c (таймер лота — {DURATION_SECONDS} с реального времени)")
    print("Артефакты:", keep)
    return p.returncode


def main():
    global RUNDIR
    if len(sys.argv) >= 3 and sys.argv[1] == "--phase":
        sys.path.insert(0, str(REPO))
        RUNDIR = Path(os.environ["SCEN_RUN_DIR"])
        phase = sys.argv[2]
        if phase == "pay":
            phase_pay()
        elif phase == "resume":
            phase_resume()
        elif phase == "run":
            phase_run(float(sys.argv[3]) if len(sys.argv) > 3 else 40)
        elif phase == "verify":
            phase_verify()
        else:
            raise SystemExit("unknown phase")
        return 0
    return run_all()


if __name__ == "__main__":
    sys.exit(main())
