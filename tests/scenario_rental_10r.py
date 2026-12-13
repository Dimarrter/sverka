# -*- coding: utf-8 -*-
"""
Тестовый сценарий аренды «Placeholder» — 10 рублей, ровно 120 секунд.

Изолированный тест-харнес: НЕ меняет тарифы, тексты и логику бота, а запускает
боевые модули (db.py / engine.py / openai_auth.py) в отдельной временной базе
данных на ФИКТИВНЫХ данных. Никакой реальной авторизации, никаких настоящих
паролей/токенов и сетевых запросов к OpenAI/FunPay: отзыв сессий, чат FunPay и
Telegram-уведомления админа — заглушки, пишущие в журнал.

Проверяемые свойства:
  1. Имитация оплаты тестового лота (10 ₽) и автовыдача фиктивного аккаунта.
  2. Длительность аренды — ровно 120 секунд (ends_at - started_at == 120.0).
  3. Таймер: предупреждение и уведомление об окончании по факту, а не по памяти
     процесса — состояние переживает РЕАЛЬНЫЕ перезапуски (отдельные процессы).
  4. Три исхода отзыва доступа (главная проблема ТЗ):
       • TEST10R-01 — отзыв подтверждён (токен «жив» до конца, «logout all» сработал);
       • TEST10R-02 — покупатель досрочно завершил ВСЕ сессии, включая сессию
         владельца: токен умер, подтверждение отзыва получить невозможно;
       • TEST10R-03 — у аккаунта изначально не было session-token (сессии владельца
         нет) — отсутствие сессии владельца НЕ является доказательством
         завершения сессии покупателя.
  5. Повторная выдача: какие аккаунты текущая логика отдаёт следующему покупателю
     после незавершённого отзыва (фиксация риска), и демонстрация карантинного
     обхода средствами существующих примитивов (enabled=0), при котором такой
     аккаунт повторно НЕ выдаётся, а заказ встаёт в очередь.

Запуск из корня репозитория:  python tests/scenario_rental_10r.py
Артефакты: временный каталог .../scenario_rental_10r/ (bot.db, world.json,
journal.jsonl, summary.json). Выход процесса: 0 — все проверки пройдены.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent

# ---------------- Параметры тестового лота ----------------
LOT_TITLE = "Placeholder"          # название лота (по ТЗ)
LOT_DESC = "Placeholder"           # описание лота (по ТЗ)
PRICE_RUB = 10                     # цена тестового лота, рублей
DURATION_SECONDS = 120             # длительность — ровно 120 секунд

# Фиктивные данные: домен example.invalid зарезервирован RFC 2606, пароли/токены
# — вымышленные строки, в чат и журнал они попадают только как текст-заглушка.
ACCOUNTS = [
    # email, пароль (фиктивный), session-token (фиктивный), смысл кейса
    ("placeholder-acc-1@example.invalid", "FAKE-PASS-001", "fake-st-1-session-token-ok",
     "отзыв подтверждён"),
    ("placeholder-acc-2@example.invalid", "FAKE-PASS-002", "fake-st-2-session-token-killed",
     "покупатель завершил сессию владельца — отзыв НЕ подтвердить"),
    ("placeholder-acc-3@example.invalid", "FAKE-PASS-003", "",
     "сессии владельца не было вовсе — отзыв НЕ подтвердить"),
]
LOTS = [
    {"id": "TEST10R-01", "buyer_id": 90001, "buyer_name": "TestBuyer-1", "chat_id": 9001},
    {"id": "TEST10R-02", "buyer_id": 90002, "buyer_name": "TestBuyer-2", "chat_id": 9002},
    {"id": "TEST10R-03", "buyer_id": 90003, "buyer_name": "TestBuyer-3", "chat_id": 9003},
]

RUNDIR = Path(os.environ.get("SCEN_RUN_DIR", "")) if os.environ.get("SCEN_RUN_DIR") else None


def _apply_env(rundir: Path):
    os.environ["DB_PATH"] = str(rundir / "bot.db")
    os.environ["BOT_TOKEN"] = ""
    os.environ["FUNPAY_GOLDEN_KEY"] = "dummy"
    os.environ["ACCOUNTS_FILE"] = str(rundir / "accounts.none.txt")
    # «Placeholder» должен распознаваться как арендный лот — только в этом тестовом
    # процессе, через стандартную переменную окружения (см. config.RENT_KEYWORDS).
    os.environ["RENT_KEYWORDS"] = "placeholder"
    os.environ["AUTO_DELIVERY"] = "1"
    os.environ["SECURITY_CHECK_MINUTES"] = "0"       # почтовых проверок в тесте нет
    os.environ["FUNPAY_POLL_INTERVAL"] = "2"


def journal(event: str, **data):
    rec = {"ts": time.time(), "pid": os.getpid(), "event": event}
    rec.update(data)
    with open(RUNDIR / "journal.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def load_world() -> dict:
    p = RUNDIR / "world.json"
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {"tokens": {}}


def save_world(w: dict):
    (RUNDIR / "world.json").write_text(json.dumps(w, ensure_ascii=False, indent=1), encoding="utf-8")


# ---------------- Заглушки внешнего мира (фиктивные каналы) ----------------

def make_transport():
    """Вместо FunPay/Telegram пишет в журнал. Ничего никуда не отправляется."""
    def send_funpay(chat_id, text):
        journal("chat_send", chat_id=int(chat_id or 0), text=text)
        return True

    def notify_admin(text):
        journal("admin_notify", text=text)
    return send_funpay, notify_admin


def install_fake_openai():
    """
    Подменяет сетевой отзыв сессий детерминированной имитацией.
    Мир (world.json) знает, какой session-token покупатель «убил» вместе со
    своей и сессией владельца — тогда имитация ЧЕСТНО возвращает неуспех.
    """
    import openai_auth as oa

    async def fake_revoke_all_sessions(session_token: str):
        w = load_world()
        entry = w["tokens"].get(session_token)
        if entry and entry.get("owner_killed_by_buyer"):
            result = (False, "session-token недействителен (accessToken не выдаётся) — "
                             "отзыв сессий подтвердить нельзя (имитация: покупатель завершил "
                             "все сессии, включая сессию владельца)")
        else:
            result = (True, "POST https://imitation.local/logout/all -> 200; "
                            "проверка /api/auth/session: accessToken не выдаётся (имитация)")
        journal("revoke_call", token=session_token, ok=result[0], detail=result[1])
        return result

    oa.revoke_all_sessions = fake_revoke_all_sessions


def build_engine():
    import engine as em
    send_funpay, notify_admin = make_transport()
    return em.RentalEngine(notify_admin, send_funpay, resolve_chat=lambda name: 0)


# ---------------- Фазы (дочерние процессы = перезапуски бота) ----------------

def phase_pay():
    """
    Фаза P: имитация оплаты трёх тестовых заказов по 10 ₽ и боевая выдача через
    engine.on_new_order(force=True) (тот же путь, что у реального заказа FunPay).
    Затем длительность подгоняется ровно к 120 с (лот «Placeholder» не содержит
    часов, поэтому точное значение задаёт тест, а не парсер названий).
    Процесс завершается — состояние остаётся только в файле bot.db.
    """
    _apply_env(RUNDIR)
    import db
    db.init_db()
    for email, password, token, purpose in ACCOUNTS:
        db.add_account(email, password, mail_password="", imap_host="", session_token=token,
                       mode="password", note=f"ТЕСТ 10₽/120с · {purpose}")
    save_world({"tokens": {t: {"owner_killed_by_buyer": False}
                           for _, _, t, _ in ACCOUNTS if t}})
    eng = build_engine()
    for lot, (email, *_rest) in zip(LOTS, ACCOUNTS):
        order = {"id": lot["id"], "description": LOT_TITLE, "subcategory": LOT_DESC,
                 "price": PRICE_RUB, "buyer_id": lot["buyer_id"], "buyer_name": lot["buyer_name"],
                 "amount": 1, "chat_id": lot["chat_id"], "status": "paid (имитация)"}
        journal("payment_simulated", order_id=lot["id"], price_rub=PRICE_RUB,
                title=LOT_TITLE, description=LOT_DESC, buyer=lot["buyer_name"])
        result = eng.on_new_order(order, force=True)
        rental = db.rental_by_order(lot["id"])
        # Ровно 120 секунд: стартовое время берём из созданной аренды.
        exact_end = rental["started_at"] + DURATION_SECONDS
        with db.db() as c:
            c.execute("UPDATE rentals SET ends_at=? WHERE id=?", (exact_end, rental["id"]))
        rental = db.rental_by_order(lot["id"])
        journal("delivered", order_id=lot["id"], engine_result=result, account=email,
                started_at=rental["started_at"], ends_at=rental["ends_at"],
                duration=rental["ends_at"] - rental["started_at"])
    print("PAY_OK")


def phase_resume():
    """
    Фаза R: новый процесс («перезапуск бота» сразу после оплаты). Убеждаемся,
    что активные аренды читается только из базы, и симулируем атакующее действие
    покупателя TEST10R-02: завершение всех сессий, включая сессию владельца.
    """
    _apply_env(RUNDIR)
    import db
    db.init_db()
    active = db.all_active_rentals()
    journal("restart_snapshot", pid_active=[(r["funpay_order_id"], round(r["ends_at"], 3))
                                            for r in active], active_count=len(active))
    w = load_world()
    if "fake-st-2-session-token-killed" in w["tokens"]:
        w["tokens"]["fake-st-2-session-token-killed"]["owner_killed_by_buyer"] = True
    save_world(w)
    journal("simulated_attack", order_id="TEST10R-02",
            action="покупатель завершил ВСЕ сессии аккаунта, включая сессию владельца; "
                   "собственную сессию сохранил (фиктивная имитация)")
    # «нет сессии владельца» для acc-3 смоделировано самим отсутствием токена в базе.
    print(f"RESUME_OK active={len(active)}")


def phase_run(max_seconds: float):
    """
    Фаза T: новый процесс. Боевой таймер engine.tick() (тот же метод, что у
    asyncio-цикла bot.py) каждые 2 секунды, пока живы аренды или не исчерпан
    бюджет процесса. Завершение процесса = перезапуск; при следующем старте
    таймер продолжает отсчёт по ends_at из базы.
    """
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


def phase_verify():
    """
    Фаза V: ещё один свежий процесс — проверки состояния ПОСЛЕ перезапусков,
    фиксация рисков повторной выдачи и демонстрация карантина штатными
    средствами (accounts.enabled).
    """
    _apply_env(RUNDIR)
    import db
    import engine as em
    db.init_db()
    checks = []

    def check(name, cond, details=""):
        checks.append({"name": name, "ok": bool(cond), "details": str(details)[:400]})
        journal("check", name=name, ok=bool(cond), details=str(details)[:400])

    send_funpay, notify_admin = make_transport()
    eng = em.RentalEngine(notify_admin, send_funpay, resolve_chat=lambda name: 0)

    # --- 1. Состояние аренд после окончания срока и серии перезапусков ---
    rows = {lot["id"]: db.rental_by_order(lot["id"]) for lot in LOTS}
    for oid, r in rows.items():
        check(f"{oid}: длительность ровно 120 с",
              abs((r["ends_at"] - r["started_at"]) - DURATION_SECONDS) < 1e-6,
              r["ends_at"] - r["started_at"])
        check(f"{oid}: завершена по таймеру (expired)", r["active"] == 0 and r["ended_reason"] == "expired",
              f"active={r['active']} reason={r['ended_reason']}")

    check("TEST10R-01: отзыв подтверждён (kicked=1 kick_ok=1)",
          rows["TEST10R-01"]["kicked"] == 1 and rows["TEST10R-01"]["kick_ok"] == 1)
    check("TEST10R-02: отзыв НЕ подтверждён (kicked=1 kick_ok=0)",
          rows["TEST10R-02"]["kicked"] == 1 and rows["TEST10R-02"]["kick_ok"] == 0)
    check("TEST10R-03: отзыва не было (kicked=0 kick_ok=0) — сессии владельца не существовало",
          rows["TEST10R-03"]["kicked"] == 0 and rows["TEST10R-03"]["kick_ok"] == 0)
    check("TEST10R-02/03: предупреждение покупателю о ручном закрытии доступа",
          rows["TEST10R-02"]["warned"] == 1 and rows["TEST10R-03"]["warned"] == 1)

    # --- 2. Очистка токена: только при подтверждённом отзыве токен сбрасывается ---
    acc1 = db.account_by_email(ACCOUNTS[0][0])
    acc2 = db.account_by_email(ACCOUNTS[1][0])
    check("TEST10R-01: недействительный session-token стёр из базы", acc1["session_token"] == "",
          repr(acc1["session_token"]))
    check("TEST10R-02: stale-токен формально остался в базе (текущее поведение)",
          acc2["session_token"] == ACCOUNTS[1][2], repr(acc2["session_token"]))

    # --- 3. Уведомления (из журнала) ---
    chat, admin = _load_journal_messages()
    m1 = _chat_for(chat, LOTS[0]["chat_id"], "окончена")
    m2 = _chat_for(chat, LOTS[1]["chat_id"], "окончена")
    m3 = _chat_for(chat, LOTS[2]["chat_id"], "окончена")
    check("TEST10R-01: покупателю — «аренда окончена, доступ отозван»",
          m1 and "Доступ отозван" in m1, (m1 or "")[:160])
    check("TEST10R-02: покупателю — окончание + «отзыв не сработал, закроем вручную»",
          m2 and "не сработал" in m2, (m2 or "")[:160])
    check("TEST10R-03: покупателю — окончание + «отзыв не сработал, закроем вручную»",
          m3 and "не сработал" in m3, (m3 or "")[:160])
    check("TEST10R-01: админу — «Отзыв сессий: ✅ успешно»",
          any("TEST10R-01" in m and "✅ успешно" in m for m in admin))
    check("TEST10R-02: админу — тревога «⚠️ НЕ выполнен» (нельзя считать доступ закрытым)",
          any("TEST10R-02" in m and "НЕ выполнен" in m for m in admin))
    check("TEST10R-03: админу — тревога «⚠️ НЕ выполнен»",
          any("TEST10R-03" in m and "НЕ выполнен" in m for m in admin))
    warns = [m for (cid, m) in chat if "осталось" in m]
    check("Предупреждение об окончании отправлено по каждому лоту", len(warns) >= 3, len(warns))

    # --- 4. Фиксация риска: повторная выдача без подтверждения отзыва ---
    # Временно «гасим» acc-1 (он подтверждён и всегда первый в очереди), чтобы
    # free_account() добрался до спорных аккаунтов TEST10R-02/03 и мы увидели,
    # отдаёт ли их текущая логика следующему покупателю.
    probe_notes = {}
    db.update_account(ACCOUNTS[0][0], enabled=0)
    for n, (lot_id, suspect) in enumerate([("TEST10R-05", ACCOUNTS[1][0]),
                                           ("TEST10R-06", ACCOUNTS[2][0])]):
        if lot_id == "TEST10R-06":
            # чтобы free_account() добрался и до acc-3, acc-2 «гасим» на время пробы
            db.update_account(ACCOUNTS[1][0], enabled=0)
        order = {"id": lot_id, "description": LOT_TITLE, "subcategory": LOT_DESC,
                 "price": PRICE_RUB, "buyer_id": 90100 + n, "buyer_name": f"Probe-{n + 1}",
                 "amount": 1, "chat_id": 9100 + n, "status": "paid (имитация)"}
        journal("payment_simulated", order_id=lot_id, price_rub=PRICE_RUB,
                title=LOT_TITLE, description=LOT_DESC, probe=True)
        eng.on_new_order(order, force=True)
        r = db.rental_by_order(lot_id)
        got = db.account_by_id(r["account_id"])["email"] if r else "—"
        probe_notes[lot_id] = got
        journal("reprovision_probe", order_id=lot_id, account=got, suspect=suspect,
                note="проверка: выдаётся ли аккаунт с неподтверждённым отзывом (текущая логика)")
        if r:
            db.finish_rental(r["id"], kicked=False, kick_ok=False, reason="probe-cleanup")
    db.update_account(ACCOUNTS[0][0], enabled=1)
    db.update_account(ACCOUNTS[1][0], enabled=1)
    risky = [oid for oid, acc in probe_notes.items()
             if acc in (ACCOUNTS[1][0], ACCOUNTS[2][0])]
    check("ЗАФИКСИРОВАНО: аккаунты с неподтверждённым отзывом снова выдаются (риск есть)",
          len(risky) == 2, probe_notes)

    # --- 5. Демонстрация карантина штатными примитивами (без правки логики) ---
    db.update_account(ACCOUNTS[1][0], enabled=0,
                      note="КАРАНТИН: предыдущий доступ не подтверждён как прекращённый")
    db.update_account(ACCOUNTS[2][0], enabled=0,
                      note="КАРАНТИН: предыдущий доступ не подтверждён как прекращённый")
    free = db.free_account()
    check("КАРАНТИН: выключенные аккаунты не попадают в выдачу",
          free and free["email"] not in (ACCOUNTS[1][0], ACCOUNTS[2][0]),
          free["email"] if free else None)
    # Все три аккаунта в карантине — следующий тестовый заказ не должен быть выдан,
    # а обязан встать в очередь.
    for oid in ("TEST10R-04", "TEST10R-05", "TEST10R-06"):
        r = db.rental_by_order(oid)
        if r and r["active"]:
            db.finish_rental(r["id"], False, False, "probe-cleanup")
    db.update_account(ACCOUNTS[0][0], enabled=0, note="КАРАНТИН до ручной проверки (демо)")
    order = {"id": "TEST10R-07", "description": LOT_TITLE, "subcategory": LOT_DESC,
             "price": PRICE_RUB, "buyer_id": 90110, "buyer_name": "Probe-4", "amount": 1,
             "chat_id": 9110, "status": "paid (имитация)"}
    res = eng.on_new_order(order, force=True)
    check("КАРАНТИН: при отсутствии подтверждённых аккаунтов заказ НЕ выдаётся, а встаёт в очередь",
          res == "нет свободных аккаунтов" and db.pending_count() >= 1,
          f"result={res} pending={db.pending_count()}")
    db.remove_pending_order("TEST10R-07")

    ok = sum(1 for c in checks if c["ok"])
    summary = {"checks_total": len(checks), "checks_ok": ok, "checks": checks,
               "reprovision_probe": probe_notes}
    (RUNDIR / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1),
                                         encoding="utf-8")
    print(f"VERIFY_OK {ok}/{len(checks)}")
    for c in checks:
        print(("ok  - " if c["ok"] else "FAIL- ") + c["name"] + (f" :: {c['details']}" if not c["ok"] else ""))
    if ok != len(checks):
        sys.exit(1)


# ---------------- Вспомогательное чтение журнала ----------------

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


# ---------------- Оркестратор (родительский процесс) ----------------

def run_all() -> int:
    rundir = Path(tempfile.mkdtemp(prefix="scenario_rental_10r."))
    print("Каталог теста:", rundir)
    env = dict(os.environ, SCEN_RUN_DIR=str(rundir), PYTHONIOENCODING="utf-8")

    def child(phase, *args):
        t0 = time.time()
        p = subprocess.run([sys.executable, str(HERE / "scenario_rental_10r.py"), "--phase", phase, *args],
                           env=env, capture_output=True, text=True, timeout=300)
        out = (p.stdout or "").strip()
        print(f"[{phase}] {out.splitlines()[-1] if out else ''} за {time.time() - t0:.1f} c"
              + (f"\nSTDERR: {p.stderr[-500:]}" if p.returncode else ""))
        return p

    t0 = time.time()
    if child("pay").returncode:
        return 1
    # Перезапуск №1 — сразу после оплаты (состояние только в базе).
    child("resume")
    # Перезапуски №2..N — уже ВО ВРЕМЯ активной аренды: таймер продолжает отсчёт
    # по ends_at из базы, а не по памяти убитого процесса.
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
    # Переносим артефакты рядом с репозиторием, чтобы их было видно после теста.
    keep = REPO / ".scenario_rental_10r_last"
    if keep.exists():
        for f in keep.iterdir():
            f.unlink()
    else:
        keep.mkdir()
    for name in ("bot.db", "world.json", "journal.jsonl", "summary.json"):
        src = rundir / name
        if src.exists():
            (keep / name).write_bytes(src.read_bytes())
    print(f"\nОбщее время сценария: {total:.1f} c (ожидание ≈ {DURATION_SECONDS} с таймера + перезапуски)")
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
