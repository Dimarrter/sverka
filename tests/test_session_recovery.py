# -*- coding: utf-8 -*-
"""
Тесты проверки живости сессии до отзыва, защиты от ложного кика,
HTTP-входа по email+пароль+2FA, защиты от повтора TOTP и возврата
удалённой покупателем сессии обратно в базу бота.
"""
import asyncio
import os
import sys
import tempfile
import time
from pathlib import Path

from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import db  # noqa: E402
import engine as em  # noqa: E402
import openai_auth as oa  # noqa: E402


PASSWORD = "SuperSecret-OwnerPass-99"
TOTP_SECRET = "JBSWY3DPEHPK3PXP"
CF_HTML = "<html><title>Just a moment...</title><body>Cloudflare Error code: 1020</body></html>"


def _make_mock_openai(state: dict):
    """Локальный HTTP-сервер, моделирующий NextAuth + OAuth + active sessions."""
    app = web.Application()

    def _tok_from_req(request) -> str:
        cookie_hdr = request.headers.get("Cookie", "")
        for part in cookie_hdr.split(";"):
            part = part.strip()
            if part.startswith(oa.SESSION_COOKIE + "="):
                return part.split("=", 1)[1].strip()
        return ""

    async def session_ep(request):
        state["hits"]["session"] += 1
        if state.get("session_cf_403"):
            return web.Response(
                status=403, text=CF_HTML, content_type="text/html",
                headers={"Server": "cloudflare", "CF-Ray": "abc123-ARN"},
            )
        tok = _tok_from_req(request)
        if tok and tok in state["active_tokens"]:
            at = f"at-{tok}"
            state["issued_access_tokens"][tok] = at
            return web.json_response({"user": {"email": "owner@example.com"}, "accessToken": at})
        if state.get("dead_returns_401"):
            return web.json_response({"error": "unauthorized"}, status=401)
        return web.json_response({})

    async def logout_ep(request):
        state["hits"]["logout"] += 1
        state["last_logout_auth"] = request.headers.get("Authorization", "")
        state["last_logout_cookie"] = request.headers.get("Cookie", "")
        if state.get("logout_always_200_even_dead"):
            # Имитируем опасный ответ 200 на уже мёртвой сессии
            return web.json_response({"ok": True})
        tok = _tok_from_req(request)
        if tok not in state["active_tokens"]:
            return web.json_response({"error": "invalid session"}, status=401)
        if state.get("require_bearer"):
            expected = f"Bearer {state['issued_access_tokens'].get(tok, '')}"
            if request.headers.get("Authorization", "") != expected:
                return web.json_response({"error": "missing bearer"}, status=401)
        # logout_all убивает ВСЕ активные сессии (и покупателя, и временную бота!)
        state["active_tokens"].clear()
        return web.json_response({"ok": True})

    async def csrf_ep(request):
        state["hits"]["csrf"] += 1
        if state.get("fail_login_from") and state["hits"]["csrf"] >= state["fail_login_from"]:
            return web.Response(status=403, text=CF_HTML, content_type="text/html", headers={"Server": "cloudflare"})
        return web.json_response({"csrfToken": "csrf-tok-1"})

    async def signin_ep(request):
        state["hits"]["signin"] += 1
        raise web.HTTPFound(location=state["base"] + "/authorize?ticket=TKT-1")

    async def authorize_ep(request):
        state["hits"]["authorize"] += 1
        return web.Response(
            text='<form action="/api/accounts/email_password" method="post"></form>',
            content_type="text/html",
        )

    async def email_password_ep(request):
        state["hits"]["email_password"] += 1
        body = await request.json()
        if state.get("reject_password") or body.get("password") != PASSWORD:
            return web.json_response({"error": "invalid_credentials"}, status=401)
        return web.json_response({"redirect_to": state["base"] + "/api/accounts/mfa/authenticator?ticket=TKT-2"})

    async def mfa_ep(request):
        state["hits"]["mfa"] += 1
        body = await request.json()
        code = str(body.get("code") or "")
        state["mfa_codes"].append(code)
        # Реалистичная защита от повтора одного и того же TOTP-кода:
        if state.get("reject_totp_replay", True) and code in state["used_mfa_codes"]:
            return web.json_response({"error": "totp_already_used"}, status=400)
        state["used_mfa_codes"].add(code)
        return web.json_response({"redirect_to": state["base"] + "/api/auth/callback/openai?code=cb-code"})

    async def callback_ep(request):
        state["hits"]["callback"] += 1
        state["login_seq"] += 1
        new_tok = f"tok-login-{state['login_seq']}"
        if state.get("restore_token_dead") and state["login_seq"] >= 2:
            # Не добавляем токен в active_tokens — проверка живости не пройдёт
            pass
        else:
            state["active_tokens"].add(new_tok)
        resp = web.HTTPFound(location=state["base"] + "/")
        resp.set_cookie(oa.SESSION_COOKIE, new_tok, path="/")
        raise resp

    async def index_ep(request):
        return web.Response(text="ok")

    app.router.add_get("/api/auth/session", session_ep)
    app.router.add_post("/logout_all", logout_ep)
    app.router.add_get("/api/auth/csrf", csrf_ep)
    app.router.add_post("/api/auth/signin/openai", signin_ep)
    app.router.add_get("/authorize", authorize_ep)
    app.router.add_post("/api/accounts/email_password", email_password_ep)
    app.router.add_post("/api/accounts/mfa/authenticator", mfa_ep)
    app.router.add_get("/api/auth/callback/openai", callback_ep)
    app.router.add_get("/", index_ep)
    return app


def _new_state(**overrides) -> dict:
    st = {
        "active_tokens": set(),
        "issued_access_tokens": {},
        "used_mfa_codes": set(),
        "mfa_codes": [],
        "login_seq": 0,
        "hits": {
            "session": 0, "logout": 0, "csrf": 0, "signin": 0,
            "authorize": 0, "email_password": 0, "mfa": 0, "callback": 0,
        },
    }
    st.update(overrides)
    return st


class _MockServerCtx:
    """Синхронный контекст-менеджер, поднимающий aiohttp TestServer в фоновом потоке."""
    def __init__(self, state: dict, totp_sequence=None):
        self.state = state
        self.totp_sequence = list(totp_sequence or ["111111", "111111", "222222"])
        self.sleep_calls = []

    def __enter__(self):
        import threading
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._stop = asyncio.Event()

        def _runner():
            asyncio.set_event_loop(self._loop)
            self._loop.run_until_complete(self._serve())

        self._thread = threading.Thread(target=_runner, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)

        self._saved = (
            oa.CHATGPT_BASE, oa.AUTH_BASE, oa.LOGOUT_ENDPOINTS,
            oa.OPENAI_PROXY, oa.totp.fresh_code, oa._totp_sleep, em.LOGIN_REVOKE_AT_END,
        )
        oa.CHATGPT_BASE = self.base
        oa.AUTH_BASE = self.base
        oa.LOGOUT_ENDPOINTS = [self.base + "/logout_all"]
        oa.OPENAI_PROXY = None
        oa._CB_CACHE.clear()
        oa.reset_edge_cooldown()
        em.LOGIN_REVOKE_AT_END = True

        seq = self.totp_sequence
        idx = {"i": 0}

        def _fake_fresh(secret, *a, **kw):
            pos = min(idx["i"], len(seq) - 1)
            idx["i"] += 1
            return seq[pos], 15

        async def _fake_sleep(sec):
            self.sleep_calls.append(sec)

        oa.totp.fresh_code = _fake_fresh
        oa._totp_sleep = _fake_sleep
        return self

    async def _serve(self):
        self._stop = asyncio.Event()
        self._srv = TestServer(_make_mock_openai(self.state))
        await self._srv.start_server()
        self.base = f"http://127.0.0.1:{self._srv.port}"
        self.state["base"] = self.base
        self._ready.set()
        await self._stop.wait()
        await self._srv.close()

    def __exit__(self, *exc):
        (
            oa.CHATGPT_BASE, oa.AUTH_BASE, oa.LOGOUT_ENDPOINTS,
            oa.OPENAI_PROXY, oa.totp.fresh_code, oa._totp_sleep, em.LOGIN_REVOKE_AT_END,
        ) = self._saved
        oa._CB_CACHE.clear()
        oa.reset_edge_cooldown()
        self._loop.call_soon_threadsafe(self._stop.set)
        self._thread.join(timeout=5)
        self._loop.close()


def _fresh_engine(tmp_path: Path):
    db.DB_PATH = tmp_path / "test_recovery.db"
    db.init_db()
    sent_fp = []
    sent_admin = []
    eng = em.RentalEngine(
        send_funpay=lambda cid, txt: sent_fp.append((cid, txt)) or True,
        notify_admin=lambda txt: sent_admin.append(txt),
    )
    return eng, sent_fp, sent_admin


def test_dead_session_precheck_blocks_false_positive_logout():
    state = _new_state(active_tokens={"buyer-live-token"}, logout_always_200_even_dead=True)
    with _MockServerCtx(state):
        ok, detail = asyncio.run(oa.revoke_all_sessions("bot-dead-token"))
        assert ok is False
        assert "недействителен" in detail
        assert state["hits"]["logout"] == 0, "logout не должен вызываться для уже мёртвой сессии"
        assert "buyer-live-token" in state["active_tokens"]


def test_session_alive_handles_empty_json_401_and_cloudflare_403():
    state = _new_state(active_tokens={"good-tok"})
    with _MockServerCtx(state):
        alive_good, _ = asyncio.run(oa.verify_session_token("good-tok"))
        assert alive_good is True

        alive_empty, _ = asyncio.run(oa.verify_session_token("dead-tok"))
        assert alive_empty is False

        state["dead_returns_401"] = True
        alive_401, _ = asyncio.run(oa.verify_session_token("dead-tok"))
        assert alive_401 is False

        state["session_cf_403"] = True
        alive_cf, why_cf = asyncio.run(oa.verify_session_token("good-tok"))
        assert alive_cf is None, f"Cloudflare 403 HTML не должен считаться мёртвой сессией: {why_cf}"


def test_revoke_sends_bearer_token_and_confirms_transition():
    state = _new_state(active_tokens={"bot-alive", "buyer-alive"}, require_bearer=True)
    with _MockServerCtx(state):
        ok, detail = asyncio.run(oa.revoke_all_sessions("bot-alive"))
        assert ok is True, detail
        assert state["last_logout_auth"] == "Bearer at-bot-alive"
        assert state["active_tokens"] == set()


def test_buyer_kicks_bot_full_kick_and_restore_with_totp_wait(tmp_path):
    """
    Полный сценарий: покупатель кикнул сессию бота, остался со своей сессией.
    В конце аренды бот понимает, что его сессия мертва, входит по email+пароль+2FA,
    кикает ВСЕ сессии (включая покупательскую), ждёт новое 30с окно TOTP,
    повторно входит и возвращает живую сессию обратно в базу бота.
    """
    state = _new_state(
        active_tokens={"buyer-session-1"},  # bot-old-token уже убит покупателем!
        require_bearer=True,
    )
    eng, sent_fp, sent_admin = _fresh_engine(tmp_path)
    db.add_account("owner@example.com", PASSWORD, session_token="bot-old-token", totp_secret=TOTP_SECRET)
    acc = db.account_by_email("owner@example.com")
    order = {
        "id": "ORD-KICK-1", "buyer_id": 501, "buyer_name": "CleverBuyer",
        "chat_id": 9001, "description": "ChatGPT Plus • Аренда на 1 час", "amount": 1,
    }
    assert "выдан" in eng.on_new_order(order)
    with db.db() as c:
        c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() - 5, "ORD-KICK-1"))

    # Последовательность TOTP: 1-й вход получает 111111; 2-й вход сначала видит 111111 (совпал -> ждёт!),
    # затем получает свежий 222222. Mock-сервер отклоняет повторный 111111.
    with _MockServerCtx(state, totp_sequence=["111111", "111111", "222222"]) as ctx:
        eng.tick()

        # 1) Покупатель кикнут, его сессия мертва!
        assert "buyer-session-1" not in state["active_tokens"]
        # 2) Выполнено ровно 2 входа (1-й для кика, 2-й для возврата сессии), с ожиданием нового TOTP-окна!
        assert state["hits"]["email_password"] == 2
        assert state["mfa_codes"] == ["111111", "222222"]
        assert len(ctx.sleep_calls) == 1
        # 3) Новая сессия бота жива на сервере и сохранена в SQLite!
        acc_after = db.account_by_email("owner@example.com")
        assert acc_after["quarantined"] == 0
        assert acc_after["session_token"] == "tok-login-2"
        assert "tok-login-2" in state["active_tokens"]
        # 4) Аренда закрыта корректно, аккаунт снова свободен
        rental = db.rental_by_order("ORD-KICK-1")
        assert rental["active"] == 0 and rental["kicked"] == 1 and rental["kick_ok"] == 1
        assert db.free_accounts_count() == 1
        # 5) Уведомления без утечки секретов
        admin_blob = "\n".join(sent_admin)
        assert "восстановлена и сохранена" in admin_blob
        assert PASSWORD not in admin_blob
        assert TOTP_SECRET not in admin_blob
        assert "tok-login-2" not in admin_blob


def test_normal_kick_does_not_relogin_to_restore(tmp_path):
    """Если покупатель НЕ удалял сессию бота, лишний вход для восстановления не выполняется."""
    state = _new_state(active_tokens={"bot-good-token", "buyer-session"}, require_bearer=True)
    eng, _fp, sent_admin = _fresh_engine(tmp_path)
    db.add_account("owner@example.com", PASSWORD, session_token="bot-good-token", totp_secret=TOTP_SECRET)
    eng.on_new_order({
        "id": "ORD-NORM-1", "buyer_id": 502, "buyer_name": "NormalBuyer",
        "chat_id": 9002, "description": "ChatGPT Plus • Аренда на 1 час", "amount": 1,
    })
    with db.db() as c:
        c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() - 5, "ORD-NORM-1"))

    with _MockServerCtx(state):
        eng.tick()
        assert state["active_tokens"] == set()
        assert state["hits"]["email_password"] == 0
        acc_after = db.account_by_email("owner@example.com")
        assert acc_after["quarantined"] == 0
        assert acc_after["session_token"] == ""
        assert any("обновите токен" in m.lower() for m in sent_admin)


def test_account_without_initial_token_kicks_without_extra_restore(tmp_path):
    """Если у аккаунта изначально не было сохранённой сессии, бот кикает входом и не делает 2-й вход."""
    state = _new_state(active_tokens={"buyer-session"}, require_bearer=True)
    eng, _fp, _admin = _fresh_engine(tmp_path)
    db.add_account("owner@example.com", PASSWORD, session_token="", totp_secret=TOTP_SECRET)
    eng.on_new_order({
        "id": "ORD-NOTOK-1", "buyer_id": 503, "buyer_name": "BuyerNoTok",
        "chat_id": 9003, "description": "ChatGPT Plus • Аренда на 1 час", "amount": 1,
    })
    with db.db() as c:
        c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() - 5, "ORD-NOTOK-1"))

    with _MockServerCtx(state):
        eng.tick()
        assert state["active_tokens"] == set()
        assert state["hits"]["email_password"] == 1
        acc_after = db.account_by_email("owner@example.com")
        assert acc_after["quarantined"] == 0
        assert acc_after["session_token"] == ""


def test_failed_kick_puts_account_in_quarantine(tmp_path):
    """Если покупатель убил сессию и резервный вход не сработал — аккаунт строго в карантин."""
    state = _new_state(active_tokens={"buyer-session"}, reject_password=True)
    eng, sent_fp, sent_admin = _fresh_engine(tmp_path)
    db.add_account("owner@example.com", PASSWORD, session_token="bot-dead-token", totp_secret=TOTP_SECRET)
    eng.on_new_order({
        "id": "ORD-FAIL-1", "buyer_id": 504, "buyer_name": "BadBuyer",
        "chat_id": 9004, "description": "ChatGPT Plus • Аренда на 1 час", "amount": 1,
    })
    with db.db() as c:
        c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() - 5, "ORD-FAIL-1"))

    with _MockServerCtx(state):
        eng.tick()
        acc_after = db.account_by_email("owner@example.com")
        assert acc_after["quarantined"] == 1
        assert db.free_accounts_count() == 0
        rental = db.rental_by_order("ORD-FAIL-1")
        assert rental["kick_ok"] == 0
        assert any("вручную" in txt for _, txt in sent_fp)
        assert any("карантине" in m.lower() for m in sent_admin)


def test_kick_ok_but_restore_fails_does_not_quarantine(tmp_path):
    """Если кик покупателя подтверждён, но повторный вход для возврата сессии сорвался — карантина нет."""
    state = _new_state(
        active_tokens={"buyer-session"},
        require_bearer=True,
        fail_login_from=2,  # 2-й вход (восстановление) вернёт 503
    )
    eng, _fp, sent_admin = _fresh_engine(tmp_path)
    db.add_account("owner@example.com", PASSWORD, session_token="bot-dead-token", totp_secret=TOTP_SECRET)
    eng.on_new_order({
        "id": "ORD-PART-1", "buyer_id": 505, "buyer_name": "BuyerPart",
        "chat_id": 9005, "description": "ChatGPT Plus • Аренда на 1 час", "amount": 1,
    })
    with db.db() as c:
        c.execute("UPDATE rentals SET ends_at=? WHERE funpay_order_id=?", (time.time() - 5, "ORD-PART-1"))

    with _MockServerCtx(state):
        eng.tick()
        assert "buyer-session" not in state["active_tokens"]
        acc_after = db.account_by_email("owner@example.com")
        assert acc_after["quarantined"] == 0
        assert acc_after["session_token"] == ""
        rental = db.rental_by_order("ORD-PART-1")
        assert rental["kick_ok"] == 1
        assert any("восстановить её не удалось" in m for m in sent_admin)


def test_admin_revoke_bypasses_cooldown_and_restores_killed_session(tmp_path):
    """Команда /revoke обходит edge-cooldown (force=True), кикает, восстанавливает сессию и снимает карантин."""
    state = _new_state(active_tokens={"buyer-session"}, require_bearer=True)
    eng, _fp, _admin = _fresh_engine(tmp_path)
    db.add_account("owner@example.com", PASSWORD, session_token="bot-dead-token", totp_secret=TOTP_SECRET)
    db.set_quarantine("owner@example.com", True, "test quarantine")

    with _MockServerCtx(state, totp_sequence=["333333", "333333", "444444"]):
        oa._edge_block_set("test cooldown")
        assert oa.edge_cooldown_active() is True
        res = eng.admin_revoke("owner@example.com")
        assert "✅" in res and "восстановлена и сохранена" in res
        acc_after = db.account_by_email("owner@example.com")
        assert acc_after["quarantined"] == 0
        assert acc_after["session_token"] == "tok-login-2"
        assert "buyer-session" not in state["active_tokens"]
        assert "tok-login-2" in state["active_tokens"]
