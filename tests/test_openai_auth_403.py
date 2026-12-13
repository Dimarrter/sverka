# -*- coding: utf-8 -*-
"""
Офлайн-тесты диагностики HTTP 403 и резервного входа (kick сессий).
Внешняя сеть не используется: поднимается локальный mock-сервер auth-потока.
Запуск: python -m pytest tests/test_openai_auth_403.py -v
"""
import asyncio
import logging
import sys
from pathlib import Path

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import openai_auth as oa  # noqa: E402

CF_PAGE = ("<html><head><title>Just a moment...</title></head>"
           "<body><h1>Attention Required! | Cloudflare</h1>"
           "Please enable JavaScript and cookies. error code: 1020</body></html>")
PASSWORD = "PaSsWoRd-SECRET-42"
TOKEN = "tok-123"


@pytest.fixture(autouse=True)
def local_only(monkeypatch):
    monkeypatch.setattr(oa, "OPENAI_PROXY", "")


def make_app(state):
    app = web.Application()

    async def csrf(request):
        state["hits"]["csrf"] += 1
        if state.get("block_csrf"):
            return web.Response(status=403, text=CF_PAGE, content_type="text/html",
                                headers={"Server": "cloudflare"})
        return web.json_response({"csrfToken": "csrf-1"})

    async def signin(request):
        state["hits"]["signin"] += 1
        if state.get("plain"):
            raise web.HTTPFound(location=state["base"] + "/authorize")
        raise web.HTTPFound(location=state["base"] + "/authorize?ticket=T1&client_id=x")

    async def authorize(request):
        state["hits"]["authorize"] += 1
        if state.get("cycle"):
            raise web.HTTPFound(location=state["base"] + "/authorize")
        return web.Response(status=state.get("status", 200), content_type="text/html",
                            text=f"<html><title>{PASSWORD}</title>{TOKEN}</html>",
                            headers={"Set-Cookie": "sid=PrivateCookie"})

    async def oauth_authorize(request):
        state["hits"]["oauth_authorize"] += 1
        if state.get("plain"):
            return web.Response(text="<html></html>", content_type="text/html")
        if state.get("block_oauth"):
            # как в бою: Cloudflare-страница с Server/cf-ray, без тела-«причины»
            return web.Response(status=403, text=CF_PAGE, content_type="text/html",
                                headers={"Server": "cloudflare", "CF-Ray": "7f0a1b2c3d4e5f60-ARN"})
        raise web.HTTPFound(location=state["base"] + "/authorize?ticket=T1")

    async def email_password(request):
        state["hits"]["email_password"] += 1
        body = await request.json()
        state["got_password"] = body.get("password", "")
        return web.json_response({"redirect_to": state["base"] + "/mfa/challenge?ticket=T2"})

    async def mfa(request):
        state["hits"]["mfa"] += 1
        return web.json_response(
            {"redirect_to": state["base"] + "/api/auth/callback/openai?code=code-abc"})

    async def callback(request):
        state["hits"]["callback"] += 1
        resp = web.HTTPFound(location=state["base"] + "/")
        resp.set_cookie(oa.SESSION_COOKIE, TOKEN, path="/")
        raise resp

    async def index(request):
        return web.Response(text="ok")

    async def session(request):
        state["hits"]["session"] += 1
        if state.get("session_403"):
            return web.Response(status=403, text=CF_PAGE, content_type="text/html")
        if state.get("logged_out"):
            return web.json_response({"user": {"email": "a@b.c"}})
        return web.json_response({"user": {"email": "a@b.c"}, "accessToken": "at-1"})

    async def logout1(request):
        state["hits"]["logout1"] += 1
        if state.get("logout1_fail"):
            return web.Response(status=500, text="boom")
        state["logged_out"] = True
        return web.json_response({"ok": True})

    async def nextauth_logout(request):
        state["hits"]["nextauth_logout"] += 1
        state["logout_ct"] = request.headers.get("Content-Type", "")
        state["logout_body"] = await request.text()
        state["logged_out"] = True
        raise web.HTTPFound(location=state["base"] + "/")

    async def flaky500(request):
        state["hits"]["flaky"] += 1
        if state["hits"]["flaky"] <= state.get("flaky_fail", 1):
            return web.Response(status=500, text="boom")
        return web.json_response({"csrfToken": "csrf-f"})

    async def always403(request):
        state["hits"]["always403"] += 1
        return web.Response(status=403, text=CF_PAGE, content_type="text/html")

    async def err(request):
        code = int(request.match_info["code"])
        headers = {"Retry-After": "7"} if code == 429 else {}
        return web.Response(status=code, text=CF_PAGE if code == 403 else "oops",
                            content_type="text/html", headers=headers)

    async def okbad(request):
        return web.json_response({"oops": 1})

    app.router.add_get("/api/auth/csrf", csrf)
    app.router.add_post("/api/auth/signin/openai", signin)
    app.router.add_get("/authorize", authorize)
    app.router.add_get("/oauth/authorize", oauth_authorize)
    app.router.add_post("/api/accounts/email_password", email_password)
    app.router.add_post("/api/accounts/mfa/authenticator", mfa)
    app.router.add_get("/api/auth/callback/openai", callback)
    app.router.add_get("/", index)
    app.router.add_get("/api/auth/session", session)
    app.router.add_post("/logout1", logout1)
    app.router.add_post("/api/auth/logout", nextauth_logout)
    app.router.add_get("/flaky500", flaky500)
    app.router.add_get("/always403", always403)
    app.router.add_get("/err/{code}", err)
    app.router.add_get("/okbad", okbad)
    return app


def new_state():
    return {"hits": {k: 0 for k in ("csrf", "signin", "authorize", "oauth_authorize",
                                    "email_password", "mfa", "callback", "session",
                                    "logout1", "nextauth_logout", "flaky", "always403")}}


async def with_server(state, coro_fn):
    oa.reset_edge_cooldown()
    srv = TestServer(make_app(state))
    await srv.start_server()
    base = f"http://127.0.0.1:{srv.port}"
    state["base"] = base
    old = (oa.CHATGPT_BASE, oa.AUTH_BASE, oa.OPENAI_LOGOUT_ENDPOINTS, oa.totp.fresh_code)
    oa.CHATGPT_BASE, oa.AUTH_BASE = base, base
    oa.OPENAI_LOGOUT_ENDPOINTS = [base + "/logout1"]
    oa.totp.fresh_code = lambda *a, **kw: ("123456", 25)
    oa._CB_CACHE.clear()
    try:
        return await coro_fn(base)
    finally:
        (oa.CHATGPT_BASE, oa.AUTH_BASE, oa.OPENAI_LOGOUT_ENDPOINTS,
         oa.totp.fresh_code) = old
        oa._CB_CACHE.clear()
        oa.reset_edge_cooldown()
        await srv.close()


def run(state, coro_fn):
    return asyncio.run(with_server(state, coro_fn))


# ---------- 1. Категории и диагностика HTML при 403 ----------

def test_csrf_403_html_diag():
    state = new_state()
    state["block_csrf"] = True

    async def go(base):
        import aiohttp
        async with aiohttp.ClientSession() as s:
            async with s.get(base + "/api/auth/csrf") as r:
                res = await oa._csrf_result(r)
        return res, oa.edge_cooldown_active()

    (tok, err), cooled = run(state, go)
    assert tok == ""
    assert "[access]" in err and "причина не установлена" not in err
    assert "edge-защитой" in err and "1020" in err           # причина УСТАНОВЛЕНА по маркерам
    assert "маркеры=edge/cloudflare" in err
    assert "status=403" in err and "type=text/html" in err and "redirects=0" in err
    assert cooled                                             # повторы приостановлены


def test_csrf_categories():
    state = new_state()

    async def go(base):
        import aiohttp
        out = {}
        async with aiohttp.ClientSession() as s:
            for name, path in (("access", "/err/403"), ("rate", "/err/429"),
                               ("server", "/err/503"), ("format", "/okbad")):
                async with s.get(base + path) as r:
                    _, err = await oa._csrf_result(r)
                out[name] = err
        return out

    out = run(state, go)
    assert "[access]" in out["access"]
    assert "[rate_limit]" in out["rate"]
    assert "[server]" in out["server"]
    assert "[format]" in out["format"] and "csrfToken" in out["format"]


# ---------- 2. Ограниченные повторы, без бесконечных ----------

def test_retry_bounded():
    state = new_state()

    async def go(base):
        import aiohttp
        async with aiohttp.ClientSession() as s:
            r, cat, err = await oa._request(s, "GET", base + "/always403", retries=2)
            if r is not None:
                r.release()
            access_hits, access_cat = state["hits"]["always403"], cat
            r, cat, err = await oa._request(s, "GET", base + "/flaky500", retries=2)
            async with r:
                tok, _ = await oa._csrf_result(r)
            flaky_hits, flaky_cat, flaky_tok = state["hits"]["flaky"], cat, tok
            r, cat, err = await oa._request(s, "GET", "http://127.0.0.1:9/x", retries=1)
            net_cat, net_err = cat, err
        return access_hits, access_cat, flaky_hits, flaky_cat, flaky_tok, net_cat, net_err

    (access_hits, access_cat, flaky_hits, flaky_cat, flaky_tok,
     net_cat, net_err) = run(state, go)
    assert access_cat == oa.CAT_ACCESS and access_hits == 1      # 403 НЕ повторяется
    assert flaky_cat == oa.CAT_OK and flaky_tok == "csrf-f" and flaky_hits == 2
    assert net_cat == oa.CAT_NETWORK and "Connect" in net_err or net_cat == oa.CAT_NETWORK


# ---------- 3. Кулдаун edge-блокировки + force ----------

def test_cooldown_and_force():
    state = new_state()
    state["block_csrf"] = True
    state["block_oauth"] = True

    async def go(base):
        r1 = await oa.login_get_session_token("a@b.c", PASSWORD)
        h1 = (state["hits"]["csrf"], state["hits"]["oauth_authorize"])
        r2 = await oa.login_get_session_token("a@b.c", PASSWORD)
        h2 = (state["hits"]["csrf"], state["hits"]["oauth_authorize"])
        r3 = await oa.login_get_session_token("a@b.c", PASSWORD, force=True)
        h3 = (state["hits"]["csrf"], state["hits"]["oauth_authorize"])
        return r1, h1, r2, h2, r3, h3

    r1, h1, r2, h2, r3, h3 = run(state, go)
    assert r1[0] == "" and "[access]" in r1[1]
    assert "резервный вход не дал ticket/callback" in r1[1]
    assert "edge/cloudflare" in r1[1] and "заголовок страницы" in r1[1]  # диагноз и на резервном пути
    assert "OPENAI_PROXY" in r1[1]
    assert h1 == (1, 1)
    assert r2[0] == "" and "вход приостановлен" in r2[1] and h2 == h1   # без новых запросов
    assert r3[0] == "" and h3 == (2, 2)                                  # force: одна попытка


# ---------- 4. Резервный вход работает, когда csrf отклонён ----------

def test_reserve_login_when_csrf_blocked():
    state = new_state()
    state["block_csrf"] = True

    async def go(base):
        return await oa.login_and_revoke_all("a@b.c", PASSWORD, totp_secret="JBSWY3DPEHPK3PXP")

    ok, detail = run(state, go)
    assert ok, detail
    assert state["hits"]["csrf"] == 1 and state["hits"]["signin"] == 0
    assert state["hits"]["oauth_authorize"] == 1          # вход прошёл резервной точкой
    assert state["hits"]["mfa"] == 1 and state["hits"]["logout1"] == 1
    assert "вход подтверждён" in detail


# ---------- 5. Полный поток: вход + отзыв, next-auth logout form-urlencoded ----------

def test_login_and_revoke_full():
    state = new_state()
    state["logout1_fail"] = True

    async def go(base):
        return await oa.login_and_revoke_all("a@b.c", PASSWORD, totp_secret="JBSWY3DPEHPK3PXP")

    ok, detail = run(state, go)
    assert ok, detail
    assert state["logout_ct"].startswith("application/x-www-form-urlencoded")
    assert "csrfToken=csrf-1" in state["logout_body"]      # JSON-тело больше не ломает CSRF
    assert state["got_password"] == PASSWORD               # mock получил пароль (в логи он не идёт)


# ---------- 6. Неподтверждённый отзыв НЕ считается успехом ----------

def test_revoke_unconfirmed_when_check_blocked():
    state = new_state()
    state["session_403"] = True

    async def go(base):
        return await oa.revoke_all_sessions(TOKEN)

    ok, detail = run(state, go)
    assert ok is False and "НЕ подтверждён" in detail
    assert state["hits"]["logout1"] == 1


# ---------- 7. Безопасное журналирование ----------

def test_no_secrets_in_logs():
    state = new_state()
    state["block_csrf"] = True
    state["block_oauth"] = True
    records = []

    class H(logging.Handler):
        def emit(self, rec):
            records.append(rec.getMessage())

    lg = logging.getLogger("openai")
    h = H()
    lg.addHandler(h)
    old_level = lg.level
    lg.setLevel(logging.WARNING)
    try:
        async def go(base):
            return await oa.login_get_session_token("a@b.c", PASSWORD,
                                                    totp_secret="JBSWY3DPEHPK3PXP")
        tok, detail = run(state, go)
    finally:
        lg.removeHandler(h)
        lg.setLevel(old_level)
    blob = "\n".join(records) + "\n" + detail
    assert PASSWORD not in blob
    assert "JBSWY3DPEHPK3PXP" not in blob
    assert TOKEN not in blob
    assert oa._redact("password=SuperSecret123456 ticket=abcdef123456") .count("<redacted>") == 2
    assert "SuperSecret123456" not in oa._redact("password=SuperSecret123456")
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdef1234567890abcdef"
    assert jwt not in oa._redact("bearer " + jwt)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))


@pytest.mark.parametrize("reserve,status,category", [
    (False, 200, "format"), (True, 200, "format"), (False, 401, "access"),
])
def test_unexpected_oauth_response(reserve, status, category, caplog):
    state = new_state()
    state.update(plain=True, block_csrf=reserve, status=status)

    async def go(base):
        return await oa.login_get_session_token("a@b.c", PASSWORD)

    token, detail = run(state, go)
    assert not token and f"HTTP {status} [{category}]" in detail
    assert "type=text/html" in detail and "поток" not in detail.lower()
    assert state["hits"]["authorize"] == int(not reserve)
    assert state["hits"]["oauth_authorize"] == int(reserve)
    assert state["hits"]["email_password"] == 0
    for secret in (PASSWORD, TOKEN, "PrivateCookie"):
        assert secret not in detail + caplog.text


def test_oauth_timeout(monkeypatch):
    async def timeout(session):
        raise asyncio.TimeoutError(PASSWORD)

    monkeypatch.setattr(oa, "_nextauth_entry", timeout)
    token, detail = asyncio.run(oa.login_get_session_token("a@b.c", PASSWORD))
    assert not token and "[network]" in detail and PASSWORD not in detail


def test_redirect_loop_stops_before_repeat():
    state = new_state()
    state.update(plain=True, cycle=True)

    async def go(base):
        return await oa.login_get_session_token("a@b.c", PASSWORD)

    token, detail = run(state, go)
    assert not token and "[format]" in detail
    assert state["hits"]["authorize"] == 1
    assert state["hits"]["oauth_authorize"] == 0
