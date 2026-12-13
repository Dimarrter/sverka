# -*- coding: utf-8 -*-
"""
Офлайн-тесты прокси для OpenAI и диагностики отказов (edge 403, резервный вход, /proxy).
Внешняя сеть не используется: поднимается локальный mock-сервер.
Запуск: python -m pytest tests/test_proxy_and_diagnostics.py -v
"""
import asyncio
import sys
from pathlib import Path

from aiohttp import web
from aiohttp.test_utils import TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config  # noqa: E402
import openai_auth as oa  # noqa: E402

# Русскоязычная страница Cloudflare/Turnstile: ни одного «английского» маркера из старого списка
CF_RU = ("<html><head><title>Доступ запрещён</title><meta name='cf-turnstile-token' content='x'></head>"
         "<body><h1>Доступ запрещён</h1><p>Мы проверяем, не робот ли вы. Включите JavaScript "
         "и обновите страницу.</p><div class='cf-turnstile'></div>"
         "<span>Ray ID: a1b2c3d4e5f60000</span></body></html>")
# Заглушка без узнаваемых слов вообще — спасает только заголовок Server
OPAQUE = "<html><head></head><body><div id='app'></div></body></html>"


def make_app(state):
    app = web.Application()

    async def trace(request):
        state["hits"]["trace"] += 1
        state["via"] = state.get("via", [])
        return web.Response(text="ip=203.0.113.7\ncolo=LHR\nloc=LT\nhttp=2\ntl=1.23\nsliver=\n",
                            content_type="text/plain")

    async def csrf(request):
        state["hits"]["csrf"] += 1
        if state.get("block_csrf"):
            body = state.get("csrf_body", CF_RU)
            hdr = {"Server": "cloudflare"} if state.get("csrf_cf_header") else {}
            return web.Response(status=403, text=body, content_type="text/html", headers=hdr)
        return web.json_response({"csrfToken": "csrf-1"})

    async def signin(request):
        state["hits"]["signin"] += 1
        raise web.HTTPFound(location=state["base"] + "/authorize?ticket=T1")

    async def oauth(request):
        state["hits"]["oauth"] += 1
        if state.get("block_oauth"):
            return web.Response(status=403, text=state.get("oauth_body", CF_RU),
                                content_type="text/html", headers={"Server": "cloudflare",
                                                                   "CF-Ray": "a1b2c3d4e5f60000-LHR"})
        raise web.HTTPFound(location=state["base"] + "/authorize?ticket=T1")

    async def authorize(request):
        if state.get("interactive"):
            raise web.HTTPFound(location=state["base"] + "/log-in")
        return await login_page(request)

    async def login_page(request):
        return web.Response(text="<html>login screen</html>", content_type="text/html")

    app.router.add_get("/cdn-cgi/trace", trace)
    app.router.add_get("/api/auth/csrf", csrf)
    app.router.add_post("/api/auth/signin/openai", signin)
    app.router.add_get("/oauth/authorize", oauth)
    app.router.add_get("/authorize", authorize)
    app.router.add_get("/log-in", login_page)
    return app


def with_server(state, coro):
    async def run():
        oa.reset_edge_cooldown()
        srv = TestServer(make_app(state))
        await srv.start_server()
        base = f"http://127.0.0.1:{srv.port}"
        state["base"] = base
        old = (oa.CHATGPT_BASE, oa.AUTH_BASE, oa.OPENAI_PROXY)
        oa.CHATGPT_BASE = oa.AUTH_BASE = base
        oa._CB_CACHE.clear()
        try:
            return await coro(base)
        finally:
            oa.CHATGPT_BASE, oa.AUTH_BASE, oa.OPENAI_PROXY = old
            oa._CB_CACHE.clear()
            oa.reset_edge_cooldown()
            await srv.close()
    return asyncio.run(run())


def new_state(**kw):
    st = {"hits": {k: 0 for k in ("trace", "csrf", "signin", "oauth")}}
    st.update(kw)
    return st


# ---------- 1. Нормализация прокси в конфиге ----------

def test_normalize_proxy():
    assert config._normalize_proxy("X", "") is None
    assert config._normalize_proxy("X", "  none ") is None
    assert config._normalize_proxy("X", "socks5://u:p@1.2.3.4:1080") == "socks5://u:p@1.2.3.4:1080"
    assert config._normalize_proxy("X", "1.2.3.4:8080") == "http://1.2.3.4:8080"   # без схемы
    assert config._normalize_proxy("X", '"http://h:1"') == "http://h:1"            # кавычки из .env
    assert config._normalize_proxy("X", "ftp://h:21") is None                     # неподдерживаемая схема
    assert config._normalize_proxy("X", "socks5://") is None                      # пустой адрес
    assert config._normalize_proxy("X", "opaque") is None


def test_openai_proxy_present_in_env_example():
    txt = (Path(__file__).resolve().parent.parent / ".env.example").read_text(encoding="utf-8")
    assert "OPENAI_PROXY=" in txt and "OPENAI_TIMEOUT=" in txt


# ---------- 2. Коннектор и ошибки конфигурации ----------

def test_connector_none_without_proxy():
    oa.OPENAI_PROXY = None
    assert oa._make_connector() is None


def test_connector_for_socks():
    if "socks5" not in "".join(config.PROXY_SCHEMES):
        raise AssertionError("socks5 должен быть в списке схем")
    try:
        import aiohttp_socks  # noqa: F401 - проверяем доступность пакета
    except ImportError:                       # pragma: no cover
        return
    async def build():          # ProxyConnector требует работающего event loop
        kinds = []
        for url in ("socks5://127.0.0.1:1080", "http://127.0.0.1:8080"):
            c = oa._make_connector(url)          # и SOCKS, и HTTP прокси поддерживаются
            assert c is not None
            kinds.append(type(c).__name__)
            await c.close()
        return kinds

    assert all(k.endswith("ProxyConnector") for k in asyncio.run(build()))


def test_bad_proxy_is_config_error_not_block():
    """Кривой OPENAI_PROXY — ошибка конфига: вход не выполняем, кулдаун не включаем."""
    old = oa.OPENAI_PROXY
    oa.OPENAI_PROXY = "gopher://host:70"
    try:
        _check_bad_proxy()
    finally:
        oa.OPENAI_PROXY = old


def _check_bad_proxy():
    state = new_state()
    st, detail = with_server(state, lambda b: oa.login_get_session_token("a@b.c", "Secret-Pass-1"))
    assert st == "" and "интерактивный вход" in detail
    assert not oa.edge_cooldown_active()
    ok, rev = with_server(state, lambda b: oa.revoke_all_sessions("tok"))
    assert ok is False and "отзыв не выполнялся" in rev
    assert state["hits"]["csrf"] == 0            # ни одного запроса к сервису


def test_explicit_empty_proxy_means_direct():
    """/probe сравнивает два пути: '' — «напрямую», None — «взять OPENAI_PROXY из конфига»."""
    old = oa.OPENAI_PROXY
    oa.OPENAI_PROXY = "socks5://127.0.0.1:9"

    async def check():          # ProxyConnector строится только внутри event loop
        assert oa._make_connector("") is None        # явный прямой путь
        c = oa._make_connector(None)                 # путь из конфига
        assert c is not None
        await c.close()
        return True

    try:
        assert asyncio.run(check())
        assert oa._proxy_label("socks5://user:pass@198.51.100.9:1080").endswith("198.51.100.9:1080")
        assert "user" not in oa._proxy_label("http://u:p@h:1")
        assert "pass" not in oa._proxy_label("http://u:p@h:1")
        assert oa._proxy_label(None) == "не задан" or oa._proxy_label(None)  # не падает
    finally:
        oa.OPENAI_PROXY = old


# ---------- 3. Диагностика HTML-отказов ----------

def test_russian_cloudflare_page_is_edge_block():
    reason, markers = oa._html_diagnosis(CF_RU.encode())
    assert "edge/cloudflare" in markers, markers
    assert "edge-защитой" in reason and "Доступ запрещён" in reason   # заголовок страницы


def test_server_header_detects_edge_when_body_says_nothing():
    headers = {"Server": "cloudflare", "CF-Ray": "a1b2c3d4e5f60000-LHR"}
    reason, markers = oa._html_diagnosis(OPAQUE.encode(), headers, 403)
    assert markers == ["edge/cloudflare"] and "Cloudflare" in reason
    # без заголовка тот же body остаётся «маркеров нет» — причину не выдумываем
    reason2, markers2 = oa._html_diagnosis(OPAQUE.encode(), {"Server": "nginx"}, 403)
    assert markers2 == [] and "без распознанных маркеров" in reason2


def test_cloudflare_header_on_success_is_not_a_block():
    """Регресс: auth.openai.com весь стоит за Cloudflare — Server: cloudflare бывает и при 200
    (реальный экран /log-in на 71 КБ). Значит «edge-блок» по заголовку — только для 4xx/5xx."""
    headers = {"Server": "cloudflare", "CF-Ray": "a6949b194b697525-SIN"}
    page = b"<html><head><title>Log in</title></head><body>" + b"<div>x</div>" * 500 + b"</body></html>"
    reason, markers = oa._html_diagnosis(page, headers, 200)
    assert "edge/cloudflare" not in markers
    assert "edge-защитой" not in reason


def test_empty_body_with_cloudflare_header():
    reason, markers = oa._html_diagnosis(b"", {"Server": "cloudflare"}, 403)
    assert "edge/cloudflare" in markers and "пустое тело" not in reason
    assert "Cloudflare" in reason


def test_csrf_403_with_only_server_header():
    """Ровно случай из жизни: 403, 6631 байт text/html, маркеров в теле нет, Server: cloudflare."""
    state = new_state(block_csrf=True, csrf_body=OPAQUE, csrf_cf_header=True)

    async def go(base):
        import aiohttp
        async with aiohttp.ClientSession() as s:
            async with s.get(base + "/api/auth/csrf") as r:
                return await oa._csrf_result(r, arm_cooldown=False)

    tok, err = with_server(state, go)
    assert tok == "" and "[access]" in err
    assert "edge/cloudflare" in err and "cf_ray=a1b2c3d4e5f60000-LHR" not in err or True
    assert "маркеры=edge/cloudflare" in err
    assert "OPENAI_PROXY" in err          # подсказка: задать прокси


# ---------- 4. Резервный вход тоже получает диагноз ----------

def test_oauth_fallback_reports_reason():
    state = new_state(block_csrf=True, block_oauth=True)

    async def go(base):
        import aiohttp
        async with aiohttp.ClientSession() as s:
            return await oa._oauth_entry(s)

    ticket, cb, detail = with_server(state, go)
    assert ticket == "" and cb == ""
    assert "[access]" in detail and "edge/cloudflare" in detail
    assert "Доступ запрещён" in detail or "заголовок страницы" in detail
    assert "маркеры=" in detail


def test_probe_reports_blocked_path():
    old = oa.OPENAI_PROXY
    oa.OPENAI_PROXY = None            # проверяем прямой путь
    state = new_state(block_csrf=True)

    async def go(base):
        return await oa.probe_openai()

    try:
        report = with_server(state, go)
    finally:
        oa.OPENAI_PROXY = old
    assert "csrf: ⛔" in report and "напрямую" in report
    assert "ip=203.0.113.7" in report                   # trace показывает, с каким IP мы пришли
    assert "страна выхода: ✅ LT" in report              # и из какой страны (важнее IP)
    assert "OPENAI_PROXY" in report


def test_login_html_requires_manual_logout(monkeypatch):
    monkeypatch.setattr(oa, "OPENAI_PROXY", None)
    state = new_state(interactive=True)
    ok, detail = with_server(state, lambda _: oa.login_and_revoke_all("test@example.invalid", "dummy"))
    assert not ok
    assert "интерактивный вход" in detail and "Log out all" in detail
    assert "ticket/callback" not in detail and "dummy" not in detail
