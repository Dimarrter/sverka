"""Чтение продаж FunPay."""
import aiohttp
from yarl import URL

from ledger import parse_sales
from config import FUNPAY_GOLDEN_KEY, FUNPAY_TOKEN



BASE = "https://funpay.com"
HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36"),
    "Accept": "application/json, text/plain, */*",
}


class FunPayClient:
    def __init__(self):
        self._session: aiohttp.ClientSession | None = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            cookies = {"golden_key": FUNPAY_GOLDEN_KEY} if FUNPAY_GOLDEN_KEY else {"token": FUNPAY_TOKEN}
            self._session = aiohttp.ClientSession(headers=HEADERS)
            self._session.cookie_jar.update_cookies(cookies, response_url=URL(BASE))
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def recent_sales(self):
        session = await self._get_session()
        async with session.get(f"{BASE}/orders/trade", timeout=12) as response:
            response.raise_for_status()
            page = await response.text()
        return parse_sales(page)
