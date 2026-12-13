import json
from html import escape
from bs4 import BeautifulSoup
import requests
from FunPayAPI import Account as BaseAccount
from FunPayAPI.common import exceptions


def _compatible_message(item, sent=None):
    """Adapt alternate chat markup for FunPayAPI 1.1.0."""
    raw = item["html"]
    if '<div class="message-text"' in raw:
        return item
    soup = BeautifulSoup(raw, "html.parser")
    if soup.select_one("div.message-text, a.chat-img-link[href]"):
        return item
    node = soup.select_one(".message-text, .chat-msg-text, .message-content")
    if node is not None:
        text = node.get_text()
    elif sent is not None:
        text = sent
    else:
        # Keep the ID of an unknown attachment without treating UI labels as commands.
        for tag in soup.select(".media-user-name, .chat-msg-date, time"):
            tag.decompose()
        body = soup.select_one(".chat-msg-body, .media-body")
        text = (body or soup).get_text().strip() if body or not soup.find() else ""
    return dict(item, html=raw + '<div class="message-text">' + escape(text) + '</div>')


class Account(BaseAccount):
    """Keep the server-issued golden_seal for FunPayAPI 1.1.0 polling."""

    _seal = None

    def _Account__parse_messages(self, json_messages, *args, **kwargs):
        messages = [_compatible_message(m) if m["author"] != 0 else m
                    for m in json_messages]
        return super()._Account__parse_messages(messages, *args, **kwargs)

    def method(self, request_method, api_method, headers, payload,
               exclude_phpsessid=False, raise_not_200=False):
        if api_method != "runner/" or request_method != "post":
            response = super().method(request_method, api_method, headers, payload,
                                      exclude_phpsessid, raise_not_200)
            if response.url.startswith("https://funpay.com/"):
                self._seal = response.cookies.get("golden_seal", self._seal)
            return response

        cookies = {"golden_key": self.golden_key}
        if self.phpsessid and not exclude_phpsessid:
            cookies["PHPSESSID"] = self.phpsessid
        if self.user_agent:
            headers = {**headers, "user-agent": self.user_agent}

        for attempt in range(2):
            previous = self._seal
            if previous:
                cookies["golden_seal"] = previous
            response = requests.post(
                "https://funpay.com/runner/", headers=headers, data=payload,
                cookies=cookies, timeout=self.requests_timeout, proxies=self.proxy or {},
                allow_redirects=False,
            )
            self._seal = response.cookies.get("golden_seal", previous)
            # Retry only a rejected poll, never a message or other action.
            if (attempt or response.status_code != 400 or not self._seal
                    or self._seal == previous or payload.get("request") is not False):
                break

        if response.status_code == 403:
            raise exceptions.UnauthorizedError(response)
        if response.status_code != 200 and raise_not_200:
            raise exceptions.RequestFailedError(response)
        request = payload.get("request")
        if isinstance(request, str) and request.startswith("{"):
            action = json.loads(request)
            if action.get("action") == "chat_message":
                original_json = response.json

                def message_json(*args, **kwargs):
                    result = original_json(*args, **kwargs)
                    ack = result.get("response")
                    if ack and ack.get("error") is None:
                        messages = result["objects"][0]["data"]["messages"]
                        last = messages[-1]
                        if str(last.get("author")) == str(self.id) and self.id is not None:
                            messages[-1] = _compatible_message(last, action["data"]["content"])
                    return result

                response.json = message_json
        return response
