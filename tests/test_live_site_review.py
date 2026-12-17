"""Cases found in the review of the website check, each against a small local site.

Every site here is served by the test on 127.0.0.1; addresses on other hosts are only
named in pages and are never loaded.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from evidex.discover.live.site import _cookie, _sends_to_https, read_site

ROBOTS_OK = (200, {"Content-Type": "text/plain"}, "User-agent: *\nAllow: /\n")


def _page(body: str, headers: dict | None = None, cookies=()) -> tuple:
    return (200, {"Content-Type": "text/html; charset=utf-8", **(headers or {})}, body, cookies)


class _Routes(BaseHTTPRequestHandler):
    routes: dict = {}
    log: list = []

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        self.log.append(self.path)
        got = self.routes.get(self.path, (404, {}, "not here"))
        if got == "slow":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            try:
                for _ in range(40):
                    self.wfile.write(b"<p>a")
                    self.wfile.flush()
                    time.sleep(0.1)
            except OSError:
                pass
            return
        status, headers, body, *rest = got
        cookies = rest[0] if rest else ()
        data = body.encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def serve():
    servers = []

    def start(routes: dict):
        handler = type("R", (_Routes,), {"routes": routes, "log": []})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}", handler

    yield start
    for s in servers:
        s.shutdown()
        s.server_close()


def test_robots_txt_that_cannot_be_read_stops_the_check(serve):
    url, handler = serve({"/robots.txt": (503, {}, "busy"), "/": _page("<a href=/a>a</a>")})
    found, web, _ = read_site(url, delay=0)
    assert handler.log == ["/robots.txt"]
    assert web["pages_read"] == 0
    assert "could not be read" in web["robots_txt"]


def test_a_missing_robots_txt_allows_reading(serve):
    url, handler = serve({"/": _page("<p>hi</p>")})
    _, web, _ = read_site(url, delay=0)
    assert web["pages_read"] == 1 and "/" in handler.log


def test_robots_txt_redirect_on_the_same_site_is_followed(serve):
    url, handler = serve(
        {
            "/robots.txt": (301, {"Location": "/real-robots.txt"}, ""),
            "/real-robots.txt": (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /\n"),
            "/": _page("<p>hi</p>"),
        }
    )
    _, web, _ = read_site(url, delay=0)
    assert handler.log == ["/robots.txt", "/real-robots.txt"]
    assert web["pages_read"] == 0


def test_crawl_delay_is_honoured(serve):
    robots = (200, {"Content-Type": "text/plain"}, "User-agent: *\nCrawl-delay: 2\n")
    url, _ = serve({"/robots.txt": robots, "/": _page("<a href=/b>b</a>"), "/b": _page("b")})
    waits: list[float] = []
    _, _, record = read_site(url, delay=0, sleep=waits.append)
    assert record["request_delay_seconds"] == 2.0
    assert waits and min(waits) > 1.0


def test_a_slow_page_cannot_hold_the_check(serve):
    url, _ = serve({"/robots.txt": ROBOTS_OK, "/": _page("<a href=/slow>s</a>"), "/slow": "slow"})
    began = time.monotonic()
    found, web, _ = read_site(url, delay=0, timeout=1)
    assert time.monotonic() - began < 3.5
    why = {x["page"]: x["why"] for x in web["pages_not_read"]}
    assert "took longer than 1 seconds" in why[f"{url}/slow"]


def test_failed_and_redirected_pages_count_toward_the_page_limit(serve):
    links = "".join(f'<a href="/r{i}">r</a><a href="/missing{i}">m</a>' for i in range(30))
    routes = {"/robots.txt": ROBOTS_OK, "/": _page(links)}
    routes.update({f"/r{i}": (302, {"Location": f"/r{i}x"}, "") for i in range(30)})
    url, handler = serve(routes)
    _, web, record = read_site(url, delay=0, max_pages=5)
    assert len(handler.log) == 6  # robots.txt and five pages asked for
    assert len(web["pages_not_read"]) > 50


def test_the_start_address_sending_visitors_elsewhere_is_explained(serve):
    url, handler = serve(
        {"/robots.txt": ROBOTS_OK, "/": (302, {"Location": "https://www.elsewhere.example/"}, "")}
    )
    found, web, _ = read_site(url, delay=0)
    assert web["start_redirects_to"] == "www.elsewhere.example"
    assert any("check that address instead" in line for line in found.not_seen)
    assert handler.log == ["/robots.txt", "/"]


def test_links_with_a_user_name_are_not_followed(serve):
    url, handler = serve({"/robots.txt": ROBOTS_OK})
    host = url.removeprefix("http://")
    handler.routes["/"] = _page(f'<a href="http://someone:pw@{host}/x">x</a><a href="/y">y</a>')
    read_site(url, delay=0)
    assert "/x" not in handler.log and "/y" in handler.log


def test_only_scripts_that_run_make_a_page_unknown(serve):
    data = '<script type="application/ld+json">{"@type": "Organization"}</script>'
    body = f'<html><body>{data}<form action="/apply"><input name="email"></form></body></html>'
    url, _ = serve({"/robots.txt": ROBOTS_OK, "/": _page(body)})
    found, _, _ = read_site(url, delay=0)
    (form,) = found.forms
    assert form.page_complete is True


def test_search_and_language_forms_are_not_leads_and_repeated_forms_are_listed_once(serve):
    footer = '<form action="/subscribe"><input name="email"></form>'
    search = '<form action="/search"><input name="q"><select name="lang"></select></form>'
    url, _ = serve(
        {
            "/robots.txt": ROBOTS_OK,
            "/": _page(f"{search}{footer}<a href=/b>b</a>"),
            "/b": _page(f"{search}{footer}"),
        }
    )
    found, _, record = read_site(url, delay=0)
    assert len(found.forms) == 1
    assert {n for f in found.forms for n, _ in f.fields} == {"email"}
    pages = {p["page"]: p for p in record["pages"]}
    assert pages[f"{url}/"]["forms_without_personal_fields"]
    assert pages[f"{url}/b"]["forms_listed_on_another_page"]


def test_cookies_that_delete_and_tracking_names(serve):
    cookies = ("old=; Max-Age=0; Path=/", "_ga=GA1.2.3; Max-Age=600; Path=/", "pref=dark; Path=/")
    url, _ = serve({"/robots.txt": ROBOTS_OK, "/": _page("<p>hi</p>", cookies=cookies)})
    _, web, _ = read_site(url, delay=0)
    named = {c["name"]: c for c in web["cookies_before_consent"]}
    assert set(named) == {"_ga", "pref"}
    assert named["_ga"]["name_suggests"] == "a common analytics or advertising cookie"
    assert "name_suggests" not in named["pref"]
    assert _cookie("gone=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "127.0.0.1") is None


def test_many_pages_not_read_are_summed_up(serve):
    links = "".join(f'<a href="/admin/{i}">a</a>' for i in range(40))
    robots = (200, {"Content-Type": "text/plain"}, "User-agent: *\nDisallow: /admin\n")
    url, _ = serve({"/robots.txt": robots, "/": _page(links)})
    found, _, _ = read_site(url, delay=0)
    lines = [x for x in found.not_seen if "robots.txt" in x]
    assert len(lines) == 1 and "40" in lines[0] and "and 37 more" in lines[0]


def test_an_unknown_character_set_is_read_as_utf8(serve):
    body = "<form action=/a><input name=email></form>"
    url, _ = serve(
        {"/robots.txt": ROBOTS_OK, "/": _page(body, {"Content-Type": "text/html; charset=nope-9"})}
    )
    found, web, _ = read_site(url, delay=0)
    assert web["pages_read"] == 1 and len(found.forms) == 1


def test_no_cookie_value_reaches_the_record(serve):
    secret = "v4lueXYZ"
    url, _ = serve({"/robots.txt": ROBOTS_OK, "/": _page("<p>hi</p>", cookies=(f"sid={secret}; Path=/",))})
    found, web, record = read_site(url, delay=0)
    assert secret not in json.dumps([web, record, found.not_seen])


@pytest.mark.parametrize(
    ("location", "ok"),
    [
        ("https://shop.example/", True),
        ("https://SHOP.example/path", True),
        ("https://shop.example.evil/", False),
        ("https://shop.example@evil.example/", False),
        ("http://shop.example/", False),
        ("/login", False),
        ("https://[bad", False),
    ],
)
def test_the_https_redirect_must_stay_on_the_same_host(location, ok):
    assert _sends_to_https(location, "shop.example") is ok
