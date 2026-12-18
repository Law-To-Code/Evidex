"""The live website check, against a local HireFlow-style site served by these tests.

No test reaches any other site: the pages name other hosts (example domains), and the
check records them without loading them.
"""

from __future__ import annotations

import json
import shutil
import ssl
import subprocess  # nosec B404 - runs openssl to make a test certificate
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from evidex.cli import main
from evidex.discover.live import LiveSourceError, load_live_record
from evidex.discover.live.site import USER_AGENT, check_url, read_site

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = ROOT / "benchmark" / "hireflow" / "app" / "templates"
SECRET = "zq7xSECRET"  # in cookie values only; must never be written anywhere

HOME = """<!doctype html><html><head><title>HireFlow</title>
<link rel="stylesheet" href="https://fonts.example.net/hireflow.css">
<script src="https://cdn.tracker.example/t.js"></script></head><body>
<a href="/apply">Apply</a> <a href="/contact">Contact</a> <a href="/privacy">Privacy notice</a>
<a href="/admin/staff">Staff</a> <a href="/logout">Log out</a> <a href="/moved">Old contact page</a>
<a href="/away">Our partner</a> <a href="/files/jobs.pdf">Jobs (PDF)</a>
<a href="/newsletter">Newsletter</a> <a href="http://other.example/x">Elsewhere</a>
<a href="mailto:jobs@example.org">Mail us</a>
</body></html>"""
NEWSLETTER = """<html><body>
<form action="https://mail.newsletter.example/subscribe"><input name="email" type="email"></form>
<script>document.body.append("a link a script might add")</script></body></html>"""
PRIVACY = "<html><body><h1>Privacy notice</h1><p>How we use your data.</p></body></html>"


class _Site(BaseHTTPRequestHandler):
    log: list[dict] = []
    robots_status = 200
    big = 0

    def log_message(self, *args):  # keep test output quiet
        pass

    def _send(self, status: int, body: str = "", headers: dict | None = None, cookies=()):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802
        self.log.append({"method": "POST", "path": self.path})
        self._send(405)

    def do_GET(self):  # noqa: N802
        self.log.append(
            {
                "method": "GET",
                "path": self.path,
                "cookie": self.headers.get("Cookie"),
                "agent": self.headers.get("User-Agent"),
                "at": time.monotonic(),
            }
        )
        secure = {
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        }
        if self.server.https:
            secure["Strict-Transport-Security"] = "max-age=31536000"
        if self.path == "/robots.txt":
            body = "User-agent: *\nDisallow: /admin\n"
            self.send_response(self.robots_status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())
        elif self.path == "/":
            self._send(
                200,
                HOME,
                secure,
                cookies=(
                    f"session={SECRET}; Path=/; HttpOnly",
                    f"_track=GA1.{SECRET}; Max-Age=63072000; Path=/; SameSite=Lax",
                ),
            )
        elif self.path == "/apply":
            self._send(200, (TEMPLATES / "apply.html").read_text(encoding="utf-8"), secure)
        elif self.path == "/contact":
            self._send(200, (TEMPLATES / "contact.html").read_text(encoding="utf-8"), secure)
        elif self.path == "/privacy":
            self._send(200, PRIVACY + ("x" * self.big), secure)
        elif self.path == "/newsletter":
            self._send(200, NEWSLETTER, secure)
        elif self.path == "/moved":
            self._send(302, headers={"Location": "/contact"})
        elif self.path == "/away":
            self._send(302, headers={"Location": "https://elsewhere.example/welcome"})
        else:
            self._send(404, "not here")


def _serve(https_cert: tuple[Path, Path] | None = None, **settings):
    handler = type("Site", (_Site,), {"log": [], **settings})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.https = https_cert is not None
    if https_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(https_cert[0]), str(https_cert[1]))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    scheme = "https" if https_cert else "http"
    host = "localhost" if https_cert else "127.0.0.1"
    return server, handler, f"{scheme}://{host}:{server.server_address[1]}"


@pytest.fixture
def site():
    server, handler, url = _serve()
    yield url, handler
    server.shutdown()
    server.server_close()


def _paths(handler) -> list[str]:
    return [r["path"] for r in handler.log]


# ---------------------------------------------------------------- what it sees


def test_it_sees_what_a_first_time_visitor_sees(site):
    url, _ = site
    found, web, record = read_site(url, delay=0)
    assert web["site"] == url and web["https"] is False
    assert web["robots_txt"] == "followed"

    cookies = {c["name"]: c for c in web["cookies_before_consent"]}
    assert set(cookies) == {"session", "_track"}
    assert cookies["session"]["lifetime"] == "until the browser closes"
    assert cookies["session"]["http_only"] is True
    assert cookies["_track"]["lifetime_days"] == 730.0
    assert cookies["_track"]["same_site"] == "Lax"
    assert all("value" not in c for c in cookies.values())

    headers = web["security_headers"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "set through Content-Security-Policy frame-ancestors"
    assert headers["Strict-Transport-Security"] == "not applicable over plain HTTP"
    assert headers["Referrer-Policy"] is None and headers["Permissions-Policy"] is None

    hosts = {h["host"]: h["kinds"] for h in web["other_hosts"]}
    assert hosts == {"cdn.tracker.example": ["script"], "fonts.example.net": ["style sheet"]}
    assert web["links_off_site"] == [{"from": f"{url}/away", "to": "elsewhere.example"}]
    assert {x["page"]: x["why"] for x in web["pages_not_read"]} == {
        f"{url}/admin/staff": "robots.txt asks tools not to read it"
    }

    forms = {f.id: f for f in found.forms}
    assert set(forms) == {"site_apply", "site_contact", "site_newsletter"}
    assert forms["site_apply"].notice_link is None and forms["site_apply"].page_complete is True
    assert forms["site_contact"].notice_link == f"{url}/privacy"
    # A page with scripts and no link: the link may be added by a script, so it is unknown.
    assert forms["site_newsletter"].page_complete is False
    assert [n for n, _ in forms["site_apply"].fields][:3] == ["first_name", "last_name", "email"]
    assert forms["site_apply"].locator.startswith(f"{url}/apply:")

    flows = {f.host: f for f in found.flows}
    assert set(flows) == {"cdn.tracker.example", "fonts.example.net", "mail.newsletter.example"}
    assert flows["mail.newsletter.example"].fields == ["email"]
    assert {f.source for f in flows.values()} == {"traffic"}

    assert record["kind"] == "site" and record["target"] == url
    assert record["user_agent"] == USER_AGENT
    assert SECRET not in json.dumps([web, record])


def test_it_only_reads(site):
    url, handler = site
    read_site(url, delay=0)
    log = handler.log
    assert {r["method"] for r in log} == {"GET"}
    assert all(r["cookie"] is None for r in log), "a cookie was sent back"
    assert all(r["agent"] == USER_AGENT for r in log)
    paths = _paths(handler)
    assert paths[0] == "/robots.txt"
    assert not {"/admin/staff", "/logout", "/files/jobs.pdf"} & set(paths)
    assert sorted(set(paths)) == sorted(paths), "a page was read twice"
    assert set(paths) == {
        "/robots.txt",
        "/",
        "/apply",
        "/contact",
        "/privacy",
        "/moved",
        "/away",
        "/newsletter",
    }


def test_it_waits_between_requests(site):
    url, handler = site
    read_site(url, delay=0.15)
    times = [r["at"] for r in handler.log]
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    # Measured where the server receives them, so allow a little jitter on each gap.
    assert len(gaps) >= 5 and min(gaps) >= 0.12
    assert times[-1] - times[0] >= 0.15 * len(gaps) * 0.95


def test_it_stops_at_the_page_limit(site):
    url, handler = site
    _, web, _ = read_site(url, delay=0, max_pages=2)
    assert web["pages_read"] == 2  # the home page and the first page it links to
    assert any("page limit of 2" in x["why"] for x in web["pages_not_read"])
    assert len(_paths(handler)) == 3  # robots.txt and two pages


def test_it_reads_only_the_start_of_a_large_page(tmp_path):
    server, handler, url = _serve(big=50_000)
    try:
        found, _, record = read_site(url, delay=0, max_bytes=10_000)
    finally:
        server.shutdown()
        server.server_close()
    privacy = next(p for p in record["pages"] if p["page"].endswith("/privacy"))
    assert privacy["cut_at_bytes"] == 10_000
    assert any("larger than 10000 bytes" in line for line in found.not_seen)


def test_a_site_whose_robots_txt_refuses_is_not_read():
    server, handler, url = _serve(robots_status=403)
    try:
        _, web, _ = read_site(url, delay=0)
    finally:
        server.shutdown()
        server.server_close()
    assert _paths(handler) == ["/robots.txt"]
    assert web["pages_read"] == 0
    assert "refused" in web["robots_txt"]


@pytest.mark.parametrize(
    "bad",
    [
        "https://admin:secret@www.example.com/",
        "ftp://www.example.com/",
        "www.example.com",
        "https:///nohost",
    ],
)
def test_it_refuses_addresses_it_should_not_read(bad):
    with pytest.raises(LiveSourceError):
        check_url(bad)


def test_it_never_connects_anywhere_else(site, monkeypatch):
    """Even a bug that tried another address would be stopped by the network block."""
    import socket

    from evidex.discover.live import site as site_mod

    url, _ = site
    tried = []
    real = site_mod._read_page

    def nosy(*args):
        try:
            socket.create_connection(("127.0.0.1", 9), timeout=1)
        except OSError as exc:
            tried.append(str(exc))
        return real(*args)

    monkeypatch.setattr(site_mod, "_read_page", nosy)
    read_site(url, delay=0, max_pages=1)
    assert tried and "blocked" in tried[0]


# ---------------------------------------------------------------- HTTPS


@pytest.fixture
def cert(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not found")
    key, crt = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(  # nosec B603 B607 - fixed arguments, test only
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(crt),
            "-days",
            "30",
            "-subj",
            "/O=Evidex test/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
        ],
        check=True,
        capture_output=True,
    )
    return crt, key


def test_https_with_a_trusted_certificate(cert):
    server, handler, url = _serve(https_cert=cert)
    try:
        _, web, _ = read_site(url, delay=0, max_pages=1, cafile=str(cert[0]))
    finally:
        server.shutdown()
        server.server_close()
    tls = web["tls"]
    assert tls["trusted"] is True
    assert tls["tls_version"] in ("TLSv1.2", "TLSv1.3")
    assert 28 <= tls["certificate_days_left"] <= 30
    assert tls["issued_by"] == "Evidex test"
    assert web["security_headers"]["Strict-Transport-Security"] == "max-age=31536000"
    assert web["pages_read"] == 1


def test_an_untrusted_certificate_stops_the_check(cert):
    server, handler, url = _serve(https_cert=cert)
    try:
        found, web, _ = read_site(url, delay=0)
    finally:
        server.shutdown()
        server.server_close()
    assert web["tls"]["trusted"] is False
    assert web["pages_read"] == 0
    assert not [r for r in handler.log if r["method"] == "GET"]
    assert any("certificate could not be checked" in line for line in found.not_seen)


# ---------------------------------------------------------------- end to end


def _discover(tmp_path, url, *extra):
    return main(
        [
            "discover",
            "--name",
            "HireFlow",
            "--ddl",
            str(ROOT / "benchmark" / "hireflow" / "app" / "db" / "schema.sql"),
            "--site",
            url,
            "--site-delay",
            "0.2",
            "-o",
            str(tmp_path / "inv.yaml"),
            "--questions",
            str(tmp_path / "q.yaml"),
            "--live-record",
            str(tmp_path / "live.json"),
            *extra,
        ]
    )


def test_discover_evaluate_and_bundle_with_a_site(site, tmp_path, monkeypatch, capsys, opa):
    url, _ = site
    monkeypatch.chdir(tmp_path)
    assert _discover(tmp_path, url) == 0
    inv = yaml.safe_load((tmp_path / "inv.yaml").read_text(encoding="utf-8"))
    points = {p["id"]: p for p in inv["collection_points"]}
    assert points["site_apply"]["notice_link_seen"] is False
    assert points["site_contact"]["notice_link_seen"] is True
    assert points["site_newsletter"]["notice_link_seen"] is None
    assert points["site_apply"]["provenance"]["collector"] == "site-live"
    flows = {f["to"]: f for f in inv["flows"]}
    assert flows["mail.newsletter.example"]["data_categories"] == ["contact_details"]
    assert flows["cdn.tracker.example"]["provenance"]["source"] == "traffic"
    assert inv["web_checks"][0]["site"] == url
    assert url in inv["system"]["scan_scope"]["environments"]
    assert "site-live" in inv["coverage"]["collectors_run"]

    evaluate = ["evaluate", "--inventory", "inv.yaml", "-o", "r.json", "--html", "r.html"]
    assert main([*evaluate, "--sarif", "r.sarif"]) == 0
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    a13 = next(f for f in report["findings"] if f["rule_id"].endswith("A13"))
    assert any("/apply" in e["locator"] for e in a13["evidence"])
    assert report["web_checks"][0]["site"] == url
    assert "site-live" in {s["reader"] for s in report["coverage"]["blind_spots"]}
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "What the site check saw" in html and "_track" in html

    out = capsys.readouterr()
    for name in ("inv.yaml", "q.yaml", "live.json", "r.json", "r.html", "r.sarif"):
        assert SECRET not in (tmp_path / name).read_text(encoding="utf-8"), name
    assert SECRET not in out.out + out.err
    assert "cookie(s) set before any choice" in out.out

    base = ["bundle", "--report", "r.json", "--inventory", "inv.yaml"]
    assert main([*base, "-o", "b1"]) == 1  # the live record is needed
    assert main([*base, "--live-record", "live.json", "-o", "b2"]) == 0
    manifest = json.loads((tmp_path / "b2" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["live_sources"][0]["kind"] == "site"
    assert main(["verify", "b2"]) == 0
    assert load_live_record(tmp_path / "live.json")["sources"][0]["target"] == url


def test_the_site_options_are_checked(site, tmp_path, capsys):
    url, handler = site
    assert _discover(tmp_path, url, "--site-delay", "0") == 1
    assert _discover(tmp_path, url, "--site-pages", "1000") == 1
    assert "--site" in capsys.readouterr().err
    assert handler.log == []


def test_a_page_with_a_server_error_is_a_read_failure():
    class Broken(_Site):
        def do_GET(self):  # noqa: N802
            if self.path == "/contact":
                self._send(500, "oops")
            else:
                super().do_GET()

    handler = type("Site", (Broken,), {"log": []})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.https = False
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        found, _, _ = read_site(f"http://127.0.0.1:{server.server_address[1]}", delay=0)
    finally:
        server.shutdown()
        server.server_close()
    assert [f["target"].rsplit("/", 1)[-1] for f in found.failures] == ["contact"]
    scan = found.scans[0]
    assert scan["unit"] == "pages" and scan["failed"] == 1 and scan["read"] >= 3
