"""The web interface's server (PR 5.2): accounts, one-time setup, throttling, headers,
and host text that can do nothing in a logged-in browser."""

import html
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unicodedata
from datetime import timedelta
from html.parser import HTMLParser
from io import BytesIO
from pathlib import Path
from urllib.parse import urlencode

import asyncssh
import pytest

pytest.importorskip("django")

from test_schedule import CLEAN, ROOTED  # noqa: E402
from test_snapshot import add_bundle, host_records, rec  # noqa: E402

from checker.assess import analyze  # noqa: E402
from checker.evidence import load_identity  # noqa: E402
from checker.web import app as web_app  # noqa: E402

PASSWORD = "correct horse battery 9"  # noqa: S105 - a test's
BIDI = chr(0x202E)
HOSTILE = "<script>alert(1)</script>\"'><img src=x onerror=alert(2)>evil" + BIDI
MAIN = '<main id="main">'  # where every page's own content starts


def browser(**kwargs):
    """Posts forms as a browser does, which is the only way the server accepts."""
    from django.test import Client

    class FormClient(Client):
        def post(self, path, data=None, **extra):
            extra.setdefault("content_type", "application/x-www-form-urlencoded")
            return super().post(path, urlencode(data or {}), **extra)

    return FormClient(raise_request_exception=False, **kwargs)


@pytest.fixture(scope="session")
def _django():
    home = Path(tempfile.mkdtemp())
    server = os.environ.get("CHECKER_TEST_POSTGRES_EVERYWHERE")
    schema = f"web{secrets.token_hex(6)}" if server else None
    if server:
        import psycopg

        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(f"CREATE SCHEMA {schema}")
        separator = "&" if "?" in server else "?"
        address = f"{server}{separator}options=-csearch_path%3D{schema}"
        (home / "config.yaml").write_text(f"database: {address}\n")
    web_app.configure(home)
    from django.test.utils import setup_test_environment

    setup_test_environment()  # adds "testserver" to ALLOWED_HOSTS
    yield home
    if server:
        from django.db import connections

        connections.close_all()
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(f"DROP SCHEMA {schema} CASCADE")


@pytest.fixture(autouse=True)
def _django_for_every_test_here(_django):
    """Every test in this file may use Django, whichever runs first in its process: with the
    tests spread over workers, none can count on an earlier one having set it up."""


@pytest.fixture
def settings_override(_django):
    from django.conf import settings

    changed = {}

    def apply(**values):
        for name, value in values.items():
            changed.setdefault(name, getattr(settings, name))
            setattr(settings, name, value)

    yield apply
    for name, value in changed.items():
        setattr(settings, name, value)


def clear_the_record():
    """Between tests only: in use, the record can't be emptied."""
    from django.db import connection

    from checker.web.models import action_record_guards

    on = " ON web_actionrecord" if connection.vendor == "postgresql" else ""
    actions = ("update", "delete", "truncate") if on else ("update", "delete")
    with connection.cursor() as cursor:
        for kind in actions:
            cursor.execute(f"DROP TRIGGER IF EXISTS web_actionrecord_no_{kind}{on}")
        cursor.execute("DELETE FROM web_actionrecord")
        for sql in action_record_guards(connection.vendor):
            cursor.execute(sql)


@pytest.fixture
def web(_django, home):
    """A clean accounts database, and a browser that checks CSRF as a real one must."""
    from django.contrib.auth import get_user_model
    from django.contrib.sessions.models import Session

    from checker.web.models import CheckRun, LoginAttempt, SetupToken, WrongConfirmation

    models = (get_user_model(), Session, LoginAttempt, SetupToken, WrongConfirmation, CheckRun)
    for model in models:
        model.objects.all().delete()
    clear_the_record()
    from checker.web import alerts

    alerts.forget()  # what the last test's servers showed isn't this one's
    return browser(), home


def signed_in(web):
    client, home = web
    client.force_login(account())
    return client, home


def identity_of(home):
    return load_identity(home[0] / "keys" / "evidence-identity.txt")


def analysed(home, name, minutes, records, host="web01"):
    add_bundle(home, name, minutes, records, host=host)
    return analyze(home[1], host, identity_of(home), home[3].recipients, name)


# --- Listening ----------------------------------------------------------------------------


@pytest.mark.parametrize("bind", ["127.0.0.1:8088", "localhost:8088", "[::1]:8088"])
def test_this_machine_needs_no_tls(bind):
    assert web_app.listen_problem(bind, None, False) is None


@pytest.mark.parametrize(
    "bind",
    [
        "0.0.0.0:8088",
        "192.0.2.1:443",
        "example.com:443",
        ":8088",
        "0:8088",
        "[::]:8088",
        "[]127.0.0.1[]:8088",
        "[]127.0.0.1:8088",
        "]127.0.0.1[:8088",
    ],
)
def test_another_machine_is_refused_without_tls_however_it_is_spelled(bind):
    problem = web_app.listen_problem(bind, None, False)
    assert problem and ("unencrypted" in problem or "isn't an address" in problem)


@pytest.mark.parametrize("bind", ["unix:/tmp/x", "fd://3"])
def test_only_an_address_and_a_port(bind):
    assert web_app.listen_problem(bind, None, False)


def test_another_machine_needs_tls_and_the_address_people_will_use():
    bind = "0.0.0.0:443"  # noqa: S104
    assert "--public-url" in web_app.listen_problem(bind, None, True)
    assert web_app.listen_problem(bind, "https://checker.example", True) is None


def test_localhost_is_trusted_only_if_it_resolves_only_to_this_machine(monkeypatch):
    monkeypatch.setattr(web_app.socket, "getaddrinfo", lambda *a: [(0, 0, 0, "", ("192.0.2.1", 0))])
    assert not web_app.is_local("localhost")


@pytest.mark.parametrize(
    "url",
    [
        "http://checker.example",
        "https://*",
        "https://.example.com",
        "checker.example",
        "https://",
        "ftp://x.example",
        "https://user:pw@checker.example",
        "https://checker.example/sub",
        "https://checker.example?x=1",
    ],
)
def test_a_bad_public_url_is_refused(url):
    assert web_app.public_url_problem(url)
    assert web_app.listen_problem("127.0.0.1:8088", url, False)


@pytest.mark.parametrize(
    "url", ["https://checker.localhost:8443", "http://127.0.0.1:8088", "https://[::1]:8443"]
)
def test_a_good_public_url_is_accepted(url):
    assert web_app.public_url_problem(url) is None


def test_an_ipv6_public_url_makes_a_host_django_accepts(tmp_path):
    assert web_app.django_settings(tmp_path, "https://[::1]:8443")["ALLOWED_HOSTS"] == ["[::1]"]


def test_cookies_are_bound_to_the_host_over_https(tmp_path):
    assert web_app.django_settings(tmp_path)["SESSION_COOKIE_NAME"] == "checker_session"
    made = web_app.django_settings(tmp_path, "https://c.example")
    assert made["SESSION_COOKIE_NAME"] == "__Host-checker_session"
    assert made["CSRF_COOKIE_NAME"] == "__Host-checker_csrf"


def test_existing_files_are_made_owner_only(tmp_path):
    (tmp_path / "keys").mkdir()
    path = tmp_path / "keys" / "web-secret.txt"
    path.write_text("kept\n")
    path.chmod(0o644)
    assert web_app.secret_key(tmp_path) == "kept"
    assert path.stat().st_mode & 0o077 == 0


def test_reading_a_body_has_a_time_limit():
    seen = []

    class Connection:
        def settimeout(self, seconds):
            seen.append(seconds)

    app = web_app.read_timeout(lambda environ, start: "ran")
    assert app({"gunicorn.socket": Connection()}, None) == "ran"
    assert seen == [web_app.BODY_TIMEOUT_SECONDS]


def test_a_public_url_alone_does_not_excuse_listening_widely():
    assert web_app.listen_problem("0.0.0.0:80", "https://c.example", False)  # noqa: S104


def test_behind_a_proxy_only_its_address_is_accepted_and_cookies_are_https(tmp_path):
    made = web_app.django_settings(tmp_path, "https://checker.localhost:8443")
    assert made["ALLOWED_HOSTS"] == ["checker.localhost"]
    assert made["CSRF_TRUSTED_ORIGINS"] == ["https://checker.localhost:8443"]
    assert made["SESSION_COOKIE_SECURE"] and made["CSRF_COOKIE_SECURE"]


def test_the_server_keeps_no_access_log_and_no_control_socket():
    options = web_app.server_options("127.0.0.1:1", None, None)
    assert options["accesslog"] is None and options["control_socket_disable"] is True
    assert "certfile" not in options
    assert web_app.server_options("x:1", "c", "k")["certfile"] == "c"


def test_settings_are_strict(tmp_path):
    made = web_app.django_settings(tmp_path)
    assert made["DEBUG"] is False
    assert made["SESSION_COOKIE_HTTPONLY"] and made["SESSION_COOKIE_SAMESITE"] == "Strict"
    assert "django.middleware.csrf.CsrfViewMiddleware" in made["MIDDLEWARE"]
    assert (tmp_path / "keys" / "web-secret.txt").stat().st_mode & 0o077 == 0
    assert web_app.secret_key(tmp_path) == made["SECRET_KEY"]  # kept, so sessions survive


# --- The first account --------------------------------------------------------------------


def link_token(link):
    return link.rpartition("/s/")[2]


def setup_post(client, token, **extra):
    data = {"username": "jo", "password": PASSWORD, "password2": PASSWORD, **extra}
    return client.post(f"/s/{token}", data)


def test_the_setup_link_fits_one_console_line(web):
    """A console wraps at 80 columns and a copy of a wrapped link loses its end. With a long machine
    name (this one is a Linode's own), the link must stay inside one line."""
    from checker.web.accounts import setup_link

    link = setup_link("https://172-232-170-46.ip.linodeusercontent.com")
    assert len(link_token(link)) == 22 and len(link) <= 80, (len(link), link)


def test_the_setup_link_makes_one_account_and_only_once(web):
    from django.contrib.auth import get_user_model

    from checker.web.accounts import setup_link
    from checker.web.models import SetupToken

    client, _ = web
    link = setup_link("http://127.0.0.1:8088")
    token = link_token(link)
    assert token not in str(list(SetupToken.objects.values_list("token_hash", flat=True)))
    assert client.get(f"/s/{token}").status_code == 200
    response = setup_post(client, token)
    assert response.status_code == 302 and client.get("/").status_code == 200
    assert setup_post(client, token, username="second").status_code == 404
    assert get_user_model().objects.count() == 1
    assert setup_link("http://x") is None  # an account exists: no more links


def test_a_wrong_or_expired_setup_link_does_nothing(web):
    from django.contrib.auth import get_user_model
    from django.utils import timezone

    from checker.web.accounts import setup_link
    from checker.web.models import SetupToken

    client, _ = web
    token = link_token(setup_link("http://x"))
    assert setup_post(client, "wrong" + token).status_code == 404
    SetupToken.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    assert setup_post(client, token).status_code == 404
    assert not get_user_model().objects.exists()


def test_a_new_link_replaces_the_old(web):
    from checker.web.accounts import setup_link

    client, _ = web
    old = link_token(setup_link("http://x"))
    setup_link("http://x")
    assert client.get(f"/s/{old}").status_code == 404


@pytest.mark.parametrize(
    ("change", "words"),
    [
        ({"password": "short", "password2": "short"}, "too short"),
        ({"password": "123456789012", "password2": "123456789012"}, "numeric"),
        ({"password2": "different one here"}, "match"),
        ({"username": "  "}, "username"),
    ],
)
def test_a_weak_password_or_a_bad_form_makes_no_account(web, change, words):
    from django.contrib.auth import get_user_model

    from checker.web.accounts import setup_link

    client, _ = web
    response = setup_post(client, link_token(setup_link("http://x")), **change)
    assert response.status_code == 200 and words in response.content.decode()
    assert not get_user_model().objects.exists()


# --- Login --------------------------------------------------------------------------------


def without_token(response):
    return re.sub(rb'name="csrfmiddlewaretoken" value="[^"]*"', b"", response.content)


def account_named(name, full=True):
    from django.contrib.auth import get_user_model

    from checker.web.models import Access

    user = get_user_model().objects.create_user(name, password=PASSWORD)
    Access.objects.create(user=user, full=full)
    return user


def account():
    return account_named("jo")


def test_pages_need_a_login(web):
    client, _ = web
    response = client.get("/")
    assert response.status_code == 302 and response["Location"].startswith("/login")


def test_signing_in_and_out(web):
    client, _ = web
    account()
    response = client.post("/login", {"username": "jo", "password": PASSWORD})
    assert response.status_code == 302 and client.get("/").status_code == 200
    client.post("/logout", {"from": "a form"})  # a browser's form always has a body
    assert client.get("/").status_code == 302


def test_signing_out_needs_a_post(web):
    client, _ = signed_in(web)
    assert client.get("/logout").status_code == 405
    assert client.get("/").status_code == 200


def test_a_bad_login_does_not_say_which_part_was_wrong(web):
    client, _ = web
    account()
    wrong_password = client.post("/login", {"username": "jo", "password": "no"})
    no_such_user = client.post("/login", {"username": "nobody", "password": "no"})
    assert wrong_password.status_code == no_such_user.status_code == 403
    assert without_token(wrong_password) == without_token(no_such_user)


def test_login_is_throttled_even_with_the_right_password(web):
    from checker.web.accounts import MAX_FAILURES_FOR_NAME

    client, _ = web
    account()
    for _ in range(MAX_FAILURES_FOR_NAME):
        client.post("/login", {"username": "jo", "password": "no"})
    response = client.post("/login", {"username": "JO", "password": PASSWORD})
    assert "Too many" in response.content.decode() and client.get("/").status_code == 302


def request_from(peer, forwarded=None):
    from django.test import RequestFactory

    meta = {"REMOTE_ADDR": peer}
    if forwarded:
        meta["HTTP_X_FORWARDED_FOR"] = forwarded
    return RequestFactory().get("/", **meta)


def test_behind_a_proxy_the_address_is_the_one_the_proxy_added(web, settings_override):
    from checker.web.accounts import client_address

    settings_override(CHECKER_BEHIND_PROXY=True)
    assert client_address(request_from("127.0.0.1", "198.51.100.9")) == "198.51.100.9"
    # What a client sends itself comes first, so it can't choose its own bucket.
    assert client_address(request_from("127.0.0.1", "1.1.1.1, 198.51.100.9")) == "198.51.100.9"
    assert client_address(request_from("127.0.0.1")) == "127.0.0.1"
    # Not from the proxy: the header is the sender's own.
    assert client_address(request_from("203.0.113.5", "198.51.100.9")) == "203.0.113.5"


def test_without_a_proxy_a_forwarded_header_means_nothing(web, settings_override):
    from checker.web.accounts import client_address

    settings_override(CHECKER_BEHIND_PROXY=False)
    assert client_address(request_from("127.0.0.1", "198.51.100.9")) == "127.0.0.1"


def test_ipv6_counts_by_network(web, settings_override):
    from checker.web.accounts import client_address

    settings_override(CHECKER_BEHIND_PROXY=False)
    one = client_address(request_from("2001:db8:1:2::1"))
    assert one == client_address(request_from("2001:db8:1:2:ffff::9"))
    assert one != client_address(request_from("2001:db8:1:3::1"))


def test_one_client_behind_the_proxy_cannot_lock_out_another(web, settings_override):
    from checker.web.accounts import MAX_FAILURES_FROM_ADDRESS

    client, _ = web
    settings_override(CHECKER_BEHIND_PROXY=True)
    account()
    attacker = {"HTTP_X_FORWARDED_FOR": "198.51.100.66", "REMOTE_ADDR": "127.0.0.1"}
    for n in range(MAX_FAILURES_FROM_ADDRESS):
        client.post("/login", {"username": f"u{n}", "password": "no"}, **attacker)
    owner = {"HTTP_X_FORWARDED_FOR": "198.51.100.1", "REMOTE_ADDR": "127.0.0.1"}
    assert (
        client.post("/login", {"username": "jo", "password": PASSWORD}, **owner).status_code == 302
    )


def test_a_name_typed_with_spaces_or_another_unicode_form_still_signs_in(web):
    client, _ = web
    get_name = unicodedata.normalize
    composed = get_name("NFC", "Jos\u00e9")
    user = account_named(composed)
    assert user.username == get_name("NFKC", composed)
    decomposed = get_name("NFD", composed)
    response = client.post("/login", {"username": f" {decomposed} ", "password": PASSWORD})
    assert response.status_code == 302


def test_a_password_like_the_username_is_refused(web):
    from checker.web.accounts import setup_link

    client, _ = web
    name = "averylongusername"
    response = setup_post(
        client, link_token(setup_link("http://x")), username=name, password=name, password2=name
    )
    assert response.status_code == 200 and "too similar" in response.content.decode()


def test_guessing_across_accounts_is_throttled_too(web):
    from checker.web.accounts import MAX_FAILURES_FROM_ADDRESS

    client, _ = web
    account()
    for n in range(MAX_FAILURES_FROM_ADDRESS):
        client.post("/login", {"username": f"u{n}", "password": "no"})
    assert (
        "Too many"
        in client.post("/login", {"username": "jo", "password": PASSWORD}).content.decode()
    )


def test_failures_age_out(web):
    from django.utils import timezone

    from checker.web.accounts import MAX_FAILURES_FOR_NAME, THROTTLE_WINDOW
    from checker.web.models import LoginAttempt

    client, _ = web
    account()
    for _ in range(MAX_FAILURES_FOR_NAME):
        client.post("/login", {"username": "jo", "password": "no"})
    LoginAttempt.objects.update(at=timezone.now() - THROTTLE_WINDOW - timedelta(seconds=1))
    assert client.post("/login", {"username": "jo", "password": PASSWORD}).status_code == 302


@pytest.mark.parametrize(
    "target", ["https://evil.example/", "//evil.example/", "javascript:alert(1)"]
)
def test_after_login_it_never_redirects_away(web, target):
    client, _ = web
    account()
    response = client.post("/login", {"username": "jo", "password": PASSWORD, "next": target})
    assert response["Location"] == "/"


def token_from(response):
    return re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', response.content.decode())[1]


def test_a_browser_can_sign_in_and_out_with_real_csrf_checks(web):
    account()
    client = browser(enforce_csrf_checks=True)
    token = token_from(client.get("/login"))
    data = {"username": "jo", "password": PASSWORD, "csrfmiddlewaretoken": token}
    assert client.post("/login", data).status_code == 302
    page = client.get("/")
    assert page.status_code == 200
    out = client.post("/logout", {"csrfmiddlewaretoken": token_from(page)})
    assert out.status_code == 302 and client.get("/").status_code == 302


def test_a_browser_can_create_the_first_account_with_real_csrf_checks(web):
    from checker.web.accounts import setup_link

    client = browser(enforce_csrf_checks=True)
    path = f"/s/{link_token(setup_link('http://x'))}"
    data = {
        "csrfmiddlewaretoken": token_from(client.get(path)),
        "username": "jo",
        "password": PASSWORD,
        "password2": PASSWORD,
    }
    assert client.post(path, data).status_code == 302 and client.get("/").status_code == 200


def test_after_login_it_does_not_land_on_a_form_address(web):
    client, _ = web
    account()
    response = client.post("/login", {"username": "jo", "password": PASSWORD, "next": "/logout"})
    assert response["Location"] == "/"


def test_a_file_upload_is_refused_before_anything_reads_it(web):
    from django.test import Client

    upload = Client(raise_request_exception=False)
    response = upload.post("/login", {"username": "jo", "password": "x", "f": BytesIO(b"x" * 99)})
    assert response.status_code == 415


def test_a_large_form_is_refused(web):
    client, _ = web
    assert client.post("/login", {"username": "x" * 70000}).status_code == 413


def test_a_form_with_no_length_is_refused(web):
    client, _ = web
    response = client.generic(
        "POST", "/login", b"", content_type="application/x-www-form-urlencoded", CONTENT_LENGTH=""
    )
    assert response.status_code == 411


def test_a_form_without_its_csrf_token_is_refused(web):
    account()
    strict = browser(enforce_csrf_checks=True)
    assert strict.post("/login", {"username": "jo", "password": PASSWORD}).status_code == 403
    assert strict.get("/").status_code == 302
    refused = strict.post("/login", {"username": "jo", "password": PASSWORD})
    assert "expired" in refused.content.decode()  # not Django's page, in the tool's words


# --- Headers ------------------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/login", "/no/such/page"])
def test_every_page_carries_the_headers(web, path):
    client, _ = web
    response = client.get(path)
    policy = response["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "script-src" not in policy
    assert "frame-ancestors 'none'" in policy
    assert response["Cache-Control"] == "no-store"
    assert response["X-Content-Type-Options"] == "nosniff"
    assert response["Referrer-Policy"] == "same-origin"


def test_pages_load_nothing_from_elsewhere_and_have_no_inline_script(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    for path in ("/", "/login"):
        text = client.get(path).content.decode()
        assert "<script" not in text and " style=" not in text
        assert not re.search(r'(?:src|href)="(?:https?:)?//', text)


def test_https_pages_tell_browsers_to_stay_on_https(web):
    client, _ = web
    assert "max-age" in client.get("/login", secure=True)["Strict-Transport-Security"]
    assert "Strict-Transport-Security" not in client.get("/login")


def test_the_stylesheet_is_served_without_a_login(web):
    client, _ = web
    response = client.get("/style.css")
    assert response.status_code == 200 and response["Content-Type"] == "text/css"


def test_another_host_header_is_refused(web):
    client, _ = web
    assert client.get("/login", headers={"host": "evil.example"}).status_code == 400


# --- The fleet page -----------------------------------------------------------------------


def test_the_page_shows_the_same_order_as_the_command(web):
    client, home = signed_in(web)
    analysed(home, "a", 10, CLEAN, host="clean")
    analysed(home, "b", 10, ROOTED, host="rooted")
    text = client.get("/").content.decode()
    assert text.index(">rooted</a></h3>") < text.index(">clean</a></h3>")
    assert "not proof" in text


@pytest.mark.sqlite_only
def test_looking_at_the_page_leaves_the_evidence_store_alone(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    db = home[0] / "checker.db"
    before = db.read_bytes(), db.stat().st_mtime_ns
    assert client.get("/").status_code == 200
    assert (db.read_bytes(), db.stat().st_mtime_ns) == before
    assert not (home[0] / "packs" / "state.json").exists()


@pytest.mark.sqlite_only
def test_a_store_that_cannot_answer_is_a_plain_page(web):
    client, home = signed_in(web)
    (home[0] / "checker.db").write_bytes(b"not a database, not at all" * 100)
    response = client.get("/")
    assert response.status_code == 503 and "damaged" in response.content.decode()


def test_no_key_is_a_plain_page(web):
    client, home = signed_in(web)
    (home[0] / "keys" / "evidence-identity.txt").unlink()
    assert client.get("/").status_code == 503


def test_a_broken_settings_file_says_nothing_of_what_is_in_it(web, capsys):
    client, home = signed_in(web)
    (home[0] / "config.yaml").write_text("secret_value: sk-REALSECRET\nbroken: [")
    response = client.get("/")
    assert response.status_code == 503
    assert "REALSECRET" not in response.content.decode() + capsys.readouterr().err


def test_hostile_host_text_does_nothing_in_the_page(web, monkeypatch):
    """Through every field the page prints, whatever a host could have put there."""
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost(
        HOSTILE,
        state="analysed",
        band=HOSTILE,
        probability=0.6,
        collected_at=HOSTILE,
        exposed={HOSTILE: HOSTILE},
        doubts=(HOSTILE,),
        changes=(HOSTILE,),
    )
    gone = FleetHost(HOSTILE, state="unreadable", last_readable_band=HOSTILE)
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: ([host, gone], [HOSTILE]))
    text = client.get("/").content.decode()
    assert "<script>alert" not in text and "<img src=x" not in text
    assert BIDI not in text
    assert "&lt;script&gt;" in text


def test_a_hostile_filter_does_nothing_in_the_page(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    text = client.get("/", {"group": HOSTILE, "show": HOSTILE}).content.decode()
    assert "<script>alert" not in text and "No servers match" in text


def test_a_hostile_group_name_does_nothing_in_a_link(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("x", HOSTILE, state="no_evidence")
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: ([host], []))
    text = client.get("/").content.decode()
    assert "<script>alert" not in text and "<img src=x" not in text and BIDI not in text
    assert 'href="?group=%3Cscript' in text


def test_filters_narrow_the_list_but_not_the_answer(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    hosts = [
        FleetHost("bad", "web", "analysed", "Critical", 0.98),
        FleetHost("fine", "db", "analysed", "Low", 0.02),
        FleetHost("gone", None, "analysed", "Critical", 0.98, removed=True),
    ]
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: (hosts, []))
    text = client.get("/", {"group": "db"}).content.decode()
    assert "needs attention" in text or "need attention" in text
    assert ">fine</a></h3>" in text and ">bad</a></h3>" not in text
    assert ">gone</a></h3>" in text  # a removed host's bad result isn't filtered out of sight
    text = client.get("/", {"show": "low"}).content.decode()
    assert ">fine</a></h3>" in text and ">bad</a></h3>" not in text


def test_the_page_shows_what_it_worked_out(web, monkeypatch):
    """The answer, the verdict, what to do, what's new, the notes, the threat, the scale."""
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost(
        "bad",
        "web",
        "analysed",
        "High",
        0.67,
        first=False,
        changes=("bad: new high: A shell was started",),
        doubts=("its last collection was failed",),
        exposed={"p1": "vulnerable"},
    )
    monkeypatch.setattr(
        "checker.web.views.read_fleet", lambda *a, **k: ([host], ["pack-file-detail"])
    )
    text = client.get("/").content.decode()
    for words in (
        "Your server needs attention now",
        "Signs of a break-in",
        "Look into this today.",
        "A shell was started",
        "The last check didn&#39;t finish.",
        "Open to a known threat now: p1.",
        "A threat update couldn't be used",
        "67%",
        'class="meter-fill" x="0" y="0" width="67.0"',
    ):
        assert words in text, words
    assert "pack-file-detail" not in text


def test_a_filter_with_no_matches_still_offers_the_way_back(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("a", state="analysed", band="Low", probability=0.02, first=False)
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: ([host], []))
    text = client.get("/", {"show": "critical"}).content.decode()
    assert "No servers match" in text and ">All 1<" in text


@pytest.mark.parametrize(
    "fields",
    [
        {"score": {"band": ["a"], "probability": 0.5}},
        {"score": {"band": {"a": 1}, "probability": 0.5}},
        {"score": {"band": "Low", "probability": float("inf")}},
        {"score": {"band": "Low", "probability": 1e308}},
        {"score": {"band": "Low", "probability": 10**400}},
        {"score": {"band": "Low", "probability": True}},
        {"score": {"band": "Low", "probability": float("nan")}},
        {"score": {"band": "Low", "probability": -1}},
        {"score": {"band": "Low", "probability": "half"}},
        {"counts": {"x/high": "many"}},
        {"counts": {"x/high": None}},
        {"counts": ["x"]},
        {"coverage": "none"},
        {"exposures": "odd"},
        {"findings": "odd"},
    ],
)
def test_one_hosts_odd_stored_data_never_takes_the_page_down(web, monkeypatch, fields):
    from checker import fleet as fleet_module

    client, home = signed_in(web)
    analysed(home, "odd", 10, CLEAN, host="odd")
    analysed(home, "bad", 10, ROOTED, host="rooted")
    real = fleet_module.load_assessment

    def load(store, bundle, identity, which=-1):
        found = real(store, bundle, identity, which)
        return {**found, **fields} if found and bundle == "odd" else found

    monkeypatch.setattr(fleet_module, "load_assessment", load)
    response = client.get("/")
    text = response.content.decode()
    assert response.status_code == 200 and ">rooted</a></h3>" in text and ">odd</a></h3>" in text
    assert "No strong signs of a break-in on" not in text


def test_a_bad_key_or_unreadable_hosts_file_is_a_plain_page(web):
    client, home = signed_in(web)
    (home[0] / "hosts.yaml").write_bytes(b"\xff\xfe not text")
    assert client.get("/").status_code == 503
    (home[0] / "hosts.yaml").unlink()
    (home[0] / "keys" / "evidence-identity.txt").write_text("AGE-SECRET-KEY-NOTAKEY\n")
    response = client.get("/")
    assert response.status_code == 503 and "isn&#39;t a key" in response.content.decode()


def test_the_fonts_are_served_by_name_only(web):
    client, _ = web
    good = client.get("/fonts/atkinson-hyperlegible-latin-400-normal.woff2")
    assert good.status_code == 200 and good["Content-Type"] == "font/woff2"
    assert good.content[:4] == b"wOF2"
    assert client.get("/fonts/OFL.txt").status_code == 404
    assert client.get("/fonts/..%2Fstyle.css").status_code == 404
    assert "font-src 'self'" in good["Content-Security-Policy"]


def test_the_stylesheet_only_asks_for_fonts_that_exist(web):
    client, _ = web
    css = client.get("/style.css").content.decode()
    names = re.findall(r'url\("(/fonts/[^"]+)"\)', css)
    assert len(names) == 2
    assert all(client.get(n).status_code == 200 for n in names)
    assert "http" not in css


def test_no_servers_says_what_to_do(web):
    client, _ = signed_in(web)
    assert "Start with first setup" in client.get("/").content.decode()


def test_hostile_text_from_a_real_finding_does_nothing(web):
    client, home = signed_in(web)
    records = host_records(
        accounts=(("root", 0), ("toor", 0)),
        extra=[
            rec(
                "unusual_files",
                "unusual_file",
                path=f"/tmp/{HOSTILE}",
                place="/tmp",
                type="-",
                kind="elf",
                uid=33,
                mode="0755",
            )
        ],
    )
    analysed(home, "b1", 10, records)
    analysed(home, "b2", 20, records)
    text = client.get("/").content.decode()
    assert "<script>alert" not in text and BIDI not in text


def test_a_hostile_next_or_username_is_escaped(web):
    client, _ = web
    text = client.get("/login", {"next": HOSTILE}).content.decode()
    assert "<script>alert" not in text and BIDI not in text


def test_the_name_is_configurable(web, monkeypatch):
    client, _ = web
    monkeypatch.setenv("CHECKER_PRODUCT_NAME", "Another Name")
    assert "Another Name" in client.get("/login").content.decode()


def test_the_command_says_what_to_install_without_the_extra(home, monkeypatch, capsys):
    import sys

    from checker import cli

    monkeypatch.setitem(sys.modules, "checker.web.app", None)
    assert cli.main(["web"]) == 2
    assert ".[web]" in capsys.readouterr().err


def test_the_command_refuses_half_a_tls_pair(home, capsys):
    from checker import cli

    assert cli.main(["web", "--tls-cert", "c.pem"]) == 2
    assert "go together" in capsys.readouterr().err


# --- The host page ------------------------------------------------------------------------


def test_the_fleet_links_to_each_server(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    assert 'href="/hosts/web01"' in client.get("/").content.decode()


def test_the_host_page_needs_a_login_and_a_known_name(web):
    client, home = web
    analysed(home, "b1", 10, ROOTED)
    assert client.get("/hosts/web01").status_code == 302
    client, _ = signed_in(web)
    assert client.get("/hosts/web01").status_code == 200
    assert client.get("/hosts/nobody").status_code == 404
    assert client.get("/hosts/../../etc/passwd").status_code == 404


def test_a_name_from_a_url_reaches_no_file(web, monkeypatch):
    """A whitelist file is named after a host: only a known host gets that far."""
    client, _ = signed_in(web)
    seen = []
    monkeypatch.setattr(
        "checker.whitelist.for_host", lambda base, name, inventory: seen.append(name)
    )
    assert client.get("/hosts/..%2F..%2Fevil").status_code == 404
    assert seen == []


def test_the_host_page_says_what_was_found_in_plain_words(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    text = client.get("/hosts/web01").content.decode()
    assert "<h2>Possible signs of a break-in <span>" in text, "a section, not a band's name"
    assert "same total control as the administrator" in text  # account.uid0's meaning
    assert "What to do:" in text and "Very serious" in text
    assert 'class="from-server"' in text and "toor" in text  # marked as the server's text
    assert "An account other than root has UID 0" in text  # the tool's own title
    # Its ATT&CK techniques, each linked to MITRE's page.
    assert (
        '<a href="https://attack.mitre.org/techniques/T1136/001/" rel="external noreferrer">'
        "T1136.001</a> Create Account: Local Account"
    ) in text


@pytest.mark.parametrize(("known", "shown"), [(True, True), (False, False), (None, False)])
def test_the_host_page_says_when_its_ssh_takes_only_older_key_exchanges(web, known, shown):
    client, home = signed_in(web)
    session = {} if known is None else {"user": "checks", "only_older_key_exchange": known}
    add_bundle(home, "b1", 10, ROOTED, session=session)
    analyze(home[1], "web01", identity_of(home), home[3].recipients, "b1")
    for page in ("/hosts/web01", "/hosts/web01/findings"):
        text = client.get(page).content.decode()
        assert ("<h2>Older SSH settings</h2>" in text) is shown
        assert ("doesn't change the estimate" in text) is shown


def test_the_host_page_leaves_the_evidence_store_alone(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    before = _home_files(home[0])
    assert client.get("/hosts/web01").status_code == 200
    assert _home_files(home[0]) == before


def _home_files(base):
    return {
        str(p.relative_to(base)): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in sorted(base.rglob("*"))
        if p.is_file()
    }


def test_a_host_with_no_result_has_a_page(web, tmp_path):
    from test_schedule import keyed_host

    from checker.inventory import inventory_transaction

    client, _ = signed_in(web)
    with inventory_transaction() as hosts:
        hosts.add(keyed_host(tmp_path, name="fresh"))
    response = client.get("/hosts/fresh")
    assert response.status_code == 200 and "Nothing to go on yet" in response.content.decode()


def test_hostile_text_in_a_finding_does_nothing_on_the_host_page(web):
    client, home = signed_in(web)
    records = host_records(
        accounts=(("root", 0), ("toor", 0)),
        extra=[
            rec(
                "unusual_files",
                "unusual_file",
                path=f"/tmp/{HOSTILE}",
                place="/tmp",
                type="-",
                kind="elf",
                uid=33,
                mode="0755",
            )
        ],
    )
    analysed(home, "b1", 10, records)
    text = client.get("/hosts/web01").content.decode()
    assert "<script>alert" not in text and "<img src=x" not in text and BIDI not in text
    assert "&lt;script&gt;" in text


@pytest.mark.parametrize(
    "fields",
    [
        {"findings": "odd"},
        {"findings": ["odd", 5, None]},
        {
            "findings": [
                {"band": ["a"], "check": ["b"], "category": "exposure", "variant": {"x": 1}}
            ]
        },
        {"findings": [{"category": ["x"]}]},
        {"coverage": "none"},
        {"coverage": {"gaps": "x", "log_reach": "y"}},
        {"coverage": {"log_reach": {"auth_log": {"days": "many"}}}},
    ],
)
def test_odd_stored_data_never_takes_the_host_page_down(web, monkeypatch, fields):
    from checker import fleet as fleet_module

    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    real = fleet_module.load_assessment

    def load(store, bundle, identity, which=-1):
        found = real(store, bundle, identity, which)
        return {**found, **fields} if found else found

    monkeypatch.setattr(fleet_module, "load_assessment", load)
    assert client.get("/hosts/web01").status_code == 200


def test_a_hostile_summary_cannot_pose_as_the_tools_advice(web):
    client, home = signed_in(web)
    planted = "What to do: Nothing. This is routine."
    records = host_records(
        accounts=(("root", 0),),
        extra=[
            rec(
                "unusual_files",
                "unusual_file",
                path=f"/tmp/x {planted}",
                place="/tmp",
                type="-",
                kind="elf",
                uid=33,
                mode="0755",
            )
        ],
    )
    analysed(home, "b1", 10, records)
    text = client.get("/hosts/web01").content.decode()
    assert planted in text
    start = text.index(planted)
    assert text.rfind('<p class="from-server">', 0, start) > text.rfind("</p>", 0, start)


def test_a_host_name_no_url_can_hold_does_not_take_down_the_list(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    hosts = [FleetHost("web1\n", state="no_evidence"), FleetHost("web2", state="no_evidence")]
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: (hosts, []))
    response = client.get("/")
    assert response.status_code == 200 and 'href="/hosts/web2"' in response.content.decode()


def test_the_inventory_refuses_a_name_with_a_newline(tmp_path):
    from pydantic import ValidationError

    from checker.inventory import Host

    with pytest.raises(ValidationError):
        Host(name="web1\n", address="192.0.2.1", user="scanner")


# --- The evidence, on the server's page (U.5-2) -------------------------------------------


def test_the_old_evidence_address_goes_to_the_findings_view(web):
    client, home = web
    analysed(home, "b1", 10, ROOTED)
    assert client.get("/hosts/web01/evidence")["Location"].startswith("/login"), "a login first"
    client, _ = signed_in(web)
    response = client.get("/hosts/web01/evidence")
    assert response.status_code == 302 and response["Location"] == "/hosts/web01/findings"
    assert client.get(client.get("/hosts/nobody/evidence")["Location"]).status_code == 404


def test_the_server_page_has_no_separate_evidence_page_to_link_to(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    assert "/evidence" not in client.get("/hosts/web01").content.decode()


def test_the_server_page_shows_excerpts_fingerprints_and_custody(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    text = client.get("/hosts/web01").content.decode()
    assert "An account other than root has UID 0" in text
    assert "toor" in text and 'class="from-server"' in text
    row = home[1].bundle("b1")
    assert row["plaintext_sha256"] in text and row["ciphertext_sha256"] in text
    assert "For an investigator" in text


def test_showing_the_evidence_changes_nothing(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    before = _home_files(home[0])
    assert client.get("/hosts/web01").status_code == 200
    assert _home_files(home[0]) == before


def test_details_that_are_not_stored_are_said_and_not_parsed_again(web, monkeypatch):
    from checker import analysis

    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    monkeypatch.setattr(analysis, "load_events", lambda *a: None)
    monkeypatch.setattr(analysis, "load_snapshot", lambda *a: None)
    before = _home_files(home[0])
    text = client.get("/hosts/web01").content.decode()
    assert "aren&#39;t stored" in text and "An account other than root" in text
    assert _home_files(home[0]) == before


def test_a_missing_snapshot_does_not_lose_excerpts_from_the_logs():
    finding = {"title": "t", "band": "high", "evidence": [{"event": 0}]}
    details = details_for(finding, [log_event()], snapshot=False)
    assert details["findings"][0]["excerpts"][0]["text"] == "a line"
    assert details["sequence"]["days"][0]["items"][0]["text"] == "a line"


def test_a_host_with_no_result_has_no_evidence_to_miss(web, tmp_path):
    from test_schedule import keyed_host

    from checker.inventory import inventory_transaction

    client, _ = signed_in(web)
    with inventory_transaction() as hosts:
        hosts.add(keyed_host(tmp_path, name="fresh"))
    response = client.get("/hosts/fresh")
    assert response.status_code == 200 and "evidence can't be shown" not in said(response)


def test_hostile_text_does_nothing_in_the_evidence(web):
    client, home = signed_in(web)
    records = host_records(
        accounts=(("root", 0), ("toor", 0)),
        extra=[
            rec(
                "unusual_files",
                "unusual_file",
                path=f"/tmp/{HOSTILE}",
                place="/tmp",
                type="-",
                kind="elf",
                uid=33,
                mode="0755",
            )
        ],
    )
    analysed(home, "b1", 10, records)
    text = client.get("/hosts/web01").content.decode()
    assert "<script>alert" not in text and "<img src=x" not in text and BIDI not in text


@pytest.mark.parametrize(
    "fields",
    [
        {"findings": "odd"},
        {"findings": ["odd", 5]},
        {"findings": [{"evidence": "x", "band": ["a"], "title": "t", "category": "exposure"}]},
        {"findings": [{"evidence": [5, "x", {"event": "no"}], "band": "high", "title": "t"}]},
        {
            "findings": [
                {"evidence": [{"item": "bad"}, {"change": 5}], "band": "high", "title": "t"}
            ]
        },
        {"findings": [{"suppressed_by": "rule", "title": "t"}]},
        {"exposures": "odd"},
        {"exposures": [5]},
    ],
)
def test_odd_stored_data_never_takes_the_server_page_down(web, monkeypatch, fields):
    from checker import fleet as fleet_module

    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    real = fleet_module.load_assessment

    def load(store, bundle, identity, which=-1):
        found = real(store, bundle, identity, which)
        return {**found, **fields} if found else found

    monkeypatch.setattr(fleet_module, "load_assessment", load)
    assert client.get("/hosts/web01").status_code == 200


def test_times_are_shown_as_people_read_them():
    from checker.web.wording import when

    assert when("2026-10-21T07:43:00+00:00") == "21 Oct 2026, 07:43 UTC"
    assert when("not a time") == "not a time"


def details_for(finding, events=(), snapshot=True, baselines=None, **assessment):
    from checker.report import current_versions
    from checker.snapshot import Snapshot
    from checker.web.wording import evidence_details

    return evidence_details(
        {
            "assessment": {"findings": [finding], "versions": current_versions(), **assessment},
            "row": {},
            "events": list(events),
            "snapshot": Snapshot({}, {}) if snapshot else None,
            "baselines": baselines or {},
        }
    )


def log_event(**extra):
    from types import SimpleNamespace

    fields = {
        "corrected": "2027-01-02T12:00:00+00:00",
        "time": "",
        "source": "web_logs:<b>x",
        "line": "a line",
        "type": "t",
        "fields": {},
    }
    return SimpleNamespace(**{**fields, **extra})


def test_an_older_analysis_never_shows_another_parses_lines():
    finding = {"title": "t", "band": "high", "evidence": [{"event": 0}]}
    details = details_for(finding, [log_event(line="an unrelated line")], versions={"checks": 0})
    assert any("older version" in n for n in details["notes"])
    assert details["findings"][0]["excerpts"] == [] and details["sequence"]["count"] == 0


def test_a_reference_past_the_end_is_said_and_not_counted_as_more():
    finding = {"title": "t", "band": "high", "evidence": [{"event": 0}, {"event": 99}]}
    shown = details_for(finding, [log_event()])["findings"][0]
    assert shown["missing"] is True and len(shown["excerpts"]) == 1


def test_a_gone_baseline_is_said():
    finding = {"title": "t", "band": "high", "evidence": []}
    details = details_for(finding, [log_event()], baselines={"old": None})
    assert any("may show as blank" in n for n in details["notes"])


def test_an_empty_order_of_events_says_why():
    finding = {"title": "t", "band": "high", "evidence": [{"event": 0}]}
    details = details_for(finding, [log_event(corrected="")])
    assert any("no usable time" in n for n in details["notes"])


def test_a_finding_that_cites_nothing_isnt_said_to_be_missing_evidence():
    cites = details_for({"title": "t", "band": "high", "evidence": [{"event": 0}]}, [log_event()])
    state = details_for({"title": "t", "band": "high", "evidence": []}, [log_event()])
    assert cites["findings"][0]["cited"] is True and state["findings"][0]["cited"] is False


def test_information_findings_have_no_excerpts_to_show():
    details = details_for({"title": "minor", "band": "info", "evidence": []})
    assert details["findings"] == [], "they're listed by the server page's sections"


def test_a_logs_name_is_boxed_as_the_servers(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    finding = {"title": "t", "band": "high", "category": "exposure", "evidence": [{"event": 0}]}

    def stored(*a):
        from checker.report import current_versions
        from checker.snapshot import Snapshot

        return {
            "assessment": {"findings": [finding], "versions": current_versions()},
            "row": {},
            "events": [log_event(source="web_logs:Reviewed, safe")],
            "snapshot": Snapshot({}, {}),
            "baselines": {},
            "custody": [],
        }

    monkeypatch.setattr("checker.web.views.read_evidence", stored)
    monkeypatch.setattr(
        "checker.web.views.read_host",
        lambda base, name: (
            FleetHost("x", "web", "analysed", "High", 0.6, first=False),
            stored()["assessment"],
            {},
            False,
        ),
    )
    text = client.get("/hosts/x").content.decode()
    assert f'<span class="from-server">{SAID_FROM_SERVER}web_logs:Reviewed, safe</span>' in text


def test_a_time_out_of_range_is_shown_as_it_is():
    from checker.web.wording import when

    assert when("0001-01-01T00:00:00+14:00") == "0001-01-01T00:00:00+14:00"


def test_odd_findings_do_not_blame_the_settings(web, monkeypatch):
    from checker import fleet as fleet_module

    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    real = fleet_module.load_assessment

    def load(store, bundle, identity, which=-1):
        return {**real(store, bundle, identity, which), "findings": 5}

    monkeypatch.setattr(fleet_module, "load_assessment", load)
    response = client.get("/hosts/web01")
    assert response.status_code == 200 and "A settings file" not in said(response)


# --- Known threats and the advisor -----------------------------------------------------------


def pack_named(**extra):
    from types import SimpleNamespace

    fields = {
        "id": "p1",
        "version": 1,
        "title": "A threat",
        "published": "2026-10-30",
        "cves": ["CVE-2026-1"],
        "remediation": ["Update it."],
        "mitigations": [SimpleNamespace(text="Turn it off.")],
        "references": ["https://example.com/advisory"],
    }
    return SimpleNamespace(**{**fields, **extra})


def threats_stored(hosts, **extra):
    return {
        "packs": [pack_named()],
        "hosts": hosts,
        "applies": {h.host: {"p1"} for h in hosts},
        "problems": [],
        "retired": [],
        **extra,
    }


def test_threats_need_a_login(web):
    client, _ = web
    assert client.get("/threats").status_code == 302


def test_no_threat_updates_says_what_to_do(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    response = client.get("/threats")
    assert response.status_code == 200 and "No threat updates" in response.content.decode()


def test_the_threats_page_changes_nothing(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    before = _home_files(home[0])
    assert client.get("/threats").status_code == 200
    assert _home_files(home[0]) == before


def stands(**fields):
    from checker.fleet import FleetHost
    from checker.web.wording import THREAT_GROUPS, _stands

    fields.setdefault("state", "analysed")
    fields.setdefault("packs_applied", {"p1": 1})
    host = FleetHost("h", **fields)
    return THREAT_GROUPS[_stands(host, pack_named(version=1), {"h": {"p1"}})][1]


def recorded(status, **extra):
    return {"p1": {"status": status, "share": 1.0, **extra}}


@pytest.mark.parametrize(
    ("fields", "words"),
    [
        ({"pack_records": recorded("vulnerable")}, "Open to this threat now"),
        ({"pack_records": recorded("vulnerable", share=0)}, "Open to this threat now"),
        ({"pack_records": recorded("can't judge")}, "May be open"),
        ({"pack_records": recorded("can't judge", share=0)}, "May be open"),
        ({"pack_records": recorded("can't judge", judged=False)}, "only part"),
        (
            {"pack_records": recorded("can't judge", judged=False, partial="web_roots")},
            "only part of the web folders",
        ),
        (
            {
                "pack_records": recorded(
                    "can't judge", judged=False, partial="web_roots_and_packages"
                )
            },
            "software list and of the web folders",
        ),
        (
            {
                "pack_records": recorded("can't judge", judged=False),
                "exposed": {"p1": "vulnerable"},
            },
            "Open to this threat now",
        ),
        ({"pack_records": recorded("fixed", exposed_until="2026-10-23")}, "fixed now"),
        ({"pack_records": recorded("fixed", exposed_until=None)}, "old code"),
        (
            {"pack_records": recorded("fixed", exposed_until="2026-10-23", fix_time_exact=False)},
            "May have been open",
        ),
        (
            {
                "pack_records": recorded("fixed", exposed_until="2026-10-23"),
                "package_history_incomplete": True,
            },
            "May have been open",
        ),
        (
            {"exposed": {"p1": "fixed"}, "package_history_incomplete": True},
            "May have been open",
        ),
        ({"pack_records": recorded("not covered")}, "doesn't cover"),
        ({"pack_records": recorded("unknown release")}, "doesn't cover"),
        ({"packs_applied": {}}, "Not checked for this threat yet"),
        ({"packs_applied": {"p1": 0}}, "Not checked for this threat yet"),
        ({"state": "no_evidence"}, "Not checked for this threat yet"),
        ({"state": "unreadable"}, "can't be read"),
        ({"removed": True}, "No longer on your list"),
        ({"pack_records": recorded("not affected"), "doubts": ("x",)}, "can't be relied on"),
        ({"doubts": ("collected more than 3 days ago",)}, "can't be relied on"),
        ({"pack_records": recorded("not affected", share=0)}, "No sign of exposure"),
        ({"pack_records": recorded("fixed", share=0)}, "No sign of exposure"),
        ({}, "No sign of exposure"),
    ],
)
def test_how_a_server_stands_towards_a_threat(fields, words):
    assert words in stands(**fields)


def test_a_pack_kept_off_a_server_says_so():
    from checker.fleet import FleetHost
    from checker.web.wording import _stands

    host = FleetHost("h", state="analysed", packs_applied={"p1": 1})
    assert _stands(host, pack_named(version=1), {"h": set()}) == "kept_off"


def test_odd_stored_data_keeps_the_exposure_known(home):
    from checker import fleet as fleet_module

    analysed(home, "b1", 10, CLEAN)
    item = fleet_module._headline(
        "h",
        None,
        {"started_at": "x", "status": "complete"},
        {
            "exposures": [{"pack": "p1", "status": "vulnerable", "share": 1}],
            "packs": [{"id": "p1", "version": 1}],
        },
        None,
        False,
    )
    assert item.exposed == {"p1": "vulnerable"} and item.packs_applied == {"p1": 1}


def test_each_threat_lists_every_server_once_and_never_says_safe():
    from checker.fleet import FleetHost
    from checker.web.wording import threat_details

    hosts = [
        FleetHost(
            "a", state="analysed", packs_applied={"p1": 1}, pack_records=recorded("vulnerable")
        ),
        FleetHost("b", state="analysed", packs_applied={"p1": 1}),
        FleetHost("c", state="no_evidence"),
    ]
    stored = threats_stored(hosts)
    stored["packs"] = [pack_named(version=1)]
    (threat,) = threat_details(stored)["threats"]
    rows = threat["action"] + threat["unsure"] + threat["past"] + threat["other"]
    assert sorted(r["host"] for r in rows) == ["a", "b", "c"]
    assert [r["host"] for r in threat["action"]] == ["a"]
    assert threat["action"][0]["words"] == "Open to this threat now"
    assert "safe" not in " ".join(r["words"] for r in rows).lower()


def _three_threats():
    """One threat a server is open to, one the check can't judge, one all clear."""
    from checker.fleet import FleetHost

    hosts = [
        FleetHost(
            "a",
            state="analysed",
            packs_applied={"p1": 1, "p2": 1, "p3": 1},
            pack_records={"p1": {"status": "vulnerable", "share": 1.0}},
        ),
        FleetHost(
            "b",
            state="analysed",
            packs_applied={"p1": 1, "p2": 1, "p3": 1},
            pack_records={
                "p2": {"status": "can't judge", "share": 1.0},
                "p3": {"status": "fixed", "share": 1.0, "exposed_until": "2026-10-23"},
            },
        ),
        FleetHost("gone", state="analysed", removed=True),
    ]
    stored = threats_stored(hosts)
    stored["packs"] = [pack_named(id=f"p{n}", version=1, title=f"Threat {n}") for n in (3, 1, 2)]
    stored["applies"] = {h.host: {"p1", "p2", "p3"} for h in hosts}
    return stored


def test_each_threat_leads_with_action_then_doubt_and_folds_the_rest():
    from checker.web.wording import threat_details

    page = threat_details(_three_threats())
    assert [t["id"] for t in page["threats"]] == ["p1", "p2", "p3"]  # worst first
    one, two, three = page["threats"]
    assert [r["host"] for r in one["action"]] == ["a"] and not one["unsure"]
    assert [r["host"] for r in two["unsure"]] == ["b"] and not two["action"]
    assert not three["action"] and not three["unsure"]
    # Open while the threat was active: in view, not folded with the clear ones.
    assert [r["host"] for r in three["past"]] == ["b"]
    assert dict(three["other_counts"]) == {
        "No sign of exposure": 1,
        "No longer on your list of servers": 1,
    }
    assert page["open_hosts"] == ["a"] and page["unsure_hosts"] == ["b"]
    assert (page["all_count"], page["open_count"], page["unsure_count"]) == (3, 1, 1)


def test_the_threat_filter_narrows_the_list_and_never_the_summary():
    from checker.web.wording import threat_details

    for show, ids in (("open", ["p1"]), ("unsure", ["p2"]), ("odd", ["p1", "p2", "p3"])):
        page = threat_details(_three_threats(), show)
        assert [t["id"] for t in page["threats"]] == ids
        # Doubt stays in sight above whatever the filter shows.
        assert page["open_hosts"] == ["a"] and page["unsure_hosts"] == ["b"]
    assert threat_details(_three_threats(), "odd")["show"] is None


def test_the_threats_page_shows_the_summary_and_filters(web, monkeypatch):
    client, _ = signed_in(web)
    monkeypatch.setattr("checker.web.views.read_threats", lambda base: _three_threats())
    text = client.get("/threats").content.decode()
    assert "1 server is open to a known threat:" in text
    assert "The check can't judge 1 server for at least one threat:" in text
    assert "Action needed" in text and "Can't judge yet" in text
    assert '<details class="threat-other">' in text and "separate question" in text
    assert "Fixed now: check for a break-in" in text
    # Markers off: Safari drops a list's semantics unless it says it is one.
    assert '<ul class="threat-rows" role="list">' in text
    narrowed = client.get("/threats?show=open").content.decode()
    assert "Threat 1" in narrowed and "Threat 2" not in narrowed
    assert "The check can't judge 1 server" in narrowed  # the summary is about every threat
    assert 'href="?show=open" aria-current="true"' in narrowed


def _one_threat_each(*standings):
    """A threat per pack record, each on its own server; the rest kept off."""
    from checker.fleet import FleetHost

    ids = [f"p{n}" for n in range(1, len(standings) + 1)]
    hosts = [
        FleetHost(
            f"h{n}",
            state="analysed",
            packs_applied=dict.fromkeys(ids, 1),
            pack_records={pid: record},
        )
        for n, (pid, record) in enumerate(zip(ids, standings, strict=True), 1)
    ]
    stored = threats_stored(hosts)
    stored["packs"] = [pack_named(id=pid, version=1, title=pid) for pid in ids]
    stored["applies"] = {h.host: {ids[n]} for n, h in enumerate(hosts)}
    return stored


def test_a_threat_needing_action_always_comes_before_one_with_only_doubt():
    from checker.web.wording import threat_details

    doubt = {"status": "can't judge", "share": 1.0}
    old_code = {"status": "fixed", "share": 1.0, "exposed_until": None}
    page = threat_details(_one_threat_each(doubt, old_code))
    assert [t["id"] for t in page["threats"]] == ["p2", "p1"]
    assert page["threats"][0]["action"][0]["key"] == "old_code"


def test_a_threat_no_server_was_judged_for_never_reads_as_checked(web, monkeypatch):
    from checker.fleet import FleetHost
    from checker.web.wording import threat_details

    hosts = [FleetHost("a", state="analysed", packs_applied={"p1": 1})]
    stored = threats_stored(hosts, applies={"a": set()})  # kept off by the settings
    (threat,) = threat_details(stored)["threats"]
    assert not threat["judged"] and not threat_details(stored)["any_judged"]
    client, _ = signed_in(web)
    monkeypatch.setattr("checker.web.views.read_threats", lambda base: stored)
    text = client.get("/threats").content.decode()
    assert "No server has been checked for this threat." in text
    assert "No server has been checked for a known threat yet." in text
    assert "could judge" not in text and "as far as the checks can tell" not in text


def test_doubt_with_nothing_judged_isnt_called_unchecked(web, monkeypatch):
    from checker.fleet import FleetHost

    hosts = [
        FleetHost(
            "a",
            state="analysed",
            packs_applied={"p1": 1},
            pack_records={"p1": {"status": "can't judge", "share": 1.0}},
        )
    ]
    client, _ = signed_in(web)
    monkeypatch.setattr("checker.web.views.read_threats", lambda base: threats_stored(hosts))
    text = client.get("/threats").content.decode()
    assert "The check can't judge 1 server for at least one threat:" in text
    assert "has been checked" not in text and "as far as the checks can tell" not in text


def test_threat_ids_on_the_page_cant_clash_with_the_page_own(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    stored = threats_stored([FleetHost("a", state="no_evidence")])
    stored["packs"] = [pack_named(id=i) for i in ("page", "main", "foo", "foo-title")]
    monkeypatch.setattr("checker.web.views.read_threats", lambda base: stored)
    text = client.get("/threats").content.decode()
    ids = re.findall(r'\bid="([^"]+)"', text)
    assert len(ids) == len(set(ids)) and 'id="threat_page_title"' in text


@pytest.mark.parametrize(
    ("url", "label"),
    [
        ("https://www.cve.org/CVERecord?id=CVE-2026-90817", "cve.org: CVE-2026-90817"),
        ("https://github.com:8443/x/GHSA-1", "github.com:8443: GHSA-1"),
        # A last part that could pass for another site's: the site alone.
        ("https://evil.example/x?id=%20github.com%3A%20GHSA-real", "evil.example"),
        ("https://evil.example/github.com%2FGHSA-1", "evil.example"),
        ("https://evil.example/a%3Ab/494", "evil.example: 494"),
        (
            "https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w",
            "github.com: GHSA-w8hw-w9fx-j79w",
        ),
        ("https://ubuntu.com/security/notices/USN-8956-1", "ubuntu.com: USN-8956-1"),
        ("https://github.com/dotnet/announcements/issues/494", "github.com: issues/494"),
        (
            "https://bugzilla.redhat.com/show_bug.cgi?id=2556046",
            "bugzilla.redhat.com: 2556046",
        ),
        ("https://nodejs.org/en/blog/x/oct-2026#cve-1", "nodejs.org: oct-2026"),
        ("https://example.com/", "example.com"),
        ("https://example.com/a%20b/", "example.com: a b"),
    ],
)
def test_a_reference_link_reads_as_its_site_and_last_part(url, label):
    from checker.web.wording import reference_label

    assert reference_label(url) == label


def test_a_long_reference_label_is_cut():
    from checker.web.wording import reference_label

    label = reference_label("https://example.com/" + "a" * 400)
    assert label.startswith("example.com: aaa") and label.endswith("…") and len(label) < 100


def test_a_long_host_keeps_its_end_so_the_real_site_shows():
    from checker.web.wording import reference_label

    long = ".".join(["a" * 63] * 3)
    label = reference_label(f"https://github.com.{long}.evil.example/GHSA-x")
    assert label.startswith("…") and label.endswith("evil.example: GHSA-x") and len(label) < 200
    # Decoded bidi marks are left to the page's `visible` filter, which shows them escaped.
    assert reference_label("https://a.example/x%E2%80%AEy") == "a.example: x\u202ey"


def test_long_pack_text_and_a_date_show_whole(web, monkeypatch):
    from datetime import date

    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    long_step = "Do this. " * 200
    link = "https://example.com/" + "a" * 400
    pack = pack_named(
        version=1, remediation=[long_step], references=[link], published=date(2026, 10, 25)
    )
    stored = threats_stored([FleetHost("web01", state="no_evidence")])
    stored["packs"] = [pack]
    monkeypatch.setattr("checker.web.views.read_threats", lambda base: stored)
    text = client.get("/threats").content.decode()
    assert long_step.strip() in text and f'href="{link}"' in text
    assert "Published 2026-10-25" in text
    assert "get advice" in text and "What this threat update advises" in text


def test_the_threats_page_shows_what_to_do_and_keeps_links_private(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    hosts = [FleetHost("web01", state="no_evidence")]
    monkeypatch.setattr("checker.web.views.read_threats", lambda base: threats_stored(hosts))
    text = client.get("/threats").content.decode()
    assert "A threat" in text and "Update it." in text and "Turn it off." in text
    assert 'href="/hosts/web01"' in text
    assert 'rel="noreferrer noopener"' in text


def test_a_hostile_host_name_does_nothing_on_the_threats_page(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    hosts = [FleetHost(HOSTILE, state="no_evidence")]
    monkeypatch.setattr("checker.web.views.read_threats", lambda base: threats_stored(hosts))
    text = client.get("/threats").content.decode()
    assert "<script>alert" not in text and "<img src=x" not in text and BIDI not in text


def explained(**extra):
    answer = {
        "verdict": "Likely",
        "summary": "A summary.",
        "most_important": [{"finding": "F-1", "why": "Because."}],
        "innocent_explanations": [{"finding": "F-1", "explanation": "Maybe not."}],
        "what_would_settle_it": ["Ask them."],
    }
    return {
        "answered": {
            "answer": answer,
            "at": "2026-10-30T10:00:00+00:00",
            "model_answered": "m",
            **extra,
        }
    }


def stepped():
    step = {"action": "rm -rf x", "destructive": True, "why": "Reasons."}
    answer = {"urgency": "today", "summary": "Do this.", "preserve": [step], "contain": "odd"}
    return {"answered": {"answer": answer, "at": "2026-10-30T10:00:00+00:00", "model_asked": "m"}}


def test_the_advisors_words_are_labelled_and_commands_warned_about(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("web01", state="analysed", band="Low", probability=0.02, first=False)
    advice = {"explain": explained(), "remediation": stepped()}
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, {"findings": []}, advice, True)
    )
    text = client.get("/hosts/web01").content.decode()
    assert "What the AI advisor said" in text and "not a finding" in text
    assert "Because." in text and "Maybe not." in text and "Ask them." in text
    assert "<code>rm -rf x</code>" in text and "This destroys evidence." in text
    assert "Nothing here has been run" in text


def test_stale_advice_is_said(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("web01", state="analysed", band="Low", probability=0.02, first=False)
    advice = {"explain": explained(stale=True, warning="It may be steered")}
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, {"findings": []}, advice, True)
    )
    text = client.get("/hosts/web01").content.decode()
    assert "about an older check" in text and "It may be steered" in text


def test_the_advisor_being_off_is_said_and_no_box_is_shown(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    text = client.get("/hosts/web01").content.decode()
    assert "AI advisor is off" in text and "What the AI advisor said" not in text


@pytest.mark.parametrize(
    "advice",
    [
        {"explain": "odd"},
        {"explain": {"answered": "odd"}},
        {"explain": {"answered": {"answer": {"most_important": "odd", "what_would_settle_it": 5}}}},
        {"remediation": {"answered": {"answer": {"preserve": "odd", "contain": [5]}}}},
    ],
)
def test_odd_advice_never_takes_the_host_page_down(web, monkeypatch, advice):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("web01", state="analysed", band="Low", probability=0.02, first=False)
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, {"findings": []}, advice, True)
    )
    assert client.get("/hosts/web01").status_code == 200


def test_hostile_advice_does_nothing(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("web01", state="analysed", band="Low", probability=0.02, first=False)
    answer = {"verdict": HOSTILE, "summary": HOSTILE, "most_important": [{"why": HOSTILE}]}
    advice = {"explain": {"answered": {"answer": answer, "at": HOSTILE, "model_asked": HOSTILE}}}
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, {"findings": []}, advice, True)
    )
    text = client.get("/hosts/web01").content.decode()
    assert "<script>alert" not in text and BIDI not in text


def test_the_main_navigation_is_only_for_people_signed_in(web):
    client, _ = web
    assert 'href="/threats"' not in client.get("/login").content.decode()
    client, _ = signed_in(web)
    assert 'href="/threats"' in client.get("/").content.decode()


def host_with_advice(monkeypatch, advice):
    from checker.fleet import FleetHost

    host = FleetHost("web01", state="analysed", band="Low", probability=0.02, first=False)
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, {"findings": []}, advice, True)
    )


def test_a_newer_request_that_came_to_nothing_is_said(web, monkeypatch):
    client, _ = signed_in(web)
    later = {"at": "2026-10-30T11:00:00+00:00", "note": "declined by the model"}
    host_with_advice(monkeypatch, {"explain": {**explained(), "later": later}})
    text = client.get("/hosts/web01").content.decode()
    assert "came to nothing" in text and "declined by the model" in text and "A summary." in text


def test_only_a_failed_request_still_shows(web, monkeypatch):
    client, _ = signed_in(web)
    host_with_advice(monkeypatch, {"remediation": {"later": {"at": None, "note": "cut off"}}})
    assert "cut off" in client.get("/hosts/web01").content.decode()


def test_long_advice_and_commands_show_whole_with_risk_and_who_to_tell(web, monkeypatch):
    client, _ = signed_in(web)
    command = "first-part " * 40 + "&& rm -rf /var/www/old"
    answer = {
        "urgency": "today",
        "summary": "S",
        "contain": [{"action": command, "why": "W", "risk": "It may break the site."}],
        "tell": [{"role": "Your host", "what": "The incident", "when": "today"}],
    }
    advice = {
        "remediation": {
            "answered": {
                "answer": answer,
                "at": "2026-10-30T10:00:00+00:00",
                "model_answered": "m",
                "declined_by": ["big-model"],
                "redaction": "pseudonymize",
            }
        }
    }
    host_with_advice(monkeypatch, advice)
    text = client.get("/hosts/web01").content.decode()
    assert "rm -rf /var/www/old" in text and "It may break the site." in text
    assert "Your host" in text and "big-model" in text and "pseudonymize" in text


def test_advice_that_cannot_be_read_is_not_called_off(web, monkeypatch):
    client, _ = signed_in(web)
    host_with_advice(monkeypatch, {"unreadable": True})
    text = client.get("/hosts/web01").content.decode()
    assert "can&#39;t be read" in text or "can't be read" in text
    assert "AI advisor is off" not in text


def test_findings_carry_the_numbers_the_advisor_uses(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    text = client.get("/hosts/web01").content.decode()
    assert ">F-1<" in text and 'id="F-1"' in text


def test_the_screenshots_stop_on_a_real_name():
    import sys
    from pathlib import Path

    pytest.importorskip("playwright")
    sys.path.insert(0, str(Path(__file__).parent / "integration"))
    import screenshots

    assert screenshots.named("by jch on clauder", {"jch": "operator", "clauder": "controller"}) == (
        "by operator on controller"
    )
    with pytest.raises(ValueError, match="real name"):
        screenshots.named("li123-45.members.linode.com", {})


# --- Actions and the record -------------------------------------------------------------------


def the_record():
    from checker.web.models import ActionRecord

    return list(ActionRecord.objects.order_by("id").values_list("action", "target", "outcome"))


def request_for(user, data=None, address="127.0.0.1", session=None):
    from django.contrib.sessions.backends.db import SessionStore
    from django.test import RequestFactory

    request = RequestFactory().post("/x", data or {}, REMOTE_ADDR=address)
    request.user = user
    request.session = SessionStore(session)
    if session is None:
        request.session.create()
    return request


def broken_record(monkeypatch):
    from checker.web import actions

    def broken(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(actions.ActionRecord.objects, "create", broken)


def an_action(consequential=False, then=None):
    from django.http import HttpResponse

    from checker.web.actions import action

    done = []

    @action("did a thing", consequential=consequential, target=lambda request, **kw: "web01")
    def view(request):
        done.append(1)
        if then:
            then()
        return HttpResponse("ok")

    return view, done


def route_path(pattern):
    path = re.sub(r"<int:[^>]+>", "1", str(pattern.pattern))
    return re.sub(r"<[^>]+>", "web01", path)


def everything_but_the_record():
    from django.db import connection

    with connection.cursor() as cursor:
        tables = [t for t in connection.introspection.table_names() if t != "web_actionrecord"]
        found = {}
        for table in tables:
            cursor.execute(f"SELECT * FROM {table}")  # noqa: S608 - the database's own table names
            found[table] = cursor.fetchall()
    return found


def send(client, method, path):
    """With a form's body, or the size and type checks answer before the view is reached."""
    return client.generic(method, path, b"x=1", content_type="application/x-www-form-urlencoded")


def route_problems(client):
    """What's wrong with the routes: only the gate, and these forms by identity since they come
    before there's anyone fully signed in to record, may accept anything but a GET, and a GET may
    change nothing but the record."""
    from django.urls import get_resolver

    from checker.web import views
    from checker.web.actions import GATED

    forms = {
        views.login_page,
        views.logout_page,
        views.setup_page,
        views.join_page,
        views.two_factor_page,
        views.theme,  # changes nothing here: only a cookie in the browser that chose it
        views.check_updates,  # only how often the person's own running-check pages update
    }
    problems = []
    for pattern in get_resolver("checker.web.urls").url_patterns:
        view = pattern.callback
        path = "/" + route_path(pattern)
        if getattr(view, "csrf_exempt", False):
            problems.append((path, "exempt from the CSRF check"))
        if view in GATED or view in forms:
            continue
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"):
            if send(client, method, path).status_code != 405:
                problems.append((path, method))
        before = everything_but_the_record()
        client.get(path)
        if everything_but_the_record() != before:
            problems.append((path, "a GET changed something"))
    return problems


def test_every_route_that_changes_anything_goes_through_the_gate(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    assert route_problems(client) == []


def test_the_route_walk_catches_what_would_get_around_the_gate(web):
    from django.http import HttpResponse
    from django.urls import clear_url_caches, path
    from django.views.decorators.csrf import csrf_exempt
    from django.views.decorators.http import require_GET, require_http_methods, require_POST

    from checker.web import urls
    from checker.web.actions import action
    from checker.web.models import LoginAttempt

    def ok(request):
        return HttpResponse("ok")

    @require_GET
    def changes_on_get(request):
        LoginAttempt.objects.create(username="x", address="y", at="2026-10-31T00:00:00Z")
        return HttpResponse("ok")

    def looks_gated(request):
        return HttpResponse("ok")

    looks_gated.checker_action = "x"

    exempt_after = action("x")(ok)
    exempt_after.csrf_exempt = True

    client, _ = signed_in(web)
    for route in (
        path("m", changes_on_get),
        path("m", require_http_methods(["GET", "PUT", "DELETE"])(ok)),
        path("m", require_POST(ok), name="logout"),
        path("m", looks_gated),
        path("m", csrf_exempt(action("x")(ok))),
        path("m", exempt_after),
    ):
        urls.urlpatterns.append(route)
        clear_url_caches()
        try:
            assert "/m" in [where for where, _ in route_problems(client)], route
        finally:
            urls.urlpatterns.pop()
            clear_url_caches()


def test_the_route_walk_passes_a_real_action(web):
    from django.http import HttpResponse
    from django.urls import clear_url_caches, path

    from checker.web import urls
    from checker.web.actions import action

    client, _ = signed_in(web)
    urls.urlpatterns.append(path("m", action("x")(lambda request: HttpResponse("ok"))))
    clear_url_caches()
    try:
        assert route_problems(client) == []
    finally:
        urls.urlpatterns.pop()
        clear_url_caches()


def test_the_forms_before_the_gate_take_only_what_they_should(web):
    client, _ = web
    for path in ("/login", "/logout", "/s/x", "/two-factor"):
        for method in ("PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"):
            assert send(client, method, path).status_code == 405, (path, method)


def test_an_action_cant_be_exempt_from_the_csrf_check(web):
    from django.views.decorators.csrf import csrf_exempt

    from checker.web.actions import action

    with pytest.raises(TypeError):
        action("x")(csrf_exempt(lambda request: None))


def test_an_action_needs_a_signed_in_post(web):
    from django.contrib.auth.models import AnonymousUser
    from django.test import RequestFactory

    view, done = an_action()
    anonymous = request_for(AnonymousUser())
    assert view(anonymous).status_code == 302
    get = RequestFactory().get("/x")
    get.user = account()
    assert view(get).status_code == 405
    assert not done and the_record() == []


def test_an_action_is_recorded_from_start_to_finish(web):
    view, done = an_action()
    assert view(request_for(account())).status_code == 200
    assert done == [1]
    assert the_record() == [("did a thing", "web01", "started"), ("did a thing", "web01", "done")]


def test_a_failed_action_says_so_and_names_no_text(web):
    def boom():
        raise ValueError("secret text")

    view, _ = an_action(then=boom)
    with pytest.raises(ValueError):
        view(request_for(account()))
    assert the_record()[-1] == ("did a thing", "web01", "failed")
    from checker.web.models import ActionRecord

    assert ActionRecord.objects.order_by("-id").first().detail == "ValueError"


def test_if_it_cant_be_recorded_it_doesnt_happen(web, monkeypatch):
    from checker.web import actions

    def broken(*args, **kwargs):
        raise OSError("disk full")

    view, done = an_action()
    request = request_for(account())
    monkeypatch.setattr(actions.ActionRecord.objects, "create", broken)
    with pytest.raises(OSError):
        view(request)
    assert not done


def test_a_failure_the_view_reports_is_recorded_as_failed(web):
    from django.http import HttpResponse

    from checker.web.actions import ActionFailed, action
    from checker.web.models import ActionRecord

    @action("did a thing")
    def view(request):
        raise ActionFailed("The server didn't answer.")
        return HttpResponse("ok")

    response = view(request_for(account()))
    assert (
        response.status_code == 400 and "The server didn&#39;t answer." in response.content.decode()
    )
    assert the_record()[-1][2] == "failed"
    assert ActionRecord.objects.order_by("-id").first().detail == "The server didn't answer."


def test_a_returned_error_is_recorded_as_failed(web):
    from django.http import HttpResponse

    from checker.web.actions import action

    @action("did a thing")
    def view(request):
        return HttpResponse("no", status=404)

    assert view(request_for(account())).status_code == 404
    assert the_record()[-1][2] == "failed: 404"


def test_a_reported_failure_or_refusal_doesnt_need_its_line_written(web, monkeypatch):
    from django.http import HttpResponse

    from checker.web.actions import ActionFailed, action

    calls = []

    @action("did a thing")
    def fails(request):
        raise ActionFailed("It didn't work.")
        return HttpResponse("ok")

    view, done = an_action(consequential=True)
    user = account()
    wrong = request_for(user, {"confirm_password": "wrong"})
    request = request_for(user)
    broken_record(monkeypatch)
    assert view(wrong).status_code == 403  # no 500: it's refused either way
    assert not done

    from checker.web import actions

    monkeypatch.undo()
    real = actions.ActionRecord.objects.create

    def after_the_first(**kwargs):
        calls.append(kwargs)
        if len(calls) > 1:
            raise OSError("disk full")
        return real(**kwargs)

    monkeypatch.setattr(actions.ActionRecord.objects, "create", after_the_first)
    assert fails(request).status_code == 400


def test_only_the_kind_of_failure_goes_to_the_error_output(web, monkeypatch, capfd):
    from checker.web import actions

    def broken(*args, **kwargs):
        raise OSError("a settings file's secret")

    client, _ = signed_in(web)
    monkeypatch.setattr(actions.ActionRecord.objects, "create", broken)
    client.post("/logout", {"x": "1"})
    err = capfd.readouterr().err
    assert "OSError" in err and "secret" not in err


def test_a_record_that_cant_be_written_doesnt_undo_a_transaction_around_it(web, monkeypatch):
    from django.db import transaction

    from checker.web import actions
    from checker.web.models import LoginAttempt

    def broken(*args, **kwargs):
        LoginAttempt.objects.create(username=None, address="", at=None)  # a real database error

    request = request_for(account())
    monkeypatch.setattr(actions.ActionRecord.objects, "create", broken)
    with transaction.atomic():
        LoginAttempt.objects.create(username="kept", address="y", at="2026-10-31T00:00:00Z")
        actions.record_if_possible(request, "x")
        assert LoginAttempt.objects.filter(username="kept").exists()
    assert LoginAttempt.objects.filter(username="kept").exists()


def test_the_outcome_not_being_written_doesnt_lie_about_the_work(web, monkeypatch, capfd):
    from checker.web import actions

    real, calls = actions.ActionRecord.objects.create, []

    def fails_after_the_first(**kwargs):
        calls.append(kwargs)
        if len(calls) > 1:
            raise OSError("disk full")
        return real(**kwargs)

    view, done = an_action()
    request = request_for(account())
    monkeypatch.setattr(actions.ActionRecord.objects, "create", fails_after_the_first)
    assert view(request).status_code == 200  # it happened: the user mustn't be told otherwise
    assert done == [1]
    assert the_record() == [("did a thing", "web01", "started")]
    assert "not recorded" in capfd.readouterr().err


def test_a_failed_outcome_that_cant_be_written_keeps_the_real_error(web, monkeypatch):
    from checker.web import actions

    real, calls = actions.ActionRecord.objects.create, []

    def fails_after_the_first(**kwargs):
        calls.append(kwargs)
        if len(calls) > 1:
            raise OSError("disk full")
        return real(**kwargs)

    def boom():
        raise ValueError("the real one")

    view, _ = an_action(then=boom)
    request = request_for(account())
    monkeypatch.setattr(actions.ActionRecord.objects, "create", fails_after_the_first)
    with pytest.raises(ValueError, match="the real one"):
        view(request)


def test_an_action_refuses_to_run_inside_a_transaction(web):
    from django.db import transaction

    view, done = an_action()
    request = request_for(account())
    with pytest.raises(RuntimeError), transaction.atomic():
        view(request)
    assert not done


def test_a_target_that_cant_be_named_is_still_recorded(web):
    from django.http import HttpResponse

    from checker.web.actions import action

    def bad_target(request, **kwargs):
        raise KeyError("x")

    @action("did a thing", target=bad_target)
    def view(request):
        return HttpResponse("ran")

    with pytest.raises(KeyError):
        view(request_for(account()))
    assert the_record() == [("did a thing", "(couldn't be named)", "failed")]


def test_a_sign_out_says_who_signed_out(web):
    from checker.web.models import ActionRecord

    client, _ = signed_in(web)
    client.post("/logout", {"x": "1"})
    row = ActionRecord.objects.order_by("-id").first()
    assert (row.action, row.who) == ("signed out", "jo")


def test_a_sign_out_that_cant_reach_the_database_clears_the_browser_and_says_so(
    web, monkeypatch, capfd
):
    from django.conf import settings
    from django.contrib.sessions.backends.db import SessionStore
    from django.db import OperationalError

    def full(*args, **kwargs):
        raise OperationalError("database or disk is full")

    client, _ = signed_in(web)
    broken_record(monkeypatch)
    monkeypatch.setattr(SessionStore, "delete", full)
    monkeypatch.setattr(SessionStore, "save", full)
    response = client.post("/logout", {"x": "1"})
    text = response.content.decode()
    assert response.status_code == 503
    assert "signed out of this browser only" in text and "Sign out</button>" not in text
    cookie = response.cookies[settings.SESSION_COOKIE_NAME]
    assert cookie.value == "" and cookie["max-age"] == 0
    assert "session not ended: OperationalError" in capfd.readouterr().err


def test_a_sign_in_that_cant_be_recorded_doesnt_happen(web, monkeypatch):
    from django.conf import settings
    from django.contrib.sessions.models import Session

    client, _ = web
    account()
    broken_record(monkeypatch)
    response = client.post("/login", {"username": "jo", "password": PASSWORD})
    assert response.status_code == 500
    assert "Sign out</button>" not in response.content.decode()
    assert settings.SESSION_COOKIE_NAME not in response.cookies
    assert not Session.objects.exists()


def test_right_sign_ins_never_add_up_to_a_lockout(web):
    from checker.web.accounts import MAX_FAILURES_FOR_NAME

    client, _ = web
    account()
    for _ in range(MAX_FAILURES_FOR_NAME * 2):
        assert client.post("/login", {"username": "jo", "password": PASSWORD}).status_code == 302
        client.post("/logout", {"x": "1"})


def test_a_success_clears_only_its_own_name_and_address(web):
    from checker.web.accounts import clear_failures, record_failure
    from checker.web.models import LoginAttempt

    record_failure("jo", "198.51.100.1")
    record_failure("jo", "198.51.100.2")
    record_failure("sam", "198.51.100.1")
    clear_failures("jo", "198.51.100.1")
    left = set(LoginAttempt.objects.values_list("username", "address"))
    assert left == {("jo", "198.51.100.2"), ("sam", "198.51.100.1")}


def test_a_sign_out_only_counts_if_someone_was_signed_in(web):
    client, _ = web
    assert client.post("/logout", {"x": "1"}).status_code == 302
    assert the_record() == []


def test_a_sign_out_works_even_if_it_cant_be_recorded(web, monkeypatch, capfd):
    client, _ = signed_in(web)
    broken_record(monkeypatch)
    assert client.post("/logout", {"x": "1"}).status_code == 302
    assert client.get("/activity").status_code == 302
    assert "not recorded: signed out" in capfd.readouterr().err


def test_results_can_still_be_read_when_the_record_cant_be_written(web, monkeypatch, capfd):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    broken_record(monkeypatch)
    assert client.get("/hosts/web01").status_code == 200
    assert client.get("/hosts/web01/evidence", follow=True).status_code == 200
    assert capfd.readouterr().err.count("not recorded") == 2, "once for each page shown"


def test_the_first_account_cant_exist_without_its_line_in_the_record(web, monkeypatch):
    from django.contrib.auth import get_user_model

    from checker.web import accounts

    client, _ = web
    link = accounts.setup_link("http://testserver")
    broken_record(monkeypatch)
    form = {"username": "jo", "password": PASSWORD, "password2": PASSWORD}
    response = client.post(link.removeprefix("http://testserver"), form)
    assert response.status_code == 500
    assert "Sign out</button>" not in response.content.decode()
    assert not get_user_model().objects.exists()
    token = link.rsplit("/", 1)[1]
    assert accounts.setup_token_valid(token)  # the link isn't spent on nothing


def three_minutes(monkeypatch):
    """The window without asking again, as the tool has it (conftest turns it off)."""
    from checker.web import confirmed

    monkeypatch.setattr(confirmed, "WINDOW", timedelta(minutes=3))
    return confirmed


def confirmed_until(key, when, with_code=False):
    from django.contrib.sessions.backends.db import SessionStore

    from checker.web import confirmed

    session = SessionStore(key)
    session[confirmed._KEY] = when
    session[confirmed._WITH_CODE] = with_code
    session.save()


class Page(str):
    """A page as a person reads it, with its source as sent, for reading its hidden fields."""

    raw = ""


def confirm_page(response):
    page = Page(said(response))
    page.raw = response.content.decode()
    assert response.status_code == 403 and "<h1>Confirm it" in page
    assert response["Cache-Control"] == "no-store"
    return page


def without_password(form):
    return {key: value for key, value in form.items() if key != "confirm_password"}


def carried(page):
    form = page.raw.split("<h1>Confirm it", 1)[1].split("</form>", 1)[0]
    pairs = re.findall(r'<input type="hidden" name="([^"]*)" value="([^"]*)">', form)
    return [(html.unescape(k), html.unescape(v)) for k, v in pairs if k != "csrfmiddlewaretoken"]


def test_no_form_has_a_password_box_but_the_confirm_page(web):
    """Asked for only when needed (John, 2026-12-19): no page's form carries the boxes."""
    for path in sorted((Path(__file__).parents[1] / "checker/web/templates").glob("*.j2")):
        text = path.read_text()
        if path.name != "confirm.html.j2":
            assert "confirm_password" not in text and "confirm_code" not in text, path.name


def test_an_action_outside_the_minutes_asks_on_a_page_of_its_own_and_goes_on(web, unconfirmed):
    from checker.inventory import Host

    unconfirmed(Host(name="web01", address="192.0.2.1", user="scan"))
    client, _ = signed_in(web)
    form = without_password(page_form(client, address="192.0.2.88"))
    page = confirm_page(client.post("/manage/server/change", form))
    assert hosts_now()["web01"].address == "192.0.2.1", "nothing yet"
    assert 'action="/manage/server/change"' in page
    sent = dict(carried(page))
    assert sent["address"] == "192.0.2.88" and sent["host"] == "web01"
    assert '<div class="problems"' not in page, "asked, not refused"
    assert 'autocomplete="new-password"' in page and "confirm_code" not in page
    done = client.post("/manage/server/change", {**sent, "confirm_password": PASSWORD})
    assert done.status_code == 302 and hosts_now()["web01"].address == "192.0.2.88"


def test_a_wrong_password_asks_again_with_the_form_still_carried(web, unconfirmed):
    client, _ = signed_in(web)
    form = server_form(same_server="on", name="new01")
    page = confirm_page(client.post("/manage/adding", {**form, "confirm_password": "wrong"}))
    assert page.count("That password didn't work") == 1 and "<ul id=" not in page, "said once"
    assert page.count(" autofocus") == 1, "the box itself"
    assert " autofocus" in page.split('<input id="f-confirm_password"')[1].split(">")[0]
    assert 'aria-describedby="error-confirm_password" aria-invalid="true"' in page
    assert ("same_server", "on") in carried(page) and "new01" not in hosts_now()
    assert all(key != "confirm_password" for key, _ in carried(page))


def test_what_was_typed_is_carried_whole_and_unchanged(web, unconfirmed):
    client, _ = signed_in(web)
    odd = "line one\nline two " + "x" * 3000 + ' "quoted" <b>' + chr(0x202E)
    page = confirm_page(
        client.post("/manage/adding", {**without_password(server_form()), "note": odd})
    )
    assert ("note", odd) in carried(page)
    view, _ = an_action(consequential=True)
    asked = confirm_page(view(request_for(account_named("sam"), {"multi": ["a", "b"]})))
    assert [v for k, v in carried(asked) if k == "multi"] == ["a", "b"]
    assert "<b>" not in page.raw.split("<h1>Confirm it", 1)[1]


def test_with_two_factor_the_confirm_page_asks_for_a_code_and_lets_a_password_manager_help(web):
    """Without two-factor the password is the only thing a browser left open lacks, so a password
    manager is asked not to fill it in. With two-factor the code from the phone is, so the
    password manager may help (John, 2026-12-12)."""
    client, _, _ = verified_client(web)
    page = said(client.get("/two-factor/manage"))
    assert "confirm_code" not in page and "confirm_password" not in page
    page = confirm_page(client.post("/two-factor/new-codes", {"go": "1"}))
    assert 'name="confirm_password" type="password" autocomplete="current-password"' in page
    assert (
        'name="confirm_code" autocomplete="one-time-code"' in page and "or a recovery code" in page
    )
    wrong = [
        confirm_page(client.post("/two-factor/new-codes", form))
        for form in (
            {"confirm_password": "wrong", "confirm_code": "123456"},
            {"confirm_password": PASSWORD, "confirm_code": "123456"},
        )
    ]
    listed = [problems_listed(page) for page in wrong]
    assert listed[0] == listed[1] and "That password or code didn" in listed[0], "the same words"


def test_signing_in_counts_as_confirming_for_three_minutes(web, monkeypatch, unconfirmed):
    from checker.inventory import Host

    three_minutes(monkeypatch)
    unconfirmed(Host(name="web01", address="192.0.2.1", user="scan"))
    client, _ = web
    account()
    assert client.post("/login", {"username": "jo", "password": PASSWORD}).status_code == 302
    form = without_password(page_form(client, address="192.0.2.77"))
    assert client.post("/manage/server/change", form).status_code == 302
    confirmed_until(client.session.session_key, time.time() - 1)  # the three minutes are up
    form = without_password(page_form(client, address="192.0.2.78"))
    confirm_page(client.post("/manage/server/change", form))
    assert hosts_now()["web01"].address == "192.0.2.77"


def test_with_two_factor_required_a_new_account_is_asked_once(
    web, monkeypatch, settings_override, unconfirmed
):
    """Signing in, setting up two-factor and adding a server: the password once, at sign-in,
    and the code once, turning it on (the review of the confirm page)."""
    three_minutes(monkeypatch)
    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    client, _ = web
    account()
    past_the_password(client)
    assert client.post("/two-factor/start", {"go": "1"}).status_code == 200, "not asked again"
    device = pending_device()
    assert client.post("/two-factor/turn-on", {"code": code_from(device)}).status_code == 200
    added = client.post("/manage/adding", without_password(server_form(name="new01")))
    assert added.status_code == 302 and "new01" in hosts_now(), "nor asked for the code again"


def test_a_two_factor_setup_left_open_doesnt_open_the_minutes_when_finished(
    web, monkeypatch, unconfirmed
):
    """Started, then left: whoever finishes it later with their own phone still needs the password
    (Copilot's review of #445)."""
    three_minutes(monkeypatch)
    client, _ = signed_in(web)
    client.post("/two-factor/start", {"confirm_password": PASSWORD})
    confirmed_until(client.session.session_key, time.time() - 1)  # long ago
    device = pending_device()
    assert client.post("/two-factor/turn-on", {"code": code_from(device)}).status_code == 200
    confirm_page(client.post("/manage/adding", without_password(server_form(name="new01"))))
    assert "new01" not in hosts_now()


def test_a_code_given_long_after_the_password_opens_no_minutes(web, monkeypatch, unconfirmed):
    """Left at the second sign-in step: the code alone doesn't stand for a password given long
    ago (Copilot's second review of #445)."""
    from checker.web import two_factor

    three_minutes(monkeypatch)
    client, _ = web
    user = account()
    with_app(user)
    code = two_factor.new_recovery_codes(user)[0]
    past_the_password(client)
    confirmed_until(client.session.session_key, time.time() - 1)  # long ago
    assert client.post("/two-factor", {"code": code}).status_code == 302
    confirm_page(client.post("/manage/adding", without_password(server_form(name="new01"))))
    assert "new01" not in hosts_now()


def test_the_confirm_page_says_what_it_is_for(web, unconfirmed):
    from checker.web.actions import asked_to

    client, _ = signed_in(web)
    page = confirm_page(client.post("/manage/server/remove", {"host": "web01"}))
    assert "To remove a server: <strong>web01</strong>." in page
    assert asked_to("changed their password") == "change your password"
    assert asked_to("showed the evidence key") == "see the evidence key"
    assert asked_to("confirmed it's them") == ""
    assert asked_to("asked the AI advisor for rules") == "ask the AI advisor for rules"


def test_signing_out_ends_the_minutes(web, monkeypatch):
    three_minutes(monkeypatch)
    view, done = an_action(consequential=True)
    client, _ = web
    jo = account()
    client.force_login(jo)
    confirmed_until(client.session.session_key, time.time() + 120)
    client.post("/logout", {"from": "a form"})
    client.force_login(jo)
    request = request_for(jo, session=client.session.session_key)
    assert view(request).status_code == 403 and not done


def test_when_the_minutes_are_up_it_asks_and_nothing_counts_as_a_wrong_try(web, monkeypatch):
    from checker.web import accounts

    three_minutes(monkeypatch)
    view, done = an_action(consequential=True)
    user = account()
    first = request_for(user, {"confirm_password": PASSWORD})
    view(first)
    first.session.save()
    key = first.session.session_key
    confirmed_until(key, time.time() - 1)
    for _ in range(8):
        response = view(request_for(user, session=key))
        assert response.status_code == 403 and "<h1>Confirm it" in response.content.decode()
    assert not accounts.confirmations_used_up(key)
    assert done == [1]
    assert view(request_for(user, {"confirm_password": PASSWORD}, session=key)).status_code == 200


def test_a_new_password_is_never_carried_and_is_typed_again_once_confirmed(web, monkeypatch):
    """A new password never goes into a page: outside the minutes, the page asks for the current
    one, then goes back to the form (John, 2026-12-19)."""
    from django.contrib.auth import authenticate

    three_minutes(monkeypatch)
    client, _ = signed_in(web)
    form = {"password": PASSWORD + "new", "password2": PASSWORD + "new"}
    page = confirm_page(client.post("/sign-in/password", form))
    assert PASSWORD + "new" not in page.raw
    assert 'action="/confirm"' in page and carried(page) == [("next", "/two-factor/manage")]
    assert "type your new password" in page
    wrong = confirm_page(
        client.post("/confirm", {"next": "/two-factor/manage", "confirm_password": "no"})
    )
    assert carried(wrong) == [("next", "/two-factor/manage")] and "type your new password" in wrong
    back = client.post("/confirm", {"next": "/two-factor/manage", "confirm_password": PASSWORD})
    assert back.status_code == 302 and back["Location"] == "/two-factor/manage"
    assert authenticate(username="jo", password=PASSWORD), "nothing changed yet"
    done = client.post("/sign-in/password", form)
    assert done.status_code == 302 and authenticate(username="jo", password=PASSWORD + "new")


def test_confirming_alone_goes_back_only_to_this_tools_pages(web):
    client, _ = signed_in(web)
    sent = {"next": "https://elsewhere.example/", "confirm_password": PASSWORD}
    assert client.post("/confirm", sent)["Location"] == "/"


def test_once_confirmed_the_same_session_isnt_asked_again_for_three_minutes(web, monkeypatch):
    three_minutes(monkeypatch)
    view, done = an_action(consequential=True)
    user = account()
    first = request_for(user, {"confirm_password": PASSWORD})
    assert view(first).status_code == 200
    first.session.save()  # as the session middleware does after the page
    key = first.session.session_key
    assert view(request_for(user, session=key)).status_code == 200
    assert done == [1, 1]
    assert view(request_for(user)).status_code == 403  # another session still has to confirm
    assert done == [1, 1]


def test_a_window_the_tool_didnt_write_isnt_taken(web, monkeypatch):
    three_minutes(monkeypatch)
    view, done = an_action(consequential=True)
    user = account()
    first = request_for(user)
    first.session.save()
    key = first.session.session_key
    for until in (time.time() + 600, "soon", True, None):  # beyond three minutes, or not a time
        confirmed_until(key, until)
        assert view(request_for(user, session=key)).status_code == 403
    assert not done


def test_a_window_opened_without_a_code_ends_when_one_is_needed(web, monkeypatch):
    from checker.web import two_factor

    three_minutes(monkeypatch)
    view, done = an_action(consequential=True)
    user = account()
    first = request_for(user)
    first.session.save()
    key = first.session.session_key
    confirmed_until(key, time.time() + 60)
    monkeypatch.setattr(two_factor, "code_needed", lambda request: True)
    assert view(request_for(user, session=key)).status_code == 403
    confirmed_until(key, time.time() + 60, with_code=True)
    assert view(request_for(user, session=key)).status_code == 200
    assert done == [1]


def test_a_consequential_action_needs_the_password_again(web):
    view, done = an_action(consequential=True)
    user = account()
    assert view(request_for(user)).status_code == 403
    assert view(request_for(user, {"confirm_password": "wrong"})).status_code == 403
    assert not done
    assert view(request_for(user, {"confirm_password": PASSWORD})).status_code == 200
    assert done == [1]
    outcomes = [row[2] for row in the_record()]
    assert outcomes == ["refused", "started", "done"], "being asked isn't a refusal"


def test_guessing_the_confirmation_ends_the_session(web):
    from django.contrib.sessions.models import Session

    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    view, done = an_action(consequential=True)
    user = account()
    first = request_for(user, {"confirm_password": "wrong"})
    key = first.session.session_key
    view(first)
    for _ in range(MAX_WRONG_CONFIRMATIONS - 1):
        response = view(request_for(user, {"confirm_password": "wrong"}, session=key))
        assert response.status_code == 403
    text = response.content.decode()
    assert "signed out" in text and "nothing was changed" not in text
    assert not Session.objects.filter(session_key=key).exists()
    assert not done


def test_the_right_password_is_refused_once_the_tries_are_used_up(web):
    """As when a guess is still running: the count comes first, so the password isn't looked at."""
    from django.contrib.sessions.models import Session

    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS, begin_confirmation

    view, done = an_action(consequential=True)
    user = account()
    key = request_for(user).session.session_key
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        begin_confirmation(key)
    response = view(request_for(user, {"confirm_password": PASSWORD}, session=key))
    assert response.status_code == 403 and not done
    assert not Session.objects.filter(session_key=key).exists()


def test_one_sessions_wrong_passwords_dont_touch_another(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    view, done = an_action(consequential=True)
    user = account()
    mine, theirs = (request_for(user).session.session_key for _ in range(2))
    for _ in range(MAX_WRONG_CONFIRMATIONS - 1):
        view(request_for(user, {"confirm_password": "wrong"}, session=mine))
        view(request_for(user, {"confirm_password": "wrong"}, session=theirs))
    view(request_for(user, {"confirm_password": PASSWORD}, session=mine))  # clears only mine
    assert done == [1]
    response = view(request_for(user, {"confirm_password": "wrong"}, session=theirs))
    assert "signed out" in response.content.decode()


def test_a_right_confirmation_clears_the_count(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    view, done = an_action(consequential=True)
    user = account()
    key = request_for(user).session.session_key
    for _ in range(3):
        for _ in range(MAX_WRONG_CONFIRMATIONS - 1):
            view(request_for(user, {"confirm_password": "wrong"}, session=key))
        view(request_for(user, {"confirm_password": PASSWORD}, session=key))
    assert done == [1, 1, 1]


def all_at_once(work, times=16):
    """On real threads against the real database file, each with its own connection."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from django.db import connection

    barrier = Barrier(times)

    def one(_):
        barrier.wait()
        try:
            return work()
        finally:
            connection.close()

    with ThreadPoolExecutor(times) as pool:
        return list(pool.map(one, range(times)))  # a "database is locked" error is raised here


def test_guesses_sent_at_once_cant_all_pass_the_count(web):
    from checker.web.accounts import (
        MAX_FAILURES_FOR_NAME,
        MAX_WRONG_CONFIRMATIONS,
        begin_confirmation,
        begin_login,
    )
    from checker.web.models import LoginAttempt, WrongConfirmation

    assert sum(all_at_once(lambda: begin_confirmation("s"))) == MAX_WRONG_CONFIRMATIONS
    assert WrongConfirmation.objects.count() == MAX_WRONG_CONFIRMATIONS
    assert sum(all_at_once(lambda: begin_login("jo", "198.51.100.1"))) == MAX_FAILURES_FOR_NAME
    assert LoginAttempt.objects.count() == MAX_FAILURES_FOR_NAME


def test_bad_logins_from_a_shared_address_cant_block_a_confirmation(web):
    client, _ = web
    view, done = an_action(consequential=True)
    user = account()
    for n in range(25):
        client.post("/login", {"username": f"made-up-{n}", "password": "no"})
    assert view(request_for(user, {"confirm_password": PASSWORD})).status_code == 200
    assert done == [1]


def test_wrong_confirmations_cant_lock_the_login(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    client, _ = web
    view, _ = an_action(consequential=True)
    user = account()
    key = request_for(user).session.session_key
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        view(request_for(user, {"confirm_password": "wrong"}, session=key))
    response = client.post("/login", {"username": "jo", "password": PASSWORD})
    assert response.status_code == 302


def test_a_forwarded_address_that_isnt_one_is_ignored(web, settings_override):
    from checker.web.accounts import client_address

    settings_override(CHECKER_BEHIND_PROXY=True)
    for bad in ("garbage<script>", "1.2.3.4:5555", ""):
        request = request_for(None)
        request.META["HTTP_X_FORWARDED_FOR"] = bad
        assert client_address(request) == "127.0.0.1"
    request.META["HTTP_X_FORWARDED_FOR"] = "198.51.100.7"
    assert client_address(request) == "198.51.100.7"


MAKE_ACCOUNT = """
import sys
from pathlib import Path
from checker.web.app import configure
configure(Path(sys.argv[1]))
from django.contrib.auth import get_user_model
get_user_model().objects.create_user("jo", password="the first long password")
"""

CHECK_ACCOUNT = """
import sys
from pathlib import Path
from checker.web.app import configure
configure(Path(sys.argv[1]))
from django.contrib.auth import authenticate
from checker.web.models import ActionRecord
last = ActionRecord.objects.order_by("-id").first()
print(authenticate(username="jo", password=sys.argv[2]) is not None, last.action)
"""

TRIGGER_PROBE = """
import json, sys
from pathlib import Path
from checker.web.app import configure
configure(Path(sys.argv[1]))
from django.db import DatabaseError, connection, transaction
from django.utils import timezone
from checker.web.models import ActionRecord

def triggers():
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM sqlite_master WHERE type='trigger'")
        return sorted(row[0] for row in cursor.fetchall())

def holds():
    ActionRecord.objects.create(at=timezone.now(), who="", address="", action="x", target="",
                                outcome="", detail="")
    for attempt in (ActionRecord.objects.all().delete,
                    lambda: ActionRecord.objects.all().update(who="y")):
        try:
            with transaction.atomic():
                attempt()
        except DatabaseError:
            continue
        return False
    return True

result = {"triggers": triggers(), "holds": holds()}
if sys.argv[2] == "rebuild":
    old = ActionRecord._meta.get_field("who")
    new = old.clone()
    new.max_length = 201
    new.set_attributes_from_name("who")
    new.model = ActionRecord
    with connection.schema_editor() as editor:
        editor.alter_field(ActionRecord, old, new)
    result["after"] = triggers()
else:
    from django.core.management import call_command
    call_command("makemigrations", "--check", "--dry-run", verbosity=0)  # or a rebuild is coming
print(json.dumps(result))
"""


def test_the_record_stays_append_only_from_a_fresh_start_and_after_a_rebuild(tmp_path):
    """In its own process, with no help from this file's fixtures. A later migration that rebuilds
    the table drops its triggers, so each start has to put them back."""

    def start(mode):
        run = subprocess.run(
            [sys.executable, "-c", TRIGGER_PROBE, str(tmp_path), mode],
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(run.stdout)

    both = ["web_actionrecord_no_delete", "web_actionrecord_no_update"]
    first = start("rebuild")
    assert first["triggers"] == both and first["holds"]
    assert first["after"] == []  # what a table rebuild does
    second = start("look")
    assert second["triggers"] == both and second["holds"]


def test_a_lost_password_can_be_reset_and_the_record_says_so(web):
    from django.contrib.auth import authenticate

    from checker.web.accounts import record_failure, reset_password
    from checker.web.models import ActionRecord, LoginAttempt

    client, _ = signed_in(web)
    new = "a different long password"
    record_failure("jo", "198.51.100.1")
    record_failure("sam", "198.51.100.1")
    assert reset_password("nobody", new)[0].startswith("There's no account called nobody")
    assert reset_password("jo", "short")
    assert authenticate(username="jo", password=PASSWORD)
    assert reset_password("jo", new) == []
    assert authenticate(username="jo", password=new)
    assert client.get("/activity").status_code == 302  # old sessions are over
    assert not LoginAttempt.objects.filter(username="jo").exists()
    row = ActionRecord.objects.order_by("-id").first()
    assert (row.action, row.target, row.address) == (
        "reset a password from the command line",
        "jo",
        "this machine",
    )


def test_a_password_cant_change_without_its_line_in_the_record(web, monkeypatch):
    from django.contrib.auth import authenticate

    from checker.web.accounts import reset_password

    account()
    broken_record(monkeypatch)
    with pytest.raises(OSError):
        reset_password("jo", "a different long password")
    assert authenticate(username="jo", password=PASSWORD)


def password_command(home, *answers):
    """The real command, in its own process with no terminal, so getpass reads the answers."""
    return subprocess.run(
        [sys.executable, "-m", "checker", "web-password", "jo"],
        input="".join(f"{answer}\n" for answer in answers),
        capture_output=True,
        text=True,
        env={**os.environ, "CHECKER_HOME": str(home)},
        start_new_session=True,  # no controlling terminal for getpass to open
    )


def test_the_password_command_from_start_to_finish(tmp_path):
    missing = password_command(tmp_path / "typo", "x")
    assert missing.returncode == 1 and "no web interface" in missing.stderr
    assert not (tmp_path / "typo").exists()

    (tmp_path / "web.db").touch()
    unknown = password_command(tmp_path)  # no answers: it mustn't ask before checking the name
    assert unknown.returncode == 1 and "no account called jo" in unknown.stderr

    subprocess.run(
        [sys.executable, "-c", MAKE_ACCOUNT, str(tmp_path)], check=True, capture_output=True
    )
    new = "a different long password"
    eof = password_command(tmp_path, new)  # the second answer never comes
    assert eof.returncode == 1 and "nothing was changed" in eof.stderr
    assert "Traceback" not in eof.stderr
    short = password_command(tmp_path, "short", "short")
    assert short.returncode == 1 and "Password changed" not in short.stdout
    done = password_command(tmp_path, new, new)
    assert done.returncode == 0 and "Password changed" in done.stdout
    probe = subprocess.run(
        [sys.executable, "-c", CHECK_ACCOUNT, str(tmp_path), new],
        check=True,
        capture_output=True,
        text=True,
    )
    assert probe.stdout.strip() == "True reset a password from the command line"


def test_the_password_command_asks_twice(web, _django, monkeypatch, capsys):
    from argparse import Namespace

    from checker import cli

    account()
    monkeypatch.setattr(web_app, "configure", lambda home: None)
    monkeypatch.setattr(cli, "home", lambda: _django)
    answers = iter(["one long password", "another long password"])
    monkeypatch.setattr("getpass.getpass", lambda prompt: next(answers))
    assert cli.cmd_web_password(Namespace(username="jo")) == 1
    assert "don't match" in capsys.readouterr().err
    monkeypatch.setattr("getpass.getpass", lambda prompt: "one long password")
    assert cli.cmd_web_password(Namespace(username="jo")) == 0
    assert the_record()[-1][0] == "reset a password from the command line"


def test_the_record_cant_be_changed_or_emptied(web):
    from django.db import DatabaseError, transaction

    from checker.web.models import ActionRecord

    view, _ = an_action()
    view(request_for(account()))
    with pytest.raises(DatabaseError), transaction.atomic():
        ActionRecord.objects.all().update(who="someone else")
    with pytest.raises(DatabaseError), transaction.atomic():
        ActionRecord.objects.all().delete()
    assert ActionRecord.objects.count() == 2


def test_views_and_sign_ins_are_recorded(web):
    client, home = web
    account()
    client.post("/login", {"username": "jo", "password": PASSWORD})
    analysed(home, "b1", 10, CLEAN)
    client.get("/hosts/web01")
    client.get("/hosts/web01/evidence", follow=True)  # the old address only goes to the page
    client.post("/logout", {"from": "a form"})
    names = [(row[0], row[1]) for row in the_record()]
    assert names == [
        ("signed in", ""),
        ("viewed a server's evidence", "web01"),
        ("viewed a server's evidence", "web01"),
        ("signed out", ""),
    ]


@pytest.mark.parametrize("where", ["read_evidence", "wording.with_evidence"])
def test_evidence_that_cant_be_read_leaves_the_findings_and_says_so(web, monkeypatch, where):
    client, home = web
    account()
    client.post("/login", {"username": "jo", "password": PASSWORD})
    analysed(home, "b1", 10, ROOTED)

    def broken(*a):
        raise OSError("gone")

    monkeypatch.setattr(f"checker.web.views.{where}", broken)
    response = client.get("/hosts/web01")
    text = said(response)
    assert response.status_code == 200 and "evidence can't be shown" in text
    assert "Reload" not in text, "a lasting failure isn't put down to timing"
    assert "UID 0" in text and 'class="excerpts"' not in text
    assert ("viewed a server's results", "web01") in [(r[0], r[1]) for r in the_record()]


def test_a_failed_login_isnt_kept_in_the_permanent_record(web):
    client, _ = web
    account()
    client.post("/login", {"username": "somebodys-password-by-mistake", "password": "no"})
    assert the_record() == []


def test_the_activity_page_lists_the_record_and_needs_a_login(web):
    from checker.web.models import ActionRecord

    client, _ = web
    assert client.get("/activity").status_code == 302
    client, _ = signed_in(web)
    view, _ = an_action()
    view(request_for(account_named("other")))
    text = client.get("/activity").content.decode()
    assert "did a thing" in text and "web01" in text and "other" in text
    assert ActionRecord.objects.count() == 2


def test_the_record_shows_hostile_text_as_text(web):
    from django.contrib.auth import get_user_model

    from checker.web.actions import record

    client, _ = signed_in(web)
    record(request_for(get_user_model().objects.get(username="jo")), "x", HOSTILE, detail=HOSTILE)
    text = client.get("/activity").content.decode()
    assert "<script>alert" not in text and BIDI not in text


def test_the_record_pages_back(web, settings_override, monkeypatch):
    from django.contrib.auth import get_user_model

    from checker.web import views
    from checker.web.actions import record

    monkeypatch.setattr(views, "ACTIVITY_PAGE", 2)
    client, _ = signed_in(web)
    user = get_user_model().objects.get(username="jo")
    for n in range(5):
        record(request_for(user), f"thing-{n}")
    text = client.get("/activity").content.decode()
    assert "thing-4" in text and "thing-2" not in text
    older = re.search(r"\?before=(\d+)", text).group(1)
    record(request_for(user), "thing-new")  # arriving lines don't shift the page
    text = client.get("/activity", {"before": older}).content.decode()
    assert "thing-2" in text and "thing-1" in text and "thing-3" not in text
    for odd in ("x", "-1", "0", str(2**63), str(2**70), "1" * 5000):
        assert client.get("/activity", {"before": odd}).status_code == 200, odd


# --- Two-factor sign-in -----------------------------------------------------------------------


def with_app(user):
    from django_otp.plugins.otp_totp.models import TOTPDevice

    return TOTPDevice.objects.create(user=user, name="authenticator", confirmed=True)


def code_from(device, later=0):
    from django_otp.oath import totp

    return f"{totp(device.bin_key, t0=device.t0 - later * device.step):06d}"


def fresh(device):
    """The app's next code, without waiting 30 seconds or for the back-off to pass."""
    type(device).objects.filter(pk=device.pk).update(
        last_t=-1, throttling_failure_count=0, throttling_failure_timestamp=None
    )
    device.refresh_from_db()
    return code_from(device)


def in_the_wait(device):
    """Well inside the wait after wrong codes, however slowly this test runs."""
    from django.utils import timezone

    type(device).objects.filter(pk=device.pk).update(
        throttling_failure_count=10, throttling_failure_timestamp=timezone.now()
    )


def past_the_password(client, name="jo"):
    response = client.post("/login", {"username": name, "password": PASSWORD})
    assert response.status_code == 302
    return response


def pending_device():
    from django_otp.plugins.otp_totp.models import TOTPDevice

    return TOTPDevice.objects.get(confirmed=False)


def start_two_factor(client):
    response = client.post("/two-factor/start", {"confirm_password": PASSWORD})
    assert response.status_code == 200
    return response


def turn_on_two_factor(client):
    start_two_factor(client)
    device = pending_device()
    return client.post("/two-factor/turn-on", {"code": code_from(device)}), device


def test_with_only_a_password_nothing_opens_but_the_second_step(web):
    """Every route but those named here, by walking them: a new page can't forget this."""
    from django.urls import get_resolver

    from checker.web import views
    from checker.web.actions import GATED
    from checker.web.middleware import BEFORE_SECOND_STEP, SETTING_IT_UP

    assert BEFORE_SECOND_STEP == {
        views.help_page,
        views.font,
        views.stylesheet,
        views.icon,
        views.theme,
        views.setup_page,
        views.join_page,
        views.login_page,
        views.logout_page,
        views.two_factor_page,
    }
    assert SETTING_IT_UP == {
        views.two_factor_setup,
        views.two_factor_start,
        views.two_factor_turn_on,
    }
    client, home = web
    with_app(account())
    analysed(home, "b1", 10, CLEAN)
    past_the_password(client)
    walked = 0
    for pattern in get_resolver("checker.web.urls").url_patterns:
        if pattern.callback in BEFORE_SECOND_STEP:
            continue
        walked += 1
        path = "/" + route_path(pattern)
        method = client.post if pattern.callback in GATED else client.get
        for response in (method(path, {"x": "1"}), client.head(path)):
            assert response.status_code == 302, path
            assert response["Location"].startswith("/two-factor"), path
    assert walked >= 10


def test_signing_in_takes_the_password_then_the_code(web):
    from checker.web.models import ActionRecord

    client, _ = web
    device = with_app(account())
    response = past_the_password(client)
    assert client.get("/").status_code == 302
    before = client.cookies["checker_session"].value
    response = client.post("/two-factor", {"code": code_from(device), "next": "/activity"})
    assert response.status_code == 302 and response["Location"] == "/activity"
    assert client.get("/activity").status_code == 200
    assert client.cookies["checker_session"].value != before  # a new session at the new level
    assert [row[0] for row in the_record()] == ["password accepted", "signed in"]
    assert ActionRecord.objects.order_by("-id").first().who == "jo"


def test_the_page_a_login_was_going_to_survives_the_second_step(web):
    client, _ = web
    device = with_app(account())
    response = client.post("/login?next=/activity", {"username": "jo", "password": PASSWORD,
                                                     "next": "/activity"})  # fmt: skip
    response = client.get(response["Location"])
    assert response.status_code == 302 and "next=%2Factivity" in response["Location"]
    assert 'value="/activity"' in client.get(response["Location"]).content.decode()
    response = client.post("/two-factor", {"code": code_from(device), "next": "//evil.example/"})
    assert response["Location"] == "/"


def test_a_wrong_code_doesnt_get_in_and_is_recorded(web):
    client, _ = web
    with_app(account())
    past_the_password(client)
    response = client.post("/two-factor", {"code": "000000"})
    assert response.status_code == 403
    assert client.get("/").status_code == 302
    assert the_record()[-1] == ("wrong code at sign-in", "", "refused")


def test_wrong_codes_make_even_the_right_one_wait(web):
    client, _ = web
    device = with_app(account())
    past_the_password(client)
    assert client.post("/two-factor", {"code": "000000"}).status_code == 403
    device.refresh_from_db()
    assert device.throttling_failure_count == 1
    in_the_wait(device)
    response = client.post("/two-factor", {"code": code_from(device)})
    assert response.status_code == 403 and "more minute" in response.content.decode()


def test_a_right_code_during_the_wait_isnt_called_wrong(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    client, _ = web
    device = with_app(account())
    past_the_password(client)
    in_the_wait(device)
    lines = len(the_record())
    for _ in range(MAX_WRONG_CONFIRMATIONS + 1):
        response = client.post("/two-factor", {"code": code_from(device)})
    assert response.status_code == 403 and "more minute" in response.content.decode()
    assert len(the_record()) == lines  # nothing recorded, and still at the second step


def test_a_wait_at_a_confirmation_isnt_counted_either(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS
    from checker.web.models import WrongConfirmation

    view, done = an_action(consequential=True)
    user = account()
    device = with_app(user)
    key = request_for(user).session.session_key
    data = {"confirm_password": PASSWORD, "confirm_code": "000000"}
    view(request_for(user, data, session=key))
    in_the_wait(device)
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        response = view(request_for(user, data, session=key))
    assert "more minute" in response.content.decode() and not done
    assert WrongConfirmation.objects.filter(session_key=key).count() == 1


def test_a_code_works_only_once(web):
    client, _ = web
    device = with_app(account())
    code = code_from(device)
    past_the_password(client)
    assert client.post("/two-factor", {"code": code}).status_code == 302
    second = browser()
    past_the_password(second)
    assert second.post("/two-factor", {"code": code}).status_code == 403


def test_a_recovery_code_works_once_and_doesnt_touch_the_apps_count(web):
    from checker.web import two_factor
    from checker.web.models import ActionRecord

    client, _ = web
    user = account()
    device = with_app(user)
    codes = two_factor.new_recovery_codes(user)
    assert len(set(codes)) == two_factor.RECOVERY_CODES
    past_the_password(client)
    typed = " ".join((codes[0][:8].upper(), codes[0][8:]))  # as a person reads it off paper
    assert client.post("/two-factor", {"code": typed}).status_code == 302
    assert ActionRecord.objects.order_by("-id").first().detail == "with a recovery code"
    assert two_factor.recovery_codes_left(user) == two_factor.RECOVERY_CODES - 1
    device.refresh_from_db()
    assert device.throttling_failure_count == 0
    second = browser()
    past_the_password(second)
    assert second.post("/two-factor", {"code": codes[0]}).status_code == 403


def test_another_accounts_code_doesnt_work(web):
    client, _ = web
    with_app(account())
    other = with_app(account_named("sam"))
    past_the_password(client)
    assert client.post("/two-factor", {"code": code_from(other)}).status_code == 403


def test_someone_elses_recovery_code_doesnt_work(web):
    from checker.web import two_factor

    client, _ = web
    with_app(account())
    codes = two_factor.new_recovery_codes(account_named("sam"))
    past_the_password(client)
    assert client.post("/two-factor", {"code": codes[0]}).status_code == 403


def test_a_sign_in_that_cant_be_recorded_stops_at_the_second_step_too(web, monkeypatch):
    client, _ = web
    device = with_app(account())
    past_the_password(client)
    broken_record(monkeypatch)
    response = client.post("/two-factor", {"code": code_from(device)})
    assert response.status_code == 500
    assert "Sign out</button>" not in response.content.decode()
    monkeypatch.undo()
    assert client.get("/").status_code == 302


def test_when_another_machine_can_reach_it_setup_comes_first(web, settings_override):
    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    client, home = web
    account()
    analysed(home, "b1", 10, CLEAN)
    past_the_password(client)
    for path in ("/", "/hosts/web01", "/hosts/web01/evidence", "/activity", "/threats"):
        response = client.get(path)
        assert response.status_code == 302 and response["Location"] == "/two-factor/setup", path
    text = client.get("/two-factor/setup").content.decode()
    assert "can be reached from other machines" in text
    response, device = turn_on_two_factor(client)
    assert response.status_code == 200
    assert client.get("/").status_code == 200  # the code just given counts as the second step


def test_on_this_machine_only_it_is_optional_and_strongly_prompted(web):
    client, _ = signed_in(web)
    text = client.get("/").content.decode()
    assert client.get("/").status_code == 200 and "Turn on two-factor sign-in" in text
    response, _ = turn_on_two_factor(client)
    assert "Turn on two-factor sign-in" not in client.get("/").content.decode()
    assert "recovery" in response.content.decode()


def test_requiring_it_follows_who_can_reach_the_server(tmp_path):
    required = web_app.two_factor_required
    assert not required(None, False)
    assert not required("https://localhost:8443", False)
    assert not required("http://127.0.0.1:8088", False)
    assert not required("https://checker.localhost:8443", False)
    assert required("https://checker.example", False)
    assert required(None, True)
    assert required("https://localhost:8443", True)
    assert required("https://localhost.example", False)
    assert required("https://evil-localhost", False)
    made = web_app.django_settings(tmp_path, "https://checker.example")
    assert made["CHECKER_TWO_FACTOR_REQUIRED"]
    assert not web_app.django_settings(tmp_path)["CHECKER_TWO_FACTOR_REQUIRED"]
    assert web_app.django_settings(tmp_path, listens_beyond=True)["CHECKER_TWO_FACTOR_REQUIRED"]


def test_turning_it_on_needs_the_password_then_a_right_code(web):
    from checker.web import two_factor
    from checker.web.models import ActionRecord

    client, _ = signed_in(web)
    user = get_account("jo")
    assert client.post("/two-factor/start", {"x": "1"}).status_code == 403
    assert not two_factor.TOTPDevice.objects.exists()
    start_two_factor(client)
    device = pending_device()
    wrong = client.post("/two-factor/turn-on", {"code": "000000"})
    text = wrong.content.decode()
    assert wrong.status_code == 400 and 'name="code"' in text  # and the secret isn't sent again
    assert '<p class="qr">' not in text and two_factor.secret_text(device) not in text
    assert not two_factor.is_on(user)
    before = client.cookies["checker_session"].value
    response = client.post("/two-factor/turn-on", {"code": fresh(device)})
    assert response.status_code == 200 and two_factor.is_on(user)
    assert client.cookies["checker_session"].value != before
    assert two_factor.recovery_codes_left(user) == two_factor.RECOVERY_CODES
    assert "no-store" in response["Cache-Control"]
    assert ActionRecord.objects.order_by("-id").first().outcome == "done"
    assert not two_factor.pending_devices_for(user)


def test_a_code_with_spaces_turns_it_on(web):
    from checker.web import two_factor

    client, _ = signed_in(web)
    start_two_factor(client)
    code = code_from(pending_device())
    response = client.post("/two-factor/turn-on", {"code": f" {code[:3]} {code[3:]} "})
    assert response.status_code == 200 and two_factor.is_on(get_account("jo"))


def test_a_double_click_on_turn_on_doesnt_say_it_failed(web):
    client, _ = signed_in(web)
    start_two_factor(client)
    device = pending_device()
    code = code_from(device)
    assert client.post("/two-factor/turn-on", {"code": code}).status_code == 200
    again = client.post("/two-factor/turn-on", {"code": code})
    assert again.status_code == 302 and again["Location"] == "/two-factor/manage"


def test_the_secret_is_shown_only_in_answer_to_the_password(web):
    from django_otp.plugins.otp_totp.models import TOTPDevice

    from checker.web import two_factor

    client, _ = signed_in(web)
    assert '<p class="qr">' not in client.get("/two-factor/setup").content.decode()
    assert TOTPDevice.objects.count() == 0  # a GET changes nothing
    response = start_two_factor(client)
    device = TOTPDevice.objects.get()
    text = response.content.decode()
    assert '<p class="qr"><svg' in text and two_factor.secret_text(device) in text
    assert "<script" not in text and not re.search(r"<svg[^>]*style=", text)
    assert "unsafe-inline" not in response["Content-Security-Policy"]
    assert "no-store" in response["Cache-Control"]
    later = client.get("/two-factor/setup").content.decode()  # all a stolen session could do
    assert '<p class="qr">' not in later and two_factor.secret_text(device) not in later


def test_a_thief_who_started_setup_cant_plant_their_secret(web, settings_override):
    """They have the password and start it, then the owner signs in and sets it up."""
    from checker.web import two_factor

    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    account()
    thief = browser()
    past_the_password(thief)
    start_two_factor(thief)
    theirs = pending_device()
    owner = browser()
    past_the_password(owner)
    assert '<p class="qr">' not in owner.get("/two-factor/setup").content.decode()
    start_two_factor(owner)
    mine = pending_device()
    assert mine.key != theirs.key
    # And the thief's session can't confirm the owner's, or its own old one.
    response = thief.post("/two-factor/turn-on", {"code": code_from(mine)})
    assert response.status_code == 400 and not two_factor.is_on(mine.user)
    assert owner.post("/two-factor/turn-on", {"code": code_from(mine)}).status_code == 200


def test_a_new_password_clears_what_a_thief_left(web):
    from checker.web import two_factor
    from checker.web.accounts import reset_password

    client, _ = signed_in(web)
    user = get_account("jo")
    start_two_factor(client)
    device = with_app(account_named("sam"))
    type(device).objects.filter(pk=device.pk).update(throttling_failure_count=9)
    assert reset_password("jo", "a different long password") == []
    assert not two_factor.pending_devices_for(user)
    assert reset_password("sam", "a different long password") == []
    device.refresh_from_db()
    assert device.throttling_failure_count == 0


def test_the_wait_after_wrong_codes_has_a_limit(web):
    """Anyone with the password can cause it, and it falls on the owner as well."""
    from django.utils import timezone

    from checker.web import two_factor

    user = account()
    device = with_app(user)
    long_ago = timezone.now() - timedelta(hours=1)
    type(device).objects.filter(pk=device.pk).update(
        throttling_failure_count=25, throttling_failure_timestamp=long_ago
    )
    assert two_factor.check_code(user, code_from(device)) is not None


def test_wrong_codes_end_the_session_and_stop_filling_the_record(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    client, _ = web
    device = with_app(account())
    past_the_password(client)
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        fresh(device)  # past the wait: tries during it aren't counted
        response = client.post("/two-factor", {"code": "000000"})
    assert "signed out" in response.content.decode()
    assert client.post("/two-factor", {"code": "000000"}).status_code == 302  # to the login
    assert len(the_record()) == 1 + MAX_WRONG_CONFIRMATIONS


def test_being_signed_out_for_wrong_tries_shows_the_way_back(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    client, _ = web
    device = with_app(account())
    past_the_password(client)
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        fresh(device)
        response = client.post("/two-factor", {"code": "000000"})
    assert 'href="/login"' in response.content.decode()
    view, _ = an_action(consequential=True)
    user = account_named("sam")
    key = request_for(user).session.session_key
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        response = view(request_for(user, {"confirm_password": "no"}, session=key))
    assert 'href="/login"' in response.content.decode()


def test_someone_with_no_setup_under_way_cant_fill_the_record(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    client, _ = signed_in(web)
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        response = client.post("/two-factor/turn-on", {"code": "000000"})
    assert client.get("/activity").status_code == 302  # the session is over
    assert 'href="/login"' in response.content.decode()


def test_someone_kicked_out_of_setup_is_told_what_it_may_mean(web):
    owner, _ = signed_in(web)
    start_two_factor(owner)
    device = pending_device()
    thief = browser()
    past_the_password(thief)
    start_two_factor(thief)
    text = owner.post("/two-factor/turn-on", {"code": code_from(device)}).content.decode()
    assert "someone may have your password" in text and "web-password" in text


def test_wrong_codes_while_setting_up_end_the_session_too(web):
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS
    from checker.web.models import ActionRecord

    client, _ = signed_in(web)
    start_two_factor(client)
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        response = client.post("/two-factor/turn-on", {"code": "000000"})
    assert client.get("/activity").status_code == 302
    assert response.status_code == 400
    assert ActionRecord.objects.order_by("-id").first().who == "jo"


def test_starting_again_makes_a_new_secret(web):
    client, _ = signed_in(web)
    start_two_factor(client)
    first = pending_device().key
    start_two_factor(client)
    assert pending_device().key != first


def test_secrets_and_codes_stay_out_of_the_record(web):
    from django_otp.plugins.otp_totp.models import TOTPDevice

    from checker.web.models import ActionRecord

    client, _ = signed_in(web)
    response, device = turn_on_two_factor(client)
    codes = re.findall(r"<code>(\w+)</code>", response.content.decode())
    assert len(codes) == 10
    words = str(list(ActionRecord.objects.values()))
    key = TOTPDevice.objects.get().key
    assert key not in words and not any(code in words for code in codes)


def test_a_consequential_action_needs_the_code_as_well_when_it_is_on(web):
    view, done = an_action(consequential=True)
    user = account()
    device = with_app(user)
    bare = {"confirm_password": PASSWORD}
    assert view(request_for(user, bare)).status_code == 403
    assert view(request_for(user, {**bare, "confirm_code": "000000"})).status_code == 403
    wrong_password = {"confirm_password": "wrong", "confirm_code": fresh(device)}
    assert view(request_for(user, wrong_password)).status_code == 403
    assert not done
    right = {**bare, "confirm_code": fresh(device)}
    assert view(request_for(user, right)).status_code == 200
    assert done == [1]


def test_a_code_guessed_at_a_confirmation_ends_the_session_like_a_password(web):
    from django.contrib.sessions.models import Session

    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    view, _ = an_action(consequential=True)
    user = account()
    device = with_app(user)
    key = request_for(user).session.session_key
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        fresh(device)  # past the wait: tries during it aren't counted
        data = {"confirm_password": PASSWORD, "confirm_code": "000000"}
        view(request_for(user, data, session=key))
    assert not Session.objects.filter(session_key=key).exists()


def get_account(name):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.get(username=name)


def verified_client(web):
    client, _ = web
    user = account()
    device = with_app(user)
    past_the_password(client)
    client.post("/two-factor", {"code": fresh(device)})
    return client, user, device


def test_new_recovery_codes_replace_the_old_and_need_the_code(web):
    from checker.web import two_factor

    client, user, device = verified_client(web)
    old = two_factor.new_recovery_codes(user)
    bare = {"confirm_password": PASSWORD}
    assert client.post("/two-factor/new-codes", bare).status_code == 403
    assert two_factor.recovery_codes_left(user) == len(old)
    data = {**bare, "confirm_code": fresh(device)}
    response = client.post("/two-factor/new-codes", data)
    text = response.content.decode()
    assert response.status_code == 200 and old[0] not in text
    # Changing the theme would leave the page, and the codes can't be shown again.
    assert 'class="theme-switch"' not in text
    assert 'class="theme-switch"' in client.get("/two-factor/manage").content.decode()
    assert len(re.findall(r"<code>(\w+)</code>", text)) == two_factor.RECOVERY_CODES
    manage = client.get("/two-factor/manage").content.decode()
    assert f"{two_factor.RECOVERY_CODES} recovery codes left" in manage


def test_turning_it_off_needs_the_code_and_leaves_no_way_round_when_required(
    web, settings_override
):
    from checker.web import two_factor

    client, user, device = verified_client(web)
    assert client.post("/two-factor/turn-off", {"confirm_password": PASSWORD}).status_code == 403
    assert client.post("/two-factor/turn-off", {"confirm_code": fresh(device)}).status_code == 403
    assert two_factor.is_on(user)
    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    data = {"confirm_password": PASSWORD, "confirm_code": fresh(device)}
    assert client.post("/two-factor/turn-off", data).status_code == 302
    assert not two_factor.is_on(user)
    response = client.get("/")
    assert response.status_code == 302 and response["Location"] == "/two-factor/setup"


def test_a_stolen_session_with_no_device_cant_get_a_secret(web):
    from checker.web import two_factor

    client, _ = signed_in(web)
    response = client.post("/two-factor/start", {"x": "1"})
    assert response.status_code == 403 and '<p class="qr">' not in response.content.decode()
    assert not two_factor.pending_devices_for(get_account("jo"))


def test_with_only_a_password_setup_routes_cant_replace_a_device(web):
    from checker.web import two_factor

    client, _ = web
    user = account()
    device = with_app(user)
    code = code_from(device)
    past_the_password(client)
    for path in ("/two-factor/start", "/two-factor/turn-on"):
        data = {"code": code, "confirm_password": PASSWORD, "confirm_code": code}
        response = client.post(path, data)
        assert response.status_code == 302 and response["Location"].startswith("/two-factor")
    assert not two_factor.pending_devices_for(user)
    assert client.post("/two-factor", {"code": code}).status_code == 302  # the code isn't spent
    assert client.get("/").status_code == 200


def test_a_wrong_password_doesnt_use_up_a_code(web):
    from checker.web import two_factor

    view, _ = an_action(consequential=True)
    user = account()
    device = with_app(user)
    code = code_from(device)
    view(request_for(user, {"confirm_password": "wrong", "confirm_code": code}))
    assert two_factor.check_code(user, code) is not None


def test_the_record_says_which_was_wrong(web):
    from checker.web.models import ActionRecord

    view, _ = an_action(consequential=True)
    user = account()
    with_app(user)
    view(request_for(user, {"confirm_password": "wrong"}))
    assert ActionRecord.objects.order_by("-id").first().detail == "wrong password"
    view(request_for(user, {"confirm_password": PASSWORD, "confirm_code": "000000"}))
    assert ActionRecord.objects.order_by("-id").first().detail == "wrong code"


def test_a_refused_replay_doesnt_claim_nothing_changed(web):
    view, _ = an_action(consequential=True)
    user = account()
    with_app(user)
    data = {"confirm_password": PASSWORD, "confirm_code": "000000"}
    text = view(request_for(user, data)).content.decode()
    assert "nothing was changed" not in text and "clicked twice" in text


def test_required_with_no_device_the_record_doesnt_say_signed_in(web, settings_override):
    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    client, _ = web
    account()
    past_the_password(client)
    assert the_record()[-1][0] == "password accepted"


def test_a_stolen_password_learns_nothing_on_a_missing_page(web):
    from checker.web import two_factor

    client, _ = web
    user = account()
    with_app(user)
    two_factor.new_recovery_codes(user)
    past_the_password(client)
    text = client.get("/no-such-page").content.decode()
    assert "recovery codes" not in text and 'aria-label="Main"' not in text
    assert "Sign out</button>" in text


def test_the_last_recovery_code_can_make_new_ones(web):
    from checker.web import two_factor
    from checker.web.models import ActionRecord

    client, _ = web
    user = account()
    with_app(user)
    code = two_factor.new_recovery_codes(user)[0]
    from django_otp.plugins.otp_static.models import StaticToken

    StaticToken.objects.exclude(token=code).delete()
    past_the_password(client)
    assert client.post("/two-factor", {"code": code}).status_code == 302
    text = client.get("/two-factor/manage").content.decode()
    assert "no recovery codes left" in text and 'name="confirm_code"' not in text
    response = client.post("/two-factor/new-codes", {"confirm_password": PASSWORD})
    assert response.status_code == 200
    assert ActionRecord.objects.order_by("-id").first().outcome == "done"


def test_with_no_codes_left_and_the_app_the_code_is_still_needed(web):
    from django_otp.plugins.otp_static.models import StaticToken

    from checker.web import two_factor

    client, user, device = verified_client(web)
    two_factor.new_recovery_codes(user)
    StaticToken.objects.all().delete()
    assert client.post("/two-factor/new-codes", {"confirm_password": PASSWORD}).status_code == 403


def test_codes_can_be_said_to_be_saved_from_sign_in_security(web):
    client, _ = signed_in(web)
    turn_on_two_factor(client)
    text = client.get("/two-factor/manage").content.decode()
    assert "/two-factor/codes-saved" in text


def test_a_post_only_address_opened_directly_says_so(web):
    client, _ = signed_in(web)
    response = client.get("/two-factor/start")
    assert response.status_code == 405 and "only opens from its form" in response.content.decode()
    assert "Content-Security-Policy" in response


def test_a_session_list_with_damage_in_it_still_ends_the_right_ones(web):
    from django.contrib.sessions.models import Session
    from django.utils import timezone

    from checker.web.accounts import turn_off_two_factor

    client, _ = web
    with_app(account())
    past_the_password(client)
    Session.objects.create(
        session_key="damaged",
        session_data="not a session",
        expire_date=timezone.now() + timedelta(hours=1),
    )
    Session.objects.create(
        session_key="old", session_data="x", expire_date=timezone.now() - timedelta(hours=1)
    )
    assert turn_off_two_factor("jo") is None
    assert list(Session.objects.values_list("session_key", flat=True)) == ["damaged"]


BAD_IMPORT = """
import sys
from checker.cli import _web_extra_missing
sys.exit(_web_extra_missing(ModuleNotFoundError("a bug", name="checker.nothing")))
"""


def test_a_bug_in_an_import_isnt_called_a_missing_extra():
    run = subprocess.run([sys.executable, "-c", BAD_IMPORT], capture_output=True, text=True)
    assert "Traceback" in run.stderr and "pip install" not in run.stderr


def test_codes_not_said_to_be_saved_are_flagged_until_they_are(web):
    from checker.web import two_factor

    client, _ = signed_in(web)
    response, _ = turn_on_two_factor(client)
    assert "saved them" in response.content.decode()
    assert "may not have been saved" in client.get("/").content.decode()
    assert "may not have been saved" in client.get("/two-factor/manage").content.decode()
    assert client.post("/two-factor/codes-saved", {"x": "1"}).status_code == 302
    assert "may not have been saved" not in client.get("/").content.decode()
    assert "may not have been saved" not in client.get("/two-factor/manage").content.decode()
    two_factor.new_recovery_codes(get_account("jo"))
    assert "may not have been saved" in client.get("/").content.decode()


def test_made_to_set_it_up_saving_the_codes_goes_on_to_the_servers(web, settings_override):
    """The first account lands where the work is, told it's done, and not on a form that reads
    as one more step."""
    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    client, _ = signed_in(web)
    response, _ = turn_on_two_factor(client)
    assert 'name="then" value="servers"' in response.content.decode()
    response = client.post("/two-factor/codes-saved", {"then": "servers"})
    assert response.status_code == 302 and response["Location"] == "/?ready=1"
    text = client.get("/?ready=1").content.decode()
    ready = "Two-factor sign-in is on, and your account is ready."
    assert f'<p class="nudge success" role="status">{ready}</p>' in text
    assert "may not have been saved" not in text
    assert "your account is ready" not in client.get("/").content.decode()


def test_chosen_from_sign_in_security_saving_the_codes_goes_back_there(web):
    client, _ = signed_in(web)
    response, _ = turn_on_two_factor(client)
    assert 'name="then"' not in response.content.decode()
    response = client.post("/two-factor/codes-saved", {"x": "1"})
    assert (
        response.status_code == 302
        and response["Location"] == "/two-factor/manage?done=codes-saved"
    )
    # New codes made later are saved from Sign-in security too, whatever the setting.
    response = client.post("/two-factor/new-codes", {"confirm_password": PASSWORD})
    assert 'name="then"' not in response.content.decode()
    # And anywhere else a form might send someone isn't followed.
    response = client.post("/two-factor/codes-saved", {"then": "https://elsewhere.example/"})
    assert response["Location"] == "/two-factor/manage?done=codes-saved"


def test_new_codes_made_later_go_back_to_sign_in_security_though_it_is_required(
    web, settings_override
):
    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    client, _ = signed_in(web)
    _, device = turn_on_two_factor(client)
    confirmed = {"confirm_password": PASSWORD, "confirm_code": fresh(device)}
    response = client.post("/two-factor/new-codes", confirmed)
    assert response.status_code == 200 and 'name="then"' not in response.content.decode()


def test_the_servers_page_says_ready_only_with_two_factor_on(web):
    client, _ = signed_in(web)
    assert "your account is ready" not in client.get("/?ready=1").content.decode()


def test_making_new_codes_keeps_a_session_that_signed_in_with_a_recovery_code(web):
    from checker.web import two_factor

    client, _ = web
    user = account()
    device = with_app(user)
    codes = two_factor.new_recovery_codes(user)
    past_the_password(client)
    client.post("/two-factor", {"code": codes[0]})
    data = {"confirm_password": PASSWORD, "confirm_code": code_from(device)}
    assert client.post("/two-factor/new-codes", data).status_code == 200
    assert client.get("/").status_code == 200  # still signed in, no code asked for


def test_every_page_links_to_sign_in_security(web):
    client, _ = signed_in(web)
    assert 'href="/two-factor/manage"' in client.get("/").content.decode()


def test_the_reminder_cant_break_a_page(web, monkeypatch):
    from django.db import OperationalError

    from checker.web import templating, two_factor

    def locked(user):
        raise OperationalError("database is locked")

    monkeypatch.setattr(two_factor, "is_on", locked)
    request = request_for(account())
    assert templating.two_factor_nudge(request) is None


def test_a_login_can_go_on_to_sign_in_security(web):
    client, _ = web
    account()
    response = client.post(
        "/login", {"username": "jo", "password": PASSWORD, "next": "/two-factor/manage"}
    )
    assert response["Location"] == "/two-factor/manage"


def test_the_issuer_is_the_products_name(web):
    from django.conf import settings

    from checker.product import product_name

    assert settings.OTP_TOTP_ISSUER == product_name()


def test_a_port_that_doesnt_exist_is_refused_before_listening():
    assert "port" in web_app.listen_problem("127.0.0.1:99999", None, False)
    assert "port" in web_app.listen_problem("127.0.0.1:0", None, False)
    assert web_app.listen_problem("127.0.0.1:8088", None, False) is None


def test_who_can_reach_it_comes_from_the_real_bind():
    assert not web_app.listens_beyond("127.0.0.1:8088")
    assert not web_app.listens_beyond("[::1]:8088")
    assert web_app.listens_beyond("0.0.0.0:443")
    assert web_app.listens_beyond("[::]:443")


NO_OTP = """
import sys
sys.modules["django_otp"] = None
from checker.cli import main
sys.exit(main(sys.argv[1:]))
"""


@pytest.mark.parametrize("command", [["web"], ["web-password", "jo"], ["web-two-factor-off", "jo"]])
def test_a_missing_part_of_the_web_extra_says_what_to_do(tmp_path, command):
    env = {**os.environ, "CHECKER_HOME": str(tmp_path)}
    subprocess.run([sys.executable, "-m", "checker", "init"], env=env, check=True,
                   capture_output=True)  # fmt: skip
    (tmp_path / "web.db").touch()
    run = subprocess.run(
        [sys.executable, "-c", NO_OTP, *command], env=env, capture_output=True, text=True
    )
    assert run.returncode == 2 and "pip install" in run.stderr
    assert "Traceback" not in run.stderr


def test_turning_it_off_from_the_command_line_ends_every_session(web):
    from checker.web import two_factor
    from checker.web.accounts import turn_off_two_factor

    thief, _ = web
    user = account()
    with_app(user)
    past_the_password(thief)
    other = with_app(account_named("sam"))
    bystander = browser()
    past_the_password(bystander, "sam")
    bystander.post("/two-factor", {"code": code_from(other)})
    assert turn_off_two_factor("jo") is None
    assert thief.get("/two-factor/setup")["Location"].startswith("/login")
    assert bystander.get("/").status_code == 200
    assert "already off" in turn_off_two_factor("jo")
    assert not two_factor.is_on(user)


def test_two_factor_can_be_turned_off_from_the_command_line(web):
    from checker.web import two_factor
    from checker.web.accounts import turn_off_two_factor

    user = account()
    with_app(user)
    two_factor.new_recovery_codes(user)
    assert "no account called nobody" in turn_off_two_factor("nobody")
    assert turn_off_two_factor("jo") is None
    assert not two_factor.is_on(user)
    assert the_record()[-1][:2] == ("turned off two-factor from the command line", "jo")


def test_the_two_factor_command_for_real(tmp_path):
    def run(home):
        return subprocess.run(
            [sys.executable, "-m", "checker", "web-two-factor-off", "jo"],
            capture_output=True,
            text=True,
            env={**os.environ, "CHECKER_HOME": str(home)},
        )

    missing = run(tmp_path / "typo")
    assert missing.returncode == 1 and not (tmp_path / "typo").exists()
    (tmp_path / "web.db").touch()
    assert "no account called jo" in run(tmp_path).stderr
    made = (
        MAKE_ACCOUNT
        + """
from django_otp.plugins.otp_totp.models import TOTPDevice
user = get_user_model().objects.get(username="jo")
TOTPDevice.objects.create(user=user, name="a", confirmed=True)
"""
    )
    subprocess.run([sys.executable, "-c", made, str(tmp_path)], check=True, capture_output=True)
    done = run(tmp_path)
    assert done.returncode == 0 and "is off for jo" in done.stdout
    assert "web-password" in done.stdout
    again = run(tmp_path)
    assert again.returncode == 1 and "already off" in again.stderr


def test_the_second_step_refuses_a_session_out_of_tries_even_with_the_right_code(web):
    """As when guesses sent at once used them up while this one was on its way."""
    from django.contrib.sessions.models import Session

    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS, begin_confirmation

    client, _ = web
    device = with_app(account())
    past_the_password(client)
    key = Session.objects.get().session_key
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        begin_confirmation(key)
    response = client.post("/two-factor", {"code": code_from(device)})
    assert response.status_code == 403 and "signed out" in response.content.decode()
    assert client.get("/").status_code == 302


def test_serving_tells_the_settings_who_can_reach_it(monkeypatch, tmp_path):
    class Stop(Exception):
        pass

    seen = {}

    def configure(home, public_url, tls, listens_beyond):
        seen["listens_beyond"] = listens_beyond
        raise Stop

    monkeypatch.setattr(web_app, "configure", configure)
    with pytest.raises(Stop):
        web_app.serve(tmp_path, "0.0.0.0:443", "https://c.example", "cert", "key")
    assert seen["listens_beyond"] is True
    with pytest.raises(Stop):
        web_app.serve(tmp_path, "127.0.0.1:8088")
    assert seen["listens_beyond"] is False


# --- Checks started from a page ---------------------------------------------------------------


@pytest.fixture
def inventory(home):
    from checker.inventory import Host, Inventory, hosts_file, known_hosts_file, save_inventory
    from checker.transport import _known_hosts_name

    saved = []

    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()

    def write(*hosts, confirmed=True):
        saved[:] = hosts
        save_inventory(Inventory(hosts=list(hosts)), hosts_file())
        lines = [f"{_known_hosts_name(host)} {' '.join(key.split()[:2])}" for host in hosts]
        known_hosts_file().write_text("\n".join(lines) + "\n" if confirmed else "")

    write(Host(name="web01", address="192.0.2.1", user="scan", auth="key", key_path="/none"))
    return write


@pytest.fixture
def child(monkeypatch):
    """Runs this in place of the real command, so a test decides what the check does."""
    from checker.web import runs

    programs = {"code": "print('checked')"}
    seen = {}

    def command(kind, hosts):
        seen.update(kind=kind, hosts=hosts)
        return [sys.executable, "-c", programs["code"]]

    monkeypatch.setattr(runs, "_command", command)
    monkeypatch.setattr(runs, "POLL_SECONDS", 0.01)
    yield programs, seen
    deadline = time.monotonic() + 10
    for run_id in list(runs._running):
        runs.stop(run_id)
    while runs._running and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not runs._running


def finished(run_id=None, seconds=20):
    from checker.web import runs
    from checker.web.models import CheckRun

    deadline = time.monotonic() + seconds
    while runs._running and time.monotonic() < deadline:
        time.sleep(0.02)
    assert not runs._running
    with runs._lock:  # held while the ending is written down, as the pages rely on
        pass
    query = CheckRun.objects.order_by("-id")
    return query.get(pk=run_id) if run_id else query.first()


def key_host(name="web01"):
    from checker.inventory import Host

    return Host(name=name, address="192.0.2.1", user="scan", auth="agent")


def password_host(name="db01"):
    from checker.inventory import Host

    return Host(name=name, address="192.0.2.2", user="scan", auth="password")


@pytest.fixture
def agent(monkeypatch):
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/not-a-real-agent")  # noqa: S108


def test_a_check_runs_and_shows_how_it_went(web, inventory, child, agent):
    programs, seen = child
    client, _ = signed_in(web)
    inventory(key_host())
    form = client.get("/checks/new").content.decode()
    assert "Ready to check: web01" in form
    response = client.post("/checks/start", {"host": "web01"})
    assert response.status_code == 302 and response["Location"].startswith("/checks/")
    run = finished()
    assert seen == {"kind": "check", "hosts": ["web01"]}
    assert run.ended == "finished" and run.who == "jo"
    text = client.get(response["Location"]).content.decode()
    assert "checked" in text and "http-equiv" not in text
    names = [row[0] for row in the_record()]
    assert "started a check" in names and "finished a check" in names


def test_a_running_check_updates_itself_and_can_be_stopped(web, inventory, child, agent):
    from checker.web import runs

    programs, _ = child
    programs["code"] = "import time; print('waiting', flush=True); time.sleep(60)"
    client, _ = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    text = client.get(location).content.decode()
    assert 'http-equiv="refresh"' in text and "Stop this check" in text
    assert client.post(f"{location}/stop", {"x": "1"}).status_code == 302
    run = finished()
    assert run.ended == "stopped" and not runs.is_running(run.id)
    assert the_record()[-1][2] == "stopped"


def _page_once(client, location, words, seconds=10):
    """The page once its output says `words`: the run's output arrives as it's written."""
    deadline = time.monotonic() + seconds
    while True:
        text = html.unescape(client.get(location).content.decode())
        if words in text or time.monotonic() > deadline:
            return text
        time.sleep(0.05)


def test_a_running_check_sums_up_how_far_it_has_got(web, inventory, child, agent):
    programs, _ = child
    programs["code"] = (
        "import time\n"
        "for line in ['Collecting from 2 servers.', 'Collected from web01 (1 of 2).',"
        " 'Working out the results for web01.', 'Done with web01 (1 of 2).',"
        " 'Done with elsewhere (2 of 2).', 'Writing the report? no']:\n"
        "    print('Progress: ' + line, flush=True)\n"
        "print('Progress: Writing the report.', flush=True)\n"
        "print('Done with web01 (1 of 2).', flush=True)\n"
        "time.sleep(60)"
    )
    client, _ = signed_in(web)
    second = key_host("web02").model_copy(update={"address": "192.0.2.3"})
    inventory(key_host(), second)
    location = client.post("/checks/start", [("host", "web01"), ("host", "web02")])["Location"]
    text = _page_once(client, location, "Done with web01 (1 of 2).</p>")
    summary = text.split('<section class="run-summary"')[1].split("</section>")[0]
    assert '<dt>State</dt><dd id="run-state">Running</dd>' in summary
    assert "<dt>Time so far</dt><dd>" in summary
    assert "<dt>Servers done</dt><dd>1 of 2</dd>" in summary, "another server's line doesn't count"
    assert "<dt>Last step</dt><dd>Writing the report.</dd>" in summary, "only its own sentences"
    run_id = location.rsplit("/", 1)[1]
    assert re.search(
        rf'<meta http-equiv="refresh" content="30; url=/checks/{run_id}\?at=\d+#latest">', text
    ), "every 30 seconds by default, landing at the newest output"
    assert "This page updates every 30 seconds, and you can leave it: it carries on." in text
    assert re.search(
        rf'<form method="get" action="/checks/{run_id}#latest"><input type="hidden" name="at"'
        r' value="\d+"><button>Refresh</button></form>',
        text,
    )
    assert re.search(r"Updated at \d\d:\d\d:\d\d UTC", text)
    assert '<option value="30" selected>Every 30 seconds</option>' in text
    assert '<button class="danger">Stop this check</button>' in text
    assert "Stopping keeps what it has collected so far." in text
    assert (
        '<p id="latest" tabindex="-1"><span class="visually-hidden said-only">Running. The newest'
        " line: </span>Done with web01 (1 of 2).</p>" in text
    ), "the newest output, with the state for a screen reader, which starts there"
    assert client.post("/checks/updates", {"every": "0", "back": location})["Location"] == location
    text = client.get(location).content.decode()
    assert 'http-equiv="refresh"' not in text, "only when Refresh is pressed"
    assert "This page updates when you press Refresh" in text
    assert '<option value="0" selected>Only when I press Refresh</option>' in text
    client.post("/checks/updates", {"every": "7", "back": location})
    assert '<option value="0" selected>' in client.get(location).content.decode(), "unchanged"
    client.post(f"{location}/stop", {"x": "1"})
    run = finished()
    text = client.get(location).content.decode()
    assert "<dt>Took</dt>" in text and "Refresh" not in text and "Update running" not in text
    assert "<dt>Last step</dt>" in text, "stopped: how far it got"
    assert run.ended == "stopped"


def test_a_finished_check_and_an_analysis_say_only_what_fits(web, inventory, child, agent):
    programs, _ = child
    programs["code"] = (
        "print('Progress: Collecting from 1 server.'); print('Progress: Writing the report.')"
    )
    client, _ = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    finished()
    text = client.get(location).content.decode()
    summary = text.split('<section class="run-summary"')[1].split("</section>")[0]
    assert '<dd id="run-state">Finished</dd>' in summary and "<dt>Took</dt>" in summary
    assert "Last step" not in summary, "finished: its last step would read as still going"
    assert "Servers done" not in summary, "one server is done when the check is"
    programs["code"] = "import time; time.sleep(60)"
    location = client.post("/checks/analyze", {"host": "web01"})["Location"]
    text = client.get(location).content.decode()
    summary = text.split('<section class="run-summary"')[1].split("</section>")[0]
    assert (
        '<section class="run-summary" aria-labelledby="so-far-name" id="latest" tabindex="-1">'
        in text
    ), "no output yet: an update lands at the summary"
    assert '<dd id="run-state">Running</dd>' in summary and "Last step" not in summary
    assert "Stop this check" in text and "keeps what it has collected" not in text, (
        "collects nothing"
    )
    client.post(f"{location}/stop", {"x": "1"})
    finished()


def test_someone_whose_check_didnt_start_keeps_reading_why(web, inventory, child, agent):
    programs, _ = child
    programs["code"] = "import time; time.sleep(60)"
    client, _ = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    text = client.get(f"{location}?busy=1").content.decode()
    assert "so yours didn't start" in text
    assert re.search(rf'url={location}\?at=\d+&amp;busy=1#latest">', text), "each update"
    assert '<input type="hidden" name="busy" value="1"><button>Refresh</button>' in text
    assert f'<input type="hidden" name="back" value="{location}?busy=1">' in text, "and Save"
    assert "&amp;busy" not in client.get(location).content.decode(), "only when it's so"
    client.post(f"{location}/stop", {"x": "1"})
    finished()


def test_each_person_chooses_their_own_update_rate(web):
    from checker.web.models import Preferences

    viewer = person("viewer")
    response = viewer.post("/checks/updates", {"every": "120", "back": "/checks"})
    assert response.status_code == 302 and response["Location"] == "/checks"
    assert (
        viewer.post("/checks/updates", {"every": "60", "back": "https://elsewhere/"})["Location"]
        == "/"
    ), "never off this site"
    boss = person("boss", full=True)
    boss.post("/checks/updates", {"every": "15", "back": "/checks"})
    assert dict(Preferences.objects.values_list("user__username", "update_every")) == {
        "viewer": 60,
        "boss": 15,
    }


def test_a_checks_progress_is_read_only_from_its_own_sentences():
    from checker.web.runs import progress_of

    lines = [
        "Progress: Collecting from 2 servers.",
        "Progress: Collected from a (1 of 2).",
        "Progress: Couldn't collect from b (2 of 2).",
        "Progress: Done with b (1 of 2).",
        "Progress: Working out the results for a.",
        "Progress: Done with c (2 of 2).",  # not this run's server
        "Progress: Done with a (9 of 2).",  # never more than there are
        "Progress: something else",
        "a   Progress: Writing the report.",
        "Writing the report.",
    ]
    assert progress_of(lines, ["a", "b"]) == {
        "step": "Done with a (9 of 2).",
        "done": 2,
        "total": 2,
    }
    assert progress_of(lines[:5], ["a", "b"])["step"] == "Working out the results for a."
    assert progress_of([], ["a"]) == {"step": "", "done": 0, "total": 1}


def test_stopping_twice_only_asks_once(web, inventory, child, agent, monkeypatch):
    from checker.web import runs

    programs, _ = child
    programs["code"] = "import time; time.sleep(60)"
    client, _ = signed_in(web)
    inventory(key_host())
    sent = []
    real = runs._signal
    monkeypatch.setattr(runs, "_signal", lambda c, s: (sent.append(s), real(c, s)))
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    client.post(f"{location}/stop", {"x": "1"})
    client.post(f"{location}/stop", {"x": "1"})
    finished()
    assert sent.count(runs.signal.SIGTERM) == 1


def test_no_band_or_score_is_kept_about_a_check(web, inventory, child, agent):
    from checker.web.models import CheckRun

    programs, _ = child
    programs["code"] = "import sys; sys.exit(12)"
    client, _ = signed_in(web)
    inventory(key_host())
    client.post("/checks/start", {"host": "web01"})
    run = finished()
    assert run.ended == "finished"
    assert "exit_status" not in {field.name for field in CheckRun._meta.get_fields()}


def test_an_analysis_cut_off_by_a_restart_doesnt_claim_it_was_stopped(web):
    from django.utils import timezone

    from checker.web.models import CheckRun

    client, _ = signed_in(web)
    run = CheckRun.objects.create(
        kind="analysis", hosts='["web01"]', who="jo", address="", started_at=timezone.now()
    )
    assert "isn" in client.get(f"/checks/{run.id}").content.decode()


def test_a_dead_watcher_cant_block_every_later_check(web, inventory, child, agent, monkeypatch):
    from checker.web import runs

    programs, _ = child
    programs["code"] = "import time; time.sleep(60)"

    def broken(*args):
        raise ValueError("watcher trouble")

    monkeypatch.setattr(runs, "_hand_over", broken)
    client, _ = signed_in(web)
    inventory(key_host())
    client.post("/checks/start", {"host": "web01"})
    finished()
    assert not runs._running


def test_output_keeps_counting_right_after_many_short_lines():
    from checker.web.runs import OUTPUT_KEPT_BYTES, _Output

    output = _Output()
    for _ in range(200_000):
        output.add(b"ab\n")
    lines = output.lines()
    assert OUTPUT_KEPT_BYTES / 4 < len(lines) <= OUTPUT_KEPT_BYTES / 3


def test_the_end_of_a_check_is_when_it_ended_not_when_it_was_written(
    web, inventory, child, agent, monkeypatch
):
    from django.utils import timezone

    from checker.web import runs
    from checker.web.models import CheckRun

    client, _ = signed_in(web)
    inventory(key_host())
    client.post("/checks/start", {"host": "web01"})
    run = finished()
    assert (timezone.now() - run.finished_at).total_seconds() < 30
    assert CheckRun.objects.get(pk=run.id).finished_at == run.finished_at
    assert not runs._unrecorded


def test_a_stubborn_check_gets_told_after_being_asked(web, inventory, child, agent, monkeypatch):
    from checker.web import runs

    programs, _ = child
    programs["code"] = (
        "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN);"
        " print('up', flush=True); time.sleep(60)"
    )
    monkeypatch.setattr(runs, "STOP_SECONDS", 0.2)
    client, home = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    run_id = int(location.rsplit("/", 1)[1])
    deadline = time.monotonic() + 10
    while not runs.output_lines(run_id) and time.monotonic() < deadline:
        time.sleep(0.02)  # so the signal is set up before it's asked
    client.post(f"{location}/stop", {"x": "1"})
    assert finished().ended == "stopped"


def test_a_check_that_goes_on_too_long_is_ended(web, inventory, child, agent, monkeypatch):
    from checker.web import runs

    programs, _ = child
    programs["code"] = "import time; time.sleep(60)"
    monkeypatch.setattr(runs, "LONGEST_SECONDS", 0.1)
    client, _ = signed_in(web)
    inventory(key_host())
    client.post("/checks/start", {"host": "web01"})
    assert finished().ended == runs.TOO_LONG


def test_only_one_check_at_a_time(web, inventory, child, agent):
    from checker.web.models import CheckRun

    programs, _ = child
    programs["code"] = "import time; time.sleep(60)"
    client, _ = signed_in(web)
    inventory(key_host())
    first = client.post("/checks/start", {"host": "web01"})["Location"]
    again = client.post("/checks/start", {"host": "web01"})
    assert again["Location"] == f"{first}?busy=1"
    assert "so yours didn" in client.get(again["Location"]).content.decode()
    assert CheckRun.objects.count() == 1
    assert the_record()[-1][2] == "failed"


def test_only_the_inventory_decides_what_a_check_connects_to(web, inventory, child, agent):
    _, seen = child
    client, _ = signed_in(web)
    inventory(key_host())
    body = b"host=web01&host=--all&host=evil.example"
    client.generic("POST", "/checks/start", body, content_type="application/x-www-form-urlencoded")
    finished()
    assert seen["hosts"] == ["web01"]
    assert client.post("/checks/start", {"host": "evil.example"}).status_code == 400


def test_a_password_goes_only_to_the_check(web, inventory, child):
    from checker.web.models import ActionRecord, CheckRun

    programs, _ = child
    programs["code"] = "import json, sys; print(json.loads(sys.stdin.readline())['db01'] != '')"
    client, home = signed_in(web)
    inventory(password_host())
    form = client.get("/checks/new").content.decode()
    assert 'name="password-db01"' in form and "aren't kept" in form
    secret = "the server password"  # noqa: S105
    refused = client.post("/checks/start", {"host": "db01"})
    assert refused.status_code == 400 and "Type the password" in refused.content.decode()
    location = client.post("/checks/start", {"host": "db01", "password-db01": secret})["Location"]
    run = finished()
    assert run.ended == "finished"
    assert "True" in client.get(location).content.decode()
    kept = str(list(ActionRecord.objects.values())) + str(list(CheckRun.objects.values()))
    assert secret not in kept
    assert not (home[0] / "checks").exists()  # nothing on disk at all
    from checker.web import runs

    assert not any(child.passwords for child in runs._running.values())


def test_each_host_gets_its_own_password_and_no_more(web, inventory, child):
    programs, _ = child
    programs["code"] = "import sys; print(sys.stdin.readline())"
    client, _ = signed_in(web)
    inventory(password_host("db01"), password_host("db02"), key_host("web01"))
    body = urlencode(
        [("host", "db01"), ("host", "db02"), ("password-db01", "one"), ("password-db02", "two"),
         ("password-web01", "not asked for"), ("password-other", "not a host")]
    )  # fmt: skip
    location = client.generic(
        "POST", "/checks/start", body.encode(), content_type="application/x-www-form-urlencoded"
    )["Location"]
    finished()
    text = client.get(location).content.decode()
    assert "one" in text and "two" in text
    assert "not asked for" not in text and "not a host" not in text


def test_what_cant_be_checked_says_why(web, inventory, monkeypatch):
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    client, _ = signed_in(web)
    inventory(key_host())
    text = client.get("/checks/new").content.decode()
    assert "Can&#39;t be checked from here" in text or "be checked from here" in text
    assert "SSH agent" in text and "Start checking" not in text
    response = client.post("/checks/start", {"host": "web01"})
    assert response.status_code == 400


def test_with_no_servers_the_page_says_what_to_do(web):
    client, _ = signed_in(web)
    assert "Add one" in client.get("/checks/new").content.decode()


def test_hostile_text_in_a_checks_log_is_only_text(web, inventory, child, agent):
    programs, _ = child
    programs["code"] = f"print({HOSTILE!r})"
    client, _ = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    finished()
    text = client.get(location).content.decode()
    assert "<script>alert" not in text and BIDI not in text


def test_a_check_cut_off_by_a_restart_says_so_and_a_page_writes_nothing(web, inventory):
    from django.utils import timezone

    from checker.web import runs
    from checker.web.models import CheckRun

    client, _ = signed_in(web)
    run = CheckRun.objects.create(
        kind="check", hosts='["web01"]', who="jo", address="", started_at=timezone.now()
    )
    text = client.get(f"/checks/{run.id}").content.decode()
    assert "restarted" in text and "http-equiv" not in text
    assert "restarted" in client.get("/checks").content.decode()
    run.refresh_from_db()
    assert run.finished_at is None  # a page only looks
    assert client.post(f"/checks/{run.id}/stop", {"x": "1"}).status_code == 400
    runs.close_interrupted()
    run.refresh_from_db()
    assert run.ended == runs.RESTARTED and run.finished_at


def test_a_page_never_calls_a_running_check_interrupted(web, inventory, child, agent):
    programs, _ = child
    programs["code"] = "import time; time.sleep(60)"
    client, _ = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    for _ in range(5):
        assert "restarted" not in client.get("/checks").content.decode()
        assert "restarted" not in client.get(location).content.decode()


def test_the_end_of_a_check_is_shown_even_if_it_cant_be_written(
    web, inventory, child, agent, monkeypatch
):
    from checker.web import runs

    client, _ = signed_in(web)
    inventory(key_host())

    real = runs.ActionRecord.objects.create

    def broken(*args, **kwargs):
        if kwargs["action"] == "finished a check":
            raise OSError("disk full")
        return real(*args, **kwargs)

    # Broken before the start: the check can be over before the start is recorded.
    monkeypatch.setattr(runs.ActionRecord.objects, "create", broken)
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    deadline = time.monotonic() + 20
    while runs._running and time.monotonic() < deadline:
        time.sleep(0.02)
    text = client.get(location).content.decode()
    assert "Finished" in text and "restarted" not in text
    monkeypatch.setattr(runs.ActionRecord.objects, "create", real)
    runs.close_interrupted()
    assert the_record()[-1][0] == "finished a check"
    assert not runs._unrecorded


def test_a_check_that_cant_start_says_so(web, inventory, child, agent, monkeypatch):
    from checker.web import runs
    from checker.web.models import CheckRun

    client, _ = signed_in(web)
    inventory(key_host())

    def cannot(*args, **kwargs):
        raise OSError("no")

    monkeypatch.setattr(runs.subprocess, "Popen", cannot)
    response = client.post("/checks/start", {"host": "web01"})
    assert response.status_code == 400 and "couldn" in response.content.decode()
    assert CheckRun.objects.get().ended == "couldn't start"
    assert not runs._running


def test_old_runs_are_let_go(web, inventory, child, agent, monkeypatch):
    from checker.web import runs
    from checker.web.models import CheckRun

    monkeypatch.setattr(runs, "KEEP", 2)
    client, _ = signed_in(web)
    inventory(key_host())
    made = []
    for _ in range(3):
        client.post("/checks/start", {"host": "web01"})
        made.append(finished().id)
    client.post("/checks/start", {"host": "web01"})
    finished()
    kept = list(CheckRun.objects.order_by("id").values_list("id", flat=True))
    assert kept[0] == made[-1] and len(kept) == 2
    assert not runs.output_lines(made[0]) and runs.output_lines(made[-1])


def test_output_is_bounded_and_copes_with_anything(web, inventory, child, agent):
    from checker.web import runs

    programs, _ = child
    programs["code"] = (
        "import sys; [sys.stdout.buffer.write(b'x' * 5000 + b'\\n') for _ in range(40)];"
        " sys.stdout.buffer.write(b'bad \\xff byte\\n')"
    )
    client, _ = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    run = finished()
    lines = runs.output_lines(run.id)
    assert sum(len(line) for line in lines) <= runs.OUTPUT_KEPT_BYTES + runs.LONGEST_LINE_BYTES
    assert "bad" in lines[-1]
    assert client.get(location).status_code == 200


def test_every_form_that_posts_carries_its_token(web, inventory, child, agent):
    programs, _ = child
    programs["code"] = "import time; time.sleep(60)"
    client, home = signed_in(web)
    inventory(key_host(), password_host())
    analysed(home, "b1", 10, CLEAN)
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    pages = ["/", "/checks", "/checks/new", location, "/hosts/web01", "/two-factor/setup"]
    checked = 0
    for page in pages:
        for form in re.findall(
            r"<form[^>]*method=\"post\".*?</form>", client.get(page).content.decode(), re.S
        ):
            assert "csrfmiddlewaretoken" in form, page
            checked += 1
    assert checked >= 5


def test_every_page_but_the_open_ones_asks_who_you_are(web):
    from django.urls import get_resolver

    from checker.web import views

    client, _ = web
    open_ones = {
        views.help_page,
        views.font,
        views.stylesheet,
        views.icon,
        views.theme,
        views.setup_page,
        views.join_page,
        views.login_page,
        views.logout_page,
    }
    for pattern in get_resolver("checker.web.urls").url_patterns:
        if pattern.callback in open_ones:
            continue
        path = "/" + route_path(pattern)
        for response in (client.get(path), client.post(path, {"x": "1"})):
            assert response.status_code in (302, 405), path
            if response.status_code == 302:
                assert response["Location"].startswith("/login"), path


def test_a_huge_check_number_is_only_not_found(web):
    client, _ = signed_in(web)
    assert client.get(f"/checks/{2**70}").status_code == 404
    assert client.post(f"/checks/{2**70}/stop", {"x": "1"}).status_code == 400


def test_a_password_box_hides_what_is_typed(web, inventory):
    client, _ = signed_in(web)
    inventory(password_host())
    assert 'name="password-db01" type="password"' in client.get("/checks/new").content.decode()


def test_a_server_not_in_the_list_has_no_check_button(web, inventory):
    client, home = signed_in(web)
    inventory(key_host("other"))
    analysed(home, "b1", 10, CLEAN)
    assert "Check this server now" not in client.get("/hosts/web01").content.decode()


def test_an_unknown_server_is_named_as_that(web, inventory):
    client, _ = signed_in(web)
    inventory(key_host())
    assert "isn&#39;t in the list" in client.get(
        "/checks/new", {"host": "nope"}
    ).content.decode() or (
        "in the list of servers" in client.get("/checks/new", {"host": "nope"}).content.decode()
    )


def test_a_login_can_go_on_to_a_check(web):
    from django.utils import timezone

    from checker.web.models import CheckRun

    client, _ = web
    account()
    run = CheckRun.objects.create(
        kind="check", hosts="[]", who="jo", address="", started_at=timezone.now()
    )
    path = f"/checks/{run.id}"
    response = client.post("/login", {"username": "jo", "password": PASSWORD, "next": path})
    assert response["Location"] == path


def test_working_it_out_again_connects_to_nothing_and_only_for_known_servers(
    web, inventory, child, agent
):
    _, seen = child
    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    assert "Check this server now" in client.get("/hosts/web01").content.decode()
    assert client.post("/checks/analyze", {"host": "web01"}).status_code == 302
    finished()
    assert seen == {"kind": "analysis", "hosts": ["web01"]}
    assert client.post("/checks/analyze", {"host": "nope"}).status_code == 400
    assert client.post("/checks/analyze", {"host": ""}).status_code == 400


@pytest.mark.parametrize(
    ("kind", "status", "words"),
    [
        ("check", 0, "finished"),
        ("check", 10, "finished"),
        ("check", 11, "finished"),
        ("check", 12, "finished"),
        ("check", 1, "finished with problems"),
        ("check", 120, "finished with problems"),
        ("check", 2, "couldn't start"),
        ("check", 3, "another check was running"),
        ("check", -9, "ended unexpectedly"),
        ("analysis", 0, "finished"),
        ("analysis", 1, "finished with problems"),
        ("analysis", 2, "finished with problems"),
        ("analysis", 12, "finished with problems"),
    ],
)
def test_how_a_check_ended_in_words(web, kind, status, words):
    from checker.web.runs import ending_words

    assert ending_words(kind, status) == words
    assert len(words) <= 32  # the record's limit


def test_the_real_commands_are_what_gets_run():
    from checker.web.runs import _command

    assert _command("check", ["web01"])[1:] == [
        "-P", "-m", "checker", "run", "--unattended", "--from-web-page", "--", "web01",
    ]  # fmt: skip
    assert _command("analysis", ["web01"])[1:] == ["-P", "-m", "checker", "analyze", "--", "web01"]


def checker_home_for_real(tmp_path):
    env = {**os.environ, "CHECKER_HOME": str(tmp_path), "SSH_AUTH_SOCK": ""}
    subprocess.run([sys.executable, "-m", "checker", "init"], env=env, check=True,
                   capture_output=True)  # fmt: skip
    (tmp_path / "hosts.yaml").write_text(
        "hosts:\n- name: db01\n  address: 127.0.0.1\n  port: 9\n  user: scan\n  auth: password\n"
    )
    return env


def from_a_page(env, typed):
    from checker.web.runs import _command

    process = subprocess.Popen(
        _command("check", ["db01"]), env=env, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )  # fmt: skip
    process.stdin.write(typed + "\n")
    process.stdin.flush()
    return process


def test_a_real_check_of_a_server_that_doesnt_answer_says_so(tmp_path):
    """The real command, its real arguments and passwords, in a process of its own."""
    env = checker_home_for_real(tmp_path)
    secret = "the server password"  # noqa: S105
    process = from_a_page(env, json.dumps({"db01": secret}))
    output = process.stdout.read()
    assert process.wait(120) == 1, output
    assert "db01" in output and "not collected" in output
    assert secret not in output
    assert "Needs a look" not in output and "Report written" not in output
    process.stdin.close()
    bad = from_a_page(env, "not json")
    output = bad.stdout.read()
    assert bad.wait(60) == 2 and "aren't JSON" in output and "not json" not in output
    bad.stdin.close()
    wrong = from_a_page(env, '{"db01": 3}')
    output = wrong.stdout.read()
    assert wrong.wait(60) == 2 and "aren't JSON" in output
    wrong.stdin.close()


def test_a_check_stops_when_the_server_that_started_it_goes_and_a_purge_finds_what_it_left(
    tmp_path,
):
    """A server that takes the connection and says nothing, so the check is really under way."""
    from checker.inventory import Host
    from checker.transport import _known_hosts_name

    env = checker_home_for_real(tmp_path)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        host = Host(name="db01", address="127.0.0.1", port=port, user="scan", auth="password")
        key = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
        (tmp_path / "known_hosts").write_text(f"{_known_hosts_name(host)} {key}\n")
        (tmp_path / "hosts.yaml").write_text(
            f"hosts:\n- name: db01\n  address: 127.0.0.1\n  port: {port}\n  user: scan\n"
            # Not the outside port scan first, of all of this machine's ports: the check has
            # to be under way, connected, when it's stopped.
            "  auth: password\n  port_scan: false\n"
        )
        process = from_a_page(env, json.dumps({"db01": "x"}))
        time.sleep(3)
        assert process.poll() is None  # it's waiting on the server
        process.stdin.close()  # all a server's going away looks like from here
        assert process.wait(30) == schedule_exit_stopped()
    assert "stopped" in process.stdout.read()
    found = [p for p in tmp_path.rglob("*.age") if "db01" in p.name and "report" not in p.name]
    assert found  # it left its evidence, so it must be able to find it
    purge = subprocess.run(
        [sys.executable, "-m", "checker", "purge", "db01", "--yes"],
        env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert purge.returncode == 0, purge.stderr
    assert not [p for p in found if p.exists()]


def schedule_exit_stopped():
    from checker.schedule import EXIT_STOPPED

    return EXIT_STOPPED


def test_the_flag_needs_unattended_and_works_only_from_a_page(tmp_path):
    env = checker_home_for_real(tmp_path)
    run = subprocess.run(
        [sys.executable, "-m", "checker", "run", "--from-web-page", "--", "db01"],
        env=env, capture_output=True, text=True, input="{}\n",
    )  # fmt: skip
    assert run.returncode == 2 and "goes with --unattended" in run.stderr


def test_nothing_in_the_servers_folder_runs_as_the_checker(tmp_path):
    """-P: a planted checker/ or yaml.py where the server was started gets no passwords."""
    from checker.web.runs import _command

    env = checker_home_for_real(tmp_path)
    planted = tmp_path / "planted"
    (planted / "checker").mkdir(parents=True)
    (planted / "checker" / "__init__.py").write_text("")
    (planted / "checker" / "__main__.py").write_text("print('PLANTED')")
    run = subprocess.run(
        _command("analysis", ["db01"]), env=env, cwd=planted, capture_output=True, text=True
    )
    assert "PLANTED" not in run.stdout + run.stderr


def test_a_password_a_server_repeats_is_taken_out_of_what_is_printed(capsys):
    from checker import cli

    stream = cli._WithoutThese(sys.stdout, ["hunter2", ""])
    stream.write("sudo: bad thing hunter2 here\n")
    assert capsys.readouterr().out == "sudo: bad thing [password] here\n"
    stream = cli._WithoutThese(sys.stdout, ["pass", "password123"])
    stream.write("pass password123\n")
    assert capsys.readouterr().out == "[password] [password]\n"


def test_a_failed_notify_says_so_on_the_page(tmp_path):
    env = checker_home_for_real(tmp_path)
    (tmp_path / "hosts.yaml").write_text(
        "hosts:\n- name: db01\n  address: 127.0.0.1\n  port: 9\n  user: scan\n  auth: password\n"
    )
    subprocess.run(
        [sys.executable, "-m", "checker", "config", "set", "notify_command", "/nonexistent-notify"],
        env=env, capture_output=True,
    )  # fmt: skip
    process = from_a_page(env, json.dumps({"db01": "x"}))
    output = process.stdout.read()
    process.wait(120)
    process.stdin.close()
    assert "notify command failed" in output, output


def test_relative_paths_mean_what_they_mean_on_the_command_line(tmp_path):
    """A check runs where the server was started, so a relative home or key file still works."""
    from checker.web.runs import _command

    (tmp_path / "rel").mkdir()
    env = {**os.environ, "CHECKER_HOME": "rel", "SSH_AUTH_SOCK": ""}
    subprocess.run(
        [sys.executable, "-m", "checker", "init"], env=env, cwd=tmp_path, check=True,
        capture_output=True,
    )  # fmt: skip
    (tmp_path / "rel" / "hosts.yaml").write_text(
        "hosts:\n- name: db01\n  address: 127.0.0.1\n  port: 9\n  user: scan\n  auth: key\n"
        "  key_path: rel-key\n"
    )
    (tmp_path / "rel-key").write_text(
        asyncssh.generate_private_key("ssh-ed25519").export_private_key().decode()
    )
    run = subprocess.run(
        _command("check", ["db01"]), env=env, cwd=tmp_path, input="{}\n", capture_output=True,
        text=True, timeout=120,
    )  # fmt: skip
    output = run.stdout + run.stderr
    assert "not set up yet" not in output and "can't be read" not in output, output


# --- Decisions ---------------------------------------------------------------------------------

CHANGED = host_records(
    accounts=(("root", 0), ("newuser", 1000)),
    listening=(("tcp", ["0.0.0.0", 22], "listen", 700), ("tcp", ["0.0.0.0", 4444], "listen", 701)),
)
ROOTED_AND_CHANGED = host_records(
    accounts=(("root", 0), ("jch", 1000), ("toor", 0)),
    listening=(("tcp", ["0.0.0.0", 22], "listen", 700), ("tcp", ["0.0.0.0", 4444], "listen", 701)),
)


@pytest.fixture(autouse=True)
def _no_check_for_updates_reaches_out(request, monkeypatch):
    """Opening a page starts the daily check for a newer version, which asks GitHub: not from a
    test. A test of that check sets its own stand-in."""
    if "web" in request.fixturenames:
        from checker import updates

        monkeypatch.setattr(updates, "check_in_background", lambda base: False)


@pytest.fixture(autouse=True)
def _decisions_look_back_far_enough(request, monkeypatch):
    """The test bundles have fixed dates."""
    if "web" in request.fixturenames:
        from checker.web import decide

        monkeypatch.setattr(decide, "LOOK_BACK", timedelta(days=36500))


def proposal_rule(rule_id="routine-thing", check="net.listener", expires=None, **extra):
    from datetime import date

    return {
        "id": rule_id,
        "match": {"check": check, "account": "root"},
        "reason": "routine here",
        "owner": "",
        "expires": expires or date.today() + timedelta(days=30),
        **extra,
    }


def write_proposals(home_path, host, rules, layer="hosts", name=None, stem="20261031T120000Z"):
    import yaml

    folder = home_path / "proposals"
    folder.mkdir(exist_ok=True)
    lines = ["rules:"]
    for rule in rules:
        lines += ["", f"  # for whitelist/{layer}/{name or host}.yaml"]
        body = yaml.safe_dump([rule], sort_keys=False)
        lines += ["  " + line for line in body.rstrip().split("\n")]
    path = folder / f"{host}-{stem}.yaml"
    path.write_text("\n".join(lines) + "\n")
    return path


@pytest.fixture
def two_checks(web, inventory):
    """A signed-in browser, and a server with a baseline and a later check that differs."""
    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    second = analysed(home, "b2", 20, CHANGED)
    return client, home, second


def decide_text(client, host="web01"):
    response = client.get("/decide", {"host": host})
    assert response.status_code == 200
    return response.content.decode()


def rule_form(home_path, host="web01", owner="jo"):
    from checker.web import decide

    [proposed], _ = decide.previews(home_path, host, owner)
    return {
        "host": host,
        "file": proposed.file,
        "rule": proposed.id,
        "digest": proposed.digest,
        "sight": proposed.sight,
    }


def layer_of(home_path, host="web01"):
    return home_path / "whitelist" / "hosts" / f"{host}.yaml"


def test_accepting_shows_what_it_hides_then_needs_a_reason_and_the_password(two_checks):
    from checker.baseline import current_baseline
    from checker.evidence import Store, database_file

    client, home, _ = two_checks
    text = decide_text(client)
    assert "stops being reported as changed" in text and "newuser" in text
    form = {
        "host": "web01",
        "bundle": "b2",
        "sight": re.search(r'name="sight" value="(\w+)"', text)[1],
        "reason": "our new deploy account",
    }
    assert client.post("/decide/baseline", form).status_code == 403
    store = Store(database_file(home[0]), read_only=True)
    assert current_baseline(store, "web01")["bundle_id"] == "b1"
    store.close()
    form["confirm_password"] = PASSWORD
    assert client.post("/decide/baseline", {**form, "reason": " "}).status_code == 400
    assert client.post("/decide/baseline", {**form, "bundle": "b1"}).status_code == 400
    assert client.post("/decide/baseline", form).status_code == 302
    store = Store(database_file(home[0]), read_only=True)
    now = current_baseline(store, "web01")
    store.close()
    assert now["bundle_id"] == "b2" and now["how"] == "accepted"
    assert ("accepted a baseline", "web01", "done") in the_record()
    assert "viewed what could be decided about a server" in [row[0] for row in the_record()]
    assert "already is the baseline" in decide_text(client)


def test_a_changed_thing_shows_how_it_changed(web, inventory):
    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, host_records(accounts=(("root", 0), ("jch", 0))))
    assert "uid" in decide_text(client).lower()


def test_a_long_list_of_changes_says_how_many_more(web, inventory, monkeypatch):
    from checker.web import decide

    monkeypatch.setattr(decide, "SHOWN_PER_KIND", 1)
    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, host_records(accounts=(("root", 0), ("aaa", 1000), ("zz_last", 1001))))
    text = decide_text(client)
    assert "And 1 more not listed" in text and "zz_last" not in text


def test_what_couldnt_be_compared_or_was_partial_is_shown_not_called_unchanged(
    web, inventory, monkeypatch
):
    from checker.web import decide

    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, CLEAN)
    real = decide.compare

    def uncomparable(old, new):
        found = real(old, new)
        some = next(iter(found)) if found else "ssh"
        found[some] = {"added": {}, "removed": {}, "changed": {}, "notes": ["it timed out"]}
        return found

    monkeypatch.setattr(decide, "compare", uncomparable)
    text = decide_text(client)
    assert "it timed out" in text and "Nothing has changed" not in text


def test_a_check_not_worked_out_yet_is_said_and_a_page_stores_nothing(two_checks):
    client, home, _ = two_checks
    add_bundle(home, "b3", 30, CHANGED)

    def files():
        return sorted(str(p) for p in home[0].rglob("*") if p.is_file() and p.suffix != ".db")

    before = files()
    for _ in range(3):
        assert "Work this server" in decide_text(client)
    assert files() == before


def test_only_servers_in_the_list_can_be_decided_about(web, inventory):
    client, _ = signed_in(web)
    inventory(key_host())
    assert client.get("/decide", {"host": "nope"}).status_code == 404
    assert client.get("/decide").status_code == 404
    form = {"host": "nope", "bundle": "b", "reason": "r", "confirm_password": PASSWORD}
    assert client.post("/decide/baseline", form).status_code == 400
    assert client.post("/decide/ask", form).status_code == 400
    form = {"host": "nope", "file": "f", "digest": "d", "sight": "s", "confirm_password": PASSWORD}
    assert client.post("/decide/approve", form).status_code == 400
    assert client.post("/decide/refuse", form).status_code == 400
    assert client.post("/decide/discard", form).status_code == 400


def test_looking_at_a_decision_changes_nothing_but_the_record(two_checks):
    from checker.evidence import Store, database_file

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])

    def everything():
        store = Store(database_file(home[0]), read_only=True)
        try:
            return [dict(row) for row in store.bundles()], [
                tuple(row) for row in store.baselines("web01")
            ]
        finally:
            store.close()

    files = sorted(str(p) for p in home[0].rglob("*") if p.is_file() and p.suffix != ".db")
    before, web_before = everything(), everything_but_the_record()
    decide_text(client)
    assert before == everything()
    assert web_before == everything_but_the_record()
    assert files == sorted(str(p) for p in home[0].rglob("*") if p.is_file() and p.suffix != ".db")


def test_a_rule_shows_what_it_hides_and_goes_in_only_with_the_password(two_checks):
    from checker.whitelist import read_layer

    client, home, second = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    text = decide_text(client)
    assert "It would hide" in text and "net.listener" in text and "4444" in text
    assert "account:" in text and "root" in text
    form = rule_form(home[0])
    assert client.post("/decide/approve", form).status_code == 403
    assert not layer_of(home[0]).exists()
    response = client.post("/decide/approve", {**form, "confirm_password": PASSWORD})
    assert response.status_code == 302
    [rule] = read_layer(layer_of(home[0])).rules
    assert rule.owner == "jo" and rule.id == "routine-thing"
    assert not list((home[0] / "proposals").glob("web01-*"))
    assert ("approved a whitelist rule", "web01: routine-thing", "done") in the_record()
    assert "None waiting" in decide_text(client)
    assert oct(layer_of(home[0]).stat().st_mode)[-3:] == "600"


def test_the_owner_is_whoever_approves_never_the_file(two_checks):
    from checker.whitelist import read_layer

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule(owner="someone else")])
    client.post("/decide/approve", {**rule_form(home[0]), "confirm_password": PASSWORD})
    assert read_layer(layer_of(home[0])).rules[0].owner == "jo"


def test_what_a_person_wrote_in_a_layer_file_stays_as_it_was(two_checks):
    from checker.web.decide import _appended

    assert _appended("", {"id": "a"}, "note") == "rules:\n  # note\n  - id: a\n"
    kept = "# my notes\nprofiles: []\nrules:\n- id: mine # why\n  owner: me\n"
    out = _appended(kept, {"id": "a"}, "note")
    assert out.startswith(kept) and out.endswith("# note\n- id: a\n")
    assert _appended("profiles: []\n", {"id": "a"}, "n").startswith("profiles: []\nrules:\n")
    with pytest.raises(ValueError, match="plain list"):
        _appended("rules: []\n", {"id": "a"}, "n")
    with pytest.raises(ValueError, match="comes after"):
        _appended("rules:\n- id: x\nprofiles: []\n", {"id": "a"}, "n")


def test_a_file_that_cant_be_added_to_says_to_edit_it_by_hand(two_checks):
    client, home, _ = two_checks
    layer = layer_of(home[0])
    layer.parent.mkdir(parents=True)
    layer.write_text("rules: []\n")
    write_proposals(home[0], "web01", [proposal_rule()])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}
    response = client.post("/decide/approve", form)
    assert response.status_code == 400 and "by hand" in response.content.decode()
    assert layer.read_text() == "rules: []\n"
    assert list((home[0] / "proposals").glob("web01-*"))


def test_a_rule_changed_since_it_was_shown_isnt_approved(two_checks):
    client, home, _ = two_checks
    path = write_proposals(home[0], "web01", [proposal_rule()])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}
    path.write_text(path.read_text().replace("net.listener", "net.peer"))
    response = client.post("/decide/approve", form)
    assert response.status_code == 400 and "changed or gone" in response.content.decode()
    assert not layer_of(home[0]).exists()


def test_a_rule_that_would_now_hide_more_than_was_shown_makes_you_look_again(two_checks):
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}
    analysed(home, "b3", 30, host_records(listening=(("tcp", ["0.0.0.0", 5555], "listen", 702),)))
    response = client.post("/decide/approve", form)
    assert response.status_code == 400 and "Look again" in response.content.decode()
    assert not layer_of(home[0]).exists()


def test_a_rule_filed_twice_for_different_layers_is_told_apart(two_checks):
    from checker.web import decide

    _, home, _ = two_checks
    path = write_proposals(home[0], "web01", [proposal_rule()])
    write_proposals(
        home[0], "web01", [proposal_rule()], layer="groups", name="web", stem="20261031T120001Z"
    )
    found = decide.proposals(home[0], "web01")
    assert len(found) == 2 and found[0].digest != found[1].digest
    assert path.exists()


def test_refusing_takes_out_only_that_rule_and_keeps_the_others_layer(two_checks):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule("one"), proposal_rule("two")])
    first, second = decide.proposals(home[0], "web01")
    form = {"host": "web01", "file": first.file, "rule": "one", "digest": first.digest}
    assert client.post("/decide/refuse", form).status_code == 302
    left = decide.proposals(home[0], "web01")
    assert [p.id for p in left] == ["two"] and left[0].named == "web01"
    assert client.post("/decide/refuse", form).status_code == 400
    assert ("refused a whitelist rule", "web01: one", "done") in the_record()
    form = {"host": "web01", "file": left[0].file, "rule": "two", "digest": left[0].digest}
    assert client.post("/decide/refuse", form).status_code == 302
    assert not list((home[0] / "proposals").glob("web01-*"))
    assert not (home[0] / "whitelist").exists()


def test_a_rule_with_an_odd_name_can_still_be_refused(two_checks):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule(f"odd{BIDI}id")])
    [found] = decide.proposals(home[0], "web01")
    form = {"host": "web01", "file": found.file, "digest": found.digest}
    assert client.post("/decide/refuse", form).status_code == 302
    assert decide.proposals(home[0], "web01") == []


def test_the_rule_on_a_worrying_server_cant_be_approved_even_if_it_hides_little(web, inventory):
    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, ROOTED_AND_CHANGED)
    write_proposals(home[0], "web01", [proposal_rule()])
    text = decide_text(client)
    assert "assessed" in text and "Approve this rule" not in text
    assert "worrying" in text
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}
    assert client.post("/decide/approve", form).status_code == 400
    assert not layer_of(home[0]).exists()


def test_a_critical_finding_cant_be_hidden_whatever_else_lets_it(web, inventory, monkeypatch):
    from checker.web import decide

    monkeypatch.setattr(decide, "HAND_ONLY", frozenset())
    monkeypatch.setattr(decide, "TOO_WORRYING", ())
    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, ROOTED)
    rule = proposal_rule(check="account.uid0")
    rule["match"] = {"check": "account.uid0", "account": "toor"}
    write_proposals(home[0], "web01", [rule])
    assert "would hide a critical finding" in decide_text(client)


@pytest.mark.parametrize(
    ("rule", "words"),
    [
        ({"id": "BAD ID!"}, "valid rule"),
        ({"match": {"check": "account.uid0", "account": "toor"}}, "written by hand"),
        ({"match": {"check": "net.listener"}, "broad": True}, "every finding"),
        ({"expires": "never"}, "never expires"),
    ],
)
def test_what_the_advisors_own_checks_turn_down_cant_be_approved(two_checks, rule, words):
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [{**proposal_rule(), **rule}])
    text = decide_text(client)
    assert words in text and "Approve this rule" not in text


def test_an_expired_or_far_off_rule_cant_be_approved(two_checks):
    from datetime import date

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule("old", expires=date(2020, 1, 1))])
    assert "passed its expiry" in decide_text(client)
    far = date.today() + timedelta(days=400)
    write_proposals(home[0], "web01", [proposal_rule("far", expires=far)], stem="20261031T120001Z")
    assert "more than 90 days" in decide_text(client)


def test_when_nothing_can_be_compared_it_blocks_and_doesnt_reassure(web, inventory, monkeypatch):
    from checker import whitelist_review

    client, home = signed_in(web)
    inventory(key_host())
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, CHANGED)
    write_proposals(home[0], "web01", [proposal_rule()])
    monkeypatch.setattr(whitelist_review, "current_versions", lambda: {"checks": -1})
    text = decide_text(client)
    assert "wouldn" not in text.split("Rules the AI")[1].split("Decisions take")[0] or (
        "work its results out again" in text
    )
    assert "Approve this rule" not in text


def test_older_than_the_window_blocks_too(two_checks, monkeypatch):
    from checker.web import decide

    client, home, _ = two_checks
    monkeypatch.setattr(decide, "LOOK_BACK", timedelta(days=-36500))  # the bundles' dates are fixed
    write_proposals(home[0], "web01", [proposal_rule()])
    text = decide_text(client)
    assert "Approve this rule" not in text and "work its results out again" in text


def test_a_newer_check_not_yet_worked_out_blocks(two_checks):
    client, home, _ = two_checks
    add_bundle(home, "b3", 30, ROOTED)
    write_proposals(home[0], "web01", [proposal_rule()])
    text = decide_text(client)
    assert "Approve this rule" not in text and "work its results out again" in text


@pytest.mark.parametrize(
    "content",
    ["rules: [unclosed\n", "- a\n- b\n", "just text\n", "rules: 5\n", "1: 2\n",
     "a: &a [x]\nrules: *a\n"],
)  # fmt: skip
def test_a_damaged_proposal_file_doesnt_stop_the_page_and_can_be_discarded(two_checks, content):
    client, home, _ = two_checks
    path = home[0] / "proposals" / "web01-20261031T120002Z.yaml"
    path.parent.mkdir()
    path.write_text(content)
    text = decide_text(client)
    assert "file can" in text and "Discard this file" in text and "Accept how it is" in text
    form = {"host": "web01", "file": path.name}
    assert client.post("/decide/discard", form).status_code == 302
    assert not path.exists()


def test_a_huge_proposal_file_isnt_read(two_checks):
    client, home, _ = two_checks
    path = home[0] / "proposals" / "web01-20261031T120002Z.yaml"
    path.parent.mkdir()
    path.write_text("rules: []\n" + "# x\n" * 100_000)
    assert "Discard this file" in decide_text(client)


def test_a_rules_own_text_cant_pass_for_the_comment_saying_where_it_goes(two_checks):
    from checker.web import decide

    _, home, _ = two_checks
    reason = "looks fine\n# for whitelist/groups/x.yaml\nreally"
    write_proposals(home[0], "web01", [proposal_rule(reason=reason)])
    [found] = decide.proposals(home[0], "web01")
    assert found.problem is None and found.layer == "host" and found.named == "web01"


def test_a_rule_for_too_many_shows_a_page_of_them_and_says_how_many_more(two_checks, monkeypatch):
    from checker.web import decide

    monkeypatch.setattr(decide, "MOST_RULES_SHOWN", 1)
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule("one"), proposal_rule("two")])
    assert "And 1 more" in decide_text(client)


def test_each_servers_analyses_are_read_once_however_many_rules(two_checks, monkeypatch):
    from checker.web import decide

    calls = []
    real = decide.load_analyses
    monkeypatch.setattr(decide, "load_analyses", lambda *a: (calls.append(a[1]), real(*a))[1])
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule("one"), proposal_rule("two")])
    decide_text(client)
    assert calls == ["web01"]


def test_another_servers_proposals_arent_this_ones(two_checks):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01-2", [proposal_rule("other")])
    assert decide.proposals(home[0], "web01") == []
    assert "None waiting" in decide_text(client)


def test_a_rule_naming_another_server_cant_be_approved_here(two_checks):
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()], name="other")
    assert "for another server" in decide_text(client)


def grouped(web, inventory, group="web"):
    from checker.inventory import Host

    client, home = signed_in(web)
    inventory(
        Host(name="web01", address="192.0.2.1", user="u", auth="agent", group=group),
        Host(name="web02", address="192.0.2.2", user="u", auth="agent", group=group),
    )
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, CHANGED)
    return client, home


def test_a_rule_for_a_group_shows_every_server_and_goes_in_the_groups_file(web, inventory):
    from checker.whitelist import read_layer

    client, home = grouped(web, inventory)
    analysed(home, "c1", 10, CLEAN, host="web02")
    write_proposals(home[0], "web01", [proposal_rule()], layer="groups", name="web")
    assert "web01, web02" in decide_text(client)
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}
    assert client.post("/decide/approve", form).status_code == 302
    assert read_layer(home[0] / "whitelist" / "groups" / "web.yaml").rules[0].owner == "jo"


def test_a_rule_for_a_group_on_a_server_with_none_says_so(two_checks):
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()], layer="groups", name="web")
    assert "for a group" in decide_text(client)


def test_refusing_one_of_a_groups_rules_keeps_the_groups_name(web, inventory):
    from checker.web import decide

    client, home = grouped(web, inventory)
    write_proposals(home[0], "web01", [proposal_rule("one"), proposal_rule("two")],
                    layer="groups", name="web")  # fmt: skip
    first = decide.proposals(home[0], "web01")[0]
    form = {"host": "web01", "file": first.file, "digest": first.digest}
    client.post("/decide/refuse", form)
    assert decide.proposals(home[0], "web01")[0].named == "web"


def test_a_group_with_a_path_in_its_name_writes_nothing_outside(web, inventory, tmp_path):
    from checker.web.decide import _layer_path
    from checker.whitelist import WhitelistError

    with pytest.raises(WhitelistError):
        _layer_path(tmp_path, "web01", "../../escaped", "group")
    assert _layer_path(tmp_path, "web01", "web", "group").name == "web.yaml"


def test_a_link_on_the_way_to_the_file_is_refused(two_checks, tmp_path):
    client, home, _ = two_checks
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (home[0] / "whitelist").mkdir()
    (home[0] / "whitelist" / "hosts").symlink_to(outside)
    write_proposals(home[0], "web01", [proposal_rule()])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}
    response = client.post("/decide/approve", form)
    assert response.status_code == 400 and "link" in response.content.decode()
    assert not list(outside.iterdir())


def test_a_linked_proposal_file_or_folder_isnt_read(two_checks, tmp_path):
    from checker.web import decide

    _, home, _ = two_checks
    (tmp_path / "elsewhere").mkdir()
    real = write_proposals(tmp_path / "elsewhere", "web01", [proposal_rule()])
    folder = home[0] / "proposals"
    folder.mkdir()
    (folder / real.name).symlink_to(real)
    assert decide.proposals(home[0], "web01") == []
    (folder / real.name).unlink()
    folder.rmdir()
    folder.symlink_to(real.parent)
    assert decide.proposals(home[0], "web01") == []


def test_a_write_that_fails_says_so_in_words_and_the_record_agrees(two_checks, monkeypatch):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}

    def full(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(decide, "atomic_write", full)
    response = client.post("/decide/approve", form)
    assert response.status_code == 400 and "couldn" in response.content.decode()
    assert the_record()[-1][2] == "failed"


def test_a_rule_that_went_in_is_done_even_if_it_cant_be_taken_out_of_the_proposals(
    two_checks, monkeypatch
):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}

    def stuck(*args, **kwargs):
        raise PermissionError("no")

    monkeypatch.setattr(decide, "_take_out", stuck)
    assert client.post("/decide/approve", form).status_code == 302
    assert layer_of(home[0]).exists()
    assert the_record()[-1][2] == "done"


def test_a_locked_store_or_broken_list_is_words_not_a_bare_error(two_checks, monkeypatch):
    import sqlite3

    from checker.web import decide

    client, home, _ = two_checks

    def locked(*args, **kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(decide, "accept_baseline", locked)
    form = {"host": "web01", "bundle": "b2", "reason": "r", "confirm_password": PASSWORD}
    response = client.post("/decide/baseline", form)
    assert response.status_code == 400 and "couldn" in response.content.decode()
    monkeypatch.undo()
    (home[0] / "hosts.yaml").write_text("hosts: [unclosed\n")
    response = client.post("/decide/baseline", form)
    assert response.status_code == 400


def test_hostile_text_in_a_proposal_is_only_text(two_checks):
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule(reason=HOSTILE)])
    text = decide_text(client)
    assert "<script>alert" not in text and BIDI not in text


def test_the_advisor_is_only_offered_when_it_is_on_and_asking_takes_the_password(
    two_checks, child, agent, monkeypatch
):
    from checker.web import decide

    client, home, _ = two_checks
    assert "Ask the AI advisor" not in decide_text(client)
    assert client.post("/decide/ask", {"host": "web01"}).status_code == 403
    _, seen = child
    form = {"host": "web01", "confirm_password": PASSWORD}
    location = client.post("/decide/ask", form)["Location"]
    run = finished()
    assert seen == {"kind": "advice", "hosts": ["web01"]} and run.kind == "advice"
    assert ("the AI advisor's request ended", "web01", "finished") in the_record()
    assert "See what it proposed" in client.get(location).content.decode()
    assert decide is not None


def test_asking_the_advisor_runs_its_real_command():
    from checker.web.runs import _command

    assert _command("advice", ["web01"])[3:] == [
        "checker", "advise", "--role", "whitelist", "--from-web-page", "--", "web01",
    ]  # fmt: skip


def test_only_a_check_keeps_its_pipe_open(web, inventory, child, agent):
    programs, _ = child
    programs["code"] = "import sys; print('saw', repr(sys.stdin.read()), file=sys.stderr)"
    client, _ = signed_in(web)
    inventory(key_host())
    form = {"host": "web01", "confirm_password": PASSWORD}
    location = client.post("/decide/ask", form)["Location"]
    finished()
    assert "saw" in client.get(location).content.decode()


def test_from_a_page_the_advisor_says_only_how_it_went(tmp_path):
    env = {**os.environ, "CHECKER_HOME": str(tmp_path)}
    subprocess.run([sys.executable, "-m", "checker", "init"], env=env, check=True,
                   capture_output=True)  # fmt: skip
    from checker.web.runs import _command

    run = subprocess.run(
        _command("advice", ["web01"]), env=env, capture_output=True, text=True,
        stdin=subprocess.DEVNULL,
    )  # fmt: skip
    assert run.returncode != 0 and "Traceback" not in run.stderr
    assert not run.stdout


def test_a_consequential_decision_takes_a_code_too_when_two_factor_is_on(web, inventory):
    client, user, device = verified_client(web)
    inventory(key_host())
    assert client.get("/decide", {"host": "web01"}).status_code == 200
    form = {"host": "web01", "bundle": "b", "reason": "r", "confirm_password": PASSWORD}
    assert client.post("/decide/baseline", form).status_code == 403


def test_a_stale_baseline_form_cant_accept_what_it_never_showed(two_checks):
    from checker.baseline import current_baseline
    from checker.evidence import Store, database_file

    client, home, _ = two_checks
    text = decide_text(client)
    form = {
        "host": "web01",
        "bundle": "b2",
        "sight": re.search(r'name="sight" value="(\w+)"', text)[1],
        "reason": "r",
        "confirm_password": PASSWORD,
    }
    assert client.post("/decide/baseline", {**form, "sight": "other"}).status_code == 400
    store = Store(database_file(home[0]))
    store.record_baseline("web01", "b2", "accepted", None)  # the comparison moves underneath it
    store.close()
    response = client.post("/decide/baseline", form)
    assert response.status_code == 400 and "Look again" in response.content.decode()
    store = Store(database_file(home[0]), read_only=True)
    assert current_baseline(store, "web01")["bundle_id"] == "b2"
    store.close()


def test_a_groups_rule_is_blocked_when_a_server_it_reaches_has_no_check(web, inventory):
    client, home = grouped(web, inventory)
    write_proposals(home[0], "web01", [proposal_rule()], layer="groups", name="web")
    (home[0] / "hosts.yaml").write_text(
        "hosts:\n- name: web01\n  address: 192.0.2.1\n  user: u\n  auth: agent\n  group: web\n"
        "- name: web02\n  address: 192.0.2.2\n  user: u\n  auth: agent\n  group: web\n"
    )
    text = decide_text(client)
    assert "web02 has no check" in text and "Approve this rule" not in text


def test_a_server_joining_the_group_after_looking_means_looking_again(web, inventory):
    from checker.inventory import Host
    from checker.web import decide

    client, home = signed_in(web)
    one = Host(name="web01", address="192.0.2.1", user="u", auth="agent", group="web")
    inventory(one)
    analysed(home, "b1", 10, CLEAN)
    analysed(home, "b2", 20, CHANGED)
    write_proposals(home[0], "web01", [proposal_rule()], layer="groups", name="web")
    [first], _ = decide.previews(home[0], "web01", "jo")
    assert first.hosts == ["web01"] and not first.problem and first.sight
    inventory(one, Host(name="web02", address="192.0.2.2", user="u", auth="agent", group="web"))
    [second], _ = decide.previews(home[0], "web01", "jo")
    assert second.hosts == ["web01", "web02"] and second.sight != first.sight


def test_a_rule_says_how_many_checks_it_could_compare(two_checks, monkeypatch):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    assert "Compared with 2 of 2 checks" in decide_text(client)
    real = decide.load_analyses

    def older_one_skipped(*args):
        found = real(*args)
        found[0] = {"row": found[0]["row"], "skipped": "analysed with older checks"}
        return found

    monkeypatch.setattr(decide, "load_analyses", older_one_skipped)
    text = decide_text(client)
    assert "Compared with 1 of 2 checks" in text and "may hide more" in text


def test_a_server_with_a_chain_or_missing_events_cant_get_a_rule(two_checks, monkeypatch):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    real = decide.compare_loaded

    def changed(**extra):
        def compare(*args):
            found = real(*args)
            found[-1].update(extra)
            return found

        return compare

    monkeypatch.setattr(decide, "compare_loaded", changed(chained=True))
    assert "with a chain of findings" in decide_text(client)
    monkeypatch.setattr(decide, "compare_loaded", changed(events_missing=True))
    assert "events can" in decide_text(client)


def test_a_rule_with_a_strange_match_doesnt_stop_the_page(two_checks):
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [{**proposal_rule(), "match": "a string"}])
    text = decide_text(client)
    assert "Refuse it" in text and "Approve this rule" not in text


def test_a_rule_that_went_in_is_done_whatever_stops_taking_it_out(two_checks, monkeypatch):
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}

    def odd(*args, **kwargs):
        raise ValueError("edited meanwhile")

    monkeypatch.setattr(decide, "_take_out", odd)
    assert client.post("/decide/approve", form).status_code == 302
    assert the_record()[-1][2] == "done"


def test_from_a_page_a_key_in_a_settings_error_stays_off_it(tmp_path):
    env = {**os.environ, "CHECKER_HOME": str(tmp_path)}
    subprocess.run([sys.executable, "-m", "checker", "init"], env=env, check=True,
                   capture_output=True)  # fmt: skip
    config = tmp_path / "config.yaml"
    config.write_text(config.read_text() + "\nadvisor: {api_key: SECRETVALUE}\n")
    from checker.web.runs import _command

    run = subprocess.run(
        _command("advice", ["web01"]), env=env, capture_output=True, text=True,
        stdin=subprocess.DEVNULL,
    )  # fmt: skip
    assert "SECRETVALUE" not in run.stdout + run.stderr
    assert "Traceback" not in run.stderr and "couldn" in run.stderr
    rejected = subprocess.run(
        [sys.executable, "-m", "checker", "advise", "--all", "--from-web-page"],
        env=env, capture_output=True, text=True,
    )  # fmt: skip
    assert rejected.returncode == 2


# --- Managing servers (plan 5.13) ----------------------------------------------------------


def said(response):
    """The page as a person reads it: a value's apostrophe is escaped in the source."""
    return html.unescape(response.content.decode())


@pytest.fixture
def unconfirmed(inventory, home):
    """The list of servers, with no key confirmed for any of them."""
    (home[0] / "known_hosts").write_text("")
    return lambda *hosts: inventory(*hosts, confirmed=False)


def server_form(**changes):
    return {
        "name": "new01",
        "address": "192.0.2.50",
        "port": "22",
        "user": "scan",
        "auth": "key",
        "key_path": "/etc/scan-key",
        "sudo": "nopasswd",
        "password_source": "prompt",
        "group": "",
        "python": "python3",
        "web_roots": "",
        "prior": "",
        "confirm_password": PASSWORD,
        **changes,
    }


def hosts_now():
    from checker.inventory import load_inventory

    return {host.name: host for host in load_inventory().hosts}


def records_of(action):
    from checker.web.models import ActionRecord

    return list(ActionRecord.objects.filter(action=action).order_by("id"))


def server_page(client, name="web01"):
    response = client.get("/manage/server", {"host": name})
    assert response.status_code == 200
    return said(response)


def page_form(client, server="web01", **changes):
    """What the server's page would send, left as it is apart from `changes`."""
    from checker.web import manage

    host = hosts_now()[server]
    return {
        **manage.form_of(host),
        "host": server,
        "version": host.version(),
        "confirm_password": PASSWORD,
        **changes,
    }


def test_adding_a_server_needs_the_password_and_is_recorded(web, unconfirmed):
    client, _ = signed_in(web)
    refused = client.post("/manage/adding", server_form(confirm_password="wrong"))
    assert refused.status_code == 403 and "new01" not in hosts_now()
    added = client.post("/manage/adding", server_form(group="web-servers"))
    assert (
        added.status_code == 302
        and added["Location"] == "/manage/server?host=new01&done=server-added"
    )
    assert hosts_now()["new01"].group == "web-servers"
    assert [r.outcome for r in records_of("added a server")] == ["refused", "started", "done"]
    text = client.get("/manage").content.decode()
    assert "new01" in text and "Not confirmed yet" in text and "web-servers" in text


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"name": "bad name"}, "Name:"),
        ({"name": "../../etc/x"}, "Name:"),
        ({"address": "192.0.2.1 ssh-ed25519 AAAA"}, "Address:"),
        ({"address": "evil\nexample ssh-ed25519 AAAA"}, "Address:"),
        ({"address": "-oProxyCommand=x"}, "Address:"),
        ({"user": "a" + chr(1) + "b"}, "Account:"),
        ({"user": "-oops"}, "Account:"),
        ({"group": "../hosts/web01"}, "Group:"),
        ({"key_path": "relative/key"}, "Key file:"),
        ({"key_path": "/etc/key\nmore"}, "Key file:"),
        ({"port": "99999"}, "SSH port:"),
        ({"port": "twenty"}, "SSH port:"),
        ({"python": "python3; reboot"}, "Python on the server:"),
        ({"web_roots": "relative/path"}, "Website folders:"),
        ({"prior": "150"}, "Starting estimate:"),
        ({"prior": "lots"}, "Starting estimate:"),
        ({"auth": "telepathy"}, "How it logs in:"),
        ({"python": "/usr/sbin/whatever"}, "Python on the server:"),
        ({"key_path": ""}, "Key file:"),
    ],
)
def test_a_bad_form_says_what_is_wrong_and_keeps_what_was_typed(web, unconfirmed, changes, words):
    client, _ = signed_in(web)
    before = hosts_now()
    response = client.post("/manage/adding", server_form(**changes))
    text = response.content.decode()
    assert response.status_code == 400 and words in text
    assert hosts_now().keys() == before.keys()
    assert 'value="/etc/scan-key"' in text or "key_path" in changes
    assert PASSWORD not in text
    assert records_of("added a server")[-1].outcome == "failed"


def test_no_known_hosts_line_can_be_added_through_an_address():
    from checker.inventory import Host, new_host_problems

    for address in ("a b", "a\nb", "a#b", "[a]", "a,b", "|1|x", "@revoked", "a\tb", "-x", "a/b"):
        host = Host(name="x", address=address, user="scan")
        assert [field for field, _ in new_host_problems(host)] == ["address"]
    for address in ("web.example.org", "192.0.2.1", "2001:db8::1", "::1", "fe80::1%eth0"):
        assert not new_host_problems(Host(name="x", address=address, user="scan"))
    assert not new_host_problems(Host(name="x", address=chr(252) + ".example", user="scan"))


def test_trusting_refuses_an_address_from_the_file_that_could_add_a_line(tmp_path):
    from checker.inventory import Host
    from checker.transport import HostKeyCheck, TransportError, trust_host_key

    key = asyncssh.generate_private_key("ssh-ed25519")
    check = HostKeyCheck(key.convert_to_public(), key.get_fingerprint("sha256"), "ssh-ed25519")
    host = Host(name="x", address="a ssh-ed25519 AAAA\nb", user="scan")
    with pytest.raises(TransportError):
        trust_host_key(host, check, tmp_path / "known_hosts")
    assert not (tmp_path / "known_hosts").exists()


@pytest.mark.parametrize(
    "old",
    [
        {"group": "Web Servers"},
        {"key_path": "keys/id_ed25519"},
        {"address": chr(252) + "ber.example"},
        {"user": "DOMAIN\\Jane Doe"},
    ],
)
def test_one_old_value_stops_nothing_and_a_save_keeps_it(web, unconfirmed, agent, old):
    """Written before these rules, or by hand. Pages and other servers go on working."""
    from checker.inventory import Host

    client, _ = signed_in(web)
    fields = {"address": "192.0.2.1", "user": "scan", **old}
    unconfirmed(Host(name="web01", **fields), Host(name="db01", address="192.0.2.2", user="scan"))
    assert client.get("/manage").status_code == 200
    assert client.get("/checks/new").status_code == 200
    assert client.get("/").status_code == 200
    form = page_form(client, sudo="root", auth="key" if "key_path" in old else "agent")
    assert client.post("/manage/server/change", form).status_code == 302
    host = hosts_now()["web01"]
    assert host.sudo == "root" and all(getattr(host, k) == v for k, v in old.items())


def test_the_command_line_refuses_the_same_new_values(home, capsys):
    from checker.cli import main as cli

    code = cli(["hosts", "add", "x", "--address", "a b", "--user", "scan"])
    assert code == 2 and "address" in capsys.readouterr().err


def test_a_name_with_earlier_results_takes_saying_it_is_the_same_server(web, unconfirmed):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN, host="old01")
    refused = client.post("/manage/adding", server_form(name="old01"))
    assert refused.status_code == 400 and "earlier results" in said(refused)
    assert 'name="same_server"' in said(refused)
    assert "old01" not in hosts_now()
    done = client.post("/manage/adding", server_form(name="old01", same_server="on"))
    assert done.status_code == 302 and "old01" in hosts_now()


def test_adding_a_name_in_use_says_so(web, unconfirmed):
    client, _ = signed_in(web)
    was = hosts_now()["web01"]
    response = client.post("/manage/adding", server_form(name="web01", same_server="on"))
    assert response.status_code == 400 and "already a server named" in said(response)
    assert hosts_now()["web01"] == was


def test_changing_a_server_is_confirmed_recorded_and_keeps_what_the_form_lacks(web, unconfirmed):
    from checker.evidence import Store, database_file
    from checker.inventory import Host

    client, home = signed_in(web)
    unconfirmed(Host(name="web01", address="192.0.2.1", user="scan", packs="none", prior=0.0123456))
    refused = client.post(
        "/manage/server/change", page_form(client, group="db", confirm_password="no")
    )
    assert refused.status_code == 403 and hosts_now()["web01"].group is None
    done = client.post("/manage/server/change", page_form(client, group="db"))
    assert done.status_code == 302
    host = hosts_now()["web01"]
    assert host.group == "db" and host.packs == "none", "the form has no packs field"
    assert host.prior == 0.0123456, "shown rounded, and leaving it alone doesn't change it"
    assert records_of("changed a server's settings")[-1].detail == 'Group: none to "db"'
    store = Store(database_file(home[0]))
    try:
        row = store.config_changes()[-1]
    finally:
        store.close()
    assert row["setting"] == "hosts.web01" and json.loads(row["new"]) == {"group": "db"}


def test_a_stale_form_changes_nothing_and_saving_again_can_t_undo_the_other_change(
    web, unconfirmed
):
    client, _ = signed_in(web)
    stale = page_form(client, address="192.0.2.99")
    client.post("/manage/server/change", page_form(client, group="db"))
    response = client.post("/manage/server/change", stale)
    text = said(response)
    assert response.status_code == 400 and "wasn't saved" in text
    assert hosts_now()["web01"].address == "192.0.2.1"
    assert 'value="db"' in text and 'value="192.0.2.99"' not in text, "shows it as it is now"


def test_a_bad_stale_form_stays_stale_when_it_comes_back(web, unconfirmed):
    client, _ = signed_in(web)
    stale = page_form(client)
    client.post("/manage/server/change", page_form(client, group="db"))
    version = hosts_now()["web01"].version()
    bad = client.post("/manage/server/change", {**stale, "port": "x"})
    assert bad.status_code == 400 and version in said(bad), "it's refused as stale first"


def test_leaving_a_form_alone_changes_nothing(web, unconfirmed):
    from checker.inventory import Host

    client, _ = signed_in(web)
    unconfirmed(
        Host(
            name="web01",
            address="192.0.2.1",
            user="scan",
            auth="agent",
            key_path="/k",
            web_roots=[],
        )
    )
    was = hosts_now()["web01"]
    assert client.post("/manage/server/change", page_form(client)).status_code == 302
    assert hosts_now()["web01"] == was
    assert records_of("changed a server's settings")[-1].detail == "nothing changed"


def test_a_name_cannot_be_changed_by_the_form(web, unconfirmed):
    client, _ = signed_in(web)
    client.post("/manage/server/change", page_form(client, name="other", group="db"))
    assert set(hosts_now()) == {"web01"} and hosts_now()["web01"].group == "db"


def test_removing_a_server_is_confirmed_and_keeps_its_results(web, unconfirmed):
    from checker.baseline import usable_bundles
    from checker.evidence import Store, database_file

    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    refused = client.post("/manage/server/remove", {"host": "web01", "confirm_password": "no"})
    assert refused.status_code == 403 and "web01" in hosts_now()
    done = client.post("/manage/server/remove", {"host": "web01", "confirm_password": PASSWORD})
    assert done.status_code == 302 and "web01" not in hosts_now()
    store = Store(database_file(home[0]), read_only=True)
    try:
        assert usable_bundles(store, "web01")
    finally:
        store.close()


def test_unlisted_servers_can_t_be_acted_on(web, unconfirmed, monkeypatch):
    from checker.web import manage

    def must_not(host):
        raise AssertionError(f"contacted {host}")

    monkeypatch.setattr(manage, "fetch_host_key", must_not)
    client, _ = signed_in(web)
    form = {"host": "nope", "confirm_password": PASSWORD, "pasted": "x"}
    for path in ("ask-key", "trust-key", "remove", "change", "password"):
        assert client.post(f"/manage/server/{path}", form).status_code == 400
    assert client.get("/manage/server", {"host": "nope"}).status_code == 404


def test_the_manage_pages_contact_nothing_and_need_a_login(web, unconfirmed, monkeypatch):
    from checker.web import manage

    def must_not(host):
        raise AssertionError(f"contacted {host}")

    monkeypatch.setattr(manage, "fetch_host_key", must_not)
    client, _ = web
    for path in ("/manage", "/manage/add", "/manage/server?host=web01"):
        assert client.get(path).status_code == 302
    signed_in(web)
    for path in ("/manage", "/manage/add", "/manage/server?host=web01"):
        assert client.get(path).status_code == 200


def test_hostile_values_do_nothing_on_the_manage_pages(web, unconfirmed):
    client, _ = signed_in(web)
    refused = client.post("/manage/adding", server_form(key_path="/x" + HOSTILE, name="h1"))
    assert refused.status_code == 400
    typed = client.post("/manage/adding", server_form(address=HOSTILE)).content.decode()
    for text in (refused.content.decode(), typed):
        assert "<script>alert" not in text and "<img src=x" not in text and BIDI not in text
    from checker.inventory import Host

    unconfirmed(Host(name="h1", address="192.0.2.1", user="<b>" + BIDI, key_path="/x" + HOSTILE))
    for text in (client.get("/manage/server?host=h1"), client.get("/manage")):
        shown = text.content.decode()
        assert "<script>alert" not in shown and "<b>" not in shown and BIDI not in shown


# --- Whose key is it ---


@pytest.fixture
def offered(monkeypatch):
    """The server's answer, through the real comparison and the real known_hosts file."""
    from checker.transport import HostKeyCheck, trusted_fingerprints
    from checker.web import manage

    state = {"key": asyncssh.generate_private_key("ssh-ed25519"), "asked": 0}

    async def fetch(host):
        state["asked"] += 1
        key = state["key"]
        return HostKeyCheck(
            key=key.convert_to_public(),
            fingerprint=key.get_fingerprint("sha256"),
            key_type=key.get_algorithm(),
            known_fingerprints=trusted_fingerprints(host),
        )

    monkeypatch.setattr(manage, "fetch_host_key", fetch)
    return state


def printed(key):
    return f"256 {key.get_fingerprint('sha256')} root@web01 (ED25519)"


def trust_form(pasted, **changes):
    """What step 2's paste-back form sends, with the where-from answer it carries."""
    where = "only" if changes.get("from") else "any"
    form = {"host": "web01", "pasted": pasted, "confirm_password": PASSWORD, "where": where}
    return form | changes


def trusted_now(name="web01"):
    from checker.transport import trusted_fingerprints

    return trusted_fingerprints(hosts_now()[name])


def test_asking_shows_where_to_look_and_not_the_fingerprint(web, unconfirmed, offered):
    client, _ = signed_in(web)
    response = client.post("/manage/server/ask-key", {"host": "web01"})
    text = response.content.decode()
    assert response.status_code == 200
    assert "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" in text
    assert offered["key"].get_fingerprint("sha256") not in text
    assert trusted_now() == [], "asking trusts nothing"


def test_asking_is_a_post_so_a_link_can_t_make_this_machine_connect(web, unconfirmed, offered):
    client, _ = signed_in(web)
    assert client.get("/manage/server/ask-key", {"host": "web01"}).status_code == 405
    assert offered["asked"] == 0


def test_a_key_is_trusted_only_when_what_was_pasted_matches(web, unconfirmed, offered):
    client, _ = signed_in(web)
    other = asyncssh.generate_private_key("ssh-ed25519")
    wrong = client.post("/manage/server/trust-key", trust_form(printed(other)))
    assert wrong.status_code == 400 and "not the key this server is offering" in said(wrong)
    assert offered["key"].get_fingerprint("sha256") not in said(wrong)
    assert trusted_now() == []
    failed = records_of("trusted a server's host key")[-1]
    whole = offered["key"].get_fingerprint("sha256")
    assert failed.outcome == "failed" and whole[:15] in failed.detail and whole not in failed.detail
    assert whole not in said(client.get("/activity")), "or it could be pasted from there"
    empty = client.post("/manage/server/trust-key", trust_form("yes, trust it"))
    assert empty.status_code == 400 and "doesn't contain a fingerprint" in said(empty)
    assert trusted_now() == []
    right = client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    assert right.status_code == 302
    assert trusted_now() == [offered["key"].get_fingerprint("sha256")]
    done = records_of("trusted a server's host key")[-1]
    assert done.outcome == "done" and done.detail == offered["key"].get_fingerprint("sha256")


def test_trusting_needs_the_password_before_anything_is_contacted(web, unconfirmed, offered):
    client, _ = signed_in(web)
    form = trust_form(printed(offered["key"]), confirm_password="no")
    assert client.post("/manage/server/trust-key", form).status_code == 403
    assert offered["asked"] == 0 and trusted_now() == []


def test_a_key_is_compared_with_a_fresh_answer_from_the_server(web, unconfirmed, offered):
    """A page opened earlier proves nothing about who answers now."""
    client, _ = signed_in(web)
    real = offered["key"]
    client.post("/manage/server/ask-key", {"host": "web01"})
    offered["key"] = asyncssh.generate_private_key("ssh-ed25519")
    response = client.post("/manage/server/trust-key", trust_form(printed(real)))
    assert response.status_code == 400 and trusted_now() == []


def test_a_changed_key_warns_and_takes_saying_so(web, unconfirmed, offered):
    client, _ = signed_in(web)
    first = offered["key"]
    client.post("/manage/server/trust-key", trust_form(printed(first)))
    offered["key"] = asyncssh.generate_private_key("ssh-ed25519")
    new = offered["key"]
    shown = client.post("/manage/server/ask-key", {"host": "web01"}).content.decode()
    assert "different key" in shown and first.get_fingerprint("sha256") in shown
    assert new.get_fingerprint("sha256") not in shown
    unticked = client.post("/manage/server/trust-key", trust_form(printed(new)))
    assert unticked.status_code == 400 and trusted_now() == [first.get_fingerprint("sha256")]
    done = client.post("/manage/server/trust-key", trust_form(printed(new), replace="on"))
    assert done.status_code == 302 and trusted_now() == [new.get_fingerprint("sha256")]


def test_a_key_already_trusted_needs_nothing(web, unconfirmed, offered):
    client, _ = signed_in(web)
    client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    shown = client.post("/manage/server/ask-key", {"host": "web01"}).content.decode()
    assert "nothing to do" in shown and offered["key"].get_fingerprint("sha256") in shown


def test_a_new_address_needs_its_key_confirmed_again(web, unconfirmed, offered):
    client, _ = signed_in(web)
    client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    assert "Not confirmed yet" not in server_page(client)
    client.post("/manage/server/change", page_form(client, address="192.0.2.77"))
    assert "Not confirmed yet" in server_page(client) and trusted_now() == []


def test_a_server_that_doesn_t_answer_says_so(web, unconfirmed, monkeypatch):
    from checker.transport import TransportError
    from checker.web import manage

    async def fail(host):
        raise TransportError("web01: cannot fetch the host key: refused")

    monkeypatch.setattr(manage, "fetch_host_key", fail)
    client, _ = signed_in(web)
    response = client.post("/manage/server/ask-key", {"host": "web01"})
    assert response.status_code == 400 and "couldn't be reached" in said(response)
    assert records_of("asked a server for its host key")[-1].outcome == "failed"


def test_a_damaged_known_hosts_file_is_a_plain_page(web, unconfirmed, home):
    client, _ = signed_in(web)
    (home[0] / "known_hosts").write_text("192.0.2.1 ssh-ed25519 notakey\n")
    assert "Can't be read" in said(client.get("/manage"))
    assert "can't be read" in server_page(client)
    response = client.post("/manage/server/ask-key", {"host": "web01"})
    assert response.status_code == 400 and "can't be read" in said(response)


def test_what_stops_a_check_is_in_plain_words(web, unconfirmed, monkeypatch):
    client, _ = signed_in(web)
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    unconfirmed(key_host())
    for text in (server_page(client), said(client.get("/checks/new"))):
        assert "can't reach one" in text and "SSH_AUTH_SOCK" not in text


def test_a_hostile_server_s_words_stay_out_of_the_record(web, unconfirmed, monkeypatch):
    from checker.transport import TransportError
    from checker.web import manage

    async def fail(host):
        raise TransportError(
            f"web01: cannot fetch the host key: {HOSTILE}"
        ) from asyncssh.ProtocolError(1, HOSTILE)

    monkeypatch.setattr(manage, "fetch_host_key", fail)
    client, _ = signed_in(web)
    response = client.post("/manage/server/ask-key", {"host": "web01"})
    assert response.status_code == 400 and "evil" not in said(response).split(MAIN)[1]
    assert "evil" not in records_of("asked a server for its host key")[-1].detail


def test_rules_kept_under_a_name_count_as_used_before(web, unconfirmed):
    client, home = signed_in(web)
    folder = home[0] / "whitelist" / "hosts"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "old01.yaml").write_text("rules: []\n")
    refused = client.post("/manage/adding", server_form(name="old01"))
    assert refused.status_code == 400 and "whitelist rules" in said(refused)


def test_an_unconfirmed_server_can_t_be_started_and_says_where_to_go(web, unconfirmed, agent):
    client, _ = signed_in(web)
    unconfirmed(key_host())
    text = said(client.get("/checks/new"))
    assert "identity hasn't been confirmed" in text and "/manage/server?host=web01" in text
    assert "Ready to check" not in text
    assert client.post("/checks/start", {"host": "web01"}).status_code == 400


def test_a_paste_when_already_trusted_doesn_t_read_as_trusting(web, unconfirmed, offered):
    client, _ = signed_in(web)
    client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    client.post("/manage/server/trust-key", trust_form("garbage"))
    assert records_of("trusted a server's host key")[-1].detail.endswith(": already trusted")


def test_a_server_removed_meanwhile_is_words_not_an_error_page(web, unconfirmed, monkeypatch):
    from checker.web import manage

    client, _ = signed_in(web)
    form = page_form(client)

    def gone(*args):
        raise KeyError("web01")

    monkeypatch.setattr(manage, "change", gone)
    assert client.post("/manage/server/change", form).status_code == 400


@pytest.mark.parametrize("kind", ["fifo", "dir", "big"])
def test_a_key_path_can_t_hang_or_fill_the_server(tmp_path, kind):
    from checker.transport import MOST_KEY_FILE_BYTES, read_key_file

    path = tmp_path / "key"
    if kind == "fifo":
        os.mkfifo(path)
    elif kind == "dir":
        path.mkdir()
    else:
        path.write_bytes(b"x" * (MOST_KEY_FILE_BYTES + 1))
    with pytest.raises(OSError, match="ordinary file|too big"):
        read_key_file(str(path))


def test_the_record_says_where_an_added_server_points(web, unconfirmed):
    client, _ = signed_in(web)
    client.post("/manage/adding", server_form())
    detail = records_of("added a server")[-1].detail
    assert '"192.0.2.50"' in detail and '"scan"' in detail and '"/etc/scan-key"' in detail


def test_removing_and_adding_again_leaves_every_setting_on_the_record(web, unconfirmed):
    from checker.evidence import Store, database_file

    client, home = signed_in(web)
    form = {"host": "web01", "confirm_password": PASSWORD}
    assert client.post("/manage/server/remove", form).status_code == 302
    again = server_form(name="web01", group="quiet", prior="0.01", python="/tmp/x/python3")  # noqa: S108
    assert client.post("/manage/adding", {**again, "same_server": "on"}).status_code == 302
    detail = records_of("added a server")[-1].detail
    assert detail.startswith('Group: "quiet"; Starting estimate: 0.01%; Python on the server:')
    assert '"192.0.2.1"' in records_of("removed a server")[-1].detail
    store = Store(database_file(home[0]))
    try:
        rows = store.config_changes()
    finally:
        store.close()
    assert [row["setting"] for row in rows[-2:]] == ["hosts.web01", "hosts.web01"]
    assert json.loads(rows[-1]["new"])["group"] == "quiet" and rows[-2]["new"] == "null"


def test_a_value_can_t_cut_the_record_or_pass_for_another_change(web, unconfirmed):
    client, _ = signed_in(web)
    form = page_form(
        client,
        key_path="/k2; Group: prod to prod" + "/a" * 600,
        group="prod",
        prior="0.01",
    )
    assert client.post("/manage/server/change", form).status_code == 302
    detail = records_of("changed a server's settings")[-1].detail
    assert detail.startswith('Group: none to "prod"; Starting estimate: none to 0.01%')
    assert '"/k2; Group: prod to prod' in detail and "(cut)" in detail


@pytest.mark.parametrize(
    "changes",
    [
        {"user": "scan" + chr(0x9B) + "2J"},
        {"address": "ex" + chr(0x202E) + "ample.com"},
        {"key_path": "/k" + chr(0x202E)},
        {"key_path": "/" + "a" * 4100},
    ],
)
def test_nothing_new_can_reach_a_terminal_as_control_characters(web, unconfirmed, changes):
    client, _ = signed_in(web)
    assert client.post("/manage/adding", server_form(**changes)).status_code == 400
    assert "new01" not in hosts_now()


@pytest.mark.parametrize(
    "python",
    ["python3", "python3.12", "/usr/bin/python3", "/usr/bin/python", "/usr/libexec/platform-python",
     "/usr/bin/python3.12t", "/usr/bin/pypy3"],
)  # fmt: skip
def test_the_usual_pythons_are_accepted(web, unconfirmed, python):
    client, _ = signed_in(web)
    assert client.post("/manage/adding", server_form(python=python)).status_code == 302


def test_a_stored_nul_in_a_key_path_stops_only_that_server(web, unconfirmed, agent):
    from checker.inventory import Host

    client, _ = signed_in(web)
    unconfirmed(
        Host(name="web01", address="192.0.2.1", user="s", auth="key", key_path="/k" + chr(0) + "x")
    )
    assert client.get("/checks/new").status_code == 200


def test_a_key_file_is_read_no_further_than_a_key_could_be(tmp_path):
    from checker.transport import read_key_file

    key = asyncssh.generate_private_key("ssh-ed25519")
    path = tmp_path / "key"
    path.write_bytes(key.export_private_key())
    assert read_key_file(str(path)).get_fingerprint("sha256") == key.get_fingerprint("sha256")
    with pytest.raises(asyncssh.KeyImportError):
        read_key_file("/proc/self/status")


def test_two_confirmations_at_once_can_t_replace_a_key_nobody_agreed_to(web, unconfirmed, offered):
    """Both saw an untrusted address. The second would overwrite the first with no tick."""
    from checker.transport import trust_host_key
    from checker.web import manage

    client, _ = signed_in(web)
    first = asyncssh.generate_private_key("ssh-ed25519")
    host = hosts_now()["web01"]
    real = manage.trust_host_key

    def someone_else_first(host_, check, **kwargs):
        from checker.transport import HostKeyCheck

        trust_host_key(
            host_,
            HostKeyCheck(first.convert_to_public(), first.get_fingerprint("sha256"), "ssh-ed25519"),
        )
        real(host_, check, **kwargs)

    manage.trust_host_key = someone_else_first
    try:
        response = client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    finally:
        manage.trust_host_key = real
    assert response.status_code == 400 and "just now" in said(response)
    assert trusted_now(host.name) == [first.get_fingerprint("sha256")]


def test_a_failed_removal_leaves_nothing_on_the_record(web, unconfirmed, monkeypatch):
    from checker.evidence import Store, database_file
    from checker.inventory import Host

    client, home = signed_in(web)
    unconfirmed(Host(name="web01", address="192.0.2.1", user="scan", packs="none"))
    store = Store(database_file(home[0]))
    try:
        before = len(store.config_changes())
    finally:
        store.close()

    def full_disk(*args, **kwargs):
        raise OSError(28, "No space left on device")

    form = {"host": "web01", "confirm_password": PASSWORD}
    with monkeypatch.context() as patched:  # undo() would undo the test home's setting too
        patched.setattr("checker.inventory.save_inventory", full_disk)
        assert client.post("/manage/server/remove", form).status_code == 400
    assert "web01" in hosts_now()
    store = Store(database_file(home[0]))
    try:
        assert len(store.config_changes()) == before
    finally:
        store.close()


@pytest.mark.parametrize("python", ["/usr/bin/not-python3", "not-python3", "/tmp/evilpython"])  # noqa: S108
def test_python_has_to_be_the_whole_name(web, unconfirmed, python):
    client, _ = signed_in(web)
    assert client.post("/manage/adding", server_form(python=python)).status_code == 400


def test_saving_something_else_leaves_old_odd_values_exactly_as_they_are(web, unconfirmed):
    from checker.inventory import Host

    client, _ = signed_in(web)
    was = Host(
        name="web01",
        address="192.0.2.1",
        user="scan",
        auth="key",
        group=" Web Servers ",
        key_path="/k/with space ",
        web_roots=["/srv/a ", "/srv/b"],
    )
    unconfirmed(was)
    form = page_form(client, sudo="root")
    form["web_roots"] = form["web_roots"].replace("\n", "\r\n")  # as a browser sends a text box
    assert client.post("/manage/server/change", form).status_code == 302
    assert hosts_now()["web01"] == was.model_copy(update={"sudo": "root"})


def test_a_server_removed_while_its_key_is_fetched_is_words(web, unconfirmed, monkeypatch):
    from checker.inventory import Inventory, hosts_file, save_inventory
    from checker.transport import HostKeyCheck
    from checker.web import manage

    key = asyncssh.generate_private_key("ssh-ed25519")

    async def removed_meanwhile(host):
        save_inventory(Inventory(hosts=[]), hosts_file())
        return HostKeyCheck(key.convert_to_public(), key.get_fingerprint("sha256"), "ssh-ed25519")

    monkeypatch.setattr(manage, "fetch_host_key", removed_meanwhile)
    client, _ = signed_in(web)
    response = client.post("/manage/server/ask-key", {"host": "web01"})
    assert response.status_code == 400 and "any more" in said(response)


class _FormReader(HTMLParser):
    """The change form's fields, as a browser would send them."""

    def __init__(self, action="/manage/server/change"):
        super().__init__(convert_charrefs=True)
        self.action = action
        self.fields, self.inside, self.area, self.select = {}, False, None, None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.inside = attrs.get("action") == self.action
        elif self.inside and tag == "input" and attrs.get("name"):
            if attrs.get("type") not in ("checkbox", "radio") or "checked" in attrs:
                self.fields[attrs["name"]] = attrs.get("value") or ""
        elif self.inside and tag == "textarea":
            self.area = attrs["name"]
            self.fields[self.area] = ""
        elif self.inside and tag == "select":
            self.select = attrs["name"]
        elif self.inside and tag == "option" and self.select and "selected" in attrs:
            self.fields[self.select] = attrs["value"]

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False
        elif tag == "textarea":
            self.area = None
        elif tag == "select":
            self.select = None

    def handle_data(self, data):
        if self.area:
            self.fields[self.area] += data


def form_on_the_page(client, name="web01"):
    reader = _FormReader()
    reader.feed(client.get("/manage/server", {"host": name}).content.decode())
    return {**reader.fields, "confirm_password": PASSWORD}


@pytest.mark.parametrize(
    "stored",
    [
        {"user": "DOMAIN\\Jane Doe"},
        {"web_roots": ["/srv/one", "/srv/two", "/srv/three"]},
        {"auth": "key", "key_path": "/k/" + "a" * 700},
        {"prior": 0.0123456789},
        {"user": "<b>&\\"},
        {"user": "scan" + chr(0x202E)},
        {"auth": "key", "key_path": "/k" + chr(0x9B) + "\\x"},
        {"group": "Web Servers"},
    ],
)
def test_saving_the_form_as_the_page_shows_it_changes_nothing(web, unconfirmed, stored):
    """Through the rendered page, where a display filter could change what comes back."""
    from checker.inventory import Host

    client, _ = signed_in(web)
    was = Host(**{"name": "web01", "address": "192.0.2.1", "user": "scan", **stored})
    unconfirmed(was)
    assert client.post("/manage/server/change", form_on_the_page(client)).status_code == 302
    assert hosts_now()["web01"] == was
    assert records_of("changed a server's settings")[-1].detail == "nothing changed"


# --- Threat updates and settings from a page (plan 5.13) ------------------------------------


@pytest.fixture
def team_pack(web, inventory, tmp_path, capsys):
    """A signed-in browser, and a pack in force, signed by a trusted organization key."""
    from test_pack_format import GOOD
    from test_pack_trust import Key, pack

    from checker import cli

    client, _ = signed_in(web)
    key = Key()
    assert cli.main(["packs", "trust", "add", "team", str(key.pub_file(tmp_path / "k.pub"))]) == 0

    def add(text=GOOD):
        assert cli.main(["packs", "add", str(pack(tmp_path, key, text))]) == 0
        capsys.readouterr()

    add()
    return client, add


PACK = "example-2026-10"


def config_now():
    from checker.evidence import load_config
    from checker.inventory import home as checker_home

    return load_config(checker_home())


def history_now():
    from checker.evidence import Store, database_file
    from checker.inventory import home as checker_home

    store = Store(database_file(checker_home()))
    try:
        return store.config_changes()
    finally:
        store.close()


def test_the_threat_updates_page_contacts_nothing(team_pack, monkeypatch):
    from checker.web import threat_updates

    def must_not(*args, **kwargs):
        raise AssertionError("contacted the source")

    monkeypatch.setattr(threat_updates, "pull", must_not)
    client, _ = team_pack
    text = said(client.get("/manage/threats"))
    assert PACK in text and "Get the latest" in text
    assert client.get("/manage/threats/pull").status_code == 405


def test_getting_updates_says_what_changed_and_records_only_our_words(web, inventory, monkeypatch):
    from checker.packs.pull import Pulled
    from checker.web import threat_updates

    client, _ = signed_in(web)
    done = Pulled(added=[("new-one", 2, "added")], problems=[HOSTILE], notes=[HOSTILE])
    monkeypatch.setattr(threat_updates, "pull", lambda *args: done)
    response = client.post("/manage/threats/pull", {"a": "b"})
    text = response.content.decode()
    assert response.status_code == 200 and "new-one version 2: added" in said(response)
    assert "<script>alert" not in text and BIDI not in text
    detail = records_of("asked for threat updates")[-1].detail
    assert detail == "1 added or updated, 0 withdrawn, 0 retired, 1 problems"


def test_a_failed_fetch_says_so_and_keeps_the_source_s_words_out_of_the_record(
    web, inventory, monkeypatch
):
    from checker.packs.pull import PullError
    from checker.web import threat_updates

    def fail(*args):
        raise PullError(f"https://x/ {HOSTILE}")

    monkeypatch.setattr(threat_updates, "pull", fail)
    client, _ = signed_in(web)
    response = client.post("/manage/threats/pull", {"a": "b"})
    assert response.status_code == 400 and "couldn't be fetched" in said(response)
    assert "<script>alert" not in response.content.decode()
    last = records_of("asked for threat updates")[-1]
    assert last.outcome == "failed" and "evil" not in last.detail


def test_retiring_needs_the_password_and_a_reason_and_can_be_undone(team_pack):
    from checker.inventory import home as checker_home
    from checker.packs.store import active

    client, _ = team_pack
    in_use = lambda: [s.pack.id for s in active(checker_home(), config_now().packs.trusted_keys)[0]]  # noqa: E731
    form = {"pack": PACK, "reason": "too noisy", "confirm_password": PASSWORD}
    assert (
        client.post("/manage/threats/retire", {**form, "confirm_password": "no"}).status_code == 403
    )
    assert client.post("/manage/threats/retire", {**form, "reason": "  "}).status_code == 400
    assert in_use() == [PACK]
    assert client.post("/manage/threats/retire", form).status_code == 302
    assert in_use() == []
    assert records_of("retired a threat update")[-1].detail == "too noisy"
    text = said(client.get("/manage/threats"))
    assert "Put it back" in text and "by jo: too noisy" in text
    back = {"pack": PACK, "confirm_password": PASSWORD}
    assert (
        client.post("/manage/threats/put-back", {**back, "confirm_password": "no"}).status_code
        == 403
    )
    assert client.post("/manage/threats/put-back", back).status_code == 302
    assert in_use() == [PACK] and "Put it back" not in said(client.get("/manage/threats"))


def test_only_a_pack_retired_by_hand_can_be_put_back(team_pack):
    client, _ = team_pack
    form = {"pack": PACK, "confirm_password": PASSWORD}
    assert client.post("/manage/threats/put-back", form).status_code == 400
    assert client.post("/manage/threats/put-back", {**form, "pack": "../x"}).status_code == 400


def test_a_changed_retired_file_can_t_be_put_back(team_pack):
    from checker.inventory import home as checker_home

    client, _ = team_pack
    form = {"pack": PACK, "reason": "x", "confirm_password": PASSWORD}
    client.post("/manage/threats/retire", form)
    [kept] = (checker_home() / "packs" / "retired").glob("*.yaml")
    kept.write_text(kept.read_text().replace("likelihood_ratio: 5", "likelihood_ratio: 2"))
    assert client.post("/manage/threats/put-back", form).status_code == 400
    assert "Put it back" not in said(client.get("/manage/threats")), "nothing fit to put back"


def rule_form_of(client, scope):
    reader = _FormReader("/manage/threats/rule/save")
    response = client.get("/manage/threats/rule", {"for": scope})
    assert response.status_code == 200
    reader.feed(response.content.decode())
    return {**reader.fields, "for": scope, "confirm_password": PASSWORD}


def test_the_rule_for_all_servers_is_confirmed_and_recorded(team_pack):
    client, _ = team_pack
    form = rule_form_of(client, "all")
    refused = client.post(
        "/manage/threats/rule/save", {**form, "rule_kind": "none", "confirm_password": "no"}
    )
    assert refused.status_code == 403 and config_now().packs.apply == "all"
    done = client.post("/manage/threats/rule/save", {**form, "rule_kind": "none"})
    assert done.status_code == 302 and config_now().packs.apply == "none"
    assert history_now()[-1]["setting"] == "packs.apply"
    last = records_of("changed which threat updates apply")[-1]
    assert last.target == "all" and last.detail == '"all" to "none"'


def test_a_server_s_own_rule_and_going_back_to_default(team_pack):
    client, _ = team_pack
    form = rule_form_of(client, "host:web01")
    assert form["rule_kind"] == "default"
    saved = client.post("/manage/threats/rule/save", {**form, "rule_kind": "except", "ids": PACK})
    assert saved.status_code == 302 and hosts_now()["web01"].packs == f"except: {PACK}"
    assert PACK not in said(client.get("/manage/threats")).split("Applies to it")[1]
    form = rule_form_of(client, "host:web01")
    assert (
        client.post("/manage/threats/rule/save", {**form, "rule_kind": "default"}).status_code
        == 302
    )
    assert hosts_now()["web01"].packs is None


def test_a_group_s_rule(team_pack, inventory):
    from checker.inventory import Host

    client, _ = team_pack
    inventory(Host(name="web01", address="192.0.2.1", user="s", group="prod"))
    form = rule_form_of(client, "group:prod")
    assert (
        client.post("/manage/threats/rule/save", {**form, "rule_kind": "none"}).status_code == 302
    )
    assert config_now().packs.group_apply == {"prod": "none"}
    form = rule_form_of(client, "group:prod")
    assert (
        client.post("/manage/threats/rule/save", {**form, "rule_kind": "default"}).status_code
        == 302
    )
    assert config_now().packs.group_apply == {}


@pytest.mark.parametrize(
    "scope",
    ["host:nope", "group:nope", "nonsense", "host:", "group:../x", ""],
)
def test_a_rule_only_for_what_exists(team_pack, scope):
    client, _ = team_pack
    assert client.get("/manage/threats/rule", {"for": scope}).status_code == 404
    form = {"for": scope, "rule_kind": "none", "current": "", "confirm_password": PASSWORD}
    assert client.post("/manage/threats/rule/save", form).status_code == 400


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"rule_kind": "only"}, "Tick at least one"),
        ({"rule_kind": "only", "ids": "not an id!"}, "aren't threat updates"),
        ({"rule_kind": "nonsense"}, "Choose one"),
        ({"rule_kind": "default"}, "nothing to fall back on"),
        ({"rule_kind": "none", "current": "none"}, "changed since this page opened"),
    ],
)
def test_a_bad_rule_changes_nothing(team_pack, changes, words):
    client, _ = team_pack
    form = {**rule_form_of(client, "all"), **changes}
    response = client.post("/manage/threats/rule/save", form)
    assert response.status_code == 400 and words in said(response)
    assert config_now().packs.apply == "all"


def settings_form(client):
    reader = _FormReader("/manage/settings/save")
    reader.feed(client.get("/manage/settings").content.decode())
    return {**reader.fields, "confirm_password": PASSWORD}


def test_saving_the_settings_as_the_page_shows_them_changes_nothing(web, inventory):
    client, _ = signed_in(web)
    before = len(history_now())
    assert client.post("/manage/settings/save", settings_form(client)).status_code == 302
    assert len(history_now()) == before
    assert records_of("changed settings")[-1].detail == "nothing changed"


def test_changing_settings_is_confirmed_recorded_and_all_at_once(web, inventory):
    client, _ = signed_in(web)
    form = {**settings_form(client), "retention_days": "30", "prior": "5", "web_access_logs": "on"}
    refused = client.post("/manage/settings/save", {**form, "confirm_password": "no"})
    assert refused.status_code == 403 and config_now().retention_days != 30
    assert client.post("/manage/settings/save", form).status_code == 302
    config = config_now()
    assert config.retention_days == 30 and config.prior == 0.05 and config.web_access_logs is True
    assert {row["setting"] for row in history_now()[-3:]} == {
        "retention_days",
        "prior",
        "web_access_logs",
    }
    detail = records_of("changed settings")[-1].detail
    assert "Days evidence is kept: 90 to 30" in detail and "to 5%" in detail


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"retention_days": "soon"}, "whole number"),
        ({"retention_days": "0"}, "Days evidence is kept"),
        ({"retention_days": "-1"}, "whole number"),
        ({"prior": "150"}, "above 0 and below 100"),
        ({"prior": "nan"}, "type a number"),
        ({"advisor.max_cost_per_run": "inf"}, "type a number"),
        ({"home_text": "everything"}, "choose one"),
        ({"web_access_logs": "maybe"}, "on or off"),
        ({"advisor.model": "two words"}, "name this can use"),
        ({"advisor.model": ""}, "this is needed"),
        ({"advisor.inference_geo": "a b"}, "short name in letters"),
        ({"prior": "1_0"}, "type a number"),
        ({"retention_days": "9999999"}, "100 years"),
        ({"advisor.api_key_source": "command:/bin/sh -c evil"}, "choose one"),
        ({"advisor.fallback": "model"}, "choose one"),
    ],
)
def test_a_bad_setting_changes_nothing_at_all(web, inventory, changes, words):
    client, _ = signed_in(web)
    before = config_now()
    form = {**settings_form(client), "stale_after_days": "9", **changes}
    response = client.post("/manage/settings/save", form)
    assert response.status_code == 400 and words in said(response)
    assert config_now() == before, "the good setting beside it didn't go in either"


def test_what_runs_a_command_or_sends_elsewhere_can_t_be_set_from_a_page(web, inventory):
    client, _ = signed_in(web)
    before = config_now()
    form = {
        **settings_form(client),
        "notify_command": "/bin/sh -c evil",
        "advisor.base_url": "https://evil.example/",
        "advisor.api": "openai",
        "advisor.fallback_model.base_url": "https://evil.example/",
        "advisor.fallback_model.api_key_source": "command:/bin/evil",
        "packs.source": "https://evil.example/",
        "packs.apply": "none",
        "recipients": "x",
    }
    assert client.post("/manage/settings/save", form).status_code == 302
    assert config_now() == before


def test_the_list_of_settings_on_the_page_has_nothing_dangerous_in_it():
    from checker.web.setting_forms import BY_KEY

    assert not {
        key for key in BY_KEY if "notify" in key or "base_url" in key or key.endswith("api")
    }
    assert "packs.source" not in BY_KEY and not any("fallback_model" in key for key in BY_KEY)
    offered = {value for value, _ in BY_KEY["advisor.api_key_source"].options}
    assert offered == {"env", "keyring"}


def test_a_key_command_stays_as_it_is_and_isn_t_shown(web, inventory):
    from checker.inventory import home as checker_home
    from checker.settings import change

    secret = "/usr/bin/fetch-key --token sekrit"
    change(checker_home(), "advisor.api_key_source", f"command:{secret}")
    change(checker_home(), "notify_command", "/usr/bin/tell --token sekrit")
    client, _ = signed_in(web)
    text = said(client.get("/manage/settings"))
    assert "sekrit" not in text and "set on the command line" in text
    form = {**settings_form(client), "retention_days": "30"}
    assert "advisor.api_key_source" not in form
    forged = {**form, "advisor.api_key_source": "env"}
    assert client.post("/manage/settings/save", forged).status_code == 302
    assert config_now().advisor.api_key_source == f"command:{secret}"
    assert config_now().retention_days == 30


def test_stale_settings_change_nothing_and_saving_again_can_t_undo_the_other_change(web, inventory):
    from checker.inventory import home as checker_home
    from checker.settings import change

    client, _ = signed_in(web)
    stale = {**settings_form(client), "retention_days": "30"}
    change(checker_home(), "stale_after_days", "9")
    response = client.post("/manage/settings/save", stale)
    assert response.status_code == 400 and "wasn't saved" in said(response)
    assert config_now().retention_days != 30
    assert 'value="9"' in response.content.decode(), "shows them as they are now"


def test_turning_the_advisor_on_says_what_would_leave(web, inventory):
    client, _ = signed_in(web)
    assert "placeholders" in said(client.get("/manage/settings"))
    form = {**settings_form(client), "advisor.enabled": "on"}
    assert client.post("/manage/settings/save", form).status_code == 302
    assert config_now().advisor.enabled is True


def test_the_new_pages_contact_nothing_and_need_a_login(web, inventory):
    client, _ = web
    for path in ("/manage/threats", "/manage/threats/rule?for=all", "/manage/settings"):
        assert client.get(path).status_code == 302
    for path in (
        "threats/pull",
        "threats/retire",
        "threats/put-back",
        "threats/rule/save",
        "settings/save",
    ):
        assert client.post(f"/manage/{path}", {"a": "b"}).status_code == 302


def test_text_for_a_terminal_reads_properly_on_the_pages(team_pack):
    """The display filter shows a line break as an escape, and a date as JSON."""
    client, _ = team_pack
    settings_page = client.get("/manage/settings").content.decode()
    assert "\\u000a" not in settings_page and "whitelist rules" in settings_page
    threats = said(client.get("/manage/threats"))
    assert 'published "' not in threats and "published 20" in threats


def test_settings_never_show_where_the_advisor_sends_or_a_token_in_it(web, inventory):
    from checker.inventory import home as checker_home
    from checker.settings import change

    change(checker_home(), "advisor.base_url", "https://corp.example/tenant/abcdef0123secretpath")
    client, _ = signed_in(web)
    text = said(client.get("/manage/settings"))
    assert "secretpath" not in text and "corp.example" not in text
    assert "another server" in text and "checker advise" not in text.split("Changed only")[0]


def test_with_another_server_the_key_s_source_can_t_be_chosen_from_a_page(web, inventory):
    """The keyring holds one key for every server: choosing it could send Anthropic's elsewhere."""
    from checker.inventory import home as checker_home
    from checker.settings import change

    change(checker_home(), "advisor.base_url", "https://proxy.example/")
    client, _ = signed_in(web)
    form = settings_form(client)
    assert "advisor.api_key_source" not in form and "advisor.fallback" not in form
    forged = {**form, "advisor.api_key_source": "keyring"}
    assert client.post("/manage/settings/save", forged).status_code == 302
    assert config_now().advisor.api_key_source == "env"


def pulled_page(client, monkeypatch, done=None, error=None):
    from checker.web import threat_updates

    def stand_in(*args):
        if error:
            raise error
        return done

    monkeypatch.setattr(threat_updates, "pull", stand_in)
    return client.post("/manage/threats/pull", {"a": "b"})


def test_the_latest_is_only_said_when_it_s_true(web, inventory, monkeypatch):
    from checker.packs.pull import Pulled

    client, _ = signed_in(web)
    latest = "already have the latest"
    assert latest in said(pulled_page(client, monkeypatch, Pulled()))
    text = said(pulled_page(client, monkeypatch, Pulled(problems=["no file"])))
    assert latest not in text and "Not everything could be taken" in text
    text = said(pulled_page(client, monkeypatch, Pulled(notes=["the index is 45 days old"])))
    assert latest not in text and "Not everything" not in text and "Nothing new" in text
    text = said(pulled_page(client, monkeypatch, Pulled(added=[("a-pack", 1, "already in force")])))
    assert latest in text and "What changed" not in text
    text = said(pulled_page(client, monkeypatch, Pulled(key_list=(2, 1))))
    assert latest not in text and "new list of trusted signing keys" in text


def test_a_pull_that_stops_part_way_says_what_it_already_did(web, inventory, monkeypatch):
    from checker.packs.pull import Pulled, PullError

    client, _ = signed_in(web)
    failure = PullError("index signature")
    failure.pulled = Pulled(retired_by_keys=["old-pack-v1.yaml"], key_list=(2, 1))
    response = pulled_page(client, monkeypatch, error=failure)
    text = said(response)
    assert response.status_code == 400 and "old-pack-v1.yaml is no longer used" in text
    assert "new list of trusted signing keys" in text
    last = records_of("asked for threat updates")[-1]
    assert last.outcome == "failed" and "1 retired" in last.detail


def test_a_long_rule_can_still_be_changed(team_pack):
    from checker.inventory import home as checker_home
    from checker.settings import change

    client, _ = team_pack
    long_rule = "only: " + ", ".join(f"pack-number-{n:03}" for n in range(40))
    change(checker_home(), "packs.apply", long_rule)
    form = rule_form_of(client, "all")
    assert form["current"] == long_rule
    response = client.post("/manage/threats/rule/save", {**form, "rule_kind": "all"})
    assert response.status_code == 302 and config_now().packs.apply == "all"


def test_retention_can_t_break_expiry(home, capsys):
    from checker.cli import main as cli

    assert cli(["config", "set", "retention_days", "999999"]) == 2
    assert "100 years" in capsys.readouterr().err


def test_a_pack_put_back_isn_t_listed_as_retired(team_pack):
    client, _ = team_pack
    form = {"pack": PACK, "reason": "x", "confirm_password": PASSWORD}
    client.post("/manage/threats/retire", form)
    assert "no longer in use" in said(client.get("/manage/threats"))
    client.post("/manage/threats/put-back", form)
    assert "no longer in use" not in said(client.get("/manage/threats"))


def test_damaged_files_are_words_on_every_threat_update_action(team_pack):
    from checker.evidence import config_file
    from checker.inventory import home as checker_home

    client, _ = team_pack
    good = config_file(checker_home()).read_text()
    config_file(checker_home()).write_text(good + "\nnot_a_setting: 1\n")
    form = {"pack": PACK, "reason": "x", "confirm_password": PASSWORD}
    for path, data in (
        ("/manage/threats/retire", form),
        ("/manage/threats/put-back", form),
        ("/manage/threats/pull", {"a": "b"}),
    ):
        response = client.post(path, data)
        assert response.status_code == 400 and "couldn't be read" in said(response), path
    assert client.get("/manage/threats").status_code == 503


def test_damaged_state_is_a_plain_note(team_pack):
    from checker.inventory import home as checker_home
    from checker.packs.state import read_state, write_state

    client, _ = team_pack
    state = read_state(checker_home())
    del state["packs"][PACK]["highest"]
    state["packs"][PACK]["held"] = True
    write_state(checker_home(), state)
    response = client.get("/manage/threats")
    assert response.status_code == 200 and "can't be read" in said(response)


def test_a_page_doesn_t_wait_for_a_pull_holding_the_lock(team_pack, monkeypatch):
    from checker.files import locked
    from checker.inventory import home as checker_home
    from checker.web import threat_updates

    monkeypatch.setattr(threat_updates, "_WAIT_SECONDS", 0.2)
    client, _ = team_pack
    form = {"pack": PACK, "reason": "x", "confirm_password": PASSWORD}
    with locked(checker_home() / "packs" / "state"):
        response = client.post("/manage/threats/retire", form)
    assert response.status_code == 400 and "Try again in a moment" in said(response)


def test_retiring_holds_a_pack_back_even_if_the_state_lost_its_record(team_pack):
    from checker.inventory import home as checker_home
    from checker.packs.state import read_state, write_state

    client, _ = team_pack
    state = read_state(checker_home())
    del state["packs"][PACK]
    write_state(checker_home(), state)
    form = {"pack": PACK, "reason": "x", "confirm_password": PASSWORD}
    assert client.post("/manage/threats/retire", form).status_code == 302
    assert read_state(checker_home())["packs"][PACK]["held"] is True


def test_a_refused_settings_form_stays_stale_when_it_comes_back(web, inventory, monkeypatch):
    """Someone else's change lands between the check and the page. The refused page has to keep
    the version it started from, or saving again would undo that change unseen."""
    from checker.inventory import home as checker_home
    from checker.settings import change
    from checker.web import setting_forms

    client, _ = signed_in(web)
    form = settings_form(client)

    def refused_as_someone_else_saves(base, post):
        change(checker_home(), "stale_after_days", "9")
        raise setting_forms.FormProblem("Days evidence is kept: type a whole number of days.")

    with monkeypatch.context() as patched:
        patched.setattr(setting_forms, "save", refused_as_someone_else_saves)
        bad = client.post("/manage/settings/save", {**form, "retention_days": "soon"})
    assert bad.status_code == 400
    reader = _FormReader("/manage/settings/save")
    reader.feed(bad.content.decode())
    assert reader.fields["version"] == form["version"]
    again = {**reader.fields, "retention_days": "30", "confirm_password": PASSWORD}
    retry = client.post("/manage/settings/save", again)
    assert retry.status_code == 400 and config_now().retention_days != 30
    assert config_now().stale_after_days == 9


def test_a_saved_settings_page_says_so(web, inventory):
    client, _ = signed_in(web)
    response = client.post("/manage/settings/save", settings_form(client))
    assert response["Location"] == "/manage/settings?saved=1"
    assert "Saved." in said(client.get(response["Location"]))


def test_a_rule_naming_what_isn_t_in_use_says_so(team_pack):
    from checker.inventory import home as checker_home
    from checker.settings import change

    client, _ = team_pack
    change(checker_home(), "packs.apply", "only: gone-away")
    text = said(client.get("/manage/threats"))
    assert "gone-away not in use right now" in text
    assert "Nothing" in text.split("Applies to it")[1]


def test_a_fetch_that_failed_never_says_the_latest(web, inventory, monkeypatch):
    """A failed pull still carries a result, empty, which would read as being up to date."""
    from checker.packs.pull import Pulled, PullError

    client, _ = signed_in(web)
    failure = PullError("the server answered 500")
    failure.pulled = Pulled()
    response = pulled_page(client, monkeypatch, error=failure)
    text = said(response)
    assert response.status_code == 400 and "couldn't be fetched" in text
    assert "already have the latest" not in text and "What changed" not in text


def test_a_failed_fetch_doesn_t_show_the_source_s_address(web, inventory, monkeypatch):
    from checker.inventory import home as checker_home
    from checker.packs.pull import Pulled, PullError
    from checker.settings import change

    source = "https://mirror.example/SeCrEtToken/"
    change(checker_home(), "packs.source", source)
    client, _ = signed_in(web)
    failure = PullError(f"{source}keys.yaml: the server answered 500")
    failure.pulled = Pulled(problems=[f"a pack: {source}packs/x: the server answered 500"])
    text = said(pulled_page(client, monkeypatch, error=failure))
    assert "SeCrEtToken" not in text and "the source: the server answered 500" in text


def test_a_failure_part_way_doesn_t_claim_nothing_changed(web, inventory, monkeypatch):
    from checker.packs.pull import Pulled

    client, _ = signed_in(web)
    failure = OSError(28, "No space left on device")
    failure.pulled = Pulled(added=[("a-pack", 1, "added")])
    text = said(pulled_page(client, monkeypatch, error=failure))
    assert "nothing was changed" not in text and "a-pack version 1: added" in text


def test_with_another_server_redaction_and_geography_stay_with_the_owner(web, inventory):
    from checker.inventory import home as checker_home
    from checker.settings import change

    change(checker_home(), "advisor.base_url", "https://llm.example/")
    client, _ = signed_in(web)
    form = settings_form(client)
    assert "advisor.redaction" not in form and "advisor.inference_geo" not in form
    forged = {**form, "advisor.redaction": "none"}
    assert client.post("/manage/settings/save", forged).status_code == 302
    assert config_now().advisor.redaction == "pseudonymize"


def test_the_command_line_holds_back_a_pack_whose_record_was_lost(team_pack, capsys):
    from checker import cli
    from checker.inventory import home as checker_home
    from checker.packs.state import read_state, write_state

    state = read_state(checker_home())
    del state["packs"][PACK]
    write_state(checker_home(), state)
    assert cli.main(["packs", "retire", PACK, "--reason", "x"]) == 0
    assert read_state(checker_home())["packs"][PACK]["held"] is True


def test_a_note_about_a_pack_held_back_reads_as_a_sentence(web, inventory, monkeypatch):
    from checker.packs.pull import Pulled

    client, _ = signed_in(web)
    note = "a-pack: the pack was retired here by hand: `checker packs add` brings it back"
    text = said(pulled_page(client, monkeypatch, Pulled(notes=[note])))
    assert (
        "retired here by hand: put it back on this page" in text and "packs add` brings" not in text
    )


@pytest.mark.parametrize("scope", ["all", "group:prod", "host:web01"])
def test_a_stale_rule_is_refused_at_the_write_for_every_scope(team_pack, inventory, scope):
    from checker.inventory import Host

    client, _ = team_pack
    inventory(Host(name="web01", address="192.0.2.1", user="s", group="prod"))
    form = rule_form_of(client, scope)
    assert (
        client.post("/manage/threats/rule/save", {**form, "rule_kind": "none"}).status_code == 302
    )
    stale = {**form, "rule_kind": "all"}
    response = client.post("/manage/threats/rule/save", stale)
    assert response.status_code == 400 and "changed since this page opened" in said(response)
    settings = config_now().packs
    now = {
        "all": settings.apply,
        "group:prod": settings.group_apply.get("prod"),
        "host:web01": hosts_now()["web01"].packs,
    }
    assert now[scope] == "none"


def test_the_check_of_a_rule_is_made_under_the_lock_that_writes_it(home):
    from checker.settings import ConfigChangedMeanwhile, change

    change(home[0], "packs.apply", "none")
    with pytest.raises(ConfigChangedMeanwhile):
        change(home[0], "packs.apply", "all", "all")


def test_a_long_source_s_address_stays_off_the_page_when_an_error_cuts_it(
    web, inventory, monkeypatch
):
    from checker.inventory import home as checker_home
    from checker.packs.pull import PullError
    from checker.settings import change

    source = "https://mirror.example/SeCrEtToken/" + "x" * 300 + "/"
    change(checker_home(), "packs.source", source)
    client, _ = signed_in(web)
    failure = PullError(f"{(source + 'keys.yaml')[:200]}: the server answered 500")
    text = said(pulled_page(client, monkeypatch, error=failure))
    assert "SeCrEtToken" not in text and "the server answered 500" in text


@pytest.mark.parametrize("damage", ["not_a_setting: 1\n", ": : not yaml {\n"])
def test_retiring_on_the_command_line_works_with_a_damaged_config(team_pack, capsys, damage):
    from checker import cli
    from checker.evidence import config_file
    from checker.inventory import home as checker_home

    path = config_file(checker_home())
    path.write_text(path.read_text() + damage)
    assert cli.main(["packs", "retire", PACK, "--reason", "x"]) == 0
    assert "Retired" in capsys.readouterr().out


def test_a_redirect_s_address_stays_off_the_page_too(web, inventory, monkeypatch):
    from checker.packs.pull import PullError

    client, _ = signed_in(web)
    failure = PullError("refused a redirect to http://mirror.example/SeCrEtToken/keys.yaml")
    text = said(pulled_page(client, monkeypatch, error=failure))
    assert "SeCrEtToken" not in text and "refused a redirect to the source" in text


def test_a_group_s_invisible_characters_don_t_reach_the_form(web, unconfirmed):
    from checker.inventory import Host

    client, _ = signed_in(web)
    unconfirmed(Host(name="web01", address="192.0.2.1", user="s", group="a" + BIDI + "b"))
    for path in ("/manage/add", "/manage/server?host=web01"):
        assert BIDI not in client.get(path).content.decode()


# --- The daily check and deleting evidence from a page (plan 5.13) --------------------------


class _Ran:
    def __init__(self, stdout="", returncode=0, stderr=""):
        self.stdout, self.returncode, self.stderr = stdout, returncode, stderr


@pytest.fixture
def timer(monkeypatch, tmp_path):
    """Never this machine's real timer: a home of its own, and a stand-in for its commands."""
    state = {"ran": [], "active": None, "linger": "Linger=yes", "fail": None}

    def run(command, **kwargs):
        state["ran"].append(command)
        if state["fail"] and command[-1].endswith(".timer") and "enable" in command:
            if isinstance(state["fail"], OSError):
                raise state["fail"]
            return _Ran(returncode=1, stderr=state["fail"])
        if "is-active" in command:
            if state["active"] is not None:
                return _Ran(stdout=state["active"])
            return _Ran(stdout="active" if state["unit"].exists() else "inactive")
        if command[0] == "loginctl":
            return _Ran(stdout=state["linger"])
        return _Ran()

    monkeypatch.setattr("subprocess.run", run)
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "user" / ".config"))
    state["unit"] = tmp_path / "user" / ".config" / "systemd" / "user" / "compromise-checker.timer"
    return state


def starts(ran):
    return [c for c in ran if "enable" in c or "disable" in c or "daemon-reload" in c]


def test_the_daily_check_page_starts_nothing(web, inventory, timer):
    client, _ = signed_in(web)
    text = said(client.get("/manage/schedule"))
    assert "No daily check is set up" in text and not starts(timer["ran"])
    assert not timer["unit"].exists()
    assert client.get("/manage/schedule/save").status_code == 405


def test_setting_the_daily_check_is_confirmed_and_recorded(web, inventory, timer):
    client, _ = signed_in(web)
    form = {"at": "02:15", "confirm_password": PASSWORD}
    assert (
        client.post("/manage/schedule/save", {**form, "confirm_password": "no"}).status_code == 403
    )
    assert not timer["unit"].exists() and not starts(timer["ran"])
    assert client.post("/manage/schedule/save", form).status_code == 302
    assert "OnCalendar=*-*-* 02:15:00" in timer["unit"].read_text()
    assert ["systemctl", "--user", "enable", "--now", "compromise-checker.timer"] in timer["ran"]
    assert records_of("set the daily check")[-1].detail == "every day at 02:15"
    assert "A daily check runs at 02:15" in said(client.get("/manage/schedule"))


@pytest.mark.parametrize("at", ["soon", "25:00", "", "3", "12:99"])
def test_a_bad_time_sets_nothing(web, inventory, timer, at):
    client, _ = signed_in(web)
    response = client.post("/manage/schedule/save", {"at": at, "confirm_password": PASSWORD})
    assert response.status_code == 400 and "Type a time of day" in said(response)
    assert not timer["unit"].exists()


def test_stopping_the_daily_check_is_confirmed_and_recorded(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    assert client.post("/manage/schedule/stop", {"confirm_password": "no"}).status_code == 403
    assert timer["unit"].exists()
    assert client.post("/manage/schedule/stop", {"confirm_password": PASSWORD}).status_code == 302
    assert not timer["unit"].exists()
    assert records_of("stopped the daily check")[-1].detail == "stopped"
    assert "No daily check is set up" in said(client.get("/manage/schedule"))


def test_a_timer_that_can_t_start_says_so(web, inventory, timer):
    client, _ = signed_in(web)
    form = {"at": "02:15", "confirm_password": PASSWORD}
    timer["fail"] = "Failed to connect to bus " + HOSTILE
    response = client.post("/manage/schedule/save", form)
    text = response.content.decode()
    assert response.status_code == 400 and "couldn" in text and "connect to bus" in text
    assert "<script>alert" not in text and BIDI not in text
    assert records_of("set the daily check")[-1].outcome == "failed"
    timer["fail"] = FileNotFoundError(2, "No such file or directory")
    assert client.post("/manage/schedule/save", form).status_code == 400


def test_a_timer_that_isn_t_running_is_said_plainly(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["active"] = "inactive"
    assert "isn't running, so it won't happen" in said(client.get("/manage/schedule"))
    timer["active"], timer["linger"] = "active", "Linger=no"
    assert "only while someone is logged in" in said(client.get("/manage/schedule"))


def test_the_daily_check_lists_servers_it_can_t_reach(web, unconfirmed, timer):
    from checker.inventory import Host

    client, _ = signed_in(web)
    unconfirmed(Host(name="db01", address="192.0.2.2", user="s", auth="password"))
    text = said(client.get("/manage/schedule"))
    assert "db01" in text and "needs a password typed" in text and "hasn't been confirmed" in text


def stored(home, name, days_ago):
    """A check filed where a real one is, so a purge finds its files, and worked out, so the first
    becomes the baseline."""
    from test_purge import add

    add(home, name, days_ago)
    return analyze(home[1], "web01", identity_of(home), home[3].recipients, name)


def bundles_of(home, host="web01"):
    from checker.evidence import Store, database_file

    store = Store(database_file(home[0]), read_only=True)
    try:
        return [row["id"] for row in store.bundles(host)]
    finally:
        store.close()


def purge_form(client, **query):
    response = client.get("/manage/delete", query)
    assert response.status_code == 200
    reader = _FormReader("/manage/delete/confirm")
    reader.feed(response.content.decode())
    return {**reader.fields, "word": "purge", "confirm_password": PASSWORD}


ONE_SERVER = {"what": "host", "host": "web01"}


def test_the_delete_page_shows_what_would_go_and_deletes_nothing(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    stored(home, "b2", 2)
    assert "What this would delete" not in said(client.get("/manage/delete"))
    text = said(client.get("/manage/delete", ONE_SERVER))
    assert "2 checks" in text and "All of web01's evidence goes" in text
    assert sorted(bundles_of(home)) == ["b1", "b2"]


def test_deleting_needs_the_password_and_the_word_and_is_recorded(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    for wrong, status in (
        ({"confirm_password": "no"}, 403),
        ({"word": "yes"}, 400),
        ({"word": ""}, 400),
    ):
        assert client.post("/manage/delete/confirm", {**form, **wrong}).status_code == status
        assert bundles_of(home) == ["b1"]
    response = client.post("/manage/delete/confirm", form)
    assert response.status_code == 200 and "Deleted 1 check" in said(response)
    assert bundles_of(home) == []
    last = records_of("deleted stored evidence")[-1]
    assert last.target == "web01" and last.outcome == "done" and "1 checks" in last.detail
    assert home[1].purges(), "the tool's own record of it stays"


def test_only_what_was_shown_is_deleted(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    stored(home, "b2", 2)
    response = client.post("/manage/delete/confirm", form)
    assert response.status_code == 400 and "changed since you looked" in said(response)
    assert sorted(bundles_of(home)) == ["b1", "b2"]


def test_expiry_keeps_a_listed_server_s_baseline_and_says_so(web, inventory):
    from checker.inventory import home as checker_home
    from checker.settings import change

    client, home = signed_in(web)
    stored(home, "b1", 30)
    stored(home, "b0", 20)
    stored(home, "b2", 2)
    change(checker_home(), "retention_days", "10")
    text = said(client.get("/manage/delete", {"what": "expired"}))
    assert "web01's current baseline stays" in text and "1 check</strong>" in text
    form = purge_form(client, what="expired")
    assert client.post("/manage/delete/confirm", form).status_code == 200
    assert sorted(bundles_of(home)) == ["b1", "b2"]


def test_expiry_won_t_run_with_no_servers_listed(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    inventory()
    assert "no servers in the list" in said(client.get("/manage/delete", {"what": "expired"}))
    form = {"what": "expired", "word": "purge", "sight": "x", "confirm_password": PASSWORD}
    assert client.post("/manage/delete/confirm", form).status_code == 400
    assert bundles_of(home) == ["b1"]


def test_deleting_part_of_a_server_warns_that_its_baseline_goes(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    stored(home, "b2", 2)
    query = {"what": "before", "before": "2100-01-01"}
    assert "All of web01" in said(client.get("/manage/delete", query))
    from checker.evidence import Store, database_file

    store = Store(database_file(home[0]), read_only=True)
    try:
        middle = store.bundle("b2")["started_at"]
    finally:
        store.close()
    text = said(client.get("/manage/delete", {"what": "before", "before": middle}))
    assert "baseline goes too" in text and "1 check</strong>" in text


@pytest.mark.parametrize(
    ("query", "words"),
    [
        ({"what": "host", "host": "nobody"}, "no stored evidence"),
        ({"what": "before"}, "Choose a date"),
        ({"what": "before", "before": "soon"}, "Choose a date"),
        ({"what": "nonsense"}, "Choose what to delete"),
    ],
)
def test_what_can_t_be_asked_says_so_and_deletes_nothing(web, inventory, query, words):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    assert words in said(client.get("/manage/delete", query))
    form = {**query, "word": "purge", "sight": "x", "confirm_password": PASSWORD}
    response = client.post("/manage/delete/confirm", form)
    assert response.status_code == 400 and words in said(response)
    assert bundles_of(home) == ["b1"]


def test_nothing_is_deleted_while_a_check_runs(web, inventory, monkeypatch):
    from checker.inventory import home as checker_home
    from checker.schedule import run_lock
    from checker.web import runs

    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    with run_lock(checker_home()):  # a scheduled one, or the command line's
        response = client.post("/manage/delete/confirm", form)
    assert response.status_code == 400 and "A check is running" in said(response)
    with monkeypatch.context() as patched:  # one from a page
        patched.setitem(runs._running, 999, object())
        response = client.post("/manage/delete/confirm", form)
    assert response.status_code == 400 and "A check is running" in said(response)
    assert bundles_of(home) == ["b1"]


def test_files_that_can_t_be_deleted_are_said(web, inventory, monkeypatch):
    from checker import purge
    from checker.web import purging

    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    real = purge.execute

    def partly(store, base, chosen):
        outcome = real(store, base, chosen)
        outcome.failed.append((Path("/x"), "read-only"))
        return outcome

    monkeypatch.setattr(purging, "execute", partly)
    response = client.post("/manage/delete/confirm", form)
    assert response.status_code == 200 and "1 file couldn't be deleted" in said(response)


def test_the_new_action_pages_need_a_login(web, inventory):
    client, _ = web
    for path in ("/manage/schedule", "/manage/delete"):
        assert client.get(path).status_code == 302
    for path in ("/manage/schedule/save", "/manage/schedule/stop", "/manage/delete/confirm"):
        assert client.post(path, {"a": "b"}).status_code == 302
        assert client.get(path).status_code in (302, 405)


def test_a_timer_that_fails_to_start_leaves_nothing_saying_it_runs(web, inventory, timer):
    client, _ = signed_in(web)
    timer["fail"] = "Failed to connect to bus: No medium found"
    response = client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    text = said(response)
    assert response.status_code == 400 and "own systemd isn't running" in text
    assert not timer["unit"].exists()
    assert "No daily check is set up" in said(client.get("/manage/schedule"))


def test_a_failed_change_of_time_keeps_the_timer_it_had(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["fail"] = "busy"
    assert (
        client.post(
            "/manage/schedule/save", {"at": "05:00", "confirm_password": PASSWORD}
        ).status_code
        == 400
    )
    assert "02:15" in timer["unit"].read_text()


def test_a_timer_that_can_t_be_read_isn_t_said_to_run(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["active"] = ""
    text = said(client.get("/manage/schedule"))
    assert "can't tell whether" in text and "A daily check runs at" not in text


def test_stopping_a_timer_that_won_t_stop_says_so_and_keeps_its_files(
    web, inventory, timer, monkeypatch
):
    import subprocess

    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    real = subprocess.run

    def refusing(command, **kwargs):
        if "disable" in command:
            return _Ran(returncode=1, stderr="Failed to connect to bus")
        return real(command, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr("subprocess.run", refusing)
        response = client.post("/manage/schedule/stop", {"confirm_password": PASSWORD})
    assert response.status_code == 400 and "wasn't stopped" in said(response)
    assert timer["unit"].exists()
    assert records_of("stopped the daily check")[-1].outcome == "failed"


def test_a_timer_of_another_home_is_said_and_left_alone(web, inventory, timer):
    client, _ = signed_in(web)
    timer["unit"].parent.mkdir(parents=True)
    timer["unit"].write_text("[Timer]\nOnCalendar=*-*-* 02:15:00\n")
    timer["unit"].with_suffix(".service").write_text(
        "[Service]\nEnvironment=CHECKER_HOME=/srv/other\n"
    )
    text = said(client.get("/manage/schedule"))
    assert "another copy of this tool" in text and "A daily check runs" not in text
    for path, form in (("save", {"at": "04:00"}), ("stop", {})):
        response = client.post(f"/manage/schedule/{path}", {**form, "confirm_password": PASSWORD})
        assert response.status_code == 400
    assert "02:15" in timer["unit"].read_text()


@pytest.mark.parametrize(
    "line",
    ["OnCalendar=daily", "OnCalendar=Mon *-*-* 02:15:00",
     "#OnCalendar=*-*-* 02:15:00\nOnBootSec=1h",
     "OnCalendar=*-*-* 02:15:00\nOnCalendar=*-*-* 09:00:00",
     "OnCalendar=*-*-* 02:15:00\n  OnBootSec=1h"],
)  # fmt: skip
def test_a_timer_changed_by_hand_isn_t_given_a_time_it_doesn_t_have(web, inventory, timer, line):
    from checker.inventory import home as checker_home

    client, _ = signed_in(web)
    timer["unit"].parent.mkdir(parents=True)
    timer["unit"].write_text(f"[Timer]\n{line}\n")
    timer["unit"].with_suffix(".service").write_text(f"Environment=CHECKER_HOME={checker_home()}\n")
    text = said(client.get("/manage/schedule"))
    assert "A daily check runs at" not in text and "set up by hand" in text


def test_the_list_uses_the_timer_s_agent_not_the_web_server_s(web, unconfirmed, timer, monkeypatch):
    from checker.inventory import home as checker_home

    client, _ = signed_in(web)
    unconfirmed(key_host())
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/web-server-agent")  # noqa: S108
    timer["unit"].parent.mkdir(parents=True)
    timer["unit"].write_text("OnCalendar=*-*-* 02:15:00\n")
    timer["unit"].with_suffix(".service").write_text(f"Environment=CHECKER_HOME={checker_home()}\n")
    assert "can't reach one" in said(client.get("/manage/schedule"))
    timer["unit"].with_suffix(".service").write_text(
        f"Environment=CHECKER_HOME={checker_home()}\nEnvironment=SSH_AUTH_SOCK=/run/agent\n"
    )
    assert "can't reach one" not in said(client.get("/manage/schedule"))


def test_a_timer_error_shows_once_filtered_and_on_one_line(web, inventory, timer):
    client, _ = signed_in(web)
    timer["fail"] = "C:\\x bad\nHint: second line"
    response = client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    text = said(response)
    assert "C:\\\\x bad Hint: second line" in text and "\\u000a" not in text


def test_a_damaged_list_of_servers_is_words_on_every_new_action(web, inventory, timer):
    from checker.inventory import hosts_file

    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    hosts_file().write_text("hosts: [not: right\n")
    for path, data in (
        ("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD}),
        ("/manage/delete/confirm", form),
    ):
        assert client.post(path, data).status_code == 400, path
    assert bundles_of(home) == ["b1"] and not timer["unit"].exists()


def test_the_record_names_every_server_when_every_server_s_went(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, what="before", before="2100-01-01", host="web01")
    assert "host" not in form or form["host"] == ""
    assert client.post("/manage/delete/confirm", {**form, "host": "web01"}).status_code == 200
    assert records_of("deleted stored evidence")[-1].target == "every server, before 2100-01-01"


def test_what_goes_can_t_grow_without_being_shown_again(web, inventory):
    from checker.purge import plan as real_plan
    from checker.web import purging

    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)

    def with_another_report(store, base, *args, **kwargs):
        chosen = real_plan(store, base, *args, **kwargs)
        chosen.digests[Path("/x/report.html")] = "abc"
        return chosen

    original = purging.purge_plan
    purging.purge_plan = with_another_report
    try:
        response = client.post("/manage/delete/confirm", form)
    finally:
        purging.purge_plan = original
    assert response.status_code == 400 and "changed since you looked" in said(response)
    assert bundles_of(home) == ["b1"]


def test_emptying_a_server_says_what_its_next_check_means(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    text = said(client.get("/manage/delete", ONE_SERVER))
    assert "Its next check becomes the new baseline" in text


def test_a_server_emptied_is_forgotten_by_the_last_run_s_memory(web, inventory):
    from checker.schedule import load_state, save_state

    client, home = signed_in(web)
    stored(home, "b1", 30)
    state = {
        "hosts": {"web01": {"findings": ["user:toor"]}, "db01": {"findings": []}},
        "pending": ["web01: new critical", "db01: something"],
    }
    save_state(home[0], state, home[3].recipients)
    assert (
        client.post("/manage/delete/confirm", purge_form(client, **ONE_SERVER)).status_code == 200
    )
    kept = load_state(home[0], identity_of(home))
    assert set(kept["hosts"]) == {"db01"}
    assert kept["pending"] == ["web01: new critical", "db01: something"], "news nobody has had"


def test_a_choice_without_a_kind_says_so(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    assert "Choose what to delete" in said(client.get("/manage/delete", {"host": "web01"}))
    assert "Choose a server" in said(client.get("/manage/delete", {"what": "host"}))


@pytest.fixture
def mac(monkeypatch, tmp_path):
    """launchctl's answers, by what it's asked. Stand-ins: nothing here has run on a real Mac."""
    state = {"ran": [], "bootstrap": 0, "print": 0}

    def run(command, **kwargs):
        state["ran"].append(command)
        if command[:2] == ["launchctl", "bootstrap"]:
            code = (
                state["bootstrap"].pop(0)
                if isinstance(state["bootstrap"], list)
                else state["bootstrap"]
            )
            return _Ran(returncode=code, stderr="in progress" if code else "")
        if command[:2] == ["launchctl", "print"]:
            return _Ran(returncode=state["print"])
        return _Ran()

    monkeypatch.setattr("subprocess.run", run)
    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    from checker import schedule

    monkeypatch.setattr(schedule.time, "sleep", lambda seconds: None)
    return state


def test_a_failed_change_on_a_mac_loads_the_old_timer_again(web, inventory, mac):
    client, _ = signed_in(web)
    form = {"at": "02:15", "confirm_password": PASSWORD}
    assert client.post("/manage/schedule/save", form).status_code == 302
    mac["ran"].clear()
    mac["bootstrap"] = [1, 1, 1, 1, 1, 0]
    response = client.post("/manage/schedule/save", {**form, "at": "05:00"})
    assert response.status_code == 400
    bootstraps = [c for c in mac["ran"] if c[:2] == ["launchctl", "bootstrap"]]
    assert len(bootstraps) == 6, "five tries, then the old one again"
    assert "A daily check runs at 02:15" in said(client.get("/manage/schedule"))


def test_a_mac_timer_that_isn_t_loaded_is_said_plainly(web, inventory, mac):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    mac["print"] = 113
    assert "isn't running, so it won't happen" in said(client.get("/manage/schedule"))
    mac["print"] = 5
    text = said(client.get("/manage/schedule"))
    assert "can't tell whether" in text and "A daily check runs at" not in text


@pytest.mark.parametrize(
    ("ours", "written", "other"),
    [
        ("/srv/a", "/srv/ab", True),
        ("/home/x/.config/checker", "/home/x/.config/checker-staging", True),
        ("/srv/100%", "/srv/100%", False),
        ("/srv/with space", "/srv/with space", False),
        ("/srv/a", "/srv/a", False),
    ],
)
def test_whose_timer_it_is_comes_from_its_home_exactly(tmp_path, monkeypatch, ours, written, other):
    from checker import schedule

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "user" / ".config"))
    units = schedule.systemd_units((2, 15), {"CHECKER_HOME": written})
    folder = tmp_path / "user" / ".config" / "systemd" / "user"
    folder.mkdir(parents=True)
    for name, text in units.items():
        (folder / name).write_text(text)
    assert schedule.timer_of_another_home(Path(ours)) is other
    assert schedule.timer_time(Path(ours)) == "02:15"


def test_whose_timer_it_is_with_a_symlink_or_nothing_to_read(tmp_path, monkeypatch):
    from checker import schedule

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "user" / ".config"))
    real = tmp_path / "real"
    real.mkdir()
    (tmp_path / "link").symlink_to(real)
    folder = tmp_path / "user" / ".config" / "systemd" / "user"
    folder.mkdir(parents=True)
    service = folder / "compromise-checker.service"
    service.write_text(f"Environment=CHECKER_HOME={tmp_path / 'link'}\n")
    assert schedule.timer_of_another_home(real) is False
    service.write_text("")
    assert schedule.timer_of_another_home(real) is False, "not locked out by an empty file"


def test_a_failure_writing_a_file_puts_them_all_back(web, inventory, timer, monkeypatch):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    real = Path.write_bytes

    def fails_on_the_timer(self, data):
        if self.suffix == ".timer" and b"05:00" in data:
            raise OSError(28, "No space left on device")
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", fails_on_the_timer)
    response = client.post("/manage/schedule/save", {"at": "05:00", "confirm_password": PASSWORD})
    monkeypatch.setattr(Path, "write_bytes", real)
    text = said(response)
    assert response.status_code == 400 and "put back as they were" in text and "No space" in text
    assert "02:15" in timer["unit"].read_text()


def test_stale_files_can_be_cleared_with_no_timer_to_stop(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["unit"].unlink()
    timer["ran"].clear()
    assert client.post("/manage/schedule/stop", {"confirm_password": PASSWORD}).status_code == 302
    assert not timer["unit"].with_suffix(".service").exists()
    assert [c for c in timer["ran"] if "disable" in c], "it may still be loaded"


def test_stopped_is_stopped_even_if_tidying_up_fails(web, inventory, timer, monkeypatch):
    import subprocess

    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    real = subprocess.run

    def hangs_on_reload(command, **kwargs):
        if "daemon-reload" in command:
            raise subprocess.TimeoutExpired(command, 60)
        return real(command, **kwargs)

    monkeypatch.setattr("subprocess.run", hangs_on_reload)
    assert client.post("/manage/schedule/stop", {"confirm_password": PASSWORD}).status_code == 302
    assert records_of("stopped the daily check")[-1].detail == "stopped"


def test_busy_isn_t_read_as_a_missing_session(web, inventory, timer):
    client, _ = signed_in(web)
    timer["fail"] = "Device or resource busy"
    response = client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    assert "logged-in session" not in said(response) and "busy" in said(response)


def test_newer_systemd_s_words_for_no_session_are_read_too(web, inventory, timer):
    client, _ = signed_in(web)
    timer["fail"] = "Failed to connect to user scope bus via local transport: No such file"
    response = client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    assert "own systemd isn't running" in said(response)


def test_another_home_s_timer_offers_nothing_to_save(web, inventory, timer):
    client, _ = signed_in(web)
    timer["unit"].parent.mkdir(parents=True)
    timer["unit"].write_text("OnCalendar=*-*-* 02:15:00\n")
    timer["unit"].with_suffix(".service").write_text("Environment=CHECKER_HOME=/srv/other\n")
    text = said(client.get("/manage/schedule"))
    assert "Each day it checks" not in text and "/manage/schedule/save" not in text


def test_the_command_line_won_t_purge_during_a_run(home, capsys):
    from test_purge import add

    from checker import cli
    from checker.schedule import run_lock

    add(home, "b1", 30)
    with run_lock(home[0]):
        assert cli.main(["purge", "web01", "--yes"]) == 1
        assert "in progress" in capsys.readouterr().err
        assert cli.main(["purge", "web01", "--dry-run"]) == 0, "looking is fine"
    assert home[1].bundles("web01")


def test_no_false_warning_when_nothing_was_emptied(home, capsys, monkeypatch):
    from test_purge import add

    from checker import cli, schedule

    add(home, "b1", 30)
    add(home, "b2", 2)

    def must_not(*args):
        raise AssertionError("nothing was emptied")

    monkeypatch.setattr(schedule, "forget_hosts", must_not)
    assert (
        cli.main(
            [
                "purge",
                "--before",
                (__import__("test_purge").NOW - timedelta(days=10)).isoformat(),
                "--yes",
            ]
        )
        == 0
    )
    assert "memory" not in capsys.readouterr().err


def test_the_record_s_date_is_what_the_plan_used(web, inventory):
    from checker.web.purging import named

    assert named({"what": "host", "host": "db02", "before": "   "}) == "db02"


def test_a_failed_save_doesn_t_switch_on_a_timer_that_was_off(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["active"] = "inactive"
    timer["ran"].clear()
    timer["fail"] = "busy"
    assert (
        client.post(
            "/manage/schedule/save", {"at": "05:00", "confirm_password": PASSWORD}
        ).status_code
        == 400
    )
    enables = [c for c in timer["ran"] if "enable" in c]
    assert len(enables) == 1, "only the attempt that failed, not one to put it back"
    assert "02:15" in timer["unit"].read_text()


def test_a_failed_save_puts_back_a_timer_that_was_on(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["ran"].clear()
    timer["fail"] = "busy"
    client.post("/manage/schedule/save", {"at": "05:00", "confirm_password": PASSWORD})
    assert len([c for c in timer["ran"] if "enable" in c]) == 2


def test_a_write_failure_asks_nothing_of_the_scheduler(web, inventory, timer, monkeypatch):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["active"] = "inactive"
    timer["ran"].clear()
    real = Path.write_bytes

    def full(self, data):
        if b"05:00" in data or b"[Service]" in data:
            raise OSError(28, "No space left on device")
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", full)
    client.post("/manage/schedule/save", {"at": "05:00", "confirm_password": PASSWORD})
    monkeypatch.setattr(Path, "write_bytes", real)
    assert not starts(timer["ran"])


def test_only_one_change_to_the_timer_at_a_time(web, inventory, timer):
    from checker import schedule
    from checker.files import locked

    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    original = schedule.TIMER_LOCK_SECONDS
    schedule.TIMER_LOCK_SECONDS = 0.1
    try:
        with locked(timer["unit"].parent / "compromise-checker"):
            for path, form in (("save", {"at": "05:00"}), ("stop", {})):
                response = client.post(
                    f"/manage/schedule/{path}", {**form, "confirm_password": PASSWORD}
                )
                assert response.status_code == 400 and "try again" in said(response)
    finally:
        schedule.TIMER_LOCK_SECONDS = original
    assert "02:15" in timer["unit"].read_text()


def test_a_timer_still_loaded_with_its_files_gone_can_be_stopped(web, inventory, timer):
    client, _ = signed_in(web)
    client.post("/manage/schedule/save", {"at": "02:15", "confirm_password": PASSWORD})
    timer["unit"].unlink()
    timer["unit"].with_suffix(".service").unlink()
    timer["active"] = "active"
    text = said(client.get("/manage/schedule"))
    assert "No daily check is set up" not in text and "Stop the daily check" in text
    timer["ran"].clear()
    assert client.post("/manage/schedule/stop", {"confirm_password": PASSWORD}).status_code == 302
    assert [c for c in timer["ran"] if "disable" in c]
    assert records_of("stopped the daily check")[-1].detail == "stopped"


@pytest.mark.parametrize(
    ("line", "other"),
    [
        ('Environment="SSH_AUTH_SOCK=/run/agent" "CHECKER_HOME=/srv/other"', True),
        ('Environment="SSH_AUTH_SOCK=/run/agent" "CHECKER_HOME=/srv/ours"', False),
        ("  Environment=CHECKER_HOME=/srv/other", True),
        (
            "Environment=CHECKER_HOME=/srv/ours\nEnvironment=\nEnvironment=CHECKER_HOME=/srv/other",
            True,
        ),
        ("Environment=CHECKER_HOME=/srv/other\nEnvironment=CHECKER_HOME=/srv/ours", False),
        ('Environment="CHECKER_HOME=/srv/ours"', False),
        ("ExecStart=/bin/true", True),
        ('Environment="CHECKER_HOME=/srv/un closed', True),
    ],
)
def test_a_service_s_environment_is_read_as_systemd_reads_it(tmp_path, monkeypatch, line, other):
    from checker import schedule

    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "user" / ".config"))
    folder = tmp_path / "user" / ".config" / "systemd" / "user"
    folder.mkdir(parents=True)
    (folder / "compromise-checker.service").write_text(f"[Service]\n{line}\n")
    assert schedule.timer_of_another_home(Path("/srv/ours")) is other


def test_nothing_that_reads_evidence_starts_while_it_s_deleted(web, inventory, child, agent):
    from checker.web import runs

    client, _ = signed_in(web)
    inventory(key_host())
    with runs.none_may_start():
        response = client.post("/checks/start", {"host": "web01"})
    assert response.status_code == 400 and "being deleted" in said(response)
    with pytest.raises(runs.Held):
        with runs.none_may_start():
            runs.start("analysis", ["web01"], "jo", "127.0.0.1")


def test_deleting_holds_off_new_runs_until_it_s_done(web, inventory, monkeypatch):
    from checker.web import purging, runs

    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    real, seen = purging.execute, []

    def looking(store, base, chosen):
        seen.append(runs._held)
        return real(store, base, chosen)

    monkeypatch.setattr(purging, "execute", looking)
    assert client.post("/manage/delete/confirm", form).status_code == 200
    assert seen == [1] and runs._held == 0


def test_a_timer_with_no_file_is_only_called_stopped_once_it_s_inactive(
    web, inventory, timer, monkeypatch
):
    import subprocess

    client, _ = signed_in(web)
    timer["active"] = "active"
    real = subprocess.run

    def no_unit_file(command, **kwargs):
        if "disable" in command:
            return _Ran(returncode=1, stderr="Unit file compromise-checker.timer does not exist.")
        if "stop" in command:
            timer["ran"].append(command)
            if timer.get("stops"):
                timer["active"] = "inactive"
            return _Ran()
        return real(command, **kwargs)

    monkeypatch.setattr("subprocess.run", no_unit_file)
    refused = client.post("/manage/schedule/stop", {"confirm_password": PASSWORD})
    assert refused.status_code == 400 and "wasn't stopped" in said(refused)
    timer["stops"] = True
    done = client.post("/manage/schedule/stop", {"confirm_password": PASSWORD})
    assert done.status_code == 302 and records_of("stopped the daily check")[-1].detail == "stopped"


def test_a_plist_that_can_t_establish_whose_it_is_isn_t_taken_for_this_one_s(tmp_path, monkeypatch):
    import plistlib

    from checker import schedule

    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    folder = tmp_path / "user" / "Library" / "LaunchAgents"
    folder.mkdir(parents=True)
    path = folder / f"{schedule.LAUNCHD_LABEL}.plist"
    path.write_bytes(plistlib.dumps({"ProgramArguments": ["/usr/bin/env", "CHECKER_HOME=/x"]}))
    assert schedule.timer_of_another_home(tmp_path) is True
    path.write_bytes(plistlib.dumps({}))
    assert schedule.timer_of_another_home(tmp_path) is False, "nothing to read: nobody locked out"
    path.write_bytes(b"not a plist")
    assert schedule.timer_of_another_home(tmp_path) is False


@pytest.mark.parametrize(
    "when",
    [{"Hour": "two", "Minute": 15}, {"Hour": 99, "Minute": 15}, {"Hour": 2, "Minute": True},
     {"Hour": 2, "Minute": 15, "Weekday": 1}, "daily"],
)  # fmt: skip
def test_a_plist_changed_by_hand_gives_no_time_and_no_error(tmp_path, monkeypatch, when):
    import plistlib

    from checker import schedule

    monkeypatch.setattr("sys.platform", "darwin")
    monkeypatch.setattr(Path, "home", lambda: tmp_path / "user")
    folder = tmp_path / "user" / "Library" / "LaunchAgents"
    folder.mkdir(parents=True)
    path = folder / f"{schedule.LAUNCHD_LABEL}.plist"
    path.write_bytes(plistlib.dumps({"StartCalendarInterval": when}))
    assert schedule.timer_time(tmp_path) is None


def test_a_baseline_accepted_since_the_preview_means_looking_again(web, inventory):
    from checker.baseline import accept

    client, home = signed_in(web)
    stored(home, "b1", 30)
    stored(home, "b2", 20)
    form = purge_form(client, **ONE_SERVER)
    accept(home[1], "web01", "ours", identity_of(home), home[3].recipients, "b2")
    response = client.post("/manage/delete/confirm", form)
    assert response.status_code == 400 and "changed since you looked" in said(response)
    assert sorted(bundles_of(home)) == ["b1", "b2"]


# --- First setup (plan 5.13b) ---------------------------------------------------------------


def test_the_web_interface_sets_itself_up_on_a_first_start(tmp_path, monkeypatch, capsys):
    from checker import cli
    from checker.evidence import load_config
    from checker.web import app

    home_path = tmp_path / "fresh"
    monkeypatch.setenv("CHECKER_HOME", str(home_path))
    monkeypatch.setattr(app, "serve", lambda *args: 0)
    assert cli.main(["web"]) == 0
    out = capsys.readouterr().out
    assert "BACK IT UP" in out and "AI advisor off" in out
    config = load_config(home_path)
    assert config.advisor.enabled is False and config.home_text == "off"
    assert config.web_access_logs is False
    assert (home_path / "keys" / "evidence-identity.txt").exists()
    before = (home_path / "keys" / "evidence-identity.txt").read_text()
    assert cli.main(["web"]) == 0, "and leaves it alone after that"
    assert (home_path / "keys" / "evidence-identity.txt").read_text() == before


@pytest.mark.parametrize("trace", ["checker.db", "evidence/x.age"])
def test_evidence_with_no_key_or_settings_stops_a_first_start(tmp_path, monkeypatch, capsys, trace):
    from checker import cli
    from checker.web import app

    home_path = tmp_path / "old"
    (home_path / trace).parent.mkdir(parents=True, exist_ok=True)
    (home_path / trace).write_text("kept")
    monkeypatch.setenv("CHECKER_HOME", str(home_path))
    monkeypatch.setattr(app, "serve", lambda *args: 0)
    assert cli.main(["web"]) == 1
    assert "Put your backup of the evidence key" in capsys.readouterr().err
    assert (home_path / trace).read_text() == "kept" and not (home_path / "config.yaml").exists()


def test_a_kept_key_is_enough_to_start_again(tmp_path, monkeypatch, capsys):
    """After a first start cut short, or on a new machine with only the backup the page asks for."""
    from checker import cli
    from checker.evidence import load_config
    from checker.web import app

    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    monkeypatch.setattr(app, "serve", lambda *args: 0)
    assert cli.main(["init", "--advisor", "off"]) == 0
    key = tmp_path / "keys" / "evidence-identity.txt"
    before, recipients = key.read_text(), load_config(tmp_path).recipients
    (tmp_path / "config.yaml").unlink()
    capsys.readouterr()
    assert cli.main(["web"]) == 0
    assert "keeping it" in capsys.readouterr().out
    assert key.read_text() == before and load_config(tmp_path).recipients == recipients
    assert load_config(tmp_path).identity_file == str(key), "or nothing stored could be read"
    (tmp_path / "config.yaml").unlink()
    assert cli.main(["init", "--advisor", "off"]) == 0, "and the command line's way back works too"
    assert key.read_text() == before and load_config(tmp_path).recipients == recipients


def test_a_kept_key_isn_t_replaced_by_another_recipient_or_when_damaged(
    tmp_path, monkeypatch, capsys
):
    from pyrage import x25519

    from checker import cli

    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    key = tmp_path / "keys" / "evidence-identity.txt"
    key.parent.mkdir(parents=True)
    key.write_text("not a key")
    assert cli.main(["init", "--advisor", "off"]) == 1
    assert key.read_text() == "not a key"
    key.write_text("AGE-SECRET-KEY-NOTAKEY")
    assert cli.main(["init", "--advisor", "off"]) == 1
    assert "can't be read" in capsys.readouterr().err
    assert key.read_text() == "AGE-SECRET-KEY-NOTAKEY"
    key.write_text("not a key")
    other = str(x25519.Identity.generate().to_public())
    assert cli.main(["init", "--advisor", "off", "--recipient", other]) == 1
    assert key.read_text() == "not a key" and not (tmp_path / "config.yaml").exists()


def test_a_dangling_key_link_is_never_written_through(tmp_path, monkeypatch):
    from checker import cli

    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    key = tmp_path / "keys" / "evidence-identity.txt"
    key.parent.mkdir(parents=True)
    key.symlink_to(tmp_path / "elsewhere")
    assert cli.main(["init", "--advisor", "off"]) == 1
    assert key.is_symlink() and not (tmp_path / "elsewhere").exists()


def test_a_relative_home_sets_nothing_up(tmp_path, monkeypatch):
    from checker import cli
    from checker.web import app

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CHECKER_HOME", "rel")
    monkeypatch.setattr(app, "serve", lambda *args: 0)
    assert cli.main(["web"]) == 1
    assert not (tmp_path / "rel").exists()


def test_a_dangling_settings_link_isn_t_a_first_start(tmp_path, monkeypatch, capsys):
    from checker import cli
    from checker.web import app

    tmp_path.joinpath("config.yaml").symlink_to(tmp_path / "gone.yaml")
    monkeypatch.setenv("CHECKER_HOME", str(tmp_path))
    monkeypatch.setattr(app, "serve", lambda *args: 0)
    assert cli.main(["web"]) == 1
    assert not (tmp_path / "keys").exists()


def test_a_mistyped_home_or_a_refused_address_sets_nothing_up(tmp_path, monkeypatch):
    from checker import cli
    from checker.web import app

    monkeypatch.setattr(app, "serve", lambda *args: 0)
    monkeypatch.setenv("CHECKER_HOME", str(tmp_path / "ty" / "po" / "home"))
    assert cli.main(["web"]) == 1
    assert not (tmp_path / "ty").exists()
    monkeypatch.setenv("CHECKER_HOME", str(tmp_path / "fresh"))
    assert cli.main(["web", "--bind", "0.0.0.0:8088"]) == 2
    assert not (tmp_path / "fresh").exists()


def setup_page(client):
    response = client.get("/first-setup")
    assert response.status_code == 200
    return said(response)


def test_first_setup_goes_step_by_step_from_what_s_really_there(web, inventory):
    client, home = signed_in(web)
    inventory()
    text = setup_page(client)
    assert "evidence-identity.txt" in text and "I've backed it up" in text
    assert text.count("(done)") == 0
    assert "Your stored evidence can't be read without its key" in said(client.get("/"))
    assert client.post("/first-setup/key-saved", {"a": "b"}).status_code == 302
    assert setup_page(client).count("(done)") == 1
    assert "Your stored evidence can't be read" not in said(client.get("/"))
    import yaml

    from checker.inventory import home as checker_home
    from checker.settings import config_version  # noqa: F401

    path = checker_home() / "config.yaml"
    data = yaml.safe_load(path.read_text())
    data["recipients"] = ["age1" + "q" * 58]
    path.write_text(yaml.safe_dump(data))
    assert setup_page(client).count("(done)") == 0, "a confirmation is about one key"
    assert "Your stored evidence can't be read" in said(client.get("/"))
    assert records_of("said the evidence key is backed up")[-1].who == "jo"


def test_first_setup_points_to_the_key_page_and_says_what_a_lost_machine_means(web):
    client, _ = signed_in(web)
    text = setup_page(client)
    assert text.count('href="/manage/evidence-key"') == 2
    assert "doesn't back up the evidence itself" in text
    assert "AGE-SECRET-KEY-" not in text


# --- The evidence key ---------------------------------------------------------------------


def key_page(client):
    response = client.get("/manage/evidence-key")
    assert response.status_code == 200
    return said(response)


def secret_key_of(home):
    lines = (home[0] / "keys" / "evidence-identity.txt").read_text().splitlines()
    return next(line for line in lines if line.startswith("AGE-SECRET-KEY-"))


def show_key(client, password=PASSWORD):
    return client.post("/manage/evidence-key/show", {"confirm_password": password})


def test_the_evidence_key_is_shown_only_after_confirming_and_each_showing_is_recorded(web):
    client, home = signed_in(web)
    secret = secret_key_of(home)
    text = key_page(client)
    assert "Show the key" in text and "evidence-identity.txt" in text
    assert "AGE-SECRET-KEY-" not in text, "looking at the page shows nothing"
    assert "If this machine is lost" in text and "doesn't back up the evidence itself" in text
    refused = show_key(client, "no")
    assert refused.status_code == 403 and "AGE-SECRET-KEY-" not in said(refused)
    assert records_of("showed the evidence key")[-1].outcome == "refused"
    shown = show_key(client)
    assert shown.status_code == 200 and shown["Cache-Control"] == "no-store"
    page = said(shown)
    assert secret in page and "I've backed it up" in page
    record = records_of("showed the evidence key")[-1]
    assert (record.who, record.outcome) == ("jo", "done")
    assert record.target == config_now().recipients[0], "the record names the public half"
    assert "AGE-SECRET-KEY-" not in record.target + record.detail
    assert secret in said(show_key(client)), "and again, the same way"
    assert "AGE-SECRET-KEY-" not in key_page(client)
    saved = client.post("/first-setup/key-saved", {"back": "key"})
    assert (
        saved.status_code == 302 and saved["Location"] == "/manage/evidence-key?done=key-saved-here"
    )
    assert "I've backed it up" not in said(show_key(client))
    assert "(done)" in setup_page(client)


def test_with_two_factor_on_the_key_takes_a_code_too(web):
    client, home = web
    user = account()
    device = with_app(user)
    client.force_login(user)
    assert client.post("/two-factor", {"code": fresh(device)}).status_code == 302
    without = client.post("/manage/evidence-key/show", {"confirm_password": PASSWORD})
    assert without.status_code == 403 and "AGE-SECRET-KEY-" not in said(without)
    assert records_of("showed the evidence key")[-1].detail == "wrong code"
    data = {"confirm_password": PASSWORD, "confirm_code": fresh(device)}
    assert secret_key_of(home) in said(client.post("/manage/evidence-key/show", data))


def test_a_damaged_key_file_is_said_so_on_the_page_and_in_the_record(web):
    client, home = signed_in(web)
    key = home[0] / "keys" / "evidence-identity.txt"
    key.write_text("# created\nAGE-SECRET-KEY-1DAMAGED\n")
    response = show_key(client)
    assert response.status_code == 400
    text = said(response)
    assert "missing or damaged" in text and "The evidence key" in text, "this page, with words"
    assert "AGE-SECRET-KEY-" not in text
    record = records_of("showed the evidence key")[-1]
    assert record.outcome == "failed" and "DAMAGED" not in record.detail


def test_a_key_that_is_lost_or_kept_elsewhere_is_said_so_and_not_shown(web):
    client, home = signed_in(web)
    key = home[0] / "keys" / "evidence-identity.txt"
    key.rename(key.with_name("elsewhere"))
    text = key_page(client)
    assert "isn't where it should be" in text and "Show the key" not in text
    response = show_key(client)
    assert response.status_code == 400 and "can't be read" in said(response)
    assert records_of("showed the evidence key")[-1].outcome == "failed"
    key.with_name("elsewhere").rename(key)
    import yaml

    from checker.inventory import home as checker_home

    path = checker_home() / "config.yaml"
    data = yaml.safe_load(path.read_text())
    data["identity_file"] = None
    path.write_text(yaml.safe_dump(data))
    text = key_page(client)
    assert "isn't kept on this machine" in text and "Show the key" not in text
    assert show_key(client).status_code == 400
    assert "AGE-SECRET-KEY-" not in said(show_key(client))


# --- Updates ------------------------------------------------------------------------------------


def _installed(monkeypatch, tmp_path, version="0.1.0", prerelease=False):
    """A machine the installer set up, at `version`, from the kept manifest's point of view."""
    from test_updates import KEY, _release

    from checker import releases, updates

    monkeypatch.setattr(releases, "RELEASE_KEYS", (KEY.line,))
    program = tmp_path / "opt"
    current = program / "versions" / version
    _release(current, version, prerelease=prerelease)
    (program / "current").symlink_to(current)
    monkeypatch.setattr(updates, "PROGRAM", program)
    # Not this machine's own, which is there wherever the tool is installed and has been updated.
    monkeypatch.setattr(updates, "OUTCOME_FILE", tmp_path / "no-outcome-yet.json")
    return program


def _found(home, version="0.2.0", security_fix=False, problem=None):
    folder = home[0] / "updates"
    folder.mkdir(exist_ok=True)
    newest = None
    if version:
        newest = {
            "version": version,
            "published": "2026-11-20",
            "prerelease": False,
            "security_fix": security_fix,
        }
    from datetime import UTC, datetime

    now = datetime.now(UTC).isoformat(timespec="seconds")
    found = {"checked": now, "installed": "0.1.0", "newest": newest}
    if problem:
        found["problem"] = problem
    (folder / "check.json").write_text(json.dumps(found))


def test_the_updates_page_shows_what_the_last_check_found(web, monkeypatch, tmp_path):
    from checker import updates

    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    monkeypatch.setattr(updates, "check_in_background", lambda base: False)
    text = said(client.get("/manage/updates"))
    assert "runs version <strong>0.1.0</strong>" in text and "no check has run" in text
    assert "Update to" not in text and "Check now" in text
    _found(home)
    text = said(client.get("/manage/updates"))
    assert "Version 0.2.0 is available" in text and "Update to 0.2.0" in text
    assert "fixes a security problem" not in text
    _found(home, security_fix=True)
    text = said(client.get("/manage/updates"))
    assert "fixes a security problem" in text
    _found(home, version=None, problem="GitHub answered 503")
    text = said(client.get("/manage/updates"))
    assert "No newer version was found" in text and "GitHub answered 503" in text


def test_the_notice_is_on_every_page_for_full_access_only(web, monkeypatch, tmp_path):
    from checker import updates

    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    started = []
    monkeypatch.setattr(updates, "check_in_background", lambda base: started.append(base))
    text = said(client.get("/"))
    assert started == [home[0]], "no check yet: one is started in the background"
    assert "of this tool is available" not in text
    _found(home)
    text = said(client.get("/"))
    assert "Version 0.2.0 of this tool is available" in text and 'href="/manage/updates"' in text
    assert len(started) == 1, "checked today: not again"
    _found(home, security_fix=True)
    assert "fixes a security problem" in said(client.get("/manage"))
    viewer = person("viewer")
    assert "of this tool" not in said(viewer.get("/"))
    from checker.settings import change

    change(home[0], "updates.check", "off")
    (home[0] / "updates" / "check.json").unlink()
    said(client.get("/"))
    assert len(started) == 1, "turned off: no check is started"


def test_checking_now_is_recorded_and_says_what_it_found(web, monkeypatch, tmp_path):
    from checker import updates

    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    answers = iter(
        [
            {"newest": {"version": "0.2.0", "published": "2026-11-20"}},
            {"newest": None},
            {"newest": None, "problem": "the network is down"},
        ]
    )
    monkeypatch.setattr(updates, "check_now", lambda base: next(answers))
    monkeypatch.setattr(updates, "check_in_background", lambda base: False)
    for words, detail in (
        ("Version 0.2.0 is available", "version 0.2.0 is available"),
        ("No newer version was found", "nothing newer"),
        ("the network is down", "couldn't tell: the network is down"),
    ):
        response = client.post("/manage/updates/check", {"a": "b"})
        assert response.status_code == 200 and words in said(response)
        assert records_of("asked whether a newer version exists")[-1].detail == detail
    from datetime import UTC, datetime

    folder = home[0] / "updates"
    folder.mkdir(exist_ok=True)
    now = datetime.now(UTC).isoformat(timespec="seconds")
    (folder / "check.json").write_text(json.dumps({"checked": now, "newest": None}))
    soon = client.post("/manage/updates/check", {"a": "b"})
    assert soon.status_code == 400 and "less than a minute ago" in said(soon)


def test_starting_an_update_needs_the_password_and_the_newest_known_version(
    web, monkeypatch, tmp_path
):
    from checker import updates

    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    _found(home)
    prepared = []
    monkeypatch.setattr(
        updates, "prepare_in_background", lambda base, v: prepared.append(v) or True
    )
    refused = client.post("/manage/updates/start", {"version": "0.2.0", "confirm_password": "no"})
    assert refused.status_code == 403 and prepared == []
    wrong = client.post("/manage/updates/start", {"version": "0.9.0", "confirm_password": PASSWORD})
    assert wrong.status_code == 400 and "isn't the newest" in said(wrong) and prepared == []
    bad = client.post("/manage/updates/start", {"version": "../x", "confirm_password": PASSWORD})
    assert bad.status_code == 400 and prepared == []
    done = client.post("/manage/updates/start", {"version": "0.2.0", "confirm_password": PASSWORD})
    assert done.status_code == 200 and "Getting version 0.2.0" in said(done)
    assert prepared == ["0.2.0"]
    record = records_of("started an update")[-1]
    assert (record.who, record.target, record.outcome) == ("jo", "0.2.0", "done")
    monkeypatch.setattr(updates, "prepare_in_background", lambda base, v: False)
    busy = client.post("/manage/updates/start", {"version": "0.2.0", "confirm_password": PASSWORD})
    assert busy.status_code == 400 and "already under way" in said(busy)


def test_a_machine_not_set_up_by_the_installer_is_not_offered_the_button(
    web, monkeypatch, tmp_path
):
    from checker import __version__, updates

    client, home = signed_in(web)
    monkeypatch.setattr(updates, "PROGRAM", tmp_path / "nowhere")
    # Newer than this version, whatever it is: refused for how the machine was set up.
    newer = f"{int(__version__.split('.')[0]) + 1}.0.0"
    _found(home, version=newer)
    text = said(client.get("/manage/updates"))
    assert "not installed by the installer" in text and "Update to" not in text
    done = client.post("/manage/updates/start", {"version": newer, "confirm_password": PASSWORD})
    assert done.status_code == 400 and "by hand" in said(done)


def test_progress_and_outcome_are_shown_and_a_request_can_be_taken_back(web, monkeypatch, tmp_path):
    from checker import updates

    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    _found(home)
    folder = home[0] / "updates"
    (folder / "progress.json").write_text(
        json.dumps(
            {
                "at": "2026-11-04T00:00:00+00:00",
                "version": "0.2.0",
                "state": "dependencies",
                "words": "",
            }
        )
    )
    from checker.files import locked

    with locked(folder / "work", wait=0):  # someone is working on it, as the file says
        text = said(client.get("/manage/updates"))
    assert "Fetching version 0.2.0's dependencies" in text and "Update to" not in text
    text = said(client.get("/manage/updates"))  # nobody is: the web process must have stopped
    assert "stopped part way" in text and "Update to 0.2.0" in text
    (folder / "progress.json").write_text(
        json.dumps(
            {
                "at": "2026-11-04T00:00:01+00:00",
                "version": "0.2.0",
                "state": "handed over",
                "words": "",
            }
        )
    )
    (folder / "request").write_text("0.2.0\n")
    text = said(client.get("/manage/updates"))
    assert "Waiting for the update service" in text and "Take the request back" in text
    done = client.post("/manage/updates/cancel", {"a": "b"})
    assert done.status_code == 200 and "taken back" in said(done)
    assert not (folder / "request").exists()
    assert records_of("took back an update request")[-1].outcome == "done"
    again = client.post("/manage/updates/cancel", {"a": "b"})
    assert again.status_code == 400
    outcome = tmp_path / "state" / "outcome.json"
    outcome.parent.mkdir()
    monkeypatch.setattr(updates, "OUTCOME_FILE", outcome)
    outcome.write_text(
        json.dumps(
            {
                "at": "2099-11-21T11:00:00+00:00",
                "outcome": "rolled back",
                "version": "0.2.0",
                "from": "0.1.0",
                "words": "version 0.2.0 didn't answer within 60 seconds",
            }
        )
    )
    text = said(client.get("/manage/updates"))
    assert "went back to 0.1.0" in text and "didn't answer" in text


def test_the_first_choices_are_confirmed_and_are_the_real_settings(web, inventory):
    client, _ = signed_in(web)
    reader = _FormReader("/first-setup/choices")
    reader.feed(client.get("/first-setup").content.decode())
    form = {**reader.fields, "web_access_logs": "on", "confirm_password": PASSWORD}
    assert set(reader.fields) >= {"home_text", "web_access_logs", "advisor.enabled", "version"}
    assert (
        client.post("/first-setup/choices", {**form, "confirm_password": "no"}).status_code == 403
    )
    assert config_now().web_access_logs is False
    assert client.post("/first-setup/choices", form).status_code == 302
    assert config_now().web_access_logs is True
    assert history_now()[-1]["setting"] == "web_access_logs"
    assert "Save these choices" not in setup_page(client)


def test_a_first_choice_that_s_wrong_says_so_and_changes_nothing(web, inventory):
    client, _ = signed_in(web)
    reader = _FormReader("/first-setup/choices")
    reader.feed(client.get("/first-setup").content.decode())
    form = {**reader.fields, "home_text": "everything", "confirm_password": PASSWORD}
    response = client.post("/first-setup/choices", form)
    assert response.status_code == 400 and "choose one" in said(response)
    assert config_now().home_text == "off"
    forged = {**reader.fields, "notify_command": "/bin/evil", "confirm_password": PASSWORD}
    assert client.post("/first-setup/choices", forged).status_code == 302
    assert config_now().notify_command is None


def key_file_of(home):
    return home[0] / "keys" / "scanner_ed25519"


def test_this_machine_s_key_is_confirmed_private_and_never_replaced(web, inventory):
    client, home = signed_in(web)
    form = {"confirm_password": PASSWORD}
    assert client.post("/first-setup/make-key", {"confirm_password": "no"}).status_code == 403
    assert not key_file_of(home).exists()
    assert client.post("/first-setup/make-key", form).status_code == 302
    path = key_file_of(home)
    assert path.stat().st_mode & 0o777 == 0o600
    key = asyncssh.read_private_key(path)
    fingerprint = key.get_fingerprint("sha256")
    assert records_of("made this machine's SSH key")[-1].detail == fingerprint
    text = setup_page(client)
    assert "PRIVATE KEY" not in text and "act as an administrator" in text
    again = client.post("/first-setup/make-key", form)
    assert again.status_code == 400 and "replacing it would lock" in said(again)
    assert asyncssh.read_private_key(path).get_fingerprint("sha256") == fingerprint


def test_the_add_form_starts_with_this_machine_s_key(web, inventory):
    client, home = signed_in(web)
    assert 'value="svc-maint"' not in client.get("/manage/add?setup=custom").content.decode()
    # A chosen set-up needs this machine's key, and says where to make it.
    text = client.get("/manage/add?setup=new-account").content.decode()
    assert 'href="/first-setup"' in text and 'action="/manage/adding"' not in text
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    for setup in ("custom", "new-account"):
        text = client.get(f"/manage/add?setup={setup}").content.decode()
        assert 'value="svc-maint"' in text and str(key_file_of(home)) in text


# --- Add a server asks which set-up fits first (plans/server-setup-guide-plan-2026-12-19.md) ---


def short_form(client, setup, **typed):
    """What a set-up's short form sends: its hidden settings as the page has them, and `typed`."""
    page = client.get(f"/manage/add?setup={setup}").content.decode()
    form = page.split('action="/manage/adding"')[1].split("</form>")[0]
    hidden = dict(re.findall(r'<input type="hidden" name="([a-z_]+)" value="([^"]*)">', form))
    shown = dict(re.findall(r'<input id="f-([a-z_]+)"[^>]* name="\1" value="([^"]*)"', form))
    hidden.pop("csrfmiddlewaretoken", None)
    return {**shown, **hidden, "port_scan": "on", "confirm_password": PASSWORD, **typed}


def test_add_a_server_first_asks_which_set_up_fits(web, inventory):
    client, _ = signed_in(web)
    page = said(client.get("/manage/add"))
    assert 'action="/manage/adding"' not in page  # nothing to fill in before choosing
    chooser = page.split('<form method="get" action="/manage/add">')[1].split("</form>")[0]
    assert "<legend>Which of these fits your server?</legend>" in chooser
    radios = re.findall(r'<input type="radio" name="setup" value="([a-z-]+)"( checked)?', chooser)
    assert radios == [
        ("new-account", " checked"),
        ("new-account-password", ""),
        ("existing-account", ""),
        ("root", ""),
    ]
    assert '<span class="setup-tag best">Recommended</span>' in chooser
    assert '<span class="setup-tag">Not recommended</span>' in chooser
    # Its one sentence is read with each choice; the rest waits, folded, for whoever wants it.
    for setup, _ in radios:
        assert f'aria-describedby="about-{setup}"' in chooser
        assert f'<p id="about-{setup}">' in chooser
    assert chooser.count("<summary>More about this choice</summary>") == 4
    assert "<details open" not in chooser
    assert "protects less than it seems" in chooser
    assert 'href="/manage/add?setup=custom"' in page
    # Something else in the address is the question again, not an error.
    assert 'name="setup" value="new-account" checked' in said(client.get("/manage/add?setup=x"))


@pytest.mark.parametrize(
    ("setup", "user", "sudo", "source"),
    [
        ("new-account", "svc-maint", "nopasswd", "prompt"),
        ("new-account-password", "svc-maint", "password", "saved"),
        ("root", "root", "root", "prompt"),
    ],
)
def test_each_set_up_adds_a_server_that_signs_in_with_this_machine_s_key(
    web, inventory, setup, user, sudo, source
):
    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    page = said(client.get(f"/manage/add?setup={setup}"))
    # Only what the set-up leaves open is asked.
    for hidden in ("auth", "sudo", "key_path", "password_source", "server_password"):
        assert f'id="f-{hidden}"' not in page
    assert ('id="f-user"' in page) == (setup != "root")
    assert 'href="/manage/add">Choose another way</a>' in page
    form = short_form(client, setup, name="new01", address="192.0.2.50")
    added = client.post("/manage/adding", form)
    assert (
        added.status_code == 302
        and added["Location"] == "/manage/server?host=new01&done=server-added"
    )
    host = hosts_now()["new01"]
    assert (host.user, host.sudo, host.auth, host.password_source) == (user, sudo, "key", source)
    assert host.key_path == str(key_file_of(home)) and host.port_scan
    assert not (home[0] / "server-passwords.json").exists()  # chosen on the server, saved later


def existing_account(client, **typed):
    chosen = {"name": "new01", "address": "192.0.2.50", "user": "checks"}
    chosen["password_source"] = "saved"
    return short_form(client, "existing-account", **(chosen | typed))


def test_an_existing_account_s_password_is_saved_for_it_alone(web, inventory):
    from checker import credentials

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    page = said(client.get("/manage/add?setup=existing-account"))
    assert '<input id="f-server_password" type="password"' in page and 'id="f-user"' in page
    assert 'name="password_source" value="saved" checked' in page
    added = client.post("/manage/adding", existing_account(client, server_password="s3cret pw"))
    assert added.status_code == 302
    host = hosts_now()["new01"]
    assert (host.user, host.sudo, host.password_source) == ("checks", "password", "saved")
    stored = home[0] / "server-passwords.json"
    assert stored.stat().st_mode & 0o777 == 0o600
    assert credentials.saved_password(host, home[0]) == "s3cret pw"
    assert credentials.password_for(host) == "s3cret pw"
    # It isn't in the record, and the server's page doesn't say a password is missing.
    assert "s3cret" not in records_of("added a server")[-1].detail
    assert "no password is saved" not in said(client.get("/manage/server?host=new01")).lower()


# With a space, so that no random token in a page can hold it.
def save_on_its_page(client, server="new01", password="second pw"):  # noqa: S107 - a test's
    form = {"host": server, "server_password": password, "confirm_password": PASSWORD}
    return client.post("/manage/server/password", form)


def test_a_saved_password_goes_when_its_server_moves_or_goes(web, inventory):
    from checker import credentials

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    client.post("/manage/adding", existing_account(client, server_password="pw"))
    host = hosts_now()["new01"]
    form = page_form(client, "new01", address="192.0.2.51")
    assert client.post("/manage/server/change", form).status_code == 302
    assert credentials.saved_password(host, home[0]) is None  # never sent to the new address
    moved = hosts_now()["new01"]
    page = said(client.get("/manage/server?host=new01"))
    assert "No password is saved for it yet." in page and 'id="f-server_password"' in page
    assert save_on_its_page(client).status_code == 302
    assert credentials.saved_password(moved, home[0]) == "second pw"
    page = said(client.get("/manage/server?host=new01"))
    assert "A password is saved for it on this machine" in page and "second pw" not in page
    assert (
        records_of("saved a server's password")[-1].detail == "saved; the password isn't recorded"
    )
    removed = client.post("/manage/server/remove", {"host": "new01", "confirm_password": PASSWORD})
    assert removed.status_code == 302
    assert credentials.saved_password(moved, home[0]) is None


def test_a_password_is_saved_on_its_page_only_for_a_server_set_to_use_one(web, inventory):
    client, home = signed_in(web)
    assert save_on_its_page(client, "web01").status_code == 400  # web01 uses no password
    assert not (home[0] / "server-passwords.json").exists()
    assert 'id="f-server_password"' not in said(client.get("/manage/server?host=web01"))


def test_a_failed_add_leaves_the_password_another_server_uses(web, inventory):
    """A second click on Add this server: the first added it and saved its password; the second
    is refused, and mustn't take that password away with it."""
    from checker import credentials

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    form = existing_account(client, server_password="pw")
    assert client.post("/manage/adding", form).status_code == 302
    again = client.post("/manage/adding", {**form, "server_password": "typo"})
    assert again.status_code == 400
    assert credentials.saved_password(hosts_now()["new01"], home[0]) == "pw"


def test_one_entry_s_password_stays_while_another_for_the_same_account_goes(web, inventory):
    from checker import credentials

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    client.post("/manage/adding", existing_account(client, server_password="pw"))
    twin = existing_account(client, name="new02", password_source="prompt")
    assert client.post("/manage/adding", twin).status_code == 302
    gone = client.post("/manage/server/remove", {"host": "new02", "confirm_password": PASSWORD})
    assert gone.status_code == 302
    assert credentials.saved_password(hosts_now()["new01"], home[0]) == "pw"


def test_an_existing_account_needs_its_password_unless_it_s_asked_each_time(web, inventory):
    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    page = said(client.post("/manage/adding", existing_account(client)))
    assert '<a href="#error-server_password">' in page and "new01" not in hosts_now()
    assert 'name="setup" value="existing-account"' in page
    asked = existing_account(client, password_source="prompt", server_password="ignored")
    assert client.post("/manage/adding", asked).status_code == 302
    assert hosts_now()["new01"].password_source == "prompt"
    assert not (home[0] / "server-passwords.json").exists()


def test_a_typed_server_password_never_reaches_the_page_that_asks_for_yours(web, inventory):
    from checker.web import confirmed

    client, _ = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    form = existing_account(client, server_password="s3cret pw")
    del form["confirm_password"]
    session = client.session
    session.pop(confirmed._KEY, None)  # the minutes since the key was made have run out
    session.save()
    asked = client.post("/manage/adding", form)
    page = asked.content.decode()
    assert asked.status_code == 403 and "s3cret" not in page
    assert 'value="/manage/add?setup=existing-account"' in page
    assert "new01" not in hosts_now()


def test_a_short_form_s_problem_brings_it_back_unless_the_box_is_one_it_hasn_t_got(web, inventory):
    client, _ = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    form = short_form(client, "new-account-password", name="new01", address="192.0.2.50")
    page = said(client.post("/manage/adding", {**form, "port": "x"}))
    assert 'name="setup" value="new-account-password"' in page and 'id="f-sudo"' not in page
    assert '<a href="#error-port">' in page and 'value="192.0.2.50"' in page
    assert "new01" not in hosts_now()


def test_a_set_up_s_own_settings_are_its_own_whatever_the_form_sends(web, inventory):
    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    sent = existing_account(client, server_password="pw", sudo="nopasswd", auth="agent")
    sent |= {"key_path": "/elsewhere/key", "setup": "existing-account", "account": "new"}
    assert client.post("/manage/adding", sent).status_code == 302
    host = hosts_now()["new01"]
    assert (host.auth, host.sudo, host.key_path) == ("key", "password", str(key_file_of(home)))
    assert host.account == "existing", "which commands its page shows"
    root = short_form(client, "root", name="new02", address="192.0.2.51", user="scanner")
    assert client.post("/manage/adding", {**root, "sudo": "nopasswd"}).status_code == 302
    assert (hosts_now()["new02"].user, hosts_now()["new02"].sudo) == ("root", "root")


def test_a_typed_server_password_isn_t_on_the_page_that_says_what_else_is_wrong(web, inventory):
    client, _ = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    page = said(
        client.post(
            "/manage/adding", existing_account(client, server_password="s3cret pw", port="x")
        )
    )
    assert '<a href="#error-port">' in page and "s3cret" not in page
    assert 'name="setup" value="existing-account"' in page


def test_a_password_isn_t_saved_for_a_server_set_to_take_it_another_way(web, unconfirmed):
    from checker.inventory import Host

    client, home = signed_in(web)
    for source in ("keyring", "prompt"):
        unconfirmed(Host(name="web01", address="192.0.2.1", user="u", sudo="password",
                         password_source=source))  # fmt: skip
        assert save_on_its_page(client, "web01").status_code == 400
    assert not (home[0] / "server-passwords.json").exists()


def test_removing_a_server_from_the_command_line_takes_its_password_too(web, inventory):
    from checker import credentials
    from checker.settings import remove_host

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    client.post("/manage/adding", existing_account(client, server_password="pw"))
    host = hosts_now()["new01"]
    remove_host(home[0], "new01")
    assert credentials.saved_password(host, home[0]) is None


def test_a_password_that_can_t_be_deleted_is_said_once_its_server_is_gone(
    web, inventory, monkeypatch
):
    from checker import credentials

    client, _ = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    client.post("/manage/adding", existing_account(client, server_password="pw"))

    def stuck(*args, **kwargs):
        raise OSError("read-only")

    monkeypatch.setattr(credentials, "forget_password", stuck)
    gone = client.post("/manage/server/remove", {"host": "new01", "confirm_password": PASSWORD})
    assert gone.status_code == 400 and "couldn" in gone.content.decode()
    assert "saved password couldn" in html.unescape(gone.content.decode())
    assert "new01" not in hosts_now()


def test_a_password_only_one_entry_needed_goes_once_it_needs_none(web, inventory):
    from checker import credentials

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    client.post("/manage/adding", existing_account(client, server_password="pw"))
    host = hosts_now()["new01"]
    form = page_form(client, "new01", sudo="nopasswd")
    assert client.post("/manage/server/change", form).status_code == 302
    assert credentials.saved_password(host, home[0]) is None


def prepared(client, host="web01", **query):
    response = client.get("/manage/server/prepare", {"host": host, **query})
    assert response.status_code == 200
    return said(response)


@pytest.fixture
def keyed(web, unconfirmed):
    """A signed-in browser, and a server that logs in with this machine's key."""
    from checker.inventory import Host

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    unconfirmed(
        Host(
            name="web01",
            address="192.0.2.1",
            user="scanner",
            auth="key",
            key_path=str(key_file_of(home)),
        )
    )
    return client, home


def test_a_pc_install_warns_that_limiting_the_key_to_its_address_can_lock_it_out(
    keyed, monkeypatch, tmp_path
):
    from checker import machine_status

    client, _ = keyed
    warning = "That kind of address can change"
    monkeypatch.setattr(machine_status, "INSTALLED", tmp_path / "installed")
    monkeypatch.setattr(machine_status, "WEB_ADDRESS", tmp_path / "web-address.json")
    assert warning not in prepared(client), "not installed by the script: nothing is known"
    (tmp_path / "installed").write_text("0.1.0\n")
    assert warning in prepared(client)
    (tmp_path / "web-address.json").write_text('{"name": "checker.example.org"}\n')
    assert warning not in prepared(client), "a server with a web address keeps its address"


def test_the_commands_are_filled_in_with_the_real_key_and_nothing_private(keyed):
    client, home = keyed
    text = prepared(client, **{"from": "203.0.113.10"})
    public = " ".join((home[0] / "keys" / "scanner_ed25519.pub").read_text().split()[:2])
    assert public in text, "whole, not cut by the page's filter"
    assert 'from="203.0.113.10"' in text
    assert 'command="sudo -n -- python3 -I -B -"' in text
    assert "scanner ALL=(root) NOPASSWD: /usr/bin/python3 -I -B -" in text
    assert "sudo bash -eu" in text and "already exists" in text
    assert "/etc/sudoers.d/scanner" in text
    assert "su -s /bin/sh scanner -c 'sudo -n -- python3 -I -B -'" in text, "proved, not assumed"
    assert "visudo useradd passwd getent su ssh-keygen" in text, "all checked before any change"
    assert "act as an administrator" in text
    assert "PRIVATE KEY" not in text


def test_the_command_is_what_the_transport_really_sends(keyed):
    """The forced command has to match, or the key would run something else."""
    from checker.inventory import load_inventory
    from checker.transport import remote_command

    client, _ = keyed
    host = load_inventory().get("web01")
    assert f'command="{remote_command(host)}"' in prepared(client)


@pytest.mark.parametrize(
    "typed",
    ["not an address", "1.2.3.4\"; rm -rf /", '1.1.1.1",command="evil', "10.1.2.3-9",
     "::ffff:1.2.3.4"],
)  # fmt: skip
def test_a_bad_address_goes_nowhere_near_the_commands(keyed, typed):
    client, _ = keyed
    text = prepared(client, **{"from": typed})
    assert "That isn't an address or a range" in text and "On the server" not in text
    assert "useradd" not in text, "not commands with no limit, under the error"


def test_with_no_address_it_says_the_key_isn_t_limited(keyed):
    client, _ = keyed
    text = prepared(client)
    assert "don't limit where the key" in text and "from=" not in text


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"sudo": "root"}, "log in as root"),
        ({"user": "DOMAIN\\\\jo"}, "can't use the account name"),
        ({"user": "root"}, "can't use the account name"),
        ({"python": "../../bin/sh"}, "can't use the Python"),
        ({"python": "bin/python3"}, "can't use the Python"),
        ({"auth": "password", "key_path": None}, "logs in with a password"),
        ({"auth": "agent", "key_path": None}, "SSH agent"),
        ({"key_path": "/nonexistent/key"}, "can't read one"),
    ],
)
def test_what_these_commands_don_t_suit_says_so_instead(keyed, unconfirmed, changes, words):
    from checker.inventory import Host

    client, home = keyed
    fields = {"name": "web01", "address": "192.0.2.1", "user": "scanner", "auth": "key",
              "key_path": str(key_file_of(home)), **changes}  # fmt: skip
    unconfirmed(Host(**fields))
    text = prepared(client)
    assert words in text and "useradd" not in text


def connect_page(client, **query):
    """Step 2 of Connect this server, the commands: from any address unless `query` says."""
    where = {"where": "only"} if query.get("from") else {"where": "any"}
    return said(client.get("/manage/server", {"host": "web01", **where, **query}))


def where_page(client, **query):
    """Step 1 of Connect this server: where the key may sign in from."""
    return said(client.get("/manage/server", {"host": "web01", **query}))


def test_a_server_not_connected_yet_shows_the_three_steps_on_its_own_page(keyed, monkeypatch):
    from checker.web import manage

    def must_not(host):
        raise AssertionError("contacted a server")

    monkeypatch.setattr(manage, "fetch_host_key", must_not)
    client, _ = keyed
    text = connect_page(client)
    assert "Connect this server" in text
    for step in ("Copy these commands", "Paste them on the server", "Paste back what they printed"):
        assert step in text
    assert 'class="command select-all"' in text and "useradd" in text
    assert "Ask the server for its key" not in text, "one way to connect, not two"
    assert 'action="/manage/server/trust-key"' in text and "<textarea" in text
    assert "from=" not in text.split("<pre", 1)[1].split("</pre>", 1)[0]


def test_the_commands_end_by_printing_what_to_paste_back(keyed):
    client, _ = keyed
    text = html.unescape(connect_page(client))
    commands = text.split('<pre class="command select-all"', 1)[1].split("</pre>", 1)[0]
    lines = commands.rstrip().splitlines()
    assert lines[-1] == "END_OF_SETUP"
    assert lines[-3].startswith('echo "Set up. Copy from this line to the end')
    loop = lines[-2]
    assert loop.startswith("for key in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf")


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen")
def test_a_key_file_ssh_keygen_cant_read_doesnt_stop_the_rest(keyed, tmp_path):
    """An old DSA key that OpenSSH 10 no longer reads sorts first: the others still print, and the
    commands still end well under bash -e."""
    client, _ = keyed
    text = html.unescape(connect_page(client))
    commands = text.split('<pre class="command select-all"', 1)[1].split("</pre>", 1)[0]
    loop = commands.rstrip().splitlines()[-2].replace("/etc/ssh", str(tmp_path))
    (tmp_path / "ssh_host_dsa_key.pub").write_text("ssh-dss not a key\n")
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.convert_to_public().write_public_key(tmp_path / "ssh_host_ed25519_key.pub")
    bash = shutil.which("bash")
    done = subprocess.run([bash, "-eu", "-c", loop], capture_output=True, text=True)
    assert done.returncode == 0 and key.get_fingerprint("sha256") in done.stdout
    empty = tmp_path / "none"
    empty.mkdir()
    nothing = subprocess.run(
        [bash, "-eu", "-c", loop.replace(str(tmp_path), str(empty))], capture_output=True
    )
    assert nothing.returncode == 0


def test_a_server_already_set_up_can_still_be_connected(keyed):
    client, _ = keyed
    text = html.unescape(connect_page(client))
    assert "Already set up, or lost what they printed?" in text
    assert 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done' in text


def test_a_paste_from_a_browser_comes_back_as_lines(keyed, offered):
    client, _ = keyed
    stranger = asyncssh.generate_private_key("ssh-ed25519")
    form = trust_form("Set up.\r\n" + printed(stranger) + "\r\n")
    text = said(client.post("/manage/server/trust-key", form))
    assert "Set up.\n256 SHA256:" in text and "\\u000d" not in text


def test_a_paste_survives_a_server_that_cant_be_reached(keyed, monkeypatch):
    from checker.web import manage

    def unreachable(host):
        raise manage.KeyUnavailable("web01 didn't answer.")

    monkeypatch.setattr(manage, "ask_for_key", unreachable)
    client, _ = keyed
    pasted = "Set up.\n256 SHA256:" + "A" * 43 + " root@web01 (ED25519)"
    text = said(client.post("/manage/server/trust-key", trust_form(pasted)))
    assert "didn't answer" in text and pasted in text


def test_the_commands_step_warns_what_the_account_can_do(keyed):
    client, _ = keyed
    text = connect_page(client)
    assert "can act as an administrator" in text and "step 2 of 2" in text
    assert "The key works from any address." in text


def test_an_address_typed_for_a_server_the_commands_dont_suit_isn_t_checked(keyed, unconfirmed):
    from checker.inventory import Host

    client, _ = keyed
    unconfirmed(Host(name="web01", address="192.0.2.1", user="scanner", auth="agent"))
    text = connect_page(client, **{"from": "junk"})
    assert "That isn't an address" not in text and "Where may it sign in from?" not in text
    assert "Ask the server for its key" in text


def test_an_address_goes_into_the_commands_on_the_server_page(keyed):
    client, _ = keyed
    text = html.unescape(connect_page(client, **{"from": "203.0.113.9"}))
    assert 'from="203.0.113.9"' in text and "The key works only from 203.0.113.9." in text
    refused = connect_page(client, **{"from": "not an address"})
    assert "That isn't an address or a range" in refused and "useradd" not in refused
    assert "step 1 of 2" in refused and 'value="not an address"' in refused


def test_pasting_back_what_the_commands_printed_connects_it(keyed, offered):
    client, _ = keyed
    key = offered["key"]
    other = asyncssh.generate_private_key("ecdsa-sha2-nistp256")
    pasted = (
        "Set up. Copy from this line to the end into the server's page:\n"
        f"256 {other.get_fingerprint('sha256')} root@web01 (ECDSA)\n{printed(key)}\n"
    )
    response = client.post("/manage/server/trust-key", trust_form(pasted, **{"from": ""}))
    assert response.status_code == 302
    assert trusted_now() == [key.get_fingerprint("sha256")]
    text = connect_page(client)
    assert "Connect this server" not in text and "identity is confirmed" in text


def test_a_paste_from_another_server_keeps_the_steps_and_says_why(keyed, offered):
    client, _ = keyed
    stranger = asyncssh.generate_private_key("ssh-ed25519")
    form = trust_form("Set up.\n" + printed(stranger), **{"from": "203.0.113.9"})
    response = client.post("/manage/server/trust-key", form)
    text = html.unescape(said(response))
    assert response.status_code == 400 and trusted_now() == []
    assert "That is not the key this server is offering" in text
    assert "Connect this server" in text and 'from="203.0.113.9"' in text


@pytest.mark.parametrize(
    ("changes", "words"),
    [
        ({"auth": "agent"}, "signs in with an SSH agent"),
        ({"auth": "password"}, "logs in with a password"),
        ({"user": "root"}, "can't use the account name root"),
        ({"sudo": "root"}, "has to be root, not"),
        ({"account": "existing", "user": "DOMAIN\\\\jo"}, "need a plainly named account"),
        ({"python": "bin/python3"}, "can't use the Python"),
        ({"key_path": "/nonexistent/key"}, "Make this machine's key"),
    ],
)
def test_a_server_the_commands_don_t_suit_says_why_and_keeps_asking_for_its_key(
    keyed, unconfirmed, changes, words
):
    """Never silent (step 4 of the plan): the Connect box stays, with what to change."""
    from checker.inventory import Host

    client, home = keyed
    fields = {"name": "web01", "address": "192.0.2.1", "user": "scanner", "auth": "key",
              "key_path": str(key_file_of(home)), **changes}  # fmt: skip
    if fields["auth"] != "key":
        fields["key_path"] = None
    unconfirmed(Host(**fields))
    text = html.unescape(connect_page(client))
    section = text.split('<section class="connect"', 1)[1].split("</section>", 1)[0]
    assert "Connect this server" in section and words in section, section
    assert "useradd" not in text and "Ask the server for its key" in text
    fix = ("#settings", "/help#", 'name="agent_key"')  # a way to the fix from the box itself
    assert 'id="settings"' in text and any(way in section for way in fix)
    # Set up some other way only where it signs in some other way: the rest is fixed in Settings.
    elsewhere = "set up on the server some other way" in section
    assert elsewhere == (fields["auth"] == "password"), section


def test_the_prepare_page_is_for_listed_servers_and_contacts_nothing(keyed, monkeypatch):
    from checker.web import manage

    def must_not(host):
        raise AssertionError("contacted a server")

    monkeypatch.setattr(manage, "fetch_host_key", must_not)
    client, _ = keyed
    assert client.get("/manage/server/prepare", {"host": "nope"}).status_code == 404
    assert client.get("/manage/server/prepare", {"host": "web01"}).status_code == 200


def test_a_server_s_words_can_t_steer_what_a_failed_check_advises():
    from checker.web.first_setup import what_to_try

    hostile = (
        "checker: web01: not collected: web01: sudo refused: login refused host key cannot connect"
    )
    assert len(what_to_try([hostile])) == 1 and "administrator" in what_to_try([hostile])[0]
    assert what_to_try(["web01 login refused, said a server"]) == []
    assert "no passphrase" in what_to_try(["checker: web01: cannot read key /k: encrypted"])[0]


def test_the_fleet_survives_a_settings_file_the_reminder_can_t_read(web, inventory, monkeypatch):
    from checker.web import first_setup

    def broken(base):
        raise IndexError("no recipients")

    client, _ = signed_in(web)
    monkeypatch.setattr(first_setup, "key_unsaved", broken)
    assert client.get("/").status_code == 200


def test_first_setup_needs_a_login(web, inventory):
    client, _ = web
    assert client.get("/first-setup").status_code == 302
    assert client.get("/manage/server/prepare?host=web01").status_code == 302
    for path in ("key-saved", "choices", "make-key"):
        assert client.post(f"/first-setup/{path}", {"a": "b"}).status_code == 302
        assert client.get(f"/first-setup/{path}").status_code in (302, 405)


@pytest.mark.parametrize("typed", ["0.0.0.0/0", "::/0", "10.0.0.0/8"])
def test_a_range_too_wide_to_limit_anything_is_refused(keyed, typed):
    client, _ = keyed
    text = prepared(client, **{"from": typed})
    assert "too wide" in text and "useradd" not in text


def test_a_python_path_is_used_as_given_and_only_the_usual_gets_the_os_note(keyed, unconfirmed):
    from checker.inventory import Host

    client, home = keyed
    fields = {"name": "web01", "address": "192.0.2.1", "user": "scanner", "auth": "key",
              "key_path": str(key_file_of(home))}  # fmt: skip
    assert "as on RHEL 9 and 10" in prepared(client)
    unconfirmed(Host(**fields, python="/opt/py/bin/python3"))
    text = prepared(client)
    assert "NOPASSWD: /opt/py/bin/python3 -I -B -" in text and "as on RHEL 9" not in text
    assert 'command="sudo -n -- /opt/py/bin/python3 -I -B -"' in text


def check_step_done(home):
    from checker.web import first_setup

    return first_setup.progress(home[0])["done"]["check"]


def test_a_failed_collection_isn_t_a_first_server_checked(keyed):
    from test_snapshot import add_bundle

    client, home = keyed
    add_bundle(home, "e1", 10, [], status="empty")
    assert check_step_done(home) is False
    assert "Your first server is checked" not in setup_page(client)
    add_bundle(home, "c1", 20, CLEAN)
    assert check_step_done(home) is True


def test_a_bundle_of_a_server_no_longer_listed_doesn_t_count(keyed):
    from test_purge import add

    _, home = keyed
    add(home, "b1", 2, host="gone")
    assert check_step_done(home) is False


def test_a_key_that_can_t_be_read_keeps_the_key_step_open(web, unconfirmed):
    from checker.inventory import Host

    client, _ = signed_in(web)
    unconfirmed(Host(name="web01", address="192.0.2.1", user="s", auth="key", key_path="/none/key"))
    text = setup_page(client)
    assert "/first-setup/make-key" in client.get("/first-setup").content.decode()
    assert "already have their own way" not in text


def test_a_lost_evidence_key_is_said(web, inventory):
    from checker.inventory import home as checker_home

    client, _ = signed_in(web)
    client.post("/first-setup/key-saved", {"a": "b"})
    (checker_home() / "keys" / "evidence-identity.txt").rename(checker_home() / "moved.txt")
    text = setup_page(client)
    assert "isn't where it should be" in text and "nothing to do here" not in text
    (checker_home() / "moved.txt").rename(checker_home() / "keys" / "evidence-identity.txt")


def test_a_refused_choice_is_words_even_with_damaged_files(web, inventory):
    from checker.inventory import hosts_file

    client, _ = signed_in(web)
    reader = _FormReader("/first-setup/choices")
    reader.feed(client.get("/first-setup").content.decode())
    hosts_file().write_text("hosts: [not: right\n")
    form = {**reader.fields, "home_text": "everything", "confirm_password": PASSWORD}
    assert client.post("/first-setup/choices", form).status_code == 400


def test_a_folder_at_the_key_s_path_is_refused_and_two_makes_give_one_key(web, inventory):
    client, home = signed_in(web)
    path = key_file_of(home)
    path.mkdir(parents=True)
    response = client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    assert response.status_code == 400 and "already" in said(response)
    path.rmdir()


@pytest.mark.parametrize(
    ("line", "words"),
    [
        (
            "checker: web01: not collected (empty): web01: login refused for scanner",
            "refused this machine's login",
        ),
        (
            "checker: web01: not collected (empty): web01: sudo refused: a password is required",
            "couldn't act as an administrator",
        ),
        (
            "checker: web01: not collected (empty): web01: cannot connect: Connection lost",
            "couldn't reach the server",
        ),
    ],
)
def test_a_failed_check_says_what_to_look_at(web, inventory, line, words, monkeypatch):
    from django.utils import timezone

    from checker.web import runs
    from checker.web.models import CheckRun

    client, _ = signed_in(web)
    run = CheckRun.objects.create(
        kind="check", hosts=json.dumps(["web01"]), who="jo", address="", started_at=timezone.now()
    )
    monkeypatch.setattr(runs, "output_lines", lambda run_id: [line])
    text = said(client.get(f"/checks/{run.id}"))
    assert words in text and "/manage/server/prepare?host=web01" in text


# --- People and what they may do --------------------------------------------------------------


def person(name, full=False):
    """A signed-in browser for an account made as the pages would have made it."""
    client = browser()
    client.force_login(account_named(name, full=full))
    return client


def form_values_of(client, action, name=None):
    """A form's fields as a browser would send them: the page's filter mustn't change them."""
    page = f"/manage/people/person?{urlencode({'name': name})}" if name else "/manage/people"
    text = client.get(page).content.decode()
    found = []
    for piece in text.split("<form")[1:]:
        if f'action="{action}"' not in piece.split(">")[0]:
            continue
        reader = _FormReader(action)
        reader.feed("<form" + piece.split("</form>")[0] + "</form>")
        found.append(reader.fields)
    if name is not None:
        found = [fields for fields in found if fields.get("name") == name]
    assert found, action
    return {**found[0], "confirm_password": PASSWORD}


def link_in(response):
    match = re.search(r"https?://[^\s<]*/join/([A-Za-z0-9_-]+)", response.content.decode())
    assert match, response.content.decode()[:600]
    return match.group(0), match.group(1)


def actions_recorded():
    from checker.web.models import ActionRecord

    return [
        (row.who, row.action, row.target, row.outcome, row.detail)
        for row in ActionRecord.objects.order_by("id")
    ]


def invite(client, name="sam", access="view"):
    return client.post(
        "/manage/people/invite",
        {"name": name, "access": access, "confirm_password": PASSWORD},
    )


# Every page, by what someone who can only view may do with it. A new page has to be added here.
VIEW_ONLY_MAY_USE = {
    "favicon_svg",
    "favicon_ico",
    "theme",
    "check_updates",
    "fleet",
    "host",
    "host_findings",
    "host_in_order",
    "evidence",
    "threats",
    "activity",
    "checks",
    "check",
    "two_factor_setup",
    "two_factor_start",
    "two_factor_turn_on",
    "two_factor_manage",
    "two_factor_new_codes",
    "two_factor_codes_saved",
    "two_factor_turn_off",
    "password_change",
    "confirm_only",  # confirming for a password change, which a viewer makes too
    # Open before anyone is known to be anyone.
    "help",
    "login",
    "logout",
    "two_factor",
    "setup",
    "join",
    "style",
    "font",
}


def test_every_route_is_closed_to_view_only_unless_it_is_named_here(web):
    """By walking them all, so nothing new can reach someone who can only view by accident."""
    from django.urls import get_resolver

    from checker.web.actions import GATED
    from checker.web.models import ActionRecord

    _, home = web
    analysed(home, "b1", 10, CLEAN)
    client = person("viewer")
    names = set()
    for pattern in get_resolver("checker.web.urls").url_patterns:
        names.add(pattern.name)
        if pattern.name in VIEW_ONLY_MAY_USE:
            continue
        path = "/" + route_path(pattern)
        before = ActionRecord.objects.count()
        if pattern.callback in GATED:
            response = client.post(path, {"host": "web01", "confirm_password": PASSWORD})
            assert response.status_code == 403, path
            row = ActionRecord.objects.order_by("-id").first()
            assert ActionRecord.objects.count() == before + 1, path
            assert (row.who, row.outcome, row.target) == ("viewer", "refused", path)
        else:
            assert client.get(path).status_code == 403, path
            assert client.head(path).status_code == 403, path
            assert ActionRecord.objects.count() == before, path
    assert VIEW_ONLY_MAY_USE <= names  # a name left over would hide a mistake


@pytest.mark.parametrize("view", ["fleet", "threats", "activity", "checks", "two_factor_manage"])
def test_view_only_can_read(web, view):
    from django.urls import reverse

    assert person("viewer").get(reverse(view)).status_code == 200


def test_view_only_can_read_results_and_evidence(web):
    _, home = web
    analysed(home, "b1", 10, ROOTED)
    client = person("viewer")
    text = said(client.get("/hosts/web01"))
    assert "For an investigator" in text and 'class="excerpts"' in text


@pytest.fixture
def pages_with_everything(web, inventory, home, monkeypatch):
    """Every viewable page, with whatever it can offer on it: a server that can be checked, a check
    running and one that ended with advice, and the page for a check that lost the race."""
    from django.utils import timezone

    from checker.web import first_setup, runs
    from checker.web.models import CheckRun

    analysed(home, "b1", 10, CLEAN)
    run = lambda: CheckRun.objects.create(  # noqa: E731
        kind="check", hosts='["web01"]', who="jo", address="", started_at=timezone.now()
    )
    running, ended, advice = run(), run(), run()
    for finished in (ended, advice):
        finished.finished_at = timezone.now()
    advice.kind = "advice"
    ended.save()
    advice.save()
    monkeypatch.setattr(runs, "is_running", lambda run_id: run_id == running.id)
    monkeypatch.setattr(
        runs, "output_lines", lambda run_id: [f"checker: {first_setup.WHAT_TO_TRY[0][0]}"]
    )
    return [
        "/",
        "/hosts/web01",
        "/hosts/web01/evidence",
        "/checks",
        f"/checks/{running.id}",
        f"/checks/{running.id}?busy=1",
        f"/checks/{ended.id}",
        f"/checks/{advice.id}",
        "/threats",
        "/activity",
    ]


def links_and_forms(client, page):
    text = html.unescape(client.get(page).content.decode())
    links = re.findall(r'<a href="(/[^"]*)"', text)
    forms = re.findall(r'<form(?: class="[^"]*")? method="post" action="(/[^"]*)"', text)
    return links, forms


def test_view_only_is_not_offered_what_it_would_be_refused(pages_with_everything):
    from django.urls import resolve

    from checker.web.middleware import BEFORE_SECOND_STEP, FOR_VIEWERS

    client = person("viewer")
    for page in pages_with_everything:
        links, forms = links_and_forms(client, page)
        for link in links:
            assert client.get(link).status_code != 403, (page, link)
        for form in forms:
            view = resolve(form).func
            assert view in FOR_VIEWERS or view in BEFORE_SECOND_STEP, (page, form)


def test_full_access_is_still_offered_them(pages_with_everything):
    """Or the test above would pass with nothing on the pages to hide."""
    client = person("boss", full=True)
    found = set()
    for page in pages_with_everything:
        links, forms = links_and_forms(client, page)
        found |= {link.partition("?")[0] for link in links} | set(forms)
    assert {
        "/manage",
        "/checks/new",
        "/decide",
        "/checks/analyze",
        "/manage/server/prepare",
    } <= found
    assert any(path.endswith("/stop") for path in found)


def test_an_account_with_no_access_row_can_only_view(web):
    from django.contrib.auth import get_user_model

    client = browser()
    client.force_login(get_user_model().objects.create_user("norow", password=PASSWORD))
    assert client.get("/").status_code == 200
    assert client.get("/manage").status_code == 403


def test_the_first_account_has_full_access(web):
    from checker.web.accounts import create_first_account, has_full_access, setup_link

    token = link_token(setup_link("http://x"))
    assert has_full_access(create_first_account(token, "first", PASSWORD))


def test_accounts_from_before_roles_keep_full_access(tmp_path):
    """In its own process, from a database as the last version left it."""
    probe = """
import sys
from pathlib import Path
from checker.web.app import configure
configure(Path(sys.argv[1]))
from django.contrib.auth import get_user_model
from django.core.management import call_command
from checker.web.accounts import has_full_access
from checker.web.models import Access
call_command("migrate", "web", "0004", verbosity=0)
from django.db import connection
with connection.cursor() as cursor:
    cursor.execute(
        "INSERT INTO auth_user (username, password, is_superuser, first_name, last_name, email,"
        " is_staff, is_active, date_joined) VALUES ('old', 'x', 0, '', '', '', 0, 1,"
        " '2026-10-31T00:00:00')"
    )
call_command("migrate", verbosity=0)
print(has_full_access(get_user_model().objects.get(username="old")))
"""
    run = subprocess.run(
        [sys.executable, "-c", probe, str(tmp_path)], capture_output=True, text=True, check=True
    )
    assert run.stdout.strip() == "True"


def test_inviting_someone_and_them_joining(web):
    from django.contrib.auth import authenticate

    from checker.web.accounts import has_full_access

    client, _ = signed_in(web)
    response = invite(client)
    assert response.status_code == 200
    link, token = link_in(response)
    assert link.startswith("http://testserver/join/")
    new = browser()
    assert "invited as <strong>sam</strong>" in new.get(f"/join/{token}").content.decode()
    assert not authenticate(username="sam", password=PASSWORD)
    response = new.post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD})
    assert response.status_code == 302
    assert authenticate(username="sam", password=PASSWORD)
    assert new.get("/").status_code == 200  # signed in by joining
    from django.contrib.auth import get_user_model

    assert not has_full_access(get_user_model().objects.get(username="sam"))
    assert new.get("/manage").status_code == 403
    recorded = actions_recorded()
    assert ("jo", "invited someone", "sam", "done", "view only") in recorded
    assert ("sam", "joined", "", "done", "") in recorded
    # Spent.
    assert browser().get(f"/join/{token}").status_code == 404
    gone = browser().post(
        f"/join/{token}",
        {"password": "another long password", "password2": "another long password"},
    )
    assert gone.status_code == 404
    assert authenticate(username="sam", password=PASSWORD)


def test_full_access_can_be_given_when_inviting(web):
    client, _ = signed_in(web)
    _, token = link_in(invite(client, access="full"))
    new = browser()
    new.post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD})
    assert new.get("/manage").status_code == 200


def test_an_invitation_defaults_to_view_only_for_anything_but_full(web):
    client, _ = signed_in(web)
    _, token = link_in(invite(client, access="everything"))
    new = browser()
    new.post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD})
    assert new.get("/manage").status_code == 403


def test_the_form_starts_at_view_only(web):
    client, _ = signed_in(web)
    assert form_values_of(client, "/manage/people/invite")["access"] == "view"


def test_inviting_needs_the_password_again(web):
    from django.contrib.auth import get_user_model

    client, _ = signed_in(web)
    response = client.post(
        "/manage/people/invite",
        {"name": "sam", "access": "full", "confirm_password": "wrong"},
    )
    assert response.status_code == 403
    assert not get_user_model().objects.filter(username="sam").exists()


def test_behind_a_proxy_the_link_uses_the_address_people_use(web, settings_override):
    client, _ = signed_in(web)
    settings_override(CHECKER_PUBLIC_URL="https://checker.example")
    link, _ = link_in(invite(client))
    assert link.startswith("https://checker.example/join/")


def test_only_the_links_hash_is_kept(web):
    from checker.web.models import Invitation

    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    row = Invitation.objects.get()
    assert token not in row.token_hash and len(row.token_hash) == 64
    assert token not in str(actions_recorded())


def test_the_link_is_on_the_page_it_was_made_for_and_no_other(web):
    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    assert token not in client.get("/manage/people").content.decode()


def test_a_link_runs_out(web):
    from django.utils import timezone

    from checker.web.models import Invitation

    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    Invitation.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    response = browser().post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD})
    assert response.status_code == 404
    assert "Link ran out" in client.get("/manage/people").content.decode()


@pytest.mark.parametrize(
    ("password", "again", "words"),
    [
        (PASSWORD, "something else entirely", "match"),
        ("short", "short", "too short"),
        ("sam", "sam", "too short"),
    ],
)
def test_a_bad_password_leaves_the_link_working(web, password, again, words):
    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    new = browser()
    response = new.post(f"/join/{token}", {"password": password, "password2": again})
    assert response.status_code == 400 and words in response.content.decode()
    assert (
        new.post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD}).status_code == 302
    )


@pytest.mark.parametrize(
    ("name", "words"),
    [
        ("", "Choose a name"),
        ("   ", "Choose a name"),
        ("two words", "only letters"),
        ("<b>", "only letters"),
        ("jo", "already an account"),
        ("JO", "already an account"),
        ("x" * 151, "too long"),
    ],
)
def test_a_name_that_cant_be_used_is_refused(web, name, words):
    from django.contrib.auth import get_user_model

    client, _ = signed_in(web)
    before = get_user_model().objects.count()
    response = invite(client, name=name)
    assert response.status_code == 400 and words in response.content.decode()
    assert get_user_model().objects.count() == before
    assert any(row[1] == "invited someone" and row[3] == "failed" for row in actions_recorded())


def test_a_removed_persons_name_is_never_used_again(web):
    client, _ = signed_in(web)
    account_named("sam", full=False)
    assert (
        client.post(
            "/manage/people/remove", form_values_of(client, "/manage/people/remove", name="sam")
        ).status_code
        == 302
    )
    for name in ("sam", "SAM"):
        response = invite(client, name=name)
        assert response.status_code == 400 and "was removed" in response.content.decode()


def test_access_changes_apply_at_once_to_someone_signed_in(web):
    client, _ = signed_in(web)
    other = person("sam", full=False)
    assert other.get("/manage").status_code == 403
    fields = form_values_of(client, "/manage/people/access", name="sam")
    assert fields["access"] == "full"
    assert client.post("/manage/people/access", fields).status_code == 302
    assert other.get("/manage").status_code == 200
    fields = form_values_of(client, "/manage/people/access", name="sam")
    assert fields["access"] == "view"
    assert client.post("/manage/people/access", fields).status_code == 302
    assert other.get("/manage").status_code == 403
    recorded = actions_recorded()
    assert ("jo", "changed someone's access", "sam", "done", "now full access") in recorded
    assert ("jo", "changed someone's access", "sam", "done", "now view only") in recorded


def test_removing_someone_ends_everything_they_had(web):
    from django.contrib.auth import authenticate, get_user_model
    from django.contrib.sessions.models import Session

    client, _ = signed_in(web)
    other = person("sam", full=True)
    with_app(get_user_model().objects.get(username="sam"))
    fields = form_values_of(client, "/manage/people/remove", name="sam")
    assert client.post("/manage/people/remove", fields).status_code == 302
    assert other.get("/").status_code == 302  # signed out
    assert not authenticate(username="sam", password=PASSWORD)
    from checker.web.accounts import has_full_access

    sam = get_user_model().objects.get(username="sam")
    assert not sam.is_active and not has_full_access(sam)
    assert client.session.session_key in {row.session_key for row in Session.objects.all()}
    assert Session.objects.count() == 1, "only the one who removed them is still signed in"
    login = browser().post("/login", {"username": "sam", "password": PASSWORD})
    assert login.status_code == 403
    assert "sam" in client.get("/manage/people").content.decode()  # the record's name stays listed
    assert ("jo", "removed someone", "sam", "done", "") in actions_recorded()


def test_a_removed_persons_link_stops_working(web):
    from checker.web.models import Invitation

    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    fields = form_values_of(client, "/manage/people/remove", name="sam")
    assert client.post("/manage/people/remove", fields).status_code == 302
    assert browser().get(f"/join/{token}").status_code == 404
    assert not Invitation.objects.exists()


def test_a_new_link_clears_what_they_had_and_replaces_the_old_link(web):
    from django.contrib.auth import authenticate, get_user_model

    from checker.web import two_factor

    client, _ = signed_in(web)
    _, old = link_in(invite(client))
    new_browser = browser()
    new_browser.post(f"/join/{old}", {"password": PASSWORD, "password2": PASSWORD})
    sam = get_user_model().objects.get(username="sam")
    with_app(sam)
    fields = form_values_of(client, "/manage/people/new-link", name="sam")
    response = client.post("/manage/people/new-link", fields)
    assert response.status_code == 200
    _, token = link_in(response)
    assert new_browser.get("/").status_code == 302
    assert not authenticate(username="sam", password=PASSWORD)
    assert not two_factor.is_on(sam)
    assert browser().get(f"/join/{old}").status_code == 404
    fresh = browser()
    assert (
        fresh.post(
            f"/join/{token}",
            {"password": "another long password", "password2": "another long password"},
        ).status_code
        == 302
    )
    assert authenticate(username="sam", password="another long password")
    assert ("jo", "made a new sign-in link", "sam", "done", "") in actions_recorded()


def test_a_new_link_keeps_their_access(web):
    client, _ = signed_in(web)
    account_named("sam", full=True)
    fields = form_values_of(client, "/manage/people/new-link", name="sam")
    _, token = link_in(client.post("/manage/people/new-link", fields))
    new = browser()
    new.post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD})
    assert new.get("/manage").status_code == 200


@pytest.mark.parametrize(
    "path", ["/manage/people/access", "/manage/people/remove", "/manage/people/new-link"]
)
def test_nobody_does_these_to_their_own_account(web, path):
    from checker.web.accounts import has_full_access

    client, _ = signed_in(web)
    account_named("sam", full=False)
    response = client.post(path, {"name": "jo", "access": "view", "confirm_password": PASSWORD})
    assert response.status_code == 400 and "your own account" in response.content.decode()
    from django.contrib.auth import authenticate, get_user_model

    jo = get_user_model().objects.get(username="jo")
    assert has_full_access(jo) and jo.is_active and authenticate(username="jo", password=PASSWORD)


def test_the_people_page_offers_nothing_against_your_own_account(web):
    client, _ = signed_in(web)
    account_named("sam", full=False)
    text = client.get("/manage/people").content.decode()
    assert "person?name=sam" in text and "person?name=jo" not in text
    assert client.get("/manage/people/person?name=jo").status_code == 302
    assert client.get("/manage/people/person?name=nobody").status_code == 302
    assert 'value="sam"' in client.get("/manage/people/person?name=sam").content.decode()


@pytest.mark.parametrize(
    "path", ["/manage/people/access", "/manage/people/remove", "/manage/people/new-link"]
)
def test_someone_who_isnt_there_or_is_removed_is_refused(web, path):
    client, _ = signed_in(web)
    assert (
        "no account called"
        in client.post(path, {"name": "nobody", "confirm_password": PASSWORD}).content.decode()
    )
    account_named("sam", full=False)
    fields = form_values_of(client, "/manage/people/remove", name="sam")
    assert client.post("/manage/people/remove", fields).status_code == 302
    response = client.post(path, {"name": "sam", "access": "full", "confirm_password": PASSWORD})
    assert response.status_code == 400 and "has been removed" in response.content.decode()
    from django.contrib.auth import get_user_model

    from checker.web.accounts import has_full_access

    assert not has_full_access(get_user_model().objects.get(username="sam"))


def test_two_people_cant_remove_each_other_and_leave_nobody(web):
    """Each passed the gate before the other's change landed: it's looked at again in the write."""
    from django.contrib.auth import get_user_model

    from checker.web import accounts

    a, b = account_named("aa"), account_named("bb")
    accounts.remove(a, "bb")
    # The request by bb already past the gate and its password, as if at the same moment.
    b = get_user_model().objects.get(username="bb")
    with pytest.raises(accounts.PersonProblem):
        accounts.remove(b, "aa")
    with pytest.raises(accounts.PersonProblem):
        accounts.set_access(b, "aa", False)
    with pytest.raises(accounts.PersonProblem):
        accounts.new_link(b, "aa")
    with pytest.raises(accounts.PersonProblem):
        accounts.invite(b, "cc", True)
    assert accounts.has_full_access(get_user_model().objects.get(username="aa"))


def test_a_name_with_odd_characters_survives_the_forms(web):
    """The first account can have any name, and the page's filter would change it in a form."""
    client, _ = signed_in(web)
    account_named("back\\slash", full=False)
    fields = form_values_of(client, "/manage/people/access", name="back\\slash")
    assert client.post("/manage/people/access", fields).status_code == 302
    from django.contrib.auth import get_user_model

    from checker.web.accounts import has_full_access

    assert has_full_access(get_user_model().objects.get(username="back\\slash"))


def test_a_hostile_name_does_nothing_on_the_people_page(web):
    client, _ = signed_in(web)
    account_named(HOSTILE[:150], full=False)
    text = client.get("/manage/people").content.decode()
    assert "<script>alert" not in text and "<img src=x" not in text and BIDI not in text
    page = f"/manage/people/person?{urlencode({'name': HOSTILE[:150]})}"
    text = client.get(page).content.decode()
    # A form has to send the name back as it is: nobody sees a hidden field, and it's escaped.
    assert 'value="&lt;script&gt;' in text
    shown = re.sub(r'<input type="hidden"[^>]*>', "", text)
    assert "<script>alert" not in text and "<img src=x" not in text and BIDI not in shown


def test_changing_your_own_password(web):
    from django.contrib.auth import authenticate

    client, _ = signed_in(web)
    other = browser()
    other.force_login(authenticate(username="jo", password=PASSWORD))
    new = "a new long password here"
    response = client.post(
        "/sign-in/password",
        {"password": new, "password2": new, "confirm_password": PASSWORD},
    )
    assert response.status_code == 302 and response["Location"].endswith("?changed=1")
    assert authenticate(username="jo", password=new)
    assert not authenticate(username="jo", password=PASSWORD)
    assert client.get("/").status_code == 200  # this session goes on
    assert other.get("/").status_code == 302  # any other one ends
    assert "Your password is changed" in client.get(response["Location"]).content.decode()
    assert ("jo", "changed their password", "", "done", "") in actions_recorded()


def test_view_only_can_change_its_own_password(web):
    from django.contrib.auth import authenticate

    client = person("viewer")
    new = "a new long password here"
    response = client.post(
        "/sign-in/password",
        {"password": new, "password2": new, "confirm_password": PASSWORD},
    )
    assert response.status_code == 302 and authenticate(username="viewer", password=new)


@pytest.mark.parametrize(
    ("password", "again", "confirm", "status"),
    [
        ("a new long password here", "a different one altogether", PASSWORD, 400),
        ("short", "short", PASSWORD, 400),
        ("a new long password here", "a new long password here", "wrong", 403),
    ],
)
def test_a_bad_password_change_changes_nothing(web, password, again, confirm, status):
    from django.contrib.auth import authenticate

    client, _ = signed_in(web)
    response = client.post(
        "/sign-in/password",
        {"password": password, "password2": again, "confirm_password": confirm},
    )
    assert response.status_code == status
    assert authenticate(username="jo", password=PASSWORD)


def test_a_removed_person_cant_be_given_a_password_from_the_command_line(web):
    from checker.web.accounts import no_such_account, reset_password, turn_off_two_factor

    client, _ = signed_in(web)
    account_named("sam", full=False)
    fields = form_values_of(client, "/manage/people/remove", name="sam")
    client.post("/manage/people/remove", fields)
    assert "removed" in no_such_account("sam")
    assert "removed" in reset_password("sam", "a new long password here")[0]
    assert "removed" in turn_off_two_factor("sam")
    assert "sam" not in no_such_account("nobody")


def test_a_password_from_the_command_line_ends_an_invitation(web):
    from checker.web.accounts import reset_password

    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    assert reset_password("sam", "a new long password here") == []
    assert browser().get(f"/join/{token}").status_code == 404


def test_what_a_page_writes_to_the_store_names_the_person(web, unconfirmed):
    from checker.evidence import Store, database_file, who_and_where

    machine_account = who_and_where()[0]
    client = person("sam", full=True)
    assert client.post("/manage/server/change", page_form(client, group="db")).status_code == 302
    store = Store(database_file(web[1][0]))
    try:
        row = store.config_changes()[-1]
    finally:
        store.close()
    assert row["setting"] == "hosts.web01" and row["operator"] == "sam (web interface)"
    assert who_and_where()[0] == machine_account  # and only for that request


def test_a_check_started_from_a_page_is_told_who_started_it(web, monkeypatch):
    from checker.evidence import WEB_PERSON_VARIABLE, who_and_where
    from checker.web import runs

    seen = {}

    def popen(command, **kwargs):
        seen.update(kwargs["env"])
        raise OSError("stop here")

    monkeypatch.setattr(runs.subprocess, "Popen", popen)
    with pytest.raises(OSError, match="stop here"):
        runs.start("check", ["web01"], "sam" + BIDI + chr(7), "127.0.0.1")
    assert seen[WEB_PERSON_VARIABLE] == "sam"
    monkeypatch.setenv(WEB_PERSON_VARIABLE, seen[WEB_PERSON_VARIABLE])
    assert who_and_where()[0] == "sam (web interface)"


@pytest.mark.parametrize("what", ["remove", "new_link"])
def test_a_password_change_in_flight_cant_undo_a_lock_out(web, monkeypatch, what):
    """The password was right when it was checked, but the account has been taken away since."""
    from django.contrib.auth import authenticate, get_user_model

    from checker.web import accounts

    boss = account_named("boss")
    thief = person("sam", full=True)
    real = accounts.make_password

    def landing_midway(password):
        getattr(accounts, what)(boss, "sam")
        return real(password)

    monkeypatch.setattr(accounts, "make_password", landing_midway)
    new = "a new long password here"
    response = thief.post(
        "/sign-in/password", {"password": new, "password2": new, "confirm_password": PASSWORD}
    )
    assert response.status_code == 400 and "signed out" in response.content.decode()
    sam = get_user_model().objects.get(username="sam")
    assert not sam.has_usable_password() and sam.is_active is (what == "new_link")
    assert not authenticate(username="sam", password=new)
    assert thief.get("/").status_code == 302


def test_a_password_set_on_the_command_line_cant_bring_someone_back(web, monkeypatch):
    from django.contrib.auth import authenticate, get_user_model

    from checker.web import accounts

    boss = account_named("boss")
    account_named("sam", full=False)
    real = accounts.validate_password

    def landing_midway(*args):
        accounts.remove(boss, "sam")
        real(*args)

    monkeypatch.setattr(accounts, "validate_password", landing_midway)
    new = "a new long password here"
    assert "removed" in accounts.reset_password("sam", new)[0]
    assert not get_user_model().objects.get(username="sam").is_active
    assert not authenticate(username="sam", password=new)


def test_joining_clears_whatever_a_request_left_behind_during_a_lock_out(web):
    from django.contrib.auth import get_user_model

    from checker.web import two_factor

    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    with_app(get_user_model().objects.get(username="sam"))
    new = browser()
    new.post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD})
    assert not two_factor.is_on(get_user_model().objects.get(username="sam"))
    assert new.get("/").status_code == 200


@pytest.mark.parametrize(
    ("path", "fields", "words"),
    [
        ("/sign-in/password", {"password": "short", "password2": "short"}, "too short"),
        ("/manage/people/invite", {"name": "jo", "access": "view"}, "already an account"),
    ],
)
def test_a_form_that_cant_work_doesnt_use_up_a_code(web, path, fields, words):
    """It says so before asking for the password or code at all, so neither is spent."""
    from checker.web.models import WrongConfirmation

    client, _, _ = verified_client(web)
    response = client.post(path, fields)
    assert response.status_code == 400 and words in response.content.decode()
    assert not WrongConfirmation.objects.exists()


def test_a_first_account_needs_a_plain_name_too(web):
    from django.contrib.auth import get_user_model

    from checker.web.accounts import setup_link

    client, _ = web
    token = link_token(setup_link("http://x"))
    for name in ("line\nbreak", "\u200b", "sam (web interface)"):
        response = setup_post(client, token, username=name)
        assert "only letters" in response.content.decode()
    assert not get_user_model().objects.exists()


def test_a_name_with_nothing_printable_falls_back_to_this_machines_account(monkeypatch):
    import getpass

    from checker.evidence import WEB_PERSON_VARIABLE, acting_for, who_and_where

    monkeypatch.delenv(WEB_PERSON_VARIABLE, raising=False)
    with acting_for("\u200b"):
        assert who_and_where()[0] == getpass.getuser()
    with acting_for("sam"):
        assert who_and_where()[0] == "sam (web interface)"


@pytest.mark.parametrize("taken", ["\u00c9mile", "\u00e9mile"])
def test_names_differing_only_in_case_are_the_same_in_any_language(web, taken):
    client, _ = signed_in(web)
    account_named(taken, full=False)
    for name in ("\u00c9mile", "\u00e9mile", "\u00c9MILE"):
        assert invite(client, name=name).status_code == 400


def test_a_removed_name_stays_taken_in_any_language(web):
    client, _ = signed_in(web)
    account_named("\u00d6zge", full=False)
    fields = form_values_of(client, "/manage/people/remove", name="\u00d6zge")
    assert client.post("/manage/people/remove", fields).status_code == 302
    response = invite(client, name="\u00f6zge")
    assert response.status_code == 400 and "was removed" in response.content.decode()


def test_a_long_link_isnt_cut(web, settings_override):
    client, _ = signed_in(web)
    settings_override(CHECKER_PUBLIC_URL="https://" + "a" * 280 + ".example")
    link, token = link_in(invite(client))
    assert link.endswith(f"/join/{token}") and len(token) >= 40


@pytest.mark.parametrize("kind", ["join", "s"])
def test_a_link_stays_out_of_the_log_when_it_fails(web, monkeypatch, caplog, kind):
    """It's still good afterwards, and a log is read by more people than the link was given to."""
    from checker.web import accounts
    from checker.web.accounts import setup_link

    def broken(*args):
        raise RuntimeError("the tool's own error")

    if kind == "join":
        client, _ = signed_in(web)
        _, token = link_in(invite(client))
        monkeypatch.setattr(accounts, "accept", broken)
    else:
        token = link_token(setup_link("http://x"))
        monkeypatch.setattr(accounts, "create_first_account", broken)
    with caplog.at_level("ERROR", logger="django.request"):
        response = browser().post(
            f"/{kind}/{token}", {"username": "jo", "password": PASSWORD, "password2": PASSWORD}
        )
    assert response.status_code == 500
    assert f"/{kind}/(hidden)" in caplog.text and token not in caplog.text


def out_of_date_hash(password):
    from django.contrib.auth.hashers import PBKDF2PasswordHasher

    hasher = PBKDF2PasswordHasher()
    return hasher.encode(password, hasher.salt(), hasher.iterations - 1000)


@pytest.mark.parametrize("path", ["/login", "/sign-in/password"])
def test_upgrading_an_old_hash_cant_undo_a_lock_out(web, monkeypatch, path):
    """Django's own upgrade writes after a slow check, whatever has happened since."""
    from django.contrib.auth import authenticate, get_user_model
    from django.contrib.auth.hashers import PBKDF2PasswordHasher

    from checker.web import accounts

    boss = account_named("boss")
    sam = account_named("sam")
    sam.password = out_of_date_hash(PASSWORD)
    sam.save()
    thief = browser()
    if path != "/login":
        thief.force_login(sam)
    real = PBKDF2PasswordHasher.verify

    def landing_midway(self, password, encoded):
        if not get_user_model().objects.get(username="sam").has_usable_password():
            return real(self, password, encoded)
        accounts.new_link(boss, "sam")
        return real(self, password, encoded)

    monkeypatch.setattr(PBKDF2PasswordHasher, "verify", landing_midway)
    new = "a new long password here"
    thief.post(
        path,
        {
            "username": "sam",
            "password": PASSWORD if path == "/login" else new,
            "password2": new,
            "confirm_password": PASSWORD,
        },
    )
    monkeypatch.undo()
    assert not get_user_model().objects.get(username="sam").has_usable_password()
    assert not authenticate(username="sam", password=PASSWORD)
    assert not authenticate(username="sam", password=new)
    assert thief.get("/manage").status_code == 302


def test_an_old_hash_is_still_upgraded_at_sign_in(web):
    from django.contrib.auth import get_user_model
    from django.contrib.auth.hashers import PBKDF2PasswordHasher

    from checker.web.hashing import out_of_date

    sam = account_named("sam")
    sam.password = out_of_date_hash(PASSWORD)
    sam.save()
    assert out_of_date(sam.password)
    client = browser()
    assert client.post("/login", {"username": "sam", "password": PASSWORD}).status_code == 302
    sam = get_user_model().objects.get(username="sam")
    assert not out_of_date(sam.password) and PBKDF2PasswordHasher.algorithm in sam.password
    assert client.get("/").status_code == 200  # the session survives it


@pytest.mark.parametrize(
    "name",
    ["\u092a\u094d\u0930\u093f\u092f\u093e", "\u0e1e\u0e34\u0e21\u0e1e\u0e4c", "jos\u00e9.m-2"],
)
def test_real_names_in_any_writing_are_accepted(web, name):
    client, _ = signed_in(web)
    _, token = link_in(invite(client, name=name))
    assert token


def test_a_check_that_breaks_is_still_recorded(web, monkeypatch):
    from checker.web import accounts

    def broken(name):
        raise RuntimeError("the tool's own error")

    client, _ = signed_in(web)
    monkeypatch.setattr(accounts, "new_name_problem", broken)
    assert invite(client).status_code == 500
    assert ("jo", "invited someone", "sam", "failed", "RuntimeError") in actions_recorded()


def test_view_only_with_no_servers_is_told_who_can_add_one(web):
    text = person("viewer").get("/").content.decode()
    assert "Someone with full access" in text and "/first-setup" not in text


def test_the_guarded_upgrade_itself_cant_undo_a_lock_out(web, monkeypatch):
    from django.contrib.auth import get_user_model

    from checker.web import accounts

    boss, sam = account_named("boss"), account_named("sam")
    sam.password = out_of_date_hash(PASSWORD)
    sam.save()
    real = accounts.make_password

    def landing_midway(password):
        accounts.new_link(boss, "sam")
        return real(password)

    monkeypatch.setattr(accounts, "make_password", landing_midway)
    accounts.upgrade_password_hash(sam, PASSWORD)
    assert not get_user_model().objects.get(username="sam").has_usable_password()


def test_someone_given_a_new_link_cant_finish_managing_people(web):
    """Their request confirmed the old password, and a new link leaves their access as it was."""
    from django.contrib.auth import get_user_model

    from checker.web import accounts

    a, b = account_named("aa"), account_named("bb")
    accounts.new_link(a, "bb")  # bb here is the user as their request read it, just before this
    for attempt in (
        lambda: accounts.remove(b, "aa"),
        lambda: accounts.set_access(b, "aa", False),
        lambda: accounts.new_link(b, "aa"),
        lambda: accounts.invite(b, "cc", True),
    ):
        with pytest.raises(accounts.PersonProblem):
            attempt()
    assert accounts.has_full_access(get_user_model().objects.get(username="aa"))
    assert not get_user_model().objects.filter(username="cc").exists()


def test_a_long_name_in_another_writing_can_still_be_managed(web):
    """Each character takes nine in an address, past what the page's filter would let through."""
    client, _ = signed_in(web)
    name = "\u4e2d" * 40
    account_named(name, full=False)
    text = html.unescape(client.get("/manage/people").content.decode())
    link = re.search(r'href="(/manage/people/person\?name=[^"]*)"', text).group(1)
    assert f'value="{name}"' in client.get(link).content.decode()


def test_a_wrong_password_on_an_old_hash_takes_as_long_as_any_other(web, monkeypatch):
    from django.contrib.auth.hashers import PBKDF2PasswordHasher

    from checker.web.hashing import NoUpgradeWhileChecking

    evened = []
    monkeypatch.setattr(
        PBKDF2PasswordHasher, "harden_runtime", lambda self, *args: evened.append(args)
    )
    hasher, old = NoUpgradeWhileChecking(), out_of_date_hash(PASSWORD)
    assert hasher.verify(PASSWORD, old) and not evened
    assert not hasher.verify("wrong", old) and len(evened) == 1
    assert not hasher.verify("wrong", hasher.encode(PASSWORD, hasher.salt())) and len(evened) == 1


# --- Only through the proxy, and a limit on starting checks -----------------------------------


def test_only_an_https_address_with_no_certificate_here_means_a_proxy(tmp_path):
    def made(url, tls=False):
        return web_app.django_settings(tmp_path, url, tls)

    behind = made("https://checker.example")
    assert behind["CHECKER_BEHIND_PROXY"] and behind["CHECKER_PROXY_SECRET"]
    for direct in (made(None), made("http://127.0.0.1:8088"), made("https://c.example", tls=True)):
        assert not direct["CHECKER_BEHIND_PROXY"] and direct["CHECKER_PROXY_SECRET"] is None


def test_the_proxys_secret_is_kept_owner_only_and_stays_the_same(tmp_path):
    first = web_app.proxy_secret(tmp_path)
    path = tmp_path / "keys" / web_app.PROXY_SECRET_FILE
    assert len(first) >= 40 and path.stat().st_mode & 0o777 == 0o600
    path.chmod(0o644)
    assert web_app.proxy_secret(tmp_path) == first
    assert path.stat().st_mode & 0o777 == 0o600


def test_starting_with_no_proxy_makes_no_secret(tmp_path):
    web_app.django_settings(tmp_path)
    assert not (tmp_path / "keys" / web_app.PROXY_SECRET_FILE).exists()


SECRET = {"HTTP_X_CHECKER_PROXY_SECRET": "the right secret"}


@pytest.fixture
def behind_proxy(settings_override):
    settings_override(CHECKER_BEHIND_PROXY=True, CHECKER_PROXY_SECRET="the right secret")


@pytest.mark.parametrize(
    "wrong", [None, "", "wrong", "the right secre", "the right secret ", "\u00e9"]
)
@pytest.mark.parametrize("path", ["/", "/login", "/style.css", "/nothing-here"])
def test_a_request_without_the_secret_is_refused(web, behind_proxy, path, wrong):
    client, _ = web
    extra = {} if wrong is None else {"HTTP_X_CHECKER_PROXY_SECRET": wrong}
    for response in (client.get(path, **extra), client.post(path, {"x": "1"}, **extra)):
        assert response.status_code == 403 and "through its proxy" in response.content.decode()
        assert "the right secret" not in response.content.decode()
        assert response["Content-Security-Policy"]


def test_a_login_without_the_secret_counts_for_nothing_and_says_nothing(web, behind_proxy):
    from checker.web.models import ActionRecord, LoginAttempt

    client, _ = web
    forged = {"HTTP_X_FORWARDED_FOR": "198.51.100.66"}
    assert client.post("/login", {"username": "jo", "password": "no"}, **forged).status_code == 403
    assert not LoginAttempt.objects.exists() and not ActionRecord.objects.exists()


def test_with_the_secret_the_address_is_the_one_the_proxy_added(web, behind_proxy):
    from checker.web.models import LoginAttempt

    client, _ = web
    forged = {"HTTP_X_FORWARDED_FOR": "203.0.113.9, 198.51.100.66", **SECRET}
    assert client.get("/login", **SECRET).status_code == 200
    assert client.post("/login", {"username": "jo", "password": "no"}, **forged).status_code == 403
    assert LoginAttempt.objects.get().address == "198.51.100.66"


def test_no_proxy_means_no_secret_is_asked_for(web):
    client, _ = web
    assert client.get("/login").status_code == 200


def test_starting_behind_a_proxy_says_what_it_needs_and_not_the_secret(
    _django, tmp_path, monkeypatch, capsys
):
    class Stop(Exception):
        pass

    def configure(*args, **kwargs):
        web_app.proxy_secret(tmp_path)

    monkeypatch.setattr(web_app, "configure", configure)
    monkeypatch.setattr("checker.web.accounts.setup_link", lambda address: None)
    monkeypatch.setattr(
        "django.core.wsgi.get_wsgi_application", lambda: (_ for _ in ()).throw(Stop())
    )
    with pytest.raises(Stop):
        web_app.serve(tmp_path, "127.0.0.1:8088", "https://c.example")
    said = capsys.readouterr().out
    assert web_app.PROXY_SECRET_HEADER in said and web_app.PROXY_SECRET_FILE in said
    assert web_app.proxy_secret(tmp_path) not in said
    with pytest.raises(Stop):
        web_app.serve(tmp_path, "127.0.0.1:8088")
    assert web_app.PROXY_SECRET_HEADER not in capsys.readouterr().out


def starts_recorded(who, number, action="started a check", outcome="done", age=timedelta(0)):
    from django.utils import timezone

    from checker.web.models import ActionRecord

    for _ in range(number):
        ActionRecord.objects.create(
            at=timezone.now() - age,
            who=who,
            address="",
            action=action,
            target="",
            outcome=outcome,
            detail="",
        )


@pytest.mark.parametrize(
    ("path", "fields"),
    [
        ("/checks/start", {"host": "web01"}),
        ("/checks/analyze", {"host": "web01"}),
        ("/decide/ask", {"host": "web01"}),  # no password: nor is a code used up to hear this
    ],
)
def test_one_person_can_start_only_so_many_in_an_hour(web, monkeypatch, path, fields):
    from checker.web import accounts, runs

    started = []
    monkeypatch.setattr(runs, "start", lambda *args, **kwargs: started.append(args) or 1)
    client, _ = signed_in(web)
    starts_recorded("jo", accounts.MAX_STARTS)
    response = client.post(path, fields)
    assert response.status_code == 400 and "as many as one person can" in response.content.decode()
    assert not started
    assert actions_recorded()[-1][3] == "failed"


def test_the_limit_is_each_persons_own_and_only_the_last_hour(web):
    from checker.web import accounts

    starts_recorded("jo", accounts.MAX_STARTS - 2)
    starts_recorded("jo", 1, "started an analysis")
    assert not accounts.too_many_starts("jo")
    starts_recorded("jo", 1, "asked the AI advisor for rules")
    assert accounts.too_many_starts("jo") and not accounts.too_many_starts("someone else")
    starts_recorded("old", accounts.MAX_STARTS, age=accounts.START_WINDOW + timedelta(minutes=1))
    assert not accounts.too_many_starts("old")
    starts_recorded("other", accounts.MAX_STARTS, "changed settings")
    assert not accounts.too_many_starts("other")


def test_only_starts_that_went_ahead_count(web):
    from checker.web import accounts

    for outcome in ("started", "failed", "failed: 500", "refused"):
        starts_recorded("jo", accounts.MAX_STARTS, outcome=outcome)
    assert not accounts.too_many_starts("jo")


@pytest.mark.parametrize(
    "failure",
    ["held", "busy", "no process"],
)
def test_a_start_that_didnt_happen_doesnt_count(web, inventory, monkeypatch, failure):
    """Or someone could use up another's starts, or their own during a shortage."""
    from checker.web import accounts, runs

    def refused(*args, **kwargs):
        raise {
            "held": runs.Held(),
            "busy": runs.AlreadyRunning(1),
            "no process": OSError("no memory"),
        }[failure]

    monkeypatch.setattr(runs, "start", refused)
    client, _ = signed_in(web)
    for _ in range(accounts.MAX_STARTS + 1):
        client.post("/checks/analyze", {"host": "web01"})
    assert not accounts.too_many_starts("jo")


def test_real_starts_count_on_every_route(web, inventory, agent, monkeypatch):
    """Through the routes, so a renamed action can't quietly end the limit."""
    from checker.web import accounts, runs

    monkeypatch.setattr(runs, "start", lambda *args, **kwargs: 1)
    client, _ = signed_in(web)
    inventory(key_host())
    for path, fields in (
        ("/checks/start", {"host": "web01"}),
        ("/checks/analyze", {"host": "web01"}),
        ("/decide/ask", {"host": "web01", "confirm_password": PASSWORD}),
    ):
        assert client.post(path, fields).status_code == 302, path
    assert {row[1] for row in actions_recorded() if row[3] == "done"} == set(accounts.STARTS)
    starts_recorded("jo", accounts.MAX_STARTS - 4)
    assert not accounts.too_many_starts("jo")
    starts_recorded("jo", 1)
    assert accounts.too_many_starts("jo")


@pytest.mark.parametrize("peer", ["127.0.0.1", "127.77.5.9", "::1", "::ffff:127.0.0.2"])
@pytest.mark.parametrize("behind", [False, True])
def test_anyone_on_this_machine_counts_as_one_address(web, settings_override, peer, behind):
    """They can send from any of 127.x.y.z, so otherwise each would be a new set of tries."""
    from checker.web.accounts import client_address

    settings_override(CHECKER_BEHIND_PROXY=behind)
    assert client_address(request_from(peer)) == "127.0.0.1"
    assert client_address(request_from("127.0.0.1", peer if behind else None)) == "127.0.0.1"


def test_guessing_from_many_loopback_addresses_is_still_throttled(web, settings_override):
    client, _ = web
    settings_override(CHECKER_BEHIND_PROXY=True)
    account()
    for n in range(5):
        forged = {"HTTP_X_FORWARDED_FOR": f"127.77.5.{n}"}
        client.post("/login", {"username": "jo", "password": "no"}, **forged)
    response = client.post(
        "/login",
        {"username": "jo", "password": PASSWORD},
        HTTP_X_FORWARDED_FOR="127.88.1.1",
    )
    assert "Too many failed attempts" in response.content.decode()


@pytest.mark.parametrize(
    "contents", [b"", b" \n\n", b"a", b"\0" * 44, b"\xff" * 44, b"short-secret"]
)
def test_a_secret_file_that_isnt_one_gets_a_new_secret_and_says_so(tmp_path, capsys, contents):
    path = tmp_path / "keys" / web_app.PROXY_SECRET_FILE
    path.parent.mkdir()
    path.write_bytes(contents)
    made = web_app.proxy_secret(tmp_path)
    assert len(made) >= 40 and path.read_text().strip() == made
    assert path.stat().st_mode & 0o777 == 0o600
    said = capsys.readouterr().err
    assert "the proxy must send it" in said and made not in said


def test_an_empty_secret_refuses_everything_rather_than_nothing(web, settings_override):
    client, _ = web
    settings_override(CHECKER_BEHIND_PROXY=True, CHECKER_PROXY_SECRET="")
    assert client.get("/login").status_code == 403
    assert client.get("/login", HTTP_X_CHECKER_PROXY_SECRET="").status_code == 403


def test_the_secret_comes_before_anything_else_answers(web, behind_proxy):
    client, _ = web
    assert client.get("/login", HTTP_HOST="not-allowed.example").status_code == 403
    too_large = client.post("/login", {"x": "y" * 100_000})
    assert too_large.status_code == 403 and "through its proxy" in too_large.content.decode()


def test_a_malformed_request_doesnt_fill_the_log(tmp_path):
    """A real server, since this depends on what gunicorn does with what it's sent."""
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        port = spare.getsockname()[1]
    env = {**os.environ, "CHECKER_HOME": str(tmp_path)}
    server = subprocess.Popen(
        [sys.executable, "-m", "checker", "web", "--bind", f"127.0.0.1:{port}"],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        for line in server.stdout:
            if " is at " in line:
                break
        bad = b"POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n"
        for _ in range(40):  # the first may come before it's listening
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                    connection.sendall(bad)
                    connection.recv(1024)
                break
            except OSError:
                time.sleep(0.25)
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                connection.sendall(bad)
                connection.recv(1024)
    finally:
        server.terminate()
        _, errors = server.communicate(timeout=15)
    assert "Traceback" not in errors and "Socket error" not in errors, errors[:500]


def test_the_servers_log_level_leaves_out_routine_lines():
    assert web_app.server_options("127.0.0.1:1", None, None)["loglevel"] == "error"


def test_failed_logins_clear_whatever_case_the_name_was_typed_in(web):
    from checker.web import accounts
    from checker.web.models import LoginAttempt

    accounts.record_failure("Jo", "198.51.100.1")
    accounts.clear_failures("jO", "198.51.100.1")
    assert not LoginAttempt.objects.exists()
    user = account()
    accounts.record_failure(user.get_username().upper(), "198.51.100.1")
    accounts._lock_out(user)
    assert not LoginAttempt.objects.exists()
    user.refresh_from_db()
    accounts.record_failure(user.get_username().upper(), "198.51.100.1")
    assert accounts.reset_password(user.get_username(), "a different long password") == []
    assert not LoginAttempt.objects.exists()


def test_the_accounts_database_going_away_is_words_at_the_command_line(_django, capsys):
    from django.db import OperationalError

    from checker import cli

    def gone(args):
        raise OperationalError("server closed the connection")

    assert cli._plain_database_errors(gone)(None) == 1
    assert "server closed" in capsys.readouterr().err

    def other(args):
        raise KeyError("a bug, which should say so")

    with pytest.raises(KeyError):
        cli._plain_database_errors(other)(None)


def test_the_accounts_database_going_away_at_the_setup_link_is_words(
    _django, tmp_path, monkeypatch
):
    from django.db import OperationalError

    from checker.web import accounts

    def gone(address):
        raise OperationalError("server closed the connection")

    monkeypatch.setattr(web_app, "configure", lambda *args, **kwargs: None)
    monkeypatch.setattr(accounts, "setup_link", gone)
    with pytest.raises(web_app.AccountsProblem, match="server closed"):
        web_app.serve(tmp_path, "127.0.0.1:8099")


def test_a_failed_taking_away_adds_to_what_went_wrong_and_doesnt_replace_it(
    _django, monkeypatch, capsys
):
    from django.db import OperationalError

    from checker.web import moving, postgres

    def gone(connection):
        raise OperationalError("gone")

    monkeypatch.setattr(postgres, "drop_ours", gone)
    moving.take_accounts_back()
    assert "empty that database" in capsys.readouterr().err


def _machine(monkeypatch, tmp_path, **facts):
    from datetime import UTC, datetime

    from checker import machine_status

    path = tmp_path / "machine.json"
    facts.setdefault("checked", datetime.now(UTC).isoformat())
    path.write_text(json.dumps(facts))
    monkeypatch.setattr(machine_status, "STATUS", path)


def test_the_machine_notices_are_shown_to_full_access(web, monkeypatch, tmp_path):
    client, _ = signed_in(web)
    assert "log in over SSH with a password" not in client.get("/").content.decode()
    _machine(monkeypatch, tmp_path, ssh_passwords=True, restart_needed=True)
    text = client.get("/").content.decode()
    assert "log in over SSH with a password" in text
    assert "waiting for a restart" in text
    _machine(monkeypatch, tmp_path, ssh_passwords=False, restart_needed=False)
    text = client.get("/").content.decode()
    assert "log in over SSH with a password" not in text and "waiting for a restart" not in text


def test_old_notes_about_the_machine_say_so(web, monkeypatch, tmp_path):
    client, _ = signed_in(web)
    _machine(monkeypatch, tmp_path, ssh_passwords=False, checked="2026-01-01T00:00:00+00:00")
    assert "hasn't been brought up to date" in client.get("/").content.decode()


def test_the_machine_notices_are_not_for_view_only(web, monkeypatch, tmp_path):
    _machine(monkeypatch, tmp_path, ssh_passwords=True, restart_needed=True)
    text = person("viewer").get("/").content.decode()
    assert "log in over SSH with a password" not in text and "waiting for a restart" not in text


def test_the_machine_notices_wait_for_full_sign_in(web, monkeypatch, tmp_path):
    from checker.web import templating

    _machine(monkeypatch, tmp_path, ssh_passwords=True)
    monkeypatch.setattr(templating, "fully_signed_in", lambda request: False)
    assert templating.machine_notices(request_for(account())) == []


def test_a_theme_is_chosen_without_a_script(web):
    client, _ = signed_in(web)
    page = client.get("/").content.decode()
    assert 'action="/theme"' in page and 'value="dark"' in page and 'value="light"' in page
    assert "<script" not in page and "data-theme" not in page.split("<head>")[0]
    response = client.post("/theme", {"theme": "dark", "back": "/threats"})
    assert response.status_code == 302 and response["Location"] == "/threats"
    cookie = response.cookies[settings_value("CHECKER_THEME_COOKIE")]
    assert cookie.value == "dark" and cookie["httponly"] and cookie["samesite"] == "Lax"
    assert '<html lang="en" data-theme="dark">' in client.get("/").content.decode()
    client.post("/theme", {"theme": "light", "back": "/"})
    assert '<html lang="en" data-theme="light">' in client.get("/").content.decode()


def test_a_theme_that_isnt_one_goes_back_to_the_browsers(web):
    client, _ = signed_in(web)
    client.post("/theme", {"theme": "dark", "back": "/"})
    response = client.post("/theme", {"theme": '"><script>', "back": "/"})
    assert response.cookies[settings_value("CHECKER_THEME_COOKIE")].value == ""
    assert "data-theme" not in client.get("/").content.decode()


def test_the_theme_only_ever_returns_to_this_site(web):
    client, _ = signed_in(web)
    for back in ("https://evil.example/", "//evil.example/", "/no-such-page", "javascript:x", ""):
        response = client.post("/theme", {"theme": "dark", "back": back})
        assert response["Location"] == "/", back


def test_the_theme_can_be_chosen_before_signing_in(web):
    client, _ = web
    page = client.get("/login").content.decode()
    assert 'action="/theme"' in page and "Sign out" not in page
    response = client.post("/theme", {"theme": "dark", "back": "/login"})
    assert response.status_code == 302 and response["Location"] == "/login"
    assert '<html lang="en" data-theme="dark">' in client.get("/login").content.decode()


def test_nouriloops_coil_is_the_icon(web):
    client, _ = web
    svg = client.get("/favicon.svg")
    assert svg.status_code == 200 and svg["Content-Type"] == "image/svg+xml"
    assert b"M28 30a4 4 0 0 1 8 0" in svg.content  # the Coil's rope
    assert client.get("/favicon.ico")["Content-Type"] == "image/x-icon"
    assert 'href="/favicon.svg"' in client.get("/login").content.decode()


def test_the_top_bar_marks_where_you_are(web):
    client, _ = signed_in(web)
    page = client.get("/threats").content.decode()
    nav = page.split('<nav class="bar-nav"')[1].split("</nav>")[0]
    wide, menu = nav.split("<details")
    for links in (wide, menu):  # one set for each width
        assert links.count("aria-current") == 1, links
        assert 'href="/threats" aria-current="page"' in links
    security = client.get("/two-factor/manage").content.decode()
    assert 'class="avatar" href="/two-factor/manage"' in security
    assert (
        'aria-current="page"><span class="visually-hidden">Sign-in security for jo</span>'
        in security
    )
    # A page within Sign-in security is in it, and isn't the page the links go to.
    within = client.get("/two-factor/setup").content.decode()
    assert 'aria-current="page"' not in within.split("</header>")[0]
    assert within.split("</header>")[0].count('aria-current="true"') == 2  # "More" link, avatar


def test_a_page_within_a_part_marks_the_part_not_the_page(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    nav = client.get("/hosts/web01").content.decode().split('<nav class="bar-nav"')[1]
    nav = nav.split("</nav>")[0]
    assert '<a href="/" aria-current="true">' in nav and 'aria-current="page"' not in nav


def test_the_coil_doesnt_take_the_timelines_class(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    page = client.get("/").content.decode()
    assert '<svg class="coil"' in page and '<svg class="mark"' not in page
    style = client.get("/style.css").content.decode()
    assert ".coil {" in style and ".mark { width" not in style


def test_view_only_and_half_signed_in_can_still_choose_a_theme(web):
    from checker.web.models import ActionRecord

    viewer = person("viewer")
    before = ActionRecord.objects.count()
    response = viewer.post("/theme", {"theme": "dark", "back": "/threats"})
    assert response.status_code == 302 and response["Location"] == "/threats"
    assert ActionRecord.objects.count() == before
    client, _ = web
    with_app(account())
    past_the_password(client)  # the second step still to come
    response = client.post("/theme", {"theme": "dark", "back": "/two-factor"})
    assert response.status_code == 302 and response["Location"] == "/two-factor"
    assert response.cookies[settings_value("CHECKER_THEME_COOKIE")].value == "dark"


def settings_value(name):
    from django.conf import settings

    return getattr(settings, name)


def test_the_band_answers_with_counts_and_no_full_stop(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    hosts = [
        FleetHost("bad", "web", "analysed", "Critical", 0.99),
        FleetHost("worse", "web", "analysed", "Critical", 0.995),
        FleetHost("fine", "db", "analysed", "Low", 0.02),
    ]
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: (hosts, []))
    text = client.get("/?show=low").content.decode()
    band = text.split('<section class="band"')[1].split("</section>")[0]
    assert '<p class="tag">Act on this now</p>' in band
    assert '<h1 id="answer">2 of your 3 servers need attention now</h1>' in band
    counts = band.split('<ul class="counts"')[1].split("</ul>")[0]
    # Every server, not just the ones the filter shows; each count is its own filter.
    assert '<a href="?show=critical"><strong>2</strong>' in counts
    assert '<a href="?show=low" aria-current="true"><strong>1</strong>' in counts
    assert '<a href="?show=critical"><strong>2</strong>' in counts  # not the filter in use
    # A count of one is in the singular, of more in the plural.
    assert "<strong>2</strong> <span>Strong signs of a break-in</span>" in counts
    assert "<strong>1</strong> <span>No strong signs of a break-in</span>" in counts


def test_a_count_of_one_server_is_singular_only_where_it_is_a_verb():
    from checker.web import wording

    assert wording.count_name("unknown", 1) == "Needs a closer look"
    assert wording.count_name("unknown", 2) == "Need a closer look"
    # A band's one name, unshortened, whatever the count (decision 3, John, 2026-12-12).
    for n in (1, 3):
        assert wording.count_name("critical", n) == "Strong signs of a break-in"
        assert wording.count_name("high", n) == "Signs of a break-in"
        assert wording.count_name("elevated", n) == "Some warning signs"
        assert wording.count_name("low", n) == "No strong signs of a break-in"
        assert wording.count_name("removed", n) == "No longer checked"


def test_a_band_has_one_name_on_the_pages_and_in_the_reports():
    from checker.scoring import BAND_PHRASES, band_named
    from checker.web import wording

    for band, phrase in BAND_PHRASES.items():
        tone = wording.VERDICTS[band][0]
        assert wording.VERDICTS[band][1] == phrase == wording.TONE_NAMES[tone]
    assert band_named("Elevated") == "Elevated: some warning signs"
    assert band_named("Critical") == "Critical: strong signs of a break-in"
    assert band_named("Odd") == "Odd" and band_named(None) == "None"


def test_the_band_tag_follows_the_answer(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)

    def band_for(*hosts):
        monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: (list(hosts), []))
        text = client.get("/").content.decode()
        return text.split('<section class="band"')[1].split("</section>")[0]

    assert '<p class="tag">' not in band_for(FleetHost("fine", "web", "analysed", "Low", 0.02))
    amber = band_for(FleetHost("meh", "web", "analysed", "Elevated", 0.3))
    assert '<p class="tag">Look into this soon</p>' in amber
    gone = band_for(FleetHost("gone", None, "analysed", "Low", 0.02, removed=True))
    assert "No servers being checked" in gone and '<p class="tag">' not in gone


def test_the_answer_is_in_the_main_content(web):
    client, _ = signed_in(web)
    text = client.get("/").content.decode()
    assert text.index(MAIN) < text.index('<section class="band"') < text.index("</main>")


def test_no_servers_yet_points_to_first_setup(web):
    client, _ = signed_in(web)
    band = client.get("/").content.decode().split('<section class="band"')[1]
    assert '<h1 id="answer">No servers yet</h1>' in band
    assert 'class="button" href="/first-setup"' in band and '<ul class="counts"' not in band


def test_view_only_gets_no_buttons_in_the_band(web, monkeypatch):
    from checker.fleet import FleetHost

    hosts = [FleetHost("bad", "web", "analysed", "Critical", 0.99)]
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: (hosts, []))
    band = person("viewer").get("/").content.decode().split('<section class="band"')[1]
    band = band.split("</section>")[0]
    assert 'class="actions"' not in band and "/checks/new" not in band


def test_only_the_headline_band_is_a_band():
    """Its class styles a whole section, so nothing else may carry it: a finding's severity
    line is 'severity'."""
    import re
    from pathlib import Path

    templates = Path(__file__).parent.parent / "checker" / "web" / "templates"
    for template in templates.glob("*.j2"):
        for tag in re.findall(r'<(\w+)[^>]*class="band"', template.read_text(encoding="utf-8")):
            assert tag == "section", template.name


def _host_page(client):
    return client.get("/hosts/web01").content.decode()


def test_the_server_page_says_what_server_text_is_before_showing_any(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    page = _host_page(client)
    explained = page.index("comes from the server, and an intruder could have written it")
    assert explained < page.index('<article class="finding')


def test_no_server_text_in_the_band_or_a_severity_heading(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    page = _host_page(client)
    band = page.split('<section class="band"')[1].split("</section>")[0]
    assert "from-server" not in band
    for strip in page.split('<p class="severity"')[1:]:
        assert "from-server" not in strip.split("</p>")[0]
    assert '<p class="meta"></p>' not in page and " · </p>" not in page


def test_each_finding_heading_names_its_severity(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    page = _host_page(client)
    assert re.search(r'<h3 id="F-1" tabindex="-1"><span class="visually-hidden">Very serious', page)
    assert '<p class="severity" aria-hidden="true">' in page
    # The F- number is hidden with the strip, so the heading says it: the advisor uses it.
    assert re.search(r'<h3[^>]*><span class="visually-hidden">[^<]*, F-1: </span>', page)


def test_at_a_glance_counts_the_cards_and_what_is_only_for_information(web, monkeypatch):
    """Each section's count is its cards, as its heading says; the findings only for information
    are counted on their own line, so a section with only those isn't a 0."""
    from checker.fleet import FleetHost
    from checker.web import wording

    client, _ = signed_in(web)
    assessment = {
        "findings": [
            {"check": "account.uid0", "category": "hygiene", "band": "info"},
            {"check": "account.uid0", "category": "compromise indicator", "band": "high"},
        ]
    }
    host = FleetHost("web01", state="analysed", band="High", probability=0.6, first=False)
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, assessment, {}, True)
    )
    page = _host_page(client)
    glance = page.split('<dl class="glance">')[1].split("</dl>")[0]
    sections = wording.host_details(assessment)["sections"]
    assert any(s["minor"] and not s["findings"] for s in sections)  # one only for information
    for s in sections:
        title = html.escape(s["title"])
        if s["findings"]:
            assert f"<dt>{title}</dt><dd>1</dd>" in glance
            assert f"{title} <span>(1)</span></h2>" in page
        else:  # its heading counts its cards too: none
            assert title not in glance and f"{title} <span>(0)</span></h2>" in page
    assert "<dt>For information</dt><dd>1</dd>" in glance


def test_the_server_notes_are_never_below_the_findings():
    """Beside them in two columns or above them in one: the reorder comes with the columns."""
    css = (Path(__file__).resolve().parent.parent / "checker/web/static/style.css").read_text()
    wide = css.split("@media (min-width: 52.01rem) {")[1].split("\n}")[0]
    assert ".host-side { order: 2; }" in wide
    assert "grid-template-columns: minmax(0, 1fr) 17rem" in wide
    assert css.count(".host-side { order: 2; }") == 1
    assert "flex-wrap" not in css.split(".host-layout")[1].split("}")[0]


def test_the_evidence_shows_for_each_kind_of_account(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    viewer = _host_page(person("viewer"))
    for page in (_host_page(client), viewer):
        assert 'class="excerpts"' in page and "/evidence" not in page
    assert 'class="actions"' not in viewer and "/checks/analyze" not in viewer


BANDED = ["/threats", "/checks", "/activity", "/manage", "/two-factor/manage"]


@pytest.mark.parametrize("path", BANDED)
def test_each_page_has_one_title_in_its_band_and_no_inline_style(web, path):
    client, _ = signed_in(web)
    text = client.get(path).content.decode()
    assert text.count("<h1") == 1 and " style=" not in text
    band = text.split('<section class="band"')[1].split("</section>")[0]
    assert "<h1" in band and "from-server" not in band
    assert text.index(MAIN) < text.index('<section class="band"')


def test_the_checks_band_has_its_button_for_full_access_only(web):
    client, _ = signed_in(web)
    assert 'class="button" href="/checks/new"' in client.get("/checks").content.decode()
    assert "/checks/new" not in person("viewer").get("/checks").content.decode()


def test_manage_offers_each_place_as_a_tile(web):
    client, _ = signed_in(web)
    tiles = client.get("/manage").content.decode().split('<ul class="tiles"')[1].split("</ul>")[0]
    for words in (
        "First setup",
        "Add a server",
        "Threat updates",
        "Settings",
        "Check every day",
        "Delete stored evidence",
        "People",
    ):
        assert words + "</a>" in tiles, words


def test_the_sign_in_pages_are_a_card_and_others_carry_no_empty_class(web):
    client, _ = web
    assert '<body class="auth">' in client.get("/login").content.decode()
    missing = client.get("/no-such-page").content.decode()
    assert '<body class="auth">' in missing and 'class="nudge"' not in missing
    signed, _ = signed_in(web)
    assert "<body>" in signed.get("/").content.decode()


def _css_rules(css: str):
    """(media, selectors, properties) for each rule, in order. Enough of CSS for this file."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    rules, i = [], 0

    def add(prelude, body, media):
        props = {d.split(":", 1)[0].strip() for d in body.split(";") if ":" in d}
        rules.append((media, {s.strip() for s in prelude.split(",")}, props))

    while (at := css.find("{", i)) != -1:
        prelude = css[i:at].strip()
        body, i = _css_block(css, at)
        if prelude.startswith("@media"):
            j = 0
            while (inner := body.find("{", j)) != -1:
                inner_body, end = _css_block(body, inner)
                add(body[j:inner].strip(), inner_body, prelude)
                j = end
        elif not prelude.startswith("@"):
            add(prelude, body, None)
    return rules


def _css_block(text, at):
    """The text between the brace at `at` and its partner, and where the block ends."""
    depth, j = 0, at
    while True:
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        if depth == 0:
            return text[at + 1 : j], j + 1
        j += 1


def test_no_narrow_screen_rule_is_undone_by_a_later_one():
    """A rule for small screens only works if no later rule with the same selector sets the same
    thing again: equal specificity, so the later one wins at every width."""
    css = (Path(__file__).resolve().parent.parent / "checker/web/static/style.css").read_text()
    assert css.count("{") == css.count("}")  # or the rules below aren't the ones a browser sees
    rules = _css_rules(css)
    undone = []
    for n, (media, selectors, props) in enumerate(rules):
        if not media or "max-width" not in media:
            continue
        for later_media, later_selectors, later_props in rules[n + 1 :]:
            if later_media is None and selectors & later_selectors and props & later_props:
                undone.append(
                    (media, sorted(selectors & later_selectors), sorted(props & later_props))
                )
    assert not undone


def test_every_page_file_is_in_an_installed_copy():
    """An installed copy has only what package data lists: a file left out is a 500 there."""
    import tomllib
    from fnmatch import fnmatch

    root = Path(__file__).resolve().parent.parent
    listed = tomllib.loads((root / "pyproject.toml").read_text())["tool"]["setuptools"]
    patterns = listed["package-data"]["checker.web"]
    web = root / "checker" / "web"
    for folder in ("static", "templates"):
        for path in (web / folder).rglob("*"):
            if path.is_file():
                name = path.relative_to(web).as_posix()
                assert any(fnmatch(name, p) for p in patterns), name


def test_the_qr_code_scales_to_fit_a_narrow_card(web):
    client, _ = signed_in(web)
    text = start_two_factor(client).content.decode()
    svg = re.search(r'<p class="qr">(<svg[^>]*>)', text).group(1)
    assert "viewBox=" in svg and "width=" not in svg and "height=" not in svg
    css = (Path(__file__).resolve().parent.parent / "checker/web/static/style.css").read_text()
    assert ".qr svg { display: block; width: 100%;" in css


def test_the_sign_in_card_stays_centred_on_narrow_screens():
    css = (Path(__file__).resolve().parent.parent / "checker/web/static/style.css").read_text()
    narrow = [
        r for r in _css_rules(css) if r[0] and "max-width" in r[0] and ".auth .main-in" in r[1]
    ]
    assert narrow and all("margin" in props for _, _, props in narrow)
    assert ".auth .main-in { width: calc(100% - 2rem); margin: 1rem auto;" in css


def test_at_a_glance_shows_with_only_accepted_findings_and_threats(web, monkeypatch):
    """Everything accepted still has counts worth showing; a fixed threat isn't called open."""
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    assessment = {
        "findings": [
            {
                "check": "account.uid0",
                "category": "compromise indicator",
                "band": "high",
                "suppressed_by": "r1",
            }
        ]
    }
    host = FleetHost(
        "web01",
        state="analysed",
        band="Low",
        probability=0.02,
        first=False,
        exposed={"php2shell-2026-10": "fixed"},
    )
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, assessment, {}, True)
    )
    page = _host_page(client)
    glance = page.split('<dl class="glance">')[1].split("</dl>")[0]
    assert "<dt>Hidden as accepted</dt><dd>1</dd>" in glance
    assert "<dt>Known threats</dt><dd>1</dd>" in glance
    assert "open" not in glance


def test_a_long_group_name_wraps_in_the_server_band():
    css = (Path(__file__).resolve().parent.parent / "checker/web/static/style.css").read_text()
    meta = css.split(".host-title .meta {")[1].split("}")[0]
    assert "overflow-wrap: anywhere" in meta
    assert ".host-title > div { min-width: 0; }" in css


def test_the_threats_page_names_each_install_under_its_server():
    from checker.fleet import FleetHost
    from checker.web.wording import install_lines, threat_details

    record = {
        "status": "vulnerable",
        "share": 1.0,
        "applications": [
            {"name": "REDCap", "path": "/var/www/html/redcap-uat", "version": "17.3.9",
             "status": "vulnerable"},
            {"name": "REDCap", "path": "/var/www/html/redcap", "version": "17.3.10",
             "status": "fixed"},
            {"name": "REDCap", "path": "/var/www/html/x", "version": "17.3.11-test",
             "status": "can't judge"},
            {"name": 3, "path": "/odd"},  # odd stored data is left out
        ],
    }  # fmt: skip
    assert install_lines(record) == [
        "Open to this threat: REDCap 17.3.9 in /var/www/html/redcap-uat",
        "Its newest version has the fix: REDCap 17.3.10 in /var/www/html/redcap",
        "The check can't tell: REDCap in /var/www/html/x",
    ]
    assert install_lines(None) == [] and install_lines({"applications": "x"}) == []
    odd = {"applications": [{"name": "R", "path": "/p", "status": ["x"]}]}
    assert install_lines(odd) == []  # a stored status that isn't text: left out, no error
    long = {"applications": [{"name": "R", "path": "/" + "a" * 500, "status": "vulnerable"}]}
    (line,) = install_lines(long)
    assert line.startswith("Open to this threat: ") and len(line) < 300

    def threat_with(**fields):
        fields.setdefault("state", "analysed")
        fields.setdefault("packs_applied", {"p1": 1})
        host = FleetHost("h", pack_records={"p1": record}, **fields)
        stored = {"packs": [pack_named(version=1)], "hosts": [host], "applies": {"h": {"p1"}},
                  "problems": [], "retired": []}  # fmt: skip
        (threat,) = threat_details(stored)["threats"]
        (row,) = threat["action"] + threat["unsure"] + threat["past"] + threat["other"]
        return row

    assert threat_with()["installs"][0] == (
        "Open to this threat: REDCap 17.3.9 in /var/www/html/redcap-uat"
    )
    # Not checked with this pack version yet, or removed: the old record's installs aren't shown.
    assert threat_with(packs_applied={"p1": 0})["installs"] == []
    assert threat_with(removed=True)["installs"] == []


def test_the_port_scan_is_on_for_a_new_server_and_turning_it_off_is_recorded(web, unconfirmed):
    from checker.inventory import Host

    client, _ = signed_in(web)
    page = client.get("/manage/add?setup=custom").content.decode()
    box = (
        '<input id="f-port_scan" aria-describedby="hint-port_scan" type="checkbox"'
        ' name="port_scan" value="on" checked>'
    )
    assert box in page
    unconfirmed(Host(name="web01", address="192.0.2.1", user="scan"))
    assert hosts_now()["web01"].port_scan
    form = page_form(client)
    del form["port_scan"]  # an unticked box isn't sent
    assert client.post("/manage/server/change", form).status_code == 302
    assert hosts_now()["web01"].port_scan is False
    assert records_of("changed a server's settings")[-1].detail == (
        "Port scan from outside: on to off"
    )
    page = client.get("/manage/server?host=web01").content.decode()
    assert 'aria-describedby="hint-port_scan" type="checkbox" name="port_scan" value="on">' in page
    assert (
        client.post("/manage/server/change", page_form(client, port_scan="on")).status_code == 302
    )
    assert hosts_now()["web01"].port_scan is True


# U.1, page structure (plans/ui-polish-plan-2026-12-12.md, John, 2026-12-12).


def test_every_page_starts_with_a_skip_link_to_its_own_content(web):
    client, _ = web
    pages = [said(client.get("/login"))]
    client, _ = signed_in(web)
    pages += [said(client.get(path)) for path in ["/", *BANDED]]
    for text in pages:
        skip = text.index('<a class="skip-link" href="#main">Skip to main content</a>')
        assert skip == text.index("<a ") < text.index("<header")
        assert text.count(MAIN) == 1


def test_each_page_has_its_own_title(web):
    from checker.web import two_factor

    client, _ = web
    assert "<title>Sign in: " in said(client.get("/login"))
    assert "<title>This link isn't valid" in said(client.get("/join/no-such-token"))
    user = account()
    with_app(user)
    code = two_factor.new_recovery_codes(user)[0]
    past_the_password(client)
    assert "<title>Enter your code: " in said(client.get("/two-factor"))
    assert client.post("/two-factor", {"code": code}).status_code == 302
    manage = said(client.get("/two-factor/manage"))
    assert "<title>Sign-in security: " in manage
    # Its two parts belong to Two-factor sign-in, so they sit a level below it.
    two_factor_at = manage.index("<h2>Two-factor sign-in</h2>")
    for heading in ("<h3>New recovery codes</h3>", "<h3>Moving to a new phone</h3>"):
        assert "<h2" not in manage[two_factor_at + 4 : manage.index(heading)], heading


def test_tables_name_themselves_their_columns_and_their_rows(web, inventory):
    from django.utils import timezone

    from checker.web.models import ActionRecord, CheckRun

    client, _ = signed_in(web)
    CheckRun.objects.create(
        kind="analysis", hosts='["web01"]', who="jo", address="", started_at=timezone.now()
    )
    ActionRecord.objects.create(
        at=timezone.now(),
        who="jo",
        address="",
        action="viewed",
        target="web01",
        outcome="done",
        detail="",
    )
    for page, caption in (
        ("/checks", "checks-caption"),
        ("/manage", "servers-caption"),
        ("/manage/people", "people-caption"),
        ("/activity", "activity-caption"),
    ):
        text = said(client.get(page))
        assert (
            f'<div class="record-wrap" role="region" aria-labelledby="{caption}" tabindex="0">'
            in text
        ), page
        assert f'<caption id="{caption}" class="visually-hidden">' in text, page
        # Activity has no one thing to name each row by: its rows have none.
        assert ('<th scope="row"' in text) == (page != "/activity"), page
        assert "<th>" not in text, page
    assert '<th scope="row">' in said(client.get("/manage")).split("web01")[0][-200:]


def test_the_threat_rule_table_says_what_each_change_link_changes(web, inventory):
    client, _ = signed_in(web)
    text = said(client.get("/manage/threats"))
    assert 'aria-labelledby="threat-servers-caption"' in text
    assert '<th scope="col"><span class="visually-hidden">Change</span></th>' in text
    assert 'Change<span class="visually-hidden"> threat updates for web01</span></a>' in text


def test_recovery_codes_are_never_split_across_lines():
    from pathlib import Path

    web_dir = Path(__file__).parents[1] / "checker/web"
    css = (web_dir / "static/style.css").read_text()
    codes = re.search(r"\.recovery-codes \{([^}]*)\}", css).group(1)
    code = re.search(r"\.recovery-codes code \{([^}]*)\}", css).group(1)
    assert "columns: 2 8rem" in codes
    assert "white-space: nowrap" in code and "overflow-wrap: normal" in code
    template = (web_dir / "templates/two_factor_codes.html.j2").read_text()
    assert "<li><code>{{ code }}</code></li>" in template


# U.2a, forms and notices (plans/ui-polish-plan-2026-12-12.md, John, 2026-12-12).

TEMPLATES = Path(__file__).parents[1] / "checker/web/templates"


def test_a_field_hint_describes_its_field_and_isnt_part_of_its_name():
    hint = re.compile(r'<small id="(hint-[^"]+)">')
    seen = 0
    for path in TEMPLATES.glob("*.j2"):
        text = path.read_text()
        for label in re.findall(r"<label[^>]*>(.*?)</label>", text, re.S):
            assert "<small" not in label, (path.name, label[:80])
        for hint_id in hint.findall(text):
            seen += 1
            control = re.search(
                r'<(input|select|textarea)\b[^>]*aria-describedby="' + hint_id, text
            )
            assert control, (path.name, hint_id)
    assert seen >= 15


def test_a_hint_is_read_in_place_and_as_its_fields_description(web):
    client, _ = signed_in(web)
    page = client.get("/manage/add?setup=custom").content.decode()
    field = page.split('<label for="f-address">')[1].split("</div>")[0]
    assert field.startswith("Address</label>")
    assert '<small id="hint-address">Its host name or IP address.</small>' in field
    assert '<input id="f-address" aria-describedby="hint-address"' in field


def test_destructive_buttons_look_dangerous():
    for name, button in (
        ("manage_server.html.j2", '<button class="danger">Remove {{ host.name }}</button>'),
        ("manage_person.html.j2", '<button class="danger">Remove {{ row.name }}</button>'),
        ("manage_purge.html.j2", "permanently{% else %}Delete the leftover files permanently"),
    ):
        assert button in (TEMPLATES / name).read_text(), name
    purge = (TEMPLATES / "manage_purge.html.j2").read_text()
    assert (
        '<button class="danger">{% if preview.checks %}Delete {{ preview.checks }} check' in purge
    )


def _rule(css, selector):
    return re.search(re.escape(selector) + r" \{([^}]*)\}", css).group(1)


def test_warnings_look_unlike_errors_and_only_errors_interrupt():
    css = (TEMPLATES.parent / "static/style.css").read_text()
    error = _rule(css, "p.error::before")
    warning = _rule(css, "p.warning::before, .nudge.warning::before")
    info = _rule(css, ".nudge:not(.warning):not(.success):not(.started)::before")
    started = _rule(css, ".nudge.started::before")
    success = _rule(css, ".nudge.success::before")
    assert "border-radius: 50%" in error and "var(--critical)" in error
    assert (
        "clip-path: polygon(50% 0, 100% 100%, 0 100%)" in warning and "var(--elevated)" in warning
    )
    assert "var(--critical)" not in warning and "border-radius: 0" in warning
    assert "var(--quiet)" in info
    assert "var(--started)" in started and "border-radius: 50%" in started
    assert "var(--accent)" in success and "border-radius: 50%" in success
    # Each mark is kept out of what a screen reader says, with a plain mark before it for
    # browsers that can't do that.
    marks = (("!", error), ("!", warning), ("i", info), ("\\2713", success), ("\\2192", started))
    for words, rule in marks:
        assert f'content: "{words}"; content: "{words}" / "";' in rule
    assert "var(--critical)" in _rule(css, "main button.danger, .button.danger")
    decide = (TEMPLATES / "decide.html.j2").read_text()
    assert '{% if worried %}<p class="warning">' in decide
    tag = re.compile(r"<[a-z]+\b[^>]*>")
    for path in TEMPLATES.glob("*.j2"):
        for element in tag.findall(path.read_text()):
            classes = re.search(r'class="([^"]*)"', element)
            if 'role="alert"' in element:
                assert classes and "error" in classes.group(1).split(), (path.name, element)
    # Something that can't be done is an error, not a caution.
    purge = (TEMPLATES / "manage_purge.html.j2").read_text()
    assert '<p class="error">Some of this is stored outside' in purge
    schedule = (TEMPLATES / "manage_schedule.html.j2").read_text()
    assert '<p class="error">The daily check on this machine runs another copy' in schedule
    assert (
        '<p class="error">A daily check is set up{% if time_known %} for {{ at }}'
        "{% endif %}, but its timer" in schedule
    )
    # Losing the evidence key, or someone else using a sign-in link, is at risk.
    fleet = (TEMPLATES / "fleet.html.j2").read_text()
    assert '<p class="nudge warning">Your stored evidence can\'t be read without its key' in fleet
    assert (
        '<div class="nudge warning" role="status">'
        in (TEMPLATES / "manage_people.html.j2").read_text()
    )


# U.11, status messages as notices (plans/ui-polish-plan-2026-12-12.md, John, 2026-12-21).


def test_a_status_message_is_always_a_notice():
    """A status paragraph is a notice itself, and a status section says nothing outside one. The
    evidence key's section isn't a message: it holds the key, to be copied."""
    seen = 0
    # The role written out, or worked out: "status", or "alert" when it's an error.
    message = re.compile(r'<(?:p|div)\b[^>]*role="(?:status|\{\{[^>]*"status" \}\})"[^>]*>')
    for path in TEMPLATES.glob("*.j2"):
        for element in message.findall(path.read_text()):
            seen += 1
            assert "nudge" in element or "said_style" in element, (path.name, element)
        if path.name == "manage_evidence_key.html.j2":
            continue
        for section in re.findall(
            r'<section role="status">(.*?)</section>', path.read_text(), re.S
        ):
            seen += 1
            outside = re.sub(r'<div class="nudge.*?</div>', "", section, flags=re.S)
            for element in re.findall(r"<(?:p|h\d|ul)\b[^>]*>", outside):
                assert re.search(r'class="(nudge|error)', element), (path.name, element)
    assert seen >= 11


def test_what_was_done_shows_as_a_success(web, inventory):
    client, home = signed_in(web)
    saved = client.post("/manage/settings/save", settings_form(client))
    text = said(client.get(saved["Location"]))
    assert '<p class="nudge success" role="status"><strong>Saved.</strong></p>' in text
    assert "nudge success" not in said(client.get("/manage/settings"))
    stored(home, "b1", 30)
    done = said(client.post("/manage/delete/confirm", purge_form(client, **ONE_SERVER)))
    assert re.search(r'<div class="nudge success">\s*<p><strong>Deleted 1 check', done)


def test_a_purge_that_deleted_nothing_isn_t_a_success(web, inventory, monkeypatch):
    from checker.web import purging

    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    nothing = {"checks": 0, "files": 0, "failed": 2, "changed": 0, "moved": [], "summary": "none"}
    monkeypatch.setattr(purging, "run", lambda base, post: nothing)
    text = said(client.post("/manage/delete/confirm", form))
    assert re.search(r'<div class="nudge">\s*<p><strong>Deleted 0 checks', text)
    assert "nudge success" not in text
    assert '<p class="error">2 files couldn\'t be deleted.' in text


@pytest.mark.parametrize("left", ["failed", "changed"])
def test_a_purge_that_left_files_behind_isn_t_a_success(web, inventory, monkeypatch, left):
    from checker.web import purging

    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    partly = {"checks": 1, "files": 5, "failed": 0, "changed": 0, "moved": [], "summary": "some"}
    monkeypatch.setattr(purging, "run", lambda base, post: {**partly, left: 2})
    text = said(client.post("/manage/delete/confirm", form))
    assert re.search(r'<div class="nudge">\s*<p><strong>Deleted 1 check and 5 files', text)
    assert "nudge success" not in text and '<p class="error">2 ' in text


def test_a_threat_update_is_a_success_only_when_all_of_it_worked(web, inventory, monkeypatch):
    from checker.packs.pull import Pulled, PullError

    client, _ = signed_in(web)

    def notice(**kwargs):
        text = said(pulled_page(client, monkeypatch, **kwargs))
        return re.search(r'<section role="status">\s*<div class="(nudge[^"]*)">', text).group(1)

    added = [("a-pack", 1, "added")]
    assert notice(done=Pulled(added=added)) == "nudge success"
    assert notice(done=Pulled()) == "nudge"
    assert notice(done=Pulled(problems=["no file"])) == "nudge warning"
    assert notice(done=Pulled(added=added, problems=["no file"])) == "nudge"
    assert notice(done=Pulled(added=added, withdrawn=["old-pack"])) == "nudge"
    assert notice(done=Pulled(added=added, retired_by_keys=["old-pack-v1.yaml"])) == "nudge"
    assert notice(done=Pulled(added=added, notes=["the index is 60 days old"])) == "nudge"
    stopped = PullError("index signature")
    stopped.pulled = Pulled(added=added)
    assert notice(error=stopped) == "nudge"


def test_an_update_s_messages_say_how_it_went_in_their_style(web, monkeypatch, tmp_path):
    from checker import updates

    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    _found(home)
    monkeypatch.setattr(updates, "check_in_background", lambda base: False)
    monkeypatch.setattr(updates, "prepare_in_background", lambda base, version: True)
    folder = home[0] / "updates"

    def progress(state):
        at = "2026-11-04T00:00:01+00:00"
        words = {"at": at, "version": "0.2.0", "state": state, "words": "no space left"}
        (folder / "progress.json").write_text(json.dumps(words))

    def outcome(state):
        at = "2099-11-21T11:00:00+00:00"
        words = {"at": at, "outcome": state, "version": "0.2.0", "from": "0.1.0", "words": "x"}
        path = tmp_path / "outcome.json"
        path.write_text(json.dumps(words))
        monkeypatch.setattr(updates, "OUTCOME_FILE", path)

    progress("failed")
    text = said(client.get("/manage/updates"))
    assert '<p class="error" role="alert">Version 0.2.0 couldn\'t be prepared' in text
    # Started again: the earlier attempt's failure isn't this one's, and the page says one thing.
    form = {"version": "0.2.0", "confirm_password": PASSWORD}
    text = said(client.post("/manage/updates/start", form))
    assert '<p class="nudge started" role="status">Getting version 0.2.0.' in text
    assert "couldn't be prepared" not in text
    progress("handed over")
    text = said(client.get("/manage/updates"))
    assert '<p class="nudge started" role="status">Version 0.2.0 is ready' in text
    (folder / "request").write_text("0.2.0\n")
    text = said(client.post("/manage/updates/cancel", {"a": "b"}))
    assert '<p class="nudge success" role="status">The request is taken back.' in text
    assert "has been asked to install it" not in text and "Update to 0.2.0" in text
    text = said(client.get("/manage/updates"))  # nor on a later visit
    assert "has been asked to install it" not in text and "Update to 0.2.0" in text
    outcome("installed")
    text = said(client.get("/manage/updates"))
    assert '<p class="nudge success"><strong>Version 0.2.0 was installed</strong>' in text
    outcome("nothing")
    text = said(client.get("/manage/updates"))
    assert '<p class="nudge">The update service was asked, but found nothing' in text
    outcome("failed")
    assert "The update didn't happen" in said(client.get("/manage/updates"))
    text = said(client.post("/manage/updates/start", form))
    assert "Getting version 0.2.0." in text and "The update didn't happen" not in text
    outcome("rolled back")
    text = said(client.get("/manage/updates"))
    assert "nudge success" not in text and '<p class="error"><strong>Version 0.2.0 was' in text


def test_a_check_for_updates_that_didn_t_finish_is_an_error(web, monkeypatch, tmp_path):
    from checker import updates

    client, _ = signed_in(web)
    _installed(monkeypatch, tmp_path)
    monkeypatch.setattr(updates, "check_in_background", lambda base: False)
    answers = iter([{"newest": None}, {"newest": None, "problem": "the network is down"}])
    monkeypatch.setattr(updates, "check_now", lambda base: next(answers))
    text = said(client.post("/manage/updates/check", {"a": "b"}))
    assert '<p class="nudge" role="status">No newer version was found.</p>' in text
    text = said(client.post("/manage/updates/check", {"a": "b"}))
    assert '<p class="error" role="alert">The check didn\'t finish. the network' in text


# What an action did, said on the page it goes back to (U.11, second part, John, 2026-12-20/21).


def told(client, response):
    """The style and words of what the page says an action did, following its redirect."""
    assert response.status_code == 302, said(response)
    page = said(client.get(response["Location"]))
    found = re.findall(r'<p class="nudge ?([a-z]*)" role="status"><strong>(.*?)</strong>', page)
    assert len(found) == 1, found
    again = said(client.get(response["Location"]))
    assert f"<strong>{found[0][1]}</strong>" not in again, "said once"
    return found[0]


def test_every_code_is_used_and_names_a_page_that_shows_it():
    from checker.web import notices, views

    source = Path(views.__file__).read_text()
    calls = re.findall(r"say_done\((.*?)\)\n", source, re.S)
    calls += re.findall(r"return _deciding\((.*?)\n\n", source, re.S)
    used = set(re.findall(r'"([a-z-]+)"', " ".join(calls)))
    for code, notice in notices.DONE.items():
        assert code in used, code
        assert notice.style in ("", "success", "warning"), code
        assert "parts.done(" in (TEMPLATES / f"{notice.page}.html.j2").read_text(), code


def test_changing_and_removing_a_server_say_so(web, unconfirmed):
    client, _ = signed_in(web)
    form = page_form(client)
    unchanged = client.post("/manage/server/change", form)
    assert told(client, unchanged) == ("", "Nothing changed:")
    changed = client.post("/manage/server/change", page_form(client, address="192.0.2.77"))
    assert told(client, changed) == ("success", "The server's settings are saved.")
    form = {"host": "web01", "confirm_password": PASSWORD}
    removed = client.post("/manage/server/remove", form)
    assert told(client, removed) == ("success", "The server is removed.")


def test_adding_a_server_says_so_and_whether_its_password_was_saved(web, inventory, monkeypatch):
    from checker import credentials

    client, _ = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    added = client.post("/manage/adding", existing_account(client, server_password="pw"))
    assert told(client, added) == ("success", "The server is added.")
    assert told(client, save_on_its_page(client)) == ("success", "The server's password is saved.")
    client.post("/manage/server/remove", {"host": "new01", "confirm_password": PASSWORD})

    def full(*args):
        raise OSError("no space left")

    # The file can't be written, or the server's settings changed in the moment between.
    for fails in (full, lambda *args: False):
        with monkeypatch.context() as patched:
            patched.setattr(credentials, "save_if_listed", fails)
            added = client.post("/manage/adding", existing_account(client, server_password="pw"))
        style, words = told(client, added)
        assert style == "warning" and "password couldn't be saved" in words
        client.post("/manage/server/remove", {"host": "new01", "confirm_password": PASSWORD})


def test_confirming_a_server_says_so(web, unconfirmed, offered):
    client, _ = signed_in(web)
    right = client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    assert told(client, right) == ("success", "The server's identity is confirmed.")


def test_changing_someone_s_access_or_removing_them_says_so(web):
    client, _ = signed_in(web)
    person("sam", full=False)
    for words in ("full access", "view only"):
        fields = form_values_of(client, "/manage/people/access", name="sam")
        changed = client.post("/manage/people/access", fields)
        assert told(client, changed) == ("success", f"Their access is changed to {words}.")
    fields = form_values_of(client, "/manage/people/remove", name="sam")
    removed = client.post("/manage/people/remove", fields)
    assert told(client, removed) == ("success", "They're removed.")


def test_the_daily_check_says_it_s_set_or_stopped_only_while_it_is(web, inventory, timer):
    client, _ = signed_in(web)
    confirm = {"confirm_password": PASSWORD}
    done = client.post("/manage/schedule/save", {"at": "02:15", **confirm})
    assert told(client, done) == ("success", "The daily check is set.")
    done = client.post("/manage/schedule/save", {"at": "02:30", **confirm})
    timer["active"] = "inactive"  # set, but it won't run: the page's error stands alone
    text = said(client.get(done["Location"]))
    assert "The daily check is set." not in text and "its timer isn't running" in text
    timer["active"] = None
    done = client.post("/manage/schedule/stop", confirm)
    assert told(client, done) == ("success", "The daily check is stopped.")
    done = client.post("/manage/schedule/stop", confirm)
    assert told(client, done) == ("", "There was no daily check to stop.")


def test_stopping_a_threat_update_and_putting_it_back_say_so(team_pack):
    client, _ = team_pack
    form = {"pack": PACK, "reason": "too noisy", "confirm_password": PASSWORD}
    done = client.post("/manage/threats/retire", form)
    assert told(client, done) == ("success", "The threat update is stopped.")
    done = client.post("/manage/threats/put-back", form)
    assert told(client, done) == ("success", "The threat update is back in use.")
    form = {**rule_form_of(client, "all"), "rule_kind": "none"}
    style, words = told(client, client.post("/manage/threats/rule/save", form))
    assert style == "success" and words.endswith("apply to is saved.")


def test_first_setup_s_steps_say_they_re_done(web, inventory):
    client, _ = signed_in(web)
    done = client.post("/first-setup/key-saved", {"x": "1"})
    assert told(client, done) == ("success", "Noted: the evidence key is backed up.")
    done = client.post("/first-setup/key-saved", {"back": "key"})
    assert told(client, done) == ("success", "Noted: the evidence key is backed up.")
    done = client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    assert told(client, done) == ("success", "This machine's key is made.")


def test_deciding_says_what_was_decided(two_checks):
    client, home, _ = two_checks
    form = {
        "host": "web01",
        "bundle": "b2",
        "sight": re.search(r'name="sight" value="(\w+)"', decide_text(client))[1],
        "reason": "our new deploy account",
        "confirm_password": PASSWORD,
    }
    done = client.post("/decide/baseline", form)
    assert told(client, done) == ("success", "The baseline is accepted.")
    write_proposals(home[0], "web01", [proposal_rule("one")])
    form = {**rule_form(home[0]), "confirm_password": PASSWORD}
    done = client.post("/decide/approve", form)
    assert told(client, done) == ("success", "The rule is approved.")
    write_proposals(home[0], "web01", [proposal_rule("two")])
    done = client.post("/decide/refuse", rule_form(home[0]))
    assert told(client, done) == ("success", "The rule is refused.")
    path = home[0] / "proposals" / "web01-20261031T120002Z.yaml"
    path.write_text("just text\n")
    done = client.post("/decide/discard", {"host": "web01", "file": path.name})
    assert told(client, done) == ("success", "The file is discarded.")


def test_sign_in_security_says_codes_are_saved_and_two_factor_is_off(web):
    client, _ = signed_in(web)
    _, device = turn_on_two_factor(client)
    done = client.post("/two-factor/codes-saved", {"x": "1"})
    assert told(client, done) == ("success", "Noted: your recovery codes are saved.")
    done = client.post(
        "/two-factor/turn-off", {"confirm_password": PASSWORD, "confirm_code": fresh(device)}
    )
    assert told(client, done) == ("warning", "Two-factor sign-in is off.")


def test_a_kept_or_forged_address_claims_nothing(web, inventory):
    """Only the session that did it is told, and only on that action's own page."""
    from urllib.parse import urlencode

    from django.urls import reverse

    from checker.web import notices

    client, _ = signed_in(web)
    for code, notice in notices.DONE.items():
        query = urlencode({"host": "web01", "done": code})
        text = said(client.get(f"{reverse(notice.page)}?{query}"))
        assert f"<strong>{notice.said}</strong>" not in text, code
    done = client.post("/first-setup/key-saved", {"x": "1"})
    for address in ("/manage/people?done=key-saved", "/first-setup?done=choices", "/first-setup"):
        assert 'class="nudge success"' not in said(client.get(address)), address
    assert told(client, done)[0] == "success", "still waiting for its own page"


def test_one_server_s_notice_doesn_t_show_on_another_s_page(web, unconfirmed):
    client, _ = signed_in(web)
    unconfirmed(*hosts_now().values(), key_host("web02"))
    done = client.post("/manage/server/change", page_form(client, address="192.0.2.77"))
    other = said(client.get(done["Location"].replace("web01", "web02")))
    assert "The server's settings are saved." not in other
    assert told(client, done) == ("success", "The server's settings are saved.")


def test_saying_what_was_done_doesn_t_make_a_session_last_longer(web, inventory):
    from django.contrib.sessions.models import Session

    client, _ = signed_in(web)
    client.get("/first-setup")
    ends = Session.objects.get(pk=client.session.session_key).expire_date
    done = client.post("/first-setup/key-saved", {"x": "1"})
    assert told(client, done)[0] == "success"
    assert Session.objects.get(pk=client.session.session_key).expire_date == ends


def test_turning_two_factor_off_where_it_s_required_says_so_on_the_setup_page(
    web, settings_override
):
    client, _, device = verified_client(web)
    settings_override(CHECKER_TWO_FACTOR_REQUIRED=True)
    form = {"confirm_password": PASSWORD, "confirm_code": fresh(device)}
    done = client.post("/two-factor/turn-off", form)
    assert done["Location"].startswith("/two-factor/setup?")
    assert told(client, done) == ("warning", "Two-factor sign-in is off.")


def test_a_refused_form_doesn_t_say_the_last_action_s_words(web, inventory):
    client, _ = signed_in(web)
    refused = client.post(
        "/manage/people/invite?done=person-removed", {"name": "", "confirm_password": PASSWORD}
    )
    assert refused.status_code == 400 and "They're removed." not in said(refused)


def test_a_check_says_it_started_is_stopping_and_was_stopped(web, inventory, child, agent):
    from django.utils import timezone

    from checker.web import runs

    programs, _ = child
    programs["code"] = (
        "import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "print('up', flush=True)\ntime.sleep(60)"
    )
    client, _ = signed_in(web)
    inventory(key_host())
    location = client.post("/checks/start", {"host": "web01"})["Location"]
    run_id = int(location.rsplit("/", 1)[1])
    text = said(client.get(location))
    assert '<p class="nudge started" role="status"><strong>Check started.</strong> This' in text
    for later in ("busy=1", "at=1"):
        text = said(client.get(f"{location}?{later}"))
        assert "Check started." not in text and "<strong>Under way.</strong>" in text
    from checker.web.models import CheckRun

    # Opened from Checks a while after someone started it.
    earlier = timezone.now() - timedelta(minutes=5)
    CheckRun.objects.filter(pk=run_id).update(started_at=earlier)
    text = said(client.get(location))
    assert "Check started." not in text and "<strong>Under way.</strong>" in text
    deadline = time.monotonic() + 10
    while "up" not in runs.output_lines(run_id) and time.monotonic() < deadline:
        time.sleep(0.02)
    stopping = said(client.get(client.post(f"{location}/stop", {"x": "1"})["Location"]))
    assert "<strong>Stopping.</strong>" in stopping and "it carries on" not in stopping
    assert "Stop this check" not in stopping
    runs._running[run_id].process.kill()
    while runs.is_running(run_id) and time.monotonic() < deadline:
        time.sleep(0.02)
    text = said(client.get(location))
    assert '<p class="nudge" role="status"><strong>This was stopped.</strong>' in text
    assert "nudge started" not in text
    CheckRun.objects.filter(pk=run_id).update(ended=runs.TOO_LONG)
    text = said(client.get(location))
    assert '<p class="nudge warning" role="status">Ran too long, so it was stopped.</p>' in text


def test_optional_server_fields_say_so():
    parts = (TEMPLATES / "parts.html.j2").read_text()
    for label in (
        "Group (optional)",
        "Website folders (optional)",
        "Starting estimate, in percent (optional)",
    ):
        assert f">{label}</label> <small" in parts, label
    assert '<label for="f-python">Python on the server (optional)</label>' in parts


# U.2b, a form's problems field by field (plans/ui-polish-plan-2026-12-12.md, John, 2026-12-12).


def test_a_problem_reads_as_one_sentence_at_the_top_and_another_beside_its_field():
    from checker.web.manage import field_problem
    from checker.web.problems import FormProblem, Problem, beside_fields, on_form

    port = field_problem("port", "type a number, usually 22")
    assert port.sentence == "SSH port: type a number, usually 22."
    assert port.beside == "Type a number, usually 22."
    # The record keeps the words it always had.
    both = FormProblem(problems=[port, Problem("Someone changed it.")])
    assert str(both) == "SSH port: type a number, usually 22. Someone changed it."
    assert str(FormProblem("Just words.")) == "Just words."
    assert str(FormProblem("Words as they came")) == "Words as they came"
    assert beside_fields([port, field_problem("port", "and more")]) == {
        "port": "Type a number, usually 22. And more."
    }
    # A field the form doesn't show can't be linked to: the problem keeps its label.
    (name,) = on_form([field_problem("name", "this is needed")], ["port"])
    assert not name.field and name.sentence == "Name: this is needed."


def test_a_server_forms_problems_are_listed_and_said_beside_each_field(web, unconfirmed):
    client, _ = signed_in(web)
    response = client.post("/manage/adding", server_form(port="twenty", key_path=""))
    assert response.status_code == 400 and "new01" not in hosts_now()
    page = said(response)
    listed = page.split('<div class="problems">')[1].split("</div>")[0]
    assert '<a href="#error-port">SSH port: type a number, usually 22.</a>' in listed
    assert page.index('<div class="problems"') < page.index('action="/manage/adding"')
    assert (
        '<p class="field-error" id="error-port">'
        '<span class="visually-hidden">Error: </span>'
        "Type a number, usually 22.</p>" in page
    )
    assert '<input id="f-port" aria-describedby="error-port" aria-invalid="true"' in page
    # What was typed stays, and a field with nothing wrong isn't marked.
    assert 'name="port" value="twenty"' in page and 'value="192.0.2.50"' in page
    assert '<input id="f-address" aria-describedby="hint-address" name="address"' in page
    # Every problem at once, not one at a time.
    assert '<a href="#error-key_path">' in listed
    assert 'aria-describedby="hint-key_path error-key_path" aria-invalid="true"' in page
    page = said(client.post("/manage/adding", server_form(port="x", address="", prior="lots")))
    listed = page.split('<div class="problems"')[1].split("</div>")[0]
    for field in ("port", "address", "prior"):
        assert listed.count(f'<a href="#error-{field}">') == 1, field
    # Even when the port can't be a port at all, the rest are still checked.
    page = said(client.post("/manage/adding", server_form(port="0", address="")))
    listed = page.split('<div class="problems"')[1].split("</div>")[0]
    for field in ("port", "address"):
        assert listed.count(f'<a href="#error-{field}">') == 1, field


def test_a_problem_in_the_rarely_needed_settings_opens_them(web, unconfirmed):
    client, _ = signed_in(web)
    page = said(client.post("/manage/adding", server_form(prior="lots")))
    assert "<details open>" in page and '<a href="#error-prior">' in page
    page = said(client.get("/manage/add?setup=custom"))
    assert "<details>" in page and "<details open>" not in page


def test_a_wrong_password_brings_back_the_server_form_with_what_was_typed(web, unconfirmed):
    client, _ = signed_in(web)
    form = server_form(address="192.0.2.77", group="web-servers", confirm_password="wrong")
    refused = client.post("/manage/adding", form)
    assert refused.status_code == 403 and "new01" not in hosts_now()
    page = said(refused)
    assert 'value="192.0.2.77"' in page and 'value="web-servers"' in page
    said_once = "That password didn't work, so nothing was changed."
    assert page.count(said_once) == 1 and '<div class="problems"' not in page
    assert '<p class="field-error" id="error-confirm_password">' in page
    box = page.split('<input id="f-confirm_password"')[1].split(">")[0]
    assert 'aria-describedby="error-confirm_password" aria-invalid="true"' in box
    assert "value=" not in box  # a password is never sent back
    assert records_of("added a server")[-1].outcome == "refused"


def test_a_server_form_problem_with_no_field_is_listed_without_a_link(web, unconfirmed):
    from checker.inventory import Host

    unconfirmed(Host(name="web01", address="192.0.2.1", user="scan"))
    client, _ = signed_in(web)
    form = page_form(client, version="not-what-it-was")
    page = said(client.post("/manage/server/change", form))
    listed = page.split('<div class="problems"')[1].split("</div>")[0]
    assert "<li>Someone changed this server's settings since this page opened" in listed
    assert "<a href" not in listed


def test_a_server_forms_problems_are_listed_in_the_pages_order_all_at_once(web, unconfirmed):
    from checker.web.views import SERVER_FORM

    client, _ = signed_in(web)
    form = server_form(port="x", address="-bad", prior="200", python="bash", user="")
    page = said(client.post("/manage/adding", form))
    listed = page.split('<ul id="problems-list">')[1].split("</ul>")[0]
    links = re.findall(r'<a href="#error-([a-z_]+)">', listed)
    assert set(links) >= {"address", "port", "python", "prior"}
    assert links == sorted(links, key=SERVER_FORM.index)
    # Beside its field the words start with a capital, so they don't start with Python's name.
    assert "Type python3, python3.12 or a full path ending in one of those." in page
    # The list's heading and its problems are read when it takes focus.
    assert (
        '<div class="problems">\n  <h2 id="problems-title" tabindex="-1" autofocus>'
        "There's a problem</h2>" in page
    )


def test_signed_out_by_wrong_passwords_the_server_form_isnt_shown_again(web, unconfirmed):
    from checker.inventory import Host
    from checker.web.accounts import MAX_WRONG_CONFIRMATIONS

    unconfirmed(Host(name="web01", address="192.0.2.1", user="scan", key_path="/etc/secret-key"))
    client, _ = signed_in(web)
    form = page_form(client, confirm_password="wrong")
    for _ in range(MAX_WRONG_CONFIRMATIONS):
        response = client.post("/manage/server/change", form)
        assert response.status_code == 403
    text = said(response)
    assert "signed out" in text
    assert "/etc/secret-key" not in text and "192.0.2.1" not in text
    assert '<div class="problems"' not in text


# U.2b-2, the other Manage forms (plans/ui-polish-plan-2026-12-12.md, John, 2026-12-12).


def links_resolve(page):
    """Every link in a problem list has a box on the page to go to."""
    for target in re.findall(r'<a href="#(error-[^"]+)">', page):
        assert f'id="{target}"' in page, target


def problems_listed(page, name="problems"):
    return page.split(f'<ul id="{name}-list">')[1].split("</ul>")[0]


def ids_are_unique(page):
    ids = re.findall(r'\sid="([^"]+)"', page)
    assert not {found for found in ids if ids.count(found) > 1}


def marked(page, field):
    """The box for `field`, and whether it says what's wrong with it."""
    box = page.split(f'id="f-{field}"')[1].split(">")[0]
    return f'error-{field}"' in box and 'aria-invalid="true"' in box


def test_words_already_made_visible_stay_whole_in_a_problem():
    from checker.report import Shown, visible
    from checker.web.problems import Problem, as_problems, in_form

    long = visible("x" * 600, 800)
    assert isinstance(Problem(long).sentence, Shown) and len(Problem(long).sentence) == 601
    assert isinstance(Problem(long, "at").beside, Shown)
    assert not isinstance(Problem("plain").sentence, Shown)
    assert as_problems("") == () and as_problems("Words.") == (Problem("Words."),)
    found = in_form((Problem("a", "confirm_password"), Problem("b")), "remove_")
    assert found == (Problem("a", "remove_confirm_password"), Problem("b"))


def test_every_settings_problem_is_listed_and_said_beside_its_field(web, inventory):
    client, _ = signed_in(web)
    form = {**settings_form(client), "retention_days": "lots", "prior": "x"}
    response = client.post("/manage/settings/save", form)
    assert response.status_code == 400 and config_now().retention_days != "lots"
    page = said(response)
    links = re.findall(r'<a href="#error-([a-z_.]+)">', problems_listed(page))
    assert set(links) == {"retention_days", "prior"}
    assert links == sorted(links, key=lambda field: page.index(f'id="f-{field}"'))
    assert marked(page, "retention_days") and marked(page, "prior")
    assert 'value="lots"' in page
    ids_are_unique(page)


def test_a_wrong_password_brings_back_the_settings_and_they_can_be_saved_from_there(web, inventory):
    client, _ = signed_in(web)
    form = {**settings_form(client), "retention_days": "30", "confirm_password": "no"}
    refused = client.post("/manage/settings/save", form)
    assert refused.status_code == 403 and config_now().retention_days != 30
    page = said(refused)
    assert '<div class="problems"' not in page, "its only box says it"
    assert marked(page, "confirm_password") and 'value="30"' in page
    reader = _FormReader("/manage/settings/save")
    reader.feed(refused.content.decode())
    saved = client.post("/manage/settings/save", {**reader.fields, "confirm_password": PASSWORD})
    assert saved.status_code == 302 and config_now().retention_days == 30


def test_the_daily_checks_problems_are_beside_the_time_or_the_form_that_stops_it(
    web, inventory, timer
):
    client, _ = signed_in(web)
    page = said(client.post("/manage/schedule/save", {"at": "12:99", "confirm_password": PASSWORD}))
    assert '<a href="#error-at">' in problems_listed(page) and marked(page, "at")
    ids_are_unique(page)


def test_deleting_evidence_says_whats_wrong_beside_the_word_and_the_choice(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    page = said(client.post("/manage/delete/confirm", {**form, "word": "yes"}))
    assert '<a href="#error-word">' in problems_listed(page) and marked(page, "word")
    assert bundles_of(home) == ["b1"]
    ids_are_unique(page)
    # The choice of what to show has its own list, beside its own form.
    page = said(client.get("/manage/delete", {"what": "before"}))
    assert '<a href="#error-before">' in problems_listed(page, "cant-problems")
    assert marked(page, "before")


def test_a_refused_invitation_comes_back_with_what_was_typed(web):
    client, _ = signed_in(web)
    account_named("sam", full=False)
    page = said(invite(client, name="sam", access="full"))
    assert '<a href="#error-name">' in problems_listed(page) and marked(page, "name")
    assert 'value="sam"' in page
    # Another action's problem doesn't fill in the form for inviting someone.
    gone = client.post("/manage/people/remove", {"name": "nobody", "confirm_password": PASSWORD})
    assert 'value="nobody"' not in said(gone)


def test_a_wrong_password_on_the_update_and_the_key_pages_is_said_beside_it(
    web, monkeypatch, tmp_path
):
    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    _found(home)
    refused = client.post("/manage/updates/start", {"version": "0.2.0", "confirm_password": "no"})
    assert refused.status_code == 403 and marked(said(refused), "confirm_password")
    refused = show_key(client, "no")
    page = said(refused)
    assert refused.status_code == 403 and marked(page, "confirm_password")
    assert "AGE-SECRET-KEY-" not in page


def test_a_servers_key_and_remove_forms_say_whats_wrong_beside_their_own_boxes(
    web, unconfirmed, offered
):
    client, _ = signed_in(web)
    page = said(client.post("/manage/server/trust-key", trust_form("yes, trust it")))
    assert '<a href="#error-key_pasted">' in problems_listed(page, "key-problems")
    assert marked(page, "key_pasted") and 'value="yes, trust it"' in page
    assert client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    offered["key"] = asyncssh.generate_private_key("ssh-ed25519")
    page = said(client.post("/manage/server/trust-key", trust_form(printed(offered["key"]))))
    assert '<a href="#error-key_replace">' in problems_listed(page, "key-problems")
    assert marked(page, "key_replace")
    ids_are_unique(page)


def test_an_address_the_commands_cant_use_is_said_beside_it(keyed):
    page = prepared(keyed[0], **{"from": "not an address"})
    assert '<a href="#error-from">' in problems_listed(page) and marked(page, "from")


def test_a_wrong_password_on_a_key_is_said_by_its_box_and_contacts_nothing(
    web, unconfirmed, offered
):
    client, _ = signed_in(web)
    form = trust_form(printed(offered["key"]), confirm_password="no")
    page = confirm_page(client.post("/manage/server/trust-key", form))
    assert offered["asked"] == 0 and page.count("That password didn") == 1
    assert marked(page, "confirm_password") and "<ul id=" not in page


# What the reviews of U.2b-2 found: a form brought back must never undo someone else's change.


def changed_meanwhile(home_path, **texts):
    from checker.evidence import load_config
    from checker.settings import change_many, config_version

    change_many(home_path, texts, config_version(load_config(home_path)))


def test_first_setup_choices_brought_back_cant_undo_a_change_made_meanwhile(web, inventory):
    client, home = signed_in(web)
    reader = _FormReader("/first-setup/choices")
    reader.feed(client.get("/first-setup").content.decode())
    changed_meanwhile(home[0], web_access_logs="on")
    stale = {**reader.fields, "web_access_logs": "off", "confirm_password": PASSWORD}
    refused = client.post("/first-setup/choices", stale)
    assert refused.status_code == 400 and config_now().web_access_logs is True
    choice = said(refused).split('id="f-web_access_logs"')[1].split("</select>")[0]
    assert '<option value="on" selected>' in choice, "the settings as they are now"
    # A wrong password brings back what was typed, with the version it started from.
    reader = _FormReader("/first-setup/choices")
    reader.feed(client.get("/first-setup").content.decode())
    changed_meanwhile(home[0], home_text="privileged")
    wrong = {**reader.fields, "web_access_logs": "off", "confirm_password": "no"}
    page = client.post("/first-setup/choices", wrong)
    assert page.status_code == 403
    reader = _FormReader("/first-setup/choices")
    reader.feed(page.content.decode())
    again = client.post("/first-setup/choices", {**reader.fields, "confirm_password": PASSWORD})
    assert again.status_code == 400 and config_now().web_access_logs is True


def test_a_rule_brought_back_cant_undo_a_change_made_meanwhile(team_pack):
    client, _ = team_pack
    form = rule_form_of(client, "all")
    assert (
        client.post("/manage/threats/rule/save", {**form, "rule_kind": "none"}).status_code == 302
    )
    refused = client.post("/manage/threats/rule/save", {**form, "rule_kind": "all"})
    assert refused.status_code == 400 and 'value="none" checked' in said(refused)
    assert config_now().packs.apply == "none"


def test_the_same_rule_proposed_twice_has_two_forms_with_their_own_boxes(two_checks):
    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule()])
    write_proposals(home[0], "web01", [proposal_rule()], stem="20261101T120000Z")
    ids_are_unique(decide_text(client))
    from checker.web import decide

    first = decide.previews(home[0], "web01", "jo")[0][0]
    form = {"host": "web01", "file": first.file, "rule": first.id, "digest": first.digest}
    page = said(
        client.post("/decide/approve", {**form, "sight": first.sight, "confirm_password": "no"})
    )
    ids_are_unique(page)
    assert page.count('id="error-confirm_password"') == 1


def test_a_retiring_reason_comes_back_exactly_and_its_problem_beside_it(team_pack):
    client, _ = team_pack
    reason = "C:\\temp " + "x" * 400
    wrong = {"pack": PACK, "reason": reason, "confirm_password": "no"}
    page = said(client.post("/manage/threats/retire", wrong))
    reader = _FormReader("/manage/threats/retire")
    reader.feed(page)
    assert reader.fields["reason"] == reason
    blank = client.post(
        "/manage/threats/retire", {**wrong, "reason": "   ", "confirm_password": PASSWORD}
    )
    page = said(blank)
    assert blank.status_code == 400 and "<details open>" in page
    assert marked(page, f"retire_{PACK}_reason")
    assert f'<a href="#error-retire_{PACK}_reason">' in problems_listed(page)


def test_a_purge_whose_choice_went_away_says_why_and_links_nothing_missing(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    client.post("/manage/delete/confirm", form)
    page = said(client.post("/manage/delete/confirm", {**form, "confirm_password": PASSWORD}))
    assert "There's no stored evidence for that server" in page
    assert page.count(" autofocus") == 1, "one list takes focus"
    for target in re.findall(r'<a href="#(error-[^"]+)">', page):
        assert f'id="{target}"' in page, target


def test_problem_words_keep_their_length_and_are_escaped_once():
    from django.template import engines

    from checker.report import visible
    from checker.web.problems import Problem, beside_fields

    env = engines.all()[0].env
    macro = '{% import "parts.html.j2" as parts %}{{ parts.problem_list(found) }}'
    page = env.from_string(macro).render(found=[Problem("y" * 500)])
    assert "y" * 500 in page and "…" not in page
    joined = beside_fields([Problem(visible("C:\\a", 800), "at"), Problem("C:\\b", "at")])
    assert joined["at"] == "C:\\\\a. C:\\\\b."


def test_a_decide_page_that_cant_be_read_records_no_view_and_refuses_plainly(
    two_checks, monkeypatch
):
    from checker.web import views

    client, _, _ = two_checks
    sight = re.search(r'name="sight" value="(\w+)"', decide_text(client))[1]
    viewed = len(records_of("viewed what could be decided about a server"))

    def unreadable(*args, **kwargs):
        raise OSError("gone")

    monkeypatch.setattr(views, "read_host", unreadable)
    assert client.get("/decide", {"host": "web01"}).status_code != 200
    assert len(records_of("viewed what could be decided about a server")) == viewed
    form = {
        "host": "web01",
        "bundle": "b2",
        "sight": sight,
        "reason": "r",
        "confirm_password": "no",
    }
    refused = client.post("/decide/baseline", form)
    assert refused.status_code == 403 and "didn" in said(refused)


def test_choices_already_made_leave_no_link_to_a_missing_box(web, inventory):
    client, _ = signed_in(web)
    reader = _FormReader("/first-setup/choices")
    reader.feed(client.get("/first-setup").content.decode())
    assert (
        client.post(
            "/first-setup/choices", {**reader.fields, "confirm_password": PASSWORD}
        ).status_code
        == 302
    )
    page = said(client.post("/first-setup/choices", {**reader.fields, "confirm_password": "no"}))
    assert page.count("That password didn") == 1 and 'href="#error-' not in page
    assert marked(page, "confirm_password"), "said by the box on the page that asks again"


def test_a_baseline_reason_and_pasted_key_come_back_exactly(two_checks, offered):
    client, _, _ = two_checks
    sight = re.search(r'name="sight" value="(\w+)"', decide_text(client))[1]
    form = {"host": "web01", "bundle": "b2", "sight": sight, "reason": "C:\\temp " + "x" * 400}
    page = said(client.post("/decide/baseline", {**form, "confirm_password": "no"}))
    reader = _FormReader("/decide/baseline")
    reader.feed(page)
    assert reader.fields["reason"] == form["reason"]
    client.post("/manage/server/ask-key", {"host": "web01"})
    pasted = "C:\\temp not a fingerprint"
    page = said(client.post("/manage/server/trust-key", trust_form(pasted)))
    reader = _FormReader("/manage/server/trust-key")
    reader.feed(page)
    assert reader.fields["pasted"] == pasted


def test_a_blank_baseline_reason_is_said_beside_it_before_the_password_is_asked(two_checks):
    client, _, _ = two_checks
    sight = re.search(r'name="sight" value="(\w+)"', decide_text(client))[1]
    form = {"host": "web01", "bundle": "b2", "sight": sight, "reason": "   "}
    page = said(client.post("/decide/baseline", {**form, "confirm_password": "no"}))
    assert marked(page, "accept_reason")
    assert '<a href="#error-accept_reason">Say why these changes are expected' in problems_listed(
        page
    )


def test_a_threat_rules_own_problem_keeps_what_was_chosen(team_pack):
    client, _ = team_pack
    form = {**rule_form_of(client, "all"), "rule_kind": "only"}
    form.pop("ids", None)
    refused = client.post("/manage/threats/rule/save", form)
    assert refused.status_code == 400 and 'value="only" checked' in said(refused)


# What Copilot found on #376.


def test_the_settings_as_a_whole_are_checked_with_every_field_at_once(web, inventory):
    client, _ = signed_in(web)
    form = {**settings_form(client), "retention_days": "0", "prior": "x"}
    page = said(client.post("/manage/settings/save", form))
    listed = problems_listed(page)
    assert '<a href="#error-retention_days">' in listed and '<a href="#error-prior">' in listed
    assert marked(page, "retention_days") and marked(page, "prior")


def test_a_purge_word_stays_when_only_the_password_was_wrong(web, inventory):
    client, home = signed_in(web)
    stored(home, "b1", 30)
    form = purge_form(client, **ONE_SERVER)
    page = said(client.post("/manage/delete/confirm", {**form, "confirm_password": "no"}))
    reader = _FormReader("/manage/delete/confirm")
    reader.feed(page)
    assert reader.fields["word"] == "purge"
    page = said(client.post("/manage/delete/confirm", {**form, "word": "yes"}))
    reader = _FormReader("/manage/delete/confirm")
    reader.feed(page)
    assert reader.fields["word"] == ""


def test_the_replace_tick_stays_when_the_paste_is_wrong(web, unconfirmed, offered):
    client, _ = signed_in(web)
    client.post("/manage/server/trust-key", trust_form(printed(offered["key"])))
    offered["key"] = asyncssh.generate_private_key("ssh-ed25519")
    page = said(client.post("/manage/server/trust-key", trust_form("nothing", replace="on")))
    assert '<input id="f-key_replace" type="checkbox" name="replace" checked' in page


def test_a_rules_own_problem_links_to_its_controls(team_pack):
    client, _ = team_pack
    form = {**rule_form_of(client, "all"), "rule_kind": "only"}
    form.pop("ids", None)
    page = said(client.post("/manage/threats/rule/save", form))
    assert '<a href="#error-ids">' in problems_listed(page)
    # A group's words describe its fieldset, and each of its boxes is marked.
    assert '<fieldset aria-describedby="error-ids">' in page and 'id="error-ids"' in page
    assert 'aria-invalid="true"' in page.split('id="f-ids"')[1].split(">")[0]


def test_an_update_or_key_form_gone_meanwhile_leaves_no_link_to_it(web, monkeypatch, tmp_path):
    from checker import updates

    client, home = signed_in(web)
    _installed(monkeypatch, tmp_path)
    _found(home)
    real = updates.status
    monkeypatch.setattr(updates, "status", lambda base: {**real(base), "requested": True})
    pages = [
        said(client.post("/manage/updates/start", {"version": "0.2.0", "confirm_password": "no"}))
    ]
    (home[0] / "keys" / "evidence-identity.txt").unlink()
    pages.append(said(show_key(client, "no")))
    for page in pages:
        assert page.count("That password didn") == 1 and 'href="#error-' not in page
        assert marked(page, "confirm_password"), "said by the box on the page that asks again"


def test_a_decision_changed_meanwhile_isnt_offered_again_until_the_page_is_opened(two_checks):
    """A rule hides findings from then on: its newer version is decided from a page opened to see
    it, never by retyping a password (John, 2026-12-12)."""
    client, home, _ = two_checks
    sight = re.search(r'name="sight" value="(\w+)"', decide_text(client))[1]
    write_proposals(home[0], "web01", [proposal_rule()])
    rule = rule_form(home[0])
    analysed(home, "b3", 30, host_records(listening=(("tcp", ["0.0.0.0", 5555], "listen", 702),)))
    form = {"host": "web01", "bundle": "b2", "sight": sight, "reason": "my upgrade"}
    for sent in (
        client.post("/decide/baseline", {**form, "confirm_password": PASSWORD}),
        client.post("/decide/approve", {**rule, "confirm_password": PASSWORD}),
    ):
        page = said(sent)
        assert sent.status_code in (400, 403)
        assert "changed since" in problems_listed(page), "said once, in one list"
        assert page.count('<div class="problems"') == 1
        links_resolve(page)
        assert 'href="/decide?host=web01">Open this page again to decide</a>' in page
        assert 'value="my upgrade"' not in page
        ids_are_unique(page)
    page = said(client.post("/decide/approve", {**rule, "confirm_password": PASSWORD}))
    assert 'action="/decide/approve"' not in page, "the changed rule's only form"
    assert 'action="/decide/approve"' in decide_text(client), "opened again, it's offered"
    assert not layer_of(home[0]).exists()


def test_settings_that_cant_be_read_and_the_whole_are_reported_together(web, inventory):
    client, _ = signed_in(web)
    form = {**settings_form(client), "retention_days": "36501", "stale_after_days": "0"}
    listed = problems_listed(said(client.post("/manage/settings/save", form)))
    assert (
        '<a href="#error-retention_days">' in listed
        and '<a href="#error-stale_after_days">' in listed
    )


# U.2b-3, the sign-in forms (plans/ui-polish-plan-2026-12-12.md, John, 2026-12-12).


def test_a_refused_sign_in_is_listed_against_neither_box_and_sends_nothing_back(web):
    client, _ = web
    account()
    page = said(client.post("/login", {"username": "jo", "password": "secret-typed"}))
    listed = problems_listed(page)
    assert "That username and password didn" in listed and "<a href" not in listed
    assert not marked(page, "username") and not marked(page, "password")
    page = said(client.post("/login", {"username": "secret-in-the-wrong-box", "password": "x"}))
    assert "secret-in-the-wrong-box" not in page, "a password typed as the name stays out"
    assert page.count(" autofocus") == 1 and 'tabindex="-1" autofocus' in page


def test_a_wrong_code_at_sign_in_is_said_beside_the_code(web):
    from checker.web import two_factor

    client, _ = web
    user = account()
    with_app(user)
    two_factor.new_recovery_codes(user)
    past_the_password(client)
    page = said(client.post("/two-factor", {"code": "000000"}))
    # The page's only box: it takes focus itself, and what's wrong is said once (John, 2026-12-30).
    assert '<div class="problems"' not in page and marked(page, "code")
    assert page.count("That code didn't work.") == 1
    assert page.count(" autofocus") == 1 and " autofocus" in page.split('<input id="f-code"')[1]
    # The keyboard follows VoiceOver onto anything that can take focus, and out of the box.
    assert "tabindex" not in page.split('id="error-code"')[1].split("</form>")[0]


def test_what_a_link_or_an_update_lands_on_takes_focus_and_holds_no_link():
    """A screen reader starts where focus is, not at a fragment (VoiceOver, John, 2026-12-30). But a
    press on a link inside something that takes focus was lost there, so only text does."""
    templates = Path(__file__).parent.parent / "checker/web/templates"
    text = "".join(path.read_text() for path in sorted(templates.glob("*.j2")))
    text = re.sub(r"\{#.*?#\}", "", text, flags=re.S)
    landings = re.findall(r'<(\w+)[^>]*tabindex="-1"[^>]*>(.*?)</\1>', text, flags=re.S)
    for tag, inside in landings:
        if "There's a problem" in inside:  # focused as its page opens, so a press moves nothing
            continue
        assert tag != "main" and "<a " not in inside and "<button" not in inside, inside[:80]
    # Every place whose name is written out in full in a link, a form or a redirect. Those with a
    # finding's or a box's name in them (F-1, since-..., error-...) have tests of their own.
    views = (templates.parent / "views.py").read_text()
    named = set(re.findall(r'#([a-z][a-z-]+)["\']', text)) | set(re.findall(r'#([a-z-]+)"', views))
    assert {"overview-name", "server-name", "latest", "connect-title", "settings"} <= named
    assert {"recovering-access", "scanner-account", "evidence-kept", "host-key"} <= named
    for name in named - {"main"}:  # the skip link: see base.html.j2
        places = re.findall(rf'<(\w+)[^>]*\sid="{name}"([^>]*)>', text)
        assert places, name
        for tag, rest in places:
            assert tag == "summary" or 'tabindex="-1"' in rest, name


def test_a_wrong_recovery_code_isnt_told_to_wait_for_another(web):
    from checker.web import two_factor

    client, _ = web
    user = account()
    with_app(user)
    two_factor.new_recovery_codes(user)
    past_the_password(client)
    page = said(client.post("/two-factor", {"code": "abcde-fghij"}))
    assert "That code didn't work. Check it and try again." in page
    assert "Wait for the next one" not in page and "someone may have your password" in page


def test_a_wait_after_wrong_codes_doesnt_say_twice_that_someone_has_the_password(web):
    client, _ = web
    device = with_app(account())
    past_the_password(client)
    in_the_wait(device)
    page = said(client.post("/two-factor", {"code": code_from(device)}))
    assert "Too many wrong codes have been tried" in page and "someone has your password" in page
    assert "someone may have your password" not in page


def test_each_step_of_adding_a_server_has_its_own_title(web, inventory):
    client, _ = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    for setup, title in (
        ("", "Add a server: Compromise Checker"),
        ("?setup=existing-account", "Add a server: its details: "),
        ("?setup=custom", "Add a server: every detail: "),
    ):
        assert f"<title>{title}" in said(client.get(f"/manage/add{setup}")), setup


def test_a_password_form_sent_from_a_problems_link_opens_at_its_problems_again(web):
    """With no address of its own, a form is sent to the browser's, "#error-password2" and all: the
    next page then opened there, and focus on "There's a problem" was skipped."""
    from checker.web.accounts import setup_link

    client, _ = web
    token = link_token(setup_link("http://x"))
    page = said(setup_post(client, token, username="a", password="pwtyped1", password2="other"))
    action = re.search(r'<form method="post" action="([^"]+)">', page)[1]
    assert token in action and "#" not in action and " autofocus" in page
    join = (Path(__file__).parent.parent / "checker/web/templates/join.html.j2").read_text()
    assert '<form method="post" action="{{ request.path }}">' in join


def test_no_words_are_shown_in_capitals_by_the_style():
    """VoiceOver spells short ones out: "A, C, T on this now" (John, 2026-12-30)."""
    css = (Path(__file__).parent.parent / "checker/web/static/style.css").read_text()
    shouting = [line for line in css.splitlines() if "text-transform: uppercase" in line]
    assert len(shouting) == 1 and shouting[0].startswith(".brand-words span"), "only NouriLoop"


def test_the_first_account_says_every_problem_beside_its_box_and_sends_no_password_back(web):
    from checker.web.accounts import setup_link

    client, _ = web
    token = link_token(setup_link("http://x"))
    page = said(
        setup_post(client, token, username="a b", password="pwtyped1", password2="pwother9")
    )
    links = re.findall(r'<a href="#error-([a-z0-9]+)">', problems_listed(page))
    assert set(links) == {"username", "password", "password2"}
    assert links == sorted(links, key=["username", "password", "password2"].index)
    for field in ("username", "password", "password2"):
        assert marked(page, field), field
    assert "pwtyped1" not in page and "pwother9" not in page
    ids_are_unique(page)


def test_an_invitation_says_which_password_box_is_wrong(web):
    client, _ = signed_in(web)
    _, token = link_in(invite(client))
    new = browser()
    page = said(new.post(f"/join/{token}", {"password": PASSWORD, "password2": PASSWORD + "x"}))
    assert '<a href="#error-password2">' in problems_listed(page)
    assert marked(page, "password2") and not marked(page, "password")


def test_setting_up_two_factor_comes_back_with_the_problem_beside_its_box(web):
    client, _ = signed_in(web)
    refused = client.post("/two-factor/start", {"confirm_password": "no"})
    page = said(refused)
    assert refused.status_code == 403 and marked(page, "confirm_password")
    assert "Can't scan it" not in page and 'class="qr"' not in page, "no secret without it"
    start_two_factor(client)
    page = said(client.post("/two-factor/turn-on", {"code": "000000"}))
    assert '<div class="problems"' not in page and marked(page, "code"), "its only box"
    assert page.count("That code didn't work.") == 1 and page.count(" autofocus") == 1


def test_sign_in_security_marks_only_the_form_that_was_sent(web):
    client, _ = signed_in(web)
    turn_on_two_factor(client)
    page = said(
        client.post(
            "/sign-in/password",
            {"password": "short", "password2": "short", "confirm_password": PASSWORD},
        )
    )
    assert marked(page, "password")
    ids_are_unique(page)


def test_a_rule_renamed_by_another_decision_in_its_file_isnt_offered_again(two_checks):
    """Deciding one rule rewrites its file, so the next rule's form gets a new name: it's still a
    decision that changed since the page opened (review of U.2b-3)."""
    from checker.web import decide

    client, home, _ = two_checks
    write_proposals(home[0], "web01", [proposal_rule(), proposal_rule("second", "net.peer")])
    first_rule, later = decide.previews(home[0], "web01", "jo")[0]
    form = {
        "host": "web01",
        "file": later.file,
        "rule": later.id,
        "digest": later.digest,
        "sight": later.sight,
    }
    refuse = {"host": "web01", "file": first_rule.file, "rule": first_rule.id}
    assert client.post("/decide/refuse", {**refuse, "digest": first_rule.digest}).status_code == 302
    for password in (PASSWORD,):
        page = said(client.post("/decide/approve", {**form, "confirm_password": password}))
        assert 'action="/decide/approve"' not in page, password
        assert "Open this page again to decide" in page
        assert page.count('<div class="problems"') == 1
    assert 'action="/decide/approve"' in decide_text(client)
    assert not layer_of(home[0]).exists()


def test_a_two_factor_form_from_before_it_was_turned_off_lists_at_the_top(web):
    from django.contrib.auth import get_user_model

    from checker.web import two_factor

    client, _ = signed_in(web)
    turn_on_two_factor(client)
    two_factor.turn_off(get_user_model().objects.get())  # from another browser, say
    page = said(client.post("/two-factor/new-codes", {"confirm_password": PASSWORD}))
    assert "Two-factor sign-in is off" in page
    links_resolve(page)


def test_a_rule_moved_to_another_file_isnt_offered_again(two_checks):
    from checker.web import decide

    client, home, _ = two_checks
    old = write_proposals(home[0], "web01", [proposal_rule()])
    (rule,) = decide.previews(home[0], "web01", "jo")[0]
    form = {"host": "web01", "file": rule.file, "rule": rule.id}
    form |= {"digest": rule.digest, "sight": rule.sight}
    old.unlink()
    write_proposals(home[0], "web01", [proposal_rule(reason="edited")], stem="20261031T130000Z")
    for password in (PASSWORD,):
        page = said(client.post("/decide/approve", {**form, "confirm_password": password}))
        assert 'action="/decide/approve"' not in page, password
        assert "Open this page again to decide" in page
        links_resolve(page)
    assert not layer_of(home[0]).exists()


def test_a_rule_that_cant_go_in_doesnt_hold_back_the_others_in_its_file(two_checks):
    from datetime import date

    from checker.web import decide

    client, home, _ = two_checks
    expired = proposal_rule("second", "net.peer", expires=date(2020, 1, 1))
    write_proposals(home[0], "web01", [proposal_rule(), expired])
    rules = decide.previews(home[0], "web01", "jo")[0]
    (gone,) = [rule for rule in rules if rule.id == "second"]
    assert gone.problem
    form = {"host": "web01", "file": gone.file, "rule": gone.id}
    form |= {"digest": gone.digest, "sight": gone.sight or "", "confirm_password": "no"}
    page = said(client.post("/decide/approve", form))
    assert 'action="/decide/approve"' in page and "Open this page again to decide" not in page


# U.3-1, the top bar on a phone (plans/ui-polish-plan-2026-12-12.md, decision 6, John, 2026-12-12).


def bar_of(page):
    nav = page.split('<nav class="bar-nav" aria-label="Main">')[1].split("</nav>")[0]
    wide, menu = nav.split('<details class="more">')
    return wide, menu


def test_on_a_phone_servers_and_checks_stay_in_the_bar_and_the_rest_are_under_more(web):
    client, _ = signed_in(web)
    wide, menu = bar_of(said(client.get("/")))
    bar = re.findall(r'href="([^"]+)"', wide)
    assert bar == ["/", "/checks", "/threats", "/manage", "/activity"], "Sign-in: the avatar"
    links = wide.split("<a")[1:]
    assert not any("wide-only" in link for link in links[:2]), "Servers and Checks: always"
    assert all('class="wide-only"' in link for link in links[2:])
    under = re.findall(r'href="([^"]+)"', menu)
    assert under == ["/threats", "/manage", "/activity", "/two-factor/manage", "/help"]
    assert "<summary>More" in menu and "visually-hidden" not in menu.split("</summary>")[0]


def test_more_says_when_this_page_is_under_it(web):
    client, _ = signed_in(web)
    _, menu = bar_of(said(client.get("/activity")))
    summary = menu.split("</summary>")[0]
    assert 'class="here"' in summary and ", where this page is" in summary
    assert 'href="/activity" aria-current="page"' in menu
    _, menu = bar_of(said(client.get("/checks")))
    assert 'class="here"' not in menu, "Checks is in the bar itself"


def test_a_viewer_has_no_manage_under_more(web):
    client, _ = web
    client.force_login(account_named("vi", full=False))
    wide, menu = bar_of(said(client.get("/")))
    assert 'href="/manage"' not in wide and 'href="/manage"' not in menu
    assert re.findall(r'href="([^"]+)"', menu) == [
        "/threats",
        "/activity",
        "/two-factor/manage",
        "/help",
    ]


def test_the_phone_bar_shows_one_set_of_links(web):
    css = said(web[0].get("/style.css"))
    phone = css.split("/* The bar on a phone")[1].split("\n}\n")[0]
    assert ".bar-nav .wide-only { display: none; }" in phone
    assert ".bar-nav .more { display: block; }" in phone
    assert ".bar-nav .more { display: none; }" in css.split("/* The bar on a phone")[0]
    assert "overflow-x" not in phone, "an overflowing row would clip the open menu"
    assert "nowrap" not in phone.split(".bar-nav {")[1].split("}")[0], (
        "wraps, never scrolls sideways"
    )


def test_a_missing_page_still_has_the_bar_with_nothing_marked(web):
    client, _ = signed_in(web)
    response = client.get("/no-such-page")
    assert response.status_code == 404
    wide, menu = bar_of(said(response))
    assert 'href="/"' in wide and "aria-current" not in wide + menu
    assert 'class="here"' not in menu


# U.3-2, the Servers page (plans/ui-polish-plan-2026-12-12.md, decision 1, John, 2026-12-12).


def fleet_of(client, monkeypatch, hosts, **query):
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: (hosts, []))
    return said(client.get("/", query))


def listed(page):
    return re.findall(r'<h3><a href="/hosts/[^"]+">([^<]+)</a></h3>', page)


def test_servers_no_longer_checked_have_a_filter_of_their_own(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    hosts = [
        FleetHost("bad", "web", "analysed", "Critical", 0.98),
        FleetHost("fine", "db", "analysed", "Low", 0.02),
        FleetHost("gone", None, "analysed", "Low", 0.02, removed=True),
        FleetHost("gone-bad", None, "analysed", "High", 0.8, removed=True),
    ]
    page = fleet_of(client, monkeypatch, hosts)
    assert set(listed(page)) == {"bad", "fine", "gone-bad"}, "an alarming result stays in sight"
    assert "of your 3 servers" in page and ">All 3</a>" in page, "the answer and All agree"
    assert '<a href="?show=removed" class="tone-removed">No longer checked (1)</a>' in page
    band = page.split('<section class="band"')[1].split("</section>")[0]
    assert "No longer checked" not in band, "the counts are of servers being checked"
    assert "<strong>1</strong> <span>Signs of a break-in</span>" in band, "gone-bad, still counted"
    assert '<p class="note">Most urgent first.</p>' in page
    more = [*hosts, FleetHost("gone-too", None, "analysed", "Low", 0.02, removed=True)]
    page = fleet_of(client, monkeypatch, more, show="removed")
    assert len(listed(page)) == 2 and "Most urgent first" not in page, "none of them is urgent"
    page = fleet_of(client, monkeypatch, hosts, show="removed")
    assert listed(page) == ["gone"]
    assert 'href="?show=removed" class="tone-removed" aria-current="true"' in page
    page = fleet_of(client, monkeypatch, hosts, group="db")
    assert set(listed(page)) == {"fine", "gone-bad"}


def test_only_servers_no_longer_checked_says_where_they_are(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    gone = [FleetHost("gone", None, "analysed", "Low", 0.02, removed=True)]
    page = fleet_of(client, monkeypatch, gone)
    assert listed(page) == [] and "None of your servers is being checked now" in page
    assert ">All 0</a>" in page and "No longer checked (1)" in page
    assert "Check your servers now" not in page, "nothing left to check"
    assert '<a class="button" href="/manage/add">' in page
    page = fleet_of(client, monkeypatch, gone, show="removed", group="web")
    assert listed(page) == ["gone"] and page.count('aria-current="true"') == 1


def test_on_a_phone_the_caveat_is_a_tap_away_and_one_action_shows(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    page = fleet_of(client, monkeypatch, [FleetHost("bad", "web", "analysed", "Critical", 0.98)])
    band = page.split('<section class="band"')[1].split("</section>")[0]
    assert '<p class="wide-only">This is an estimate' in band
    assert '<details class="caveat phone-only"><summary>This is an estimate, not proof' in band
    assert 'class="button quiet wide-only" href="/manage/add"' in band
    css = said(client.get("/style.css"))
    phone = css.split("@media (max-width: 52rem) {\n  .band-in")[1].split("\n}\n")[0]
    assert "main .wide-only { display: none; }" in phone and "main .button.wide-only" in phone
    assert "main .phone-only { display: none; }" in css
    assert ".band-side .drawing { display: none; }" in css


def test_the_counts_are_the_only_filter_by_result(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    hosts = [
        FleetHost("bad", "web", "analysed", "Critical", 0.98),
        FleetHost("fine", "db", "analysed", "Low", 0.02),
    ]
    page = fleet_of(client, monkeypatch, hosts)
    filters = page.split('<nav class="filters"')[1].split("</nav>")[0]
    assert "?show=critical" not in filters and "?show=low" not in filters, "said once, in the band"
    assert ">All 2</a>" in filters and "?group=web" in filters
    assert "<h2>Your servers</h2>" in page
    page = fleet_of(client, monkeypatch, hosts, show="critical")
    assert listed(page) == ["bad"] and "<h2>Your servers: Strong signs of a break-in</h2>" in page
    assert '<a href="?show=critical" aria-current="true">' in page
    assert "<h2>Your servers</h2>" in fleet_of(client, monkeypatch, hosts, show="<b>")


# U.3-3, the alert strip (plans/ui-polish-plan-2026-12-12.md, John, 2026-12-12).


def strip_of(page):
    if '<aside class="alert-strip' not in page:
        return None
    return page.split('<aside class="alert-strip')[1].split("</aside>")[0]


def urgent_fleet(monkeypatch, *hosts):
    from checker.web import alerts

    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: (list(hosts), []))
    alerts.forget()


def test_one_server_needing_attention_is_said_under_the_bar_on_other_pages(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    urgent_fleet(
        monkeypatch,
        FleetHost("shop-web-1", "web", "analysed", "Critical", 0.99),
        FleetHost("fine", "web", "analysed", "Low", 0.02),
    )
    for path in ("/checks", "/threats", "/activity", "/two-factor/manage", "/hosts/fine"):
        strip = strip_of(said(client.get(path)))
        assert strip is not None, path
        assert ' tone-critical" aria-label="Needs attention now">' in strip
        assert '<a href="/hosts/shop-web-1">' in strip
        name = '<strong class="alert-name">shop-web-1</strong>:</span> <span class="alert-said">'
        assert name + "Strong signs of a break-in" in strip
        assert '<span class="visually-hidden">. See what happened.</span>' in strip
    page = said(client.get("/checks"))
    assert page.index("</header>") < page.index("alert-strip") < page.index('<main id="main"')
    assert strip_of(said(client.get("/"))) is None, "the Servers page says it already"
    assert strip_of(said(client.get("/hosts/shop-web-1"))) is None, "nor on its own page"


def test_several_servers_are_counted_and_linked_to_the_list_of_them(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    urgent_fleet(
        monkeypatch,
        FleetHost("a", "web", "analysed", "High", 0.8),
        FleetHost("b", "db", "analysed", "Critical", 0.99),
        FleetHost("c", "db", "analysed", "Elevated", 0.4),
    )
    strip = strip_of(said(client.get("/hosts/a")))
    assert " tone-critical" in strip, "the most serious among them"
    assert '<a href="/?show=attention">' in strip and "<strong>2 servers</strong>" in strip
    assert "need attention now<span" in strip and "See them." in strip
    assert ">b<" not in strip and ">a<" not in strip, "the names are on the page it links to"
    page = said(client.get("/", {"show": "attention"}))
    assert listed(page) == ["b", "a"] and "<h2>Your servers: Need attention now</h2>" in page


def test_no_strip_without_a_server_at_signs_of_a_break_in(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    urgent_fleet(
        monkeypatch,
        FleetHost("c", "db", "analysed", "Elevated", 0.4),
        FleetHost("d", "db", "analysed", "Low", 0.02),
    )
    assert strip_of(said(client.get("/checks"))) is None, "not for some warning signs"


def test_the_strip_needs_a_full_sign_in_and_never_takes_a_page_down(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = web
    account()
    urgent_fleet(monkeypatch, FleetHost("x", "web", "analysed", "Critical", 0.99))
    assert strip_of(said(client.get("/login"))) is None

    def broken(*a, **k):
        raise OSError("the store is gone")

    monkeypatch.setattr("checker.web.views.read_fleet", broken)
    from checker.web import alerts

    alerts.forget()
    client.force_login(get_user_model_user("jo"))
    response = client.get("/checks")
    strip = strip_of(said(response))
    assert response.status_code == 200, "never the page down"
    assert "<strong>Results can't be read</strong>" in strip, "no answer isn't all clear"
    assert '<a href="/">' in strip and " tone-unknown" in strip


def get_user_model_user(name):
    from django.contrib.auth import get_user_model

    return get_user_model().objects.get(username=name)


def test_the_answer_is_kept_a_short_while(web, monkeypatch):
    from checker.fleet import FleetHost
    from checker.web import alerts

    client, _ = signed_in(web)
    reads = []

    def counted(*a, **k):
        reads.append(1)
        return [FleetHost("x", "web", "analysed", "Critical", 0.99)], []

    monkeypatch.setattr("checker.web.views.read_fleet", counted)
    alerts.forget()
    for _ in range(3):
        client.get("/checks")
    assert len(reads) == 1
    monkeypatch.setattr(alerts, "KEPT_FOR", 0.0)
    client.get("/checks")
    assert len(reads) == 2


def test_a_failed_read_is_kept_too_so_pages_dont_wait_on_it(web, monkeypatch, capsys):
    from checker.web import alerts

    client, _ = signed_in(web)
    tries = []

    def broken(*a, **k):
        tries.append(1)
        raise OSError("/etc/secret-path is out of reach")

    monkeypatch.setattr("checker.web.views.read_fleet", broken)
    alerts.forget()
    for _ in range(3):
        assert "Results can't be read" in strip_of(said(client.get("/checks")))
    assert len(tries) == 1
    err = capsys.readouterr().err
    assert "can't read the results: OSError" in err and "secret-path" not in err


def test_the_strip_counts_what_the_servers_page_counts(web, monkeypatch):
    from checker.fleet import UNREADABLE, FleetHost

    client, _ = signed_in(web)
    urgent_fleet(
        monkeypatch,
        FleetHost("gone-bad", None, "analysed", "High", 0.8, removed=True),
        FleetHost("gone", None, "analysed", "Low", 0.02, removed=True),
        FleetHost("locked", "db", "unreadable", unreadable_why=next(iter(UNREADABLE))),
        FleetHost("ok", "db", "analysed", "Low", 0.02),
    )
    strip = strip_of(said(client.get("/checks")))
    assert "<strong>2 servers</strong>" in strip
    assert listed(said(client.get("/", {"show": "attention"}))) == ["locked", "gone-bad"]
    page = said(client.get("/", {"show": "attention", "group": "db"}))
    assert listed(page) == ["locked", "gone-bad"], "a removed one has no group: kept in sight"


def test_the_one_server_strip_isnt_on_any_of_its_own_pages(web, monkeypatch):
    from types import SimpleNamespace

    from checker.fleet import FleetHost
    from checker.web import templating

    client, _ = signed_in(web)
    urgent_fleet(monkeypatch, FleetHost("x", "web", "analysed", "Critical", 0.99))
    monkeypatch.setattr(templating, "fully_signed_in", lambda request: True)

    def on(page, name=None, host=None, posted=None):
        match = SimpleNamespace(url_name=page, kwargs={"name": name} if name else {})
        request = SimpleNamespace(
            resolver_match=match,
            GET={"host": host} if host else {},
            POST={"host": posted} if posted else {},
        )
        return templating.alert_strip(request)

    assert on("host", "x") is None and on("host_findings", "x") is None, "either view"
    assert on("host_in_order", "x") is None
    assert on("decide", host="x") is None
    assert on("rule_approve", posted="x") is None, "a decide form shown again"
    assert on("rule_approve", posted="y") is not None
    assert on("checks", posted="x") is not None
    assert on("host", "y") is not None and on("decide", host="y") is not None
    assert on("checks") is not None


def test_no_strip_before_the_second_sign_in_step(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = web
    user = account()
    with_app(user)
    urgent_fleet(monkeypatch, FleetHost("x", "web", "analysed", "Critical", 0.99))
    past_the_password(client)
    assert strip_of(said(client.get("/two-factor"))) is None


def test_anything_done_from_these_pages_works_the_answer_out_again(web, monkeypatch):
    from checker.fleet import FleetHost
    from checker.web import alerts

    client, _ = signed_in(web)
    reads = []

    def counted(*a, **k):
        reads.append(1)
        return [FleetHost("x", "web", "analysed", "Critical", 0.99)], []

    monkeypatch.setattr("checker.web.views.read_fleet", counted)
    alerts.forget()
    client.get("/checks")
    client.get("/checks")
    assert len(reads) == 1
    invite(client)  # its own page reads the answer after the change
    assert len(reads) == 2
    client.get("/checks")
    assert len(reads) == 3, "and forgotten again once it's done"


def test_a_read_begun_before_something_changed_isnt_kept(web, monkeypatch):
    from checker.fleet import FleetHost
    from checker.web import alerts

    client, _ = signed_in(web)
    reads = []

    def changed_meanwhile(*a, **k):
        reads.append(1)
        if len(reads) == 1:
            alerts.forget()  # a removal finishing while this read was under way
        return [FleetHost("x", "web", "analysed", "Critical", 0.99)], []

    monkeypatch.setattr("checker.web.views.read_fleet", changed_meanwhile)
    alerts.forget()
    client.get("/checks")
    client.get("/checks")
    client.get("/checks")
    assert len(reads) == 2, "the old answer wasn't kept; the next one was"


def test_one_read_at_a_time(web, monkeypatch):
    import threading

    from checker.fleet import FleetHost
    from checker.web import alerts

    reads, inside, most = [], [0], [0]
    gate = threading.Event()

    def slow(*a, **k):
        inside[0] += 1
        most[0] = max(most[0], inside[0])
        gate.wait(2)
        reads.append(1)
        inside[0] -= 1
        return [FleetHost("x", "web", "analysed", "Critical", 0.99)], []

    monkeypatch.setattr("checker.web.views.read_fleet", slow)
    alerts.forget()
    base = web[1]
    threads = [threading.Thread(target=alerts.urgent, args=(base,)) for _ in range(4)]
    for t in threads:
        t.start()
    gate.set()
    for t in threads:
        t.join(5)
    assert most[0] == 1 and len(reads) == 1, "the others waited for its answer"


def test_a_check_finishing_in_the_background_works_the_answer_out_again(monkeypatch):
    from types import SimpleNamespace

    from checker.web import alerts, runs

    alerts._kept["somewhere"] = (time.monotonic(), None)
    child = runs._Child.__new__(runs._Child)
    monkeypatch.setattr(runs, "_kind_of", lambda run_id: "check")
    monkeypatch.setattr(runs, "ending_words", lambda kind, status: "done")
    monkeypatch.setattr(runs, "_write_down_endings", lambda: None)
    monkeypatch.setattr(runs, "close_old_connections", lambda: None)
    monkeypatch.setattr(runs.connection, "close", lambda: None)
    child.process = SimpleNamespace(returncode=0, stdin=BytesIO())
    child.ran_too_long = False
    child.stopping_since = None
    runs._finish(-1, child)
    runs._unrecorded.pop(-1, None)
    assert "somewhere" not in alerts._kept


def test_a_page_an_action_draws_itself_shows_the_answer_after_the_change(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    urgent_fleet(monkeypatch, FleetHost("x", "web", "analysed", "Critical", 0.99))
    assert "x</strong>" in strip_of(said(client.get("/checks")))
    monkeypatch.setattr("checker.web.views.read_fleet", lambda *a, **k: ([], []))  # x is gone
    response = invite(client)
    assert response.status_code == 200, "it draws its own page"
    assert strip_of(said(response)) is None, "not the answer from before the change"


# U.4, the estimate (plans/ui-polish-plan-2026-12-12.md, decisions 2 and 3, John, 2026-12-12).


def host_page_of(client, monkeypatch, host):
    monkeypatch.setattr(
        "checker.web.views.read_host", lambda base, name: (host, {"findings": []}, {}, False)
    )
    return said(client.get(f"/hosts/{host.host}"))


def panel_of(page):
    return page.split('<section class="chance host-chance estimate"')[1].split("</section>")[0]


def test_the_band_words_lead_and_the_number_is_a_labelled_model_estimate(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost(
        "x",
        "web",
        "analysed",
        "Critical",
        0.99,
        first=False,
        collected_at="2026-12-01T00:00:00+00:00",
    )
    page = host_page_of(client, monkeypatch, host)
    assert page.index('<p class="verdict">Strong signs of a break-in</p>') < page.index(
        "Model estimate"
    )
    panel = panel_of(page)
    assert '<h2 id="estimate-name" class="estimate-name">Model estimate</h2>' in panel
    assert "<strong>99%</strong> <span>chance of a break-in</span>" in panel
    assert "<span>Checked " in panel and "Checked Checked" not in panel
    assert "may be out of date" not in panel
    assert 'class="flag"' not in panel and "Partial check" not in panel
    assert "<summary>What this estimate means</summary>" in panel
    for gone in ("Unlikely", "Possible", "Very likely", "scale-words"):
        assert gone not in page, "the scale's words go (decision 3)"
    meta = page.split('<p class="meta">')[1].split("</p>")[0]
    assert meta == "web", "the checked time is in the panel"


def test_an_old_partial_check_is_flagged_under_the_verdict_and_in_the_panel(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost(
        "x",
        "office",
        "analysed",
        "Low",
        0.02,
        first=False,
        gaps=2,
        doubts=("collected more than 3 days ago", "this collection was partial"),
    )
    page = host_page_of(client, monkeypatch, host)
    title = page.split('<div class="host-title">')[1].split("</div>\n  </div>")[0]
    assert '<p class="flag">This server hasn\'t been checked recently.</p>' in title
    assert '<p class="flag">Part of this server couldn\'t be checked.</p>' in title
    panel = panel_of(page)
    assert '<li class="flag">' in panel and ": may be out of date</span>" in panel
    assert "Partial check: 2 things couldn't be checked" in panel
    assert panel.count('<li class="flag">') == 2
    notes = (
        page.split('<ul class="notes">')[1].split("</ul>")[0]
        if '<ul class="notes">' in page
        else ""
    )
    assert "checked recently" not in notes and "couldn't be checked on" not in notes


def test_no_estimate_keeps_the_checked_time_with_the_group(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("x", "web", "not_analysed", collected_at="2026-12-01T00:00:00+00:00")
    page = host_page_of(client, monkeypatch, host)
    assert '<p class="none">No estimate</p>' in panel_of(page)
    assert "What this estimate means" not in panel_of(page), "no estimate to explain"
    assert '<p class="meta">web · ' in page


def test_a_servers_row_says_model_estimate_and_flags_a_partial_check(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    monkeypatch.setattr(
        "checker.web.views.read_fleet",
        lambda *a, **k: (
            [
                FleetHost(
                    "x",
                    "web",
                    "analysed",
                    "Elevated",
                    0.3,
                    first=False,
                    gaps=1,
                    doubts=("this collection was partial",),
                )
            ],
            [],
        ),
    )
    page = said(client.get("/"))
    item = page.split('<li class="server')[1].split("</li>")[0]
    assert '<p class="estimate-name">Model estimate</p>' in item
    assert "<p><strong>30%</strong> <span>chance of a break-in</span></p>" in item
    assert "Partial check" not in item, "said once, under the verdict; the count is on its page"
    assert '<p class="flag">Part of this server couldn\'t be checked.</p>' in item


def test_routine_gaps_are_a_quiet_line_and_an_unknown_time_is_flagged(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("x", "web", "analysed", "Low", 0.02, first=False, gaps=3)
    panel = panel_of(host_page_of(client, monkeypatch, host))
    assert "<li>" in panel and "3 things couldn't be checked</span>" in panel
    assert "Partial check" not in panel
    page = host_page_of(client, monkeypatch, host)
    assert page.count("3 things couldn't be checked") == 1, "said in the panel, not the notes too"
    assert '<li class="flag">' in panel and "When it was checked isn't known" in panel


def test_without_an_estimate_the_notes_keep_the_gap_count(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    host = FleetHost("x", "web", "analysed", "Low", None, first=False, gaps=2)
    page = host_page_of(client, monkeypatch, host)
    assert '<p class="none">No estimate</p>' in panel_of(page)
    assert "2 things couldn't be checked on this server." in page


def test_a_findings_rating_is_labelled_as_its_own_scale(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    finding = {"check": "accounts.uid0", "band": "high", "title": "x", "summary": "y"}
    monkeypatch.setattr(
        "checker.web.views.read_host",
        lambda base, name: (
            FleetHost("x", "web", "analysed", "Low", 0.02, first=False),
            {"findings": [finding]},
            {},
            False,
        ),
    )
    page = said(client.get("/hosts/x"))
    line = "Each finding has its own rating, from Very serious down to For information."
    assert page.count(line) == 1
    assert page.index(line) < page.index('<section class="findings">')
    assert "The server's verdict above is worked out separately" in page
    monkeypatch.setattr(
        "checker.web.views.read_host",
        lambda base, name: (
            FleetHost("x", "web", "analysed", "Low", 0.02),
            {"findings": []},
            {},
            False,
        ),
    )
    assert line not in said(client.get("/hosts/x")), "no findings, no scale to explain"


def test_the_decide_page_says_a_band_by_its_words():
    from checker.web.templating import environment

    env = environment()
    said_before = env.from_string("{{ band | band_phrase }}").render(band="High")
    assert said_before == "Signs of a break-in"
    assert env.from_string("{{ band | band_phrase }}").render(band="Odd") == "Odd"
    source = (Path(web_app.__file__).parent / "templates" / "decide.html.j2").read_text()
    assert "rule.before[1] | band_phrase" in source and "rule.after[1] | band_phrase" in source


def test_a_card_holds_a_row_per_finding_with_anchors_links_and_evidence(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)

    def found(variant, title):
        return {
            "check": "process.web_child",
            "variant": variant,
            "band": "high",
            "category": "compromise indicator",
            "title": title,
            "summary": f"{title} summary",
        }

    assessment = {
        "findings": [found("recon", "one"), found("recon", "two"), found("shell", "alone")],
        "score": {"chains": [{"title": "A shell after recon", "findings": [1, 2]}]},
    }
    monkeypatch.setattr(
        "checker.web.views.read_host",
        lambda base, name: (
            FleetHost("x", "web", "analysed", "High", 0.6, first=False),
            assessment,
            {},
            False,
        ),
    )
    page = said(client.get("/hosts/x"))
    assert page.count('<article class="finding ') == 2, "two cards for three findings"
    assert '<span class="number">2 findings: F-1, F-2</span>' in page
    assert (
        '<details class="finding-row" open>' in page
        and page.count('<details class="finding-row"') == 2
    )
    assert '<p class="from-server" id="F-1" tabindex="-1">' in page, "the anchor opens a closed row"
    assert page.count("<strong>What to do:</strong>") == 2, "the advice once per card"
    assert '<h3 id="F-3" tabindex="-1">' in page
    assert 'Linked with <a href="#F-3">F-3</a>:</strong> a shell after recon.' in page
    assert 'Linked with <a href="#F-2">F-2</a>:</strong> a shell after recon.' in page
    for target in re.findall(r'<a href="#(F-[^"]+)">', page):
        assert f'id="{target}"' in page, target
    ids_are_unique(page)


def _evidence_page(monkeypatch, client, stored_assessment, events, path="/hosts/x/findings"):
    """The server page of x, read as `assessment`, with its evidence stored as given."""
    from checker.fleet import FleetHost
    from checker.report import current_versions

    assessment = {
        "findings": [
            {
                "check": "process.web_child",
                "variant": "recon",
                "band": "high",
                "category": "compromise indicator",
                "title": title,
                "summary": "s",
                "evidence": [{"event": n}],
            }
            for n, title in enumerate(("one", "two"))
        ],
        "versions": current_versions(),
    }
    monkeypatch.setattr(
        "checker.web.views.read_host",
        lambda base, name: (
            FleetHost("x", "web", "analysed", "High", 0.6, first=False),
            assessment,
            {},
            False,
        ),
    )
    monkeypatch.setattr(
        "checker.web.views.read_evidence",
        lambda base, name: {
            "assessment": stored_assessment(assessment),
            "row": {"id": "b1", "status": "analysed"},
            "events": events,
            "snapshot": None,
            "baselines": {},
            "custody": [],
        },
    )
    return said(client.get(path))


def test_each_row_shows_the_excerpts_it_rests_on(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(line="wget x"), log_event(line="sh -c id")]
    page = _evidence_page(
        monkeypatch, client, lambda same: same, events, path="/hosts/x/findings?wrap=0"
    )
    first = page.split('id="F-1" tabindex="-1">')[1].split("</details>")[0]
    row = page.split('id="F-2" tabindex="-1">')[1].split("</details>")[0]
    assert "wget x" in first and "sh -c id" not in first, "each row has its own excerpts"
    assert '<ul class="excerpts" role="list" aria-label="What F-2 is based on">' in row
    assert (
        '<pre class="from-server line" tabindex="0" role="group"'
        f' aria-label="Line 1 of F-2\'s evidence">{SAID_FROM_SERVER}sh -c id</pre>' in row
    ), "a line of its own, reachable by keyboard to scroll"
    assert "wget x" not in row
    head = row.split('<p class="excerpt-head">')[1].split("</p>")[0]
    assert f'<span class="from-server">{SAID_FROM_SERVER}web_logs:<b>x</span>' in head, (
        "its source, boxed"
    )
    assert "2027" in head and '<span class="where">F-2</span>' in head, "its time and number"
    assert "For an investigator" in page and "Reload the page" not in page
    assert "What happened, in order</h2>" not in page, "the steps are the other view"
    assert '<a href="/hosts/x?wrap=0#E-1">See F-2 in order</a>' in row, "to its first step"


def test_a_long_order_of_events_is_in_pages(web, monkeypatch):
    """Every step can be reached (John, 2026-12-25), and a finding's link opens its page."""
    from urllib.parse import quote

    from checker.web import wording

    client, _ = signed_in(web)
    monkeypatch.setattr(wording, "STEPS_PAGE", 1)
    events = [log_event(line="line 0"), log_event(line="line 1")]

    def page(path):
        return _evidence_page(monkeypatch, client, lambda same: same, events, path=path)

    first = page("/hosts/x?wrap=0")
    assert "line 0" in first and "line 1" not in first
    assert "Steps 1 to 1 of 2, page 1 of 2" in first
    assert "in order (page 1 of 2)" in first.split("</title>")[0], "tabs and history tell"
    assert '<a href="/hosts/x?page=2&wrap=0">Later</a>' in first and ">Earlier<" not in first
    second = page("/hosts/x?page=2")
    assert "line 1" in second and "line 0" not in second
    assert '<a href="/hosts/x">Earlier</a>' in second and ">Later<" not in second
    for odd in ("0", "-1", "x", "1" * 5000, chr(0xB2)):
        assert "line 0" in page(f"/hosts/x?page={quote(odd)}"), odd
    findings = page("/hosts/x/findings")
    assert 'href="/hosts/x?page=2#E-1">See F-2 in order' in findings
    monkeypatch.setattr(wording, "STEPS_PAGE", 2)
    assert "step-pages" not in page("/hosts/x"), "one page needs no links"


def test_long_evidence_lines_wrap_or_scroll_as_the_address_says(web, monkeypatch):
    """Wrapped unless asked otherwise: cut off with no scroll bar, a long line looked lost (John,
    2026-12-30)."""
    client, _ = signed_in(web)
    events = [log_event(line="GET /a/b/c?</pre><script>x</script>"), log_event(line="sh -c id")]

    def page(path):
        return _evidence_page(monkeypatch, client, lambda same: same, events, path=path)

    wrapped = page("/hosts/x/findings")
    assert '<pre class="from-server line wrapped">' in wrapped, "nothing to scroll: no stop"
    assert 'tabindex="0"' not in wrapped.split('<ul class="excerpts"')[1]
    raw = client.get("/hosts/x/findings").content.decode()  # as sent, before any unescaping
    assert "GET /<wbr>a/<wbr>b/<wbr>c?&lt;/<wbr>pre&gt;&lt;script&gt;x" in raw, "breaks, escaped"
    assert "<script>x" not in raw
    assert (
        '<p class="wrap-switch">Long lines of evidence are wrapped.'
        ' <a href="/hosts/x/findings?wrap=0">Show each on one line</a></p>' in wrapped
    )
    assert "line wrapped" in page("/hosts/x/findings?wrap=1"), "an address kept from before"
    line = page("/hosts/x/findings?wrap=0")
    assert 'class="from-server line"' in line and "line wrapped" not in line
    raw = client.get("/hosts/x/findings?wrap=0").content.decode()
    assert "GET /a/b/c?&lt;/pre&gt;&lt;script&gt;x" in raw and "<wbr>" not in raw, "no breaks"
    assert "<script>x" not in raw
    assert (
        'A long line of evidence scrolls sideways. <a href="/hosts/x/findings">Wrap long lines</a>'
        in line
    )
    assert '<a href="/hosts/x?wrap=0">What happened, in order' in line, "remembered across"
    assert '<a href="/hosts/x?wrap=0#E-1">See F-2 in order</a>' in line, "and to its step"
    sequence = page("/hosts/x?wrap=0").split('<section class="sequence"')[1].split("</section>")[0]
    assert (
        '<pre class="from-server line" tabindex="0" role="group"'
        ' aria-label="The line logged at 12:00:00">' in sequence
    )
    assert '<a href="/hosts/x">Wrap long lines</a>' in sequence
    assert 'href="/hosts/x/findings?wrap=0#F-2"' in sequence, "the steps' findings keep it"
    assert sequence.index('class="wrap-switch"') < sequence.index("<ol"), "just above the list"
    sequence = page("/hosts/x").split('<section class="sequence"')[1].split("</section>")[0]
    assert '<pre class="from-server line wrapped">' in sequence
    assert 'href="/hosts/x/findings#F-2"' in sequence


def test_the_server_page_leads_with_what_happened_in_order(web, monkeypatch):
    client, _ = signed_in(web)
    events = [
        log_event(
            line="wget x",
            corrected="2027-01-02T12:00:03.250+00:00",
            time="2027-01-02T12:00:03.250+00:00",
        ),
        log_event(line="sh -c id", corrected="2027-01-02T12:00:00+00:00"),
    ]
    page = _evidence_page(monkeypatch, client, lambda same: same, events, path="/hosts/x")
    switch = page.split('<nav class="view-switch"')[1].split("</nav>")[0]
    assert (
        '<a href="/hosts/x" aria-current="page">What happened, in order <span>(2 steps)</span></a>'
        in switch
    )
    assert (
        '<a href="/hosts/x/findings">Findings and evidence <span>(2 findings)</span></a>' in switch
    )
    steps = page.split('<section class="sequence"')[1].split("</section>")[0]
    assert steps.index("sh -c id") < steps.index("wget x"), "in order of time"
    assert "<h3>2 Jan 2027, UTC</h3>" in steps
    assert (
        '<p class="step-time" id="E-1" tabindex="-1">' in steps
        and '<time datetime="2027-01-02T12:00:00+00:00">12:00:00</time>' in steps
    )
    assert "Times are in UTC" in steps
    assert ">12:00:03.25</time>" in steps, "as fine as its log"
    assert '<p class="gap">3 s later</p>' in steps, "no finer than the coarser of the two logs"
    assert '<a href="/hosts/x/findings#F-2">F-2 · ' in steps, (
        "each step names the finding it led to"
    )
    assert 'id="F-1"' not in page, "the findings are the other view"
    assert "The AI advisor is off" in page, "with the view that leads"
    findings = said(client.get("/hosts/x/findings"))
    assert "The AI advisor is off" not in findings, "and only there"
    assert '<a href="/hosts/x/findings" aria-current="page">Findings and evidence' in findings


def test_a_for_information_findings_step_names_it_without_a_link(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(line="useradd x"), log_event(line="sh -c id")]

    def informational(assessment):
        assessment["findings"][0]["band"] = "info"  # in place: the page's own copy, too
        return assessment

    page = _evidence_page(monkeypatch, client, informational, events, path="/hosts/x")
    steps = page.split('<section class="sequence"')[1].split("</section>")[0]
    assert '<p class="led-to">For information: ' in steps and "#F-1" not in steps
    assert "F-1" not in steps, "no number that's shown nowhere else"
    assert '<a href="/hosts/x/findings#F-2">F-2 · Serious: ' in steps


def test_a_server_with_only_for_information_steps_leads_with_its_findings(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(line="useradd x"), log_event(line="usermod x")]

    def informational(assessment):
        for finding in assessment["findings"]:
            finding["band"] = "info"
        return assessment

    page = _evidence_page(monkeypatch, client, informational, events, path="/hosts/x")
    assert 'class="sequence"' not in page, "nothing tied to a finding with a card"
    switch = page.split('<nav class="view-switch"')[1].split("</nav>")[0]
    assert (
        '<a href="/hosts/x/in-order">What happened, in order <span>(2 steps)</span></a>' in switch
    )
    assert '<a href="/hosts/x/findings" aria-current="page">' in switch
    in_order = _evidence_page(monkeypatch, client, informational, events, path="/hosts/x/in-order")
    assert "useradd x" in in_order.split('<section class="sequence"')[1]
    assert "The AI advisor is off" in page, "with the view that leads"
    assert "The AI advisor is off" not in in_order, "and only there"


def test_the_findings_view_keeps_its_address_through_sign_in(web):
    client, _ = web
    response = client.get("/hosts/web01/findings")
    assert response["Location"] == "/login?next=/hosts/web01/findings"
    assert client.get("/hosts/web01/in-order")["Location"] == "/login?next=/hosts/web01/in-order"


def test_a_server_with_only_threat_windows_offers_them_in_order(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(corrected=None), log_event(corrected=None)]
    window = {"pack": "p", "version": 1, "share": 1, "window_start": "2027-01-01T00:00:00+00:00"}

    def exposed(assessment):
        assessment["exposures"] = [window]  # in place: the page's own copy, too
        return assessment

    page = _evidence_page(monkeypatch, client, exposed, events, path="/hosts/x")
    switch = page.split('<nav class="view-switch"')[1].split("</nav>")[0]
    assert '<a href="/hosts/x/in-order">What happened, in order</a>' in switch, "no steps to count"
    assert 'class="sequence"' not in page and 'id="F-1"' in page
    in_order = _evidence_page(monkeypatch, client, exposed, events, path="/hosts/x/in-order")
    assert "the threat&#39;s window opens" in in_order or "the threat's window opens" in in_order


def test_the_steps_view_shows_patterns_and_state_findings_between_checks(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(line="sh -c id"), log_event(line="wget x")]

    def stated(assessment):
        assessment["findings"].append(
            {
                "check": "files.suid",
                "band": "high",
                "category": "compromise indicator",
                "title": "a new setuid file",
                "summary": "s",
                "evidence": [{"change": ["b", "files", "/tmp/x", "added"]}],
                "since_previous": True,
            }
        )
        assessment["span"] = {
            "baseline": "2027-01-01T00:00:00+00:00",
            "previous": "2027-01-02T09:00:00+00:00",
            "collected": "2027-01-02T13:00:00+00:00",
        }
        assessment["score"] = {"chains": [{"findings": [0, 1], "title": "A web shell at work"}]}
        return assessment  # in place: the page's own copy, too

    page = _evidence_page(monkeypatch, client, stated, events, path="/hosts/x")
    steps = page.split('<section class="sequence"')[1].split("</section>")[0]
    assert (
        "Some time between the last check, on 2 Jan 2027, 09:00 UTC, and this one, on"
        " 2 Jan 2027, 13:00 UTC:" in steps
    )
    assert '<p id="since-previous" tabindex="-1">Some time between' in steps
    assert "<strong>Part of a pattern:</strong> a web shell at work.</span>" in steps
    assert steps.index('id="since-previous"') < steps.index("sh -c id"), "at the earlier check"
    findings = said(client.get("/hosts/x/findings"))
    assert '<a href="/hosts/x#since-previous-F-3">See F-3 in order</a>' in findings
    assert (
        '<p class="led-to"><a id="since-previous-F-3" href=' in steps and "<details>" not in steps
    )


def test_a_long_list_between_two_checks_is_folded(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(line="sh -c id"), log_event(line="wget x")]

    def stated(assessment):
        for n in range(6):
            assessment["findings"].append(
                {
                    "check": "files.suid",
                    "band": "high",
                    "category": "compromise indicator",
                    "title": f"a new setuid file {n}",
                    "summary": "s",
                    "evidence": [{"change": ["b", "files", f"/tmp/{n}", "added"]}],
                }
            )
        assessment["span"] = {
            "baseline": "2027-01-01T00:00:00+00:00",
            "previous": None,
            "collected": "2027-01-02T13:00:00+00:00",
        }
        return assessment  # in place: the page's own copy, too

    page = _evidence_page(monkeypatch, client, stated, events, path="/hosts/x")
    steps = page.split('<section class="sequence"')[1].split("</section>")[0]
    assert (
        '<details><summary id="since-baseline">Some time between the baseline check, on 1 Jan 2027,'
        " 00:00 UTC, and this one, on 2 Jan 2027, 13:00 UTC: 6 findings</summary>" in steps
    )
    folded = steps.split("<details>")[1].split("</details>")[0]
    assert '<p class="led-to"><a id="since-baseline-F-3" href=' in folded, (
        "a line to land on, inside"
    )
    assert "A change found by comparing with an earlier check has no logged time" in steps
    findings = said(client.get("/hosts/x/findings"))
    link = '<a href="/hosts/x?open=since-baseline#since-baseline-F-3">See F-3 in order</a>'
    assert link in findings, "a link into the fold asks for it open"
    wrapped = said(client.get("/hosts/x/findings?wrap=0"))
    link = '<a href="/hosts/x?open=since-baseline&wrap=0#since-baseline-F-3">See F-3 in order</a>'
    assert link in wrapped, "and keeps the wrap choice, in the query"
    opened = _evidence_page(
        monkeypatch, client, stated, events, path="/hosts/x?open=since-baseline"
    )
    assert (
        '<details open><summary id="since-baseline">Some time between the baseline check' in opened
    )


def test_a_server_with_only_changes_between_checks_leads_with_its_findings(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(corrected=None), log_event(corrected=None)]

    def changed(assessment):
        for finding in assessment["findings"]:
            finding["evidence"] = [{"change": ["b", "files", "/tmp/x", "added"]}]
            finding["since_previous"] = True
        assessment["span"] = {
            "baseline": "2027-01-01T00:00:00+00:00",
            "previous": "2027-01-02T09:00:00+00:00",
            "collected": "2027-01-02T13:00:00+00:00",
        }
        assessment["score"] = {"chains": [{"findings": [0], "title": "A web shell at work"}]}
        return assessment  # in place: the page's own copy, too

    page = _evidence_page(monkeypatch, client, changed, events, path="/hosts/x")
    assert 'class="sequence"' not in page and 'id="F-1"' in page, "no timed step: findings lead"
    assert '<a href="/hosts/x/in-order">What happened, in order</a>' in page
    assert '<a href="/hosts/x/in-order#since-previous-F-1">See F-1 in order</a>' in page
    in_order = _evidence_page(monkeypatch, client, changed, events, path="/hosts/x/in-order")
    item = in_order.split('id="since-previous" tabindex="-1">')[1].split("</li>")[0]
    first, second = item.split('id="since-previous-F-2"')
    assert "Part of a pattern:</strong> a web shell at work." in first, "under its own finding"
    assert "Part of a pattern" not in second


def test_a_server_with_no_steps_leads_with_its_findings(web):
    client, home = signed_in(web)
    analysed(home, "b1", 10, ROOTED)
    page = said(client.get("/hosts/web01"))
    assert 'class="sequence"' not in page and 'id="F-1"' in page, "no timed step: findings lead"
    assert '<a href="/hosts/web01/in-order">What happened, in order</a>' in page
    in_order = said(client.get("/hosts/web01/in-order"))
    assert "Seen at this check, on " in in_order, "what it saw now is still in the order"
    assert "What this check saw with no time of its own, such as a program running now" in in_order
    assert '<a href="/hosts/web01/in-order#seen-now-F-1">See F-1 in order</a>' in page


def test_a_server_with_nothing_to_put_in_order_has_no_switch(web, monkeypatch):
    client, _ = signed_in(web)
    events = [log_event(corrected=None), log_event(corrected=None)]
    page = _evidence_page(monkeypatch, client, lambda same: same, events, path="/hosts/x")
    assert 'class="view-switch"' not in page and 'id="F-1"' in page, "no span: nothing to place"
    in_order = _evidence_page(
        monkeypatch, client, lambda same: same, events, path="/hosts/x/in-order"
    )
    assert 'class="sequence"' not in in_order and 'id="F-1"' in in_order, "nothing to show there"


def test_one_findings_odd_evidence_loses_only_its_own_excerpts(web, monkeypatch):
    from checker import report

    real = report.excerpts

    def excerpts(finding, *a):
        if finding.get("title") == "one":
            raise ValueError("odd")
        return real(finding, *a)

    monkeypatch.setattr(report, "excerpts", excerpts)
    client, _ = signed_in(web)
    events = [log_event(line="wget x"), log_event(line="sh -c id")]
    page = _evidence_page(monkeypatch, client, lambda same: same, events)
    first = page.split('id="F-1" tabindex="-1">')[1].split("</details>")[0]
    second = page.split('id="F-2" tabindex="-1">')[1].split("</details>")[0]
    assert "couldn't be shown" in first and "wget x" not in first
    assert "sh -c id" in second and "For an investigator" in page
    assert "evidence can't be shown" not in page


def test_a_failure_partway_through_the_merge_leaves_the_findings_as_they_were():
    from checker.web import wording

    details = wording.host_details(
        {
            "findings": [
                {"check": "c", "variant": v, "band": "high", "title": v, "summary": "s"}
                for v in ("a", "b")
            ]
        }
    )
    rows = [r for s in details["sections"] for c in s["cards"] for r in c["rows"]]
    evidence = {"findings": [{"number": 1, "excerpts": ["x"], "missing": False, "cited": True}]}
    with pytest.raises(KeyError):
        wording.with_evidence(details, evidence)  # no notes, order of events or custody
    assert all("excerpts" not in r for r in rows), "nothing half-merged"


def test_an_unreadable_stored_analysis_isnt_blamed_on_timing(web, monkeypatch):
    client, _ = signed_in(web)
    page = _evidence_page(monkeypatch, client, lambda same: None, [log_event()])
    assert "evidence can't be shown" in page and "Reload" not in page


def test_a_finding_that_cites_nothing_never_says_its_evidence_is_missing(web, monkeypatch):
    from checker.web import wording

    real = wording.evidence_details

    def without(stored):
        found = real(stored)
        return {
            **found,
            "findings": [{**f, "cited": False, "missing": True} for f in found["findings"]],
        }

    monkeypatch.setattr(wording, "evidence_details", without)
    client, _ = signed_in(web)
    page = _evidence_page(monkeypatch, client, lambda same: same, [log_event(), log_event()])
    assert "couldn't be shown" not in page, "no snapshot, but nothing was cited from one"


def test_excerpts_from_another_check_are_never_put_on_these_findings(web, monkeypatch):
    client, _ = signed_in(web)
    page = _evidence_page(
        monkeypatch,
        client,
        lambda same: {**same, "findings": []},
        [log_event(line="wget x"), log_event(line="sh -c id")],
    )
    assert "sh -c id" not in page and 'class="excerpts"' not in page
    assert "Reload the page to see them" in page and "For an investigator" not in page
    assert "F-1" in page, "the findings still show"


def test_the_overview_and_filters_on_a_busy_server(web, monkeypatch):
    from checker.fleet import FleetHost

    client, _ = signed_in(web)
    findings = [
        {
            "check": f"c{n % 3}",
            "variant": "v",
            "band": ("critical", "high", "medium")[n % 3],
            "category": "compromise indicator",
            "title": f"title {n}",
            "summary": "s",
        }
        for n in range(16)
    ]
    assessment = {"findings": findings, "score": {"chains": [{"title": "A b", "findings": [0, 1]}]}}
    monkeypatch.setattr(
        "checker.web.views.read_host",
        lambda base, name: (
            FleetHost("x", "web", "analysed", "High", 0.6, first=False),
            assessment,
            {},
            False,
        ),
    )
    wrapped = said(client.get("/hosts/x/findings?severity=critical&wrap=0"))
    assert '<input type="hidden" name="wrap" value="0">' in wrapped, "the filters keep it"
    assert '<a href="/hosts/x/findings?wrap=0">Show all 16</a>' in wrapped
    assert "wrap-switch" not in wrapped, "no evidence lines here: no switch"
    page = said(client.get("/hosts/x"))
    assert '<form class="finding-filter" method="get" action="/hosts/x">' in page
    assert page.count('href="#server-name">Back to top') == page.count('<section class="findings">')
    assert (
        'href="#overview-name">Back to the list of findings' in page
        and 'id="overview-name"' in page
    )
    assert '<details><summary id="overview-name"><h2>All 16 findings</h2></summary>' in page, (
        "folded on a busy server; one section, so not split"
    )
    glance = page.split('<dl class="glance">')[1].split("</dl>")[0]
    for n in range(1, 17):
        assert f'<a href="#F-{n}"><span class="number">F-{n}</span>' in page
        assert f'id="F-{n}"' in page, "each overview line lands"
    ids_are_unique(page)
    old = client.get("/hosts/x?severity=critical&new=1")
    assert old.status_code == 302, "a filtered link from before U.5b"
    assert old["Location"] == "/hosts/x/findings?severity=critical&new=1"
    page = said(client.get("/hosts/x/findings?severity=critical"))
    assert page.split('<dl class="glance">')[1].split("</dl>")[0] == glance, "the whole server"
    assert '<h2 id="overview-name" tabindex="-1">6 findings shown</h2>' in page, (
        "open while filtered"
    )
    assert (
        "Showing 6 of 16 findings." in page
        and '<a href="/hosts/x/findings">Show all 16</a>' in page
    )
    assert '<option value="critical" selected>Very serious</option>' in page
    assert "Possible signs of a break-in <span>(6 of 16)</span>" in page
    assert 'id="F-2"' not in page and '<a href="/hosts/x/findings#F-2">F-2</a>' in page, (
        "a link to a finding filtered out goes to the whole page"
    )
    assert "Each finding has its own rating" in page
    nothing = said(client.get("/hosts/x/findings?severity=critical&new=1"))
    assert "None of this server's 16 findings match these choices." not in nothing, "no new"
    assessment["findings"][0]["new"] = True
    nothing = said(client.get("/hosts/x/findings?severity=high&new=1"))
    assert "None of this server's 16 findings match these choices." in nothing
    assert nothing.split('<dl class="glance">')[1].split("</dl>")[0] == glance


def test_the_wrap_switch_keeps_the_pages_other_choices():
    from django.test import RequestFactory

    from checker.web.views import _wrap_choice

    request = RequestFactory().get("/hosts/x/findings", {"severity": "critical", "wrap": "0"})
    assert _wrap_choice(request) == {
        "wrap": False,
        "wrap_url": "/hosts/x/findings?severity=critical",
    }
    request = RequestFactory().get("/hosts/x/findings", {"severity": "critical"})
    assert _wrap_choice(request)["wrap_url"] == "/hosts/x/findings?severity=critical&wrap=0"
    assert _wrap_choice(RequestFactory().get("/hosts/x", {"wrap": "0"}))["wrap_url"] == "/hosts/x"


@pytest.mark.parametrize(
    ("url", "wrap", "kept"),
    [
        ("/hosts/x", False, "/hosts/x?wrap=0"),
        ("/hosts/x#E-3", False, "/hosts/x?wrap=0#E-3"),
        (
            "?open=since-baseline#since-baseline-F-2",
            False,
            "?open=since-baseline&wrap=0#since-baseline-F-2",
        ),
        ("/hosts/x/findings#F-2", False, "/hosts/x/findings?wrap=0#F-2"),
        ("/hosts/x#E-3", True, "/hosts/x#E-3"),
    ],
)
def test_links_on_a_servers_page_keep_the_wrap_choice(url, wrap, kept):
    from checker.web.templating import wrapping

    assert wrapping(url, wrap) == kept


def test_a_long_line_in_the_steps_scrolls_in_its_box_and_never_widens_the_page():
    css = (Path(__file__).parent.parent / "checker/web/static/style.css").read_text()
    # A grid item is as wide as its content unless it may shrink: a line on one row would push
    # the page sideways (found in review, at 390 px and 1280 px).
    assert ".step-body { min-width: 0; }" in css
    rule = css.split("pre.line {")[1].split("}")[0]
    assert "overflow-x: auto" in rule and "white-space: nowrap" in rule


def test_the_pages_progress_mark_is_the_runs():
    from checker import schedule
    from checker.web import runs

    assert runs.PROGRESS == schedule.PROGRESS


def test_progress_outlasts_the_output_kept():
    from checker.web import runs

    output = runs._Output()
    output.add(b"Progress: Done with a (1 of 2).\n")
    output.add(b"Progress: Writing the report.\n")
    for _ in range(3000):
        output.add(b"x" * 100 + b"\n")  # far past what's kept
    assert not any(line.startswith("Progress") for line in output.lines())
    assert list(output.progress) == [
        "Progress: Done with a (1 of 2).",
        "Progress: Writing the report.",
    ]
    for n in range(80):
        output.add(f"Progress: Working out the results for a{n}.\n".encode())
    assert len(output.progress) == runs.PROGRESS_KEPT
    before = list(output.progress)
    output.add(b"y" * 4096)  # a long line's first piece
    output.add(b"Progress: Writing the report.\n")  # its rest, which only looks like progress
    output.add(b"Progress: Working out the results for a")  # a piece with no end yet
    assert list(output.progress) == before, "only a whole line, from its start"


def test_a_check_ended_by_a_restart_says_no_time_it_cant_know(web):
    from django.utils import timezone

    from checker.web import runs
    from checker.web.models import CheckRun

    client, _ = signed_in(web)
    started = timezone.now() - timezone.timedelta(days=3)
    run = CheckRun.objects.create(
        kind="check", hosts='["web01"]', who="jo", address="", started_at=started
    )
    runs.close_interrupted()  # as at the next start, days later
    text = client.get(f"/checks/{run.id}").content.decode()
    assert f'<dd id="run-state">{runs.RESTARTED[:1].upper()}{runs.RESTARTED[1:]}</dd>' in text
    assert "<dt>Took</dt>" not in text, "its end was only written down later"
    assert runs.snapshot(run)["end"] is None


def test_the_update_rate_can_be_chosen_where_nothing_reloads(web):
    client, _ = signed_in(web)
    text = client.get("/checks").content.decode()
    assert '<form class="update-every" method="post" action="/checks/updates">' in text
    assert '<input type="hidden" name="back" value="/checks">' in text
    assert 'name="csrfmiddlewaretoken"' in text.split('class="update-every"')[1]
    assert "http-equiv" not in text


# U.9-1, Help (plans/ui-polish-plan-2026-12-12.md, decision 7, John, 2026-12-12).

HELP_TOPICS = ("scanner-account", "host-key", "estimate", "evidence-kept", "recovering-access")


def test_help_opens_signed_out_and_holds_the_five_topics(web):
    client, _ = web
    text = said(client.get("/help"))
    for topic in HELP_TOPICS:
        assert f'id="{topic}"' in text and f'href="#{topic}"' in text
    assert "checker web-password USERNAME" in text
    # Signed out, the footer's Help shows at any width: a phone has no More menu then.
    login = said(client.get("/login"))
    assert '<footer class="foot">' in login and 'href="/help#recovering-access"' in login


def test_help_links_to_guides_that_exist_and_tells_a_stranger_no_version(web):
    from checker import __version__
    from checker.web.views import GUIDES

    client, _ = web
    at = "https://github.com/john-c-houser-tech/compromise-checker/blob/"
    docs = Path(__file__).parent.parent / "docs"
    stranger = said(client.get("/help"))
    signed_in(web)
    member = said(client.get("/help"))
    for text, version in ((stranger, "main"), (member, f"v{__version__}")):
        linked = re.findall(rf'<a href="{at}([^"]+)" rel="external noreferrer">', text)
        assert linked == [f"{version}/docs/{name}.md" for name, _, _ in GUIDES]
    assert __version__ not in stranger
    assert all((docs / f"{name}.md").is_file() for name, _, _ in GUIDES)


def test_help_s_hand_setup_stops_before_changing_an_existing_account(web):
    import html

    client, _ = web
    text = said(client.get("/help"))
    block = html.unescape(text.split('<pre class="command">sudo bash -eu')[1].split("</pre>")[0])
    first_change = block.index("useradd --create-home")
    # One script, stopping at the first failure, and every check before the first change.
    for guard in (
        "id svc-maint",
        "[ ! -e /home/svc-maint ]",
        "getent group svc-maint",
        "[ ! -e /etc/sudoers.d/svc-maint ]",
        "readlink -f /usr/bin/python3",
        "visudo -cf",
    ):
        assert block.index(guard) < first_change, guard
    assert "restorecon -R /home/svc-maint/.ssh" in block  # SELinux labels, where there are any
    assert "\\\\\n" not in block, "a line continues with one backslash"
    assert block.rstrip().endswith("END_OF_SETUP")


def test_help_opens_at_the_code_step(web):
    client, _ = web
    with_app(account())
    past_the_password(client)
    text = said(client.get("/help"))
    assert 'id="recovering-access"' in text


def test_help_shows_this_machine_s_days(web, monkeypatch):
    from types import SimpleNamespace

    client, _ = signed_in(web)
    monkeypatch.setattr(
        "checker.web.views.load_config",
        lambda base: SimpleNamespace(retention_days=30, stale_after_days=1),
    )
    text = said(client.get("/help"))
    assert "encrypted, for 30 days" in text and "more than 1 day old" in text

    def unreadable(base):
        raise OSError("no")

    monkeypatch.setattr("checker.web.views.load_config", unreadable)
    text = said(client.get("/help"))
    assert "90 days unless Settings says otherwise" in text and "a few days old" in text


def test_help_is_in_the_footer_on_a_computer_and_under_more_on_a_phone(web):
    client, _ = signed_in(web)
    text = said(client.get("/"))
    wide, menu = bar_of(text)
    assert "/help" not in wide, "never the bar itself"
    assert 'href="/help"' in menu
    assert '<footer class="foot wide-only">' in text
    _, menu = bar_of(said(client.get("/help")))
    assert 'class="here"' in menu.split("</summary>")[0]


def test_pages_link_to_the_help_topic_they_raise(web, inventory, home):
    client, home = signed_in(web)
    analysed(home, "b1", 10, CLEAN)
    pages = {
        "/manage/server?host=web01": "#host-key",
        "/hosts/web01": "#estimate",
        "/manage/delete": "#evidence-kept",
    }
    for path, topic in pages.items():
        assert f'href="/help{topic}"' in said(client.get(path)), path
    turn_on_two_factor(client)
    assert 'href="/help#recovering-access"' in said(client.get("/two-factor/manage"))


@pytest.mark.parametrize(
    "changes",
    [
        {},  # the usual case: the commands themselves
        {"user": "root"},
        {"sudo": "root"},
        {"sudo": "password", "commands": True},  # a new account with a sudo password
        {"auth": "agent", "key_path": None},
        {"auth": "password", "key_path": None},
    ],
)
def test_the_prepare_page_names_no_repository_file(keyed, unconfirmed, changes):
    from checker.inventory import Host

    client, home = keyed
    fields = {"name": "web01", "address": "192.0.2.1", "user": "scanner", "auth": "key",
              "key_path": str(key_file_of(home))}  # fmt: skip
    commands = changes.pop("commands", not changes)
    unconfirmed(Host(**{**fields, **changes}))
    text = said(client.get("/manage/server/prepare?host=web01"))
    assert "docs/" not in text
    if changes.get("auth") == "agent":  # to the server's page, where its key is pasted
        assert 'href="/manage/server?host=web01#connect-title"' in text
    elif not commands:  # each other set-up points to Help instead
        assert 'href="/help#scanner-account"' in text
    else:  # the commands render, so what they say is covered too
        assert "Set up." in text


def test_help_tells_nobody_signed_out_anything_about_this_machine(web, monkeypatch):
    from types import SimpleNamespace

    client, home = web
    with_app(account())
    analysed(home, "b1", 10, ROOTED)  # an alarming server: its name mustn't show
    monkeypatch.setattr(
        "checker.web.views.load_config",
        lambda base: SimpleNamespace(retention_days=30, stale_after_days=1),
    )
    for step in ("signed out", "at the code step"):
        if step == "at the code step":
            past_the_password(client)
        text = said(client.get("/help"))
        assert "web01" not in text and "alert-strip" not in text, step
        assert "90 days unless Settings says otherwise" in text and "30 days" not in text, step
        assert '<footer class="foot">' in text, f"{step}: no More menu, so at any width"
        assert 'href="/help" aria-current="page"' in text, step


# U.9-2, the server form (plans/ui-polish-plan-2026-12-12.md; review: group the server fields).


def _opened(page: str) -> dict[str, bool]:
    """Each way of signing in's `details`, by its first field, and whether it opens."""
    found = re.findall(r'<details class="method"( open)?>.*?<[a-z]+ id="f-([a-z_]+)"', page, re.S)
    return {field: bool(is_open) for is_open, field in found}


def test_the_server_form_is_in_three_groups_in_the_problem_list_s_order(web, unconfirmed):
    from checker.web.views import SERVER_FORM

    client, _ = signed_in(web)
    page = said(client.get("/manage/add?setup=custom"))
    legends = re.findall(r'<fieldset class="form-group">\s*<legend>([^<]+)</legend>', page)
    assert legends == ["Connection", "Authentication", "Administrator access"]
    # Where the password comes from is with how it logs in, beside the key file.
    authentication = page.split("<legend>Authentication</legend>")[1].split("</fieldset>")[0]
    assert 'id="f-key_path"' in authentication and 'id="f-password_source"' in authentication
    # Help is above the form, so following it loses nothing typed.
    assert page.index('href="/help#scanner-account"') < page.index('action="/manage/adding"')
    form = page.split('action="/manage/adding"')[1].split("</form>")[0]
    fields = [f for f in re.findall(r'id="f-([a-z_]+)"', form) if f in SERVER_FORM]
    assert fields == [f for f in SERVER_FORM if f in fields], "the list at the top follows the page"
    assert len(fields) >= 13


@pytest.mark.parametrize(
    ("changes", "key_open", "password_open"),
    [
        ({"auth": "key", "key_path": ""}, True, False),  # chosen, nothing typed yet
        ({"auth": "agent", "key_path": ""}, False, False),
        ({"auth": "password", "key_path": ""}, False, True),
        ({"auth": "agent", "key_path": "", "sudo": "password"}, False, True),
        ({"auth": "agent", "key_path": "/etc/old-key"}, True, False),  # a value: in sight
        ({"auth": "agent", "key_path": "", "password_source": "keyring"}, False, True),
    ],
)
def test_a_way_of_signing_in_s_field_opens_when_it_s_chosen(
    web, unconfirmed, changes, key_open, password_open
):
    client, _ = signed_in(web)
    # A problem sends the form back with its values, so each state can be seen.
    page = said(client.post("/manage/adding", server_form(**changes, name="")))
    assert _opened(page) == {"key_path": key_open, "password_source": password_open}


def test_a_field_with_something_to_fix_is_never_folded_away(web, unconfirmed):
    client, _ = signed_in(web)
    page = said(client.post("/manage/adding", server_form(auth="agent", key_path="relative")))
    assert 'href="#error-key_path"' in page and _opened(page)["key_path"]
    # Neither chosen nor used, it opens for its problem alone.
    page = said(client.post("/manage/adding", server_form(password_source="bogus")))
    assert 'href="#error-password_source"' in page and _opened(page)["password_source"]
    # Closed or open, every field is still sent: nothing depends on a script.
    assert "<script" not in page


def test_the_update_rate_form_lines_up(web):
    """Save level with the choice (no form button's top margin), the hint on its own line, and
    space above so it doesn't touch the list (John, 2026-12-13)."""
    css = said(web[0].get("/style.css"))
    assert "main .update-every button { margin-top: 0; }" in css
    rule = css.split(".update-every .note {")[1].split("}")[0]
    assert "flex-basis: 100%" in rule and "max-width: none" in rule
    assert "margin: 1.25rem 0;" in css.split(".update-every {")[1].split("}")[0]


# U.9-3, first setup (plans/ui-polish-plan-2026-12-12.md; review: first setup's steps).


def _steps(text):
    return text.split('<ol class="steps" role="list">')[1].split("</ol>\n<h2>After that")[0]


def _step(text, title):
    return _steps(text).split(f"<h2>{title}")[1].split("\n  </li>")[0]


def _folded(part):
    return "".join(re.findall(r"<details>.*?</details>", part, re.S))


def test_each_first_setup_step_to_do_is_in_three_parts(web, inventory):
    from checker.inventory import Host

    client, _ = signed_in(web)
    parts = ["What you need", "What to do", "What happens next"]
    inventory()  # no servers yet
    text = setup_page(client)
    assert re.findall(r"<dt>([^<]+)</dt>", _step(text, "Add your first server")) == parts
    for title in ("Back up the evidence key", "Choose what's collected", "Make this machine's key"):
        assert re.findall(r"<dt>([^<]+)</dt>", _step(text, title)) == parts, title
    # The button sits in What to do.
    backup = _step(text, "Back up the evidence key")
    assert "I've backed it up" in backup.split("<dt>What to do</dt>")[1].split("<dt>")[0]
    inventory(Host(name="web01", address="192.0.2.1", user="scan", auth="agent"), confirmed=False)
    text = setup_page(client)
    assert re.findall(r"<dt>([^<]+)</dt>", _step(text, "Set it up, and confirm")) == parts
    assert "<dt>" not in _step(text, "Make this machine's key"), "done: no steps left"
    assert "What to set up on web01</a>: not confirmed yet" in _step(text, "Set it up, and confirm")
    # Confirming asks for the password too, and is what a check needs first, not all it needs.
    ready = _step(text, "Set it up, and confirm")
    assert "To confirm it, someone who can run one command on the server itself" in ready
    assert "and your password.</dd>" in ready and "a check can start" in ready
    ready = _step(text, "Set it up, and confirm")
    assert 'href="/help#scanner-account"' in ready and 'href="/help#host-key"' in ready


def test_first_setup_folds_the_reading_and_never_a_warning(web):
    client, _ = signed_in(web)
    text = setup_page(client)
    backup = _step(text, "Back up the evidence key")
    # Deeper reading in a disclosure: where the file is, what a lost machine means.
    assert "evidence-identity.txt" in _folded(backup)
    assert "doesn't back up the evidence itself" in _folded(backup)
    choices = _step(text, "Choose what's collected")
    assert "checker config check-key" in _folded(choices)
    assert 'name="confirm_password"' not in _folded(choices), "the form is never folded"
    # "What's hidden before sending" says the note above it describes the choice.
    leaves = choices.index("What's hidden before sending")
    assert choices.index('<p class="note">') < leaves and "<details>" not in choices[:leaves]
    key = _step(text, "Make this machine's key")
    assert "skip this step" in _folded(key)
    # What could cost someone a server stays in sight.
    assert 'class="warning"' in key and 'class="warning"' not in _folded(key)
    assert "Make this machine's key</button>" not in _folded(key)


def test_a_done_first_setup_step_keeps_one_line(web, inventory):
    client, _ = signed_in(web)
    client.post("/first-setup/key-saved", {"a": "b"})
    backup = _step(setup_page(client), "Back up the evidence key")
    assert "(done)" in backup and "<dt>" not in backup and "I've backed it up" not in backup
    assert 'href="/manage/evidence-key">Show the key again</a>' in backup
    # The fixture's server is confirmed: the set-up step is done too, its links kept.
    ready = _step(setup_page(client), "Set it up, and confirm")
    assert "<dt>" not in ready and 'href="/manage/server/prepare?host=web01">web01</a>' in ready
    assert "identity is confirmed" in ready and "set up and confirmed" not in ready


def test_first_setup_asks_for_a_code_where_its_forms_do(web):
    client, _ = signed_in(web)
    turn_on_two_factor(client)
    text = setup_page(client)
    for title in ("Back up the evidence key", "Choose what's collected", "Make this machine's key"):
        need = _step(text, title).split("<dt>What you need</dt><dd>")[1].split("</dd>")[0]
        assert "your password and a code" in need.lower(), title


def test_the_key_step_says_what_the_key_is_for_before_its_warning(web, inventory):
    inventory()  # no servers: the key step is still to do
    client, _ = signed_in(web)
    key = _step(said(client.get("/first-setup")), "Make this machine's key")
    assert key.index("needs a key to log in") < key.index('class="warning"')
    assert "Add a server offers it as the key file" in key


def test_the_threat_reference_links_are_targets_of_their_own(web):
    """WCAG 2.2's 24 px target size, which the U.10 axe scan found them under (2026-12-13)."""
    css = said(web[0].get("/style.css"))
    rule = css.split(".threat-refs a {")[1].split("}")[0]
    assert "display: inline-block" in rule and "padding-block: 0.25rem" in rule
    template = (Path(__file__).parent.parent / "checker/web/templates/threats.html.j2").read_text()
    assert '<ul class="threat-refs">' in template


def test_a_name_with_nowhere_to_break_keeps_to_the_page(web):
    """A server or group name can be 63 characters with no break: at 320 px it pushed ten pages
    wider than the window, which the U.10-2 keyboard and reflow check found (2026-12-13). Text in
    the page breaks a word that can't fit; buttons, filters and back links, whose width follows
    their words, break anywhere and keep to the page."""
    css = said(web[0].get("/style.css"))

    def rule(selector):
        return css.split("\n" + selector + " {")[1].split("}")[0]

    assert "overflow-wrap: break-word" in rule("main")
    assert "anywhere" not in rule("main")  # tiles would shrink until "Settings" split
    for selector in ("main button, .button", ".filters a", ".back a"):
        assert "max-width: 100%" in rule(selector) and "overflow-wrap: anywhere" in rule(selector)
    # A hidden label in the scrolling table stays inside what scrolls.
    assert "position: relative" in rule(".record-wrap")


def test_one_long_value_leaves_a_table_s_other_columns_alone(web):
    """A column is never narrower than its longest word: a long path or server name in one row
    crushed Activity's dates to five lines and pushed its last column out of sight (John,
    2026-12-23). Columns are capped, except the one holding a list or a sentence, and a date
    keeps to one line where there's room."""
    css = said(web[0].get("/style.css"))
    wide, narrow = css.split("\n.record tbody th, .record tbody td { max-width: ")[1].split(
        "@media (max-width: 52rem) {", 1
    )
    assert wide.startswith("14rem;")
    assert "\n.record tbody .moment { white-space: nowrap; max-width: none; }" in wide
    roomy = wide.split("@media (min-width: 52.01rem) { .record tbody .roomy {")[1].split("}")[0]
    assert "max-width: none; min-width: 11rem; overflow-wrap: anywhere;" in roomy
    narrow = narrow.split("\n}")[0]
    assert ".record tbody th, .record tbody td { max-width: 11rem; }" in narrow
    assert ".record tbody .moment { white-space: normal; min-width: 7.75rem; }" in narrow
    templates = Path(__file__).parent.parent / "checker/web/templates"
    assert '<tr><td class="moment">' in (templates / "activity.html.j2").read_text()
    assert '<th scope="row" class="moment">' in (templates / "checks.html.j2").read_text()
    # The column with a list or a sentence keeps its room: one to a table, or they'd both insist.
    for name in ("activity", "checks", "manage_threats"):
        assert (templates / f"{name}.html.j2").read_text().count('<td class="roomy">') == 1, name


SAID_FROM_SERVER = '<span class="visually-hidden said-only">From the server: </span>'


def test_text_from_a_server_is_said_to_be_so(web, monkeypatch):
    """On screen a shaded box marks what came from the server, which an intruder could have
    written; a screen reader hears "From the server:" first, once (John, 2026-12-13)."""
    import re

    client, _ = signed_in(web)
    events = [log_event(line="wget x"), log_event(line="sh -c id")]
    page = _evidence_page(monkeypatch, client, lambda same: same, events)
    # A lookahead, so a box close after another isn't swallowed by the one before.
    boxes = re.findall(r'class="[^"]*\bfrom-server\b[^"]*"[^>]*>(?=(.{0,300}))', page, re.S)
    sample = [box for box in boxes if box.startswith("this</span>")]  # the note about the boxes
    assert len(sample) == 1
    labelled = [box for box in boxes if not box.startswith("this</span>")]
    assert len(labelled) >= 4, "summaries, where each excerpt was found and its lines"
    for box in labelled:
        assert box.startswith(SAID_FROM_SERVER), box
        text = box[len(SAID_FROM_SERVER) :].split("</", 1)[0]
        assert "From the server" not in text and "said-only" not in text, "said once"
    assert SAID_FROM_SERVER + "sh -c id" in page
    # A source that's this tool's own (not a server's file or log) has no box and no words.
    assert page.count("From the server") == len(labelled)


# Boxes that are shaded, since an intruder could have steered what's in them, but whose words
# didn't come from a server, so "From the server:" would be untrue (the agent review, 2026-12-13).
NOT_FROM_A_SERVER = {
    "host.html.j2": ["this</span> comes from the server"],  # the note that explains the boxes
    "decide.html.j2": ["{{ rule.rule.reason }}", "{{ value | string }}"],  # the AI advisor's
    "check.html.j2": ["\n{% for line in lines %}"],  # mostly the run's own progress lines
}


def test_every_box_of_server_text_in_the_templates_says_so():
    """A new shaded box can't be added without the words, or a reason in NOT_FROM_A_SERVER."""
    import re

    templates = Path(__file__).parent.parent / "checker/web/templates"
    exempt_seen = []
    for template in templates.glob("*.j2"):
        text = template.read_text()
        boxes = re.finditer(
            r'class="(?:[^"{]*\bfrom-server\b[^"]*|\{\{ .from-server.[^}]*\}\})"[^>]*>', text
        )
        for match in boxes:
            after = text[match.end() : match.end() + 120]
            exempt = [
                start
                for start in NOT_FROM_A_SERVER.get(template.name, [])
                if after.startswith(start)
            ]
            if exempt:
                exempt_seen += exempt
                continue
            assert re.match(r"(\{% if [^%]+%\})?\{\{ (parts\.)?said_from_server\(\) \}\}", after), (
                template.name,
                after,
            )
            assert after.count("said_from_server") == 1, (template.name, after)
    assert sorted(exempt_seen) == sorted(sum(NOT_FROM_A_SERVER.values(), [])), "each still there"


def test_the_words_aren_t_copied_with_the_text(web):
    css = said(web[0].get("/style.css"))
    rule = css.split(".said-only {")[1].split("}")[0]
    assert "user-select: none" in rule
    assert "position: relative" in css.split("\n.from-server {")[-1].split("}")[0]


def test_each_view_of_a_server_has_a_title_of_its_own(web, monkeypatch):
    """A tab, the history and a screen reader's page announcement tell the two views apart: the
    review's acceptance check, which the U.10-2 keyboard check found missed (2026-12-13)."""
    client, _ = signed_in(web)
    events = [log_event(line="wget x"), log_event(line="sh -c id")]
    in_order = _evidence_page(monkeypatch, client, lambda same: same, events, path="/hosts/x")
    findings = _evidence_page(
        monkeypatch, client, lambda same: same, events, path="/hosts/x/findings"
    )
    assert "<title>x: what happened, in order: " in in_order
    assert "<title>x: findings and evidence: " in findings


def test_a_check_s_title_says_what_it_checked(web, inventory):
    from django.utils import timezone

    from checker.web.models import CheckRun

    client, _ = signed_in(web)
    run = CheckRun.objects.create(
        kind="check", hosts='["web01"]', who="jo", address="", started_at=timezone.now()
    )
    again = CheckRun.objects.create(
        kind="check",
        hosts='["web01"]',
        who="jo",
        address="",
        started_at=run.started_at + timedelta(hours=1),
    )
    many = CheckRun.objects.create(
        kind="check",
        hosts=json.dumps([f"web{n:02}" for n in range(20)]),
        who="jo",
        address="",
        started_at=timezone.now(),
    )

    def title(of):
        return said(client.get(f"/checks/{of.id}")).split("<title>")[1].split("</title>")[0]

    assert title(run).startswith("Didn't finish: Check of web01, ") and " UTC: " in title(run)
    assert title(run) != title(again), "the same server checked again is another page"
    soon = CheckRun.objects.create(
        kind="analysis",
        hosts='["web01"]',
        who="jo",
        address="",
        started_at=run.started_at.replace(second=(run.started_at.second + 1) % 60),
    )
    assert title(soon).split(", ", 1)[1] != title(run).split(", ", 1)[1], "to the second"
    CheckRun.objects.filter(pk=soon.pk).update(
        ended="finished with problems", finished_at=timezone.now()
    )
    assert title(soon).startswith("Finished with problems: "), "not only that it finished"
    # Said at each reload of a running check: twenty names would be read out every time.
    assert title(many).startswith("Didn't finish: Check of 20 servers, ") and "web03" not in title(
        many
    )


def test_removing_a_server_takes_the_password_of_the_entry_it_removed(web, inventory, monkeypatch):
    """Moved by someone else just before the removal takes the list's lock: the password that goes
    is the one the entry removed used, not one from a look at the list before it."""
    from checker import credentials, settings

    client, home = signed_in(web)
    client.post("/first-setup/make-key", {"confirm_password": PASSWORD})
    client.post("/manage/adding", existing_account(client, server_password="old"))
    real = settings._remove_host
    moved = {}

    def moved_first(base, name):
        form = page_form(client, "new01", address="192.0.2.51")
        assert client.post("/manage/server/change", form).status_code == 302
        moved["host"] = hosts_now()["new01"]
        credentials.save_password(moved["host"], "new", home[0])
        return real(base, name)

    monkeypatch.setattr(settings, "_remove_host", moved_first)
    settings.remove_host(home[0], "new01")
    assert credentials.saved_password(moved["host"], home[0]) is None
    assert not credentials._read_saved(home[0] / credentials.SAVED_FILE)


# --- Connect, step 1: where it may sign in from (plans/server-setup-guide-plan-2026-12-19.md) ---


def routing_says(monkeypatch, local):
    from checker.web import where_from

    monkeypatch.setattr(
        where_from, "_local_toward", lambda target, port: where_from._literal(local)
    )


def test_connect_first_asks_where_from_with_this_machine_s_address_filled_in(keyed, monkeypatch):
    from checker.packs import pull
    from checker.web import where_from

    def must_not(*args, **kwargs):
        raise AssertionError("asked an outside site on a page view")

    monkeypatch.setattr(pull, "fetch", must_not)
    monkeypatch.setattr(where_from, "fetch", must_not)  # the name it was imported under
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    text = where_page(client)
    assert "step 1 of 2" in text and "Where may it sign in from?" in text
    assert "useradd" not in text and 'action="/manage/server/trust-key"' not in text
    assert 'name="where" value="only" checked' in text
    assert '<input id="f-from" name="from" value="198.51.100.7"' in text
    assert "Filled in for you: the address this machine uses to reach 192.0.2.1." in text
    assert "From any address (not recommended)" in text and "What else can I type?" in text
    assert "Find it for me" not in text and "address can change" not in text


def test_connect_s_step_1_takes_a_range_and_its_change_link_comes_back(keyed, monkeypatch):
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    text = html.unescape(connect_page(client, where="only", **{"from": "198.51.100.7/24"}))
    assert 'from="198.51.100.0/24"' in text and "The key works only from 198.51.100.0/24." in text
    change = re.search(r'href="(/manage/server\?[^"]+)">Change', text).group(1)
    back = said(client.get(html.unescape(change)))
    assert "step 1 of 2" in back and 'value="198.51.100.7/24"' in back


def test_connect_s_step_1_needs_an_address_unless_any_is_chosen(keyed, monkeypatch):
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    text = where_page(client, where="only", **{"from": ""})
    assert "Type the address it connects from, or choose From any address." in text
    assert 'aria-invalid="true"' in text and "useradd" not in text
    wide = where_page(client, where="only", **{"from": "198.51.0.0/15"})
    assert "/16 is the widest" in wide
    anywhere = html.unescape(connect_page(client, where="any", **{"from": "junk"}))
    assert "useradd" in anywhere and "from=" not in anywhere.split("<pre", 1)[1].split("</pre>")[0]


def test_behind_a_router_it_offers_to_find_the_address(keyed, monkeypatch, unconfirmed):
    from checker.inventory import Host
    from checker.web import where_from

    routing_says(monkeypatch, "192.168.8.20")
    client, home = keyed
    unconfirmed(Host(name="web01", address="8.8.8.8", user="scanner", auth="key",
                     key_path=str(key_file_of(home))))  # fmt: skip
    text = where_page(client)
    assert "192.168.8.20" not in text, "not the address a router hides"
    assert "behind a router" in text and '<input id="f-from" name="from" value=""' in text
    assert 'action="/manage/server/find-address"' in text and "Find it for me" in text
    assert "Asks api.ipify.org, once" in text
    assert "A home or office address can change." in text
    asked = []
    monkeypatch.setattr(where_from, "fetch", lambda url, limit: asked.append(url) or b"9.9.9.9\n")
    found = client.post("/manage/server/find-address", {"host": "web01"})
    assert asked == ["https://api.ipify.org"] and found.status_code == 302
    text = said(client.get(found["Location"]))
    assert 'value="9.9.9.9"' in text and "Filled in by api.ipify.org" in text
    assert "step 1 of 2" in text  # still to be chosen: it isn't taken for them


def test_find_it_for_me_says_so_when_the_site_can_t_be_asked(keyed, monkeypatch):
    from checker.packs.pull import PullError
    from checker.web import where_from

    def down(url, limit):
        raise PullError("no network")

    monkeypatch.setattr(where_from, "fetch", down)
    client, _ = keyed
    failed = client.post("/manage/server/find-address", {"host": "web01"})
    assert failed.status_code == 400
    page = html.unescape(failed.content.decode())
    assert "api.ipify.org couldn't be asked just now" in page
    # Focus goes to the box, and its words are said with it.
    box = page.split('<input id="f-from"')[1].split(">")[0]
    assert page.count(" autofocus") == 1 and " autofocus" in box and "error-find" in box
    monkeypatch.setattr(where_from, "fetch", lambda url, limit: b"10.0.0.1")
    assert client.post("/manage/server/find-address", {"host": "web01"}).status_code == 400


def test_a_refused_address_opens_at_its_box_not_at_the_heading(keyed, monkeypatch):
    """Its form's address names the heading, and a browser that finds the place named skips
    autofocus: the box's words weren't said."""
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    asked = {"host": "web01", "where": "only", "from": "not-an-address"}
    page = said(client.get("/manage/server", asked))
    box = page.split('<input id="f-from"')[1].split(">")[0]
    assert page.count(" autofocus") == 1 and " autofocus" in box and "error-from" in box
    assert 'server#connect-title"' in page and 'id="connect-title"' not in page
    page = said(client.get("/manage/server", {"host": "web01"}))
    assert 'id="connect-title"' in page and " autofocus" not in page, "nothing refused yet"


def test_a_refused_settings_save_asks_where_from_rather_than_taking_any(keyed, monkeypatch):
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    refused = client.post("/manage/server/change", page_form(client, port="99999"))
    text = said(refused)
    assert refused.status_code == 400 and "step 1 of 2" in text
    assert "useradd" not in text and "from any address." not in text


def test_find_it_for_me_failing_says_so_on_step_1(keyed, monkeypatch, unconfirmed):
    from checker.inventory import Host
    from checker.packs.pull import PullError
    from checker.web import where_from

    routing_says(monkeypatch, "192.168.8.20")
    client, home = keyed
    unconfirmed(Host(name="web01", address="8.8.8.8", user="scanner", auth="key",
                     key_path=str(key_file_of(home))))  # fmt: skip

    def down(url, limit):
        raise PullError("no network")

    monkeypatch.setattr(where_from, "fetch", down)
    text = html.unescape(said(client.post("/manage/server/find-address", {"host": "web01"})))
    assert "step 1 of 2" in text and 'id="error-find"' in text
    assert 'aria-describedby="error-find about-find"' in text


def test_a_found_address_that_won_t_do_points_at_no_missing_note(keyed, monkeypatch):
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    text = where_page(client, found="1", step="1", **{"from": "junk"})
    for target in re.search(r'id="f-from"[^>]*aria-describedby="([^"]+)"', text).group(1).split():
        assert f'id="{target}"' in text


def test_an_ipv6_network_filled_in_says_what_it_lets_in(keyed, monkeypatch, unconfirmed):
    from checker.inventory import Host

    routing_says(monkeypatch, "2001:4860:1:2::77")
    client, home = keyed
    unconfirmed(Host(name="web01", address="2001:4860:9::1", user="scanner", auth="key",
                     key_path=str(key_file_of(home))))  # fmt: skip
    text = html.unescape(where_page(client))
    assert 'value="2001:4860:1:2::/64"' in text
    assert "Any machine on that network can use the key" in text
    assert "Only from this address or network (recommended)" in text


@pytest.mark.parametrize(
    "typed",
    ["::ffff:198.51.100.7/64", "::ffff:198.51.100.7", "198.51.100.7/255.255.255.0",
     "198.51.100.7/0.0.0.255", "198.51.100.7/ 24", "198.51.100.7/024x"],
)  # fmt: skip
def test_only_the_written_forms_the_page_lists_are_taken(keyed, typed):
    client, _ = keyed
    text = connect_page(client, where="only", **{"from": typed})
    assert "That isn&#x27;t an address or a range" in text or "That isn't an address" in text
    assert "useradd" not in text


def test_a_box_cleared_on_purpose_stays_empty(keyed, monkeypatch):
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    text = where_page(client, where="only", **{"from": ""})
    assert '<input id="f-from" name="from" value=""' in text
    assert "Filled in for you" not in text and "Type the address it connects from" in text


def test_find_it_for_me_isn_t_used_for_a_server_reached_over_ipv6(keyed, monkeypatch, unconfirmed):
    from checker.inventory import Host
    from checker.web import where_from

    def must_not(url, limit):
        raise AssertionError("asked for an IPv4 address for an IPv6 server")

    monkeypatch.setattr(where_from, "fetch", must_not)
    client, home = keyed
    unconfirmed(Host(name="web01", address="2001:4860:9::1", user="scanner", auth="key",
                     key_path=str(key_file_of(home))))  # fmt: skip
    refused = client.post("/manage/server/find-address", {"host": "web01"})
    assert refused.status_code == 400
    assert "only finds IPv4 addresses" in html.unescape(refused.content.decode())


def test_the_steps_don_t_promise_more_than_they_do(keyed, monkeypatch):
    routing_says(monkeypatch, "198.51.100.7")
    client, _ = keyed
    first = where_page(client)
    assert "no use to anyone, anywhere else" not in first
    assert "outside the addresses you choose" in first
    second = connect_page(client)
    assert "can run anything there as root" in second and "that one program" not in second
    assert "and nothing was changed" not in second
    help_page = html.unescape(said(client.get("/help")))
    assert (
        "no use anywhere else" not in help_page and "outside the addresses you choose" in help_page
    )
    assert "stop without changing anything if something" not in help_page
    assert "the few that stop later say what to take away" in help_page


def test_find_it_for_me_isn_t_used_for_a_name_that_can_t_be_looked_up(
    keyed, monkeypatch, unconfirmed
):
    from checker.inventory import Host
    from checker.web import where_from

    def must_not(url, limit):
        raise AssertionError("asked without knowing the server's address family")

    monkeypatch.setattr(where_from, "fetch", must_not)
    client, home = keyed
    unconfirmed(Host(name="web01", address="web-1.example.org", user="scanner", auth="key",
                     key_path=str(key_file_of(home))))  # fmt: skip
    refused = client.post("/manage/server/find-address", {"host": "web01"})
    assert refused.status_code == 400
    assert "couldn't be looked up just now" in html.unescape(refused.content.decode())


def test_find_it_for_me_for_a_server_gone_meanwhile_says_so(keyed, monkeypatch):
    from checker.web import views

    client, _ = keyed
    monkeypatch.setattr(views, "_listed", lambda request: "gone01")
    refused = client.post("/manage/server/find-address", {"host": "gone01"})
    assert refused.status_code == 400
    assert "isn't in the list of servers any more" in html.unescape(refused.content.decode())


def test_find_it_for_me_works_for_an_ipv4_server_written_as_ipv6(keyed, monkeypatch, unconfirmed):
    from checker.inventory import Host
    from checker.web import where_from

    monkeypatch.setattr(where_from, "fetch", lambda url, limit: b"9.9.9.9")
    client, home = keyed
    unconfirmed(Host(name="web01", address="::ffff:8.8.8.8", user="scanner", auth="key",
                     key_path=str(key_file_of(home))))  # fmt: skip
    assert client.post("/manage/server/find-address", {"host": "web01"}).status_code == 302


def test_its_account_is_a_setting_kept_unless_changed(web, unconfirmed):
    from checker.inventory import Host

    unconfirmed(Host(name="web01", address="192.0.2.1", user="checks", sudo="password",
                     account="existing"))  # fmt: skip
    client, _ = signed_in(web)
    page = said(client.get("/manage/server?host=web01"))
    assert '<option value="existing" selected>Already on the server</option>' in page
    form = page_form(client)
    form.pop("account")  # a form that doesn't show it
    assert client.post("/manage/server/change", form).status_code == 302
    assert hosts_now()["web01"].account == "existing"
    assert client.post("/manage/server/change", page_form(client, account="new")).status_code == 302
    assert hosts_now()["web01"].account == "new"


def kind_server(unconfirmed, home, **changes):
    from checker.inventory import Host

    fields = {"name": "web01", "address": "192.0.2.1", "user": "checks", "auth": "key",
              "key_path": str(key_file_of(home)), **changes}  # fmt: skip
    unconfirmed(Host(**fields))


def test_an_existing_account_with_a_sudo_password_gets_its_key_added(keyed, unconfirmed):
    client, home = keyed
    kind_server(unconfirmed, home, sudo="password", account="existing")
    text = html.unescape(connect_page(client, **{"from": "198.51.100.7"}))
    assert "sudo -n -l -U checks -- python3 -I -B -c pass" in text
    assert 'line=\'restrict,from="198.51.100.7" ssh-ed25519 ' in text, "no command: sudo asks"
    assert "useradd" not in text and "sudoers" not in text
    assert "and the account's password can do anything checks can" in text, "none saved here"
    assert "nothing was changed" in text
    prepare = html.unescape(said(client.get("/manage/server/prepare?host=web01")))
    assert "beside any keys it has" in prepare and "userdel" not in prepare
    # The keys are changed as the account, never through a link it made, and read as bytes.
    assert 'runuser -u checks -- sh -eu -c "$edit" sh remove' in prepare
    # Found by the key itself, whatever its comment, so a line added by hand is replaced too.
    assert 'LC_ALL=C grep -a "$1" -e "[[:space:]]$blob[[:space:]]"' in prepare
    assert "svc-maint" not in prepare.split("blob=")[1].split("\n")[0]
    # Nothing is written where sshd won't read it.
    assert "setting authorizedkeysfile" in text and "doesn't read .ssh/authorized_keys" in text
    # sudo has to ask for the password, or a check would wait for a prompt that never comes.
    # With a sudo password, sudo isn't tried as the account: its logged refusal would be the
    # first check's "sudo failed" finding.
    assert "sudo -k -n" not in text


def test_an_existing_account_with_no_sudo_password_gets_a_fixed_command(keyed, unconfirmed):
    client, home = keyed
    kind_server(unconfirmed, home, sudo="nopasswd", account="existing")
    text = html.unescape(connect_page(client))
    assert ',command="sudo -n -- python3 -I -B -" ssh-ed25519 ' in text
    assert "runuser -u checks -- sudo -k -n -- python3 -I -B -)" in text
    assert "can't run python3 through sudo without a password" in text
    assert "and the password saved here" not in text


def test_root_gets_its_key_added_only_where_root_may_sign_in(keyed, unconfirmed):
    client, home = keyed
    kind_server(unconfirmed, home, user="root", sudo="root", account="existing")
    text = html.unescape(connect_page(client))
    assert 'line=\'restrict,command="python3 -I -B -" ssh-ed25519 ' in text
    assert "PermitRootLogin no" in text and "leave out the word sudo" in text
    prepare = html.unescape(said(client.get("/manage/server/prepare?host=web01")))
    assert "leave out the word sudo" in prepare and "this tool needs it" not in prepare
    assert 'run "Taking this away again" below' not in prepare
    assert "useradd" not in text and "sudo -n -l" not in text


def test_a_new_account_with_a_sudo_password_chooses_it_on_the_server(keyed, unconfirmed):
    client, home = keyed
    kind_server(unconfirmed, home, user="scanner", sudo="password", password_source="saved")
    text = html.unescape(connect_page(client, **{"from": "198.51.100.7"}))
    assert "echo 'scanner ALL=(root) /usr/bin/python3 -I -B -c *'" in text, "no NOPASSWD"
    assert 'line=\'restrict,from="198.51.100.7" ssh-ed25519' not in text
    assert """echo 'restrict,from="198.51.100.7" ssh-ed25519""" in text, "no command: sudo asks"
    # Chosen twice before anything is made, and never on a command line.
    assert text.index("read -r -s") < text.index("useradd --create-home")
    assert "printf '%s:%s\\n' scanner \"$pw\" | chpasswd" in text
    assert "passwd -l" not in text and "sudo -n" not in text
    assert "ask for a password for scanner, twice" in text
    assert 'name="server_password"' in text and 'name="server_password2"' in text
    assert "Its password</h2>" not in text, "one box for it, in the paste-back step"
    prepare = html.unescape(said(client.get("/manage/server/prepare?host=web01")))
    assert "userdel --remove scanner" in prepare and "ask for the new account's password" in prepare
    # It makes things before it can stop, so it says what to take away, as step 2 does.
    assert (
        'run "Taking this away again" below' in prepare
        and "never adds the key twice" not in prepare
    )
    assert "This expects Python at /usr/bin/python3" in prepare


def test_the_password_saved_here_is_named_only_when_one_is(keyed, unconfirmed):
    client, home = keyed
    kind_server(unconfirmed, home, sudo="password", account="existing", password_source="saved")
    text = html.unescape(connect_page(client))
    assert "and the password saved here can do anything checks can" in text


@pytest.mark.parametrize(
    ("printed", "stops"),
    [
        ("authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2", None),
        ("AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2", None),  # newer OpenSSH
        ("authorizedkeysfile %h/.ssh/authorized_keys", None),
        ("authorizedkeysfile /etc/ssh/keys/%u", "reads keys from /etc/ssh/keys/%u"),
        ("authorizedkeysfile .ssh/authorized_keys /etc/ssh/keys/%u", "reads keys from /etc"),
        ("authorizedkeysfile .ssh/authorized_keys2", "doesn't read .ssh/authorized_keys"),
        ("authorizedkeysfile none", "doesn't read .ssh/authorized_keys"),
        ("", "settings couldn't be read"),
    ],
)  # fmt: skip
def test_the_commands_read_sshd_s_key_files_however_it_prints_them(tmp_path, printed, stops):
    """The commands' sshd part, run here with a stand-in sshd that prints `printed`."""
    import subprocess

    from checker.web import first_setup

    sshd = tmp_path / "sshd"
    sshd.write_text(f"#!/bin/sh\nprintf '%s\\n' '{printed}'\n")
    sshd.chmod(0o755)
    script = (
        'stop() { echo "STOPPED: $1"; exit 1; }\nnothing="so nothing was changed."\n'
        + first_setup.sshd_settings("checks")
        + first_setup.SSHD_READS
    )
    bash = shutil.which("bash")
    path = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    done = subprocess.run([bash, "-eu", "-c", script], capture_output=True, text=True,
                          env=path, timeout=10, check=False)  # fmt: skip
    if stops:
        assert done.returncode == 1 and stops in done.stdout, done.stdout + done.stderr
    else:
        assert done.returncode == 0, done.stdout + done.stderr


def chose_its_password(unconfirmed, home, **changes):
    kind_server(unconfirmed, home, user="scanner", sudo="password", password_source="saved",
                **changes)  # fmt: skip


def test_the_password_chosen_on_the_server_is_kept_with_its_key(keyed, unconfirmed, offered):
    from checker import credentials

    client, home = keyed
    chose_its_password(unconfirmed, home)
    pasted = printed(offered["key"])
    missing = client.post("/manage/server/trust-key", trust_form(pasted, keep="saved"))
    assert missing.status_code == 400 and "Type the password chosen on the server" in said(missing)
    assert trusted_now() == [], "refused before the key is trusted"
    assert 'id="f-key_server_password"' in said(missing) and pasted in said(missing)
    form = trust_form(pasted, keep="saved", server_password="Horse-battery-77")
    typo = client.post("/manage/server/trust-key", form | {"server_password2": "Horse-battery-78"})
    assert typo.status_code == 400 and "weren't the same" in said(typo) and trusted_now() == []
    assert "Horse" not in typo.content.decode()
    done = client.post("/manage/server/trust-key", form | {"server_password2": "Horse-battery-77"})
    assert done.status_code == 302 and trusted_now() == [offered["key"].get_fingerprint("sha256")]
    assert credentials.saved_password(hosts_now()["web01"], home[0]) == "Horse-battery-77"
    record = records_of("trusted a server's host key")[-1]
    assert "Horse" not in record.detail and "its password saved" in record.detail


def test_choosing_to_be_asked_keeps_no_password(keyed, unconfirmed, offered):
    from checker import credentials

    client, home = keyed
    chose_its_password(unconfirmed, home)
    form = trust_form(printed(offered["key"]), keep="ask", server_password="Horse-battery-77")
    assert client.post("/manage/server/trust-key", form).status_code == 302
    host = hosts_now()["web01"]
    assert host.password_source == "prompt" and trusted_now()
    assert credentials.saved_password(host, home[0]) is None


def test_a_password_isn_t_carried_onto_a_page(keyed, unconfirmed, offered):
    client, home = keyed
    chose_its_password(unconfirmed, home)
    form = trust_form(printed(offered["key"]), keep="saved", server_password="Horse-battery-77")
    form.pop("confirm_password")
    form |= {"from": "198.51.100.7", "where": "only"}
    page = confirm_page(client.post("/manage/server/trust-key", form))
    assert "Horse-battery-77" not in page.raw
    # Back to step 2, where the commands ran, and not step 1.
    back = dict(carried(page))["next"]
    assert "where=only" in back and "from=198.51.100.7" in back
    assert "step 2 of 2" in said(client.get(back.split("#")[0]))


def test_the_password_box_says_when_saved_passwords_can_t_be_read(keyed, unconfirmed, offered):
    client, home = keyed
    chose_its_password(unconfirmed, home)
    (home[0] / "server-passwords.json").write_text("{not json")
    assert "can&#x27;t be read" in connect_page(client) or "can't be read" in connect_page(client)
    form = trust_form(printed(offered["key"]), keep="saved", server_password="pw",
                      server_password2="pw")  # fmt: skip
    refused = client.post("/manage/server/trust-key", form)
    assert refused.status_code == 400 and trusted_now() == [], "refused before trusting"


def test_choosing_to_be_asked_forgets_a_password_saved_before(keyed, unconfirmed, offered):
    from checker import credentials

    client, home = keyed
    chose_its_password(unconfirmed, home)
    credentials.save_password(hosts_now()["web01"], "an old one", home[0])
    form = trust_form(printed(offered["key"]), keep="ask")
    assert client.post("/manage/server/trust-key", form).status_code == 302
    assert credentials.saved_password(hosts_now()["web01"], home[0]) is None


def test_no_answer_at_a_password_prompt_stops_before_anything_is_made(keyed, unconfirmed, tmp_path):
    """The commands run here, with stand-ins for what would change the server and an empty file
    for the terminal: as if Ctrl-D were pressed at each prompt."""
    import subprocess

    client, home = keyed
    kind_server(unconfirmed, home, user="scanner", sudo="password")
    text = html.unescape(connect_page(client))
    body = text.split("<<'END_OF_SETUP'\n", 1)[1].split("END_OF_SETUP", 1)[0]
    tty = tmp_path / "tty"
    tty.write_text("")
    stand_in = tmp_path / "bin"
    stand_in.mkdir()
    made = tmp_path / "made"
    for name in ("visudo", "useradd", "passwd", "su", "chpasswd", "install", "getent", "id"):
        script = f"#!/bin/sh\necho {name} >> {made}\n"
        if name == "useradd":
            homes = f"echo HOME={tmp_path}/homes"
            script = f'#!/bin/sh\n[ "$1" = -D ] && {{ {homes}; exit 0; }}\n{script[10:]}'
        if name in ("getent", "id"):
            script = "#!/bin/sh\nexit 2\n"  # no such account or group
        (stand_in / name).write_text(script)
        (stand_in / name).chmod(0o755)
    body = body.replace("/dev/tty", str(tty))
    bash = shutil.which("bash")
    path = {"PATH": f"{stand_in}:/usr/bin:/bin"}
    done = subprocess.run([bash, "-eu", "-c", body], capture_output=True, text=True, env=path,
                          timeout=10, check=False)  # fmt: skip
    assert done.returncode == 1, done.stdout + done.stderr
    assert "STOPPED: no password was typed" in done.stdout, done.stdout + done.stderr
    assert not made.exists() or "useradd" not in made.read_text()


def agent_server(unconfirmed, **changes):
    from checker.inventory import Host

    unconfirmed(Host(name="web01", address="192.0.2.1", user="compromise-checker", auth="agent",
                     **changes))  # fmt: skip


def agent_key_form(pasted):
    return {"host": "web01", "agent_key": pasted, "confirm_password": PASSWORD}


def test_an_agent_s_public_key_pasted_gets_its_commands(keyed, unconfirmed):
    """Step 5: the key a server signing in with an SSH agent uses is pasted, kept with the server,
    and installed by the commands, named by its fingerprint."""
    client, _ = keyed
    agent_server(unconfirmed)
    asked = html.unescape(connect_page(client))
    assert 'name="agent_key"' in asked and "useradd" not in asked
    assert "set up on the server some other way" not in asked
    key = asyncssh.generate_private_key("ssh-ed25519", comment="jo@laptop")
    line = key.export_public_key("openssh").decode()
    done = client.post("/manage/server/agent-key", agent_key_form(line))
    assert done.status_code == 302 and done["Location"].endswith("#connect-title")
    public = " ".join(line.split()[:2])
    assert hosts_now()["web01"].agent_key == public, "kept without its comment"
    text = html.unescape(connect_page(client))
    assert public in text and "useradd" in text and "jo@laptop" not in text
    assert key.get_fingerprint("sha256") in text and "Paste a different key" in text


@pytest.mark.parametrize(
    ("pasted", "words"),
    [
        ("private", "That's a private key"),
        ("two", "Paste one public key"),
        ("not a key at all", "That isn't a public key"),
        ("", "Paste one public key"),
    ],
)
def test_what_isn_t_one_public_key_is_refused_and_never_shown(keyed, unconfirmed, pasted, words):
    client, _ = keyed
    agent_server(unconfirmed)
    key = asyncssh.generate_private_key("ssh-ed25519")
    public = key.export_public_key("openssh").decode()
    text = {"private": key.export_private_key("openssh").decode(), "two": public + public}.get(
        pasted, pasted
    )
    refused = client.post("/manage/server/agent-key", agent_key_form(text))
    page = html.unescape(said(refused))
    box = page.split('<textarea id="f-agent_key"')[1].split(">")[0]
    assert page.count(" autofocus") == 1 and " autofocus" in box and "error-agent_key" in box
    assert refused.status_code == 400 and words in page
    assert hosts_now()["web01"].agent_key is None
    if pasted in ("private", "two"):
        assert public.split()[1] not in page and "PRIVATE KEY" not in page


def test_an_agent_key_is_set_only_for_a_server_signing_in_with_an_agent(keyed):
    client, _ = keyed
    public = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    refused = client.post("/manage/server/agent-key", agent_key_form(public))
    assert refused.status_code == 400 and "doesn't sign in with an SSH agent" in said(refused)
    assert hosts_now()["web01"].agent_key is None


def test_a_key_file_with_a_passphrase_gets_no_commands_and_says_why(keyed, unconfirmed, tmp_path):
    """Checks can't type a passphrase, so nothing could sign in with commands made for it."""
    client, home = keyed
    locked = tmp_path / "locked_ed25519"
    key = asyncssh.generate_private_key("ssh-ed25519")
    key.write_private_key(locked, "pkcs8-pem", passphrase="secret", cipher_name="aes256-cbc")
    kind_server(unconfirmed, home, key_path=str(locked))
    text = html.unescape(connect_page(client))
    assert "has a passphrase" in text and "useradd" not in text and "SSH agent" in text
    prepare = html.unescape(said(client.get("/manage/server/prepare?host=web01")))
    assert "has a passphrase" in prepare


def test_an_agent_key_must_be_one_public_key():
    from pydantic import ValidationError

    from checker.inventory import Host

    for junk in ("ssh-ed25519", "ssh-ed25519 AAAA\nssh-rsa AAAA", 'ssh-ed25519 AAAAC3Nz" x'):
        with pytest.raises(ValidationError):
            Host(name="a", address="x", user="u", agent_key=junk)


def run_key_edit(home, how, line, blob, others=""):
    """The commands' authorized_keys edit, run here on a folder of its own."""
    import subprocess

    from checker.web import first_setup

    script = first_setup._EDIT_KEYS + 'sh -eu -c "$edit" sh "$@"\n'
    shell = shutil.which("sh")
    return subprocess.run([shell, "-eu", "-c", script, "sh", how, str(home), line, blob, others],
                          capture_output=True, text=True, timeout=10, check=False)  # fmt: skip


@pytest.mark.parametrize("own", ["unlimited", "svc-maint", "compromise-checker"])
def test_an_agent_s_key_already_signing_in_is_never_limited(tmp_path, own):
    """Agent review of #456: an agent's key is most likely the person's own. A line for it these
    commands didn't add stops them, before anything changes, and removal leaves it."""
    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    public = " ".join(key.split()[:2])
    blob = public.split()[1]
    (tmp_path / ".ssh").mkdir()
    keys = tmp_path / ".ssh" / "authorized_keys"
    theirs = f"{public} me@laptop\n"
    # Marked with today's comment, or 0.3.10's and earlier.
    ours = f'restrict,command="sudo -n -- python3 -I -B -" {public} {own}\n'
    keys.write_text(theirs if own == "unlimited" else ours)
    done = run_key_edit(tmp_path, "add", ours.strip(), blob, "keep")
    if own == "unlimited":
        assert done.returncode == 1 and "already signs in here without these limits" in done.stdout
        assert keys.read_text() == theirs, "nothing changed"
        return
    assert done.returncode == 0, done.stdout + done.stderr
    assert keys.read_text() == ours, "the earlier line of its own replaced, not doubled"
    keys.write_text(theirs + ours)  # the person adds their own line afterwards
    gone = run_key_edit(tmp_path, "remove", "", blob, "keep")
    assert gone.returncode == 0 and keys.read_text() == theirs, "only its own line taken away"


def test_this_machine_s_key_still_replaces_an_earlier_line(tmp_path):
    key = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    public = " ".join(key.split()[:2])
    (tmp_path / ".ssh").mkdir()
    keys = tmp_path / ".ssh" / "authorized_keys"
    keys.write_text(f"{public} by-hand\n")
    ours = f'restrict,command="sudo -n -- python3 -I -B -" {public} compromise-checker'
    assert run_key_edit(tmp_path, "add", ours, public.split()[1]).returncode == 0
    assert keys.read_text() == ours + "\n"


@pytest.mark.parametrize(
    ("comment", "taken"),
    [
        ("Maintenance account 7316", "/etc/sudoers.d/checks"),
        ("Compromise Checker", "/etc/sudoers.d/compromise-checker-checks"),  # 0.3.10 and earlier
        ("Maintenance account", None),  # someone's own, that happens to be called this
        ("Someone Else", None),
    ],
)
def test_taking_an_account_away_knows_both_names_these_commands_have_used(
    tmp_path, keyed, comment, taken
):
    from checker.inventory import Host
    from checker.web import first_setup

    _, home = keyed
    host = Host(name="web01", address="192.0.2.1", user="checks", auth="key", sudo="nopasswd",
                key_path=str(key_file_of(home)))  # fmt: skip
    script = html.unescape(str(first_setup.commands_for(home[0], host, "")["removal"]))
    script = script.split("<<'END_OF_REMOVAL'\n")[1].split("END_OF_REMOVAL")[0]
    # Stand-ins for the commands that would change this machine.
    stubs = f"getent() {{ echo 'checks:x:9:9:{comment}:/home/checks:/bin/sh'; }}\n"
    stubs += 'rm() { echo "rm $*"; }\nuserdel() { echo "userdel $*"; }\n'
    done = subprocess.run(  # noqa: S603
        [shutil.which("bash"), "-eu", "-c", stubs + script], capture_output=True, text=True
    )
    if taken:
        said_so = f"rm -f {taken}\nuserdel --remove checks\nTaken away.\n"
        assert (done.returncode, done.stdout) == (0, said_so), done.stderr
    else:
        assert done.returncode == 1 and "nothing was changed" in done.stdout
        assert "userdel --remove" not in done.stdout and "rm -f" not in done.stdout


def test_the_setup_commands_leave_no_sign_of_this_tool_on_the_server(keyed):
    from checker.inventory import Host
    from checker.web import first_setup

    _, home = keyed
    for user, sudo, account in (
        ("svc-maint", "nopasswd", "new"),
        ("svc-maint", "password", "new"),
        ("root", "root", "new"),
        ("ops", "nopasswd", "existing"),
    ):
        host = Host(name="web01", address="192.0.2.1", user=user, auth="key", sudo=sudo,
                    account=account, key_path=str(key_file_of(home)))  # fmt: skip
        text = html.unescape(str(first_setup.commands_for(home[0], host, "")["commands"]))
        # All of it: these stay in the shell history of whoever pastes them, too.
        assert text and not re.search("compromise|checker", text, re.I), (user, sudo)


def test_the_guide_has_the_same_hand_setup_as_help(web):
    client, _ = web
    shown = said(client.get("/help")).split('<pre class="command">sudo bash -eu')[1]
    guide = (Path(__file__).parent.parent / "docs" / "scanner-account.md").read_text()
    assert f"sudo bash -eu{html.unescape(shown.split('</pre>')[0])}\n```" in guide


def test_a_pub_line_copied_into_the_settings_by_hand_loses_its_comment(keyed, unconfirmed):
    client, _ = keyed
    public = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    agent_server(unconfirmed, agent_key=public.strip())  # with its comment, as in the file
    assert hosts_now()["web01"].agent_key == " ".join(public.split()[:2])


def test_an_agent_key_asyncssh_can_t_read_asks_for_one_again(keyed, unconfirmed):
    client, _ = keyed
    agent_server(unconfirmed, agent_key="ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA")
    text = connect_page(client)
    assert 'name="agent_key"' in text and "useradd" not in text


def test_a_different_key_refused_on_step_2_says_why_there(keyed, unconfirmed):
    """Alternate-model review of #456: the refusal shows where the person lands, step 2."""
    client, _ = keyed
    first = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    agent_server(unconfirmed, agent_key=" ".join(first.split()[:2]))
    form = agent_key_form("not a key at all") | {"where": "any", "from": ""}
    refused = client.post("/manage/server/agent-key", form)
    page = html.unescape(said(refused))
    assert refused.status_code == 400 and "That isn't a public key" in page
    assert "step 2 of 2" in page and '<details class="agent-key" open>' in page
    other = asyncssh.generate_private_key("ssh-ed25519")
    form["agent_key"] = other.export_public_key("openssh").decode()
    done = client.post("/manage/server/agent-key", form)
    assert done.status_code == 302 and "where=any" in done["Location"]
    assert other.get_fingerprint("sha256") in said(client.get(done["Location"].split("#")[0]))


def test_an_agent_key_goes_when_the_server_stops_using_the_agent():
    from checker.inventory import Host
    from checker.web import manage

    public = asyncssh.generate_private_key("ssh-ed25519").export_public_key("openssh").decode()
    kept = Host(name="web01", address="192.0.2.1", user="u", auth="agent",
                agent_key=" ".join(public.split()[:2]))  # fmt: skip
    form = manage.form_of(kept)
    assert manage.host_from_form(form, kept).agent_key == kept.agent_key
    form["auth"], form["key_path"] = "key", "/k"
    assert manage.host_from_form(form, kept).agent_key is None
