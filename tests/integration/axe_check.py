"""The accessibility scan (plans/ui-polish-plan-2026-12-12.md, U.10): axe-core over every page of
a demo dataset that `demo.py save` made, in its main states, through the real pages in a real
browser.

Every page is visited signed in, in light and dark colours, with each folded `details` opened so
what's inside is scanned too; a few at a phone's width; the pages open before signing in, with an
invitation's and (on a new machine) the first account's link; setting up two-factor sign-in; the
"not found" page; the evidence key shown; and the forms sent back with something to fix. Each
page has to answer 200 where it was asked for, or the run stops: a clean run of the wrong page
means nothing. axe-core is fetched from the npm registry at the version
below and checked against its published digest before it's used, and it is added to each page
with the page's content security policy set aside in this test browser only: the pages
themselves run no script.

The pages are served from a throwaway copy of the dataset, with an account made for this run in
the copy, as screenshots.py does: the dataset itself is only read. The results the copy shows
aren't worked out again (that's for the pictures); a page saying settings changed since a result
is one more state to scan. What's printed names pages and rule ids, and the elements' selectors:
it stays on this machine. Needs the `shots` extra and a Chromium.

    python tests/integration/axe_check.py --dataset ~/demo-saves/RUN [--json results.json]
    python tests/integration/axe_check.py --fresh [--json results.json]

With --fresh, the pages are a new machine's instead, as `checker web` sets one up on its first
start: no servers, no checks, and first setup with nothing done. Run both: Django is set up once
for a process, so each is a run of its own.

Exits 1 when any page breaks a WCAG 2.2 A or AA rule; best-practice findings are listed, and
don't fail the run.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
import secrets
import shutil
import signal
import sys
import tarfile
import tempfile
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from wsgiref.simple_server import make_server

AXE_VERSION = "4.14.1"
AXE_URL = f"https://registry.npmjs.org/axe-core/-/axe-core-{AXE_VERSION}.tgz"
# The registry's dist.integrity for that version (`npm view axe-core@4.14.1 dist.integrity`).
AXE_INTEGRITY = (
    "sha512-FHfa+lmNjQZfJz1q8wKqIDwC6DExcHt/pkjNQb09a3NPjCKg2rhu5qb2S4r76ASyFNNtu"
    "FooJpZe37OgudVGtQ=="
)
WCAG = ("wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa")
TAGS = [*WCAG, "best-practice"]
PHONE = ("/", "/manage/add", "/first-setup")


def axe_source(cache: Path) -> str:
    """axe.min.js from the release's package, its digest checked every run (a cached copy too)."""
    tarball = cache / f"axe-core-{AXE_VERSION}.tgz"
    if not tarball.exists():
        cache.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(AXE_URL, timeout=60) as response:  # noqa: S310 (fixed https)
            data = response.read()
        # A file of this download's own, then one rename: two first runs at once (--fresh and
        # --dataset, say) each leave a whole package or none, never the other's half.
        handle, name = tempfile.mkstemp(prefix=tarball.name + ".", suffix=".part", dir=cache)
        with os.fdopen(handle, "wb") as partial:
            partial.write(data)
        os.replace(name, tarball)
    data = tarball.read_bytes()
    algorithm, expected = AXE_INTEGRITY.split("-", 1)
    if base64.b64encode(hashlib.new(algorithm, data).digest()).decode() != expected:
        tarball.unlink()
        sys.exit(f"axe_check: {AXE_URL} isn't the published release (its digest differs)")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        try:
            member = archive.extractfile("package/axe.min.js")
        except KeyError:
            member = None
        if member is None:
            sys.exit("axe_check: the package has no axe.min.js")
        return member.read().decode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("--dataset", type=Path, help="a folder `demo.py save` made")
    where.add_argument("--fresh", action="store_true", help="a new machine's pages instead")
    parser.add_argument("--json", type=Path, help="write every result here as well")
    parser.add_argument("--chromium", default=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
    parser.add_argument(
        "--cache", type=Path, default=Path.home() / ".cache" / "compromise-checker-axe"
    )
    args = parser.parse_args()
    if args.dataset is not None:
        # The dataset is only read: nothing this writes may land in it, or be it.
        dataset = args.dataset.resolve()
        for flag, where in (("--json", args.json), ("--cache", args.cache)):
            if where is not None:
                where = where.resolve()
                if where == dataset or dataset in where.parents:
                    sys.exit(f"axe_check: {flag} {where} is in the dataset, which is only read")
    source = axe_source(args.cache)
    return on_a_copy(args, "axe", lambda home, saved: scan(home, source, args, key_saved=saved))


def on_a_copy(args, prefix: str, work) -> int:
    """`work(home, key_saved)` on a home of this run's own: a new machine's (`args.fresh`), or a
    throwaway copy of `args.dataset`, which is only read. Either holds an evidence key, so it's
    deleted however the run ends, a stop by signal (a closed terminal, kill) too. Also
    keyboard_check.py's."""
    name = f"{prefix}_check"
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda n, frame: sys.exit(128 + n))
    if args.fresh:
        with tempfile.TemporaryDirectory(prefix=f"{prefix}-fresh-") as scratch:
            from checker.evidence import initialise

            home = Path(scratch) / "home"
            os.environ["CHECKER_HOME"] = str(home)
            initialise(home)
            return work(home, False)
    import demo

    dataset = args.dataset.resolve()
    # Any scan's: axe_check's and keyboard_check's copies are alike.
    left = sorted(dataset.parent.glob(".axe-data-*")) + sorted(
        dataset.parent.glob(".keyboard-data-*")
    )
    if left:
        sys.exit(
            f"{name}: an earlier run's copy, with the evidence key in it, is still there: "
            + ", ".join(map(str, left))
            + ". If no other scan is running on this dataset, delete it, then run again."
        )
    scratch = Path(tempfile.mkdtemp(prefix=f".{prefix}-data-", dir=dataset.parent))
    try:
        home = demo.working_copy(dataset, scratch)
        os.environ["CHECKER_HOME"] = str(home)
        return work(home, True)
    except demo.DemoError as exc:
        sys.exit(f"{name}: {exc}")
    finally:
        try:
            shutil.rmtree(scratch)
        except OSError as exc:
            print(
                f"{name}: the copy at {scratch} wasn't deleted ({exc}). Delete it: it holds"
                " the evidence key.",
                file=sys.stderr,
            )


def serve(home: Path):
    """The copy's pages on a port of their own on this machine: the server, and its address."""
    from django.conf import settings

    from checker.web.app import configure

    if not settings.configured:
        configure(home)
    # keyboard_check.py sets it up first, to add its servers: the same home's, or the pages
    # would be another's.
    # Accounts are made for the run: only in this copy's own file, never in a database it names.
    database = settings.DATABASES["default"]
    if (
        not database["ENGINE"].endswith("sqlite3")
        or Path(database["NAME"]).resolve() != (home / "web.db").resolve()
    ):
        sys.exit(f"the pages would be served from {database['NAME']}, not from {home}/web.db")

    from django.core.wsgi import get_wsgi_application
    from screenshots import Quiet

    server = make_server("127.0.0.1", 0, get_wsgi_application(), handler_class=Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def pages_of(home: Path) -> list[str]:
    """Every page that shows something, with the copy's own servers and checks in the addresses."""
    from urllib.parse import quote

    from checker.inventory import hosts_file, load_inventory
    from checker.web.models import CheckRun

    names = [host.name for host in load_inventory(hosts_file(home)).hosts]
    pages = [
        "/",
        "/threats",
        "/threats?show=open",
        "/activity",
        "/help",
        "/checks",
        "/checks/new",
        "/manage",
        "/manage?done=server-removed",  # what an action did (U.11)
        "/manage/add",
        "/manage/add?setup=new-account",
        "/manage/add?setup=existing-account",
        "/manage/add?setup=custom",
        "/manage/threats",
        "/manage/threats/rule",
        "/manage/settings",
        "/manage/schedule",
        "/manage/delete",
        "/manage/evidence-key",
        "/manage/updates",
        "/first-setup",
        "/manage/people",
        "/manage/people/person?name=colleague",  # scan() invites the account
        "/two-factor/manage",
    ]
    for name in names:
        part = quote(name, safe="")
        pages += [f"/hosts/{part}", f"/hosts/{part}/in-order", f"/hosts/{part}/findings"]
    if names:
        first = quote(names[0], safe="")
        pages += [
            f"/decide?host={first}",
            f"/manage/server?host={first}",
            f"/manage/server?host={first}&where=any",
            f"/manage/server/prepare?host={first}",
        ]
    pages += [f"/checks/{run.pk}" for run in CheckRun.objects.order_by("-started_at")[:1]]
    return pages


# Forms sent back with something to fix: the page, the form's action, and what's typed in it
# (signed in just now, nothing asks for the password again). The browser's own checks are set
# aside, so an empty field reaches the server and comes back.
REFUSED = (
    ("/manage/add?setup=custom", "/manage/adding", {"address": "not an address!"}),
    ("/manage/settings", "/manage/settings/save", {"retention_days": "lots"}),
    ("/two-factor/manage", "/sign-in/password", {"password": "short", "password2": "short"}),
)
# What a form refused for its fields has to show: the field itself marked, not only a problem.
MARKED = {"/manage/add?setup=custom": '#f-address[aria-invalid="true"]'}


def _now_code(device) -> str:
    """A code the device would show, still counting: as screenshots.sign_in does, on a thread of
    its own, since Django won't touch the database from Playwright's."""
    from django_otp.oath import totp
    from django_otp.plugins.otp_totp.models import TOTPDevice

    with ThreadPoolExecutor(1) as one:
        one.submit(TOTPDevice.objects.filter(pk=device.pk).update, last_t=-1).result()
    return f"{totp(device.bin_key):06d}"


def _pending_code(username: str) -> str:
    """The code a newcomer's app would show for the device they're setting up."""
    from django_otp.oath import totp
    from django_otp.plugins.otp_totp.models import TOTPDevice

    with ThreadPoolExecutor(1) as one:
        device = one.submit(
            TOTPDevice.objects.get, user__username=username, confirmed=False
        ).result()
    return f"{totp(device.bin_key):06d}"


def _accounts(home: Path, key_saved: bool) -> dict:
    """The accounts this run uses, made in its copy: the signed-in one, a view-only colleague
    invited and not yet joined (their invitation is a page), and a newcomer with a password and no
    two-factor sign-in yet (setting it up is a page)."""
    import json as _json

    from django.contrib.auth import get_user_model
    from django.utils import timezone
    from screenshots import make_account

    from checker.inventory import hosts_file, load_inventory
    from checker.web import accounts
    from checker.web.models import Access, CheckRun

    made: dict = {}
    made["password"], made["device"] = make_account(home, key_saved=key_saved)
    demo_user = get_user_model().objects.get(username="demo")
    made["join"] = "/join/" + accounts.invite(demo_user, "colleague", full=False)
    # One for each colour scheme, since setting it up turns it on.
    made["newcomer"] = secrets.token_urlsafe(24)
    for scheme in ("light", "dark"):
        newcomer = get_user_model().objects.create_user(
            f"newcomer-{scheme}", password=made["newcomer"]
        )
        Access.objects.create(user=newcomer, full=False)
    # A finished check, if there's none, so a check's page is scanned.
    if not CheckRun.objects.exists():
        names = [host.name for host in load_inventory(hosts_file(home)).hosts]
        now = timezone.now()
        CheckRun.objects.create(
            kind="check",
            hosts=_json.dumps(names),
            who="demo",
            address="",
            started_at=now,
            finished_at=now,
        )
    return made


def scan(home: Path, source: str, args, key_saved: bool = True) -> int:
    from playwright.sync_api import sync_playwright
    from screenshots import sign_in

    server, base = serve(home)
    from checker.web import accounts

    results: list[dict] = []
    try:
        # On a new machine, the first account's link, while there's no account: it works only then.
        if accounts.no_accounts():
            setup = "/s/" + accounts.setup_link(base).rsplit("/s/", 1)[1]
            with sync_playwright() as play:
                browser = play.chromium.launch(executable_path=args.chromium, args=["--no-sandbox"])
                for scheme in ("light", "dark"):
                    first = browser.new_context(color_scheme=scheme, bypass_csp=True)
                    page = first.new_page()
                    results.append(check(page, base, setup, scheme, source, "/s/…"))
                    first.close()
                browser.close()
        made = _accounts(home, key_saved)
        password, device = made["password"], made["device"]
        pages = pages_of(home)
        with sync_playwright() as play:
            browser = play.chromium.launch(executable_path=args.chromium, args=["--no-sandbox"])

            def context(scheme: str, width: int = 1280):
                return browser.new_context(
                    viewport={"width": width, "height": 900},
                    color_scheme=scheme,
                    bypass_csp=True,  # to add axe; in this test browser only
                )

            def signs_in(page, who: str, typed: str, label: str, lands: str = "/") -> None:
                page.goto(f"{base}/login")
                page.fill("input[name=username]", who)
                page.fill("input[name=password]", typed)
                page.click("main button")
                page.wait_for_load_state()
                if not page.url.startswith(f"{base}{lands}"):
                    sys.exit(f"axe_check: {label} expected, at {page.url}")

            for scheme in ("light", "dark"):
                # Before signing in: the sign-in page, refused, and the code step; Help; the
                # links that make an account.
                signed_out = context(scheme)
                page = signed_out.new_page()
                for path in ("/login", "/help"):
                    results.append(check(page, base, path, scheme, source))
                results.append(check(page, base, made["join"], scheme, source, "/join/…"))
                signs_in(page, "demo", "wrong", "/login refused", "/login")
                if not page.locator(".problems").count():
                    sys.exit("axe_check: the refused sign-in came back with no problem list")
                results.append(check(page, base, None, scheme, source, "/login refused"))
                signs_in(page, "demo", password, "/two-factor", "/two-factor")
                results.append(check(page, base, None, scheme, source, "/two-factor"))
                signed_out.close()

                # Someone without two-factor sign-in, setting it up: the first page, the code to
                # scan, and the recovery codes.
                newcomer = context(scheme)
                page = newcomer.new_page()
                who = f"newcomer-{scheme}"
                signs_in(page, who, made["newcomer"], "the newcomer signed in")
                results.append(check(page, base, "/two-factor/setup", scheme, source))
                page.click("main form[action='/two-factor/start'] button")
                page.wait_for_load_state()
                if not page.locator(".qr").count():
                    sys.exit("axe_check: setting up two-factor sign-in showed no code to scan")
                results.append(check(page, base, None, scheme, source, "two-factor code to scan"))
                page.fill("main form[action='/two-factor/turn-on'] [name=code]", _pending_code(who))
                page.click("main form[action='/two-factor/turn-on'] button")
                page.wait_for_load_state()
                if not page.locator("main form[action='/two-factor/codes-saved']").count():
                    sys.exit("axe_check: turning on two-factor sign-in showed no recovery codes")
                results.append(check(page, base, None, scheme, source, "recovery codes"))
                # The page asking for the password and a code, as it first comes and with a wrong
                # password: with no minutes since the last time, every action asks.
                from datetime import timedelta

                from checker.web import confirmed  # Django is set up by now

                no_minutes = confirmed.WINDOW
                confirmed.WINDOW = timedelta(0)
                page.goto(f"{base}/two-factor/manage")
                page.click("main form[action='/two-factor/new-codes'] button")
                page.wait_for_load_state()
                if not page.locator("main [name=confirm_code]").count():
                    sys.exit("axe_check: an action after turning on two-factor didn't ask")
                results.append(check(page, base, None, scheme, source, "confirm it's you"))
                page.fill("main [name=confirm_password]", "not the password")
                page.fill("main [name=confirm_code]", "000000")
                page.click("main form button")
                page.wait_for_load_state()
                if not page.locator(".problems").count():
                    sys.exit("axe_check: a wrong password on the confirm page said nothing")
                results.append(check(page, base, None, scheme, source, "confirm it's you, wrong"))
                confirmed.WINDOW = no_minutes
                newcomer.close()

                signed = context(scheme)
                page = signed.new_page()
                sign_in(page, base, password, device)
                for path in pages:
                    results.append(check(page, base, path, scheme, source))
                results.append(check(page, base, "/no-such-page", scheme, source, status=404))
                for path, action, typed in REFUSED:
                    page.goto(base + path)
                    form = page.locator(f'main form[action="{action}"]')
                    if not form.count():
                        sys.exit(f"axe_check: {path} has no form sent to {action}")
                    form = form.first
                    form.evaluate("f => { f.noValidate = true; }")
                    for name, value in typed.items():
                        value = {"PASSWORD": password}.get(value, value)
                        value = _now_code(device) if value == "CODE" else value
                        field = form.locator(f'[name="{name}"]')
                        if field.count():
                            field.first.fill(value)
                    form.locator("button").last.click()
                    page.wait_for_load_state()
                    if not page.locator(".problems").count():
                        sys.exit(f"axe_check: {path} came back with no problem list")
                    if path in MARKED and not page.locator(MARKED[path]).count():
                        sys.exit(f"axe_check: {path} came back without {MARKED[path]}")
                    results.append(check(page, base, None, scheme, source, f"{path} refused"))
                # The evidence key, shown after confirming.
                page.goto(f"{base}/manage/evidence-key")
                form = page.locator('main form[action="/manage/evidence-key/show"]')
                form.locator("button").last.click()
                page.wait_for_load_state()
                if page.locator("main [name=confirm_password]").count():  # a slow run's minutes up
                    page.fill("main [name=confirm_password]", password)
                    page.fill("main [name=confirm_code]", _now_code(device))
                    page.click("main form button")
                    page.wait_for_load_state()
                if "AGE-SECRET-KEY-" not in page.content():
                    sys.exit("axe_check: the evidence key wasn't shown")
                results.append(check(page, base, None, scheme, source, "evidence key shown"))
                signed.close()

            phone = context("light", 390)
            page = phone.new_page()
            sign_in(page, base, password, device)
            for path in PHONE:
                results.append(check(page, base, path, "light, 390 px", source))
            phone.close()
            browser.close()
    finally:
        server.shutdown()
    return report(results, args.json)


def check(page, base, path, scheme, source, label=None, status=200) -> dict:
    """axe's results for one page, every folded `details` opened first. A page asked for has to
    answer `status` where it was asked for: one that sends the browser elsewhere, or answers "not
    found", wasn't the page meant, whatever axe says of the one it got."""
    if path is not None:
        response = page.goto(base + path)
        got = response.status if response else "no answer"
        if got != status:
            sys.exit(f"axe_check: {label or path}: {got}")
        if page.url != base + path:
            sys.exit(f"axe_check: {label or path} went to {page.url}")
    page.evaluate("() => document.querySelectorAll('details').forEach(d => d.open = true)")
    page.add_script_tag(content=source)
    found = page.evaluate(
        "tags => axe.run(document, {runOnly: {type: 'tag', values: tags},"
        " resultTypes: ['violations']})",
        TAGS,
    )
    rules = [
        {
            "id": rule["id"],
            "impact": rule["impact"],
            "wcag": any(tag in WCAG for tag in rule["tags"]),
            "help": rule["help"],
            "targets": [" ".join(map(str, node["target"])) for node in rule["nodes"]],
        }
        for rule in found["violations"]
    ]
    return {"page": label or path, "scheme": scheme, "address": page.url, "rules": rules}


def report(results: list[dict], out: Path | None) -> int:
    failing = 0
    for result in results:
        if not result["rules"]:
            continue
        print(f"\n{result['page']} ({result['scheme']})")
        for rule in result["rules"]:
            failing += rule["wcag"]
            kind = "WCAG" if rule["wcag"] else "best practice"
            print(f"  {rule['id']} [{rule['impact']}, {kind}]: {rule['help']}")
            for target in rule["targets"][:4]:
                print(f"    {target}")
            if len(rule["targets"]) > 4:
                print(f"    and {len(rule['targets']) - 4} more")
    if out is not None:
        out.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    clean = sum(1 for result in results if not result["rules"])
    print(
        f"\n{len(results)} pages scanned with axe-core {AXE_VERSION}: {clean} with nothing found."
    )
    print(f"{failing} WCAG rule{'s' if failing != 1 else ''} broken, counted once per page.")
    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
