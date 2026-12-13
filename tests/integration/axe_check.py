"""The accessibility scan (plans/ui-polish-plan-2026-12-12.md, U.10): axe-core over every page of
a demo dataset that `demo.py save` made, in its main states, through the real pages in a real
browser.

Every page is visited signed in, in light and dark colours, with each folded `details` opened so
what's inside is scanned too; a few at a phone's width; the pages open before signing in; and the
forms sent back with something to fix. axe-core is fetched from the npm registry at the version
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
import shutil
import signal
import sys
import tarfile
import tempfile
import threading
import urllib.request
from pathlib import Path
from wsgiref.simple_server import make_server

import demo
from playwright.sync_api import sync_playwright
from screenshots import Quiet, make_account, sign_in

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
        partial = tarball.with_suffix(".part")
        partial.write_bytes(data)
        partial.rename(tarball)
    data = tarball.read_bytes()
    algorithm, expected = AXE_INTEGRITY.split("-", 1)
    if base64.b64encode(hashlib.new(algorithm, data).digest()).decode() != expected:
        tarball.unlink()
        sys.exit(f"axe_check: {AXE_URL} isn't the published release (its digest differs)")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.extractfile("package/axe.min.js")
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
    source = axe_source(args.cache)
    if args.fresh:
        with tempfile.TemporaryDirectory(prefix="axe-fresh-") as scratch:
            from checker.evidence import initialise

            home = Path(scratch) / "home"
            os.environ["CHECKER_HOME"] = str(home)
            initialise(home)
            return scan(home, source, args, key_saved=False)
    dataset = args.dataset.resolve()
    left = sorted(dataset.parent.glob(".axe-data-*"))
    if left:
        sys.exit(
            "axe_check: an earlier run's copy, with the evidence key in it, is still there: "
            + ", ".join(map(str, left))
            + ". Delete it, then run again."
        )
    # The copy holds the evidence key: a stop by signal (a closed terminal, kill) still deletes it.
    for number in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(number, lambda n, frame: sys.exit(128 + n))
    scratch = Path(tempfile.mkdtemp(prefix=".axe-data-", dir=dataset.parent))
    try:
        home = demo.working_copy(dataset, scratch)
        os.environ["CHECKER_HOME"] = str(home)
        return scan(home, source, args)
    except demo.DemoError as exc:
        sys.exit(f"axe_check: {exc}")
    finally:
        try:
            shutil.rmtree(scratch)
        except OSError as exc:
            print(
                f"axe_check: the copy at {scratch} wasn't deleted ({exc}). Delete it: it holds"
                " the evidence key.",
                file=sys.stderr,
            )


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
        "/decide",
        "/checks",
        "/checks/new",
        "/manage",
        "/manage/add",
        "/manage/threats",
        "/manage/threats/rule",
        "/manage/settings",
        "/manage/schedule",
        "/manage/delete",
        "/manage/evidence-key",
        "/manage/updates",
        "/first-setup",
        "/manage/people",
        "/two-factor/manage",
    ]
    pages.append("/manage/people/person?name=colleague")  # scan() makes the account
    for name in names:
        part = quote(name, safe="")
        pages += [f"/hosts/{part}", f"/hosts/{part}/in-order", f"/hosts/{part}/findings"]
    if names:
        first = quote(names[0], safe="")
        pages += [f"/manage/server?host={first}", f"/manage/server/prepare?host={first}"]
    run = CheckRun.objects.order_by("-started_at").first()
    if run is not None:
        pages.append(f"/checks/{run.pk}")
    return pages


# Forms sent back with something to fix: the page, the form's action, and what's typed in it.
# The browser's own checks are set aside, so an empty field reaches the server and comes back.
REFUSED = (
    ("/manage/add", "/manage/adding", {"address": "not an address!", "confirm_password": "x"}),
    ("/manage/settings", "/manage/settings/save", {"confirm_password": "x"}),
    ("/first-setup", "/first-setup/choices", {"confirm_password": "x"}),
    ("/two-factor/manage", "/sign-in/password", {"confirm_password": "x"}),
)


def scan(home: Path, source: str, args, key_saved: bool = True) -> int:
    from django.core.wsgi import get_wsgi_application

    password, device = make_account(home, key_saved=key_saved)
    from django.contrib.auth import get_user_model

    # A second account, view-only, so a person's page has someone to show (one's own goes back
    # to the list). Made only in this run's copy, like the first.
    get_user_model().objects.create_user("colleague", password=None)
    pages = pages_of(home)
    server = make_server("127.0.0.1", 0, get_wsgi_application(), handler_class=Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    results: list[dict] = []
    try:
        with sync_playwright() as play:
            browser = play.chromium.launch(executable_path=args.chromium, args=["--no-sandbox"])

            def context(scheme: str, width: int = 1280):
                return browser.new_context(
                    viewport={"width": width, "height": 900},
                    color_scheme=scheme,
                    bypass_csp=True,  # to add axe; in this test browser only
                )

            # Before signing in: the sign-in page, refused, and the code step; Help.
            for scheme in ("light", "dark"):
                signed_out = context(scheme)
                page = signed_out.new_page()
                for path in ("/login", "/help"):
                    results.append(check(page, base, path, scheme, source))
                for typed, label, lands in (
                    ("wrong", "/login refused", "/login"),
                    (password, "/two-factor", "/two-factor"),
                ):
                    page.goto(f"{base}/login")
                    page.fill("input[name=username]", "demo")
                    page.fill("input[name=password]", typed)
                    page.click("main button")
                    page.wait_for_load_state()
                    if not page.url.startswith(f"{base}{lands}"):
                        sys.exit(f"axe_check: {label} expected, at {page.url}")
                    results.append(check(page, base, None, scheme, source, label))
                signed_out.close()

            for scheme in ("light", "dark"):
                signed = context(scheme)
                page = signed.new_page()
                sign_in(page, base, password, device)
                for path in pages:
                    results.append(check(page, base, path, scheme, source))
                for path, action, typed in REFUSED:
                    page.goto(base + path)
                    form = page.locator(f'main form[action="{action}"]').first
                    form.evaluate("f => { f.noValidate = true; }")
                    for name, value in typed.items():
                        field = form.locator(f'[name="{name}"]')
                        if field.count():
                            field.first.fill(value)
                    form.locator("button").last.click()
                    page.wait_for_load_state()
                    if not page.locator(".problems").count():
                        sys.exit(f"axe_check: {path} came back with no problem list")
                    results.append(check(page, base, None, scheme, source, f"{path} refused"))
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


def check(page, base, path, scheme, source, label=None) -> dict:
    """axe's results for one page, every folded `details` opened first."""
    if path is not None:
        response = page.goto(base + path)
        if response is None or response.status >= 500:
            sys.exit(f"axe_check: {path}: {response.status if response else 'no answer'}")
        # A page that sent the browser elsewhere wasn't scanned, whatever axe says of the other.
        if page.url != base + path:
            sys.exit(f"axe_check: {path} went to {page.url}")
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
