"""Keyboard and reflow checks (plans/ui-polish-plan-2026-12-12.md, U.10, decision 8): the
review's tasks done with the keyboard alone, every page tabbed through, and every page at 320 px
(400 % zoom), 640 px (200 %) and 1280 px, in a real browser.

The pages are served as axe_check.py serves them, from a new machine's home (--fresh) or a
throwaway copy of a demo dataset (--dataset), with the same accounts made for the run. Each page
has to answer 200 where it was asked.

- Tabbing: every page signed in, light and dark, every fold open, tabbed through from the top
  to a marker put at its end (a stop met again before that is a trap).
  Each stop has to show a focus indicator: an outline of 2 px or more that stands out 3:1 from
  what's behind it, or a shadow the element doesn't have without focus. It has to be seen (a
  size, in the window, not see-through, its middle not cut off by a box around it) and not
  covered on every line it takes. Focus can't stick, the skip link comes first, and anything
  that takes focus but wasn't reached fails. Pages that are different destinations (a heading,
  a view) can't share a title.
- Tasks, with the keyboard alone once a page is open (a page is opened by its address, as a
  person typing it would): signing in with a code; setting up two-factor sign-in; following a
  finding from the overview to its row and its evidence, or "See it in order"; accepting a
  baseline; fixing a refused form (a problem's link to its field, what was typed kept);
  previewing a deletion. On a new machine only, adding a server and asking it for its
  key, and starting a check and stopping it, all at 127.0.0.1: no check or key request is ever
  sent to a dataset's servers, whose addresses aren't this run's to use (`task_plan`). Each task
  says ok, partly, skipped or FAILED.
- Reflow: every page, folds open, at each width, with a server whose name and group are 63
  characters with nowhere to break (on a new machine). A page fails when something reaches past
  the window on either side, when text runs past it, when a box cuts its text off (sideways or
  below), or when an ordinary word is split between two letters. A region that scrolls sideways
  may hold something wider (a wide table, a long line of evidence), which WCAG allows; a field's
  own scrolling and the alert strip's name, cut short on purpose, are allowed too.

With --shots, pictures of a few pages at each width and in forced colours go there, to look at.

    python tests/integration/keyboard_check.py --fresh [--shots DIR]
    python tests/integration/keyboard_check.py --dataset ~/demo-saves/RUN [--shots DIR]

Exits 1 when any check fails, each failure printed. Needs the `shots` extra and a Chromium.
"""

from __future__ import annotations

import argparse
import os
import socket
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from axe_check import _accounts, _now_code, _pending_code, on_a_copy, pages_of, serve

# What the focused element is, and whether a person can see that it is.
FOCUS = """() => {
  const el = document.activeElement;
  if (!el || el === document.body || el === document.documentElement) return null;
  if (el.dataset.kbStart !== undefined) return {start: true};
  if (el.dataset.kbEnd !== undefined) return {end: true};
  const style = getComputedStyle(el);
  const box = el.getBoundingClientRect();
  // An outline that can be seen against what's behind it, or a shadow the element doesn't have
  // when it hasn't focus (a card's own shadow isn't an indicator).
  // A computed colour: rgb(255 255 255 / 0.5) and the like, or color(srgb 1 1 1 / 0.5) from
  // color-mix, whose channels run 0 to 1. Gives [r, g, b, alpha], channels 0 to 255.
  const rgb = text => {
    const numbers = (text.match(/-?[\\d.]+(e-?\\d+)?/g) || []).map(Number);
    if (numbers.length < 3) return null;
    const scale = text.startsWith("color(") ? 255 : 1;
    return [...numbers.slice(0, 3).map(v => v * scale), numbers.length > 3 ? numbers[3] : 1];
  };
  // A box-shadow with something drawn: a colour not see-through and a size.
  const drawn = shadow => shadow && shadow !== "none"
    && shadow.split(/,(?![^(]*\\))/).some(part => {
      const colour = part.match(/(rgba?|color)\\([^)]*\\)/);
      const sizes = part.replace(colour ? colour[0] : "", "").match(/-?[\\d.]+px/g) || [];
      return (!colour || rgb(colour[0])[3] > 0.1) && sizes.some(v => parseFloat(v) !== 0);
    });
  const light = ([r, g, b]) => [r, g, b].map(v => (v /= 255) <= 0.03928 ? v / 12.92
    : ((v + 0.055) / 1.055) ** 2.4).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
  // What's drawn where the outline is: just outside the element's left edge, by its middle
  // (a link over the top bar has the bar behind it, not the page).
  const ring = parseFloat(style.outlineOffset) + parseFloat(style.outlineWidth) / 2;
  const px = Math.min(Math.max(box.left - ring, 0), innerWidth - 1);
  const py = Math.min(Math.max(box.top + box.height / 2, 0), innerHeight - 1);
  // Each background from there out to the first solid one (or the white canvas), laid over
  // one another as painted: a see-through tint changes what the outline is seen against.
  const layers = [];
  const under = document.elementsFromPoint(px, py).find(n => !el.contains(n));
  for (let n = under; n; n = n.parentElement) {
    const back = rgb(getComputedStyle(n).backgroundColor);
    if (back && back[3] > 0) layers.push(back);
    if (back && back[3] >= 0.999) break;
  }
  let behind = [255, 255, 255];
  for (const [r, g, b, alpha] of layers.reverse())
    behind = [r, g, b].map((v, i) => alpha * v + (1 - alpha) * behind[i]);
  // The outline as painted: its colour laid over what's behind by its own opacity.
  const ink = rgb(style.outlineColor) || [0, 0, 0, 0];
  const painted = [0, 1, 2].map(i => ink[3] * ink[i] + (1 - ink[3]) * behind[i]);
  const [a, b] = [light(painted), light(behind)].sort((x, y) => y - x);
  const outline = style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2
    && (a + 0.05) / (b + 0.05) >= 3;
  const shadow = drawn(style.boxShadow) && style.boxShadow !== el.dataset.kbRestShadow;
  // Seen at all: a size, in the window, not see-through, not cut off by a box around it.
  const problems = [];
  if (box.width < 2 || box.height < 2) problems.push("has no size");
  if (box.right <= 0 || box.bottom <= 0 || box.left >= innerWidth || box.top >= innerHeight)
    problems.push("is outside the window");
  let opacity = 1;
  for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
    const s = getComputedStyle(n);
    opacity *= parseFloat(s.opacity);
    if (s.visibility === "hidden") problems.push("is hidden");
    if (n !== el && s.overflow !== "visible") {
      const around = n.getBoundingClientRect();
      const x = box.left + box.width / 2, y = box.top + box.height / 2;
      if (x < around.left || x > around.right || y < around.top || y > around.bottom)
        problems.push("is cut off by " + n.tagName.toLowerCase());
    }
  }
  if (opacity < 0.5) problems.push("is see-through");
  // A link that wraps has a box per line, and the middle of all of them can be between: each
  // line's own middle is looked at, and focus is covered when every one is.
  const covered = [...el.getClientRects()].every(part => {
    const x = Math.min(Math.max(part.left + part.width / 2, 0), innerWidth - 1);
    const y = Math.min(Math.max(part.top + part.height / 2, 0), innerHeight - 1);
    const top = document.elementFromPoint(x, y);
    return !top || !(el.contains(top) || [...(el.labels || [])].some(label => label.contains(top)));
  });
  const path = [];
  for (let node = el; node && node.nodeType === 1 && path.length < 4; node = node.parentElement)
    path.unshift(node.tagName.toLowerCase() + (node.id ? "#" + node.id : "")
      + (node.classList.length ? "." + [...node.classList].join(".") : ""));
  return {
    // Each element marked the first time it has focus: two alike (lines of evidence that read
    // the same) are still two stops.
    key: el.dataset.kbStop
      || (el.dataset.kbStop = String(window.kbStops = (window.kbStops || 0) + 1)),
    where: path.join(" > "),
    words: (el.getAttribute("aria-label") || el.textContent || el.name || "").trim().slice(0, 50),
    shown: outline || shadow,
    unseen: problems.join(", "),
    covered: covered,
    parts: ["date", "time", "datetime-local", "month", "week"].includes(el.type),
  };
}"""

# Every fold opened, and the start of the page made the place Tab goes on from: a field that
# took focus by itself would otherwise have Tab start there.
FROM_THE_TOP = """() => {
  for (const d of document.querySelectorAll("details")) d.open = true;
  if (document.activeElement) document.activeElement.blur();
  for (const el of document.querySelectorAll("*"))
    el.dataset.kbRestShadow = getComputedStyle(el).boxShadow;
  const start = document.createElement("span");
  start.tabIndex = -1;
  start.dataset.kbStart = "";
  document.body.prepend(start);
  // The end of the page, the last thing Tab reaches: what happens after it differs from run to
  // run (the browser's own controls, or straight back to the top), so reaching it is the proof
  // that focus can get through the page.
  const end = document.createElement("span");
  end.tabIndex = 0;
  end.dataset.kbEnd = "";
  end.textContent = "end";
  end.style.cssText = "position:fixed;bottom:0;right:0;font-size:1px";
  document.body.append(end);
  start.focus();
  window.scrollTo(0, 0);
}"""

# What Tab should reach and didn't: every element that takes focus in sequence, shown, and not
# disabled; of a group of radio buttons, one.
MISSED = """() => {
  const takes = "a[href], button, input:not([type=hidden]), select, textarea, summary,"
    + " [tabindex]:not([tabindex^='-'])";
  const reached = document.querySelectorAll("[data-kb-stop]");
  const grouped = el => [...reached].some(other => other.type === "radio"
    && other.name === el.name && other.form === el.form);
  const out = [];
  for (const el of document.querySelectorAll(takes)) {
    if (el.matches(":disabled") || el.closest("[inert]") || el.tabIndex < 0) continue;
    if (el.dataset.kbEnd !== undefined) continue;
    if (el.tagName === "SUMMARY" && el.parentElement.firstElementChild !== el) continue;
    if (!el.getClientRects().length || getComputedStyle(el).visibility === "hidden") continue;
    if (el.dataset.kbStop) continue;
    if (el.type === "radio" && grouped(el)) continue;
    out.push(el.tagName.toLowerCase() + (el.name ? "[name=" + el.name + "]" : "")
      + ": " + (el.textContent || el.value || "").trim().slice(0, 40));
  }
  return out.slice(0, 4);
}"""

# Why the page is wider than its window, or what it cuts off. A region that scrolls sideways
# may hold something wider (WCAG allows that) as long as the region itself fits; text that runs
# out of its box, or is cut off by it, is reported wherever it is, outside such a region.
WIDER = """() => {
  const W = innerWidth;
  const scrolls = n => ["auto", "scroll"].includes(getComputedStyle(n).overflowX);
  const inside = el => {
    for (let n = el.parentElement; n && n !== document.body; n = n.parentElement)
      if (scrolls(n)) return true;
    return false;
  };
  const found = [];
  for (const el of document.body.querySelectorAll("*")) {
    const style = getComputedStyle(el);
    const box = el.getBoundingClientRect();
    if (!box.width && !box.height) continue;
    // Inside a region that scrolls sideways, only what its own box cuts off counts.
    const held = inside(el);
    const spill = el.scrollWidth - el.clientWidth;
    const below = el.scrollHeight - el.clientHeight;
    // A field's own text scrolls inside it as it is typed, which is how fields work. The alert
    // strip's server name is cut short with an ellipsis on purpose, its link going to the server
    // (John, 2026-12-12: "the name is still the part that gets cut").
    const own = ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName)
      || (el.matches(".alert-name") && style.textOverflow === "ellipsis");
    let what = "";
    if (!held && box.right > W + 1) what = "reaches " + Math.round(box.right) + " px";
    else if (!held && box.left < -1)
      what = "starts " + Math.round(-box.left) + " px left of the window";
    else if (!scrolls(el) && !own && el.clientWidth > 2 && spill > 1) {
      if (["hidden", "clip"].includes(style.overflowX))
        what = "cuts off " + spill + " px of its content";
      else if (!held && box.right + spill > W + 1)
        what = "spills to " + Math.round(box.right + spill) + " px";
    }
    if (!what && !own && el.clientHeight > 2 && below > 1
        && ["hidden", "clip"].includes(style.overflowY))
      what = "cuts off " + below + " px of its content below";
    if (what) found.push([el, what]);
  }
  // The innermost of each: an element whose content spills makes every box around it spill too.
  const out = found.filter(([el]) => !found.some(([other]) => other !== el && el.contains(other)))
    .map(([el, what]) => el.tagName.toLowerCase()
      + (el.className ? "." + String(el.className).trim().split(/\\s+/).join(".") : "")
      + " " + what + ": " + (el.textContent || "").trim().slice(0, 50));
  const width = document.documentElement.scrollWidth;
  if (width > W + 1 && !out.length) out.push("the page is " + width + " px wide; cause not found");
  return out.slice(0, 5);
}"""

# Ordinary words (under 20 characters) split across two lines: breaking anywhere is for names too
# long for a line, not for a squeezed button or column.
SPLIT = """() => {
  const out = [];
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let node = walk.nextNode(); node; node = walk.nextNode()) {
    const holder = node.parentElement;
    if (!holder.getClientRects().length || holder.closest("pre, code, .command")) continue;
    // Whole words between spaces: a long path from a server breaks where it must, which may be
    // inside one of its parts.
    for (const match of node.textContent.matchAll(/\\S+/g)) {
      if (match[0].length < 2 || match[0].length > 19) continue;
      const range = document.createRange();
      range.setStart(node, match.index);
      range.setEnd(node, match.index + match[0].length);
      const parts = [...range.getClientRects()].filter(r => r.width);
      if (new Set(parts.map(r => Math.round(r.top))).size < 2) continue;
      // Where the line breaks: after a hyphen or a stop is where words break; between two
      // letters or digits isn't.
      const top = i => {
        const one = document.createRange();
        one.setStart(node, match.index + i);
        one.setEnd(node, match.index + i + 1);
        // The last: after a soft hyphen, a letter's range also holds the hyphen drawn on the
        // line before.
        const box = [...one.getClientRects()].filter(r => r.width).pop();
        return box ? Math.round(box.top) : null;
      };
      const word = match[0];
      for (let i = 1; i < word.length; i++) {
        const before = top(i - 1), after = top(i);
        if (before !== null && after !== null && after > before
            && /[\\p{L}\\p{N}]/u.test(word[i - 1]) && /[\\p{L}\\p{N}]/u.test(word[i])) {
          out.push(word + " in " + holder.tagName.toLowerCase()
            + "." + String(holder.className).trim().split(/\\s+/).join("."));
          break;
        }
      }
    }
  }
  return out.slice(0, 4);
}"""

# A server name and a group as long as allowed, with nowhere a line could break.
LONG = "averylongservernamewithnowheretobreakitsothatreflowischecked012"
GROUP = "agroupnameaslongasallowedwithnowheretobreakitsoreflowischecked0"


class Failures(list):
    def add(self, where: str, what: str) -> None:
        self.append(f"{where}: {what}")
        print(f"FAIL {where}: {what}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument("--dataset", type=Path, help="a folder `demo.py save` made")
    where.add_argument("--fresh", action="store_true", help="a new machine's pages instead")
    parser.add_argument("--shots", type=Path, help="put pictures of a few pages here")
    parser.add_argument("--chromium", default=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
    args = parser.parse_args()
    if args.dataset is not None and args.shots is not None:
        dataset, shots = args.dataset.resolve(), args.shots.resolve()
        if shots == dataset or dataset in shots.parents:
            sys.exit(f"keyboard_check: --shots {shots} is in the dataset, which is only read")
    return on_a_copy(args, "keyboard", lambda home, saved: run(home, args, saved))


def _silent_listener() -> int:
    """A port on this machine that takes a connection and never answers: a check sent there
    waits, so it can be stopped."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    held = []

    def accept():
        while True:
            connection, _ = listener.accept()
            held.append(connection)

    threading.Thread(target=accept, daemon=True).start()
    return listener.getsockname()[1]


def _closed_port() -> int:
    """A port on this machine nothing listens on: asking it for a key is refused at once."""
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _local_servers(home: Path, silent: int) -> None:
    """On a new machine: one server confirmed at the silent port (to start and stop a check
    against), and one with the longest name and group (for reflow), not confirmed, so never
    checked. Both at 127.0.0.1, with a key made here."""
    import asyncssh

    from checker.inventory import Host, Inventory, hosts_file, known_hosts_file, save_inventory
    from checker.transport import _known_hosts_name

    key = asyncssh.generate_private_key("ssh-ed25519")
    key_path = home / "keys" / "keyboard-check-key"
    key_path.write_bytes(key.export_private_key())
    key_path.chmod(0o600)
    quiet = Host(
        name="kb-silent",
        address="127.0.0.1",
        port=silent,
        user="scanner",
        auth="key",
        key_path=str(key_path),
        port_scan=False,
    )
    long = Host(
        name=LONG,
        address="127.0.0.1",
        port=_closed_port(),
        user="scanner",
        auth="key",
        key_path=str(key_path),
        group=GROUP,
        port_scan=False,
    )
    save_inventory(Inventory(hosts=[quiet, long]), hosts_file())
    host_key = key.export_public_key("openssh").decode().split()[:2]
    known_hosts_file().write_text(f"{_known_hosts_name(quiet)} {' '.join(host_key)}\n")


def task_plan(fresh: bool) -> list[tuple[str, object]]:
    """The tasks, in order. Adding a server, asking it for its key and starting a check send
    something to a server's address, so they are a new machine's only, where every server is at
    127.0.0.1: a dataset's servers' addresses aren't this run's to use."""
    plan = [
        ("signing in", sign_in_by_keyboard),
        ("two-factor setup", set_up_two_factor_by_keyboard),
    ]
    if fresh:
        plan += [
            ("adding a server, asking its key", add_a_server),
            ("starting and stopping a check", start_and_stop_a_check),
        ]
    else:
        plan += [
            ("a finding to its evidence", follow_a_finding),
            ("accepting a baseline", accept_a_baseline),
        ]
    return plan + [
        ("fixing a refused form", fix_a_refused_form),
        ("previewing a deletion", preview_a_deletion),
    ]


def run(home: Path, args, key_saved: bool) -> int:
    from types import SimpleNamespace

    from playwright.sync_api import sync_playwright
    from screenshots import sign_in

    from checker.web.app import configure

    configure(home)
    if args.fresh:  # servers of this run's own, at 127.0.0.1
        _local_servers(home, _silent_listener())
    server, base = serve(home)
    made = _accounts(home, key_saved)
    password, device = made["password"], made["device"]
    pages = pages_of(home)
    if args.fresh:  # the long-named server's own pages too, not only the first server's
        pages += [
            f"/decide?host={LONG}",
            f"/manage/server?host={LONG}",
            f"/manage/server/prepare?host={LONG}",
        ]
    failures = Failures()
    stops = 0
    try:
        with sync_playwright() as play:
            browser = play.chromium.launch(executable_path=args.chromium, args=["--no-sandbox"])

            def context(scheme="light", width=1280, **more):
                return browser.new_context(
                    viewport={"width": width, "height": 800}, color_scheme=scheme, **more
                )

            # Tabbing through every page, in both colour schemes.
            titles: dict[str, dict[str, str]] = {}
            for scheme in ("light", "dark"):
                signed = context(scheme)
                page = signed.new_page()
                sign_in(page, base, password, device)
                for path in pages:
                    stops += tab_through(page, base + path, f"{path} ({scheme})", failures)
                    if scheme == "light":
                        titles.setdefault(page.title(), {})[path] = page.evaluate(DESTINATION)
                signed.close()
            titles_apart(titles, failures)

            # The tasks, each said done, partly done or not.
            tasks = context()
            c = SimpleNamespace(
                page=tasks.new_page(),
                browser=browser,
                base=base,
                pages=pages,
                made=made,
                password=password,
                device=device,
                failures=failures,
                key_file=str(home / "keys" / "keyboard-check-key"),
            )
            for name, work in task_plan(args.fresh):
                before = len(failures)
                done = work(c)
                said = "FAILED" if len(failures) > before else done or "ok"
                print(f"{said}: {name}")
            tasks.close()

            # Reflow, every fold open, and pictures.
            for width, zoom in ((320, "400 %"), (640, "200 %"), (1280, "100 %")):
                narrow = context(width=width)
                page = narrow.new_page()
                sign_in(page, base, password, device)
                for path in pages:
                    where = f"{path} at {width} px ({zoom})"
                    if not opened(page, base + path, where, failures):
                        continue
                    page.evaluate(
                        "() => document.querySelectorAll('details').forEach(d => d.open = true)"
                    )
                    for wider in page.evaluate(WIDER):
                        failures.add(where, wider)
                    for word in page.evaluate(SPLIT):
                        failures.add(where, f"a word split across lines: {word}")
                if args.shots is not None:
                    args.shots.mkdir(parents=True, exist_ok=True)
                    for name, path in _pictured(pages, args.fresh):
                        page.goto(base + path)
                        page.screenshot(
                            path=str(args.shots / f"{name}-{width}.png"), full_page=True
                        )
                narrow.close()
            if args.shots is not None:
                forced = context(forced_colors="active")
                page = forced.new_page()
                sign_in(page, base, password, device)
                for name, path in _pictured(pages, args.fresh):
                    page.goto(base + path)
                    page.keyboard.press("Tab")
                    page.keyboard.press("Tab")
                    page.screenshot(path=str(args.shots / f"{name}-forced.png"))
                forced.close()
            browser.close()
    finally:
        server.shutdown()
    print(
        f"\n{len(pages)} pages tabbed through in two colour schemes, every fold open"
        f" ({stops} focus stops), the tasks done by keyboard, every page at 320, 640 and 1280 px."
    )
    print(f"{len(failures)} failure{'s' if len(failures) != 1 else ''}.")
    return 1 if failures else 0


def _pictured(pages: list[str], fresh: bool) -> list[tuple[str, str]]:
    hosts = [path for path in pages if path.startswith("/hosts/") and path.count("/") == 2]
    if fresh:  # the long-named server's
        hosts = [path for path in hosts if path.endswith(LONG)]
    chosen = [
        ("fleet", "/"),
        ("add", "/manage/add"),
        ("add-custom", "/manage/add?setup=custom"),
        ("first-setup", "/first-setup"),
    ]
    return chosen + ([("host", hosts[0])] if hosts else [])


# What a page is, as a person would tell it from another: its heading, and the view it shows.
DESTINATION = """() => [
  (document.querySelector("h1") || {}).textContent || "",
  (document.querySelector(".view-switch [aria-current]") || {}).textContent || "",
].map(text => text.trim().replace(/\\s+/g, " ")).join(" | ")"""


def titles_apart(seen: dict[str, dict[str, str]], failures: Failures) -> None:
    """Pages that are different destinations have different titles, so tabs, the history and a
    screen reader's page announcement tell them apart (the review's acceptance check). `seen`:
    each title's pages, each with what it is; the same page with another query (a filter) or two
    addresses of one view are the same destination."""
    for title, pages in seen.items():
        if len(set(pages.values())) > 1:
            failures.add("page titles", f"{title!r} names different pages: {', '.join(pages)}")


def opened(page, address: str, label: str, failures: Failures) -> bool:
    """The page itself, answered with 200 where it was asked: a clean run of a "not found" page,
    or of the sign-in page a lost session bounces to, would mean nothing."""
    answer = page.goto(address)
    if answer is None or answer.status != 200 or page.url != address:
        status = answer.status if answer is not None else "nothing"
        failures.add(label, f"answered {status} at {page.url}, not the page itself")
        return False
    return True


def tab_through(page, address: str, label: str, failures: Failures, limit: int = 1500) -> int:
    """Every fold opened, Tab from the top of the page to a marker put at its end, then a look for
    anything that takes focus and wasn't reached. Returns the stops."""
    if not opened(page, address, label, failures):
        return 0
    page.evaluate(FROM_THE_TOP)
    seen: list[str] = []
    repeats = 0
    for _ in range(limit):
        page.keyboard.press("Tab")
        state = page.evaluate(FOCUS)
        if state is not None and state.get("end"):  # through the page
            break
        if state is None or state.get("start"):
            failures.add(label, "focus left the page before its end")
            break
        # A date or time field takes Tab into its own parts (hour, minute), so it is met a few
        # times running; anything met more often than that holds the keyboard.
        if seen and state["key"] == seen[-1]:
            repeats += 1
            if repeats >= (6 if state["parts"] else 2):
                failures.add(label, f"focus stuck at {state['where']}")
                break
            continue
        repeats = 0
        if not seen and not state["where"].endswith("a.skip-link"):
            failures.add(label, f"the first stop is {state['where']}, not the skip link")
        # A stop met again before the end: focus goes round inside the page and can't get out.
        if state["key"] in seen:
            failures.add(label, f"focus goes round without leaving the page, at {state['where']}")
            break
        if not state["shown"]:
            failures.add(label, f"no focus indicator on {state['where']} ({state['words']!r})")
        if state["unseen"]:
            failures.add(label, f"focus {state['unseen']}: {state['where']} ({state['words']!r})")
        if state["covered"]:
            failures.add(label, f"focus covered at {state['where']} ({state['words']!r})")
        seen.append(state["key"])
    else:
        failures.add(label, f"focus never reached the end of the page in {limit} stops")
    if not seen:
        failures.add(label, "nothing to tab to")
    for missed in page.evaluate(MISSED):
        failures.add(label, f"never reached by Tab: {missed}")
    return len(seen)


def tab_to(page, test: str, failures: Failures, label: str, limit: int = 400) -> bool:
    """Tab until the focused element matches the CSS selector `test`: it may have it already, a
    field that takes focus by itself."""
    here = "t => !!document.activeElement && document.activeElement.matches(t)"
    if page.evaluate(here, test):
        return True
    for _ in range(limit):
        page.keyboard.press("Tab")
        if page.evaluate(here, test):
            return True
    failures.add(label, f"never reached {test} by tabbing")
    return False


class ServerError(Exception):
    """A page that broke: never what a task means to reach, so the run stops on it."""


def _enter(page) -> int:
    """Enter, on a field or a button that sends its form, or on a link: waits for the page it
    brings, since a page read straight after the key press can still be the old one. Its status,
    which a task checks where a refusal would otherwise read as done."""
    with page.expect_navigation(timeout=15000) as going:
        page.keyboard.press("Enter")
    page.wait_for_load_state()
    answer = going.value
    status = answer.status if answer is not None else 200  # a link within the page
    if status >= 500:
        raise ServerError(f"{page.url} answered {status}")
    return status


def _fresh_code(device) -> str:
    return _now_code(device)


def sign_in_by_keyboard(c) -> None:
    page, base, password, device, failures = c.page, c.base, c.password, c.device, c.failures
    label = "task: signing in"
    context = page.context
    context.clear_cookies()
    page.goto(f"{base}/login")
    if tab_to(page, "input[name=username]", failures, label):
        page.keyboard.type("demo")
        page.keyboard.press("Tab")
        page.keyboard.type(password)
        _enter(page)
    if "/two-factor" not in page.url:
        said = page.locator(".problems").inner_text() if page.locator(".problems").count() else ""
        failures.add(label, f"no code step, at {page.url} {said[:160]!r}")
        return
    # The code field takes focus by itself; if not, tab to it.
    if not page.evaluate("() => document.activeElement && document.activeElement.name === 'code'"):
        tab_to(page, "input[name=code]", failures, label)
    page.keyboard.type(_fresh_code(device))
    _enter(page)
    if page.url.rstrip("/") != base:
        failures.add(label, f"not signed in, at {page.url}")


def set_up_two_factor_by_keyboard(c) -> None:
    browser, base, made, failures = c.browser, c.base, c.made, c.failures
    label = "task: setting up two-factor sign-in"
    newcomer = browser.new_context(viewport={"width": 1280, "height": 800})
    page = newcomer.new_page()
    page.goto(f"{base}/login")
    tab_to(page, "input[name=username]", failures, label)
    page.keyboard.type("newcomer-light")
    page.keyboard.press("Tab")
    page.keyboard.type(made["newcomer"])
    _enter(page)
    page.goto(f"{base}/two-factor/setup")
    if tab_to(page, "form[action='/two-factor/start'] button", failures, label):
        _enter(page)  # signed in just now: not asked for the password again
    if not page.locator(".qr").count():
        failures.add(label, "no code to scan after the password")
        newcomer.close()
        return
    if tab_to(page, "form[action='/two-factor/turn-on'] [name=code]", failures, label):
        page.keyboard.type(_pending_code("newcomer-light"))
        _enter(page)
    if tab_to(page, "form[action='/two-factor/codes-saved'] button", failures, label):
        _enter(page)
    if "/two-factor/manage" not in page.url and page.url.rstrip("/") != base:
        failures.add(label, f"didn't finish, at {page.url}")
    newcomer.close()


def _confirm_if_asked(page, status: int, password, device, failures, label) -> int:
    """The page asking for the password and a code, where an action is asked for outside the
    minutes since they were last given: answered by keyboard, and the action's own answer."""
    if not page.locator("main [name=confirm_password]").count():
        return status
    if tab_to(page, "main [name=confirm_password]", failures, label):
        page.keyboard.type(password)
    if page.locator("main [name=confirm_code]").count():
        page.keyboard.press("Tab")
        page.keyboard.type(_fresh_code(device))
    return _enter(page)


def add_a_server(c) -> None:
    page, base, password, device, failures = c.page, c.base, c.password, c.device, c.failures
    key_file = c.key_file
    label = "task: adding a server"
    page.goto(f"{base}/manage/add?setup=custom")  # every setting, typed in turn
    typed = {
        "name": "kb-added",
        "address": "127.0.0.1",
        "port": str(_closed_port()),
        "user": "scanner",
        "key_path": key_file,  # its fold is open: logging in with a key file is the default
    }
    for name, value in typed.items():
        if tab_to(page, f"main form [name={name}]", failures, label):
            page.keyboard.press("Control+A")
            page.keyboard.type(value)
    _confirm_if_asked(page, _enter(page), password, device, failures, label)
    if "/manage/server" not in page.url:
        problems = (
            page.locator(".problems").inner_text() if page.locator(".problems").count() else ""
        )
        failures.add(label, f"not added, at {page.url} {problems[:200]!r}")
        return
    # Step 1 of Connect this server: where the key may sign in from, chosen with the arrow keys
    # (a radio group takes one Tab), then on to the commands.
    label = "task: choosing where a server's key works"
    if tab_to(page, "form.where-from input[name=where]", failures, label):
        page.keyboard.press("ArrowDown")
        if tab_to(page, "form.where-from > button", failures, label):
            _enter(page)
    if "step 2 of 2" not in page.inner_text("main"):
        failures.add(label, "didn't reach the commands")
    # Connecting it, by pasting what its setup printed: refused at once, since nothing listens
    # there to compare with; the problem is said, and focus goes to it.
    label = "task: connecting a server"
    if tab_to(page, "form[action='/manage/server/trust-key'] [name=pasted]", failures, label):
        page.keyboard.type("Set up.\n256 SHA256:" + "A" * 43 + " root@kb-added (ED25519)")
        page.keyboard.press("Tab")
        if page.evaluate("() => document.activeElement.textContent") == "Connect":
            _confirm_if_asked(page, _enter(page), password, device, failures, label)
        else:
            failures.add(label, "Tab from the box didn't reach Connect")
    focused = page.evaluate("() => document.activeElement && document.activeElement.className")
    if not page.locator(".problems").count():
        failures.add(label, "no problem said when the server couldn't be reached")
    elif "problems" not in (focused or ""):
        failures.add(label, f"focus not on the problem, but on {focused!r}")


def start_and_stop_a_check(c) -> None:
    page, base, failures = c.page, c.base, c.failures
    label = "task: starting and stopping a check"
    page.goto(f"{base}/checks/new")
    if tab_to(page, "form[action='/checks/start'] button", failures, label):
        _enter(page)
    if "/checks/" not in page.url or page.url.endswith("/checks/new"):
        failures.add(label, f"not started, at {page.url}")
        return
    if not tab_to(page, "form.stop button", failures, label):
        return
    _enter(page)
    if page.locator(".problems").count():  # "That check isn't running any more", say
        failures.add(label, f"Stop refused: {page.locator('.problems').inner_text()[:200]!r}")
        return
    # Its record says it was stopped, not that it ended some other way first.
    from checker.web.models import CheckRun

    run_id = int(page.url.split("/checks/", 1)[1].split("?")[0].strip("/"))
    # Playwright's loop is running in this thread, and Django won't touch the database from one.
    with ThreadPoolExecutor(1) as aside:
        for _ in range(50):
            run = aside.submit(CheckRun.objects.get, pk=run_id).result()
            if run.finished_at is not None:
                break
            page.wait_for_timeout(200)
    if run.ended != "stopped":
        failures.add(label, f"the check ended {run.ended!r}, not stopped")


def follow_a_finding(c) -> str | None:
    page, base, pages, failures = c.page, c.base, c.pages, c.failures
    label = "task: following a finding to its evidence"
    # A finding with a step in order, on a server page whose overview lists it.
    pick = """() => {
      const stepped = [...document.querySelectorAll("p.in-order a")]
        .map(a => (a.textContent.match(/F-(\\d+)/) || [])[1]).filter(Boolean);
      const link = [...document.querySelectorAll(".overview a")]
        .find(a => stepped.includes((a.getAttribute("href").match(/F-(\\d+)$/) || [])[1]));
      return link ? link.getAttribute("href") : null;
    }"""
    target, stepped = None, True
    for path in pages:
        if path.startswith("/hosts/") and path.count("/") == 2:
            page.goto(base + path)
            if target := page.evaluate(pick):
                break
    if target is None:
        # A dataset analysed before the order of events was kept has no steps: a finding from the
        # overview then, followed to its evidence, without "See it in order".
        stepped = False
        for path in pages:
            if path.startswith("/hosts/") and path.count("/") == 2:
                page.goto(f"{base}{path}?wrap=0")  # each line a stop
                target = page.evaluate(
                    """() => { const a = [...document.querySelectorAll(".overview a")].find(a => {
                      const el = document.getElementById(a.getAttribute("href").slice(1));
                      return el && el.closest(".finding-row, article")
                        .querySelector("pre.from-server.line[tabindex]"); });
                      return a ? a.getAttribute("href") : null; }"""
                )
                if target:
                    break
    if target is None:
        failures.add(label, "no server page with an overview of findings")
        return
    number = target.rsplit("F-", 1)[1]
    if not tab_to(page, f".overview a[href='{target}']", failures, label):
        return
    page.keyboard.press("Enter")
    page.wait_for_timeout(300)
    if not page.url.endswith(target):
        failures.add(label, f"Enter on {target} went to {page.url}")
        return
    # Following the link opens the finding's row, and the keyboard goes on from there: its own
    # "See it in order" link is ahead.
    opened = page.evaluate(
        "id => { const el = document.getElementById(id); const d = el && el.closest('details');"
        " return !d || d.open; }",
        f"F-{number}",
    )
    if not opened:
        failures.add(label, f"{target}'s row wasn't opened by following the link")
    if not stepped:
        if tab_to(page, "pre.from-server.line", failures, label, limit=80):
            inside = page.evaluate(
                "id => document.getElementById(id).closest('.finding-row, article')"
                ".contains(document.activeElement)",
                f"F-{number}",
            )
            if not inside:
                failures.add(label, f"the first evidence line reached isn't {target}'s")
        return "partly (no finding here has a step in order, so not See it in order)"
    if tab_to(page, "p.in-order a", failures, label, limit=80):
        words = page.evaluate("() => document.activeElement.textContent")
        if f"F-{number} " not in words + " ":
            failures.add(label, f"from {target}, the first in-order link was {words!r}")
        status = _enter(page)
        if status != 200 or "/in-order" not in page.url:
            failures.add(label, f"See it in order went to {page.url} ({status})")


def accept_a_baseline(c) -> str | None:
    page, base, pages, password, device, failures = (
        c.page,
        c.base,
        c.pages,
        c.password,
        c.device,
        c.failures,
    )
    label = "task: accepting a baseline"
    form = "form[action='/decide/baseline']"
    hosts = [p.split("/")[2] for p in pages if p.startswith("/hosts/") and p.count("/") == 2]
    for part in hosts:
        # Each server's own decide page, which has to open: a refusal or the sign-in page has no
        # form either, and would read as nothing to accept.
        if not opened(page, f"{base}/decide?host={part}", label, failures):
            return None
        if page.locator(form).count():
            break
    else:
        return "skipped (no server here has a change to accept as its baseline)"
    if tab_to(page, f"{form} [name=reason]", failures, label):
        page.keyboard.type("Expected: the keyboard check's own run.")
    status = _confirm_if_asked(page, _enter(page), password, device, failures, label)
    # Accepted, it comes back to the server's decide page, with no problem said: a refusal is a
    # problem list there, or a page of its own (a server not in the list, a store not readable).
    if page.locator(".problems").count():
        failures.add(label, f"refused: {page.locator('.problems').inner_text()[:200]!r}")
    elif status != 200 or "/decide?host=" not in page.url:
        failures.add(label, f"not back on the decide page, at {page.url} ({status})")
    elif page.locator(form).count() and not page.get_by_text("already is the baseline").count():
        failures.add(label, "the form is still there: nothing was accepted")


def fix_a_refused_form(c) -> None:
    """Add a server with an address that can't be one: refused before anything is saved or sent
    anywhere, so on a dataset too. Focus goes to the problems, a problem's link takes focus to the
    words beside its field and the next Tab to the field, and what was typed is still there (the
    review's acceptance check)."""
    page, base, failures = c.page, c.base, c.failures
    label = "task: fixing a refused form"
    page.goto(f"{base}/manage/add?setup=custom")  # every setting, typed in turn
    typed = {"name": "kb-refused", "address": "not an address!", "user": "scanner"}
    for name, value in typed.items():
        if tab_to(page, f"main form [name={name}]", failures, label):
            page.keyboard.press("Control+A")
            page.keyboard.type(value)
    status = _enter(page)  # refused for its address before any password is asked
    focused = page.evaluate("() => document.activeElement && document.activeElement.className")
    if status == 200 and "/manage/server" in page.url:
        failures.add(label, "the address was taken")
        return
    if "problems" not in (focused or ""):
        failures.add(label, f"focus not on the problems, but on {focused!r}")
    if not tab_to(page, ".problems a[href='#error-address']", failures, label, limit=10):
        return
    page.keyboard.press("Enter")
    page.wait_for_timeout(200)
    on = page.evaluate("() => document.activeElement && document.activeElement.id")
    if on != "error-address":
        failures.add(label, f"the problem's link took focus to {on!r}, not the address's problem")
    for name, value in typed.items():
        field = page.locator(f"main form [name={name}]")
        kept = field.input_value() if field.count() else None
        if kept != value:
            failures.add(label, f"{name} came back as {kept!r}, not what was typed")
    page.keyboard.press("Tab")
    page.keyboard.type("x")  # in Safari a box the link itself went to had focus but took no typing
    on = page.evaluate("() => document.activeElement && document.activeElement.id")
    if on != "f-address" or "x" not in page.locator("#f-address").input_value():
        failures.add(label, f"the next Tab and a letter went to {on!r}, not into the address")


def preview_a_deletion(c) -> None:
    page, base, failures = c.page, c.base, c.failures
    label = "task: previewing a deletion"
    page.goto(f"{base}/manage/delete")
    if tab_to(page, "form[action='/manage/delete'] input[value=expired]", failures, label):
        page.keyboard.press("Space")
    status = None
    if tab_to(page, "form[action='/manage/delete'] button", failures, label):
        status = _enter(page)
    if status != 200 or "what=expired" not in page.url:
        failures.add(label, f"no preview, at {page.url} ({status})")
    elif page.locator(".problems").count():
        failures.add(label, f"refused: {page.locator('.problems').inner_text()[:200]!r}")
    elif not page.get_by_role("heading", name="What this would delete").count():
        failures.add(label, "no preview shown")


if __name__ == "__main__":
    raise SystemExit(main())
