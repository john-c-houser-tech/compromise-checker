"""Servers from a page (plan 5.13): adding, changing and removing them, and checking who they are.

A server's name can't change, since its evidence is filed under it. A host key is trusted only when
the person pastes the fingerprint from the server itself and it matches what the server offers. The
page doesn't show the offered fingerprint first: copying it from here into the box would prove
nothing, and someone in the middle would have sent it."""

from __future__ import annotations

import asyncio
import json
import re
import socket
import threading
from pathlib import Path
from typing import Any

import asyncssh
from markupsafe import Markup, escape
from pydantic import ValidationError

from checker.baseline import usable_bundles
from checker.evidence import Store, database_file, store_exists
from checker.inventory import Host, hosts_file, load_inventory, new_host_problems
from checker.report import visible
from checker.schedule import host_problems_in_plain_words, unattended_in_plain_words
from checker.settings import HostChangedMeanwhile, add_host, change_host
from checker.transport import (
    HostKeyCheck,
    TransportError,
    TrustedKeysChanged,
    fetch_host_key,
    trust_host_key,
    trusted_fingerprints,
)
from checker.web.problems import FormProblem, Problem
from checker.whitelist import directory

LABELS = {
    "name": "Name",
    "address": "Address",
    "port": "SSH port",
    "user": "Account",
    "account": "Its account",
    "agent_key": "Its agent's key",
    "auth": "How it logs in",
    "key_path": "Key file",
    "sudo": "How it gets administrator rights",
    "password_source": "Where the password comes from",
    "group": "Group",
    "python": "Python on the server",
    "web_roots": "Website folders",
    "prior": "Starting estimate",
    "port_scan": "Port scan from outside",
}
FORM_FIELDS = tuple(LABELS)
# It starts with a word of ours, since beside the field its first letter becomes a capital and
# Python's name is typed in lower case.
PYTHON_WORDS = "type python3, python3.12 or a full path ending in one of those"
# Words of ours, in place of a validator's, which can repeat what was typed or speak in fractions.
PLAIN = {
    "name": "use only letters, digits, '.', '_' and '-', and at most 63 characters",
    "port": "type a number from 1 to 65535, usually 22",
    "python": PYTHON_WORDS,
    "prior": "type a percentage above 0 and below 100",
    "web_roots": "type full paths, starting with /, without ..",
}
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
# From a page this names what runs as root on a server, so it has to be Python by name at least.
_PYTHON = re.compile(
    r"(?:(?:/[A-Za-z0-9._-]+)*/)?(?:python(?:3(?:\.[0-9]+t?)?)?|platform-python|pypy3)"
)
LONGEST_PASTE = 16 * 1024
ANY_KEY_COMMAND = 'for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done'
_asking = threading.BoundedSemaphore(2)  # a server that doesn't answer holds a page for 15 seconds


def field_problem(field: str, words: str) -> Problem:
    """A problem with one of the server form's fields."""
    return Problem(words, field, LABELS.get(field, field))


class EarlierResults(FormProblem):
    """The name was used before: the form then asks whether it's the same server."""


class ChangedMeanwhile(FormProblem):
    """Someone changed the server since the form was opened."""


class KeyUnavailable(Exception):
    """Why the server's key couldn't be fetched, in words for the page."""


def rows(base: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Every server, and which are in each group."""
    hosts = load_inventory(hosts_file(base)).hosts
    found = []
    for host in hosts:
        state = trust_of(host)
        found.append(
            {
                "name": host.name,
                "where": where_it_is(host),
                "group": host.group,
                "trusted": state == "trusted",
                "unreadable": state == "unreadable",
            }
        )
    names = sorted({host.group for host in hosts if host.group})
    groups = [
        {"name": name, "members": [host.name for host in hosts if host.group == name]}
        for name in names
    ]
    return found, groups


def where_it_is(host: Host) -> str:
    return f"{host.user}@{host.address}" + (f":{host.port}" if host.port != 22 else "")


def group_names(base: Path) -> list[str]:
    return sorted({h.group for h in load_inventory(hosts_file(base)).hosts if h.group})


def trust_of(host: Host) -> str:
    """ "trusted", "none" or "unreadable", from this machine's file alone."""
    try:
        return "trusted" if trusted_fingerprints(host) else "none"
    except (OSError, ValueError, asyncssh.Error):  # a damaged key line is a ValueError
        return "unreadable"


def check_blockers(host: Host, unattended: bool = False, environ=None) -> list[str]:
    """Why a check started from a page can't go ahead, or a scheduled one, where nobody is there to
    type a password, in words for it."""
    state = trust_of(host)
    first = {
        "none": ["Its identity hasn't been confirmed yet. Open it to do that."],
        "unreadable": ["The file of trusted keys on this machine can't be read."],
    }.get(state, [])
    rest = unattended_in_plain_words if unattended else host_problems_in_plain_words
    return first + rest(host, environ)


def has_results(base: Path, name: str) -> bool:
    if not store_exists(base):
        return False
    store = Store(database_file(base), read_only=True)
    try:
        return bool(usable_bundles(store, name))
    finally:
        store.close()


def _used_before(base: Path, name: str) -> bool:
    """Results would be compared with a new server's, and rules would hide its findings."""
    return has_results(base, name) or (directory(base) / "hosts" / f"{name}.yaml").exists()


# The name a new account gets unless someone types another. A plain one, so it doesn't tell an
# intruder that a break-in checker watches the server (John, 2026-12-20; this name, 2026-12-26).
# Not "scanner", which is already a group on Arch Linux, so useradd refuses it there (2026-12-19).
NEW_ACCOUNT = "svc-maint"


def blank_form(key_path: str = "") -> dict[str, str]:
    return {**dict.fromkeys(FORM_FIELDS, ""), "port": "22", "python": "python3"} | {
        "user": NEW_ACCOUNT if key_path else "",
        "key_path": key_path,
        "auth": "key",
        "sudo": "nopasswd",
        "account": "new",
        "password_source": "prompt",
        "port_scan": "on",  # on unless turned off (plans/outside-port-scan-plan-2026-12-11.md)
    }


# The set-ups Add a server offers first, each with this machine's key (John, 2026-12-19,
# plans/server-setup-guide-plan-2026-12-19.md): each settles how a check signs in.
SETUPS: dict[str, dict[str, str]] = {
    "new-account": {"user": NEW_ACCOUNT, "auth": "key", "sudo": "nopasswd", "account": "new"},
    # The password is chosen on the server, as its commands run, and saved on its page after.
    "new-account-password": {
        "user": NEW_ACCOUNT,
        "auth": "key",
        "sudo": "password",
        "account": "new",
        "password_source": "saved",
    },
    # The account is someone else's to name, and its password is typed on the short form.
    "existing-account": {
        "user": "",
        "auth": "key",
        "sudo": "password",
        "account": "existing",
        "password_source": "saved",
    },
    "root": {"user": "root", "auth": "key", "sudo": "root", "account": "existing"},
}


def hidden_by(setup: str) -> set[str]:
    """What a set-up's short form keeps out of sight. A problem with one of these brings back the
    full form, so the list of problems never links to a box that isn't there."""
    hidden = {"auth", "key_path", "sudo", "account"}
    if setup != "existing-account":
        hidden.add("password_source")  # chosen on the short form only for an existing account
    return hidden | {"user"} if setup == "root" else hidden


def setup_form(setup: str, key_path: str) -> dict[str, str]:
    return blank_form(key_path) | SETUPS[setup]


def _percent(prior: float | None) -> str:
    return "" if prior is None else f"{prior * 100:.6g}"


def _shown(text: str) -> str:
    """A value as a form holds it: as it is, so that saving sends it back unchanged, unless it has
    characters that shouldn't reach a page. Those show escaped, and `_left_alone` keeps the stored
    value when the escaped form comes back."""
    if all(line.isprintable() for line in text.split("\n")):
        return text
    return str(visible(text, len(text) * 10 + 1))


def form_of(host: Host) -> dict[str, str]:
    return {
        "name": host.name,
        "address": _shown(host.address),
        "port": str(host.port),
        "user": _shown(host.user),
        "auth": host.auth,
        "key_path": _shown(host.key_path or ""),
        "sudo": host.sudo,
        "account": host.account,
        "password_source": host.password_source,
        "group": _shown(host.group or ""),
        "python": _shown(host.python),
        "web_roots": _shown("\n".join(host.web_roots or [])),
        "prior": _percent(host.prior),
        "port_scan": "on" if host.port_scan else "",
    }


def for_the_page(values: dict[str, str]) -> dict[str, Markup]:
    """Escaped here and marked so, since the pages' filter for server text would change the value:
    it doubles backslashes, flattens lines and cuts long text, and the form would save that."""
    return {field: escape(_shown(value)) for field, value in values.items()}


def form_values(post) -> dict[str, str]:
    """What was typed, to show again if it can't be used."""
    return {field: post.get(field, "") for field in FORM_FIELDS}


def _prior(text: str, kept: Host | None) -> float | None:
    if not text:
        return None
    if kept is not None and text == _percent(kept.prior):
        return kept.prior  # shown rounded: leaving it alone mustn't change it
    try:
        return float(text) / 100
    except ValueError:
        raise FormProblem(problems=[field_problem("prior", PLAIN["prior"])]) from None


def groups_for_the_page(groups: list[str]) -> list[Markup]:
    return [escape(_shown(group)) for group in groups]


def _left_alone(post, kept: Host | None, field: str) -> bool:
    """A browser sends a text box's line endings as CRLF, so that alone isn't a change."""
    return kept is not None and post.get(field, "").replace("\r\n", "\n") == form_of(kept)[field]


def _web_roots(post, kept: Host | None) -> list[str] | None:
    if _left_alone(post, kept, "web_roots"):
        return kept.web_roots  # including none at all, which the empty box also shows
    return [line.strip() for line in post.get("web_roots", "").splitlines() if line.strip()] or None


def host_from_form(post, kept: Host | None = None) -> Host:
    """A valid host, or FormProblem. Settings the form doesn't show stay as they are."""
    text = {field: post.get(field, "").strip() for field in FORM_FIELDS}
    # An old value with spaces around it stays exactly as it is unless someone changes it.
    for field in ("address", "user", "key_path", "group", "python"):
        if _left_alone(post, kept, field):
            text[field] = getattr(kept, field) or ""
    # Every problem at once, so fixing one doesn't only bring up the next: a value that can't be
    # used stands in with a usable one while the rest are checked.
    found: list[Problem] = []
    try:
        port = int(text["port"] or "22")
    except ValueError:
        found.append(field_problem("port", "type a number, usually 22"))
        port = 22
    if text["auth"] == "key" and not text["key_path"]:
        found.append(
            field_problem("key_path", "type the full path of the key file it logs in with")
        )
    try:
        prior = _prior(text["prior"], kept)
    except FormProblem as exc:
        found.extend(exc.problems)
        prior = None
    data = {
        **(kept.model_dump() if kept else {}),
        "name": kept.name if kept else text["name"],
        "address": text["address"],
        "port": port,
        "user": text["user"],
        "auth": text["auth"],
        "key_path": text["key_path"] or None,
        "sudo": text["sudo"],
        # Missing only from a form that doesn't show it, where it stays as it was.
        "account": text["account"] or (kept.account if kept else "new"),
        "password_source": text["password_source"] or "prompt",
        "group": text["group"] or None,
        "python": text["python"] or "python3",
        "web_roots": _web_roots(post, kept),
        "prior": prior,
        "port_scan": text["port_scan"] == "on",  # a box left unticked isn't sent at all
    }
    if data["auth"] != "agent":
        # Pasted for the agent's setup commands: not used again, unasked, if the agent comes back.
        data["agent_key"] = None
    try:
        host = Host.model_validate(data)
    except ValidationError as exc:
        found = _also(found, _problems(exc))
        # The other fields' own checks, on what was typed as it stands, so they're listed too.
        try:
            unchecked = Host.model_construct(**data)
            more = [
                field_problem(field, words) for field, words in new_host_problems(unchecked, kept)
            ]
            python = str(data["python"])
            if (kept is None or kept.python != python) and not _PYTHON.fullmatch(python):
                more.append(field_problem("python", PYTHON_WORDS))
        except Exception:  # noqa: BLE001 - what the model check found is still listed
            more = []
        raise FormProblem(problems=_also(found, more)) from None
    problems = new_host_problems(host, kept)
    if (kept is None or kept.python != host.python) and not _PYTHON.fullmatch(host.python):
        problems.append(("python", PYTHON_WORDS))
    found = _also(found, [field_problem(field, words) for field, words in problems])
    if found:
        raise FormProblem(problems=found)
    return host


def _also(found: list[Problem], more: list[Problem]) -> list[Problem]:
    """A field already found wrong isn't wrong again for what stood in for it."""
    seen = {problem.field for problem in found if problem.field}
    return [
        *found,
        *(problem for problem in more if not problem.field or problem.field not in seen),
    ]


def _problems(exc: ValidationError) -> list[Problem]:
    """Never the error's own text, which repeats what was typed."""
    said = []
    for error in exc.errors():
        field = str(error["loc"][0]) if error["loc"] else ""
        message = PLAIN.get(field) or str(error["msg"]).removeprefix("Value error, ")
        if error["type"] in ("missing", "string_type"):
            message = "this is needed"
        said.append(
            field_problem(field, message) if field in LABELS else Problem(message, "", field)
        )
    return said


def add(base: Path, host: Host, same_server: bool = False) -> None:
    """A name used before takes saying it's the same server: its old results and rules would be
    taken for this one's."""
    if not same_server and _used_before(base, host.name):
        words = (
            f"There are earlier results or whitelist rules for a server named {host.name}. If this"
            " is that same server, tick the box to say so. If not, give it another name, since new"
            " results would be compared with the old ones and those rules would hide its findings."
        )
        raise EarlierResults(problems=[Problem(words, "name")])
    taken = Problem(f"There's already a server named {host.name}.", "name")
    add_host(base, host, FormProblem(problems=[taken]))


def change(base: Path, name: str, post, version: str) -> dict[str, tuple[Any, Any]]:
    """Each setting that changed, as (old, new)."""
    kept = load_inventory(hosts_file(base)).get(name)
    meanwhile = (
        "Someone changed this server's settings since this page opened, so what you typed wasn't"
        " saved. These are its settings now."
    )
    if kept.version() != version:
        raise ChangedMeanwhile(meanwhile)
    try:
        return change_host(base, host_from_form(post, kept), version)
    except HostChangedMeanwhile:
        raise ChangedMeanwhile(meanwhile) from None


# What hides findings first: the record is cut at its limit, and only it names the person.
_RECORD_ORDER = ("group", "prior", "python", "address", "port", "user", "account", "sudo", "auth")
_LONGEST_RECORDED = 120


def recorded(field: str, value: Any) -> str:
    """Quoted, so a value can't pass for another clause, and short, so the rest still fits."""
    if value is None:
        return "none"
    if field == "prior":
        return f"{_percent(value)}%"
    if field == "port_scan":
        return "on" if value else "off"
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= _LONGEST_RECORDED else f"{text[:_LONGEST_RECORDED]}...(cut)"


def _in_record_order(fields) -> list[str]:
    return sorted(fields, key=lambda f: _RECORD_ORDER.index(f) if f in _RECORD_ORDER else 99)


def changes_in_words(changed: dict[str, tuple[Any, Any]]) -> str:
    if not changed:
        return "nothing changed"
    return "; ".join(
        f"{LABELS.get(field, field)}: {recorded(field, changed[field][0])}"
        f" to {recorded(field, changed[field][1])}"
        for field in _in_record_order(changed)
    )


def settings_in_words(host: Host) -> str:
    """Everything set on it that isn't the default, for the record of adding or removing it."""
    settings = host.model_dump(mode="json", exclude_defaults=True, exclude={"name"})
    return "; ".join(
        f"{LABELS.get(field, field)}: {recorded(field, settings[field])}"
        for field in _in_record_order(settings)
    )


# How asyncssh starts its message when the server takes none of the algorithms offered
# (checker/transport.py), or only a smaller group. Its other key exchange failures, such as a hash
# that doesn't match, can mean someone in between, so they don't get these words.
_NOTHING_SHARED = ("No matching ", "DH group size out of requested range")


def _why_not(cause: BaseException | None) -> str:
    """Fixed words: what a server says about itself isn't for the permanent record."""
    if isinstance(cause, TimeoutError):
        return "It didn't answer in time. Check its address and port, and that it's running."
    if isinstance(cause, socket.gaierror):
        return "That name can't be found. Check its address."
    if isinstance(cause, ConnectionRefusedError):
        return "It refused the connection. Check the port, and that SSH is running there."
    if isinstance(cause, asyncssh.KeyExchangeFailed) and str(cause).startswith(_NOTHING_SHARED):
        return (  # John, 2026-12-26
            "It's an SSH server, but it only accepts older security settings that this tool"
            " doesn't use. Update its SSH settings, then try again."
        )
    if isinstance(cause, asyncssh.Error):
        return "Something answered, but it didn't finish as an SSH server would. Check the port."
    return "It couldn't be reached. Check its address and port, and that it's running."


def ask_for_key(host: Host) -> HostKeyCheck:
    try:
        trusted_fingerprints(host)
    except (OSError, ValueError, asyncssh.Error):  # a damaged key line is a ValueError
        raise KeyUnavailable("The file of trusted keys on this machine can't be read.") from None
    if not _asking.acquire(blocking=False):
        raise KeyUnavailable("Other servers are being asked for their keys. Try again in a moment.")
    try:
        return asyncio.run(fetch_host_key(host))
    except TransportError as exc:
        raise KeyUnavailable(_why_not(exc.__cause__)) from None
    except (OSError, ValueError):  # an address that can't be a name, such as a..b
        raise KeyUnavailable("That address can't be used. Check it.") from None
    finally:
        _asking.release()


def _key_file_word(algorithm: str) -> str | None:
    if algorithm == "ssh-ed25519":
        return "ed25519"
    if algorithm.startswith("ecdsa-"):
        return "ecdsa"
    if algorithm.startswith(("ssh-rsa", "rsa-")):
        return "rsa"
    return None


def offer_of(check: HostKeyCheck) -> dict[str, Any]:
    """What the page may say about the key. The fingerprint only once it's known to be trusted."""
    word = _key_file_word(check.key_type)
    return {
        "status": check.status,
        "key_type": check.key_type,
        "command": f"ssh-keygen -lf /etc/ssh/ssh_host_{word}_key.pub" if word else ANY_KEY_COMMAND,
        "known": list(check.known_fingerprints),
        "fingerprint": check.fingerprint if check.status == "same" else "",
    }


def trust(host: Host, check: HostKeyCheck, pasted: str, replace: bool) -> bool:
    """Only the key the person has seen on the server, and a changed one only when they say so.
    Whether anything was written: a key already trusted needs nothing."""
    if check.status == "same":
        return False
    if len(pasted) > LONGEST_PASTE:
        raise FormProblem(
            problems=[Problem("That's too long to be what the command printed.", "pasted")]
        )
    found = _FINGERPRINT.findall(pasted)
    if not found:
        words = (
            "That doesn't contain a fingerprint. Paste the line the command printed, which has"
            " SHA256: in it."
        )
        raise FormProblem(problems=[Problem(words, "pasted")])
    if check.fingerprint not in found:
        words = (
            "That is not the key this server is offering, so it was not trusted. Either the command"
            " was run on a different server or for a different key file, or something between here"
            " and the server is pretending to be it. Don't go on until you know which."
        )
        raise FormProblem(problems=[Problem(words, "pasted")])
    if check.status == "changed" and not replace:
        words = "This replaces the key trusted before: tick the box to say you mean it."
        raise FormProblem(problems=[Problem(words, "replace")])
    try:
        trust_host_key(host, check, unchanged=True)
    except TrustedKeysChanged:
        raise FormProblem(
            "Someone else confirmed a key for this server just now, so this one wasn't saved."
            " Ask the server for its key again."
        ) from None
    except TransportError:
        raise FormProblem("This server's address can't go in the file of trusted keys.") from None
    return True
