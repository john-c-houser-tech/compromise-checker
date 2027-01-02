"""The `checker` command. Subcommands arrive with the features they drive."""

import argparse
import asyncio
import contextlib
import functools
import json
import os
import re
import signal
import sys
import threading
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

import pyrage
import yaml
from pydantic import ValidationError

from checker import __version__, family
from checker.advisor.keys import (
    KeySourceError,
    key_places,
    looks_like_anthropic_key,
    read_api_key,
)
from checker.analysis import load_events, parse_bundle, store_parsed
from checker.analysis_limit import Verifying, analyze
from checker.assess import prior_for
from checker.baseline import accept, changes, stopped_since, usable_bundles
from checker.checks import BANDS, CATEGORIES
from checker.collect import collect_hosts
from checker.credentials import password_for
from checker.database import DATABASE_ERRORS, check_database_url, configured_url
from checker.evidence import (
    READER_FAILED,
    Advisor,
    EvidenceError,
    Store,
    check_sidecar,
    config_file,
    database_file,
    file_sha256,
    initialise,
    judge,
    load_config,
    load_identity,
    mail_fingerprint,
    mail_key,
    mail_key_file,
    open_bundle,
    open_text,
    store_exists,
    store_unreadable,
)
from checker.inventory import (
    Host,
    home,
    hosts_file,
    inventory_transaction,
    load_inventory,
    new_host_problems,
)
from checker.official import run_clock, unfinished, unfinished_first, unreachable
from checker.purge import execute, expired_count, leftovers, parse_before
from checker.purge import plan as purge_plan
from checker.releases import ReleaseError
from checker.report import visible, write_report
from checker.scoring import percent
from checker.settings import (
    EXEC_RECORDS,
    HOME_TEXT,
    SETTABLE,
    advisor_question,
    change_host_packs,
    describe,
    key_source_words,
    packs_line,
    recipient,
    recipients,
    remove_host,
    value_of,
)
from checker.settings import change as change_setting
from checker.settings import message as setting_message
from checker.transport import TransportError, fetch_host_key, trust_host_key
from checker.whitelist import ExpectedAccount, WhitelistError, check_all
from checker.whitelist import for_host as whitelist_for_host
from checker.whitelist import load_with as whitelist_load_with
from checker.whitelist import other_sets as whitelist_other_sets
from checker.whitelist_review import compare as whitelist_compare
from checker.whitelist_review import stale as whitelist_stale


def cmd_hosts_add(args: argparse.Namespace) -> int:
    try:
        host = Host(
            name=args.name,
            address=args.address,
            port=args.port,
            user=args.user,
            auth=args.auth,
            key_path=args.key,
            sudo=args.sudo,
            password_source=args.password_source,
            group=args.group,
            python=args.python,
            web_roots=args.web_root,
            prior=args.prior,
            port_scan=not args.no_port_scan,
        )
        if problems := new_host_problems(host):
            raise ValueError("; ".join(f"{field}: {words}" for field, words in problems))
        with inventory_transaction() as inventory:
            inventory.add(host)
    except (ValidationError, ValueError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    print(f"Added {host.name} ({host.user}@{host.address}:{host.port}).")
    print(f"Next: `checker trust {host.name}` to check and accept its host key.")
    return 0


def cmd_hosts_list(args: argparse.Namespace) -> int:
    hosts = load_inventory().hosts
    if not hosts:
        print("No hosts yet. Add one with `checker hosts add`.")
        return 0
    for host in hosts:
        group = f"  [{host.group}]" if host.group else ""
        packs = f"  packs: {host.packs}" if host.packs else ""
        print(
            f"{host.name:20} {host.user}@{host.address}:{host.port}"
            f"  auth={host.auth} sudo={host.sudo}{group}{packs}"
        )
    return 0


def cmd_hosts_port_scan(args: argparse.Namespace) -> int:
    """Show whether a host's outside port scan is on, or turn it on or off (recorded:
    `checker config history`; checker.outside)."""
    from checker.settings import change_host_port_scan

    base = home()
    try:
        if args.state is not None:
            old, new = change_host_port_scan(base, args.name, args.state == "on")
            if old != new:
                print(f"{args.name}: port scan: {_on(old)} -> {_on(new)} (recorded).")
        host = load_inventory(hosts_file(base)).get(args.name)
    except KeyError as exc:
        print(f"checker: {exc.args[0]}", file=sys.stderr)
        return 2
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    print(f"{args.name}: port scan: {_on(host.port_scan)}")
    return 0


def _on(value: bool) -> str:
    return "on" if value else "off"


def cmd_hosts_packs(args: argparse.Namespace) -> int:
    """Show which threat packs apply to a host, or set its own rule
    (recorded: `checker config history`)."""
    from checker.packs.choice import choose, rule_for
    from checker.packs.choice import parse as parse_rule
    from checker.packs.store import in_force
    from checker.report import visible

    base = home()
    try:
        config = load_config(base)
        if args.rule is not None:
            rule = None if args.rule.strip() == "default" else args.rule
            old, new = change_host_packs(base, args.name, rule)
            if old != new:
                print(f"{args.name}: packs: {old or 'default'} -> {new or 'default'} (recorded).")
        inventory = load_inventory(hosts_file(base))
        inventory.get(args.name)
    except KeyError as exc:
        print(f"checker: {exc.args[0]}", file=sys.stderr)
        return 2
    except ValidationError as exc:
        print(f"checker: {exc.errors()[0]['msg'].removeprefix('Value error, ')}", file=sys.stderr)
        return 2
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    rule, source = rule_for(args.name, config, inventory)
    print(f"{args.name}: packs: {rule} ({source} setting)")
    packs, problems = in_force(base, config.packs.trusted_keys)
    applied, _ = choose(packs, rule, source)
    for pack in packs:
        state = "applied" if pack in applied else "held back"
        print(f"  {state}: {pack.id} v{pack.version}")
    named = set(parse_rule(rule)[1]) - {p.id for p in packs}
    for pack_id in sorted(named):
        print(f"  note: no pack {pack_id} is in force (yet): check its spelling")
    for problem in problems:
        print(f"checker: not usable: {visible(problem, 300)}", file=sys.stderr)
    return 0


from checker.credentials import SAVED_FILE, PasswordNotDeleted  # noqa: E402


def cmd_hosts_remove(args: argparse.Namespace) -> int:
    try:
        remove_host(home(), args.name)
    except KeyError as exc:
        print(f"checker: {exc.args[0]}", file=sys.stderr)
        return 2
    except PasswordNotDeleted as exc:
        print(
            f"checker: removed {args.name}, but its saved password couldn't be deleted"
            f" ({visible(str(exc), 200)}): delete its entry from {SAVED_FILE} in the tool's folder",
            file=sys.stderr,
        )
        return 1
    print(f"Removed {args.name}.")
    return 0


def cmd_trust(args: argparse.Namespace, ask: Callable[[str], str] = input) -> int:
    try:
        host = load_inventory().get(args.name)
    except KeyError as exc:
        print(f"checker: {exc.args[0]}", file=sys.stderr)
        return 2
    try:
        check = asyncio.run(fetch_host_key(host))
    except TransportError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1

    print(f"{host.name} ({host.address}:{host.port}) offers a {check.key_type} host key:")
    print(f"  {check.fingerprint}")
    if check.status == "same" and args.expect in (None, check.fingerprint):
        print("This key is already trusted. Nothing to do.")
        return 0
    if check.status == "changed":
        print("WARNING: this is NOT the key trusted before:", file=sys.stderr)
        for fingerprint in check.known_fingerprints:
            print(f"  previously {fingerprint}", file=sys.stderr)
        print(
            "A changed key can mean the server was rebuilt, or that someone is intercepting"
            " the connection. Confirm the new key with the server's administrator.",
            file=sys.stderr,
        )
        if not args.replace:
            print("Not changed. Re-run with --replace once you have confirmed it.", file=sys.stderr)
            return 1

    if args.expect:
        if args.expect != check.fingerprint:
            print(f"checker: fingerprint does not match --expect {args.expect}", file=sys.stderr)
            return 1
    else:
        print("Compare it with the server's own fingerprint, for example from")
        print("  ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub   (run on the server)")
        if ask("Trust this key? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Not trusted.")
            return 1
    trust_host_key(host, check)
    print(f"Trusted. {host.name} can now be checked.")
    return 0


def _advisor_choice(args: argparse.Namespace, ask: Callable[[str], str] | None) -> bool:
    """The advisor is an explicit choice (DESIGN.md §3.5): --advisor on|off,
    else asked when someone is there to answer, else off."""
    if args.advisor is not None:
        return args.advisor == "on"
    if ask is None:
        if not sys.stdin.isatty():
            return False
        ask = input
    print(advisor_question(args.advisor_redaction))
    try:
        answer = ask("Turn the AI advisor on? [y/N] ")
    except EOFError:
        print()
        return False
    return answer.strip().lower() in ("y", "yes")


def cmd_init(args: argparse.Namespace, ask: Callable[[str], str] | None = None) -> int:
    base = home()
    if config_file(base).exists():  # before asking anything
        print(f"checker: already set up ({config_file(base)}); nothing changed", file=sys.stderr)
        return 1
    try:
        advisor = Advisor(api_key_source=args.advisor_key_source, redaction=args.advisor_redaction)
    except ValidationError as exc:
        print(f"checker: {setting_message(exc, '--advisor-key-source')}", file=sys.stderr)
        return 2
    advisor.enabled = _advisor_choice(args, ask)
    try:
        config, identity_path = initialise(
            base,
            args.recipient,
            args.home_text,
            args.web_access_logs,
            args.exec_records,
            advisor,
            args.database,
            args.new_store,
        )
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    print(f"Set up in {base}.")
    print(f"Evidence is encrypted to: {config.recipients[0]}")
    if identity_path:
        print(f"The private key is in {identity_path}.")
        print("BACK IT UP somewhere safe and separate: without it, stored evidence")
        print("cannot be read, by you or anyone else.")
    else:
        print("Its private key is not on this machine; use --identity to read bundles.")
    for line in describe(config):
        print(line)
    print(f"Mail logs' addresses are fingerprinted with the mail key in {mail_key_file(base)};")
    print("keep it as private as the evidence key.")
    print("Change any of these later with `checker config set`.")
    print("Next: `checker hosts add`, then `checker trust`, then `checker collect`.")
    return 0


def cmd_config_show(args: argparse.Namespace) -> int:
    try:
        config = load_config(home())
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    for line in describe(config):
        print(line)
    print(f"Retention: {config.retention_days} days. Prior: {percent(config.prior)}.")
    print(f"Store: {'a PostgreSQL database' if config.database else 'a file beside the evidence'}.")
    print(packs_line(config))
    try:
        groups = {h.group for h in load_inventory().hosts}
    except (ValidationError, ValueError):
        groups = set(config.packs.group_apply)  # the inventory's trouble is said elsewhere
    for group in sorted(set(config.packs.group_apply) - groups):
        print(f"  note: no host is in group {group}, whose pack rule is set")
    print("Settable with `checker config set KEY VALUE`:")
    for key, setting in SETTABLE.items():
        print(f"  {key} = {json.dumps(value_of(config, key))}    ({setting.help})")
    return 0


def cmd_config_set(args: argparse.Namespace) -> int:
    try:
        old, new, config = change_setting(home(), args.key, args.value)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    except (OSError, *DATABASE_ERRORS) as exc:
        print(f"checker: {args.key} not changed: {exc}", file=sys.stderr)
        return 1
    if old == new:
        print(f"{args.key} is already {json.dumps(new)}. Nothing changed.")
        return 0
    print(f"{args.key}: {json.dumps(old)} -> {json.dumps(new)} (recorded).")
    if args.key == "advisor.enabled" and new:
        advisor = config.advisor
        print(advisor_question(advisor.redaction, recipients(advisor)))
    for line in describe(config):
        print(line)
    return 0


def cmd_config_history(args: argparse.Namespace) -> int:
    base = home()
    if not store_exists(base):
        print("checker: not set up yet: run `checker init`", file=sys.stderr)
        return 2
    store = Store(database_file(base))
    try:
        rows = store.config_changes()
    finally:
        store.close()
    if not rows:
        print("No settings changed since `checker init`.")
    for row in rows:
        print(
            f"{row['at']}  {row['operator']}@{row['controller']}  {row['setting']}:"
            f" {row['old']} -> {row['new']}"
        )
    return 0


def cmd_config_check_key(args: argparse.Namespace) -> int:
    """Read the advisor's API key from its source, as `checker advise` will,
    and say whether that worked. Sends nothing; never shows the key."""
    try:
        advisor = load_config(home()).advisor
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    sources = [("", advisor.api_key_source, advisor.api, key_places(advisor.api, advisor.base_url))]
    if advisor.fallback == "model":
        fallback = advisor.fallback_model
        sources.append(
            ("The fallback model's key: ", fallback.api_key_source, fallback.api,
             key_places(fallback.api, fallback.base_url, fallback=True))
        )  # fmt: skip
    for label, source, api, places in sources:
        if source == "none":
            print(f"{label}No key is used (api_key_source none). Nothing was sent.")
            continue
        print(f"{label}Reading the key from {key_source_words(source, places)}…")
        try:
            key = read_api_key(source, places)
        except KeySourceError as exc:
            print(f"checker: {exc}", file=sys.stderr)
            return 1
        print(f"A key was read ({len(key or '')} characters). Nothing was sent.")
        if api == "anthropic" and not label and not advisor.base_url:
            if not looks_like_anthropic_key(key or ""):
                print("It doesn't look like an Anthropic API key (they start with sk-ant-).")
    if not advisor.enabled:
        print("The advisor is off: `checker config set advisor.enabled on` to use it.")
    return 0


def cmd_mail_hash(args: argparse.Namespace) -> int:
    """How known addresses appear in collected mail logs (policy §7)."""
    base = home()
    try:
        load_config(base)
        key = mail_key(base)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    status = 0
    for address in args.addresses:
        try:
            print(f"{address}\t{mail_fingerprint(key, address)}")
        except ValueError as exc:
            print(f"checker: {exc}", file=sys.stderr)
            status = 2
    return status


def _select_hosts(args: argparse.Namespace) -> list[Host]:
    inventory = load_inventory()
    if args.all:
        return list(inventory.hosts)
    if args.group:
        return [host for host in inventory.hosts if host.group == args.group]
    return [inventory.get(name) for name in args.names]


def cmd_collect(args: argparse.Namespace) -> int:
    base = home()
    try:
        config = load_config(base)
        hosts = _select_hosts(args)
    except (EvidenceError, KeyError) as exc:
        print(f"checker: {exc.args[0] if isinstance(exc, KeyError) else exc}", file=sys.stderr)
        return 2
    if not hosts:
        print("checker: no hosts selected", file=sys.stderr)
        return 2
    outcomes = asyncio.run(
        collect_hosts(
            base,
            config,
            hosts,
            days=args.days,
            parallel=args.parallel,
            password_provider=password_for,
        )
    )
    for outcome in outcomes:
        note = f"  ({_shown(outcome.error)})" if outcome.error else ""
        print(f"{outcome.host:20} {outcome.status:12} {outcome.bundle_id or '-'}{note}")
    succeeded = len(outcomes) == len(hosts) and all(
        outcome.status in ("complete", "partial") and outcome.error is None for outcome in outcomes
    )
    _expired_notice(base)
    return 0 if succeeded else 1


def _inventory_for_priors():
    """The inventory, for hosts' priors; an invalid one is an error the
    operator can read, not a traceback."""
    try:
        return load_inventory()
    except (ValidationError, ValueError) as exc:
        raise EvidenceError(f"the inventory ({hosts_file()}) is invalid: {exc}") from None


def cmd_whitelist_check(args: argparse.Namespace) -> int:
    """Every file valid; with a host, its merged set, widest layer last."""
    base = home()
    try:
        inventory = _inventory_for_priors()
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    errors = check_all(base, inventory)
    for error in errors:
        print(f"checker: {error}", file=sys.stderr)
    if errors:
        return 1
    if not args.host:
        print("Every whitelist file is valid.")
        return 0
    try:
        merged = _whitelist_for(base, args.host, inventory)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    if merged is None or not (merged.rules or merged.windows):
        print(f"No whitelist rules or maintenance windows apply to {args.host}.")
    if merged is None:
        return 0
    today = datetime.now(UTC).date()
    for placed in merged.rules:
        rule = placed.rule
        expired = rule.expires != "never" and rule.expires < today
        if isinstance(rule, ExpectedAccount):
            folder = rule.home or f"/home/{rule.account}"
            print(
                f"{placed.layer:20} {rule.id:30} expected new account {rule.account} ({folder}),"
                f" made in window {rule.during}"
                + (f" EXPIRED {rule.expires}" if expired else f" until {rule.expires}")
            )
            print(f"{'':20} {rule.reason}  ({rule.owner})")
            continue
        fields = ", ".join(f"{k}={v}" for k, v in rule.match.entity_fields().items())
        print(
            f"{placed.layer:20} {rule.id:30} {rule.match.check}"
            + (f"/{rule.match.variant}" if rule.match.variant else "")
            + (f" [{fields}]" if fields else " [broad]")
            + (f" EXPIRED {rule.expires}" if expired else f" until {rule.expires}")
        )
        print(f"{'':20} {rule.reason}  ({rule.owner})")
    for placed in merged.windows:
        window = placed.rule
        expired = window.expires != "never" and window.expires < today
        when = (
            f"every {','.join(window.every)} {window.start_time}-{window.end_time}"
            f" {window.tz or 'UTC'}"
            if window.every
            else f"{window.start.isoformat()} to {window.end.isoformat()}"
        )
        print(
            f"{placed.layer:20} {window.id:30} maintenance {when}"
            + (f" EXPIRED {window.expires}" if expired else f" until {window.expires}")
        )
        print(f"{'':20} {window.reason}  ({window.owner})")
    for item in merged.disabled:
        print(f"{item['by']:20} switched off {item['id']}: {item['reason']}  ({item['owner']})")
    return 0


def cmd_whitelist_test(args: argparse.Namespace) -> int:
    """A proposed file against the host's stored analyses in the retention
    period: the score before and after, and what it would hide or reveal.
    Nothing is saved."""
    base = home()
    store = Store(database_file(base))
    try:
        config = load_config(base)
        identity = _identity(args, base)
        inventory = _inventory_for_priors()
        entry = next((h for h in inventory.hosts if h.name == args.host), None)
        group = entry.group if entry else None
        try:
            current = _whitelist_for(base, args.host, inventory)
        except EvidenceError as exc:
            # Testing the fix for a broken file must still work.
            print(f"Note: the current set is invalid ({exc}); comparing with no whitelist.")
            current = None
        try:
            proposed = whitelist_load_with(base, args.host, group, args.layer, Path(args.file))
        except WhitelistError as exc:
            raise EvidenceError(f"the proposed file: {exc}") from None
        since = datetime.now(UTC) - timedelta(days=config.retention_days)
        results = whitelist_compare(store, args.host, identity, current, proposed, since)
    except (pyrage.DecryptError, OSError) as exc:
        print(f"checker: can't read the stored analyses: {exc}", file=sys.stderr)
        return 1
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    if not results:
        print(f"No scored analyses of {args.host} in the last {config.retention_days} days.")
        return 0
    changed = 0
    for r in results:
        if r.get("skipped"):
            print(f"{r['bundle']}  skipped: {r['skipped']} (run checker analyze first)")
            continue
        (p0, b0), (p1, b1) = r["before"], r["after"]
        moved = r["hidden"] or r["revealed"] or r["rebanded"]
        changed += bool(moved)
        print(f"{r['bundle']}  {percent(p0)} {b0} -> {percent(p1)} {b1}")
        for line in r["hidden"]:
            print(f"  would hide     {line}")
        for line in r["revealed"]:
            print(f"  would reveal   {line}")
        for line in r["rebanded"]:
            print(f"  would reband   {line}")
    compared = sum(1 for r in results if not r.get("skipped"))
    print(f"{changed} of {compared} analyses would change. Nothing was saved.")
    return 0


def _days(text: str) -> int:
    try:
        days = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("a whole number of days") from None
    if not 1 <= days <= 36500:
        raise argparse.ArgumentTypeError("between 1 and 36500")
    return days


def cmd_whitelist_stale(args: argparse.Namespace) -> int:
    """Rules no recent analysis needed, and rules expired or expiring."""
    base = home()
    store = Store(database_file(base))
    try:
        identity = _identity(args, base)
        inventory = _inventory_for_priors()
        sets = {h.name: _whitelist_for(base, h.name, inventory) for h in inventory.hosts}
        sets |= whitelist_other_sets(base, inventory)
        found = whitelist_stale(store, identity, sets, args.days)
    except (pyrage.DecryptError, OSError) as exc:
        print(f"checker: can't read the stored analyses: {exc}", file=sys.stderr)
        return 1
    except (EvidenceError, WhitelistError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    headings = {
        "stale": f"No match in the last {args.days} days",
        "expired": "Expired (no longer applied)",
        "expiring": "Expiring within 30 days",
    }
    for kind, heading in headings.items():
        print(f"{heading}:")
        for line in found[kind] or ["none"]:
            print(f"  {line}")
    return 0


def _whitelist_for(base: Path, host: str, inventory):
    """A host's merged whitelist; an invalid file stops the analysis, with
    the file and line (DESIGN.md §9: never analyse with a broken set)."""
    try:
        return whitelist_for_host(base, host, inventory)
    except WhitelistError as exc:
        raise EvidenceError(f"whitelist: {exc}") from None


def _identity(args: argparse.Namespace, base: Path):
    path = args.identity or load_config(base).identity_file
    if not path:
        raise EvidenceError("no evidence key here; pass --identity PATH")
    return load_identity(Path(path))


def cmd_bundle_list(args: argparse.Namespace) -> int:
    store = Store(database_file(home()))
    rows = store.bundles(args.host)
    store.close()
    if not rows:
        print("No bundles yet.")
    for row in rows:
        print(f"{row['id']:48} {row['status']:10} {row['plaintext_bytes']:>12,} bytes")
    return 0


# Printable but blank, or drawn onto the character before: shown escaped too.
_UNSEEN = frozenset("\u115f\u1160\u3164\uffa0\u2800")


def _shown(value: object) -> str:
    """Text from a server, for the terminal: anything that isn't printable
    (control and escape characters, direction marks, lone surrogates), blank
    letters and combining marks shown as escapes, and a backslash doubled so
    no text can pass for an escape (GHSA-fx89-rw83-qx2q)."""
    return "".join(
        "\\\\"
        if c == "\\"
        else c
        if c.isprintable() and c not in _UNSEEN and unicodedata.category(c) not in ("Mn", "Me")
        else c.encode("unicode_escape").decode("ascii")
        for c in str(value)
    )


def cmd_bundle_show(args: argparse.Namespace) -> int:
    base = home()
    store = Store(database_file(base))
    try:
        row = store.bundle(args.bundle)
        identity = _identity(args, base)
        problem = open_text(row["problem"], identity)
        if (problem or "").startswith(READER_FAILED):
            # What stopped its reader, which has a memory limit of its own, could take all this
            # machine's memory here: said, not read again.
            print(f"Bundle     {row['id']}")
            print(f"Status     {row['status']}")
            print(f"Problem    {_shown(problem)}")
            print("Its reader stopped on this collection, so its content isn't read here.")
            return 0
        observer = open_bundle(Path(row["path"]), identity)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    observer.status()
    store.custody(row["id"], "viewed")
    store.close()
    summary = observer.summary
    manifest, trailer = summary.manifest or {}, summary.trailer or {}
    host = manifest.get("host", {})
    print(f"Bundle     {row['id']}")
    print(f"Status     {row['status']}")
    if problem:
        print(f"Problem    {_shown(problem)}")
    print(
        f"Host       {_shown(host.get('hostname'))}  {_shown(host.get('os_pretty_name'))}"
        f"  {_shown(host.get('kernel'))}"
    )
    print(
        f"Collector  {_shown(manifest.get('collector_version'))}  sha256 {row['collector_sha256']}"
    )
    print(f"Started    {_shown(manifest.get('started_at'))}  ({trailer.get('duration_seconds')} s)")
    for name, result in (trailer.get("modules") or {}).items():
        print(f"  module {_shown(name):16} {result['status']:8} {result['seconds']} s")
    for source in summary.as_dict()["sources"]:
        flags = []
        if source.get("truncated"):
            flags.append(f"truncated ({_shown(source.get('truncated_reason'))})")
        if source.get("masked"):
            masked = ", ".join(f"{_shown(k)} {v}" for k, v in source["masked"].items())
            flags.append(f"masked: {masked}")
        if source.get("error"):
            flags.append(f"error: {_shown(source['error'])}")
        extra = f"  [{'; '.join(flags)}]" if flags else ""
        size = "unknown size" if source.get("bytes") is None else f"{source['bytes']:,} bytes"
        print(f"  source {_shown(source.get('name'))}  {size}{extra}")
    for error in summary.errors:
        print(f"  error  {_shown(error['module'])}: {_shown(error['message'])}")
    for kind, count in summary.dropped.items():
        print(f"  ({count} more {kind.replace('_', ' ')} not listed)")
    return 0


def cmd_bundle_verify(args: argparse.Namespace) -> int:
    base = home()
    store = Store(database_file(base))
    try:
        row = store.bundle(args.bundle)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    path = Path(row["path"])
    checks: list[tuple[str, bool]] = []
    try:
        actual = file_sha256(path)
    except OSError as exc:  # missing, unreadable, a directory: a failed check, not a crash
        actual = None
        checks.append((f"encrypted file readable ({type(exc).__name__})", False))
    else:
        checks.append(
            ("encrypted file matches its recorded hash", actual == row["ciphertext_sha256"])
        )
    checks.extend(check_sidecar(path.with_suffix(".json"), row))
    identity = None
    if args.identity or load_config(base).identity_file:
        try:
            identity = _identity(args, base)
        except EvidenceError as exc:
            # A key was asked for but couldn't be used: that's a failure, not
            # a quiet downgrade to checking hashes only.
            checks.append((f"evidence key loaded ({exc})", False))
    else:
        print("note: no evidence key here, so the content was not checked")
    problem = None
    if identity is not None:
        try:
            problem = open_text(row["problem"], identity)
        except (EvidenceError, UnicodeDecodeError) as exc:
            checks.append((f"recorded problem decrypts ({type(exc).__name__})", False))
            identity = None
    if identity is not None and (problem or "").startswith(READER_FAILED):
        # Its reader stopped (failed, ran out, or was stopped): the bundle may
        # be cut off, and its content can't show the status it was given.
        # Always recorded as broken, so that much is checked.
        print(f"note: {_shown(problem)}, so the content was not checked")
        checks.append(
            ("recorded status is broken, as its reader failed", row["status"] == "broken")
        )
    elif identity is not None and actual is not None:
        try:
            observer = open_bundle(path, identity)
            session = json.loads(open_text(row["session"], identity) or "{}")
            status, _ = judge(
                observer.status(),
                observer.summary.manifest,
                row["run_id"],
                session.get("exit_status"),
            )
            checks.append(
                (
                    "decrypted content matches its recorded hash",
                    observer.sha256.hexdigest() == row["plaintext_sha256"],
                )
            )
            checks.append(("content gives the recorded status", status == row["status"]))
        except EvidenceError as exc:
            checks.append((f"decrypts ({exc})", False))
    for label, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'}  {label}")
    passed = all(ok for _, ok in checks)
    store.custody(row["id"], "verified", {"passed": passed, "checks": dict(checks)})
    store.close()
    print("Verified." if passed else "Verification FAILED.")
    return 0 if passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="checker",
        description="Read-only compromise checker for RHEL and Ubuntu servers.",
    )
    parser.add_argument("--version", action="version", version=f"checker {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    hosts = commands.add_parser("hosts", help="manage the inventory of hosts")
    hosts_commands = hosts.add_subparsers(dest="hosts_command", metavar="ACTION", required=True)

    add = hosts_commands.add_parser("add", help="add a host")
    add.add_argument("name", help="a short name for the host, e.g. web01")
    add.add_argument("--address", required=True, help="hostname or IP address")
    add.add_argument("--port", type=int, default=22)
    add.add_argument("--user", required=True, help="the account to log in as")
    add.add_argument("--auth", choices=["agent", "key", "password"], default="agent")
    add.add_argument("--key", help="private key file, with --auth key")
    add.add_argument(
        "--sudo",
        choices=["root", "nopasswd", "password"],
        default="nopasswd",
        help="root: log in as root; nopasswd: sudo without a password; password: sudo asks",
    )
    add.add_argument("--password-source", choices=["prompt", "keyring"], default="prompt")
    add.add_argument("--group", help="a group name, e.g. web")
    add.add_argument("--python", default="python3", help="the interpreter on the host")
    add.add_argument(
        "--web-root",
        action="append",
        metavar="DIR",
        help=(
            "a web root to list for web shells (repeatable); replaces the defaults"
            " /var/www, /srv/www, /srv/http and /usr/share/nginx/html"
        ),
    )
    add.add_argument(
        "--prior",
        type=float,
        help=(
            "this host's prior probability of compromise, e.g. 0.05"
            " (default: its group's, else the configuration's)"
        ),
    )
    add.add_argument(
        "--no-port-scan",
        action="store_true",
        help=(
            "don't try every TCP port of the host from here before each check (on by default;"
            " a scan can set off an intrusion detection system on the way)"
        ),
    )
    add.set_defaults(handler=cmd_hosts_add)

    scanning = hosts_commands.add_parser(
        "port-scan",
        help="show whether a host's ports are tried from here before each check, or turn it"
        " on or off",
    )
    scanning.add_argument("name")
    scanning.add_argument("state", nargs="?", choices=["on", "off"])
    scanning.set_defaults(handler=cmd_hosts_port_scan)

    choosing = hosts_commands.add_parser(
        "packs", help="show which threat packs apply to a host, or set its rule"
    )
    choosing.add_argument("name")
    choosing.add_argument(
        "rule",
        nargs="?",
        help="all, none, 'only: ID, ...', 'except: ID, ...', or default (its group's or the"
        " configuration's)",
    )
    choosing.set_defaults(handler=cmd_hosts_packs)

    hosts_commands.add_parser("list", help="list hosts").set_defaults(handler=cmd_hosts_list)

    remove = hosts_commands.add_parser("remove", help="remove a host")
    remove.add_argument("name")
    remove.set_defaults(handler=cmd_hosts_remove)

    trust = commands.add_parser("trust", help="check and accept a host's SSH host key")
    trust.add_argument("name")
    trust.add_argument("--expect", metavar="SHA256:…", help="accept only this fingerprint")
    trust.add_argument("--replace", action="store_true", help="replace a changed key")
    trust.set_defaults(handler=cmd_trust)

    init = commands.add_parser("init", help="set up: evidence key, database, configuration")
    init.add_argument(
        "--database",
        metavar="POSTGRESQL_ADDRESS",
        help="keep the store in PostgreSQL (docs/postgres.md), not a file; no password in it",
    )
    init.add_argument(
        "--new-store",
        action="store_true",
        help="start an empty store though evidence is here: it won't list that evidence",
    )
    init.add_argument(
        "--recipient",
        metavar="AGE_PUBLIC_KEY",
        help="encrypt evidence to this key (its private half kept elsewhere)",
    )
    init.add_argument(
        "--home-text",
        choices=sorted(HOME_TEXT),
        default="off",
        help=(
            "also collect the masked text of start-up files and user units in home"
            " directories: off (hashes only, the default), privileged (root, service"
            " and administrator accounts) or all"
        ),
    )
    init.add_argument(
        "--web-access-logs",
        action="store_true",
        help=(
            "also collect web servers' access logs (visitors' requests), masked; error"
            " logs are always collected"
        ),
    )
    init.add_argument(
        "--exec-records",
        choices=sorted(EXEC_RECORDS),
        default="web",
        help=(
            "whose program starts to collect from the audit log: web (the web server's"
            " accounts, the default), privileged (also root, service and administrator"
            " accounts) or all"
        ),
    )
    init.add_argument(
        "--advisor",
        choices=["on", "off"],
        help=(
            "turn the optional AI advisor on or off (policy §9); without it, `init` asks"
            " when run in a terminal, and leaves it off otherwise"
        ),
    )
    init.add_argument(
        "--advisor-key-source",
        default="env",
        metavar="SOURCE",
        help=(
            "where the advisor's API key comes from: env (ANTHROPIC_API_KEY, the default),"
            " keyring, or command:<command> that prints it"
        ),
    )
    init.add_argument(
        "--advisor-redaction",
        choices=["pseudonymize", "strict", "none"],
        default="pseudonymize",
        help="what the advisor's requests may contain (default pseudonymize)",
    )
    init.set_defaults(handler=cmd_init)

    configuring = commands.add_parser("config", help="show or change settings after init")
    config_commands = configuring.add_subparsers(
        dest="config_command", metavar="ACTION", required=True
    )
    config_commands.add_parser("show", help="the settings, in words").set_defaults(
        handler=cmd_config_show
    )
    setting = config_commands.add_parser(
        "set",
        help="change a setting (recorded)",
        description=(
            "Change one setting, validated and recorded. config.yaml is written back"
            " whole, so comments added to it by hand are lost. A value starting with"
            " '-' goes after '--': checker config set KEY -- VALUE."
        ),
    )
    setting.add_argument(
        "key", metavar="KEY", help=", ".join(SETTABLE) + ", packs.group_apply.GROUP"
    )
    setting.add_argument("value")
    setting.set_defaults(handler=cmd_config_set)
    config_commands.add_parser(
        "history", help="every setting changed since init: who, when, old and new"
    ).set_defaults(handler=cmd_config_history)
    config_commands.add_parser(
        "check-key", help="read the advisor's API key from its source (sends nothing)"
    ).set_defaults(handler=cmd_config_check_key)

    collect = commands.add_parser("collect", help="collect evidence from hosts")
    which = collect.add_mutually_exclusive_group(required=True)
    which.add_argument("names", nargs="*", default=[], help="host names")
    which.add_argument("--group", help="every host in this group")
    which.add_argument("--all", action="store_true", help="every host in the inventory")
    collect.add_argument("--days", type=int, default=30, help="look-back window (default 30)")
    collect.add_argument("--parallel", type=int, default=5, help="hosts at a time (default 5)")
    collect.set_defaults(handler=cmd_collect)

    hashing = commands.add_parser(
        "mail-hash", help="show how known email addresses appear in collected mail logs"
    )
    hashing.add_argument("addresses", nargs="+", help="email addresses (or bare local names)")
    hashing.set_defaults(handler=cmd_mail_hash)

    bundle = commands.add_parser("bundle", help="list, show and verify stored evidence")
    bundle_commands = bundle.add_subparsers(dest="bundle_command", metavar="ACTION", required=True)
    listing = bundle_commands.add_parser("list", help="list bundles")
    listing.add_argument("--host")
    listing.set_defaults(handler=cmd_bundle_list)
    for name, handler, text in (
        ("show", cmd_bundle_show, "decrypt and summarise a bundle (no content shown)"),
        ("verify", cmd_bundle_verify, "check a bundle's hashes and content"),
    ):
        action = bundle_commands.add_parser(name, help=text)
        action.add_argument("bundle", help="bundle id")
        action.add_argument("--identity", help="the evidence private key file")
        action.set_defaults(handler=handler)
    events = commands.add_parser("events", help="parse a bundle into events and list them")
    events.add_argument("bundle", help="bundle id")
    events.add_argument("--type", help="only events whose type starts with this, e.g. ssh.")
    events.add_argument("--own", action="store_true", help="include this tool's own session")
    events.add_argument("--reparse", action="store_true", help="parse again even if stored")
    events.add_argument("--identity", help="the evidence private key file")
    events.set_defaults(handler=cmd_events)
    analysing = commands.add_parser(
        "analyze", help="run the checks on a host's latest bundle and list the findings"
    )
    target = analysing.add_mutually_exclusive_group(required=True)
    target.add_argument("host", nargs="?")
    target.add_argument("--all", action="store_true", help="every host with a usable bundle")
    analysing.add_argument("--bundle", help="this bundle rather than the host's latest")
    analysing.add_argument("--info", action="store_true", help="also list informational findings")
    analysing.add_argument(
        "--suppressed", action="store_true", help="also list findings the whitelist suppressed"
    )
    analysing.add_argument("--identity", help="the evidence private key file")
    analysing.set_defaults(handler=cmd_analyze)
    reporting = commands.add_parser(
        "report", help="write the confidential report, HTML or PDF, for hosts' latest bundles"
    )
    chosen = reporting.add_mutually_exclusive_group(required=True)
    chosen.add_argument("host", nargs="?")
    chosen.add_argument("--all", action="store_true", help="every host with a usable bundle")
    chosen.add_argument(
        "--open",
        nargs="?",
        const="",
        metavar="FILE",
        help="show a report in the browser (default: the newest), served from memory",
    )
    reporting.add_argument("--bundle", help="this bundle rather than the host's latest")
    reporting.add_argument(
        "--output", help="the file to write (default: reports/ in the home; ends in .FORMAT.age)"
    )
    reporting.add_argument(
        "--plain", action="store_true", help="write it plain, not encrypted (to hand it on)"
    )
    reporting.add_argument(
        "--format",
        choices=("html", "pdf", "json"),
        default="html",
        help="html (the default), pdf, or json for SIEMs and tickets",
    )
    reporting.add_argument("--identity", help="the evidence private key file")
    reporting.set_defaults(handler=cmd_report)

    fleet_view = commands.add_parser(
        "fleet", help="every host's latest result, most worrying first, and what changed"
    )
    fleet_view.add_argument("--group", help="only this group's hosts")
    fleet_view.add_argument("--identity", help="the evidence private key file")
    fleet_view.set_defaults(handler=cmd_fleet)

    store_parser = commands.add_parser("store", help="where the store is kept")
    store_commands = store_parser.add_subparsers(
        dest="store_command", metavar="ACTION", required=True
    )
    moving = store_commands.add_parser(
        "move", help="move the store from its file to PostgreSQL (docs/postgres.md)"
    )
    moving.add_argument("--to", required=True, metavar="POSTGRESQL_ADDRESS")
    moving.add_argument("--yes", action="store_true", help="delete the old file without asking")
    moving.set_defaults(handler=cmd_store_move)
    web = commands.add_parser("web", help="run the web interface (needs the `web` extra)")
    web.add_argument("--bind", default="127.0.0.1:8088", help="address and port to listen on")
    web.add_argument("--public-url", help="the address people use, behind a proxy")
    web.add_argument("--tls-cert", help="certificate file, to serve https directly")
    web.add_argument("--tls-key", help="its private key file")
    web.set_defaults(handler=cmd_web)
    web_setup_link = commands.add_parser(
        "web-setup-link", help="make a new one-time link for the first web interface account"
    )
    web_setup_link.add_argument(
        "--address", default="http://127.0.0.1:8088", help="the address people use for the page"
    )
    web_setup_link.set_defaults(handler=cmd_web_setup_link)
    update = commands.add_parser(
        "update",
        help="get a newer release ready and ask the update service to install it (installed"
        " machines; run as the tool's account)",
    )
    update.add_argument("version", nargs="?", help="the version to get; default: the newest")
    update.add_argument(
        "--from", dest="source", type=Path, help="a folder holding the release, instead of GitHub"
    )
    update.add_argument("--check", action="store_true", help="only say what the newest version is")
    update.set_defaults(handler=cmd_update)
    web_password = commands.add_parser(
        "web-password", help="set a new password for a web interface account"
    )
    web_password.add_argument("username")
    web_password.set_defaults(handler=cmd_web_password)
    web_two_factor_off = commands.add_parser(
        "web-two-factor-off",
        help="turn off two-factor sign-in for a web account that lost its phone and recovery codes",
    )
    web_two_factor_off.add_argument("username")
    web_two_factor_off.set_defaults(handler=cmd_web_two_factor_off)
    changed = commands.add_parser(
        "changes", help="what changed on a host since its previous bundle and its baseline"
    )
    changed.add_argument("host")
    changed.add_argument("--bundle", help="this bundle rather than the host's latest")
    changed.add_argument("--all", action="store_true", help="list every item, not the first 20")
    changed.add_argument("--identity", help="the evidence private key file")
    changed.set_defaults(handler=cmd_changes)
    baseline = commands.add_parser("baseline", help="show or accept a host's baseline")
    baseline_commands = baseline.add_subparsers(
        dest="baseline_command", metavar="ACTION", required=True
    )
    show = baseline_commands.add_parser("show", help="a host's baselines, oldest first")
    show.add_argument("host")
    show.add_argument("--identity", help="the evidence private key file (to show reasons)")
    show.set_defaults(handler=cmd_baseline_show)
    accepting = baseline_commands.add_parser(
        "accept", help="make a reviewed bundle (by default the latest) the host's baseline"
    )
    accepting.add_argument("host")
    accepting.add_argument("--reason", required=True, help="why the change is accepted")
    accepting.add_argument("--bundle", help="this bundle rather than the host's latest")
    accepting.add_argument("--identity", help="the evidence private key file")
    accepting.set_defaults(handler=cmd_baseline_accept)
    packing = commands.add_parser("packs", help="threat packs (DESIGN.md §10)")
    pack_commands = packing.add_subparsers(dest="packs_command", metavar="ACTION", required=True)
    checking_pack = pack_commands.add_parser(
        "check", help="validate a pack file, without trusting or adding it"
    )
    checking_pack.add_argument("file", help="the pack's YAML file")
    checking_pack.set_defaults(handler=cmd_packs_check)
    adding_pack = pack_commands.add_parser(
        "add", help="check a pack's signature and content, and put it in force"
    )
    adding_pack.add_argument("file", help="the pack's YAML file")
    adding_pack.add_argument("--signature", help="its minisign signature (default: FILE.minisig)")
    adding_pack.set_defaults(handler=cmd_packs_add)
    listing_packs = pack_commands.add_parser("list", help="the packs in force, and retired ones")
    listing_packs.add_argument("--retired", action="store_true", help="also the retired ones")
    listing_packs.set_defaults(handler=cmd_packs_list)
    showing_pack = pack_commands.add_parser("show", help="what a pack in force says")
    showing_pack.add_argument("id", help="the pack's id")
    showing_pack.set_defaults(handler=cmd_packs_show)
    retiring_pack = pack_commands.add_parser("retire", help="take a pack out of use (it is kept)")
    retiring_pack.add_argument("id", help="the pack's id")
    retiring_pack.add_argument("--reason", required=True, help="why, for the record")
    retiring_pack.set_defaults(handler=cmd_packs_retire)
    keying = pack_commands.add_parser("keys", help="the keys trusted to sign packs")
    key_commands = keying.add_subparsers(dest="keys_command", metavar="ACTION")
    keying.set_defaults(handler=cmd_packs_keys)
    adding_keys = key_commands.add_parser(
        "add", help="put a newer NouriLoop key list in force (air-gapped sites)"
    )
    adding_keys.add_argument("file", help="keys.yaml")
    adding_keys.add_argument("--signature", help="its signature (default: FILE.minisig)")
    adding_keys.set_defaults(handler=cmd_packs_keys_add)
    pulling = pack_commands.add_parser(
        "pull", help="download new packs and a newer key list, verified before they are kept"
    )
    pulling.add_argument("--source", help="this https:// address instead of packs.source")
    pulling.set_defaults(handler=cmd_packs_pull)
    indexing = pack_commands.add_parser(
        "index", help="write a packs repository's index.yaml, for signing by hand (maintainers)"
    )
    indexing.add_argument("directory", help="the repository, with packs/<id>/PACK.yaml")
    indexing.add_argument("--serial", type=int, help="its serial (default: the last one's + 1)")
    indexing.add_argument(
        "--withdraw",
        action="append",
        default=[],
        metavar="ID=REASON",
        help="withdraw a pack: pulls retire it (repeatable; earlier withdrawals are kept)",
    )
    indexing.add_argument(
        "--forget",
        action="append",
        default=[],
        metavar="ID",
        help="drop an earlier withdrawal from the index (a site that never pulled keeps it)",
    )
    indexing.set_defaults(handler=cmd_packs_index)
    trusting = pack_commands.add_parser("trust", help="your organization's own pack keys")
    trust_commands = trusting.add_subparsers(dest="trust_command", metavar="ACTION", required=True)
    trust_add = trust_commands.add_parser("add", help="trust a key for your private packs")
    trust_add.add_argument("name", help="a name for it")
    trust_add.add_argument("key", help="its minisign public key file (.pub)")
    trust_add.set_defaults(handler=cmd_packs_trust_add)
    trust_remove = trust_commands.add_parser(
        "remove", help="stop trusting a key; packs it signed are retired"
    )
    trust_remove.add_argument("name")
    trust_remove.set_defaults(handler=cmd_packs_trust_remove)

    whitelisting = commands.add_parser("whitelist", help="check the whitelist files")
    whitelist_commands = whitelisting.add_subparsers(
        dest="whitelist_command", metavar="ACTION", required=True
    )
    checking = whitelist_commands.add_parser(
        "check", help="validate every whitelist file; with a host, show its merged rules"
    )
    checking.add_argument("host", nargs="?")
    checking.set_defaults(handler=cmd_whitelist_check)
    testing = whitelist_commands.add_parser(
        "test", help="what a proposed whitelist file would hide or reveal, on stored analyses"
    )
    testing.add_argument("host")
    testing.add_argument("--file", required=True, help="the proposed file")
    testing.add_argument(
        "--as",
        dest="layer",
        choices=["host", "group", "global"],
        default="host",
        help="which of the host's files it would replace (default: the host's)",
    )
    testing.add_argument("--identity", help="the evidence private key file")
    testing.set_defaults(handler=cmd_whitelist_test)
    staling = whitelist_commands.add_parser(
        "stale", help="rules that matched nothing lately, and rules expired or expiring"
    )
    staling.add_argument(
        "--days", type=_days, default=90, help="how far back, 1 to 36500 (default 90)"
    )
    staling.add_argument("--identity", help="the evidence private key file")
    staling.set_defaults(handler=cmd_whitelist_stale)
    advising = commands.add_parser(
        "advise", help="ask the optional AI advisor about a host's latest analysis"
    )
    advising.add_argument("host", nargs="?")
    advising.add_argument(
        "--all",
        action="store_true",
        help=(
            "every host with a usable bundle, asking once for the whole run; explanations"
            " of quiet hosts use advisor.triage_model when it is set"
        ),
    )
    advising.add_argument(
        "--show",
        action="store_true",
        help="print the request exactly as it would be sent; send nothing",
    )
    advising.add_argument(
        "--role",
        choices=["explain", "whitelist", "coverage", "remediation"],
        default="explain",
        help=(
            "explain the analysis (default), propose whitelist rules for a person to review,"
            " suggest settings and host configuration for better coverage, or advise on"
            " remediation"
        ),
    )
    advising.add_argument(
        "--yes",
        action="store_true",
        help="send even above advisor.max_cost_per_run, without asking",
    )
    advising.add_argument(
        "--redaction",
        choices=["pseudonymize", "strict", "none"],
        help="preview another redaction mode than the configured one",
    )
    advising.add_argument(
        "--from-web-page",
        action="store_true",
        help="how the web interface asks: prints only how it went, on standard error",
    )
    advising.add_argument("--bundle", help="a given bundle instead of the latest")
    advising.add_argument("--identity", help="the evidence private key file")
    advising.set_defaults(handler=cmd_advise)
    purging = commands.add_parser(
        "purge", help="delete stored evidence for a host, before a date, or past retention"
    )
    purging.add_argument("host", nargs="?", help="only this host (alone: all of its evidence)")
    purging.add_argument("--before", metavar="DATE", help="bundles collected before this date")
    purging.add_argument(
        "--expired",
        action="store_true",
        help="bundles past the retention period (each host's current baseline is kept)",
    )
    purging.add_argument(
        "--dry-run", action="store_true", help="show what would go, delete nothing"
    )
    purging.add_argument("--yes", action="store_true", help="don't ask before deleting")
    purging.set_defaults(handler=cmd_purge)

    running = commands.add_parser(
        "run", help="collect, analyze, report and purge what has expired, in one pass"
    )
    chosen_hosts = running.add_mutually_exclusive_group(required=True)
    chosen_hosts.add_argument("names", nargs="*", default=[], help="host names")
    chosen_hosts.add_argument("--group", help="every host in this group")
    chosen_hosts.add_argument("--all", action="store_true", help="every host in the inventory")
    running.add_argument(
        "--unattended",
        action="store_true",
        help="ask nothing: refuse hosts that would need a prompt, before collecting",
    )
    running.add_argument("--days", type=int, default=30, help="look-back window (default 30)")
    running.add_argument("--parallel", type=int, default=5, help="hosts at a time (default 5)")
    running.add_argument("--identity", help="the evidence private key file")
    running.add_argument(
        "--from-web-page",
        action="store_true",
        help="with --unattended, how the web interface runs a check: reads this run's passwords"
        " as one line of JSON by host on standard input, stops when that closes, and prints no"
        " findings",
    )
    running.set_defaults(handler=cmd_run)

    scheduling = commands.add_parser("schedule", help="run `checker run --all` daily, on a timer")
    schedule_commands = scheduling.add_subparsers(
        dest="schedule_command", metavar="ACTION", required=True
    )
    install = schedule_commands.add_parser(
        "install", help="write and start the timer (systemd on Linux, launchd on macOS)"
    )
    install.add_argument("--at", default="03:00", help="time of day, HH:MM (default 03:00)")
    install.set_defaults(handler=cmd_schedule_install)
    schedule_commands.add_parser("remove", help="stop and delete the timer").set_defaults(
        handler=cmd_schedule_remove
    )
    schedule_commands.add_parser("show", help="whether the timer is installed").set_defaults(
        handler=cmd_schedule_show
    )
    return parser


SHOWN = 20  # items listed per kind and section without --all


def _advise_all(args, base, store, config, inventory, identity) -> int:
    """`checker advise --all`: every host's estimate first, one question for
    the whole run (against advisor.max_cost_per_run, as one run), then each
    request in turn. A host that can't be asked is said and skipped."""
    from checker.advisor.advise import _client, advise, plan
    from checker.advisor.client import AdvisorError

    advisor = config.advisor
    if not advisor.enabled:
        raise AdvisorError(
            "the advisor is off: `checker config set advisor.enabled on` turns it on"
        )
    hosts = [h for h in store.hosts() if usable_bundles(store, h)]
    if not hosts:
        raise EvidenceError("no host has a usable bundle yet: collect first")
    status, planned = 0, []
    packs_for, _ = _packs_in_force(base, config, inventory)
    for host in hosts:
        try:
            planned.append(
                plan(store, host, identity, config, inventory, prior_for(host, config, inventory),
                     _whitelist_for(base, host, inventory), args.role, packs_for(host))
            )  # fmt: skip
        except KeyboardInterrupt:
            print("checker: interrupted while estimating; nothing was sent", file=sys.stderr)
            return 130
        except (EvidenceError, OSError, AdvisorError) as exc:
            print(f"checker: {host}: {exc}; skipped", file=sys.stderr)
            status = 1
        except Exception as exc:  # noqa: BLE001 - one host's trouble isn't the others'
            print(f"checker: {host}: {type(exc).__name__}: {exc}; skipped", file=sys.stderr)
            status = 1
    for item in planned:
        print(
            f"{item.host}: {item.line}"
            + (" (the triage model: a quiet host)" if item.triaged else "")
        )
    if not planned:
        return 1
    known = [item.priced for item in planned if item.priced is not None]
    likely, most = sum(p.likely for p in known), sum(p.most for p in known)
    unknown = len(known) < len(planned)
    total = (
        f"{len(planned)} requests: likely about ${likely:.2f} in all, at most about ${most:.2f}"
        + (", and some at a cost not known here" if unknown else "")
        + "."
    )
    print(total)
    if unknown or likely > advisor.max_cost_per_run:
        if not args.yes:
            if not sys.stdin.isatty():
                print("checker: not sent: confirm with --yes, or raise advisor.max_cost_per_run",
                      file=sys.stderr)  # fmt: skip
                return 1
            try:
                answer = input("Send them? [y/N] ")
            except KeyboardInterrupt:
                print("\nNothing was sent.")
                return 130
            except EOFError:
                print("\nNothing was sent.")
                return 1
            if answer.strip().lower() not in ("y", "yes"):
                print("Nothing was sent.")
                return 1
    # The key is read once, after the yes: one password manager prompt.
    try:
        client = _client(advisor.api_key_source, advisor.api, advisor.base_url)
    except KeyboardInterrupt:
        print("checker: interrupted reading the key; nothing was sent", file=sys.stderr)
        return 130
    clients: dict = {}  # the fallback model's, read once too if a host needs it
    for done, item in enumerate(planned):
        before = len(store.advice(item.bundle_id))
        try:
            print(f"\n== {item.host} ==")
            advice = advise(
                store, item.host, identity, config, inventory, item.prior, item.whitelist,
                role=args.role, client=client, say=lambda line: None, home=base,
                planned=item, clients=clients, packs=item.packs,
            )  # fmt: skip
            _print_advice(advice, args.role)
        except KeyboardInterrupt:
            left = len(store.advice(item.bundle_id)) > before
            print(
                f"checker: interrupted at {item.host} ({done} host(s) before it):"
                + (" its request may have been sent, and is recorded;" if left
                   else " its request was not sent;")
                + f" {len(planned) - done - 1} after it not sent",
                file=sys.stderr,
            )  # fmt: skip
            return 130
        except Exception as exc:  # noqa: BLE001 - one host's trouble isn't the others'
            print(f"checker: {item.host}: {type(exc).__name__}: {exc}", file=sys.stderr)
            status = 1
            continue
        if advice.status != "answered":
            status = 1
    return status


def _print_advice(advice, role: str) -> None:
    from checker.report import visible

    def shown(text) -> str:  # the provider's and the model's words, safe for a terminal
        return str(visible(text, 4000))

    outcome = advice.outcome
    if outcome is not None:
        line = f"Asked {shown(outcome.model_asked)}"
        if outcome.declined_by:
            line += f"; declined by {shown(', '.join(outcome.declined_by))}"
        if outcome.model_answered:
            line += f"; answered by {shown(outcome.model_answered)}"
        print(line + ".")
    if advice.note:
        print(shown(advice.note[0].upper() + advice.note[1:]) + ".")
    if advice.warning:
        print(f"Warning: {shown(advice.warning)}.")
    answer = advice.answer
    if not answer:
        return
    if role == "whitelist":
        _print_proposals(advice, shown)
        return
    if role == "coverage":
        _print_coverage(advice, shown)
        return
    if role == "remediation":
        _print_remediation(answer, shown)
        return

    print()
    print(f"Verdict: {shown(answer['verdict'])}")
    print(shown(answer["summary"]))
    if answer["most_important"]:
        print("\nMost important:")
        for point in answer["most_important"]:
            print(f"  {shown(point['finding'])}: {shown(point['why'])}")
    if answer["innocent_explanations"]:
        print("\nPossible innocent explanations:")
        for item in answer["innocent_explanations"]:
            print(f"  {shown(item['finding'])}: {shown(item['explanation'])}")
    if answer["what_would_settle_it"]:
        print("\nWhat would settle it:")
        for question in answer["what_would_settle_it"]:
            print(f"  - {shown(question)}")
    print("\n(AI advice: the score is the tool's own and is unchanged. Stored, encrypted.)")


def _print_remediation(answer, shown) -> None:
    print()
    print(f"Urgency: {shown(answer['urgency'])}")
    print(shown(answer["summary"]))
    for title, key in (
        ("Preserve evidence first", "preserve"),
        ("Contain", "contain"),
        ("Eradicate", "eradicate"),
        ("Recover", "recover"),
    ):
        if answer.get(key):
            print(f"\n{title}:")
            for n, step in enumerate(answer[key], 1):
                mark = " [destroys state]" if step.get("destructive") else ""
                cites = ", ".join(step.get("findings") or [])
                print(
                    f"  {n}. {shown(step['action'])}{mark}"
                    + (f" ({shown(cites)})" if cites else "")
                )
                print(f"     Why: {shown(step['why'])}  Risk: {shown(step['risk'])}")
    if answer.get("tell"):
        print("\nTell:")
        for notify in answer["tell"]:
            print(f"  {shown(notify['role'])}: {shown(notify['what'])} ({shown(notify['when'])})")
    print("\n(AI advice for a person to weigh: nothing was run. Commands are text.)")


def _print_coverage(advice, shown) -> None:
    judged = advice.judged or []
    print()
    if not judged:
        print("No suggestions: coverage looks good to the advisor.")
    for item in judged:
        s = item.suggestion
        what = s.get("setting") if s.get("kind") == "setting" else s.get("item")
        if item.accepted:
            print(f"Suggested: {shown(s.get('why'))}")
            for cited in item.cited:
                print(f"  For {shown(cited)}")
            print(f"  Cost, as the advisor sees it: {shown(s.get('trade_off'))}")
            if item.note:
                print(f"  {item.note}")
            print(f"  {item.action}")  # the tool's own text, printed as it is
        else:
            print(f"Set aside: {shown(what)}: {shown(item.reason)}")
    if any(j.accepted for j in judged):
        print("\n(Suggestions only: nothing was changed. Settings take effect at the next")
        print("collection; host configuration is for an administrator to apply.)")


def _print_proposals(advice, shown) -> None:
    judged = advice.judged or []
    accepted = [j for j in judged if j.accepted]
    print()
    if not judged:
        print("No whitelist rules proposed.")
    for item in judged:
        name = shown(item.proposal.get("id"))
        if item.accepted:
            print(
                f"Proposed: {name}: hides {shown(', '.join(h.split(':')[0] for h in item.hides))}"
            )
        else:
            print(f"Set aside: {name}: {shown(item.reason)}")
    for point in advice.answer.get("left_alone") or []:
        print(f"Left alone: {shown(point['finding'])}: {shown(point['why'])}")
    if advice.file:
        print(f"\n{len(accepted)} rule(s) written to {advice.file}: nothing is in effect until")
        print("a person reviews them, sets each owner and copies them into the whitelist.")


def _advice_failed_on_page(exc: Exception) -> int:
    """A model server's answer can quote the request, and a settings error a key: a page gets only
    the kind of failure, and where to find out more."""
    print(
        f"The advisor couldn't answer ({type(exc).__name__}). On the command line,"
        " checker advise HOST --role whitelist says why.",
        file=sys.stderr,
    )
    return 1


def cmd_advise(args: argparse.Namespace) -> int:
    """The advisor's answer about a host's latest assessment (sent), or the
    request exactly as it would be sent (--show, sends nothing)."""
    from checker.advisor.advise import advise
    from checker.advisor.case import case_for_host, redact
    from checker.advisor.client import AdvisorError, build_request
    from checker.advisor.prices import tokens_in

    if args.all == bool(args.host):
        print("checker: name a host, or --all", file=sys.stderr)
        return 2
    if args.from_web_page and (args.all or args.show):
        print("checker: --from-web-page is for asking about one host", file=sys.stderr)
        return 2
    if args.all and (args.show or args.bundle or args.redaction):
        print("checker: --show, --bundle and --redaction are for one host", file=sys.stderr)
        return 2
    base = home()
    store = Store(database_file(base))

    def requests_recorded() -> int:
        return sum(len(store.advice_for_host(h)) for h in store.hosts())

    recorded_before = requests_recorded()
    try:
        config = load_config(base)
        inventory = _inventory_for_priors()
        if args.all:
            prior = whitelist = None
        else:
            prior = prior_for(args.host, config, inventory)
            whitelist = _whitelist_for(base, args.host, inventory)
        identity = _identity(args, base)
        if args.all:
            return _advise_all(args, base, store, config, inventory, identity)
        packs = _packs_in_force(base, config, inventory)[0](args.host)
        if args.show:
            built, known, _ = case_for_host(
                store, args.host, identity, config.recipients, inventory, prior, whitelist,
                args.bundle, packs,
            )  # fmt: skip
            mode = args.redaction or config.advisor.redaction
            payload, pseudonyms = redact(built, mode, known)
            request = build_request(payload, args.role, config.advisor)
            text = json.dumps(request.shown(), indent=1, ensure_ascii=False)
            print(text)
            placeholders = len(pseudonyms.originals) if pseudonyms else 0
            print(
                f"[{len(text)} characters, at most about {tokens_in(text)} tokens;"
                f" redaction {mode};"
                f" {placeholders} placeholders, kept only for this run. Nothing was sent.]",
                file=sys.stderr,
            )
            if mode != config.advisor.redaction:
                print(
                    f"[The configured redaction is {config.advisor.redaction};"
                    f" this preview used {mode}.]",
                    file=sys.stderr,
                )
            if config.advisor.fallback == "model":
                fallback = config.advisor.fallback_model
                print(
                    f"[If the model declines, the same case goes to {fallback.model},"
                    f" {recipient(fallback.api, fallback.base_url)}.]",
                    file=sys.stderr,
                )
            if not config.advisor.enabled:
                print("[The advisor is off; this is what it would send.]", file=sys.stderr)
            return 0
        if args.redaction:
            raise EvidenceError("--redaction only previews (with --show); set advisor.redaction")

        def confirm(question: str) -> bool:
            if args.yes:
                return True
            if args.from_web_page:
                print("Not sent: it may cost more than advisor.max_cost_per_run, or its price isn't"
                      " known. Ask from the command line with checker advise, which can confirm"
                      " it.",
                      file=sys.stderr)  # fmt: skip
                return False
            if not sys.stdin.isatty():
                print("checker: not sent: confirm with --yes, or raise advisor.max_cost_per_run",
                      file=sys.stderr)  # fmt: skip
                return False
            try:
                return input(question).strip().lower() in ("y", "yes")
            except (KeyboardInterrupt, EOFError):
                print()
                return False

        advice = advise(
            store, args.host, identity, config, inventory, prior, whitelist,
            role=args.role, bundle_id=args.bundle, confirm=confirm, home=base, packs=packs,
        )  # fmt: skip
    except (EvidenceError, OSError, AdvisorError) as exc:
        if args.from_web_page:
            return _advice_failed_on_page(exc)
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - a settings error can quote a key: only for a page
        if not args.from_web_page:
            raise
        return _advice_failed_on_page(exc)
    except KeyboardInterrupt:
        sent = requests_recorded() > recorded_before
        print(
            "checker: interrupted; "
            + ("the request may have been sent, and is recorded" if sent else "nothing was sent"),
            file=sys.stderr,
        )
        return 130
    finally:
        store.close()
    if args.from_web_page:
        judged = advice.judged or []
        accepted = sum(1 for item in judged if item.accepted)
        print(
            f"The advisor's answer: {advice.status}. {accepted} rule(s) to review,"
            f" {len(judged) - accepted} set aside by the tool's checks.",
            file=sys.stderr,
        )
    else:
        _print_advice(advice, args.role)
    return 0 if advice.status == "answered" else 1


def cmd_report(args: argparse.Namespace) -> int:
    """Write the HTML report: owner-only, encrypted unless --plain,
    confidential (policy §8); or, with --open, show one."""
    base = home()
    if args.open is not None:
        return _open_report(args, base)
    store = Store(database_file(base))
    left_out: list[str] = []
    try:
        if args.all:
            if args.bundle:
                raise EvidenceError("--bundle names one host's bundle: give the host instead")
            hosts = [h for h in store.hosts() if usable_bundles(store, h, stopped=True)]
            if not hosts:
                raise EvidenceError("no host has a usable bundle yet: collect first")
        else:
            hosts = [args.host]
        inventory = _inventory_for_priors()
        whitelists = {h: _whitelist_for(base, h, inventory) for h in hosts}
        config = load_config(base)
        packs_for, _ = _packs_in_force(base, config, inventory)
        path = write_report(
            store,
            hosts,
            _identity(args, base),
            config.recipients,
            base / "reports",
            args.bundle,
            Path(args.output) if args.output else None,
            partial(prior_for, config=config, inventory=inventory),
            whitelists.get,
            config.advisor.enabled,
            args.plain,
            packs_for,
            args.format,
            left_out,
        )
    except (EvidenceError, OSError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    for why in left_out:
        print(f"checker: left out of the report: {why}", file=sys.stderr)
    print(f"Report written to {path}")
    if args.plain:
        print(
            f"Warning: it is a plain {args.format.upper()}, not encrypted, and confidential:"
            " it describes weaknesses"
            " an attacker could use. Keep it out of backups and synced folders, and delete it"
            " when it has been read."
        )
    elif args.format != "html":
        print(
            f"Encrypted to the evidence key. To read it: age -d -i KEY -o report.{args.format}"
            f" {path},"
            " which leaves a plain copy to protect and delete. To send it to someone, write it"
            " with --plain and send it securely."
        )
    else:
        print(f"Encrypted to the evidence key. To read it: checker report --open {path}")
    return 0


def cmd_fleet(args: argparse.Namespace) -> int:
    """Every host at a glance, from what is stored: it collects, analyses
    and writes nothing."""
    from checker.fleet import UNREADABLE, read_fleet, serious
    from checker.report import visible

    try:
        hosts, problems = read_fleet(home(), args.identity, args.group)
    except (EvidenceError, OSError, ValidationError, ValueError, yaml.YAMLError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    for problem in problems:
        print(f"checker: threat pack not applied: {visible(problem, 300)}", file=sys.stderr)
    if not hosts:
        print(f"No hosts in group {visible(args.group, 80)}." if args.group else "No hosts yet.")
        return 0
    words = {
        "not_analysed": "collected, not analysed yet",
        "no_evidence": "nothing collected yet",
        "collections_failed": "no collection has worked yet",
        "purged": "all its evidence was purged, so nothing is known now",
    }
    for item in hosts:
        name = visible(item.host, 80)
        if item.state == "unreadable":
            print(f"{name}  {UNREADABLE[item.unreadable_why or 'internal']}")
        elif item.state == "analysis_stopped":
            print(
                f"{name}  analysis stopped after {visible(item.stopped_after or '', 40)}:"
                " someone in control of the server can make a collection take this long;"
                " check this server"
            )
        elif item.state != "analysed":
            print(f"{name}  {words[item.state]}")
        else:
            score = visible(item.band or "no score", 20)
            shown = f" {item.probability:.1%}" if item.probability is not None else ""
            print(f"{name}  {score}{shown}  collected {item.collected_at}")
        if item.removed:
            print(f"  no longer in the inventory; `checker purge {name}` removes its evidence")
        if item.last_readable_band:
            print(f"  the last readable analysis said {visible(item.last_readable_band, 20)}")
        # Under a serious result, a doubt mustn't read as a reason to ignore it.
        label = (
            "may have changed since" if item.band in ("High", "Critical") else "can't be relied on"
        )
        for doubt in item.doubts:
            print(f"  {label}: {doubt}")
        if serious(item):
            print(f"  high or critical findings: {serious(item)}")
        if item.hygiene and item.hygiene != "none":
            print(f"  hygiene and exposure: {visible(item.hygiene, 40)}")
        if item.exposed:
            packs = ", ".join(f"{visible(p, 80)} ({s})" for p, s in sorted(item.exposed.items()))
            print(f"  threat packs: {packs}")
        if item.unjudged:
            print(f"  can't tell now: {', '.join(visible(p, 80) for p in item.unjudged)}")
        if item.gaps:
            print(f"  coverage gaps: {item.gaps}")
        if item.last_failed:
            print(f"  last collection {item.last_failed[0]} at {item.last_failed[1]}")
        for reason in item.out_of_date:
            if reason not in item.doubts:
                print(f"  out of date: {reason}")
        if item.before_unreadable:
            print("  the analysis before can't be read, so changes can't be shown")
        if item.rescored_from:
            print(f"  this collection was {item.rescored_from} before it was scored again")
        elif item.band_before and item.band_before != item.band:
            print(f"  was {item.band_before} at the analysis before")
        for line in item.changes:
            print(f"  {line.partition(': ')[2]}")
        if item.resolved:
            print(f"  no longer found: {item.resolved} high or critical finding(s)")
        if item.suppressed:
            print(f"  now suppressed by a whitelist: {item.suppressed} high or critical finding(s)")
        if item.not_seen:
            print(
                f"  not seen, which says nothing either way: {item.not_seen} high or critical"
                " finding(s)"
            )
    return 0


def _web_extra_missing(exc: ImportError) -> int:
    """Only for the extra's own packages: any other failed import is a bug, and should say so."""
    if (exc.name or "").split(".")[0] not in ("django", "django_otp", "segno", "gunicorn"):
        raise exc
    print("checker: the web interface needs: pip install -e '.[web]'", file=sys.stderr)
    return 2


def _first_start(base: Path) -> None:
    """Someone who has never used a command line starts here, so the tool sets itself up, with
    nothing optional collected and the AI advisor off. The first setup page asks about them. What
    `checker init --recipient` does stays with `checker init`. Missing settings are no sign of a new
    install: an evidence key found here is kept, and evidence with no key to read it stops this."""
    if os.environ.get("CHECKER_HOME"):
        if not base.is_absolute():
            raise EvidenceError(f"CHECKER_HOME has to be a full path, not {base}")
        if not base.parent.is_dir():
            raise EvidenceError(
                f"CHECKER_HOME is {base}, whose folder doesn't exist: is that right?"
            )
    has_key = os.path.lexists(base / "keys" / "evidence-identity.txt")
    if not has_key and any((base / name).exists() for name in ("checker.db", "evidence")):
        raise EvidenceError(
            f"{base} has stored evidence but no settings or key. Put your backup of the evidence"
            f" key at {base / 'keys' / 'evidence-identity.txt'} and start again: a new key couldn't"
            " read what's stored"
        )
    try:
        _, identity_path = initialise(base)
    except EvidenceError:
        if config_file(base).exists():  # another start got there first, which is fine
            return
        raise
    if has_key:
        print("Found an evidence key here with no settings: keeping it. Settings are back to")
        print("nothing optional collected and the AI advisor off. Check them in Settings.")
        return
    print(f"Set up in {base}, with nothing optional collected and the AI advisor off.")
    if identity_path:
        print(f"The evidence key is in {identity_path}. BACK IT UP somewhere safe and separate:")
        print("without it, stored evidence cannot be read, by you or anyone else.")


def cmd_web(args: argparse.Namespace) -> int:
    """The web interface, until interrupted."""
    try:
        from checker.web.app import AccountsProblem, listen_problem, serve
    except ImportError:
        print(
            "checker: the web interface needs: pip install -e '.[web]'",
            file=sys.stderr,
        )
        return 2
    base = home()
    if bool(args.tls_cert) != bool(args.tls_key):
        print("checker: --tls-cert and --tls-key go together", file=sys.stderr)
        return 2
    try:
        problem = listen_problem(args.bind, args.public_url, bool(args.tls_cert))
    except ImportError as exc:
        return _web_extra_missing(exc)
    if problem:  # before anything is set up, for a server that wouldn't have started
        print(f"checker: {problem}", file=sys.stderr)
        return 2
    try:
        if not config_file(base).is_symlink() and not config_file(base).exists():
            _first_start(base)
        load_config(base)
    except (EvidenceError, ValidationError, yaml.YAMLError, OSError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    try:
        return serve(base, args.bind, args.public_url, args.tls_cert, args.tls_key)
    except ImportError as exc:
        return _web_extra_missing(exc)
    except AccountsProblem as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1


def _plain_database_errors(
    command: Callable[[argparse.Namespace], int],
) -> Callable[[argparse.Namespace], int]:
    """A command on the accounts: if their database goes part way, words and not a traceback."""

    @functools.wraps(command)
    def run(args: argparse.Namespace) -> int:
        try:
            return command(args)
        except Exception as exc:
            database_error = sys.modules.get("django.db")
            if database_error is None or not isinstance(exc, database_error.Error):
                raise
            print(f"checker: the accounts database can't be used: {exc}", file=sys.stderr)
            return 1

    return run


def _web_has_run(base: Path) -> bool:
    """Its file, or an address where its tables would be. Unreadable settings count: opening it is
    what says what's wrong with them."""
    try:
        return (base / "web.db").exists() or bool(configured_url(base))
    except ValueError:
        return True


def cmd_update(args: argparse.Namespace) -> int:
    """The same path the Updates page takes, for a terminal, or for a release copied over by hand
    on a machine without internet. The root service does the installing, afterwards."""
    from checker import updates

    base = home()
    running = updates.installed()
    if args.check:
        try:
            found = updates.newest(running)
        except (updates.UpdateError, updates.PullError, ReleaseError) as exc:
            print(f"checker: {exc}", file=sys.stderr)
            return 1
        if found is None:
            print(f"This is version {running['version']}, and nothing newer is published.")
        else:
            fix = " Updating to it fixes a security problem." if found["security_fix"] else ""
            print(f"Version {found['version']} is available, published {found['published']}.{fix}")
        return 0
    version = args.version
    if version is None and args.source is None:
        try:
            found = updates.newest(running)
        except (updates.UpdateError, updates.PullError, ReleaseError) as exc:
            print(f"checker: {exc}", file=sys.stderr)
            return 1
        if found is None:
            print(f"This is version {running['version']}, and nothing newer is published.")
            return 0
        version = found["version"]
    try:
        manifest = updates.prepare(base, version, args.source)
    except updates.UpdateError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    print(
        f"Version {manifest.version} is ready, and the update service has been asked to install"
        " it. It restarts the web interface; the Updates page shows the outcome, as does"
        " journalctl -u compromise-checker-update."
    )
    return 0


@_plain_database_errors
def cmd_web_setup_link(args: argparse.Namespace) -> int:
    """A new link for the first account, for when the one from starting the server isn't to hand: on
    a machine with nobody at it, that's in its log. Any link before it stops working."""
    try:
        from checker.web.app import AccountsProblem, configure
    except ImportError:
        print("checker: the web interface needs: pip install -e '.[web]'", file=sys.stderr)
        return 2
    base = home()
    if not _web_has_run(base):  # a mistyped home mustn't gain a new database
        print(
            f"checker: no web interface has been run from {base}. Run this as the user who runs"
            " it, with the same CHECKER_HOME.",
            file=sys.stderr,
        )
        return 1
    try:
        configure(base)
    except ImportError as exc:
        return _web_extra_missing(exc)
    except AccountsProblem as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1

    from checker.web.accounts import setup_link  # needs Django set up

    link = setup_link(args.address)
    if link is None:
        print(
            "checker: there's already an account, so no setup link is needed. Sign in, or use"
            " checker web-password if the password is lost.",
            file=sys.stderr,
        )
        return 1
    print("Open this link, once, within an hour, to create the first account:")
    print(link)
    return 0


@_plain_database_errors
def cmd_web_password(args: argparse.Namespace) -> int:
    """When a password is lost. Whoever owns the home can do this, and the record says so."""
    import getpass

    try:
        from checker.web.app import AccountsProblem, configure
    except ImportError:
        print("checker: the web interface needs: pip install -e '.[web]'", file=sys.stderr)
        return 2
    base = home()
    if not _web_has_run(base):  # a mistyped home mustn't gain a new database
        print(
            f"checker: no web interface has been run from {base}. Run this as the user who runs"
            " it, with the same CHECKER_HOME.",
            file=sys.stderr,
        )
        return 1
    try:
        configure(base)
    except ImportError as exc:
        return _web_extra_missing(exc)
    except AccountsProblem as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1

    from checker.web.accounts import no_such_account, reset_password  # needs Django set up

    problems = [no_such_account(args.username)]
    if problems[0] is None:
        try:
            password = getpass.getpass("New password: ")
            if password != getpass.getpass("Again: "):
                print("checker: the two passwords don't match", file=sys.stderr)
                return 1
        except (KeyboardInterrupt, EOFError):
            print("\nchecker: nothing was changed", file=sys.stderr)
            return 1
        problems = reset_password(args.username, password)
    problems = [problem for problem in problems if problem]
    for problem in problems:
        print(f"checker: {problem}", file=sys.stderr)
    if problems:
        return 1
    print(f"Password changed for {args.username}. Anyone signed in as them has been signed out.")
    print("If they can't get past the code at sign-in, run checker web-two-factor-off next.")
    return 0


@_plain_database_errors
def cmd_web_two_factor_off(args: argparse.Namespace) -> int:
    """When a phone and its recovery codes are both gone. The record says so."""
    try:
        from checker.web.app import AccountsProblem, configure
    except ImportError:
        print("checker: the web interface needs: pip install -e '.[web]'", file=sys.stderr)
        return 2
    base = home()
    if not _web_has_run(base):  # a mistyped home mustn't gain a new database
        print(
            f"checker: no web interface has been run from {base}. Run this as the user who runs"
            " it, with the same CHECKER_HOME.",
            file=sys.stderr,
        )
        return 1
    try:
        configure(base)
    except ImportError as exc:
        return _web_extra_missing(exc)
    except AccountsProblem as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1

    from checker.web.accounts import turn_off_two_factor  # needs Django set up

    problem = turn_off_two_factor(args.username)
    if problem:
        print(f"checker: {problem}", file=sys.stderr)
        return 1
    print(f"Two-factor sign-in is off for {args.username}, and their sessions have ended.")
    print("Anyone who knows the password can now set it up with their own phone. If it might be")
    print("known, change it right away with checker web-password.")
    return 0


def _open_report(args: argparse.Namespace, base: Path) -> int:
    from checker.report import latest_report, view

    clashing = [f for f, given in (("--plain", args.plain), ("--output", args.output),
                                   ("--bundle", args.bundle),
                                   ("--format", args.format != "html")) if given]  # fmt: skip
    if clashing:
        print(f"checker: --open shows a report; {', '.join(clashing)} write one", file=sys.stderr)
        return 2
    try:
        path = Path(args.open) if args.open else latest_report(base / "reports")
        if path is None:
            raise EvidenceError(
                "no HTML report yet: `checker report HOST` writes one (--open shows only HTML)"
            )
        if not path.name.endswith((".html", ".html.age")):
            raise EvidenceError(f"not a report (its name ends in .html.age or .html): {path}")
        if not path.is_file():
            raise EvidenceError(
                f"no such report: {path} (to write one for a host: checker report HOST)"
            )
        view(path, _identity(args, base) if path.suffix == ".age" else None)
    except (EvidenceError, OSError, UnicodeDecodeError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130
    print("Stopped.")
    return 0


def _packs_in_force(base: Path, config, inventory):
    """Which threat packs each host's analysis applies (read once, each
    one that can't be used said on stderr: it is a gap in each analysis
    too): a function from a host's name to (packs, why any isn't
    applied), and the problems."""
    from checker.packs.choice import for_host
    from checker.packs.store import in_force
    from checker.report import visible

    found = in_force(base, config.packs.trusted_keys)
    for problem in found[1]:
        print(f"checker: threat pack not applied: {visible(problem, 300)}", file=sys.stderr)
    return partial(for_host, config=config, inventory=inventory, found=found), found[1]


def cmd_analyze(args: argparse.Namespace) -> int:
    """Run the checks and list the findings, most serious first, with
    what the collection couldn't see."""
    base = home()
    store = Store(database_file(base))
    status = 0
    try:
        identity = _identity(args, base)
        config = load_config(base)
        recipients = config.recipients
        inventory = _inventory_for_priors()
        if args.all:
            hosts = [h for h in store.hosts() if usable_bundles(store, h, stopped=True)]
            if args.bundle:
                raise EvidenceError("--bundle names one host's bundle: give the host instead")
            if not hosts:
                raise EvidenceError("no host has a usable bundle yet: collect first")
        else:
            hosts = [args.host]
        # All of them before any analysis: one broken file stops the run.
        whitelists = {h: _whitelist_for(base, h, inventory) for h in hosts}
        packs_for, _ = _packs_in_force(base, config, inventory)
        verify_down = False  # the distributions' servers out of reach: stop asking
        clock = run_clock(config.verify)  # the run's time for downloads, all hosts
        order = hosts
        if clock is not None and len(hosts) > 1:
            # Those left unfinished last time first, printed in order after.
            from checker.schedule import latest_assessment

            order = unfinished_first(
                hosts, lambda h: unfinished(latest_assessment(store, h, identity))
            )
        done: dict[str, object] = {}
        printed = 0

        def show(name: str) -> None:
            nonlocal status
            if printed:
                print()
            if isinstance(done[name], EvidenceError):
                print(f"checker: {name}: {done[name]}", file=sys.stderr)
                status = 1
            else:
                assessment = done.pop(name)
                _print_assessment(assessment, args)
                if not args.bundle:  # the latest not stopped: say which were
                    row = store.bundle(assessment["bundle_id"])
                    for note in stopped_since(store, name, row):
                        print(f"checker: {name}: {note}", file=sys.stderr)

        try:
            for host in order:
                try:
                    prior = prior_for(host, config, inventory)
                    done[host] = analyze(
                        store, host, identity, recipients, args.bundle, prior, whitelists[host],
                        *packs_for(host),
                        verifying=Verifying(config.verify, base, verify_down, clock),
                    )  # fmt: skip
                    verify_down = verify_down or unreachable(done[host])
                except EvidenceError as exc:
                    done[host] = exc
                # Each printed as soon as every host before it is done.
                while printed < len(hosts) and hosts[printed] in done:
                    show(hosts[printed])
                    printed += 1
        finally:
            # Stopped part-way (Ctrl-C, a database error): what was done
            # is still shown, in order.
            for name in hosts[printed:]:
                if name in done:
                    show(name)
                    printed += 1
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    _expired_notice(base)
    return status


HEADINGS = {
    "compromise indicator": "Compromise indicators",
    "exposure": "Exposure",
    "hygiene": "Hygiene",
}


def _print_contributors(contributors: list[dict], shown: int = 5) -> None:
    """The largest contributors to the score. A chain's account is the server's to name, so it's
    on a line of its own that says so, never in the title."""
    for c in contributors[:shown]:
        capped = f", capped ({c['capped']})" if c["capped"] else ""
        title = visible(c["title"], 200)
        print(f"           {percent(c['share']):>4}  {title} (×{c['ratio']:g}{capped})")
        account = (c.get("chain") or {}).get("account")
        if account:
            print(f"                 the server's account name: {visible(account, 80)}")
    if len(contributors) > shown:
        print(f"           and {len(contributors) - shown} more")


def _print_assessment(assessment: dict, args: argparse.Namespace) -> None:
    findings = assessment["findings"]
    print(f"Host       {assessment['host']}")
    print(f"Bundle     {assessment['bundle_id']}")
    print(
        f"Baseline   {assessment['baseline_id']}"
        + (" (set just now)" if assessment["baseline_set_now"] else "")
    )
    for note in assessment["notes"]:
        print(f"Note       {note}")
    scored = assessment.get("score")
    if scored:
        print(
            f"Score      {percent(scored['probability'])} probability of compromise:"
            f" {scored['band']} (prior {percent(scored['prior'])}, {scored['prior_source']})"
        )
        _print_contributors(scored["contributors"])
        if scored.get("raised_prior") is not None:
            exposed = ", ".join(
                f"{r['pack']} v{r['version']} ({round(r['share'] * 100)}% of its window)"
                for r in scored["raised_by"]
            )
            raised = percent(scored["raised_prior"])
            print(f"           prior raised to {raised}: exposed to {exposed}")
        rating = scored["hygiene_and_exposure"]
        print(f"Hygiene    rated separately: {rating['band']}")
    applied_packs = assessment.get("packs") or []
    if applied_packs:
        print("Packs      " + ", ".join(f"{p['id']} v{p['version']}" for p in applied_packs))
    suppressed = [f for f in findings if f.get("suppressed_by")]
    findings = [f for f in findings if not f.get("suppressed_by")]
    applied = assessment.get("whitelist")
    if applied:
        expired = f", {len(applied['expired'])} expired" if applied["expired"] else ""
        print(
            f"Whitelist  {len(applied['rules'])} rule(s){expired}; {len(suppressed)} finding(s)"
            " suppressed"
            + (" (--suppressed lists them)" if suppressed and not args.suppressed else "")
        )
        if applied.get("maintenance"):
            print(
                f"           {applied['maintenance']} reboot(s) in maintenance windows,"
                " lowered (unexplained to info, unclean one step)"
            )
        if applied.get("work"):
            print(
                f"           {applied['work']} finding(s) from planned work in a maintenance"
                " window, made informational"
            )
    order = {band: i for i, band in enumerate(BANDS)}
    findings = sorted(findings, key=lambda f: order[f["band"]])  # a window moves a band
    by_band = {band: sum(f["band"] == band for f in findings) for band in BANDS}
    print("Findings   " + ", ".join(f"{n} {band}" for band, n in by_band.items()))
    for category in CATEGORIES:
        shown = [
            f for f in findings if f["category"] == category and (args.info or f["band"] != "info")
        ]
        if not shown:
            continue
        print(f"\n{HEADINGS[category]}:")
        for f in shown:
            marks = (" [new]" if f["new"] else "") + (" [uncertain]" if f["uncertain"] else "")
            if f.get("maintenance"):
                m = f["maintenance"]
                marks += f" [maintenance {m['window']}, was {m['band']}]"
            print(f"  {f['band'].upper():8} {visible(f['title'], 200)}{marks}")
            print(f"           {visible(f['summary'], 200)}")
            if f["uncertain"]:
                print(f"           uncertain: {visible(f['uncertain'], 200)}")
    hidden = sum(f["band"] == "info" for f in findings)
    if hidden and not args.info:
        print(f"\n({hidden} informational findings: --info lists them)")
    if suppressed and args.suppressed:
        print("\nSuppressed by the whitelist:")
        for f in suppressed:
            rule = f["suppressed_by"]
            print(f"  {f['band'].upper():8} {visible(f['title'], 200)}")
            print(f"           {visible(f['summary'], 200)}")
            print(f"           by {rule['layer']} / {rule['rule']}: {rule['reason'][:150]}")
    coverage = assessment["coverage"]
    print("\nCoverage:")
    for name, reach in coverage["log_reach"].items():
        print(f"  {name:15} {reach['from'][:16]} to {reach['to'][:16]} ({reach['days']} days)")
    for gap in coverage["gaps"]:
        print(f"  gap: {visible(gap, 200)}")
    for package in coverage.get("foreign_packages") or []:  # every one: the gap names a few
        name, version = package.get("package"), package.get("version")
        print(f"  unsigned: {family.plain(str(name))} {family.plain(str(version or '?'))}")
    for c in assessment["checks"]:
        if c["status"].startswith("failed"):
            print(f"  check {c['check']} {c['status']}")
    waiting: dict[str, list[str]] = {}
    for c in assessment["checks"]:
        if c["status"] not in ("ran",) and not c["status"].startswith("failed"):
            waiting.setdefault(c["status"], []).append(c["check"])
    for why, names in waiting.items():
        print(f"  not run ({why}): {', '.join(names)}")


def _brief(item: dict) -> str:
    text = " ".join(f"{k}={v}" for k, v in item.items() if v not in (None, "", [], {}))
    return text if len(text) <= 100 else text[:99] + "…"


def cmd_changes(args: argparse.Namespace) -> int:
    """What changed on a host: its latest (or a given) bundle's snapshot
    against the previous bundle's and the baseline's."""
    base = home()
    store = Store(database_file(base))
    try:
        found = changes(
            store,
            args.host,
            _identity(args, base),
            load_config(base).recipients,
            args.bundle,
        )
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(f"Host       {found.host}")
    print(f"Bundle     {found.bundle_id}")
    if found.baseline_set_now:
        print(
            f"Baseline   {found.baseline_id}: set just now, at the host's first analysis;"
            " change-based checks start from it"
        )
    else:
        print(f"Baseline   {found.baseline_id}")
    for note in found.notes:
        print(f"Note       {note}")
    if not found.comparisons:
        print("Nothing else to compare with.")
    for comparison in found.comparisons:
        if comparison.newer:
            print(
                f"\nFrom this bundle to the {comparison.label} bundle, {comparison.bundle_id},"
                " which is newer:"
            )
        else:
            print(f"\nSince the {comparison.label} bundle, {comparison.bundle_id}:")
        if not comparison.differences:
            print("  no changes")
        for name, diff in comparison.differences.items():
            counts = ", ".join(
                f"{len(diff[k])} {k}" for k in ("added", "removed", "changed") if diff[k]
            )
            print(f"  {name}: {counts or 'no changes'}")
            for note in diff["notes"]:
                print(f"    not comparable: {note}")
            limit = None if args.all else SHOWN
            for mark, kind in (("+", "added"), ("-", "removed")):
                keys = list(diff[kind])
                for key in keys[:limit]:
                    print(f"    {mark} {key}  {_brief(diff[kind][key])}".rstrip())
                if limit is not None and len(keys) > limit:
                    print(f"    … {len(keys) - limit} more {kind} (--all lists them)")
            keys = list(diff["changed"])
            for key in keys[:limit]:
                fields = "; ".join(
                    f"{f}: {old} → {new}" for f, (old, new) in diff["changed"][key].items()
                )
                print(f"    ~ {key}  {fields[:200]}")
            if limit is not None and len(keys) > limit:
                print(f"    … {len(keys) - limit} more changed (--all lists them)")
    return 0


def cmd_baseline_show(args: argparse.Namespace) -> int:
    base = home()
    store = Store(database_file(base))
    try:
        rows = store.baselines(args.host)
        identity = (
            _identity(args, base) if args.identity or load_config(base).identity_file else None
        )
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    if not rows:
        print(f"No baseline for {args.host} yet: `checker changes {args.host}` sets the first.")
        return 0
    for row in rows:
        reason = open_text(row["reason"], identity) if identity and row["reason"] else None
        who = f"{row['operator']}@{row['controller']}"
        line = f"{row['at']}  {row['how']:11}  {row['bundle_id']}  by {who}"
        print(line + (f"  — {reason}" if reason else ""))
    return 0


def cmd_baseline_accept(args: argparse.Namespace) -> int:
    base = home()
    store = Store(database_file(base))
    try:
        row, notes = accept(
            store,
            args.host,
            args.reason,
            _identity(args, base),
            load_config(base).recipients,
            args.bundle,
        )
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(f"{args.host}: baseline is now {row['id']}; later changes are compared with it.")
    for note in notes:
        print(f"Note: {note}.")
    return 0


def cmd_events(args: argparse.Namespace) -> int:
    """Parse a bundle into events (or load its stored parse) and list them."""
    base = home()
    store = Store(database_file(base))
    try:
        row = store.bundle(args.bundle)
        identity = _identity(args, base)
        parsed = None if args.reparse else load_events(store, row, identity)
        if parsed is None:
            parsed = parse_bundle(row, identity)
            store_parsed(store, row, load_config(base).recipients, parsed)
        else:
            store.custody(row["id"], "viewed", {"events": True})
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    summary = parsed.summary
    offset = summary.get("clock_offset_seconds")
    zone = summary.get("time_zone")
    assumed = " (assumed)" if summary.get("time_zone_assumed") else ""
    print(f"Bundle     {row['id']}")
    print(
        f"Events     {summary.get('events')} ({summary.get('own_session')} from this tool's"
        " own session, shown with --own)"
    )
    print(
        f"Clock      offset {offset if offset is not None else 'unknown'} s; zone {zone}{assumed}"
    )
    if summary.get("problem"):
        print(f"Problem    {summary['problem']}")
    if summary.get("own_login_found") is False:
        print(
            "Note       this tool's own SSH login was not found in the logs, so it and what"
            " followed from it are listed as findings (neither its source port, which a NAT"
            " changes, nor a single login with its key matched)"
        )
    for event in parsed.events:
        if event.own_session and not args.own:
            continue
        if args.type and not event.type.startswith(args.type):
            continue
        detail = " ".join(f"{k}={v}" for k, v in event.fields.items())
        own = " [own session]" if event.own_session else ""
        print(f"{event.corrected or '-':32} {event.type:26} {detail}{own}")
    return 0


def _expired_notice(base: Path) -> None:
    """One line when stored evidence is past its retention period (policy
    §8), so it isn't kept longer without anyone knowing. Never fails the
    command it follows."""
    try:
        config = load_config(base)
        store = Store(database_file(base))
        try:
            count = expired_count(
                store, base, {h.name for h in load_inventory().hosts}, config.retention_days
            )
        finally:
            store.close()
    except Exception:  # noqa: BLE001 - a reminder must never break collect or analyze
        return
    if count:
        print(
            f"Note: {count} bundle(s) are older than the {config.retention_days}-day retention"
            " period: `checker purge --expired` deletes them."
        )


def cmd_purge(args: argparse.Namespace, ask: Callable[[str], str] = input) -> int:
    """Delete stored evidence (policy §8), after showing what goes. Not during a run: it would keep
    its own view of what's stored, and save it over what this forgets."""
    from checker import schedule

    if args.dry_run:
        return _purge(args, ask)
    try:
        with schedule.run_lock(home()):
            return _purge(args, ask)
    except schedule.Busy:
        print("checker: `checker run` is in progress: try again when it has finished",
              file=sys.stderr)  # fmt: skip
        return 1


def _accounts_to_move(base: Path) -> bool:
    file = base / "web.db"
    return file.exists() and file.stat().st_size > 0


def cmd_store_move(args: argparse.Namespace, ask: Callable[[str], str] = input) -> int:
    """From SQLite's files to a PostgreSQL database, the web interface's accounts and record with
    the store: copied, checked, the settings changed, and then the files removed, since a purge
    couldn't reach what's left in them. Evidence files don't move."""
    from checker import schedule
    from checker.evidence import copy_store
    from checker.files import atomic_write, locked

    base = home()
    try:
        config = load_config(base)
        accounts = _accounts_to_move(base)
        if config.database and not accounts:
            raise EvidenceError("the store is already in a database")
        if config.database and args.to != config.database:
            raise EvidenceError(
                f"the store is already in a database, and its accounts have to join it: --to"
                f" {config.database}"
            )
        try:
            check_database_url(args.to)
        except ValueError as exc:
            print(f"checker: --to {exc}", file=sys.stderr)
            return 2
        if not config.database and not database_file(base).exists():
            raise EvidenceError(f"no store to move ({database_file(base)})")
        if accounts:
            from checker.web.moving import move_accounts, take_accounts_back
        counts = None
        with schedule.run_lock(base), locked(config_file(base)):
            rows = move_accounts(base, args.to) if accounts else None
            try:
                if not config.database:
                    source = Store(database_file(base), url=None)
                    target = Store(database_file(base), url=args.to)
                    try:
                        data = load_config(base).model_dump() | {"database": args.to}
                        counts = copy_store(
                            source,
                            target,
                            "database",
                            None,
                            args.to,
                            lambda: atomic_write(
                                config_file(base), yaml.safe_dump(data, sort_keys=False)
                            ),
                        )
                    finally:
                        source.close()
                        target.close()
            except BaseException:
                # Unless the settings already name it: then this is where the accounts belong.
                if accounts and load_config(base).database != args.to:
                    take_accounts_back()
                raise
    except ImportError as exc:
        return _web_extra_missing(exc)  # before anything's been done: Django is set up first
    except schedule.Busy:
        print(
            "checker: `checker run` is in progress: try again when it has finished", file=sys.stderr
        )
        return 1
    except (EvidenceError, OSError, *DATABASE_ERRORS) as exc:
        print(f"checker: not moved: {exc}", file=sys.stderr)
        return 1
    if counts is not None:
        print(f"Moved {counts['bundles']} bundle(s) and their records, and checked each table.")
        print("The store is now in that database. Evidence files stay where they are.")
    if rows is not None:
        print(f"Moved the web interface's accounts and record ({rows} rows), and checked them.")
    # The store's file too if a move stopped before renaming it: the settings already say it's over.
    return _retire_old_files(base, args, ask, database_file(base).exists(), accounts)


def _retire_old_files(
    base: Path, args: argparse.Namespace, ask: Callable[[str], str], store: bool, accounts: bool
) -> int:
    """Renamed at once: left under its own name, one would be taken for what's in use if the
    settings were ever lost, with nothing to say it's out of date."""
    files = [*([database_file(base)] if store else []), *([base / "web.db"] if accounts else [])]
    moved = []
    for file in files:
        for end in ("", "-wal", "-shm", "-journal"):
            path = file.with_name(file.name + end)
            if path.exists():
                target_name = path.with_name(path.name + ".moved")
                try:
                    path.rename(target_name)
                except OSError as exc:
                    print(
                        f"checker: couldn't rename {path} ({exc.strerror}): delete it, or it could"
                        " be taken for what's in use",
                        file=sys.stderr,
                    )
                    return 1
                moved.append(target_name)
    if not moved:
        return 0
    question = "Delete the old file? A purge can't reach it. Type 'delete': "
    if accounts:
        question = (
            "Delete the old files? A purge can't reach them, and web.db holds password hashes and"
            " two-factor secrets. Type 'delete': "
        )
    try:
        answer = args.yes or ask(question)
    except EOFError:
        answer = ""
    if answer is not True and answer != "delete":
        kept = moved if accounts else moved[:1]
        print(
            f"Kept it as {' and '.join(str(path) for path in kept)}: it still lists what's stored,"
            " so delete it yourself."
        )
        return 0
    try:
        for path in moved:
            path.unlink(missing_ok=True)
    except OSError as exc:
        print(
            f"checker: couldn't delete {path} ({exc.strerror}): delete it yourself", file=sys.stderr
        )
        return 1
    print("Deleted the old file." if not accounts else "Deleted the old files.")
    return 0


def _purge(args: argparse.Namespace, ask: Callable[[str], str]) -> int:
    base = home()
    try:
        config = load_config(base)
        before = parse_before(args.before) if args.before else None
        inventory = {h.name for h in load_inventory().hosts}
    except (EvidenceError, ValueError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    store = Store(database_file(base))
    try:
        try:
            chosen = purge_plan(
                store, base, inventory, config.retention_days, args.host, before, args.expired
            )
        except ValueError as exc:
            print(f"checker: {exc}", file=sys.stderr)
            return 2
        if args.expired and not inventory:
            # Expiry keeps inventoried hosts' baselines: with no inventory (a
            # lost or moved hosts file) it would take every one.
            print(
                f"checker: --expired needs the inventory ({hosts_file()} is missing or empty), or"
                " it would purge every host's baseline; purge a removed host by name instead",
                file=sys.stderr,
            )
            return 2
        if args.host and not store.bundles(args.host):
            print(f"checker: no stored bundles for {args.host}", file=sys.stderr)
            return 2
        for row in chosen.kept:
            print(
                f"Kept: {row['id']}, {row['host']}'s current baseline (older than the retention"
                " period; it goes when a newer baseline is accepted)."
            )
        if chosen.outside:
            print(
                "checker: these bundles are stored outside this home's evidence folder, so"
                " nothing was purged: " + ", ".join(chosen.outside),
                file=sys.stderr,
            )
            return 1
        left = leftovers(store, base)
        if not chosen.bundles and not left:
            print("Nothing to purge.")
            return 0
        if left:
            print(f"{len(left)} file(s) an earlier purge couldn't delete will be deleted too.")
        if chosen.bundles:
            print(f"To purge: {len(chosen.bundles)} bundle(s), with their events, snapshots,")
            print(
                f"assessments and custody records; {len(chosen.files)} file(s),"
                f" {len(chosen.reports)} report(s) and {len(chosen.proposals)} whitelist"
                " proposal file(s)."
            )
        for row in chosen.bundles:
            print(f"  {row['started_at']}  {row['host']:20} {row['id']}")
        for host, what in sorted(chosen.baselines.items()):
            if what == "moved":
                print(
                    f"Warning: {host}'s baseline goes too. Its next analysis takes its oldest"
                    " remaining bundle as the baseline, and changes made before that bundle"
                    " (accepted or not) will no longer show."
                )
        if args.dry_run:
            print("Dry run: nothing deleted.")
            return 0
        if not args.yes and ask("Delete these permanently? Type 'purge' to go on: ") != "purge":
            print("Nothing deleted.")
            return 1
        outcome = execute(store, base, chosen)
    except (EvidenceError, OSError, *DATABASE_ERRORS) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    print(f"Purged {outcome.counts['bundles']} bundle(s); {len(outcome.deleted)} file(s) deleted.")
    _forget_emptied(base, chosen, config)
    for path, reason in outcome.failed:
        print(
            f"checker: couldn't delete {path} ({reason}); the next purge tries again",
            file=sys.stderr,
        )
    for path in outcome.changed:
        print(
            f"checker: {path} changed after the purge was planned, so it was left as it is;"
            " delete it yourself if it shows the purged evidence",
            file=sys.stderr,
        )
    return 1 if outcome.failed else 0


def _forget_emptied(base: Path, chosen, config) -> None:
    from checker import schedule

    emptied = [host for host, what in chosen.baselines.items() if what == "emptied"]
    try:
        if emptied and config.identity_file:
            identity = load_identity(Path(config.identity_file))
            schedule.forget_hosts(base, emptied, identity, config.recipients)
    except Exception as exc:  # noqa: BLE001 - the purge did happen, and a run starts it again
        print(f"checker: the last run's memory of them stays: {exc}", file=sys.stderr)


def _read_untrusted(name: str, limit: int) -> bytes:
    """A file someone else wrote: only a regular file, no more than `limit`
    bytes (one byte more, so "too large" can be told)."""
    import os
    import stat

    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise OSError(0, "not a regular file")
        return handle.read(limit + 1)


def cmd_packs_check(args: argparse.Namespace) -> int:
    """Validate a pack as the tool would read it: its format, then that
    its detections name checks this version of the tool has. The file is
    untrusted: only a regular file is read, no more than a pack may hold,
    and its text is shown with hidden characters escaped."""
    from checker.checks import load_checks
    from checker.packs.format import MAX_BYTES, PackError, read
    from checker.report import visible

    try:
        data = _read_untrusted(args.file, MAX_BYTES)
    except OSError as exc:
        print(f"checker: {args.file}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        pack = read(data)
    except PackError as exc:
        print(f"checker: {args.file} isn't a valid pack:", file=sys.stderr)
        for line in str(exc).splitlines():
            print(f"  {visible(line, 1000)}", file=sys.stderr)
        return 1
    from checker.packs.detect import reference_problems

    unknown = reference_problems(pack, load_checks())
    if unknown:
        print(
            f"checker: {args.file}: detections name what this version doesn't have: "
            + "; ".join(unknown),
            file=sys.stderr,
        )
        return 1
    covers = list(dict.fromkeys(p.release for p in pack.exposure.packages))
    covers += list(dict.fromkeys(a.name for a in pack.exposure.applications))
    print(
        f"Valid: {pack.id} version {pack.version} ({visible(pack.title, 200)}),"
        f" for {', '.join(covers)}."
    )
    print("Checked only: nothing was trusted or added (adding a pack checks its signature).")
    return 0


def _packs_lock(base: Path):
    from checker.packs.store import packs_lock

    return packs_lock(base)


def cmd_packs_add(args: argparse.Namespace) -> int:
    from checker.checks import load_checks
    from checker.packs.format import MAX_BYTES
    from checker.packs.signing import MAX_SIGNATURE_BYTES
    from checker.packs.state import StateError
    from checker.packs.store import StoreError, add
    from checker.report import visible

    base = home()
    try:
        data = _read_untrusted(args.file, MAX_BYTES)
        signature = _read_untrusted(args.signature or f"{args.file}.minisig", MAX_SIGNATURE_BYTES)
        with _packs_lock(base):
            config = load_config(base)  # inside the lock: a key removed meanwhile counts
            stored, outcome = add(base, config.packs.trusted_keys, data, signature, load_checks())
    except (EvidenceError, OSError, StateError) as exc:
        print(f"checker: {exc.strerror if isinstance(exc, OSError) and exc.strerror else exc}",
              file=sys.stderr)  # fmt: skip
        return 1
    except StoreError as exc:
        print(f"checker: {args.file} wasn't added:", file=sys.stderr)
        for line in str(exc).splitlines():
            print(f"  {visible(line, 1000)}", file=sys.stderr)
        return 1
    pack = stored.pack
    print(
        f"{pack.id} version {pack.version} ({visible(pack.title, 200)}): {outcome}."
        f" Signed by {stored.signed_by.who} ({stored.signed_by.key.key_id})."
    )
    if outcome != "already in force":
        print("`checker analyze --all` applies it to every host's latest bundle.")
    return 0


def cmd_packs_list(args: argparse.Namespace) -> int:
    from checker.packs.store import active, retired
    from checker.report import visible

    base = home()
    try:
        config = load_config(base)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    usable, problems = active(base, config.packs.trusted_keys)
    if not usable:
        print("No pack is in force.")
    for stored in usable:
        pack = stored.pack
        print(
            f"{pack.id:28} v{pack.version:<4} {pack.published}  {visible(pack.title, 80)}"
            f"  (signed by {stored.signed_by.who})"
        )
    for problem in problems:
        print(f"checker: not used: {visible(problem, 300)}", file=sys.stderr)
    from checker.packs.pull import staleness
    from checker.packs.state import StateError, read_state

    try:
        pulled = staleness(read_state(base))
    except StateError:
        pulled = None
    if pulled:
        print(pulled)
    if args.retired:
        for pack_id, version, why in retired(base):
            print(f"retired: {pack_id} v{version}: {visible(why, 300)}")
    return 1 if problems else 0


def cmd_packs_show(args: argparse.Namespace) -> int:
    from checker.packs.store import active
    from checker.report import visible

    base = home()
    try:
        config = load_config(base)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    usable, _ = active(base, config.packs.trusted_keys)
    found = [s for s in usable if s.pack.id == args.id]
    if not found:
        print(f"checker: no pack {args.id!r} is in force", file=sys.stderr)
        return 1
    stored = found[0]
    pack = stored.pack
    exposure = pack.exposure
    print(f"{pack.id} version {pack.version}, published {pack.published}")
    print(f"  {visible(pack.title, 200)}")
    signer = stored.signed_by
    print(f"  Signed by {signer.who} ({signer.key.key_id}); sha256 {stored.sha256}")
    if pack.cves:
        print(f"  CVEs: {', '.join(pack.cves)}")
    window = exposure.window_end.isoformat() if exposure.window_end else "still active"
    print(f"  Exposure window: {exposure.window_start.isoformat()} to {window}")
    print(f"  A host exposed through it: odds of compromise times {exposure.likelihood_ratio:g}")
    for entry in exposure.packages:
        which = f" (installed versions {entry.versions})" if entry.versions else ""
        fixed = entry.fixed or "no fix yet"
        native = " (native: versions have no revision)" if entry.native else ""
        builds = " (Omarchy's builds)" if entry.omarchy else ""
        print(
            f"  {entry.release}{builds}: {', '.join(entry.binary_names)}{which}{native}:"
            f" fixed in {fixed}"
        )
    for app in exposure.applications:
        low = f", from {app.affected_from}" if app.affected_from else ""
        print(
            f"  {app.name} ({app.folder} folders; versions {app.versions}{low}):"
            f" fixed in {app.fixed or 'no fix yet'}"
        )
    for mitigation in pack.mitigations:
        expect = visible(mitigation.expect, 100)
        print(f"  Mitigation {mitigation.id}: {mitigation.setting.name} = {expect}")
    for detection in pack.detections:
        ratio = f"{detection.likelihood_ratio:g}"
        what = detection.check or visible(detection.title or "", 200)
        kind = "" if detection.check else (" (events)" if detection.events else " (snapshot)")
        when = detection.counts.replace("_", " ")
        print(f"  Detection {detection.id}: {what}{kind} (LR {ratio}, {when})")
    return 0


def cmd_packs_retire(args: argparse.Namespace) -> int:
    from checker.packs.store import StoreError, retire

    base = home()
    try:
        organization = load_config(base).packs.trusted_keys
    except (EvidenceError, ValidationError, yaml.YAMLError, OSError, UnicodeError):
        organization = None  # retiring still has to work: it's what's done when things go wrong
    try:
        with _packs_lock(base):
            names = retire(base, args.id, f"retired by hand: {args.reason}", True, organization)
    except (StoreError, OSError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    if not names:
        print(f"{args.id} isn't in force; pulls leave it out until it is added again.")
        return 0
    print(f"Retired: {', '.join(names)} (kept in packs/retired/; pulls leave it out).")
    print("`checker analyze --all` analyses every host's latest bundle without it.")
    return 0


def cmd_packs_keys(args: argparse.Namespace) -> int:
    from checker.packs.state import StateError
    from checker.packs.trust import TrustError, key_list

    base = home()
    try:
        config = load_config(base)
    except EvidenceError as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    try:
        listed = key_list(base)
    except (TrustError, StateError) as exc:
        print(f"checker: no NouriLoop key is trusted now: {exc}", file=sys.stderr)
        listed = None
    if listed is None:
        print("NouriLoop keys: no key list in force.")
    else:
        print(f"NouriLoop key list: serial {listed.serial}, issued {listed.issued}.")
        for entry in listed.pack_keys:
            from checker.packs.signing import public_key

            print(f"  trusted: {entry.name} ({public_key(entry.public_key).key_id})")
        for gone in listed.revoked:
            print(f"  revoked: {gone.key_id} since {gone.since}: {gone.reason}")
    if config.packs.trusted_keys:
        from checker.packs.signing import public_key

        print("Your organization's keys:")
        for entry in config.packs.trusted_keys:
            print(f"  {entry.name} ({public_key(entry.public_key).key_id})")
    return 0


def cmd_packs_keys_add(args: argparse.Namespace) -> int:
    from checker.packs.signing import MAX_SIGNATURE_BYTES
    from checker.packs.state import StateError
    from checker.packs.store import adopt, sweep
    from checker.packs.trust import TrustError, accept_key_list, key_list, read_key_list

    base = home()
    try:
        data = _read_untrusted(args.file, 64 * 1024)
        signature = _read_untrusted(args.signature or f"{args.file}.minisig", MAX_SIGNATURE_BYTES)
        with _packs_lock(base):
            config = load_config(base)
            retired = adopt(base, config.packs.trusted_keys)
            if read_key_list(data, signature) == key_list(base):
                print(f"Key list serial {key_list(base).serial} is already in force.")
                return 0
            new, old = accept_key_list(base, data, signature)
            retired += sweep(base, config.packs.trusted_keys)
    except (EvidenceError, OSError, TrustError, StateError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    print(f"Key list serial {new.serial} is in force" + (f" (was {old.serial})." if old else "."))
    for name in retired:
        print(f"Retired {name}: its signing key is no longer trusted.")
    return 0


def cmd_packs_pull(args: argparse.Namespace) -> int:
    """Download and verify, then say what changed."""
    from checker.checks import load_checks
    from checker.packs.pull import PullError, pull
    from checker.packs.state import StateError
    from checker.packs.trust import TrustError

    base = home()
    try:
        config = load_config(base)
        source = config.packs.source
        if args.source:
            try:
                source = (
                    type(config.packs)
                    .model_validate(config.packs.model_dump() | {"source": args.source})
                    .source
                )
            except ValidationError as exc:
                print(f"checker: --source {exc.errors()[0]['msg'].removeprefix('Value error, ')}",
                      file=sys.stderr)  # fmt: skip
                return 2
        print(f"Pulling from {visible(source, 300)}")
        with _packs_lock(base):
            config = load_config(base)  # inside the lock, as `packs add` reads it
            done = pull(base, config.packs.trusted_keys, load_checks(), source)
    except PullError as exc:
        if exc.pulled is not None:
            _print_pulled(exc.pulled)
        print(f"checker: nothing more was pulled: {visible(str(exc), 500)}", file=sys.stderr)
        return 1
    except (EvidenceError, OSError, StateError, TrustError) as exc:
        if getattr(exc, "pulled", None) is not None:
            _print_pulled(exc.pulled)
        print(f"checker: nothing more was pulled: {visible(str(exc), 500)}", file=sys.stderr)
        return 1
    _print_pulled(done)
    if not (done.changed() or done.problems):
        print("Nothing new.")
    return 1 if done.problems else 0


def _print_pulled(done) -> None:
    if done.key_list:
        new, old = done.key_list
        print(f"Key list serial {new} is in force" + (f" (was {old})." if old else "."))
    for name in done.retired_by_keys:
        print(f"Retired {name}: its signing key is no longer trusted.")
    if done.index_serial is not None:
        print(f"Index serial {done.index_serial}, issued {(done.index_issued or '')[:16]}.")
    for pack_id, version, outcome in done.added:
        print(f"{visible(pack_id, 80)} version {version}: {outcome}.")
    for name in done.withdrawn:
        print(f"Retired {name}: withdrawn by the source.")
    for note in done.notes:
        print(f"checker: note: {visible(note, 300)}", file=sys.stderr)
    for problem in done.problems:
        print(f"checker: {visible(problem, 500)}", file=sys.stderr)
    if done.changed():
        print("`checker analyze --all` applies the packs in force to every host's latest bundle.")


def cmd_packs_index(args: argparse.Namespace) -> int:
    from checker.packs.release import ReleaseError, write_index

    try:
        withdraw = {}
        for item in args.withdraw:
            pack_id, equals, reason = item.partition("=")
            if not equals or not reason.strip():
                raise ReleaseError(f"--withdraw {item!r}: give ID=REASON")
            withdraw[pack_id.strip()] = reason.strip()
        path, index, warnings = write_index(
            Path(args.directory), args.serial, withdraw, forget=tuple(args.forget)
        )
        for warning in warnings:
            print(f"checker: note: {warning}", file=sys.stderr)
    except (ReleaseError, OSError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {path}: serial {index.serial}, {len(index.packs)} pack(s),"
          f" {len(index.withdrawn)} withdrawn.")  # fmt: skip
    print(f"Sign it with the pack key: minisign -S -s <pack key> -m {path}")
    return 0


def cmd_packs_trust_add(args: argparse.Namespace) -> int:
    from checker.packs.signing import SignatureError, public_key
    from checker.packs.state import StateError
    from checker.packs.trust import TrustError, check_organization_key
    from checker.settings import change_trusted_keys

    base = home()

    def added(current: list) -> list:
        from checker.evidence import TrustedKey

        check_organization_key(base, key, [TrustedKey(**k) for k in current])
        return [*current, {"name": args.name, "public_key": key.text}]

    try:
        key = public_key(_read_untrusted(args.key, 4096).decode("ascii", "replace"))
        with _packs_lock(base):
            change_trusted_keys(base, added)
    except (EvidenceError, OSError, SignatureError, TrustError, StateError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    print(f"Trusted for your packs: {args.name} ({key.key_id}). Recorded (checker config history).")
    return 0


def cmd_packs_trust_remove(args: argparse.Namespace) -> int:
    from checker.packs.state import StateError
    from checker.packs.store import sweep
    from checker.settings import change_trusted_keys

    base = home()

    def removed(current: list) -> list:
        kept = [k for k in current if k["name"] != args.name]
        if len(kept) == len(current):
            raise EvidenceError(f"no trusted key is named {args.name!r}")
        return kept

    try:
        with _packs_lock(base):
            _, _, config = change_trusted_keys(base, removed)
            retired = sweep(base, config.packs.trusted_keys)
    except (EvidenceError, OSError, StateError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    print(f"No longer trusted: {args.name}. Recorded (checker config history).")
    for name in retired:
        print(f"Retired {name}: it was signed with that key.")
    return 0


def _passwords_from_page() -> dict[str, str] | None:
    """One line, read from the descriptor: the rest of standard input is watched for its closing,
    and a Python file object shared with a daemon thread can stop the interpreter exiting."""
    line = b""
    while not line.endswith(b"\n"):
        chunk = os.read(0, 4096)
        if not chunk:
            break
        line += chunk
    try:
        typed = json.loads(line)
    except ValueError:  # nothing of what was read goes in a message
        return None
    if not isinstance(typed, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in typed.items()
    ):
        return None
    return typed


def _stop_when_stdin_closes() -> None:
    """The web server holds it open, so this can't outlive the server and keep the run's lock."""
    with contextlib.suppress(OSError):
        while os.read(0, 4096):
            pass
    os.kill(os.getpid(), signal.SIGTERM)


class _WithoutThese:
    """Output with these strings taken out, whatever a server managed to make the tool repeat."""

    def __init__(self, stream, secrets):
        self._stream = stream
        found = {secret for secret in secrets if secret}
        found |= {str(visible(secret)) for secret in found}
        # In one pass, longest first, so a short one can't break up a long one or the placeholder.
        ordered = sorted(found, key=len, reverse=True)
        self._secrets = re.compile("|".join(map(re.escape, ordered))) if ordered else None

    def write(self, text: str) -> int:
        if self._secrets:
            text = self._secrets.sub("[password]", text)
        return self._stream.write(text)

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _progress_line(words: str) -> None:
    """A step of a check run from a page, at once, for the page's summary (U.7)."""
    from checker.schedule import PROGRESS

    print(f"{PROGRESS}{words}", flush=True)


def cmd_run(args: argparse.Namespace) -> int:
    """One pass, as a timer starts it: collect, analyze, report, purge what
    has expired, and alert on hosts that got worse (checker.schedule)."""
    import yaml

    from checker import schedule

    base = home()
    try:
        config = load_config(base)
        inventory = _inventory_for_priors()
        hosts = _select_hosts(args)
        identity = _identity(args, base)
    except (EvidenceError, KeyError, ValidationError, yaml.YAMLError) as exc:
        print(f"checker: {exc.args[0] if isinstance(exc, KeyError) else exc}", file=sys.stderr)
        return schedule.EXIT_SETUP
    if not hosts:
        print("checker: no hosts selected", file=sys.stderr)
        return schedule.EXIT_SETUP
    typed = None
    if args.from_web_page:
        if not args.unattended:
            print("checker: --from-web-page goes with --unattended", file=sys.stderr)
            return schedule.EXIT_SETUP
        typed = _passwords_from_page()
        if typed is None:
            print("checker: the passwords on standard input aren't JSON by host", file=sys.stderr)
            return schedule.EXIT_SETUP
        sys.stdout = _WithoutThese(sys.stdout, typed.values())
        sys.stderr = _WithoutThese(sys.stderr, typed.values())
    schedule.stop_on_sigterm()
    if args.from_web_page:
        threading.Thread(target=_stop_when_stdin_closes, daemon=True).start()
    try:
        result = schedule.run(
            base, config, hosts, identity, inventory,
            unattended=args.unattended, days=args.days, parallel=args.parallel,
            typed_passwords=typed,
            progress=_progress_line if args.from_web_page else None,
        )  # fmt: skip
    except schedule.Busy as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return schedule.EXIT_BUSY
    except schedule.Stopped:
        print("checker: stopped", file=sys.stderr)
        return schedule.EXIT_STOPPED
    except Exception as exc:  # noqa: BLE001 - unforeseen: say so, and tell someone
        print(f"checker: the run stopped: {type(exc).__name__}: {exc}", file=sys.stderr)
        failed = schedule.notify_crash(config, exc)
        if failed:
            print(f"checker: the notify command failed too: {failed}", file=sys.stderr)
        return schedule.EXIT_FAILED
    for item in result.hosts:
        band = item.band or "-"
        shown = f" ({percent(item.probability)})" if item.probability is not None else ""
        if args.from_web_page:  # results stay encrypted: the page points to where they're shown
            print(f"{item.host:20} {item.collected}")
        else:
            print(f"{item.host:20} {item.collected:12} {band}{shown}")
        if item.problem:
            print(f"checker: {item.host}: {item.problem}", file=sys.stderr)
    for problem in result.problems:
        print(f"checker: {problem}", file=sys.stderr)
    if args.from_web_page:
        if result.notified:
            print(f"checker: the notify command failed: {result.notified}", file=sys.stderr)
        return result.exit_status()
    if result.report:
        print(f"Report written to {result.report}")
    if result.alerting:
        print("\nNeeds a look:")
        for line in result.alerting:
            print(f"  {line}")
        if not config.notify_command:
            print("(No notify_command is set, so no one else was told.)")
        elif result.notified:
            print(
                f"checker: the notify command failed: {result.notified}; these are sent again"
                " with the next run's",
                file=sys.stderr,
            )
        else:
            print("The notify command was given the summary.")
    return result.exit_status()


def cmd_schedule_install(
    args: argparse.Namespace, pause: Callable[[float], None] | None = None
) -> int:
    import getpass
    import os
    import time

    from checker import schedule

    pause = pause or time.sleep
    base = home()
    try:
        load_config(base)
        at = schedule.parse_time(args.at)
        hosts = load_inventory().hosts
    except (EvidenceError, ValueError) as exc:
        print(f"checker: {exc}", file=sys.stderr)
        return 2
    env = schedule.timer_environment(base, hosts)
    unsafe = schedule.systemd_unsafe(env) if sys.platform != "darwin" else []
    if unsafe:
        print(
            "checker: a systemd unit can't hold these paths (quotes, backslashes, $, ` or"
            " control characters): " + ", ".join(repr(w) for w in unsafe),
            file=sys.stderr,
        )
        return 2
    problems = schedule.unattended_problems(hosts)
    for problem in problems:
        print(f"Warning: {problem}")
    if problems:
        print("Until that changes, each scheduled run leaves those hosts out and says so.")
    if "SSH_AUTH_SOCK" in env:
        print(
            f"It uses the SSH agent at {env['SSH_AUTH_SOCK']}: its key must be unlocked when"
            " the run starts, or the run waits for a passphrase no one types."
        )
    if sys.platform == "darwin" and os.environ.get("SSH_CONNECTION"):
        print("A launchd agent runs while you are logged in at the Mac (not over SSH).")
    try:
        where = schedule.install(base, at, hosts, say=print, pause=pause)
    except schedule.InstallFailed as exc:
        print(f"checker: {exc}", file=sys.stderr)
        if any(sign in str(exc) for sign in ("connect to", "XDG_RUNTIME_DIR")):
            print(
                "This account's own systemd isn't running, or can't be found. To keep it running"
                f" with no one logged in: sudo loginctl enable-linger {getpass.getuser()}",
                file=sys.stderr,
            )
        return 1
    print(
        f"`checker run --all --unattended` will run every day at {args.at} (this machine's time)."
    )
    print(f"Its output: {where.logs}")
    if sys.platform != "darwin" and schedule.lingering(getpass.getuser()) is False:
        print(
            "It runs only while you are logged in. To run it at night with no one logged"
            f" in: sudo loginctl enable-linger {getpass.getuser()}"
        )
    return 0


def cmd_schedule_remove(args: argparse.Namespace) -> int:
    from checker import schedule

    try:
        deleted, stopped = schedule.remove_timer(home())
    except schedule.InstallFailed as exc:
        print(f"checker: not stopped: {exc}", file=sys.stderr)
        return 1
    if not stopped:
        print("No timer is installed.")
        return 0
    for path in deleted:
        print(f"Deleted {path}")
    print("Scheduled runs stopped.")
    return 0


def cmd_schedule_show(args: argparse.Namespace) -> int:
    from checker import schedule

    where = schedule.placement(sys.platform, (3, 0), {}, home(), Path.home())
    present = [path for path in where.files if path.exists()]
    if not present:
        print("No timer is installed: `checker schedule install --at HH:MM` adds one.")
        return 0
    for path in present:
        print(f"Installed: {path}")
    print(f"Output of past runs: {where.logs}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        print(f"checker {__version__}")
        parser.print_help()
        return 0
    try:
        return handler(args)
    except EvidenceError as exc:  # a store that can't be reached, read or found: words, not a trace
        print(f"checker: {exc}", file=sys.stderr)
        return 1
    except DATABASE_ERRORS as exc:  # or one lost after opening
        print(f"checker: {store_unreadable(exc)}", file=sys.stderr)
        return 1
