"""Changing settings after `checker init` (`checker config`), and what each
choice means in words, as `init` and `config show` print it.

Only the settings listed in SETTABLE can be changed here; lists and maps
(group priors, web users) are edited in `config.yaml` by hand. Every change
is validated as `init` validates it and recorded in the database's
append-only `config_changes` table. The file is written back whole, so
comments added to it by hand don't survive a change.
"""

import hashlib
import json
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from checker.advisor.keys import ENVIRONMENT_VARIABLE, KEYRING_USERNAME, key_places
from checker.advisor.prices import PRICES, server_fallback
from checker.evidence import (
    Config,
    EvidenceError,
    Store,
    config_file,
    database_file,
    is_local,
    load_config,
    store_exists,
)
from checker.files import atomic_write, locked

EXEC_RECORDS = {
    "web": "the web server's accounts",
    "privileged": "the web server's, root, service and administrator accounts",
    "all": "every account",
}
HOME_TEXT = {
    "off": "not collected (hashes only)",
    "privileged": "collected, masked, for root, service and administrator accounts",
    "all": "collected, masked, for every account",
}
REDACTION = {
    "pseudonymize": (
        "server names, IP addresses, usernames, email addresses and SSH key fingerprints"
        " are replaced with placeholders such as USER-2-7f3a before sending, and restored"
        " here when the answer returns"
    ),
    "strict": "only the kinds of finding, counts, scores and kinds of coverage gap are sent",
    "none": "excerpts are sent as collected (after secret masking)",
}

# What a request carries, by redaction mode: what the advisor's question
# and summary say leaves the organization.
SENT = {
    "pseudonymize": (
        "findings, their scores, short masked excerpts of the evidence behind them, the"
        " related whitelist rules and coverage gaps"
    ),
    "none": (
        "findings, their scores, short masked excerpts of the evidence behind them, the"
        " related whitelist rules and coverage gaps"
    ),
    "strict": "only the kinds of finding, their counts and scores, and the kinds of coverage gap",
}
SENT_DETAIL = {
    "pseudonymize": (
        "Server names, IP addresses, usernames, email addresses and SSH key fingerprints"
        " are replaced with placeholders first."
    ),
    "none": (
        "Excerpts are sent as collected, after secret masking, with server names, IP"
        " addresses, usernames and email addresses in them."
    ),
    "strict": "No names, addresses or excerpts are sent.",
}


ANTHROPIC = "to Anthropic, with your organization's own API key"


def recipient(api: str, base_url: str | None) -> str:
    """Who receives a request, in words: Anthropic, this machine, or
    another server (and whether the way there is encrypted)."""
    if not base_url:
        return ANTHROPIC if api == "anthropic" else "to the OpenAI-compatible API"
    if is_local(base_url):
        return f"to a server on this machine (loopback), at {base_url}"
    kind = "Anthropic-compatible" if api == "anthropic" else "OpenAI-compatible"
    plain = ", not encrypted on the way (http)" if base_url.startswith("http:") else ""
    return f"to the server at {base_url} ({kind} API{plain})"


def recipients(advisor) -> str:
    """Who receives the case: the model's server, and the fallback model's
    when declined requests go to one."""
    to = recipient(advisor.api, advisor.base_url)
    if advisor.fallback == "model":
        fallback = advisor.fallback_model
        to += (
            f", and, when a request is declined, {recipient(fallback.api, fallback.base_url)}"
            f" for the fallback model, {fallback.model}"
        )
    return to


def advisor_question(
    redaction: str, to: str = ANTHROPIC, when: str = "you run `checker advise`"
) -> str:
    """What `init` says before asking, and `config set advisor.enabled on`
    after turning it on: what would leave, under this redaction mode, and
    to whom."""
    text = (
        "The optional AI advisor can explain findings, propose whitelist rules for you"
        f" to review, suggest better coverage and advise on remediation. When {when},"
        f" it sends {SENT[redaction]} {to}. {SENT_DETAIL[redaction]}"
        " It never connects to your servers and never changes a score or a setting."
        " Everything else in the tool works without it (security and privacy policy §9)."
    )
    return textwrap.fill(text, 78)


def key_source_words(
    source: str, places: tuple[str, str] = (ENVIRONMENT_VARIABLE, KEYRING_USERNAME)
) -> str:
    variable, username = places
    if source == "env":
        return f"the {variable} environment variable"
    if source == "keyring":
        return f"the OS keyring (service compromise-checker, username {username})"
    if source == "none":
        return "nowhere: the server takes no key"
    return f"the output of `{source.removeprefix('command:')}`"


def describe(config: Config) -> list[str]:
    """Each choice in words: what is collected, and what may leave."""
    return [*_describe(config), _verify_line(config), _updates_line(config)]


def _verify_line(config: Config) -> str:
    verify = config.verify
    if not verify.enabled:
        return (
            "PAM modules: not checked against the distribution's packages"
            " (verify.enabled is off), so a routine PAM update reads as a break-in"
        )
    mirrors = [m for m in (verify.ubuntu_archive, verify.rocky, verify.almalinux) if m]
    older = (
        "; for older versions also Ubuntu's dated copies (snapshot.ubuntu.com), Launchpad"
        ", the Rocky and AlmaLinux vaults and Arch's archive (verify.older_versions turns that off)"
        if verify.older_versions
        else "; older versions aren't looked for (verify.older_versions is off)"
    )
    return (
        "PAM modules: checked against the distribution's own packages, which this"
        " machine downloads (public files, by name and version; no server names or findings)"
        + (
            f" from your mirrors ({', '.join(mirrors)}) for the current lists"
            if mirrors
            else " from the distributions' own servers"
        )
        + older
        + f"; {verify.seconds_per_server} seconds a server and"
        f" {verify.seconds_per_run} seconds a run at most"
    )


def _updates_line(config: Config) -> str:
    return "Newer versions: " + (
        "the web interface asks GitHub once a day for the public list of releases"
        if config.updates.check
        else "not checked for (updates.check is off)"
    )


def _describe(config: Config) -> list[str]:
    lines = [
        "Text of start-up files and user units in home directories: " + HOME_TEXT[config.home_text],
        "Web access logs: "
        + ("collected, masked" if config.web_access_logs else "not collected (error logs only)"),
        f"Program starts from the audit log, for: {EXEC_RECORDS[config.exec_records]}",
    ]
    advisor = config.advisor
    if not advisor.enabled:
        lines.append(
            "AI advisor: off. Nothing is sent anywhere but the SSH sessions to your servers"
            + (", requests for public package files" if config.verify.enabled else "")
            + (" and what your notify command sends." if config.notify_command else ".")
        )
        return lines + [_notifications(config)]
    to = recipient(advisor.api, advisor.base_url)
    main_places = key_places(advisor.api, advisor.base_url)
    lines += [
        f"AI advisor: on, model {advisor.model}"
        + (f", effort {advisor.effort}" if advisor.api == "anthropic" else "")
        + (
            ", no API key (the server takes none)."
            if advisor.api_key_source == "none"
            else f", API key from {key_source_words(advisor.api_key_source, main_places)}."
        ),
        f"  Sent only when you run `checker advise`: {SENT[advisor.redaction]},"
        + (" to Anthropic with your own account." if to == ANTHROPIC else f" {to}."),
        f"  Redaction: {advisor.redaction}: {REDACTION[advisor.redaction]}.",
        *(
            [
                f"  Explaining quiet hosts (Low, no chain, nothing medium or worse) in"
                f" `checker advise --all`: the triage model, {advisor.triage_model}"
                + _triage_doubt(advisor)
                + (
                    "; it has no server-side fallback, so its declines aren't re-run"
                    if advisor.fallback == "anthropic" and not server_fallback(advisor.triage_model)
                    else ""
                )
                + "."
            ]
            if advisor.triage_model
            else []
        ),
        "  `checker config check-key` checks the key can be read, without sending anything.",
        f"  Asks before a run whose likely cost is above ${advisor.max_cost_per_run:.2f}"
        " (the most it can cost is shown too), or whose cost isn't known.",
        "  If the model's safety checks decline a request: " + _on_decline(advisor),
    ]
    if advisor.inference_geo:
        elsewhere = advisor.base_url or (
            advisor.fallback == "model"
            and (advisor.fallback_model.api != "anthropic" or advisor.fallback_model.base_url)
        )
        lines.append(
            f"  Inference geography: {advisor.inference_geo}"
            + (
                " (Anthropic's own API keeps to it; other servers aren't asked to)."
                if elsewhere
                else "."
            )
        )
    return lines + [_notifications(config)]


def packs_line(config: Config) -> str:
    """Which threat packs apply, in words (`checker config show`)."""
    rules = {"all": "every pack in force", "none": "none"}
    groups = config.packs.group_apply
    return (
        f"Threat packs applied to each host: {rules.get(config.packs.apply, config.packs.apply)}"
        + (
            f"; groups' own: {', '.join(f'{g}: {r}' for g, r in sorted(groups.items()))}"
            if groups
            else ""
        )
        + " (a host's own rule wins: `checker hosts packs HOST`)."
    )


def _notifications(config: Config) -> str:
    if not config.notify_command:
        return "Notifications: none (`checker run` prints which hosts need a look)."
    return (
        f"Notifications: when `checker run` finds a host that needs a look, a short summary"
        f" (host names, bands, new findings' titles, the report's path) is given to"
        f" `{config.notify_command}`; what it sends, and where, is up to it."
    )


def _triage_doubt(advisor) -> str:
    """A triage model that may not be served where it would be sent."""
    model = advisor.triage_model or ""
    if advisor.api == "openai" and model.startswith("claude-"):
        return f" (a Claude name, sent to {advisor.base_url}: check that server has it)"
    if advisor.api == "anthropic" and not advisor.base_url and model not in PRICES:
        return " (no price is known for it: runs will ask, and Anthropic may not know it)"
    return ""


def _on_decline(advisor) -> str:
    if advisor.fallback == "anthropic" and not server_fallback(advisor.model):
        return f"nothing more is sent: {advisor.model} has no server-side fallback."
    if advisor.fallback == "anthropic":
        return (
            "it is re-run on the model Anthropic recommends for that kind of decline"
            " (same provider and account), and the report names both."
        )
    if advisor.fallback == "model":
        fallback = advisor.fallback_model
        places = key_places(fallback.api, fallback.base_url, fallback=True)
        return (
            f"the same request, with the same redaction, is re-run on {fallback.model},"
            f" sent {recipient(fallback.api, fallback.base_url)}, with its key from"
            f" {key_source_words(fallback.api_key_source, places)}; the report names both."
        )
    return "nothing more is sent; the report says it was declined."


# --- Changing a setting ----------------------------------------------------------

MOST_RETENTION_DAYS = 36500  # far beyond this, the date a purge works out can't be represented


def _bool(text: str) -> bool:
    words = {"on": True, "yes": True, "true": True, "off": False, "no": False, "false": False}
    if text.lower() not in words:
        raise ValueError("must be on or off")
    return words[text.lower()]


def _optional(text: str) -> str | None:
    return None if text.lower() in ("", "none") else text


def _retention(text: str) -> int:
    days = int(text)
    if days > MOST_RETENTION_DAYS:
        raise ValueError(f"at most {MOST_RETENTION_DAYS} days, which is 100 years")
    return days


@dataclass(frozen=True)
class Setting:
    path: tuple[str, ...]
    parse: Any  # text -> value; the model validates the value
    help: str


SETTABLE: dict[str, Setting] = {
    ".".join(s.path): s
    for s in (
        Setting(("home_text",), str, "off, privileged or all"),
        Setting(("web_access_logs",), _bool, "on or off"),
        Setting(("exec_records",), str, "web, privileged or all"),
        Setting(("retention_days",), _retention, "days evidence is kept (default 90)"),
        Setting(
            ("stale_after_days",),
            int,
            "days before the fleet view calls a collection old (default 3; raise it if"
            " you check less often than daily)",
        ),
        Setting(("prior",), float, "prior probability of compromise (default 0.02)"),
        Setting(
            ("base_profile",),
            _bool,
            "on (default) or off: the shipped base profile's rules apply to every host",
        ),
        Setting(
            ("packs", "apply"),
            str,
            "threat packs applied to hosts with no rule of their own or their group's: all"
            " (default), none, 'only: ID, ...' or 'except: ID, ...'",
        ),
        Setting(
            ("packs", "source"),
            str,
            "where `checker packs pull` downloads from (https://; default NouriLoop's repository)",
        ),
        Setting(
            ("notify_command",),
            _optional,
            "a command given a short summary when a scheduled run finds a host worse, or none",
        ),
        Setting(
            ("updates", "check"),
            _bool,
            "on (default) or off: whether the web interface asks GitHub daily for a newer version",
        ),
        Setting(
            ("verify", "enabled"),
            _bool,
            "on (default) or off: whether PAM modules are checked against the"
            " distribution's own packages, which the checker downloads",
        ),
        Setting(
            ("verify", "seconds_per_server"),
            int,
            "the time that check gets for each server (default 60)",
        ),
        Setting(
            ("verify", "seconds_per_run"),
            int,
            "the time that check gets for all servers in one run together, counting only"
            " time spent downloading (default 600)",
        ),
        Setting(
            ("verify", "older_versions"),
            _bool,
            "on (default) or off: whether versions no longer in the current lists are looked"
            " for in Ubuntu's dated copies and the Rocky and AlmaLinux vaults",
        ),
        Setting(("verify", "ubuntu_archive"), _optional, "your own Ubuntu mirror, or none"),
        Setting(("verify", "rocky"), _optional, "your own Rocky Linux mirror, or none"),
        Setting(("verify", "almalinux"), _optional, "your own AlmaLinux mirror, or none"),
        Setting(
            ("analysis", "minutes_per_host"),
            int,
            "the time each host's analysis gets before it's stopped, in minutes (default 15)",
        ),
        Setting(("advisor", "enabled"), _bool, "on or off"),
        Setting(("advisor", "model"), str, "the model's name (default claude-opus-5-5)"),
        Setting(
            ("advisor", "triage_model"),
            _optional,
            "for quiet hosts in `advise --all`, e.g. claude-haiku-5-5; none: the model",
        ),
        Setting(("advisor", "effort"), str, "low, medium, high, xhigh or max"),
        Setting(("advisor", "redaction"), str, "pseudonymize, strict or none"),
        Setting(("advisor", "api_key_source"), str, "env, keyring, none or command:<command>"),
        Setting(("advisor", "inference_geo"), _optional, "e.g. us, or none"),
        Setting(
            ("advisor", "max_cost_per_run"),
            float,
            "US dollars, checked against the likely cost (default 1.00)",
        ),
        Setting(("advisor", "api"), str, "anthropic (default) or openai (OpenAI-compatible)"),
        Setting(("advisor", "base_url"), _optional, "the server's address, or none: Anthropic's"),
        Setting(("advisor", "fallback"), str, "on a decline: anthropic (default), model or off"),
        Setting(("advisor", "fallback_model", "model"), _optional, "the fallback model's name"),
        Setting(("advisor", "fallback_model", "api"), str, "anthropic or openai"),
        Setting(("advisor", "fallback_model", "base_url"), _optional, "its server, or none"),
        Setting(
            ("advisor", "fallback_model", "api_key_source"),
            str,
            "env, keyring, none or command:<command>",
        ),
    )
}


def _get(data: dict[str, Any], path: tuple[str, ...]) -> Any:
    for name in path:
        data = data[name]
    return data


def value_of(config: Config, key: str) -> Any:
    return _get(config.model_dump(), SETTABLE[key].path)


def message(exc: ValidationError, key: str) -> str:
    error = exc.errors()[0]
    return f"{key}: {error['msg'].removeprefix('Value error, ')}"


GROUP_APPLY = "packs.group_apply."


def _setting(key: str) -> Setting | None:
    """A key's setting: one of SETTABLE, or a group's pack rule
    (`packs.group_apply.<group>`, whose value `default` removes it)."""
    if not key.startswith(GROUP_APPLY):
        return SETTABLE.get(key)
    group = key.removeprefix(GROUP_APPLY)  # the configuration checks it is a group name
    return Setting(
        ("packs", "group_apply", group),
        lambda text: None if text.strip() == "default" else text,
        "the group's threat-pack rule, or default",
    )


def change(
    home: Path, key: str, text: str, unchanged_from: str | None = None
) -> tuple[Any, Any, Config]:
    """Set `key` to the value `text` names: validated against the whole
    configuration, recorded, then written. Returns (old, new, config); a
    value equal to the current one changes and records nothing.
    `unchanged_from`: refuse if the value isn't that (no value: ""), checked
    under the lock the write holds."""
    setting = _setting(key)
    if setting is None:
        raise EvidenceError(
            f"no setting {key!r}; settable: {', '.join(SETTABLE)}, {GROUP_APPLY}<group>"
        )
    try:
        value = setting.parse(text)
    except ValueError as exc:
        raise EvidenceError(f"{key}: {exc}") from None
    path = config_file(home)
    with locked(path):
        current = load_config(home)
        data = current.model_dump()
        parent = _get(data, setting.path[:-1])
        old = parent.get(setting.path[-1])
        if unchanged_from is not None and (old or "") != unchanged_from:
            raise ConfigChangedMeanwhile
        if value is None and key.startswith(GROUP_APPLY):
            parent.pop(setting.path[-1], None)
        else:
            parent[setting.path[-1]] = value
        try:
            config = Config.model_validate(data)
        except ValidationError as exc:
            raise EvidenceError(message(exc, key)) from None
        new = _get(config.model_dump(), setting.path[:-1]).get(setting.path[-1])
        if new == old:
            return old, new, current
        before = path.read_text(encoding="utf-8")
        store = Store(database_file(home))
        try:
            store.record_config_change(
                key,
                old,
                new,
                lambda: atomic_write(path, yaml.safe_dump(config.model_dump(), sort_keys=False)),
                lambda: atomic_write(path, before),
            )
        finally:
            store.close()
    return old, new, config


class ConfigChangedMeanwhile(Exception):
    """The configuration isn't as it was when the change was asked for."""


def config_version(config: Config) -> str:
    """Changes when any setting does: what a form was filled in against."""
    text = json.dumps(config.model_dump(mode="json"), sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


def problems_in(home: Path, texts: dict[str, str]) -> list[tuple[str, str]]:
    """What's wrong with setting these together, as (where, words), changing nothing: each value
    that can't be read, then everything the settings as a whole would refuse with the rest, so
    all of it shows at once. `where` is the setting's key, or empty when it's about more than
    one."""
    data = load_config(home).model_dump()
    found = []
    for key, text in texts.items():
        setting = SETTABLE.get(key)
        if setting is None:
            found.append((key, f"no setting {key!r}"))
            continue
        try:
            value = setting.parse(text)
        except ValueError as exc:
            found.append((key, str(exc)))
            continue
        _get(data, setting.path[:-1])[setting.path[-1]] = value
    try:  # those that couldn't be read keep their current values here
        Config.model_validate(data)
    except ValidationError as exc:
        for error in exc.errors():
            where = ".".join(str(part) for part in error["loc"])
            found.append((where, error["msg"].removeprefix("Value error, ")))
    return found


def change_many(home: Path, texts: dict[str, str], expected: str) -> dict[str, tuple[Any, Any]]:
    """Several settings as one change: validated together, recorded together, all or none, and
    only if the configuration is still the version they were worked out from. Returns each that
    changed, as (old, new)."""
    path = config_file(home)
    with locked(path):
        current = load_config(home)
        if config_version(current) != expected:
            raise ConfigChangedMeanwhile
        data = current.model_dump()
        for key, text in texts.items():
            setting = SETTABLE.get(key)
            if setting is None:
                raise EvidenceError(f"no setting {key!r}")
            try:
                value = setting.parse(text)
            except ValueError as exc:
                raise EvidenceError(f"{key}: {exc}") from None
            _get(data, setting.path[:-1])[setting.path[-1]] = value
        try:
            config = Config.model_validate(data)
        except ValidationError as exc:
            error = exc.errors()[0]
            where = ".".join(str(part) for part in error["loc"])
            raise EvidenceError(f"{where}: {error['msg'].removeprefix('Value error, ')}") from None
        changed = {
            key: (value_of(current, key), value_of(config, key))
            for key in texts
            if value_of(current, key) != value_of(config, key)
        }
        if not changed:
            return {}
        before = path.read_text(encoding="utf-8")
        store = Store(database_file(home))
        try:
            store.record_config_changes(
                [(key, old, new) for key, (old, new) in changed.items()],
                lambda: atomic_write(path, yaml.safe_dump(config.model_dump(), sort_keys=False)),
                lambda: atomic_write(path, before),
            )
        finally:
            store.close()
    return changed


def remove_host(home: Path, name: str) -> None:
    """Take a host out of the inventory, and its saved password with it unless another entry uses
    it (security and privacy policy §6). PasswordNotDeleted if it's off the list but that couldn't
    be done."""
    from checker import credentials

    removed = _remove_host(home, name)  # the entry as it was under the lock, not read before it
    if removed.password_source != "saved":  # noqa: S105 - a source name
        return
    try:
        credentials.forget_unless_used(removed, home)
    except (OSError, credentials.SavedPasswordsUnreadable) as exc:
        raise credentials.PasswordNotDeleted(f"{type(exc).__name__}: {exc}") from exc


def _remove_host(home: Path, name: str):
    """Take a host out of the inventory, and give back the one taken out; its own threat-pack
    rule, if it had one, is recorded as gone (`hosts.<name>.packs`), so a host added again under
    the name doesn't lose it unseen."""
    from checker.inventory import hosts_file, load_inventory, save_inventory

    path = hosts_file(home)
    with locked(path):
        inventory = load_inventory(path)
        host = inventory.get(name)
        rule = host.packs
        settings = host.model_dump(mode="json", exclude_defaults=True)
        inventory.remove(name)
        if not store_exists(home):  # not set up yet, so nothing to keep the record in
            save_inventory(inventory, path)
            return host
        before = path.read_text(encoding="utf-8")
        store = Store(database_file(home))
        try:
            changes = [(f"hosts.{name}", settings, None)]
            if rule is not None:
                changes.append((f"hosts.{name}.packs", rule, None))
            store.record_config_changes(
                changes,
                lambda: save_inventory(inventory, path),
                lambda: atomic_write(path, before),
            )
        finally:
            store.close()
    return host


def add_host(home: Path, new, refuse_if_listed) -> None:
    """Add a host with its settings recorded (`hosts.<name>`), since going round by removing and
    adding it again would otherwise set what `change_host` records. `refuse_if_listed` is raised
    if the name is in the list."""
    from checker.inventory import hosts_file, load_inventory, save_inventory

    path = hosts_file(home)
    with locked(path):
        inventory = load_inventory(path)
        if any(host.name == new.name for host in inventory.hosts):
            raise refuse_if_listed
        inventory.add(new)
        before = path.read_text(encoding="utf-8") if path.exists() else None
        store = Store(database_file(home))
        try:
            store.record_config_change(
                f"hosts.{new.name}",
                None,
                new.model_dump(mode="json", exclude_defaults=True),
                lambda: save_inventory(inventory, path),
                lambda: path.unlink() if before is None else atomic_write(path, before),
            )
        finally:
            store.close()


def change_host_packs(
    home: Path, name: str, rule: str | None, unchanged_from: str | None = None
) -> tuple[Any, Any]:
    """Set a host's own threat-pack rule in the inventory (None: its
    group's or the configuration's), recorded like a setting
    (`hosts.<name>.packs` in `checker config history`): who turned a pack
    off for a host, and when, stays known. Returns (old, new). `unchanged_from`:
    refuse if its rule isn't that (no rule: ""), checked under the write's lock."""
    from checker.inventory import Host, hosts_file, load_inventory, save_inventory

    path = hosts_file(home)
    with locked(path):
        inventory = load_inventory(path)
        host = inventory.get(name)
        if unchanged_from is not None and (host.packs or "") != unchanged_from:
            raise HostChangedMeanwhile(name)
        new = Host.model_validate(host.model_dump() | {"packs": rule}).packs
        old = host.packs
        if new == old:
            return old, new
        host.packs = new
        before = path.read_text(encoding="utf-8")
        store = Store(database_file(home))
        try:
            store.record_config_change(
                f"hosts.{name}.packs",
                old,
                new,
                lambda: save_inventory(inventory, path),
                lambda: atomic_write(path, before),
            )
        finally:
            store.close()
    return old, new


def change_host_port_scan(home: Path, name: str, on: bool) -> tuple[bool, bool]:
    """Turn a host's outside port scan on or off (checker.outside), recorded like a setting
    (`hosts.<name>.port_scan` in `checker config history`): a scan turned off stays known,
    with who and when. Returns (old, new)."""
    from checker.inventory import hosts_file, load_inventory, save_inventory

    path = hosts_file(home)
    with locked(path):
        inventory = load_inventory(path)
        host = inventory.get(name)
        old, new = host.port_scan, bool(on)
        if new == old:
            return old, new
        host.port_scan = new
        before = path.read_text(encoding="utf-8")
        store = Store(database_file(home))
        try:
            store.record_config_change(
                f"hosts.{name}.port_scan",
                old,
                new,
                lambda: save_inventory(inventory, path),
                lambda: atomic_write(path, before),
            )
        finally:
            store.close()
    return old, new


class HostChangedMeanwhile(Exception):
    """The host isn't as it was when the change was asked for."""


def change_host(home: Path, new, expected: str) -> dict[str, tuple[Any, Any]]:
    """Replace a host's settings, recorded like a setting (`hosts.<name>` in `checker config
    history`, with only what changed): its group, address and starting estimate change what its
    findings mean, so what changed and when stays known. The history names this machine's account;
    a page's activity record names the person. `expected` is the version the change was worked out
    from. Its name can't change, since its evidence is filed under it. Returns each setting that
    changed, as (old, new)."""
    from checker.inventory import hosts_file, load_inventory, save_inventory

    path = hosts_file(home)
    with locked(path):
        inventory = load_inventory(path)
        current = inventory.get(new.name)
        if current.version() != expected:
            raise HostChangedMeanwhile(new.name)
        was, now = current.model_dump(mode="json"), new.model_dump(mode="json")
        changed = [key for key in now if was[key] != now[key]]
        if not changed:
            return {}
        inventory.hosts = [new if host.name == new.name else host for host in inventory.hosts]
        before = path.read_text(encoding="utf-8")
        store = Store(database_file(home))
        try:
            store.record_config_change(
                f"hosts.{new.name}",
                {key: was[key] for key in changed},
                {key: now[key] for key in changed},
                lambda: save_inventory(inventory, path),
                lambda: atomic_write(path, before),
            )
        finally:
            store.close()
    return {key: (was[key], now[key]) for key in changed}


def change_trusted_keys(home: Path, update) -> tuple[Any, Any, Config]:
    """Change the organization's own pack keys (`packs.trusted_keys`):
    `update(old list) -> new list`, read and written under the
    configuration's lock, validated against the whole configuration and
    recorded like any other change."""
    path = config_file(home)
    with locked(path):
        current = load_config(home)
        data = current.model_dump()
        old = data["packs"]["trusted_keys"]
        data["packs"]["trusted_keys"] = update([dict(k) for k in old])
        try:
            config = Config.model_validate(data)
        except ValidationError as exc:
            raise EvidenceError(message(exc, "packs.trusted_keys")) from None
        new = config.model_dump()["packs"]["trusted_keys"]
        if new == old:
            return old, new, current
        before = path.read_text(encoding="utf-8")
        store = Store(database_file(home))
        try:
            store.record_config_change(
                "packs.trusted_keys",
                old,
                new,
                lambda: atomic_write(path, yaml.safe_dump(config.model_dump(), sort_keys=False)),
                lambda: atomic_write(path, before),
            )
        finally:
            store.close()
    return old, new, config
