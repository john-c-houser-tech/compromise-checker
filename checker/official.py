"""PAM modules checked against the distribution's own packages (#189, V.4 and V.7).

The step between a collection and its checks: for each file in a PAM
module directory (changed, added, and since V.7 unchanged), find the
package the server says owns it and the version the server says is
installed, fetch the distribution's signed copy (checker.verify) and
compare the file by path. The results are stored with the collection, so a
report rebuilt later gives the same answer without the network.

Every input is the server's claim, so the lookup is held to the baseline
(plan, "Held to the baseline" and "Finding the version"): the system and
release must be the baseline's, the owner the baseline's where it had
one, and the version exactly one installed package's. Anything else is
"not checked", with its reason, and the finding stays as it is.
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from checker import authselect, family
from checker.packs.exposure import Origins
from checker.packs.versions import VersionError, compare
from checker.snapshot import Snapshot
from checker.verify import Contents, Lookup, Verifier, compare_mode, package_paths
from checker.verify import compare as compare_file
from checker.verify.fetch import RunClock
from checker.verify.words import show

# 2: links checked by their target; 3: every module, not only changed; 4: an unchanged
# module whose owner changed is held to the baseline's owner (#217); 5: a module several
# packages list is checked against each of them; 6: why a lookup found nothing (#224)
OFFICIAL_VERSION = 15  # 7: config and start-up files, under config_files (#250);
# 8: and what the package for the baseline's version said of them; 9: authselect's PAM files
# rebuilt from the signed templates (#250's P.5); 10: nsswitch.conf too (P.5b); 11: Arch's and
# Omarchy's packages (the Arch and Omarchy plan, A.4b); 12: an Arch or Omarchy package that
# doesn't check out at the source is a version_unverified finding, not only a note (#421); 13: the
# packages built on an Omarchy machine under a name Omarchy's repository has (A.5b); 14: a PAM
# file with a pam_exec line, checked whether it changed or not (Omarchy's login files); 15: the
# package managers' repository files
CHANGED_FIELDS = {"sha256", "content_sha256", "size", "inode", "link_target"}
# A package name, version or architecture as dpkg, rpm and pacman make them.
LOOKUP_FIELD = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_~:-]{0,127}")
# The machine's own architectures by uname, and 32-bit ones beside them in
# their own directories (multilib): an architecture the checker doesn't
# cover is then the whole server's, or an honest extra, not a sign.
NATIVE = {
    "x86_64": ("amd64", "x86_64"),
    "aarch64": ("arm64", "aarch64"),
    "ppc64le": ("ppc64el", "ppc64le"),
    "s390x": ("s390x",),
    "riscv64": ("riscv64",),
}
MULTILIB = re.compile(r"/(?:usr/)?lib/(?:i386-linux-gnu/)?security/")
# Outcomes where the signed package contradicts the server's file.
MISMATCHES = ("differs", "absent", "link")
SYSTEMS = {
    "ubuntu": "dpkg",
    "rocky": "rpm",
    "almalinux": "rpm",
    "rhel": "rpm",
    # Arch and Omarchy (the plan's A.4): rolling, so there's no release to hold to the baseline's.
    "arch": "pacman",
    "omarchy": "pacman",
}
# The PAM module directories the collector walks (PAM_MODULE_DIRS), one or two
# levels down: /etc/security/ (configuration) is not one of them.
MODULE_PATH = re.compile(r"/(?:usr/)?(?:lib64|lib(?:/[^/]+)?)/security/[^/]+(?:/[^/]+)?")


@dataclass
class Target:
    path: str
    how: str  # "added", "changed" or "unchanged"
    sha256: str | None  # a regular file's hash, or None for a link
    link_target: str | None = None  # a link's target (pam_unix_acct.so -> pam_unix.so)
    # Where its owner is recorded: a PAM module's, or a config or start-up file's (#250).
    owners: str = "pam_owners"
    # A config file's mode as recorded ("0644"), and whether it changed since the baseline:
    # its content matching is then not enough, the mode has to be the package's too.
    mode: str | None = None
    mode_changed: bool = False
    # Its owner (uid or gid) changed since the baseline, or isn't root: content and mode
    # matching don't explain that, so it is never "matched" (a cron file another account can
    # now write), as for PAM modules (checks.accounts._unsafe).
    owner_changed: bool = False
    # Its walk's hash and its text's disagree (masked, or the file swapped between the two
    # reads): checked by the walk's hash, but never "matched" on it.
    doubtful: bool = False
    # A changed config file's hash and mode at the baseline: the change is an update only if
    # that too was its package's own file, for the baseline's version (else an operator's
    # edit, hardening say, was undone: #261's review).
    baseline_sha256: str | None = None
    baseline_mode: str | None = None
    # The section its item is in, for authselect's files (P.5, P.5b): pam or network_files.
    section: str = "pam"


def targets(
    snapshot: Snapshot, since_baseline: dict[str, Any] | None, every: bool = False
) -> list[Target]:
    """The PAM module files to check: added, or changed in content, since
    the baseline; with `every`, all the others too ("unchanged": a module
    swapped before the baseline was taken shows only this way). Regular
    files by their hash, links by their target (a package's update
    re-creates its links); directories aren't checked."""
    items = _items(snapshot, "pam")
    found = []
    if every:
        changed = set()
        if since_baseline is not None:
            diff = since_baseline.get("pam") or {}
            changed = set(diff.get("added") or {}) | set(diff.get("changed") or {})
        for path in items:
            if path not in changed and MODULE_PATH.fullmatch(path):
                target = _target(path, "unchanged", items)
                if target is not None:
                    found.append(target)
    if since_baseline is None:
        return sorted(found, key=lambda t: t.path)
    diff = since_baseline.get("pam") or {}
    for how, entries in (
        ("added", diff.get("added") or {}),
        ("changed", diff.get("changed") or {}),
    ):
        for path, fields in entries.items():
            if not MODULE_PATH.fullmatch(path):
                continue
            if how == "changed" and not CHANGED_FIELDS & set(fields or {}):
                if every:  # changed in mode or times only: checked as unchanged
                    target = _target(path, "unchanged", items)
                    if target is not None:
                        found.append(target)
                continue
            target = _target(path, how, items)
            if target is not None:
                found.append(target)
    return sorted(found, key=lambda t: t.path)


# The sections the checks #250 covers compare, for config and start-up files: PAM's own
# configuration (its module files aside; authselect's generated files are part 2), the
# persistence check's, and the network check's.
# Each section, and the list its files' owners are in.
CONFIG_SECTIONS = {
    **dict.fromkeys(
        ("pam", "cron", "systemd", "startup", "hooks", "network_files"), "config_owners"
    ),
    "software_files": "repository_owners",
}
OWNER_LISTS = frozenset(CONFIG_SECTIONS.values())
GENERATED = ("/etc/authselect/",)  # made from a profile: no package ships them as written


def config_targets(
    snapshot: Snapshot, since_baseline: dict[str, Any] | None, baseline: Snapshot | None = None
) -> list[Target]:
    """The config and start-up files to check (#250): added, or changed in content or mode,
    since the baseline, in CONFIG_SECTIONS, that a package is recorded as owning now. Regular
    files by the hash of what was collected (the text's, when no other was sent: the raw
    file's when nothing in it was masked), links by their target."""
    owned = _owned_paths(snapshot, "config_owners")
    found = {}
    if since_baseline is None:
        found = _pam_exec_targets(snapshot, owned, found)
        return [found[p] for p in sorted(found)]
    for section, owners in CONFIG_SECTIONS.items():
        listed = _owned_paths(snapshot, owners)
        items = _items(snapshot, section)
        diff = since_baseline.get(section) or {}
        for how, entries in (("added", diff.get("added") or {}),
                             ("changed", diff.get("changed") or {})):  # fmt: skip
            for path, fields in entries.items():
                if path in found or path not in listed or path.startswith(GENERATED):
                    continue
                if section == "pam" and MODULE_PATH.fullmatch(path):
                    continue  # a PAM module: targets() has it
                changed = set(fields or {}) if how == "changed" else set()
                if how == "changed" and not (CHANGED_FIELDS | {"content_sha256", "mode"}) & changed:
                    continue  # times or an owner only
                item = items.get(path) or {}
                digest, doubtful = raw_hash(item)
                before = _items(baseline, section).get(path) or {} if baseline else {}
                before_digest, before_doubt = (
                    raw_hash(before) if how == "changed" else (None, False)
                )
                before_mode = before.get("mode") if isinstance(before.get("mode"), str) else None
                link = item.get("link_target")
                mode = item.get("mode") if isinstance(item.get("mode"), str) else None
                not_root = any(
                    isinstance(item.get(f), int) and item[f] != 0 for f in ("uid", "gid")
                )
                owner_changed = bool({"uid", "gid"} & changed) or not_root
                if digest is not None:
                    found[path] = Target(
                        path, how, digest, None, owners, mode, "mode" in changed,
                        owner_changed, doubtful, None if before_doubt else before_digest,
                        before_mode,
                    )  # fmt: skip
                elif item.get("type") == "l" and isinstance(link, str) and link:
                    found[path] = Target(path, how, None, link, owners,
                                         owner_changed=owner_changed)  # fmt: skip
    _pam_exec_targets(snapshot, owned, found)
    return [found[p] for p in sorted(found)]


def _owned_paths(snapshot: Snapshot, owners: str) -> dict[str, Any]:
    return (snapshot.live.get(owners) or {}).get("owners") or {}


def _pam_exec_targets(
    snapshot: Snapshot, owned: dict[str, Any], found: dict[str, Target]
) -> dict[str, Target]:
    """Every PAM file with a pam_exec line that a package owns, changed or not (John,
    2026-12-18): a pam_exec line in its package's own file, unchanged, is information, not a
    compromise indicator (Omarchy's login files run programs), so each is checked against the
    signed package on every check, the first included. Added to `found`, which keeps a file
    already there (added or changed since the baseline, checked as such)."""
    from checker.checks.accounts import pam_module

    items = _items(snapshot, "pam")
    for key, rule in _items(snapshot, "pam_rules").items():
        path = rule.get("path") if isinstance(rule, dict) else None
        if (
            not isinstance(path, str)
            or path in found
            or path not in owned
            or path.startswith(GENERATED)
            or pam_module(key) != "pam_exec.so"
        ):
            continue
        item = items.get(path) or {}
        digest, doubtful = raw_hash(item)
        if digest is None:
            continue  # a link, or not read: nothing to hold to the package
        mode = item.get("mode")
        if not isinstance(mode, str) or not all(item.get(f) == 0 for f in ("uid", "gid")):
            continue  # lowered only on positive evidence: a known mode, owned by root
        found[path] = Target(
            path, "unchanged", digest, None, "config_owners", mode, False, False, doubtful
        )
    return found


AUTHSELECT_PACKAGE = "authselect-libs"
AUTHSELECT_MODE = "0644"  # authselect writes its files so (AUTHSELECT_FILE_MODE)


AUTHSELECT_NSSWITCH = authselect.GENERATED_DIR + authselect.NSSWITCH
NSSWITCH_LINK = "/etc/nsswitch.conf"  # authselect makes it a link to AUTHSELECT_NSSWITCH


def authselect_targets(snapshot: Snapshot, since_baseline: dict[str, Any] | None) -> list[Target]:
    """authselect's generated files added or changed (in content, mode or owner) since the
    baseline: its PAM files (P.5) and nsswitch.conf (P.5b), by the hash of the text collected;
    then the /etc/nsswitch.conf link to it, by its target."""
    if since_baseline is None:
        return []
    found, links = [], []
    for section in ("pam", "network_files"):
        items = _items(snapshot, section)
        diff = since_baseline.get(section) or {}
        for how, entries in (("added", diff.get("added") or {}),
                             ("changed", diff.get("changed") or {})):  # fmt: skip
            for path, fields in entries.items():
                changed = set(fields or {}) if how == "changed" else set()
                if how == "changed" and not (CHANGED_FIELDS | {"mode", "uid", "gid"}) & changed:
                    continue  # times only
                item = items.get(path) or {}
                name = path[len(authselect.GENERATED_DIR) :]
                wanted = authselect.PAM_FILES if section == "pam" else (authselect.NSSWITCH,)
                generated = path.startswith(authselect.GENERATED_DIR) and name in wanted
                if generated:
                    digest, doubtful = raw_hash(item)
                    found.append(Target(path, how, digest, None, "", doubtful=doubtful,
                                        section=section))  # fmt: skip
                elif section == "network_files" and path == NSSWITCH_LINK and how == "changed":
                    link = item.get("link_target") if item.get("type") == "l" else None
                    if isinstance(link, str) and link:
                        links.append(Target(path, how, None, link, "", section=section))
    return sorted(found, key=lambda t: t.path) + links


def _authselect_config(snapshot: Snapshot) -> dict[str, Any] | None:
    section = snapshot.sections.get("authselect")
    config = section.items.get("config") if section and section.complete else None
    if not isinstance(config, dict) or config.get("read_twice"):
        return None
    profile, features = config.get("profile"), config.get("features")
    if not isinstance(profile, str) or not isinstance(features, list):
        return None
    if not all(isinstance(f, str) for f in features):
        return None
    return config


def _authselect_text(snapshot: Snapshot, path: str) -> list[str] | None:
    """The generated file's lines as collected, when they can be trusted whole (P.2b)."""
    lines = (snapshot.live.get("authselect_text") or {}).get(path)
    if not isinstance(lines, list) or not all(isinstance(x, str) for x in lines):
        return None
    # Bytes that weren't UTF-8 read as U+FFFD, so two different ones would look the same:
    # not vouched for (#269's review).
    return None if any("\ufffd" in x for x in lines) else lines


def _as_written(item: dict[str, Any]) -> bool:
    """Owned by root with authselect's mode, as authselect writes its files."""
    return item.get("mode") == AUTHSELECT_MODE and item.get("uid") == 0 and item.get("gid") == 0


def _check_authselect(target, snapshot, baseline, templates, seen, previous) -> dict:
    """One generated PAM file against authselect's own output: the profile's templates from
    the signed authselect-libs (the version installed now) rendered with the baseline's
    features. Matched, and held to the baseline as P.4 holds a package's file (its copy then
    was that version's output; or, added, that version didn't make it), the change is an
    update by the distribution's package. Anything else is left as it was."""
    base = {"how": target.how, "sha256": target.sha256, "generated_by": "authselect"}

    def not_checked(reason: str, **more) -> dict:
        return dict(base, outcome="not_checked", reason=reason, **more)

    if baseline is None:
        return not_checked("there is no baseline to hold it to")
    system = _os(snapshot)
    if system is None or SYSTEMS.get(system[0]) != "rpm":
        return not_checked("authselect's files are checked only on Rocky Linux and AlmaLinux")
    system_id, release = system
    if _same_release(system) != _same_release(_os(baseline)):
        return not_checked("the system or its release isn't the baseline's")
    if target.sha256 is None or target.doubtful:
        return not_checked("its text wasn't collected whole and unmasked")
    now, then = _authselect_config(snapshot), _authselect_config(baseline)
    if now is None or then is None:
        return not_checked("authselect's profile and features weren't collected at both ends")
    if (now["profile"], sorted(now["features"])) != (then["profile"], sorted(then["features"])):
        # The authselect_config finding says what changed; a file made from other
        # features isn't an update.
        return not_checked("authselect's profile or features changed since the baseline")
    profile = then["profile"]
    if not authselect.PROFILE.fullmatch(profile):
        return not_checked("not one of the profiles authselect-libs ships (a custom profile's "
                           "templates are on the server, in no package)")  # fmt: skip
    lines = _authselect_text(snapshot, target.path)
    if lines is None:
        return not_checked("its text wasn't kept whole (cut, masked, or read twice differently)")
    name = target.path[len(authselect.GENERATED_DIR) :]
    user: str | None = None
    if name == authselect.NSSWITCH:
        # authselect merged the operator's user-nsswitch.conf into it: that file has to be
        # the baseline's (an edit there is a real change), and known whole at both ends.
        user, digest, why = _user_nsswitch(snapshot)
        then_user, then_digest, then_why = _user_nsswitch(baseline)
        if why or then_why:
            return not_checked(why or then_why)
        if (user, digest) != (then_user, then_digest):  # as text, and as bytes
            return not_checked(f"{authselect.USER_NSSWITCH} changed since the baseline")
    if not _complete(snapshot, "packages"):
        return not_checked("the package list wasn't collected whole")
    owner = {"package": AUTHSELECT_PACKAGE}
    installed = _installed(snapshot, owner)
    if installed is None:
        return not_checked(f"there isn't exactly one installed version of {AUTHSELECT_PACKAGE}")
    _, version, arch = installed
    earlier = _installed(baseline, owner) if _complete(baseline, "packages") else None
    if earlier is not None and earlier[2] != arch:
        return not_checked(f"{AUTHSELECT_PACKAGE}'s architecture isn't the baseline's")
    result: dict[str, Any] = dict(
        base,
        package=AUTHSELECT_PACKAGE,
        version=version,
        arch=arch,
        baseline_version=earlier[1] if earlier else None,
        older_than_baseline=_older(system_id, version, earlier[1]) if earlier else None,
    )
    if (
        target.how == "added"
        and _complete(baseline, "packages")
        and not any(k.split(" ")[0] == AUTHSELECT_PACKAGE for k in _items(baseline, "packages"))
    ):
        # Not installed at all then (not merely not one entry: two architectures, or an
        # interrupted dnf), as P.4 holds it; a changed file whose baseline version isn't
        # known stays unexplained (older_than_baseline is None): #268's review.
        result["new_package"] = True
    newest = _newest(system_id, [v for v in (
        version, earlier[1] if earlier else None,
        _previous_version(previous, {**owner, "arch": arch}, arch),
        (seen or {}).get((AUTHSELECT_PACKAGE, arch)),
    ) if v])  # fmt: skip
    result["newest_seen"] = newest
    result["older_than_seen"] = _older(system_id, version, newest) if newest else None
    if not all(LOOKUP_FIELD.fullmatch(x) for x in (version, arch)):
        return dict(result, outcome="not_checked", reason="an odd version or architecture")
    prefix = f"{authselect.TEMPLATES}{profile}/"

    def outcome_for(lookup_version: str, text: list[str] | None) -> tuple[str | None, Contents]:
        """("matched", "differs", "absent" (the profile doesn't make it) or None (couldn't
        be rendered), the templates asked)."""
        contents = templates(Lookup(system_id, release, AUTHSELECT_PACKAGE, lookup_version,
                                    arch), prefix)  # fmt: skip
        if not contents.found:
            return None, contents
        template = contents.files.get(prefix + name)
        if template is None:
            return "absent", contents
        try:
            if name == authselect.NSSWITCH:
                rendered = authselect.nsswitch(template, then["features"], user)
            else:
                rendered = authselect.render(template, then["features"])
        except authselect.RenderError:
            return None, contents
        return ("matched" if authselect.matches(text, rendered) else "differs"), contents

    outcome, contents = outcome_for(version, lines)
    if contents.cached:
        result["cached"] = True
    if not contents.found:
        return dict(result, outcome="not_checked", reason=contents.reason,
                    **{f: True for f in ("transient", "offline", "starved")
                       if getattr(contents, f)})  # fmt: skip
    if outcome is None:
        return dict(result, outcome="not_checked",
                    reason="its template uses what isn't followed here")  # fmt: skip
    item = _items(snapshot, target.section).get(target.path) or {}
    if outcome == "matched" and not _as_written(item):
        outcome = "owner_differs" if item.get("mode") == AUTHSELECT_MODE else "mode_differs"
    if outcome == "matched" and earlier is not None:
        # Held to the baseline, as P.4 holds a package's file: a changed file is an update
        # only if its baseline copy was that version's own output too (else an edit was
        # undone); an added one only if that version didn't make it (else a file the
        # operator had removed was put back).
        if target.how == "added":
            then_outcome, asked = outcome_for(earlier[1], None)
            result["baseline_lacked"] = None if then_outcome is None else then_outcome == "absent"
        else:
            before = _items(baseline, target.section).get(target.path) or {}
            then_lines = _authselect_text(baseline, target.path)
            then_outcome, asked = outcome_for(earlier[1], then_lines)
            result["baseline_was_package"] = (
                None
                if then_outcome is None or then_lines is None
                else then_outcome == "matched" and _as_written(before)
            )
        if not asked.found:
            for flag in ("transient", "offline", "starved"):
                if getattr(asked, flag):
                    result[flag] = True
    return dict(result, outcome=outcome, source=contents.source, signer=contents.signer)


def _user_nsswitch(snapshot: Snapshot) -> tuple[str | None, str | None, str | None]:
    """(the operator's user-nsswitch.conf as authselect read it, None if there was none; its
    hash; why it can't be said, or None)."""
    present = snapshot.live.get("authselect_user_nsswitch")
    if not isinstance(present, bool):
        return None, None, f"{authselect.USER_NSSWITCH} wasn't looked for (an older collector)"
    if not present:
        return None, None, None
    item = _items(snapshot, "pam").get(authselect.USER_NSSWITCH) or {}
    digest, doubtful = raw_hash(item)
    lines = _authselect_text(snapshot, authselect.USER_NSSWITCH)
    if digest is None or doubtful or lines is None:
        return None, None, f"{authselect.USER_NSSWITCH} wasn't kept whole and unmasked"
    # Kept as lines; the file ended in a newline (raw_hash holds that), or was empty.
    return ("\n".join(lines) + "\n" if lines else ""), digest, None


def _check_authselect_link(target, snapshot, baseline, config) -> dict:
    """/etc/nsswitch.conf, authselect's link to its nsswitch.conf, re-made by it: explained
    when it points there as it did at the baseline, root's, and that file's change is an
    update (P.5b). Anything else is left as it was."""
    from checker.checks.packaged import explains

    base = {"how": target.how, "sha256": None, "link_target": target.link_target,
            "generated_by": "authselect"}  # fmt: skip
    before = _items(baseline, "network_files").get(target.path) if baseline else None
    item = _items(snapshot, "network_files").get(target.path) or {}
    if (
        target.link_target != AUTHSELECT_NSSWITCH
        or not isinstance(before, dict)
        or before.get("type") != "l"
        or before.get("link_target") != AUTHSELECT_NSSWITCH
        or item.get("uid") != 0
        or item.get("gid") != 0
    ):
        return dict(base, outcome="not_checked",
                    reason="it isn't authselect's link as it was at the baseline")  # fmt: skip
    made = config.get(AUTHSELECT_NSSWITCH)
    if not isinstance(made, dict) or not explains(made, made.get("how") or "changed"):
        return dict(base, outcome="not_checked",
                    reason=f"{AUTHSELECT_NSSWITCH} isn't explained as an update")  # fmt: skip
    copied = {k: made[k] for k in ("package", "version", "arch", "baseline_version",
              "older_than_baseline", "newest_seen", "older_than_seen", "source", "signer")
              if k in made}  # fmt: skip
    return dict(base, **copied, outcome="matched", baseline_was_package=True)


def raw_hash(item: dict) -> tuple[str | None, bool]:
    """(the SHA-256 of the file's raw bytes, when the collection holds it; whether it is in
    doubt). The walk's `sha256`, in doubt when the text's hash differs (masked, or the file
    swapped between the two reads); else the text's `content_sha256`, only when nothing in it
    was masked and it covers exactly the file's size (a final newline: without one the text's
    hash adds it, and a file missing its last newline would match the package's). A file
    cut short: none."""
    if item.get("content_cut") or item.get("truncated"):
        return None, False
    raw, text = item.get("sha256"), item.get("content_sha256")
    raw = raw if isinstance(raw, str) and len(raw) == 64 else None
    text = text if isinstance(text, str) and len(text) == 64 else None
    if raw is not None:
        return raw, text not in (None, raw)
    size, covered = item.get("size"), item.get("content_bytes")
    whole = isinstance(size, int) and size == covered and not item.get("content_masked")
    return (text, False) if text is not None and whole else (None, False)


def _target(path: str, how: str, items: dict) -> Target | None:
    item = items.get(path) or {}
    sha256, link = item.get("sha256"), item.get("link_target")
    if isinstance(sha256, str) and len(sha256) == 64:
        return Target(path, how, sha256)
    if item.get("type") == "l" and isinstance(link, str) and link:
        return Target(path, how, None, link)
    return None


def verify_pam(
    snapshot: Snapshot,
    baseline: Snapshot | None,
    since_baseline: dict[str, Any] | None,
    verifier: Verifier,
    baseline_id: str | None,
    previous: Snapshot | None = None,
    previous_results: dict[str, Any] | None = None,
    reported: dict[str, Any] | None = None,
    pack_names: frozenset[str] = frozenset(),
    stored: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """{"version", "baseline_id", "checked_at", "files": {path: result}}:
    each result has an "outcome" (matched, differs, absent, link, ghost or
    not_checked) and what it was checked against, or the reason it wasn't.
    A result marked "transient" failed on this machine's side (network,
    time, gpgv) and is asked again the next time a verifier is given."""
    # First, before any package's download can use up the time: the list is small.
    names = _omarchy_names(snapshot, baseline, verifier, pack_names, stored)
    files = {}
    asked: dict[Lookup, Any] = {}  # one package update changes many modules: ask once
    seen = _newest_seen(previous, previous_results)

    def package(lookup: Lookup):
        if lookup not in asked:
            asked[lookup] = verifier.package(lookup)
        return asked[lookup]

    # The last stored results (the baseline's own too), for what earlier
    # checks had found: each file (path and hash) once found not to be its
    # package's, kept from check to check whatever comes between (#217's
    # reviews), until that very file matches its package.
    last = reported if reported is not None else previous_results
    earlier_files = (last or {}).get("files") or {}
    mismatched = _mismatched(last)
    for target in targets(snapshot, since_baseline, every=True):
        try:
            files[target.path] = _check(target, snapshot, baseline, package, seen, previous)
        except Exception as exc:  # noqa: BLE001 - nothing the server sends may stop the step
            files[target.path] = {
                "outcome": "not_checked",
                "reason": f"couldn't check it: {type(exc).__name__}",
                "how": target.how,
                "sha256": target.sha256,
                **({"link_target": target.link_target} if target.link_target else {}),
            }
        _mark_reported(files[target.path], target, earlier_files.get(target.path), mismatched)
    config = {}
    asked_templates: dict[tuple[Lookup, str], Contents] = {}

    def templates(lookup: Lookup, prefix: str) -> Contents:
        if (lookup, prefix) not in asked_templates:
            fetch = getattr(verifier, "contents", None)
            asked_templates[(lookup, prefix)] = (
                fetch(lookup, prefix)
                if fetch
                else Contents(lookup, prefix, reason="this verifier doesn't fetch files")
            )
        return asked_templates[(lookup, prefix)]

    for target in authselect_targets(snapshot, since_baseline):
        try:
            if target.link_target is not None:
                config[target.path] = _check_authselect_link(target, snapshot, baseline, config)
                continue
            config[target.path] = _check_authselect(target, snapshot, baseline, templates,
                                                    seen, previous)  # fmt: skip
        except Exception as exc:  # noqa: BLE001 - nothing the server sends may stop the step
            config[target.path] = {
                "outcome": "not_checked",
                "reason": f"couldn't check it: {type(exc).__name__}",
                "how": target.how,
                "sha256": target.sha256,
            }
    for target in config_targets(snapshot, since_baseline, baseline):
        if target.path in config:
            continue  # authselect's link (/etc/nsswitch.conf): answered above
        try:
            config[target.path] = _check(target, snapshot, baseline, package, seen, previous)
        except Exception as exc:  # noqa: BLE001 - nothing the server sends may stop the step
            config[target.path] = {
                "outcome": "not_checked",
                "reason": f"couldn't check it: {type(exc).__name__}",
                "how": target.how,
                "sha256": target.sha256,
                **({"link_target": target.link_target} if target.link_target else {}),
            }
    return {
        "version": OFFICIAL_VERSION,
        "baseline_id": baseline_id,
        "checked_at": datetime.now(UTC).isoformat(),
        "files": files,
        # Kept apart: the PAM checks read "files" as PAM modules (#250).
        "config_files": config,
        "mismatched": {path: sorted(keys) for path, keys in sorted(mismatched.items()) if keys},
        **names,
    }


def omarchy_machine(snapshot: Snapshot, baseline: Snapshot | None = None) -> bool:
    """Omarchy, by this collection's os-release or the baseline's: a server that now says it is
    Arch is still judged as the Omarchy it was (a changed system is said elsewhere)."""
    return any(
        taken is not None and (_os(taken) or ("",))[0] == "omarchy"
        for taken in (snapshot, baseline)
    )


def pack_names(packs: Any, snapshot: Snapshot, baseline: Snapshot | None = None) -> frozenset[str]:
    """The packages the packs' Arch entries name, on Omarchy, installed or not (one removed
    since is judged too): whether each is Omarchy's own build or Arch's takes Omarchy's package
    list (checker/packs/exposure.py, Origins). None elsewhere."""
    if not omarchy_machine(snapshot, baseline):
        return frozenset()
    return frozenset(
        name
        for pack in packs or ()
        for entry in pack.exposure.packages
        if entry.release == "arch"
        for name in entry.binary_names
    )


def _omarchy_told(official: Any) -> dict[str, bool]:
    """{package: whether Omarchy's repository has it}, as stored results say; what isn't shaped
    so counts as not asked."""
    asked = official.get("omarchy_names") if isinstance(official, dict) else None
    told = asked.get("omarchy") if isinstance(asked, dict) else None
    return {
        name: theirs
        for name, theirs in (told.items() if isinstance(told, dict) else ())
        if isinstance(name, str) and isinstance(theirs, bool)
    }


# Whose builds are Arch's own; Omarchy's repository is told apart by its list.
_ARCH_REPOSITORIES = {"core", "extra", "multilib", "core-testing", "extra-testing",
                      "multilib-testing"}  # fmt: skip


def pack_origins(
    snapshot: Snapshot,
    official: dict[str, Any] | None,
    named: frozenset[str],
    earlier: tuple[Snapshot | None, ...] = (),
    omarchy: bool = False,
) -> Origins:
    """Whose builds the server's pacman packages are. `named`: pack_names' answer; `earlier`:
    earlier collections, newest first, for a package removed since; `omarchy`: omarchy_machine's
    answer."""
    builds: dict[str, Any] = {}
    for taken in (snapshot, *earlier):
        if taken is None:
            continue
        section = taken.sections.get("packages")
        recorded = taken.live.get("package_builds")
        for key, item in (section.items if section else {}).items():
            if isinstance(item, dict) and item.get("manager") == "pacman":
                build = recorded.get(key) if isinstance(recorded, dict) else None
                builds.setdefault(
                    key.rsplit(" ", 1)[0],
                    build.get("validation") if isinstance(build, dict) else None,
                )
    told = _omarchy_told(official)
    asked = (official or {}).get("omarchy_names")
    why = asked.get("unread") if isinstance(asked, dict) else None
    known = _ARCH_REPOSITORIES | ({"omarchy"} if omarchy else set())
    return Origins(
        local=frozenset(n for n, validation in builds.items() if family.local_build(validation)),
        omarchy=frozenset(n for n, theirs in told.items() if theirs and n in named),
        unknown=named - set(told),
        why_unknown=str(
            why
            or "this collection wasn't checked against the signed packages (verify off, or not run)"
        )[:200],
        unrecorded=frozenset(n for n, validation in builds.items() if not validation),
        others=tuple(r for r in _repositories(snapshot) if r not in known),
    )


def wants_omarchy_names(
    snapshot: Snapshot, baseline: Snapshot | None = None, named: frozenset[str] = frozenset()
) -> bool:
    """Whether this collection needs Omarchy's package list (checker.assess asks the verifier
    for it even with no PAM module or config file to check): for the packages built on the
    machine, or for those a threat pack names (`named`, pack_names)."""
    return omarchy_machine(snapshot, baseline) and bool(named or family.foreign_packages(snapshot))


def _omarchy_names(
    snapshot: Snapshot,
    baseline: Snapshot | None,
    verifier: Any,
    named: frozenset[str] = frozenset(),
    stored: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """On Omarchy, which of the packages built on the machine (or installed from a file) take a
    name Omarchy's repository has (the Arch and Omarchy plan, decision 3, A.5b):
    {"omarchy_names": {"taken": [names]}}, or {"unread": reason, "transient": True} when its
    package list couldn't be read (asked again next time). Nothing elsewhere, or with none.
    With packages a threat pack names, "omarchy" says of each whether that repository has it.
    `stored`: this collection's own results from before, whose answers stay when the list can't
    be read now."""
    if not wants_omarchy_names(snapshot, baseline, named):
        return {}
    foreign = family.foreign_packages(snapshot)
    ask = getattr(verifier, "omarchy_names", None)
    if ask is None:
        return {}
    names = ask()
    if isinstance(names, str):
        flags = getattr(verifier, "omarchy_flags", None) or {}
        before = (stored or {}).get("omarchy_names")
        before = before if isinstance(before, dict) else {}
        kept = {"taken": before["taken"]} if isinstance(before.get("taken"), list) else {}
        if told := _omarchy_told(stored):
            kept["omarchy"] = told
        return {
            "omarchy_names": {
                **kept,
                "unread": names,
                "transient": True,
                **{f: True for f in ("offline", "starved") if flags.get(f)},
            }
        }
    taken = sorted({key.rsplit(" ", 1)[0] for key in foreign} & names)
    theirs = {"omarchy": {name: name in names for name in sorted(named)}} if named else {}
    return {"omarchy_names": {"taken": taken, **theirs}}


MAX_MISMATCHED_PER_PATH = 20  # the server picks the hashes: kept bounded


def _key(sha256: Any, link_target: Any) -> str | None:
    if isinstance(sha256, str) and sha256:
        return sha256
    return f"link:{link_target}" if isinstance(link_target, str) and link_target else None


def _mismatched(last: dict[str, Any] | None) -> dict[str, set[str]]:
    """{path: the files (hash, or "link:" and target) found there not to be
    their package's}: those the last results carried, and their own."""
    found: dict[str, set[str]] = {}
    carried = (last or {}).get("mismatched")
    for path, keys in carried.items() if isinstance(carried, dict) else ():
        if isinstance(path, str) and isinstance(keys, list):
            found[path] = {k for k in keys if isinstance(k, str)}
    for path, result in ((last or {}).get("files") or {}).items():
        if isinstance(result, dict) and result.get("outcome") in MISMATCHES:
            key = _key(result.get("sha256"), result.get("link_target"))
            if isinstance(path, str) and key:
                found.setdefault(path, set()).add(key)
    return found


def _mark_reported(
    result: dict[str, Any], target: Target, earlier: Any, mismatched: dict[str, set[str]]
) -> None:
    """Marks a module whose very file an earlier check found wasn't its
    package's, when this check doesn't show it again: whatever the server
    changes in its records (owner, package list, version, release) to make
    it "not checked", or however it hides it for a check between, it stays
    reported. A match for that file clears it; a mismatch now is reported as
    such. `new_owner_change`: an owner change the last check hadn't seen."""
    same = (
        isinstance(earlier, dict)
        and earlier.get("sha256") == target.sha256
        and earlier.get("link_target") == target.link_target
    )
    if "owner_changed" in result:
        result["new_owner_change"] = not (same and "owner_changed" in earlier)
    key = _key(target.sha256, target.link_target)
    keys = mismatched.setdefault(target.path, set())
    outcome = result.get("outcome")
    if key is None:
        return
    if outcome in MISMATCHES:
        if key not in keys and len(keys) >= MAX_MISMATCHED_PER_PATH:
            keys.discard(sorted(keys)[0])
        keys.add(key)
    elif key in keys:
        if outcome == "matched":
            keys.discard(key)  # the package's own file for the version installed
        else:
            result["reported_before"] = True
            # The first check that doesn't show it again (later ones carry the mark).
            result["no_longer_shown"] = (
                same and earlier.get("outcome") in MISMATCHES
            ) or not isinstance(earlier, dict)


def _check(
    target: Target,
    snapshot: Snapshot,
    baseline: Snapshot | None,
    package,
    seen: dict[tuple[str, str], str] | None = None,
    previous: Snapshot | None = None,
) -> dict:
    # The hash (or link target) compared, so the checks can tell the result is
    # for this very file.
    base = {"how": target.how, "sha256": target.sha256}
    if target.link_target is not None:
        base["link_target"] = target.link_target

    def not_checked(reason: str) -> dict:
        return dict(base, outcome="not_checked", reason=reason)

    if baseline is None:
        if target.how != "unchanged":
            return not_checked("there is no baseline to hold the lookup to")
        # The first collection (or the baseline itself): held to itself. A
        # module that isn't its package's is so whatever the baseline says.
        baseline = snapshot
    system = _os(snapshot)
    if system is None:
        return not_checked("the collection doesn't say which system the server runs")
    system_id, release = system
    if system_id not in SYSTEMS:
        return not_checked(f"{show(system_id)} isn't covered")
    if _same_release(system) != _same_release(_os(baseline)):
        return not_checked("the system or its release isn't the baseline's")
    owner = _single(_owner(snapshot, target.path, target.owners))
    before = _single(_owner(baseline, target.path, target.owners))

    def against(claim: dict) -> dict:
        return _against(target, snapshot, baseline, package, seen, previous, base, before, claim)

    current_owners = snapshot.live.get(target.owners)
    complete_now = isinstance(current_owners, dict) and current_owners.get("complete") is True
    if (
        target.how == "unchanged"
        and before is not None
        # No owner counts only when this collection recorded them all (a list
        # cut short, or not collected, says nothing about the paths it lacks).
        # A baseline several packages listed is left only for packages it didn't list.
        and ((owner is None and complete_now)
             or (owner is not None and owner.get("several") and not before.get("several"))
             or (owner is not None
                 and not any(_same_owner(snapshot, c, b) for c in _claims(owner)
                             for b in _claims(before))))
    ):  # fmt: skip
        # The content is the baseline's but the package records now name
        # another owner (or none, or several): rare when honest, and the way
        # to hide a module swapped before the baseline from this check
        # (#217). It is held to the baseline's owner instead.
        base["owner_changed"] = {"baseline": _who(before), "now": _who(owner) if owner else None}
        if owner is not None and owner.get("several"):
            base["owner_changed"]["now"] = "several"
        # Held to the baseline's packages; one recorded by a collector that sent
        # only one name is that name's.
        owner = before if len(_claims(before)) > 1 else dict(before, several=False)
    if owner is None:
        return not_checked("no owning package was recorded for it")
    if owner.get("several"):
        return _several(target, snapshot, baseline, owner, before, not_checked, against)
    if before is not None and not _same_owner(snapshot, owner, before):
        return not_checked("its owning package isn't the baseline's")
    return against(owner)


def _against(
    target: Target,
    snapshot: Snapshot,
    baseline: Snapshot,
    package,
    seen,
    previous,
    base: dict,
    before: dict | None,
    owner: dict,
) -> dict:
    """The lookup and comparison for one owner, once it is held to the
    baseline's."""
    system_id, release = _os(snapshot)

    def not_checked(reason: str) -> dict:
        return dict(base, outcome="not_checked", reason=reason)

    # The baseline's owners count only when it recorded all of them (a
    # collector before 0.1.4 recorded none; a list cut short can't vouch for
    # the paths it lacks).
    baseline_owners = baseline.live.get(target.owners)
    owners_known = isinstance(baseline_owners, dict) and baseline_owners.get("complete") is True
    if before is None and target.how == "changed" and owners_known:
        return not_checked("no owning package was recorded for it at the baseline")
    if not _complete(snapshot, "packages"):
        return not_checked("the package list wasn't collected whole")
    installed = _installed(snapshot, owner)
    if installed is None:
        # The records name an owner the package list doesn't have once: the
        # module can't be held to any signed package (#224's review).
        if "owner_changed" in base:
            return dict(
                not_checked(
                    "there isn't exactly one installed version of the baseline's owning package"
                ),
                unverified="package",
            )
        return dict(
            not_checked("there isn't exactly one installed version of its package"),
            unverified="package",
            package=owner["package"],
        )
    _, version, arch = installed
    earlier = _installed(baseline, owner) if _complete(baseline, "packages") else None
    if earlier is not None and earlier[2] != arch:
        return not_checked("its package's architecture isn't the baseline's")
    owner_unknown = before is None and target.how == "changed"
    if owner_unknown and earlier is None:
        # The owner can't be compared, so a file that was there then is checked
        # only if its owning package was installed then too (an owner swap
        # points somewhere else).
        return not_checked("its owning package wasn't installed at the baseline")
    result: dict[str, Any] = dict(
        base,
        package=owner["package"],
        version=version,
        arch=arch,
        # The baseline's version (None: not known), and whether this one is
        # older (None: not known). Only False lets a change count as an update.
        baseline_version=earlier[1] if earlier else None,
        older_than_baseline=_older(system_id, version, earlier[1]) if earlier else None,
    )
    if owner_unknown:
        result["baseline_owner_unknown"] = True
    if target.how == "added" and earlier is None and _complete(baseline, "packages"):
        result["new_package"] = True  # not installed at the baseline: not an update
    # The newest version of this package seen since the baseline (its own, the
    # previous collection's, what that collection's results had seen): going
    # back below it is a downgrade too, though still newer than the baseline's.
    newest = _newest(
        system_id,
        [
            v
            for v in (
                version,
                earlier[1] if earlier else None,
                _previous_version(previous, owner, arch),
                (seen or {}).get((owner["package"], arch)),
            )
            if v
        ],
    )
    result["newest_seen"] = newest
    result["older_than_seen"] = _older(system_id, version, newest) if newest else None
    if not all(LOOKUP_FIELD.fullmatch(x) for x in (owner["package"], version, arch)):
        # Never sent to the distribution's servers: no real package is named so.
        return dict(result, outcome="not_checked", reason="an odd package name, version or "
                    "architecture", unverified="version")  # fmt: skip
    built = None
    if SYSTEMS[system_id] == "pacman":
        build = _build(snapshot, installed[0])
        if isinstance(build, tuple):
            # The server's own records switch the check off here, so it is never only a note:
            # marked, an unchanged module from it is a finding of its own (A.4b's review).
            reason, kind = build
            return dict(result, outcome="not_checked", reason=reason, unverified=kind)
        then = _build(baseline, earlier[0]) if earlier and earlier[1] == version else None
        if isinstance(then, int) and then != build:
            # The same version, another build (Omarchy's for Arch's, both genuine): pacman
            # doesn't do that in an update, so a match would explain nothing.
            swapped = "its package is another build than the baseline's, at the same version"
            return dict(result, outcome="not_checked", unverified="package", reason=swapped)
        built = build
    official = package(
        Lookup(system_id, release, owner["package"], version, arch, built=built,
               repositories=_repositories(snapshot))
    )  # fmt: skip
    if official.cached:
        result["cached"] = True  # answered from this machine's cache, no download
    if not official.found:
        return dict(
            result,
            outcome="not_checked",
            reason=official.reason,
            transient=official.transient,
            **({"offline": True} if official.offline else {}),
            **({"starved": True} if official.starved else {}),
            **_unverified(snapshot, target.path, arch, official.unlisted),
        )
    if target.link_target is not None:
        outcome = _compare_link(official, target, _merged_dirs(snapshot))
    else:
        outcome = compare_file(official, target.path, target.sha256, _merged_dirs(snapshot))
        if outcome == "matched" and target.mode is not None:
            # A config file: its mode has to be the package's too (a mode change is the
            # change, as rc.local's was). Not known (a result from before modes were kept):
            # matched on content only, said so, and a changed mode stays unexplained.
            mode = compare_mode(
                official, target.path, target.sha256, target.mode, _merged_dirs(snapshot)
            )
            if mode == "mode_differs":
                outcome = "mode_differs"
            elif mode is None:
                result["mode_unknown"] = True
        if target.mode_changed:
            result["mode_changed"] = True
    if outcome == "matched" and target.owner_changed:
        outcome = "owner_differs"
    if outcome == "matched" and target.doubtful:
        return dict(result, outcome="not_checked", reason="its text and its hash were read "
                    "differently (masked, or changed while it was read)")  # fmt: skip
    if (
        outcome == "matched"
        and target.owners in OWNER_LISTS
        and target.how
        in (
            "changed",
            "added",
        )
    ):
        # Against the package for the baseline's version: a changed file is an update only if
        # its baseline copy was the package's own too (else an operator's edit was undone); an
        # added one only if that version didn't ship the path (else a file the operator had
        # deleted, to turn it off, was put back): #261's reviews.
        key = "baseline_was_package" if target.how == "changed" else "baseline_lacked"
        value, failed = _at_baseline(
            target, official, package, system_id, release, owner, earlier, arch, snapshot,
            baseline,
        )  # fmt: skip
        result[key] = value
        if failed is not None:  # this machine's failure: asked again, and counted, as any
            for flag in ("transient", "offline", "starved"):
                if getattr(failed, flag):
                    result[flag] = True
    return dict(result, outcome=outcome, source=official.source, signer=official.signer)


def _at_baseline(target, official, package, system_id, release, owner, earlier, arch,
                 snapshot, baseline) -> tuple[bool | None, Any]:  # fmt: skip
    """(what the package for the baseline's version says, the lookup when it failed on this
    machine's side). For a changed file: whether its baseline copy (hash and mode) was that
    package's own file. For an added one: whether that version had no such file at all.
    None when that can't be said (no baseline version or hash, the package not found)."""
    if earlier is None:
        return None, None
    then = official
    built = None
    if SYSTEMS[system_id] == "pacman":
        # The baseline's build, which needn't be this one even at the same version (Omarchy's
        # build and Arch's): not known, or not from a repository, and nothing can be said.
        built = _build(baseline, earlier[0])
        if not isinstance(built, int):
            return None, None
    if earlier[1] != official.lookup.version or built != official.lookup.built:
        if not LOOKUP_FIELD.fullmatch(earlier[1]):
            return None, None
        then = package(
            Lookup(system_id, release, owner["package"], earlier[1], arch, built=built,
                   repositories=_repositories(baseline))
        )  # fmt: skip
        if not then.found:
            return None, then if then.transient else None
    merged = _merged_dirs(snapshot)
    if target.how == "added":
        return compare_file(then, target.path, target.sha256 or "", merged) == "absent", None
    if target.baseline_sha256 is None:
        return None, None
    if compare_file(then, target.path, target.baseline_sha256, merged) != "matched":
        return False, None
    mode = compare_mode(then, target.path, target.baseline_sha256, target.baseline_mode, merged)
    return (True if mode == "matched" else (False if mode == "mode_differs" else None)), None


def _unverified(snapshot: Snapshot, path: str, arch: str, kind: str) -> dict[str, str]:
    """The mark for a lookup that found nothing (see Official.unlisted); an
    architecture not covered counts only when it isn't the server's own or a
    32-bit one in its own directory."""
    if kind == "arch":
        machine = (_items(snapshot, "host").get("kernel") or {}).get("machine")
        if arch in NATIVE.get(machine, ()) or (arch in ("i386", "i686") and MULTILIB.match(path)):
            return {}
        kind = "version"
    return {"unverified": kind} if kind in ("package", "version") else {}


def _single(owner: dict[str, Any] | None) -> dict[str, Any] | None:
    """ "Several" with only one name left once the collector left out names
    dpkg and rpm never make: that one is the owner (#224's review)."""
    if owner is not None and owner.get("several") and owner.get("claims"):
        if len(_claims(owner)) == 1:
            return dict(owner, several=False)
    return owner


def _claims(owner: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Every package that lists the path (the collector sends them when
    there are several, from 0.1.5), the recorded owner first."""
    if owner is None:
        return []
    found = [owner]
    for claim in owner.get("claims") or ():
        if isinstance(claim, dict) and _who(claim) not in [_who(c) for c in found]:
            found.append(claim)
    return found


def _several(target, snapshot, baseline, owner, before, not_checked, against) -> dict:
    """A path more than one package lists: checked against each of them the
    baseline listed too (all of them at the first collection). The file is
    its package's when one of them ships it; a signed package that ships
    another file there, with none matching, is `differs`, as for one owner.
    A collector before 0.1.5 sent only one name: not checked."""
    claims = _claims(owner)
    if len(claims) < 2:
        return not_checked("more than one package lists it")
    held = _claims(before) if before is not None else claims
    results = [
        against(claim) for claim in claims if any(_same_owner(snapshot, claim, b) for b in held)
    ]
    outcomes = [r.get("outcome") for r in results]
    # A match vouches for the file; a different file in a signed package is a
    # mismatch whatever the others say; "no such file" needs every one to say so.
    wanted = ["matched", "mode_differs", "owner_differs", "differs", "link"]
    if results and "not_checked" not in outcomes:
        wanted += ["ghost", "absent"]  # a package that makes it on the server vouches for none
    for outcome in wanted:
        for result in results:
            if result.get("outcome") == outcome:
                found = dict(result, several=[_who(c) for c in claims])
                if owner.get("claims_cut"):
                    found["claims_cut"] = True
                if outcome != "matched" and any(r.get("transient") for r in results):
                    # Another package's lookup failed on this side: it may be
                    # the one that ships this file, so it is asked again.
                    found["transient"] = True
                    for flag in ("offline", "starved"):
                        if any(r.get(flag) for r in results):
                            found[flag] = True
                return found
    reasons = sorted({str(r.get("reason") or r.get("outcome")) for r in results})
    marks = {}
    kinds = {r.get("unverified") for r in results}
    if "package" in kinds or owner.get("claims_cut"):
        marks["unverified"] = "package"
    elif "version" in kinds:
        marks["unverified"] = "version"
    if owner.get("claims_cut"):
        marks["claims_cut"] = True  # more packages list it than the collector sends
    return dict(
        not_checked("more than one package lists it, and none of them could be checked"
                    + (f" ({'; '.join(reasons)})" if reasons else "")),
        several=[_who(c) for c in claims],
        transient=any(r.get("transient") for r in results),
        **{flag: True for flag in ("offline", "starved") if any(r.get(flag) for r in results)},
        **marks,
    )  # fmt: skip


def _compare_link(official, target: Target, merged: dict[str, str]) -> str:
    """A link matches when the package ships a link at that path to the
    same target: it then leads where the package's does (to a file that is
    checked in its own right)."""
    entries = [official.files[p] for p in package_paths(target.path, merged) if p in official.files]
    if not entries:
        return "absent"
    if all(e.get("ghost") for e in entries):
        return "ghost"
    return "matched" if any(e.get("link") == target.link_target for e in entries) else "differs"


def _newest_seen(previous: Snapshot | None, results: dict[str, Any] | None) -> dict:
    """{(package, arch): the newest version the previous collection's results had seen}."""
    found: dict[tuple[str, str], str] = {}
    for result in _all_results(results):
        if not isinstance(result, dict):
            continue
        package, arch = result.get("package"), result.get("arch")
        newest = result.get("newest_seen") or result.get("version")
        if isinstance(package, str) and isinstance(arch, str) and isinstance(newest, str):
            found[(package, arch)] = newest
    return found


def _previous_version(previous: Snapshot | None, owner: dict, arch: str) -> str | None:
    if previous is None or not _complete(previous, "packages"):
        return None
    installed = _installed(previous, owner)
    return installed[1] if installed and installed[2] == arch else None


def _newest(system_id: str, versions: list[str]) -> str | None:
    newest = None
    for version in versions:
        try:
            if newest is None or compare(SYSTEMS[system_id], version, newest) > 0:
                newest = version
        except VersionError:
            return None  # can't be ordered: not known
    return newest


def _older(system_id: str, version: str, earlier: str) -> bool | None:
    try:
        return compare(SYSTEMS[system_id], version, earlier) < 0
    except VersionError:
        return None


def _same_release(system: tuple[str, str] | None) -> tuple[str, str] | None:
    """What must stay the baseline's: Ubuntu's whole release (24.04), the
    major for rpm systems, whose minor moves with an ordinary update (9.5 to
    9.6) and which use the major alone for their keys and repositories."""
    if system is None:
        return None
    system_id, release = system
    return (system_id, release.split(".")[0]) if SYSTEMS.get(system_id) == "rpm" else system


def _merged_dirs(snapshot: Snapshot) -> dict[str, str]:
    merged = (snapshot.live.get("system_files_summary") or {}).get("merged_dirs")
    if not isinstance(merged, dict):
        return {}
    return {k: v for k, v in merged.items() if isinstance(k, str) and isinstance(v, str)}


def _items(snapshot: Snapshot | None, section: str) -> dict[str, dict[str, Any]]:
    found = snapshot.sections.get(section) if snapshot else None
    return found.items if found else {}


def _complete(snapshot: Snapshot, section: str) -> bool:
    found = snapshot.sections.get(section)
    return bool(found and found.complete)


def _os(snapshot: Snapshot) -> tuple[str, str] | None:
    os_item = _items(snapshot, "host").get("os") or {}
    system, release = os_item.get("id"), os_item.get("version_id")
    if isinstance(system, str) and SYSTEMS.get(system) == "pacman":
        # Arch is rolling and has no VERSION_ID; Omarchy's is its own, and moves with an update.
        return system, ""
    if isinstance(system, str) and isinstance(release, str) and system and release:
        return system, release
    return None


def _build(snapshot: Snapshot, key: str) -> int | tuple[str, str]:
    """A pacman package's build date, which picks out the installed build among those of one
    version (Omarchy's and Arch's); or why it can't be checked against a signed package, and
    how it is marked (Official.unlisted's words)."""
    builds = snapshot.live.get("package_builds")
    build = builds.get(key) if isinstance(builds, dict) else None
    if (
        not isinstance(build, dict)
        or isinstance(build.get("built"), bool)
        or not isinstance(build.get("built"), int)
    ):
        return "the collection doesn't say which build of its package is installed", "version"
    validation = build.get("validation")
    if not isinstance(validation, str) or family.local_build(validation):
        # Built on the machine (from the AUR, say) or installed from a file: no signed package.
        # One a repository gave without a signature check ("sha256": Omarchy's offline installer)
        # is checked against the signed one like any other.
        return (
            "its package was built on the machine or installed from a file, so no signed package"
            " backs it",
            "package",
        )
    return build["built"]


def _repositories(snapshot: Snapshot) -> tuple[str, ...]:
    """pacman's repositories in pacman.conf's order: only where a package is looked for first."""
    items = _items(snapshot, "package_sources")
    placed = [
        (item["position"], key[1:-1])
        for key, item in items.items()
        if key.startswith("[") and key.endswith("]") and key != "[options]"
        and isinstance(item, dict) and isinstance(item.get("position"), int)
    ]  # fmt: skip
    return tuple(name for _, name in sorted(placed))


def _owner(snapshot: Snapshot, path: str, key: str = "pam_owners") -> dict[str, Any] | None:
    owners = (snapshot.live.get(key) or {}).get("owners") or {}
    owner = owners.get(path)
    return owner if isinstance(owner, dict) and isinstance(owner.get("package"), str) else None


def _who(owner: dict[str, Any]) -> dict[str, Any]:
    """An owner as the results record it: package and architecture."""
    return {"package": owner.get("package"), "arch": owner.get("arch")}


def _same_owner(snapshot: Snapshot, owner: dict[str, Any], before: dict[str, Any]) -> bool:
    """The same package and architecture; or one of them names no
    architecture (dpkg's list moved between pkg.list and pkg:amd64.list with
    a Multi-Arch change) and both lead to the same installed package."""
    if _who(owner) == _who(before):
        return True
    if owner.get("package") != before.get("package") or (owner.get("arch") and before.get("arch")):
        return False
    now, then = _installed(snapshot, owner), _installed(snapshot, before)
    return now is not None and then is not None and now[0] == then[0]


def _installed(snapshot: Snapshot, owner: dict[str, Any]) -> tuple[str, str, str] | None:
    """(key, version, the package's architecture) of the one installed
    package the owner names: by name and architecture when the owner gives
    one, else the single entry with that name (dpkg names an architecture
    only for Multi-Arch: same packages)."""
    packages = _items(snapshot, "packages")
    name, arch = owner["package"], owner.get("arch")
    if arch:
        keys = [f"{name} {arch}"] if f"{name} {arch}" in packages else []
    else:
        keys = [k for k in packages if k.split(" ")[0] == name and len(k.split(" ")) == 2]
    if len(keys) != 1:
        return None
    key = keys[0]
    if (packages[key] or {}).get("duplicate"):
        return None  # two entries for one name and architecture (an interrupted dnf)
    version = (packages[key] or {}).get("version")
    if not isinstance(version, str) or not version:
        return None
    return key, version, key.split(" ", 1)[1]


def stored_is_current(
    stored: dict[str, Any] | None,
    baseline_id: str | None,
    retrying: bool = False,
    named: frozenset[str] = frozenset(),
) -> bool:
    """Whether stored results stand: made against this baseline, and (when
    a verifier is at hand, `retrying`) with nothing that failed on this
    machine's side and is worth asking again, and with Omarchy's list asked
    about every package a pack names now (`named`: a pack can be newer)."""
    version = stored.get("version") if isinstance(stored, dict) else None
    # A report rebuilt without a verifier keeps the results of an earlier
    # version: they judged what they hold the same way, and a file they don't
    # hold yet (repository files, before 15) keeps its finding. With one, only
    # the current version stands.
    usable = version == OFFICIAL_VERSION or (
        not retrying and isinstance(version, int) and 2 <= version < OFFICIAL_VERSION
    )
    if not (
        usable
        and stored.get("baseline_id") == baseline_id
        and isinstance(stored.get("files"), dict)
    ):
        return False
    asked = stored.get("omarchy_names")
    return not (
        retrying
        and (
            any(isinstance(r, dict) and r.get("transient") for r in _all_results(stored))
            or (isinstance(asked, dict) and asked.get("transient"))
            or not named <= set(_omarchy_told(stored))
        )
    )


def _all_results(stored: dict[str, Any] | None) -> list[Any]:
    """The PAM modules' results and the config files' (#250), for what counts either way:
    asking again, the run's time and the servers being out of reach, the versions seen."""
    stored = stored or {}
    files = stored.get("files") if isinstance(stored.get("files"), dict) else {}
    config = stored.get("config_files") if isinstance(stored.get("config_files"), dict) else {}
    return [*files.values(), *config.values()]


def summary(stored: dict[str, Any] | None) -> dict[str, Any]:
    """Counts by outcome, and the reasons for what wasn't checked."""
    counts: dict[str, int] = {}
    reasons: dict[str, int] = {}
    owner_unknown = transient = offline = starved = downloaded = 0
    unchanged: dict[str, int] = {}
    unchanged_reasons: dict[str, int] = {}
    # The config files' results count for the run's time and the servers being out of reach
    # (#250); the counts and reasons below stay the PAM modules', as the notes word them.
    asked = (stored or {}).get("omarchy_names")
    if isinstance(asked, dict):
        # Omarchy's package list (A.5b) counts for the run's time and reach like a package.
        transient += bool(asked.get("transient"))
        offline += bool(asked.get("offline"))
        starved += bool(asked.get("starved"))
    for result in ((stored or {}).get("config_files") or {}).values():
        if isinstance(result, dict):
            transient += bool(result.get("transient"))
            offline += bool(result.get("offline"))
            starved += bool(result.get("starved"))
            downloaded += result.get("outcome") != "not_checked" and not result.get("cached")
    for result in ((stored or {}).get("files") or {}).values():
        outcome = result.get("outcome", "not_checked")
        transient += bool(result.get("transient"))
        offline += bool(result.get("offline"))
        starved += bool(result.get("starved"))
        downloaded += outcome != "not_checked" and not result.get("cached")
        if result.get("how") == "unchanged":
            # Every module is checked (V.7); the counts and reasons stay the
            # changed ones', and the unchanged are counted apart.
            unchanged[outcome] = unchanged.get(outcome, 0) + 1
            # (One with an owner change, or reported before, is a finding.)
            named = (
                "owner_changed" in result
                or result.get("reported_before")
                or result.get("unverified")
            )
            if outcome in ("not_checked", "ghost") and not named:
                reason = str(
                    result.get("reason") or "its package lists it as a file made on the server"
                )[:200]
                unchanged_reasons[reason] = unchanged_reasons.get(reason, 0) + 1
            continue
        counts[outcome] = counts.get(outcome, 0) + 1
        owner_unknown += bool(result.get("baseline_owner_unknown"))
        if outcome == "not_checked":
            reason = str(result.get("reason") or "")[:200]
            reasons[reason] = reasons.get(reason, 0) + 1
    return {
        "counts": counts,
        "not_checked": reasons,
        "baseline_owner_unknown": owner_unknown,
        "transient": transient,
        "offline": offline,
        "starved": starved,
        "unchanged": unchanged,
        "unchanged_not_checked": unchanged_reasons,
        "downloaded": downloaded,
    }


def unreachable(assessment: dict[str, Any] | None) -> bool:
    """Whether this host's check found the distributions' servers out of
    reach: this machine couldn't connect, and nothing was downloaded. A run
    then stops asking for its other hosts (they are checked next run).

    Only a failure to connect counts, never running out of time: one host's
    slow lookups (old versions, dated copies) shouldn't stop the others'.
    The run's clock (`verify.seconds_per_run`) bounds a slow mirror."""
    found = (assessment or {}).get("official_files") or {}
    # Answers from the cache need no network, so only what was downloaded
    # shows the servers in reach.
    return bool(found.get("offline")) and not found.get("downloaded")


OUT_OF_REACH = "not asked: the distributions' servers were out of reach this run"


def unfinished(assessment: dict[str, Any] | None) -> bool:
    """Whether the run cut this host's package lookups short: its clock
    used up, or the servers found out of reach by an earlier host. Not for
    a host that used its own `seconds_per_server`: being first is for those
    the run left out."""
    found = (assessment or {}).get("official_files") or {}
    return bool(found.get("starved"))


def unfinished_first(hosts: list, was_unfinished) -> list:
    """The order a run checks its hosts' packages in: those whose last
    check was left unfinished first, the rest as given. So when the run's
    clock (`verify.seconds_per_run`) runs out, it isn't the same hosts at
    the end that go without, run after run."""
    return sorted(hosts, key=lambda host: not was_unfinished(host))  # stable


class _NoDownloads:
    """A fetcher that downloads nothing: what is already cached still answers."""

    def __init__(self, why: str = OUT_OF_REACH):
        self.why = why

    def get(self, url, limit, first=None):
        from checker.verify.fetch import FetchError

        error = FetchError(self.why)
        error.starved = True  # the run gave this host no time
        raise error


def run_clock(settings: Any) -> RunClock | None:
    """One run's clock for package downloads, shared by its servers
    (`verify.seconds_per_run`), or None when verification is off."""
    if settings is None or not settings.enabled:
        return None
    return RunClock(settings.seconds_per_run)


def verifier_for(
    settings: Any,
    home: Path,
    deadline: float | None = None,
    cached_only: bool = False,
    run: RunClock | None = None,
) -> Verifier | None:
    """The Verifier the settings ask for (`verify` in the configuration),
    or None when it is turned off. `cached_only`: answers only from what is
    already kept here (a run whose earlier host found the servers out of
    reach), its misses marked to be asked again. `run`: the run's clock
    (`run_clock`); once it is used up, the same, with its own reason."""
    from checker.verify.prune import prune_caches

    # Also when turned off: what an earlier run kept still goes. At most
    # once a day a folder, so cheap for every host; tidying never stops a check.
    with contextlib.suppress(Exception):
        prune_caches(home)
    if settings is None or not settings.enabled:
        return None
    from checker.verify import deb

    mirrors = {}
    if settings.rocky:
        mirrors["rocky"] = {"current": settings.rocky.rstrip("/") + "/{major}"}
    if settings.almalinux:
        mirrors["almalinux"] = {"current": settings.almalinux.rstrip("/") + "/{major}"}
    older = settings.older_versions
    fetcher = _NoDownloads() if cached_only else None
    if fetcher is None and run is not None and run.left() <= 0:
        fetcher = _NoDownloads(
            f"not asked: this run's {run.seconds:g} seconds for package downloads"
            " (verify.seconds_per_run) were used up"
        )
    return Verifier(
        home / "cache" / "official-files",
        fetcher=fetcher,
        deadline=deadline if deadline is not None else settings.seconds_per_server,
        ubuntu_archive=settings.ubuntu_archive or deb.ARCHIVE,
        ubuntu_snapshot=deb.SNAPSHOT if older else None,
        launchpad=deb.LAUNCHPAD if older else None,
        lists_dir=home / "cache" / "signed-lists",
        rpm_mirrors=mirrors or None,
        vaults=older,
        run=run,
    )
