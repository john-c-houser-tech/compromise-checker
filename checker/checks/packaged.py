"""Config and start-up files the distribution's own packages explain (#250).

checker.official checks a changed or new config or start-up file a package owns against the
distribution's signed package. When it matches (content, mode, a root owner), and the package
wasn't moved back to an older version, the change is an ordinary update: the PAM, persistence
and network checks then count it into one low finding each, as pam.changes does for PAM
modules, instead of one stronger sign per file. Anything else keeps its finding; a file from a
package the distribution doesn't have (a vendor's repository) says so.
"""

from __future__ import annotations

from typing import Any

from checker.checks import COMPROMISE, Context, Finding

VARIANT = "package_update"
NEW_VARIANT = "package_new"


def config_result(context: Context, section: str, path: str) -> dict[str, Any] | None:
    """The file's result from checking it against its package, if it is for this very file
    (the hash or link it compared is the one collected now)."""
    from checker.official import raw_hash

    result = ((context.official or {}).get("config_files") or {}).get(path)
    if not isinstance(result, dict):
        return None
    item = context.items(section).get(path) or {}
    digest, _ = raw_hash(item)
    if digest is not None:
        return result if result.get("sha256") == digest else None
    link = item.get("link_target")
    return result if link and result.get("link_target") == link else None


def seen_alike(context: Context, path: str) -> bool:
    """A file in more than one section (dnf.conf is a hook file and a repository file) has the
    same mode and owner in each, and no copy's text and hash differ. Its result comes from one
    of them, and config_result compares only the hash: an owner or mode changed between the two
    reads, or a text that isn't the file hashed, isn't what was checked."""
    from checker.official import CONFIG_SECTIONS, raw_hash

    read = [context.items(s)[path] for s in CONFIG_SECTIONS if path in context.items(s)]
    return all(
        not raw_hash(r)[1] and all(r.get(f) == read[0].get(f) for f in ("mode", "uid", "gid"))
        for r in read
    )


def _genuine(result: dict[str, Any] | None) -> bool:
    """The distribution's own file now, at a version neither older than the baseline's nor
    than one seen since (both compared, as for PAM modules), its mode the package's."""
    if not isinstance(result, dict) or result.get("outcome") != "matched":
        return False
    if result.get("mode_changed") and result.get("mode_unknown"):
        return False
    return result.get("older_than_seen") is False


def explains(result: dict[str, Any] | None, how: str) -> bool:
    """An update by the distribution's own package: the file is its package's own now, the
    package was installed at the baseline, not older than then; and a changed file was its
    package's own at the baseline too, and an added one wasn't in the package then. Otherwise
    the change undid an operator's edit (a pam_faillock line, a stricter firewall) or put back
    a file the operator had deleted to turn it off (#261's reviews): not an update."""
    if (
        not _genuine(result)
        or result.get("new_package")
        or result.get("older_than_baseline") is not False
    ):
        return False
    if how == "added":
        return result.get("baseline_lacked") is True
    return result.get("baseline_was_package") is True


DATES = frozenset({"ctime", "mtime", "atime", "inode"})  # what rewriting a file alone changes


def own_when_first_read(result: dict[str, Any] | None) -> bool:
    """For a file in a place the baseline's collector didn't read: its package's own now, from a
    package that was there at the baseline, and not moved back to an older version since: an
    update rewrote it. That the baseline's package had it too doesn't mean, here, that the
    operator had removed it."""
    return (
        _genuine(result)
        and not result.get("new_package")
        and result.get("older_than_baseline") is False
    )


# What a change may touch besides the mode and still be "only its mode".
_MODE_ONLY = DATES | {"mode"}


def mode_put_back(result: dict[str, Any] | None, fields: dict[str, Any] | None) -> bool:
    """A file whose content is as at the baseline, and only its mode changed, to its
    distribution package's own at the version installed (an update put it back), taking
    permissions away and adding none: Rocky's update made the image's 0755 rc.local the
    package's 0644 (John, 2026-11-30): the package's version moved, so an update did it. An
    update, though the baseline's mode wasn't the package's. Taking a bit away can stop a file
    doing something (a script no longer run), but only to the package's own stock mode on its
    stock content, by its own update: not the edit #261's rule guards against. Not new
    content, owner, added bits, or a mode changed with no update."""
    if (
        not _genuine(result)
        or result.get("new_package")
        or result.get("older_than_baseline") is not False
        or result.get("mode_unknown")  # its mode is the whole basis: known, the package's
        # An update did it: the version moved, not a bare chmod (#287's review).
        or not isinstance(result.get("version"), str)
        or not isinstance(result.get("baseline_version"), str)
        or result["version"] == result["baseline_version"]
        or not isinstance(fields, dict)
        or "mode" not in fields
        or set(fields) - _MODE_ONLY
    ):
        return False
    mode = fields["mode"]
    then, now = mode if isinstance(mode, list | tuple) and len(mode) == 2 else (None, None)
    try:
        before, after = int(str(then), 8), int(str(now), 8)
    except ValueError:
        return False
    return before != after and after & ~before == 0


def package_own(result: dict[str, Any] | None) -> bool:
    """The file is its package's own as it is now: the same as in the signed package (content,
    mode, owner root), at a version not older than one seen before. Says nothing of when it
    came: for a line that was there already, such as a pam_exec line Omarchy's own login files
    ship (John, 2026-12-18). Not a file authselect builds (no package ships it as written),
    nor one matched on content alone (its mode not known)."""
    return (
        _genuine(result)
        and result.get("generated_by") != "authselect"
        and not result.get("mode_unknown")
    )


def from_new_package(result: dict[str, Any] | None) -> bool:
    """The distribution's own file, from a package installed since the baseline: not an
    update, and an install the server's own records report (so forgeable): one medium
    finding for all of them, as for PAM modules."""
    return _genuine(result) and result.get("new_package") is True


def unverified_note(result: dict[str, Any] | None) -> str:
    """For a file whose package the distribution doesn't have (decision 2): why it wasn't
    checked, so an operator knows why it kept its band."""
    if isinstance(result, dict) and result.get("unverified") == "package":
        package = result.get("package")
        return f" (from {package or 'a package'}, which isn't the distribution's: not checked)"
    return ""


def _how_matched(explained: list[tuple[str, str, str, str, dict]]) -> str:
    """How the files matched: as shipped, or as authselect builds them from the package's
    templates (P.5), or some of each."""
    built = {r.get("generated_by") == "authselect" for *_, r in explained}
    if built == {True}:
        return "as authselect builds it from the signed package"
    if built == {False}:
        return "the same as in the signed package"
    return "the same as in, or as authselect builds it from, the signed package"


def updated(
    context: Context,
    check_id: str,
    what: str,
    explained: list[tuple[str, str, str, str, dict]],
    new: bool = False,
) -> Finding:
    """One finding for files the distribution's own packages explain: `explained` is
    (section, item key, how, the file's path, result) for each (a PAM line's key is the line;
    a file's, its path); `what` names them ("Network configuration files"). Low for an update;
    with `new`, medium for files from packages installed since the baseline."""
    from checker.checks.accounts import _distribution

    def words(r: dict) -> str:
        before, now = r.get("baseline_version"), r.get("version")
        if r.get("new_package"):
            return f"{r.get('package')} {now}"
        if before == now:
            return f"{r.get('package')} {now} (the same version, its files replaced)"
        return f"{r.get('package')} {before} -> {now}"

    packages = sorted({words(r) for *_, r in explained})
    paths = sorted({path for _, _, _, path, _ in explained})
    who = _distribution(context)
    title = (
        f"{what} from {who} packages installed since the baseline"
        if new
        else f"{what} updated by {who}'s own packages"
    )
    uncertain = next(
        (u for u in (context.uncertain(section) for section, *_ in explained) if u), None
    )
    return Finding(
        check_id,
        title,
        COMPROMISE,
        "medium" if new else "low",
        f"{len(paths)} file(s), each {_how_matched(explained)}: {', '.join(packages)}",
        [f"path:{p}" for p in paths],
        [context.change_ref(section, key, how) for section, key, how, _, _ in explained],
        new=any(context.new_since_previous(section, key) for section, key, *_ in explained),
        uncertain=uncertain,
        variant=NEW_VARIANT if new else VARIANT,
    )
