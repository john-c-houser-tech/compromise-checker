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


def explains(result: dict[str, Any] | None) -> bool:
    """The distribution's own file, by an update: matched, and not moved back below the
    baseline's version or one seen since. A file from a package installed since the baseline
    counts too: its install is software.packages' to report. Its mode changed while the
    package's mode isn't known: not explained."""
    if not isinstance(result, dict) or result.get("outcome") != "matched":
        return False
    if result.get("mode_changed") and result.get("mode_unknown"):
        return False
    if result.get("older_than_seen") is True or result.get("older_than_baseline") is True:
        return False
    return result.get("older_than_baseline") is False or result.get("new_package") is True


def unverified_note(result: dict[str, Any] | None) -> str:
    """For a file whose package the distribution doesn't have (decision 2): why it wasn't
    checked, so an operator knows why it kept its band."""
    if isinstance(result, dict) and result.get("unverified") == "package":
        package = result.get("package")
        return f" (from {package or 'a package'}, which isn't the distribution's: not checked)"
    return ""


def distribution(context: Context) -> str:
    from checker.checks.accounts import DISTRIBUTIONS

    system = (context.items("host").get("os") or {}).get("id")
    return (
        DISTRIBUTIONS.get(system, "the distribution")
        if isinstance(system, str)
        else ("the distribution")
    )


def updated(
    context: Context, check_id: str, what: str, explained: list[tuple[str, str, str, str, dict]]
) -> Finding:
    """One low finding for the files the distribution's own packages explain: `explained` is
    (section, item key, how, the file's path, result) for each (a PAM line's key is the line;
    a file's, its path); `what` names them ("Network configuration files")."""

    def words(r: dict) -> str:
        before, now = r.get("baseline_version"), r.get("version")
        if r.get("new_package"):
            return f"{r.get('package')} {now} (installed since the baseline)"
        if before == now:
            return f"{r.get('package')} {now} (the same version, its files replaced)"
        return f"{r.get('package')} {before} -> {now}"

    packages = sorted({words(r) for *_, r in explained})
    paths = sorted({path for _, _, _, path, _ in explained})
    return Finding(
        check_id,
        f"{what} updated by {distribution(context)}'s own packages",
        COMPROMISE,
        "low",
        f"{len(paths)} file(s), each the same as in the signed package: {', '.join(packages)}",
        [f"path:{p}" for p in paths],
        [context.change_ref(section, key, how) for section, key, how, _, _ in explained],
        new=any(context.new_since_previous(section, key) for section, key, *_ in explained),
        variant=VARIANT,
    )
