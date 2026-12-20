"""Files in unusual places (DESIGN.md §8.6): ★ executables in scratch
directories, deceptive names, files under /dev, ★ web shells, back-dated
files."""

from __future__ import annotations

import posixpath
import re

from checker.checks import COMPROMISE, EXPOSURE, Context, Finding, check, parse_time

SCRATCH = ("/tmp", "/var/tmp", "/dev/shm")
DECEPTIVE = {
    "dots_or_spaces_only": ("a name of only dots or spaces", "high"),
    "leading_or_trailing_space": ("a name with a leading or trailing space", "high"),
    "kernel_thread_name": ("a name posing as a kernel thread", "high"),
    "system_name": ("a system program's name", "high"),
    "control_characters": ("control characters in its name", "medium"),
}
SCRIPT = re.compile(r"\.(?:php\d?|phtml|phar|shtml|cfm|jsp|jspx|aspx?|ashx|cgi|pl|py|sh|rb)$", re.I)
# shell.php.jpg: Apache runs it when a handler maps .php (AddHandler), the
# extension anywhere in the name. Only extensions mapped that way: .pl,
# .py, .sh and .rb run only as CGI scripts, and .pl is also Polish
# (validators.pl.xlf, in every Symfony application).
HANDLED = re.compile(r"\.(?:php\d?|phtml|phar|shtml|cfm|jsp|jspx|aspx?|ashx|cgi)\.", re.I)
UPLOADS = re.compile(r"/(?:uploads?|files|media|images?|tmp|cache|wp-content/uploads)/", re.I)
SECRET_FILES = {".env", ".htpasswd", ".git", ".svn", ".user.ini"}
# The servers whose configuration says what they serve (web_served), and
# the ports where another program would serve files they don't know about.
WEB_SERVERS = {"nginx", "apache2", "httpd"}
WEB_PORTS = {80, 443, 8080, 8443}
# Programs that serve files themselves, on any port (php -S, a Node or
# Python server behind nginx's proxy_pass): what they serve isn't known.
APP_SERVERS = re.compile(
    r"^(?:php[\d.]*|node(?:js)?|python[\d.]*|ruby[\d.]*|java|deno|bun|uwsgi|gunicorn.*|puma.*|unicorn.*)$"
)


def _leaves(path: str, item: dict) -> bool:
    """A link that leads out of its web root to somewhere a web server
    shouldn't serve: not to a system program or library (a venv's python),
    nor to the distribution's shared data (RHEL's nginx links its stock
    page and logos into /usr/share/testpage and /usr/share/pixmaps)."""
    target = str(item.get("link_target"))
    resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
    root = str(item.get("place") or "/").rstrip("/") + "/"
    if resolved.startswith(root):
        return False
    return not resolved.startswith(
        ("/usr/bin/", "/usr/lib", "/usr/local/bin/", "/bin/", "/lib", "/usr/share/")
    )


def _unread_executable(item: dict) -> bool:
    """A regular file with an execute bit whose first bytes the collector
    didn't read (a hard link it refused, an unreadable file): it may be a
    program or a script, so the execute bit is all there is to go by."""
    skipped = str(item.get("hash_skipped") or "")
    if item.get("type") != "-" or item.get("kind") or not skipped:
        return False
    if skipped.startswith("larger than"):
        return False  # the first bytes were read; only the hash was skipped
    try:
        return bool(int(str(item.get("mode") or "0"), 8) & 0o111)
    except ValueError:
        return False


def _group(item: dict, path: str) -> str:
    """The directory a scratch finding is reported under: the entry
    directly in its place (a whole unpacked tree is one finding)."""
    place = str(item.get("place") or "")
    rest = path[len(place) :].lstrip("/") if path.startswith(place) else path
    return place.rstrip("/") + "/" + rest.split("/", 1)[0]


def _grouped(check_id, title, category, band, section, members, detail) -> Finding:
    paths = sorted(members)
    shown = ", ".join(detail(p) for p in paths[:3]) + (
        f" and {len(paths) - 3} more" if len(paths) > 3 else ""
    )
    return Finding(
        check_id,
        title,
        category,
        band,
        shown,
        [f"path:{p}" for p in paths[:20]],
        [{"item": [section, p]} for p in paths[:50]],
        entities_complete=len(paths) <= 20,
    )


@check("files.scratch", "Programs and scripts in /tmp, /var/tmp and /dev/shm")
def scratch(context: Context) -> list[Finding]:
    """Recognised by their first bytes (an ELF header, `#!`), not by an
    execute bit, which unpacked files carry for no reason; grouped by the
    directory they sit in under the scratch place."""
    groups: dict[tuple[str, str], list[str]] = {}
    items = context.items("unusual_files")
    for path, item in items.items():
        if item.get("place") in SCRATCH and item.get("type") == "-" and item.get("kind"):
            groups.setdefault((_group(item, path), item["kind"]), []).append(path)
    findings = []
    for (_folder, kind), paths in sorted(groups.items()):
        elf = kind == "elf"
        finding = _grouped(
            "files.scratch",
            ("A program in a scratch directory" if elf else "A script in a scratch directory")
            + (f" ({len(paths)} in one folder)" if len(paths) > 1 else ""),
            COMPROMISE,
            "high" if elf else "medium",
            "unusual_files",
            paths,
            lambda p: f"{p} (owner UID {items[p].get('uid')})",
        )
        finding.uncertain = context.uncertain("unusual_files")
        findings.append(finding)
    return findings


@check("files.deceptive", "Names chosen to hide or to pass for system ones")
def deceptive(context: Context) -> list[Finding]:
    findings = []
    for section in ("unusual_files", "web_files"):
        for path, item in context.items(section).items():
            flags = [f for f in item.get("name_flags") or [] if f in DECEPTIVE]
            if "system_name" in flags and (
                item.get("type") != "-" or "/bin/" in path or "/sbin/" in path
            ):
                # A venv's bin/python link, a build's bin/: where such names belong.
                flags.remove("system_name")
            if not flags:
                continue
            band = "high" if any(DECEPTIVE[f][1] == "high" for f in flags) else "medium"
            findings.append(
                Finding(
                    "files.deceptive",
                    "A file or directory with a deceptive name",
                    COMPROMISE,
                    band,
                    f"{path!r}: " + "; ".join(DECEPTIVE[f][0] for f in flags),
                    [f"path:{path}"],
                    [{"item": [section, path]}],
                )
            )
    return findings


@check("files.dev", "Files under /dev that don't belong")
def dev(context: Context) -> list[Finding]:
    findings = []
    for path, item in context.items("unusual_files").items():
        if item.get("type") in ("b", "c") and item.get("place") != "/dev":
            # mknod /dev/shm/.k c 1 1: a copy of /dev/mem anyone may read.
            findings.append(
                Finding(
                    "files.dev",
                    "A device node outside /dev",
                    COMPROMISE,
                    "high",
                    f"{path} (type {item.get('type')}, owner UID {item.get('uid')})",
                    [f"path:{path}"],
                    [{"item": ["unusual_files", path]}],
                )
            )
            continue
        if item.get("place") != "/dev":
            continue
        regular = item.get("type") == "-"
        findings.append(
            Finding(
                "files.dev",
                "A regular file under /dev"
                if regular
                else "A hidden or misplaced entry under /dev",
                COMPROMISE,
                "high" if regular else "medium",
                f"{path} (type {item.get('type')}, size {item.get('size')})",
                [f"path:{path}"],
                [{"item": ["unusual_files", path]}],
            )
        )
    return findings


def served_folders(context: Context) -> tuple[list[str], list[str]] | None:
    """The folders the web servers serve, with the links into and out of
    them followed, and those the configuration names (with the links on
    their path followed only); None when that can't be told,
    and then everything in a web root counts as served: the configuration
    not fully collected or naming no folder, a folder written with a
    variable or relative to the server's prefix, a configuration file
    included from outside /etc (an application's own), a web port held by a
    program other than nginx or Apache, or a program that serves files
    itself listening anywhere."""
    config = context.snapshot.sections.get("web_config")
    served = context.snapshot.sections.get("web_served")
    listeners = context.snapshot.sections.get("listeners")
    if not (config and config.complete and served and served.complete and served.items):
        return None
    if listeners is None or not listeners.complete:
        return None
    for key, item in listeners.items.items():
        protocol, address = (key.split(" ") + [""])[:2]
        port = address.rsplit(":", 1)[-1]
        programs = set(item.get("programs") or [])
        if not protocol.startswith("tcp"):
            continue
        if any(APP_SERVERS.match(p) for p in programs):
            return None
        if port.isdigit() and int(port) in WEB_PORTS and (not programs or programs - WEB_SERVERS):
            return None
    entries = list(served.items.values())
    if any(
        e.get("directive") in _INCLUDES and _foreign_include(str(e.get("folder") or ""))
        for e in entries
    ):
        return None
    folders = {str(e.get("folder") or "") for e in entries if e.get("directive") not in _INCLUDES}
    if not folders or any(not f.startswith("/") or "$" in f for f in folders):
        return None
    folders = {posixpath.normpath(f) for f in folders}
    # The collector lists real paths and doesn't follow links: a served
    # folder through a link (current -> releases/7), and what a link in a
    # served folder leads to (public/bundles/x -> vendor/...), are served.
    links = {
        path: posixpath.normpath(posixpath.join(posixpath.dirname(path), str(item["link_target"])))
        for path, item in context.items("web_files").items()
        if item.get("type") == "l" and item.get("link_target")
    }

    def through_links(found: set[str], inside: bool) -> set[str]:
        for _ in range(8):  # links to links, a few deep
            more = {
                target + f[len(link) :]
                for f in found
                for link, target in links.items()
                if f.startswith(link + "/")
            }
            if inside:
                more |= {target for link, target in links.items() if _inside(link, found)}
            if more <= found:
                break
            found = found | more
        return found

    # Only the configuration's own folders (through the links on their
    # path) say which applications are judged: a link planted in one
    # application's public folder, leading into another, makes what it
    # leads to served, never the other application judged.
    configured = through_links(folders, inside=False)
    return sorted(through_links(configured, inside=True)), sorted(configured)


_INCLUDES = ("include", "includeoptional")


def _foreign_include(target: str) -> bool:
    """A configuration file kept outside the system's places: an
    application's own, which the collector doesn't read. RHEL's nginx
    includes its packaged modules from /usr/share/nginx/modules."""
    if not target.startswith("/"):
        return False  # relative to /etc/nginx or Apache's ServerRoot
    return not target.startswith(("/etc/", "/usr/")) or target.startswith("/usr/share/nginx/html")


# At most this many new or changed scripts in an application, outside what
# is served, is a small edit, not a deploy or an update.
SMALL_EDIT = 3


def _inside(path: str, folders) -> bool:
    return any(path == f or path.startswith(f.rstrip("/") + "/") for f in folders)


def _judged(items: dict[str, dict], configured: list[str]) -> set[str]:
    """The applications (folders directly in a web root) whose files can be
    judged by what is served: a folder the configuration names lies in it,
    and some file was listed inside that folder, so the folder as written is
    where the files are. Any other application keeps every file counted as
    served."""
    judged = set()
    for path, item in items.items():
        if _inside(path, configured):
            application = _group(item, path)
            if any(_inside(f, [application]) for f in configured):
                judged.add(application)
    return judged


def _outside_group(item: dict, path: str) -> str:
    """Where scripts outside the served folders are counted: the
    application's folder and the one below it (vendor, var, src)."""
    application = _group(item, path)
    rest = path[len(application) :].lstrip("/").split("/")
    return application + ("/" + rest[0] if len(rest) > 1 else "")


# Each reason a file in a web root is reported, with its finding's variant.
WEB_KINDS = {
    "A new script in a web root": "new_script",
    "A changed script in a web root": "changed_script",
    "A program in a web root": "program",
    "A script in an upload directory": "upload_script",
    "A script hidden behind a second extension": "double_extension",
    "A link out of the web root": "link",
}


@check(
    "files.web",
    "Web shells: new or changed scripts in web roots, scripts in upload directories; new or changed"
    " scripts outside what the web servers serve",
    variants=(*WEB_KINDS.values(), "outside", "secrets"),
)
def web(context: Context) -> list[Finding]:
    findings = []
    diff = context.changes("web_files")
    added = diff["added"] if diff else {}
    # Content, not times: a checkout rewrites times without changing a line.
    edited = {
        k
        for k, fields in (diff["changed"] if diff else {}).items()
        if None not in fields.get("sha256", [None])
    }
    uncertain = context.uncertain("web_files")
    items = context.items("web_files")
    found = served_folders(context)
    served, configured = found if found else ([], [])
    judged = _judged(items, configured)
    outside: dict[tuple[str, str], list[str]] = {}
    for path, item in items.items():
        name = path.rsplit("/", 1)[-1]
        double = not SCRIPT.search(name) and HANDLED.search(name) is not None
        script = (
            double
            or SCRIPT.search(name) is not None
            or item.get("kind") == "script"
            or _unread_executable(item)
        )
        if _group(item, path) in judged and not _inside(path, served) and item.get("kind") != "elf":
            # No request reaches it, but the application may run it (its
            # libraries, its compiled cache): a deploy rewrites hundreds.
            if (path in added or path in edited) and script:
                outside.setdefault((_group(item, path), _outside_group(item, path)), []).append(
                    path
                )
            continue
        reason = None
        # A script by its name or its #! line, not by an execute bit alone:
        # PHP runs a web shell whatever its mode, the kernel runs no plain
        # file without #!, and an ACL's mask shows as the group's execute
        # bit on every file it covers (logs, uploads).
        if path in added and script:
            reason, band = "A new script in a web root", "high"
        elif path in edited and script:
            # A few lines added to an existing index.php: a web shell too.
            reason, band = "A changed script in a web root", "high"
        elif item.get("kind") == "elf":
            reason, band = "A program in a web root", "high"
        elif script and UPLOADS.search(path):
            reason, band = "A script in an upload directory", "high"
        elif script and double:
            reason, band = "A script hidden behind a second extension", "high"
        elif item.get("link_target") and _leaves(path, item):
            reason, band = "A link out of the web root", "medium"
        elif name in SECRET_FILES:
            findings.append(
                Finding(
                    "files.web",
                    "A secrets or repository file inside a web root",
                    EXPOSURE,
                    "medium",
                    f"{path}: a web server may serve it",
                    [f"path:{path}"],
                    [{"item": ["web_files", path]}],
                    variant="secrets",
                )
            )
            continue
        if reason is None:
            continue
        findings.append(
            Finding(
                "files.web",
                reason,
                COMPROMISE,
                band,
                path + (f" (SHA-256 {item['sha256'][:16]}…)" if item.get("sha256") else ""),
                [f"path:{path}"],
                [
                    context.change_ref("web_files", path, "added" if path in added else "changed")
                    if path in added or path in edited
                    else {"item": ["web_files", path]}
                ],
                new=(path in added or path in edited)
                and context.new_since_previous("web_files", path),
                variant=WEB_KINDS[reason],
                uncertain=uncertain if path in added or path in edited else None,
            )
        )
    per_application: dict[str, int] = {}
    for (application, _), paths in outside.items():
        per_application[application] = per_application.get(application, 0) + len(paths)
    for (application, group), paths in sorted(outside.items()):
        paths.sort()
        # A deploy rewrites hundreds (a framework's compiled cache with
        # them); a few files edited and nothing else is what a backdoor
        # in vendor/autoload.php looks like.
        few = per_application[application] <= SMALL_EDIT
        findings.append(
            Finding(
                "files.web",
                "New or changed scripts outside what the web servers serve",
                COMPROMISE,
                "medium" if few else "low",
                f"{len(paths)} in {group} "
                + (
                    "(and no other change in the application)"
                    if few
                    else "(a deploy or an update does this)"
                )
                + ": "
                + ", ".join(p[len(group) :].lstrip("/") for p in paths[:3])
                + (", …" if len(paths) > 3 else ""),
                [f"path:{group}"],
                [
                    context.change_ref("web_files", p, "added" if p in added else "changed")
                    for p in paths[:20]
                ],
                new=any(context.new_since_previous("web_files", p) for p in paths),
                uncertain=uncertain,
                variant="outside",
            )
        )
    return findings


COMPOSER_SLACK = 60  # seconds: Composer writes its record once the packages are in


def _in_composer_package(path: str, items: dict) -> bool:
    """Composer unpacks a package's files with the dates the package's
    archive gave them, long before the files' change time on this server
    (plan first-check-false-alarms, decision 4). Only a script (not a
    program) under a package's own folder in vendor/, in an application
    Composer manages: one whose vendor/autoload.php the walk listed, in no
    upload, scratch or hidden folder. And only one Composer could have
    written: one changed no later than Composer last wrote, after the
    packages, its record of them (vendor/composer/installed.php, whenever
    its content changes: every package change, and a new version or commit
    of the application itself) or autoload.php (rewritten only when its
    content changes; Composer 1 has no installed.php). A file changed since
    (a script dropped and timestomped there) isn't one. At a
    first collection that is all there is to go on; after the baseline, a
    new or changed script here is files.web's finding too."""
    item = items.get(path) or {}
    if item.get("kind") != "script":
        return False
    # <application>/vendor/<vendor>/<package>/<file...>, at the first vendor/.
    at = path.find("/vendor/")
    parts = path[at + len("/vendor/") :].split("/") if at > 0 else []
    if len(parts) < 3 or not parts[0] or not parts[1] or not parts[-1]:
        return False
    application = path[:at]
    if UPLOADS.search(application + "/") or "/." in application:
        return False
    autoload = items.get(application + "/vendor/autoload.php")
    if not autoload or autoload.get("type", "-") != "-":
        return False
    changed = parse_time(item.get("ctime"))
    if changed is None:
        return False
    record = items.get(application + "/vendor/composer/installed.php") or {}
    # Only as Composer writes it: one regular file, of autoload.php's owner.
    whole = record.get("type", "-") == "-" and record.get("nlink", 1) == 1
    marks = [autoload] + ([record] if whole and record.get("uid") == autoload.get("uid") else [])
    for mark in marks:
        written = parse_time(mark.get("ctime"))
        try:
            if written is not None and (changed - written).total_seconds() <= COMPOSER_SLACK:
                return True
        except TypeError:  # a time with no zone beside one with
            continue
    return False


@check("files.backdated", "Programs and scripts whose modification time was set back")
def backdated(context: Context) -> list[Finding]:
    """Files unpacked from an archive keep its old times too, so this is
    weak on its own: programs and scripts only, grouped by directory, low."""
    findings = []
    for section in ("unusual_files", "web_files"):
        items = context.items(section)
        groups: dict[tuple[str, bool], list[str]] = {}
        odd = []
        for path, item in items.items():
            if item.get("changed_after_modified_seconds") and item.get("kind"):
                unpacked = section == "web_files" and _in_composer_package(path, items)
                groups.setdefault((_group(item, path), unpacked), []).append(path)
            elif item.get("time_out_of_range"):
                odd.append(path)
        for (_folder, unpacked), paths in sorted(groups.items()):
            findings.append(
                _grouped(
                    "files.backdated",
                    (
                        "A script in a Composer package, with its package's own dates as"
                        " Composer unpacks them"
                        if unpacked
                        else "A program or script whose modification time is long before its"
                        " change time"
                    )
                    + (f" ({len(paths)} in one folder)" if len(paths) > 1 else ""),
                    COMPROMISE,
                    "info" if unpacked else "low",
                    section,
                    paths,
                    lambda p, items=items: (
                        f"{p} (changed {items[p]['changed_after_modified_seconds'] // 86400} days"
                        " after its stated modification)"
                    ),
                )
            )
        for path in odd:
            findings.append(
                Finding(
                    "files.backdated",
                    "A file with an impossible time",
                    COMPROMISE,
                    "low",
                    path,
                    [f"path:{path}"],
                    [{"item": [section, path]}],
                )
            )
    return findings
