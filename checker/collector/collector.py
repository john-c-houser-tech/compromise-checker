"""Compromise Checker collector.

This file is streamed over SSH to `python3 -I -B -` on the target and runs
there. It is never imported by the controller. Rules for this file
(DESIGN.md §2, §3.2, §5):

- Python 3.9 compatible (RHEL 9's python3) and standard library only.
- Read-only: it never writes, renames, deletes or changes anything on the
  target, and it writes nothing to disk.
- Output goes to stdout only; diagnostics to stderr.

The controller appends one line, `main(<settings as a JSON string>)`, to the
text it streams, so the collector takes no arguments, files or environment
variables. The stream it writes is specified in docs/collector-protocol.md;
what each module reads, and why, is in docs/collector-modules.md.
"""

import base64
import binascii
import bisect
import collections
import contextlib
import datetime
import errno
import fnmatch
import functools
import glob
import gzip
import hashlib
import hmac
import io
import json
import os
import platform
import re
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import zlib

# Optional standard modules: some minimal Python builds leave them out, and a
# missing one must cost only the feature that needs it, never the run.
try:
    import bz2
except ImportError:
    bz2 = None
try:
    import lzma
except ImportError:
    lzma = None
try:
    import ctypes
except ImportError:
    ctypes = None
try:
    import resource
except ImportError:
    resource = None

COLLECTOR_VERSION = "0.3.14"
PROTOCOL = 1
MASKING_VERSION = 8

# Every path the collector reads goes through path(). Only the test suite
# changes ROOT, to point the collector at a directory of fixture files; the
# controller's settings cannot.
ROOT = "/"

CHUNK_BYTES = 64 * 1024
# Lines are masked whole, never in pieces, so a secret can't straddle a read.
# A line longer than this is not sent at all (fail closed): it is replaced by
# a marker saying how long it was.
MAX_LINE = 1024 * 1024


def _raw_path(absolute):
    if ROOT == "/":
        return absolute
    return os.path.join(ROOT, absolute.lstrip("/"))


class UnsafePath(OSError):
    """A path the collector must not look at: reaching it would mean looking
    inside an automounted folder or a network file system (see mount_risk)."""

    def __init__(self, absolute, reason):
        super().__init__(f"not examined ({reason}): {absolute}")
        self.reason = reason
        self.target = absolute


def path(absolute):
    """The OS path for a path on the target. Every file-system access goes
    through here, so this is where the mount guard sits: on a server with
    automounted or network mounts, the parent directories are resolved one
    step at a time and checked first, and UnsafePath is raised for anything
    that would lead onto such a mount. The final component itself is never
    followed here, so lstat and O_NOFOLLOW keep their meaning, but where it is
    a link, its destination is checked too, since listing or opening may
    follow it. On a server with no such mounts at all, this costs nothing."""
    if absolute.startswith("/") and has_risky_mounts():
        parent, _, name = absolute.rstrip("/").rpartition("/")
        resolved, risk = resolve_links(parent or "/")
        if risk:
            raise UnsafePath(absolute, risk)
        if name:
            absolute = resolved.rstrip("/") + "/" + name
        risk = mount_risk(absolute)
        if not risk:
            # Not followed here, but listing, stat or opening it may follow
            # it: a final link must lead somewhere safe too.
            try:
                linked = stat.S_ISLNK(os.lstat(_raw_path(absolute)).st_mode)
            except OSError:
                linked = False
            if linked:
                _, risk = resolve_links(absolute)
        if risk:
            raise UnsafePath(absolute, risk)
    return _raw_path(absolute)


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def iso_from_timestamp(seconds):
    """ISO 8601 UTC, or None for a time no date can show (before year 1
    or after 9999): anyone can set such a time on a file in /tmp, and it
    must never stop a walk."""
    try:
        return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def parse_time(value):
    """ISO 8601 time to datetime. Python 3.9's fromisoformat() rejects "Z"."""
    if not isinstance(value, str):
        raise ValueError("not a string")
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.datetime.fromisoformat(value)


# --- Output stream --------------------------------------------------------------


class Stream:
    """The result stream: gzip-compressed JSON Lines on a binary file."""

    def __init__(self, out):
        self._out = out
        self._gzip = gzip.GzipFile(fileobj=out, mode="wb")
        self.counts = {"records": 0, "sources": 0, "chunks": 0, "errors": 0}
        self._next_source_id = 1

    def emit(self, obj):
        line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
        try:
            raw = line.encode("utf-8")
            plain = obj.get("type") == "chunk" or "\\\\x" not in line
        except UnicodeEncodeError:
            plain = False
        if not plain:
            # Text holding bytes that aren't UTF-8 (a file name read with
            # surrogateescape), or a backslash that could be read as such a
            # byte's escape: every text in the object is written by
            # _printable, which keeps different names different. Such a name
            # can neither stop a module nor pass for another file. Chunks
            # (file content) are valid UTF-8 or base64 and are never changed.
            line = json.dumps(_escaped(obj), ensure_ascii=False, separators=(",", ":")) + "\n"
            raw = line.encode("utf-8")
        self._gzip.write(raw)
        kind = obj["type"]
        if kind == "record":
            self.counts["records"] += 1
        elif kind == "source_start":
            self.counts["sources"] += 1
        elif kind == "chunk":
            self.counts["chunks"] += 1
        elif kind == "error":
            self.counts["errors"] += 1

    def flush(self):
        """Push everything emitted so far to the controller now."""
        self._gzip.flush()
        self._out.flush()

    def record(self, module, name, data):
        self.emit({"type": "record", "module": module, "name": name, "data": data})

    def error(self, module, message):
        self.emit({"type": "error", "module": module, "message": message})

    def new_source_id(self):
        source_id = self._next_source_id
        self._next_source_id += 1
        return source_id

    def close(self):
        self._gzip.close()


# --- Secret masking (DESIGN.md §3.4; the list is published in the policy §7) ----

MASK = b"[MASKED:%s]"


def _rule(kind, context, secret):
    """A masking rule: `context` locates the secret, `secret` is what gets
    replaced. Text already masked by an earlier rule is never matched again."""
    return kind, re.compile(context + rb"(?!\[MASKED:)(" + secret + rb")")


# A whole quoted value, escaped quotes included, so `password="two words"`
# can't leave its second word behind.
_QUOTED = rb'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\''

# Fixed vocabularies that look like key=value secrets but never hold one: sudo's
# NOPASSWD:/PASSWD: tags in a sudo rule (what follows is the command; see
# sudo_rule_end), and PAM's control
# flags and pam_debug arguments, where both the key and the value come from
# PAM's own word list. Masking them would hide exactly what the sudo and PAM
# checks compare — `auth_err=die` changed to `auth_err=ignore` would look the
# same before and after.
_PAM_RETURN = (
    rb"success|open_err|symbol_err|service_err|system_err|buf_err|perm_denied|auth_err"
    rb"|cred_insufficient|authinfo_unavail|user_unknown|maxtries|new_authtok_reqd"
    rb"|acct_expired|session_err|cred_unavail|cred_expired|cred_err|no_module_data"
    rb"|conv_err|authtok_err|authtok_recover_err|authtok_lock_busy|authtok_disable_aging"
    rb"|try_again|ignore|abort|authtok_expired|module_unknown|bad_item|conv_again"
    rb"|incomplete|default"
)
_PAM_ACTION = rb"ignore|bad|die|ok|done|reset|[0-9]+"
_PAM_DEBUG_ARG = rb"auth|cred|acct|prechauthtok|chauthtok|open_session|close_session"
# The vocabulary word must be the whole value: `auth_err=die:S3cret` is masked.
_VALUE_ENDS = rb"(?=[\s\],]|$)"
_NOT_A_SECRET = (
    rb"(?!(?:"
    + _PAM_RETURN
    + rb")=(?:"
    + _PAM_ACTION
    + rb")"
    + _VALUE_ENDS
    + rb"|(?:"
    + _PAM_DEBUG_ARG
    + rb")=(?:"
    + _PAM_RETURN
    + rb")"
    + _VALUE_ENDS
    + rb")"
)

_B64 = rb"[./0-9A-Za-z]"
# A crypt salt can be empty and hold any character but "$" (and, in a shadow
# line, ":"); bounded like every field here.
_SALT = rb"[^$:\s]"
_CRYPT_HASH = (
    rb"\$[156]\$(?:rounds=[0-9]{1,9}\$)?"
    + _SALT
    + rb"{0,16}\$"
    + _B64
    + rb"{16,86}"  # md5, sha-crypt
    + rb"|\$2[abxy]\$[0-9]{2}\$"
    + _B64
    + rb"{53}"  # bcrypt
    + rb"|\$7\$"
    + _B64
    + rb"{11}"
    + _SALT
    + rb"{0,86}\$"
    + _B64
    + rb"{43}"  # scrypt: params, salt
    + rb"|\$g?y\$"
    + _B64
    + rb"{1,32}\$"
    + _SALT
    + rb"{0,86}\$"
    + _B64
    + rb"{16,86}"  # yescrypt
    + rb"|\$sha1\$[0-9]{1,10}\$"
    + _SALT
    + rb"{0,64}\$"
    + _B64
    + rb"{16,86}"
    + rb"|\$md5(?:,rounds=[0-9]{1,9})?\$"
    + _SALT
    + rb"{0,16}\$\$?"
    + _B64
    + rb"{16,86}"
)

# Specific formats first, so the generic key=value rule doesn't relabel a
# value that is already masked.
# A name given at a login prompt that is not an account can be a password
# typed in the wrong box: in failed-login messages it is masked unless it
# names a local account (Masker._apply_rules). First, so it sees the name
# before any other rule changes it.
# Each name is taken up to the fixed text its message puts after it, not as
# a word: a typed password can hold spaces, colons and quotes. Names are
# bounded (sshd logs at most 100 characters of one), so matching stays
# linear on hostile lines.
_NAME = rb"[^\n]{1,256}?"
# login(1): FAILED LOGIN 1 FROM host FOR 'name', User not known ...
# Greedy, so a name holding "', " runs to the last closing quote; its one
# framing pair of quotes is removed before the account check.
_LOGIN_NAME_RULE = _rule(
    "unknown_user",
    # Both util-linux's "FROM host" and shadow's "on 'tty' from 'host'".
    rb"FAILED LOGIN \(?\d+\)? (?:(?:FROM|from|on) \S+ ){0,2}FOR ",
    rb"'[^\n]{0,256}'(?=, )|" + _NAME + rb"(?=, )",
)
UNKNOWN_USER_RULES = [
    # sshd: "Invalid user X from A port P", "... for invalid user X from A
    # port P", "Connection closed by invalid user X A port P"; else up to
    # " [preauth]" or the end of the line.
    _rule(
        "unknown_user",
        rb"(?i:\b(?:invalid|illegal) user )",
        _NAME + rb"(?= (?:from )?[0-9A-Fa-f:.]+ port \d)|" + _NAME + rb"(?= \[preauth\]|\r?$)|\S+",
    ),
    _LOGIN_NAME_RULE,
    # su(1): user name does not exist
    _rule("unknown_user", rb"\buser ", _NAME + rb"(?= does not exist)"),
    # pam_sss: received for user name: 10 (User not known ...)
    _rule("unknown_user", rb"received for user ", _NAME + rb"(?=: \d+ \(User not known)"),
    # PAM modules' companion line: "authentication failure; logname= ...
    # rhost=... user=name", the name last on the line.
    _rule(
        "unknown_user",
        rb"authentication failure;[^\n]{0,512}? user=",
        _NAME + rb"(?=\r?$)|\S+",
    ),
]


class _Span:
    """A match as _apply_rules reads one: the secret is group 1."""

    __slots__ = ("_data", "_start", "_end")

    def __init__(self, data, start, end):
        self._data, self._start, self._end = data, start, end

    def start(self, group=1):
        return self._start

    def end(self, group=1):
        return self._end

    def group(self, group=1):
        return self._data[self._start : self._end]


# Two rules whose patterns re-scan to the end of the line from every place they could start
# (a line of "mysql " or "eyJ-" a megabyte long took hours) are matched in one pass instead,
# each giving exactly the spans its pattern (kept in the tests) gives.
_MYSQL_NAME = re.compile(rb"\b(?:mysql|mariadb|mysqldump|mysqladmin)\b")
# Where " -p" is followed by something its value pattern takes: one character that isn't a
# blank (a quote starts _QUOTED; anything else starts \S+) and isn't an earlier mask.
_MYSQL_FLAG = re.compile(rb"(?=\s-p(?!\[MASKED:)\S)")
_MYSQL_VALUE = re.compile(rb"(?!\[MASKED:)(" + _QUOTED + rb"|\S+)")


class _MysqlPassword:
    r"""rb"\b(?:mysql|mariadb|mysqldump|mysqladmin)\b[^\n]*?\s-p" then the value: a program
    name, then the first " -p<value>" after it on the same line."""

    def finditer(self, data):
        if _MYSQL_NAME.search(data) is None:
            return
        flags = [m.start() for m in _MYSQL_FLAG.finditer(data)]
        position = 0
        while True:
            name = _MYSQL_NAME.search(data, position)
            if name is None:
                return
            after = name.end()
            index = bisect.bisect_left(flags, after)
            if index == len(flags):
                return  # no " -p" after this name, so none after any later one
            flag = flags[index]
            # Only up to the flag: one search to the line's end per name was quadratic.
            newline = data.find(b"\n", after, flag)
            if newline >= 0:
                position = newline + 1  # "[^\n]*?" can't reach it: the next line's names
                continue
            value = _MYSQL_VALUE.match(data, flag + 3)
            yield _Span(data, value.start(1), value.end(1))
            position = value.end(1)


_LOGIN_TOOL = re.compile(rb"\b(?:docker|podman|buildah|skopeo|helm|nerdctl)\b")
_LOGIN_WORD = re.compile(rb"\blogin\b")
_LOGIN_FLAG = re.compile(rb"(?=\s-p\s*(?!\[MASKED:)\S)")
_LOGIN_VALUE = re.compile(rb"\s*(?!\[MASKED:)(" + _QUOTED + rb"|\S+)")
LOGIN_GAP = 256  # the most characters between the tool and "login", and "login" and " -p"


class _ToolLogin:
    r"""rb"\b(?:docker|podman|buildah|skopeo|helm|nerdctl)\b[^\n]{0,256}?\blogin\b"
    rb"[^\n]{0,256}?\s-p\s*" then the value. Its pattern tried every "login" near each tool
    name and every " -p" near each "login" (6 s on a megabyte of "docker login "); here each
    "login" is paired once with its first " -p", and each tool name takes the first "login"
    in reach that has one."""

    def finditer(self, data):
        if _LOGIN_TOOL.search(data) is None:
            return
        flags = [m.start() for m in _LOGIN_FLAG.finditer(data)]

        def no_newline(start, end):  # each window is at most LOGIN_GAP long
            return data.find(b"\n", start, end) < 0

        # Each "login" that has a " -p" in reach (the first after it is the only one that can
        # be: a later one is further away), with that " -p".
        logins, firsts = [], []
        for word in _LOGIN_WORD.finditer(data):
            index = bisect.bisect_left(flags, word.end())
            if index < len(flags):
                flag = flags[index]
                if flag - word.end() <= LOGIN_GAP and no_newline(word.end(), flag):
                    logins.append(word.start())
                    firsts.append(flag)
        position = 0
        while True:
            tool = _LOGIN_TOOL.search(data, position)
            if tool is None:
                return
            after = tool.end()
            index = bisect.bisect_left(logins, after)
            if index == len(logins):
                return  # no usable "login" after this tool, so none after a later one
            login = logins[index]
            if login - after > LOGIN_GAP or not no_newline(after, login):
                position = after
                continue
            value = _LOGIN_VALUE.match(data, firsts[index] + 3)
            yield _Span(data, value.start(1), value.end(1))
            position = value.end(1)


_JWT_START = re.compile(rb"\beyJ")
_JWT_RUN = re.compile(rb"[A-Za-z0-9_-]*")


class _Jwt:
    r"""rb"\b" then rb"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}": each part
    runs to the end of its characters (a "." can't be one), so every start inside one run
    meets the same rest; once that fails, or the run from a start is too short, so does every
    later start in the run, and the search goes on after it."""

    def _token_end(self, data, run_end):
        """Where the token ends, given where its first part's run ends; None if it doesn't
        go on as one (".eyJ" and 8 or more, "." and 8 or more)."""
        if data[run_end : run_end + 4] != b".eyJ":
            return None
        second = _JWT_RUN.match(data, run_end + 4).end()
        if second - (run_end + 4) < 8 or data[second : second + 1] != b".":
            return None
        third = _JWT_RUN.match(data, second + 1).end()
        return third if third - (second + 1) >= 8 else None

    def finditer(self, data):
        position, run_end, token_end = 0, -1, None
        while True:
            start = _JWT_START.search(data, position)
            if start is None:
                return
            begin = start.start()
            if begin >= run_end:  # a new run: its end and what follows it
                run_end = _JWT_RUN.match(data, begin).end()
                token_end = self._token_end(data, run_end)
            if token_end is None or run_end - (begin + 3) < 8:
                position = run_end  # no later start in this run can do better
                continue
            yield _Span(data, begin, token_end)
            position = token_end


MASKING_RULES = UNKNOWN_USER_RULES + [
    _rule("aws_access_key", rb"\b", rb"(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _rule("github_token", rb"\b", rb"gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}"),
    _rule("slack_token", rb"\b", rb"xox[abprs]-[A-Za-z0-9-]{10,}"),
    _rule("stripe_key", rb"\b", rb"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
    _rule("anthropic_key", rb"\b", rb"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("jwt", _Jwt()),
    # (The scheme bounded: an unbounded one is quadratic on long letter runs.)
    _rule("url_password", rb"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s:/@]+:", rb"[^\s@/]+(?=@)"),
    # One run of blanks at a time (two side by side were quadratic on a long one).
    _rule("auth_header", rb"(?i)authorization:\s*(?:(?:bearer|basic|token)\s*)?", rb"[^\s\"']+"),
    _rule("bearer_token", rb"(?i)\bbearer\s+", rb"[A-Za-z0-9._~+/=-]{8,}"),
    ("mysql_password", _MysqlPassword()),
    _rule(
        "password",
        rb"(?i)--?(?:password|passwd|pass|token|secret|api-?key)[= ]",
        _QUOTED + rb"|\S+",
    ),
    # Command-line options that take a password without saying so (seen in
    # process command lines, sudo logs and shell history alike):
    # sshpass -p X, redis-cli -a X, docker/podman login -p X,
    # curl/wget -u user:X, openssl ... pass:X, htpasswd -b file user X,
    # aws configure set aws_secret_access_key X.
    _rule("password", rb"\bsshpass\b[^\n]{0,256}?\s-p\s*", _QUOTED + rb"|\S+"),
    _rule("password", rb"\bredis-cli\b[^\n]{0,256}?\s(?:-a|--pass)\s+", _QUOTED + rb"|\S+"),
    ("password", _ToolLogin()),
    _rule("password", rb"(?:\s-u\s*|\s--user[= ])[^\s:'\"]{1,256}:", _QUOTED + rb"|[^\s'\"]+"),
    _rule("password", rb"\bpass:", _QUOTED + rb"|\S+"),
    _rule(
        "password",
        # The -b option: a run of letters holding a "b" (one scan for it, not one per "b").
        rb"\bhtpasswd\s+(?:-[A-Za-z]+\s+){0,8}?(?:-(?=[A-Za-z]*b)[A-Za-z]+\s+)(?:-[A-Za-z]+\s+){0,8}"
        rb"\S+\s+\S+\s+",
        _QUOTED + rb"|\S+",
    ),
    _rule(
        "password",
        # Key names only: "password <word>" is ordinary log text ("Failed
        # password for root").
        rb"(?i)\b\w*(?:secret_access_key|secret[_-]key|access[_-]token)\s+",
        _QUOTED + rb"|\S+",
    ),
    _rule(
        "password",
        # The key starts a word that isn't inside a PAM "(service:type)" label,
        # and "pwd" counts only in lower case, so sudo's "PWD=" (its working
        # directory) is kept. Sudo tags and PAM's own flags are not secrets.
        # The key is the whole run of name characters (what follows it can't be one), so
        # a look ahead finds the word in it once, rather than a split tried at every place
        # (quadratic on a long run of "pwd").
        rb"(?<![(\w.-])"
        + _NOT_A_SECRET
        + rb"(?=[A-Za-z0-9_.-]*?(?:(?i:password|passwd|secret|token|api[_-]?key|apikey|"
        rb"access[_-]?key|auth(?!orization))|pwd))[A-Za-z0-9_.-]*[\"']?\s*[=:]\s*",
        _QUOTED + rb"|[^\s\"'&,;]+",
    ),
    # Password hashes in the standard crypt formats, wherever they turn up (a
    # copied shadow line, a pasted hash, usermod -p$6$...). Last, so that a
    # `password=` value is still masked whole; each format's fields are
    # bounded, so matching stays linear on hostile input.
    _rule("password_hash", rb"", _CRYPT_HASH),
]

_PEM_BEGIN = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_PEM_END = re.compile(rb"-----END [A-Z0-9 ]*PRIVATE KEY-----")
# Inside a key block, only lines that look like key material stay in it: a
# base64 token alone on the line; a PEM header; a blank line; or, when the
# key began after a log prefix (a key logged line by line), a line whose
# message is one base64 token straight after that same program tag. Any
# other line ends the block and is masked normally, so a fake "BEGIN" line
# can hide nothing but base64 — never the log lines after it.
_BASE64 = rb"[A-Za-z0-9+/]+={0,2}"  # "=" only as padding at the end
_KEY_LINE = re.compile(rb"^(\s*)" + _BASE64 + rb"(\s*)$")
_KEY_HEADER = re.compile(rb"(?:^|\s)(?:Proc-Type|DEK-Info):\s")
# Longer than any real PEM private key (a 16384-bit RSA key is under 200).
MAX_KEY_LINES = 256


# A sudoers rule — "user[,user] host[,host] = …" — is the only place sudo's
# NOPASSWD:/PASSWD: tags are kept. Log lines begin with a timestamp and can't
# match; inside a rule, a tag counts only right after ")", "=", "," or another
# tag. Anywhere else "PASSWD: x" is masked like any password label.
_SUDO_USER = rb"!?[%+]?(?:#[0-9]+|:?[\w.@$\\-]+)"  # name, #uid, %#gid, %:group
# A sudo rule starts: users ("root", "%wheel, alice"), a blank, then hosts and the like up to
# its first "=" (rb"^\s*U(?:\s*,\s*U)*\s+[\w.@!*,/\s-]+?=" with U a user). That pattern
# backtracks quadratically (a word and 1 MiB of blanks took hours), so sudo_rule_end finds
# the same "=" in one pass (#265's review).
_SUDO_FIRST_USER = re.compile(rb"\s*" + _SUDO_USER)
_SUDO_NEXT_USER = re.compile(rb"\s*,\s*" + _SUDO_USER)
_SUDO_HOST_CHARS = re.compile(rb"[\w.@!*,/\s-]*")
_SUDO_BLANK = frozenset(b" \t\n\r\f\v")


def sudo_rule_end(data):
    """Where a sudo rule's first "=" ends (just after it), or None if the line isn't one.

    Each user name in the list is the longest it can be (a name's characters can't start
    the separator), so the list's possible ends are just the ends of its names. The rule
    holds when, after one of them, comes a blank and then only host characters up to the
    line's first "=", at least one of them, which is one look at where that run begins."""
    equals = data.find(b"=")
    if equals < 0:
        return None
    # Where the run of host characters that ends at the "=" begins.
    run_start = equals - _SUDO_HOST_CHARS.match(data[:equals][::-1]).end()
    match = _SUDO_FIRST_USER.match(data, 0, equals)
    while match:
        end = match.end()
        if end >= run_start and end + 1 < equals and data[end] in _SUDO_BLANK:
            return equals + 1
        match = _SUDO_NEXT_USER.match(data, end, equals)
    return None


# A command spec starts right after the rule's "=" and after each unescaped
# ",": an optional "(runas)", then tags ("NOPASSWD:", "SETENV:" …) right
# before the command. Only tags there are held; text in a command (where a
# "," or "=" would be escaped or an argument) or in a comment never is.
_SUDO_BLANKS = re.compile(rb"\s*")
_SUDO_TAGS = re.compile(rb"(?:[A-Z_]+:\s*)+")


class _SudoSpecs:
    r"""rb"\s*(?:\([^)\n]*\)\s*)?((?:[A-Z_]+:\s*)+)" at each of a rule's command specs, in
    order: where the first ")" and line end are, and the tags after one ")", are found once
    for all the specs, not once each (",(" a megabyte long took hours)."""

    def __init__(self, rule):
        self.rule = rule
        self._close = self._newline = (-2, None)  # (searched from, found)
        self._tags = (None, None)
        self._after = (None, None)  # (a ")", where the blanks after it end)

    def _next(self, which, byte, start):
        searched, found = getattr(self, which)
        if found is None or (found != -1 and found < start) or searched > start:
            found = self.rule.find(byte, start)
            setattr(self, which, (start, found))
        return found

    def _tags_at(self, position):
        if self._tags[0] != position:
            self._tags = (position, _SUDO_TAGS.match(self.rule, position))
        return self._tags[1]

    def tags(self, start):
        """The (start, end) of the tags of the spec at `start`, or None."""
        rule = self.rule
        position = _SUDO_BLANKS.match(rule, start).end()
        if rule[position : position + 1] == b"(":
            close = self._next("_close", b")", position + 1)
            newline = self._next("_newline", b"\n", position + 1)
            if close >= 0 and (newline < 0 or close < newline):
                if self._after[0] != close:
                    self._after = (close, _SUDO_BLANKS.match(rule, close + 1).end())
                tags = self._tags_at(self._after[1])
                return tags.span() if tags else None
            return None  # no "(runas)": tags can't start at "("
        tags = _SUDO_TAGS.match(rule, position)
        return tags.span() if tags else None


_SUDO_SPEC_SEPARATOR = re.compile(rb"(?<!\\),")
_SUDO_TAG = re.compile(rb"(?:NO)?PASSWD:")
# A comment: "#" not starting a numeric uid ("#1000") or an include.
_SUDO_COMMENT = re.compile(rb"#(?![0-9]|include)")
_TAG_HOLD = b"\x00sudo-tag-%d\x00"
_TAG_HELD = re.compile(b"\x00sudo-tag-[0-9]+\x00")


class Masker:
    """Masks secrets line by line. Holds state across lines for key blocks."""

    def __init__(self):
        self.counts = {}
        self._in_key_block = False
        self._key_lines = 0
        self._key_tail = None  # continuation pattern for a key logged after a prefix

    def _count(self, kind, n=1):
        self.counts[kind] = self.counts.get(kind, 0) + n

    def _key_material(self, data):
        """Inside a key block: the masked line if `data` looks like key
        material, or None if it doesn't (or the block has run too long)."""
        if self._key_lines >= MAX_KEY_LINES:
            return None
        if not data.strip() or _KEY_HEADER.search(data) or _KEY_LINE.match(data):
            self._key_lines += 1
            return b""  # part of the key, already replaced by its marker
        match = self._key_tail.match(data) if self._key_tail else None
        if match is None:
            return None
        # A key logged line by line: keep the log prefix, which is evidence,
        # masked by the ordinary rules like any other text.
        self._key_lines += 1
        return self._apply_rules(match.group(1)) + MASK % b"private_key" + match.group(2)

    def _start_key_block(self, prefix):
        """Enter a key block. With a log prefix before the BEGIN marker, its
        last word (the program tag, such as "app[1]:") is what continuation
        lines must carry."""
        self._in_key_block, self._key_lines, self._key_tail = True, 0, None
        words = prefix.split()
        if words:
            self._key_tail = re.compile(
                rb"^((?:.*\s)?" + re.escape(words[-1]) + rb"\s+)" + _BASE64 + rb"(\s*)$"
            )

    def oversized(self, length):
        """Stand-in for a line too long to mask safely."""
        self._count("oversized_line")
        return b"[MASKED:oversized_line %d bytes]\n" % length

    def line(self, data):
        """Mask one whole line (bytes, with its newline). Returns the masked bytes."""
        if self._in_key_block:
            end = _PEM_END.search(data)
            if end:
                self._in_key_block = False
                before = data[: end.start()]
                if before.strip():
                    before = self._key_material(before + b"\n")
                    before = before[:-1] if before is not None else data[: end.start()]
                data = before + data[end.end() :]  # the rest goes through the rules
                if not data.strip():
                    return b""
            else:
                masked = self._key_material(data)
                if masked is not None:
                    return masked
                # Not key material: the block was never a real key. Mask this
                # line normally, and count the unterminated block as evidence.
                self._in_key_block = False
                self._count("private_key_unterminated")
        begin = _PEM_BEGIN.search(data)
        if begin:
            self._count("private_key")
            end = _PEM_END.search(data, begin.end())
            if end:
                rest = data[end.end() :]
            else:
                self._start_key_block(data[: begin.start()])
                rest = b"\n" if data.endswith(b"\n") else b""
            # The text before the key still goes through every rule below.
            data = data[: begin.start()] + MASK % b"private_key" + rest
        rule_end = sudo_rule_end(data)
        if rule_end is None:
            return self._apply_rules(data)
        # A sudo rule: hold the tags of its command specs aside (never in the
        # comment) so the rules can't take them for password labels, then put
        # them back.
        comment = _SUDO_COMMENT.search(data)
        rule, rest = (data[: comment.start()], data[comment.start() :]) if comment else (data, b"")
        tags = []

        def hold_tag(match):
            tags.append(match.group(0))
            return _TAG_HOLD % (len(tags) - 1)

        starts = [rule_end]
        starts += [m.end() for m in _SUDO_SPEC_SEPARATOR.finditer(rule, rule_end)]
        pieces, last = [], 0
        specs = _SudoSpecs(rule)
        for start in starts:
            span = specs.tags(start)
            # A spec's tags overlapping the last ones (a "(" after a comma inside "(...)",
            # never in a sudoers rule) are skipped: taking them again copied text over and
            # over, a megabyte line into gigabytes.
            if span and span[0] >= last:
                pieces.append(rule[last : span[0]])
                pieces.append(_SUDO_TAG.sub(hold_tag, rule[span[0] : span[1]]))
                last = span[1]
        pieces.append(rule[last:])
        data = self._apply_rules(b"".join(pieces) + rest)
        # Each held tag back where it was, in one pass (one search from the start per tag
        # was quadratic in a line of many tags).
        # Looked up by the marker's exact bytes, each used once: no number is parsed (a
        # 4,301-digit one raised, ending the module; #266's reviews), and "01" isn't 1.
        held = {_TAG_HOLD % index: tag for index, tag in enumerate(tags)}

        def put_back(match):
            return held.pop(match.group(0), match.group(0))

        return _TAG_HELD.sub(put_back, data)

    def _apply_rules(self, data):
        for kind, pattern in MASKING_RULES:
            marker = MASK % kind.encode("ascii")
            pieces, last, hits = [], 0, 0
            for match in pattern.finditer(data):
                if kind == "unknown_user" and _submitted_name(pattern, match.group(1)) in (
                    local_account_names()
                ):
                    continue  # a real account's name is evidence, not a secret
                pieces.append(data[last : match.start(1)])
                pieces.append(marker)
                last = match.end(1)
                hits += 1
            if hits:
                pieces.append(data[last:])
                data = b"".join(pieces)
                self._count(kind, hits)
        return data


_LOCAL_ACCOUNT_NAMES = None


def _submitted_name(pattern, name):
    """The name as submitted: verbatim, except login(1)'s one framing pair
    of quotes (FOR 'name'), so "root'" or "'root'" given to sshd is never
    taken for root."""
    if pattern is _LOGIN_NAME_RULE[1] and len(name) >= 2 and name[:1] == name[-1:] == b"'":
        return name[1:-1]
    return name


def local_account_names():
    """The /etc/passwd account names, as bytes, read once per run."""
    global _LOCAL_ACCOUNT_NAMES
    if _LOCAL_ACCOUNT_NAMES is None:
        accounts, _ = read_accounts()
        _LOCAL_ACCOUNT_NAMES = frozenset(
            a["name"].encode("utf-8", errors="surrogateescape") for a in accounts or ()
        )
    return _LOCAL_ACCOUNT_NAMES


def mask_text(data):
    """Mask a whole block of bytes. Returns (masked bytes, counts by kind)."""
    masker = Masker()
    out = b"".join(masker.line(line) for line in data.splitlines(keepends=True))
    return out, masker.counts


# --- Limits ----------------------------------------------------------------------


class ModuleTimeout(Exception):
    pass


class Run:
    """What a module needs: the stream, the settings, and its time budget."""

    def __init__(self, stream, settings, deadline, overall=None, link_targets=None):
        self.stream = stream
        self.settings = settings
        self.since = parse_time(settings["since"])
        self.source_bytes = int(settings["limits"]["source_bytes"])
        # Text of home start-up files and user units (policy §7), opt-in.
        self.home_text = settings.get("home_text") or "off"
        self.environment_targets = set()  # see homes_for
        # What the system's unit, start-up, cron and hook links lead to in /usr: one set for the
        # whole collection, as system_files looks up whose they are.
        self.link_targets = set() if link_targets is None else link_targets
        self.deadline = deadline
        self.overall = deadline if overall is None else overall  # the whole collection's end
        self._protected = None

    def refusal(
        self, opened, info, key_file=False, spool=False, walked=False, home=None, site_root=None
    ):
        """Why the contents of a file just opened (its path after links, its
        fstat) must not be read, or None. These rules don't depend on knowing
        every history file on the server:

        - a protected file (PROTECTED_FILES) is refused however it was reached;
        - nothing hard-linked is read, except root-owned distribution content
          under /usr that a program's own configuration names (none at all when
          the search for pacman's keyrings was cut short: KEYRING_SEARCH) (packages ship
          hard links, e.g. RHEL's crypto policies): elsewhere a hard link
          could be any file. A file merely found in a walked directory
          (`walked`) gets no exception at all — ownership alone can't vouch
          for it, since root's shell can write a history file into a user's
          home (`su` without `-` keeps HOME), and none for a home's files;
        - configuration and logs are read only from system locations, so a
          link can't carry a history file or anything else out;
        - nothing named like a shell history file is read, and the history
          files of /etc/passwd accounts are refused by inode, under any name;
        - nothing inside an account's home is read as configuration, even
          where that home lies in a system location. Only the opt-in text of
          a home's start-up files and user units is read there (`home`:
          that home's prefixes and those of homes not covered), and only
          inside that home, never inside another one the opt-in leaves out."""
        if self._protected is None:
            self._protected = protected_inodes()
        inodes, homes = self._protected
        if (info.st_dev, info.st_ino) in inodes:
            return "is (or links to) a protected file; its contents are never read"
        if opened.rsplit("/", 1)[-1] in _HISTORY_NAMES:
            return "is a shell history file; its contents are never read"
        parts = opened.split("/")
        if _GNUPG_PRIVATE_PARTS.intersection(parts[:-1]) or parts[-1] in _GNUPG_PRIVATE_NAMES:
            return "is GnuPG's private key material; its contents are never read"
        if (
            len(parts) > 1
            and parts[-2] in _GNUPG_HOMES
            and not (key_file and parts[-1] in _GNUPG_PUBLIC)
            and not (key_file and opened.startswith(_GNUPG_PROGRAMS))
        ):
            return "is in a GnuPG home; only its public ring and trust database are hashed"
        if info.st_nlink > 1 and (
            walked
            or home is not None
            or not KEYRING_SEARCH["complete"]
            or not (opened.startswith("/usr/") and info.st_uid == PACKAGE_OWNER_UID)
        ):
            return "is hard-linked, so it could be a protected file; its contents are never read"
        if key_file:
            return None
        if home is not None:
            paths, others = home
            own = max((len(p) for p in paths if opened.startswith(p)), default=0)
            if not own:
                return "is outside the home directory whose text is collected"
            # The most specific home wins: another home inside this one
            # (/srv/erin in /srv) stays closed unless covered itself.
            # An uncovered home at the very same path (aliased by a covered
            # one: /srv/svc -> /home/amy) is closed too.
            if any(len(p) >= own and opened.startswith(p) for p in others):
                return "is inside another account's home, whose text is not collected"
            return None
        if spool:
            # Only the cron module's own spool reads, which classify each
            # file (crontab, at job, job output) by where it lies; no link
            # from a configuration file can reach a spool.
            if not opened.startswith(SPOOL_LOCATIONS):
                return "is outside cron's and at's spools"
        elif site_root is not None:
            # A site's own PHP settings (plan 4.4c): only these names, only
            # inside the web root being walked; only their PHP lines are sent.
            if opened.rsplit("/", 1)[-1] not in SITE_PHP_FILES:
                return "is not a site's .user.ini or .htaccess"
            if not opened.startswith(site_root.rstrip("/") + "/"):
                return "is outside the web root being walked"
        elif not opened.startswith(SYSTEM_LOCATIONS):
            return "is outside the system locations configuration and logs are read from"
        if opened.startswith(homes):
            return "is inside an account's home directory; its contents are never read"
        return None

    def out_of_time(self):
        return time.monotonic() >= self.deadline

    def check_time(self):
        if self.out_of_time():
            raise ModuleTimeout()


# --- Reading files safely ------------------------------------------------------------

_OPENERS = {".gz": ("gzip", lambda raw: gzip.GzipFile(fileobj=raw))}
if lzma is not None:
    _OPENERS[".xz"] = ("xz", lzma.LZMAFile)
if bz2 is not None:
    _OPENERS[".bz2"] = ("bzip2", bz2.BZ2File)
# Compressed formats this collector recognises. One it can't open is never
# sent raw: compressed bytes would slip past masking.
_COMPRESSED = {
    ".gz": "gzip",
    ".xz": "xz",
    ".bz2": "bzip2",
    ".zst": "zstd",
    ".lz4": "lz4",
    ".Z": "compress",
}
_DECOMPRESS_ERRORS = (OSError, EOFError, zlib.error) + ((lzma.LZMAError,) if lzma else ())


def open_regular_file(absolute):
    """Open a regular file for reading without following a final symlink,
    without blocking on FIFOs or devices, and without updating its access
    time where the kernel allows that. Returns (file object, fstat result).
    Raises OSError, or ValueError for anything that is not a regular file."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    noatime = getattr(os, "O_NOATIME", 0)
    try:
        fd = os.open(path(absolute), flags | noatime)
    except PermissionError:
        # O_NOATIME needs file ownership or CAP_FOWNER; retry without it.
        fd = os.open(path(absolute), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not a regular file")
        # Back to blocking reads now we know it is a regular file.
        os.set_blocking(fd, True)
        return os.fdopen(fd, "rb"), info
    except BaseException:
        os.close(fd)
        raise


def file_meta(info, compression):
    return {
        "size": info.st_size,
        "mtime": iso_from_timestamp(info.st_mtime),
        "ctime": iso_from_timestamp(info.st_ctime),
        "mode": format(stat.S_IMODE(info.st_mode), "04o"),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "inode": info.st_ino,
        "compressed": compression,
    }


def describe_unreadable(absolute):
    """Facts about a path that could not be read as a regular file."""
    details = {"path": absolute}
    try:
        info = os.lstat(path(absolute))
    except OSError as exc:
        details["error"] = str(exc)
        return details
    details["file_type"] = stat.filemode(info.st_mode)[0]
    details["mode"] = format(stat.S_IMODE(info.st_mode), "04o")
    details["uid"], details["gid"] = info.st_uid, info.st_gid
    if stat.S_ISLNK(info.st_mode):
        try:
            details["link_target"] = os.readlink(path(absolute))
        except OSError as exc:
            details["error"] = str(exc)
    return details


class SourceWriter:
    """Sends one source's content: whole lines, already masked, in chunks of
    up to CHUNK_BYTES original bytes, stopping at the per-source byte cap."""

    def __init__(self, run, module, kind, name, meta):
        self.stream = run.stream
        self.cap = run.source_bytes
        self.masker = Masker()
        self.source_id = self.stream.new_source_id()
        self.chunks, self.total = 0, 0
        self._pending, self._pending_original = [], 0
        self.stream.emit(
            {
                "type": "source_start",
                "source_id": self.source_id,
                "module": module,
                "kind": kind,
                "name": name,
                "meta": meta,
            }
        )

    def add(self, masked, length):
        """Queue one masked line of `length` original bytes. Returns False,
        sending nothing, when the line would take the source over its cap."""
        if self.total + length > self.cap:
            return False
        self.total += length
        if self._pending_original + length > CHUNK_BYTES:
            self._flush()
        self._pending.append(masked)
        self._pending_original += length
        return True

    def _flush(self):
        if not self._pending:
            return
        data = b"".join(self._pending)
        try:
            encoding, payload = "utf-8", data.decode("utf-8")
        except UnicodeDecodeError:
            encoding, payload = "base64", base64.b64encode(data).decode("ascii")
        self.stream.emit(
            {
                "type": "chunk",
                "source_id": self.source_id,
                "seq": self.chunks,
                "encoding": encoding,
                "data": payload,
            }
        )
        self.chunks += 1
        self._pending, self._pending_original = [], 0

    def finish(self, truncated_reason=None, error=None, extra=None):
        self._flush()
        end = {
            "type": "source_end",
            "source_id": self.source_id,
            "chunks": self.chunks,
            "bytes": self.total,
            "truncated": truncated_reason is not None,
            "masked": self.masker.counts,
        }
        if truncated_reason:
            end["truncated_reason"] = truncated_reason
        if error:
            end["error"] = error
        if extra:
            end.update(extra)
        self.stream.emit(end)


def pump_lines(run, writer, reader, transform=None):
    """Copy whole lines from `reader` to `writer`, masking each one (through
    `transform(line, masker)` when given). Returns why it stopped early —
    "time" or "size" — or None at the end of the input."""
    masker = writer.masker
    # A transform reading one long line (nft's JSON) may say how long it can be.
    limit = getattr(transform, "max_line", MAX_LINE)
    while True:
        if run.out_of_time():
            return "time"
        line = reader.readline(limit + 1)
        if not line:
            return None
        if not line.endswith(b"\n") and len(line) <= limit and run.out_of_time():
            # Cut off by the deadline (a command killed mid-line): masking
            # might not recognise a secret's unfinished end, so withhold it.
            return "time"
        length = len(line)
        if length > limit:
            # Too long to mask safely: skip to its end, send a marker.
            while not line.endswith(b"\n") and not run.out_of_time():
                if writer.total + length > writer.cap:
                    return "size"  # nothing of it is sent either way
                line = reader.readline(MAX_LINE)
                if not line:
                    break
                length += len(line)
            masked = masker.oversized(length)
        elif transform is not None:
            masked = transform(line, masker)
            if isinstance(masked, list):  # several lines, each counting as sent
                for piece in masked:
                    if not writer.add(piece, len(piece)):
                        return "size"
                continue
        else:
            masked = masker.line(line)
        if not writer.add(masked, length):
            return "size"  # whole lines only: the one that doesn't fit is left out


def send_file(
    run,
    module,
    absolute,
    text_only=False,
    rewrite=None,
    spool=False,
    walked=False,
    home=None,
    transform=None,
    site_root=None,
    expect=None,
):
    """Send one file as a source: decompressed, masked, chunked, capped.
    Returns True if sent, False if it could not be read (recorded instead).
    Raises ModuleTimeout after closing the source cleanly if time runs out.

    With `text_only`, a file with a NUL byte in its first block is not sent
    (a `content_skipped` record says so). With `rewrite`, the file is read
    whole, up to SMALL_TEXT_BYTES, and `rewrite(data)` is sent instead —
    still masked; a longer file is not sent. With `spool`, the file must lie
    in cron's or at's spool instead of a system location; with `walked`, it
    was found by walking a directory, not named by configuration, so no hard
    link is read; with `home` (see homes_for), it is a home file whose text
    the opt-in allows, and must lie in that home and in no home the opt-in
    doesn't cover (Run.refusal). With `transform`, each line goes through
    `transform(line, masker)` instead of the plain masking (see pump_lines).
    With `site_root`, see Run.refusal; with `expect` (device, inode), the
    file opened must be that one (a walked file, not whatever its path
    leads to now)."""
    suffix = os.path.splitext(absolute)[1]
    if suffix in _COMPRESSED and suffix not in _OPENERS:
        details = describe_unreadable(absolute)
        details["reason"] = (
            f"{_COMPRESSED[suffix]}-compressed and this server's Python cannot decompress it;"
            " not sent, because compressed bytes would bypass secret masking"
        )
        run.stream.record(module, "unreadable_file", details)
        return False
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        details = describe_unreadable(absolute)
        details["reason"] = str(exc)
        run.stream.record(module, "unreadable_file", details)
        return False
    refusal = run.refusal(
        absolute, info, spool=spool, walked=walked, home=home, site_root=site_root
    )
    if not refusal and expect is not None and (info.st_dev, info.st_ino) != tuple(expect):
        refusal = "is not the file the walk listed (replaced since); its contents aren't read"
    if refusal:
        # The file actually opened — through any link or hard link — is one
        # collected as status or metadata only: never send its text.
        raw.close()
        details = describe_unreadable(absolute)
        details["reason"] = refusal
        run.stream.record(module, "unreadable_file", details)
        return False

    compression, opener = None, None
    for suffix, (name, cls) in _OPENERS.items():
        if absolute.endswith(suffix):
            compression, opener = name, cls
    skipped = None
    if (text_only or rewrite) and opener is None:
        try:
            data = raw.read(SMALL_TEXT_BYTES + 1 if rewrite else 8192)
            raw.seek(0)
        except OSError as exc:
            data, skipped = b"", str(exc)
        if b"\0" in data[:8192]:
            skipped = "binary"
        elif rewrite and len(data) > SMALL_TEXT_BYTES:
            skipped = f"larger than {SMALL_TEXT_BYTES} bytes"
        elif rewrite:
            raw.close()
            raw, opener = io.BytesIO(rewrite(data)), None
    elif text_only or rewrite:
        skipped = "compressed"
    if skipped:
        raw.close()
        run.stream.record(module, "content_skipped", {"path": absolute, "reason": skipped})
        return False
    writer = SourceWriter(run, module, "file", absolute, file_meta(info, compression))
    truncated_reason, error = None, None
    try:
        with raw:
            reader = opener(raw) if opener else raw
            with reader:
                truncated_reason = pump_lines(run, writer, reader, transform)
    except _DECOMPRESS_ERRORS as exc:
        error = f"{type(exc).__name__}: {exc}"
    writer.finish(truncated_reason, error)
    if truncated_reason == "time":
        raise ModuleTimeout()
    return True


def read_small(absolute, limit=65536):
    """Read a small text file (configuration, /proc) or return None."""
    try:
        raw, _ = open_regular_file(absolute)
    except (OSError, ValueError):
        return None
    try:
        with raw:
            return raw.read(limit).decode("utf-8", errors="replace")
    except OSError:  # opened but unreadable (I/O error): treat as missing
        return None


def list_directory(absolute, limit, run=None):
    """Up to `limit` names in a directory, read incrementally (a huge one is
    never read whole) and sorted. Returns (names, truncated). Raises OSError."""
    names, truncated = [], False
    with os.scandir(path(absolute)) as listing:
        for item in listing:
            if len(names) >= limit or (run is not None and run.out_of_time()):
                truncated = True
                break
            names.append(item.name)
    return sorted(names), truncated


def read_whole_lines(absolute, limit, errors="replace"):
    """Up to `limit` bytes of a text file, cut back to its last whole line if
    longer. Returns (text, truncated), or (None, False) if unreadable. File
    lists read with errors="surrogateescape" keep a name that isn't UTF-8
    exactly as the walk sees it."""
    try:
        raw, _ = open_regular_file(absolute)
    except (OSError, ValueError):
        return None, False
    try:
        with raw:
            data = raw.read(limit + 1)
    except OSError:
        return None, False
    truncated = len(data) > limit
    if truncated:
        data = data[: data.rfind(b"\n", 0, limit) + 1]
    return data.decode("utf-8", errors=errors), truncated


def hash_file(run, absolute, expect=None):
    """SHA-256 of a regular file, read safely. With `expect` (an lstat
    result), the file opened must be that same file. Returns (hex digest,
    None) or (None, reason)."""
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        return None, str(exc)
    digest = hashlib.sha256()
    with raw:
        if expect is not None and (info.st_dev, info.st_ino) != (expect.st_dev, expect.st_ino):
            return None, "replaced while being read"
        try:
            while True:
                if run.out_of_time():
                    return None, "time limit"
                block = raw.read(CHUNK_BYTES)
                if not block:
                    break
                digest.update(block)
        except OSError as exc:
            return None, str(exc)
    return digest.hexdigest(), None


# --- Walking directories -----------------------------------------------------------


def _open_directory(absolute):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        return os.open(path(absolute), flags | getattr(os, "O_NOATIME", 0))
    except PermissionError:
        return os.open(path(absolute), flags)


def _join(directory, name):
    return directory.rstrip("/") + "/" + name


class Walk:
    """A bounded walk of one directory tree. It never follows a symbolic
    link, never descends into another file system, and stops at its depth,
    entry and time limits; `summary()` then says what was cut short, so a gap
    is never mistaken for "nothing there".

    Iterating yields one dict per entry, the top directory first. Regular
    files up to `hash_bytes` are hashed: all of them with hash_files="all",
    only those with an execute bit with "executable", none with None. The top
    is depth 0; a directory at `max_depth` is listed but not descended. When
    time runs out the walk just stops; the caller records the summary and
    then calls run.check_time()."""

    def __init__(
        self,
        run,
        top,
        max_depth=8,
        max_entries=20000,
        hash_bytes=1 << 20,
        hash_files="executable",
        prune=None,
        first=(),
        enter=(),
    ):
        self.run = run
        self.top = top
        # Folder name patterns walked before anything else, with everything
        # under them (plan A.2, decision 7): a pack's version folders, so a
        # walk cut short by its entry limit still has the ones it found.
        self.first = tuple(first)
        self._first_pending = []
        # With `first`, the rest is walked level by level (plan A.2, decision 8),
        # so every install near the top of a web root is found before the walk
        # goes deep into any one folder; `levels_whole` says how far down every
        # folder was listed.
        self._pending = None
        self._open_depth = None  # the level-by-level folder being listed, if any
        self._hole = None  # the shallowest folder (by depth) left unlisted
        self._in_first = False
        self._first_found = 0
        self._first_undescended = 0
        self.max_depth = max_depth
        self.max_entries = max_entries
        self.hash_bytes = hash_bytes
        self.hash_files = hash_files
        self.prune = prune  # prune(path) -> a reason not to descend, or None
        self.enter = enter  # folders to go into though another local disk is mounted there
        self.entered = 0
        self.entries = 0
        self.errors = 0
        self.unexamined = 0  # entries not examined (a mount the walk won't enter)
        self.unseen = 0  # those, and what couldn't be looked at: not what was gone by then
        self.unseen_mounts = 0  # of them, network drives and automounted folders (mount_risk)
        self.left_mounts = []  # where those are, and other file systems: the first MAX_LEFT_MOUNTS
        self.left_system_mounts = []  # of those, the ones in the system's places (_touches)
        self.not_descended = {"depth": 0, "other_filesystem": 0, "pruned": 0}
        self.truncated_reason = None

    def summary(self):
        summary = {
            "top": self.top,
            "entries": self.entries,
            "errors": self.errors,
            "unseen": self.unseen,
            "unseen_mounts": self.unseen_mounts,
            "left_mounts": self.left_mounts,
            "left_system_mounts": self.left_system_mounts,
            "not_descended": dict(self.not_descended),
            "truncated": self.truncated_reason is not None,
            "truncated_reason": self.truncated_reason,
        }
        if self.first:
            summary["first"] = self._first_summary()
        if self.enter:
            summary["entered"] = self.entered
        return summary

    def _left_mount(self, absolute):
        if len(self.left_mounts) >= MAX_LEFT_MOUNTS:
            return
        self.left_mounts.append(masked(absolute)[0])
        # By the name the kernel's table has for it: /opt can be a link to another disk's folder,
        # and mounts there aren't sent.
        folder, _, name = absolute.rpartition("/")
        folder, risk = resolve_links(folder or "/")
        real = None if risk else _join(folder, name)
        if real and _touches(real):
            self.left_system_mounts.append(masked(real)[0])

    def _first_summary(self):
        """Whether every folder the `first` patterns matched was walked
        whole: none left waiting, none being listed when the walk stopped,
        none left undescended."""
        stopped_inside = self.truncated_reason is not None and self._in_first
        return {
            "patterns": list(self.first),
            "found": self._first_found,
            "whole": not self._first_pending and not stopped_inside
            and not self._first_undescended,
            "levels_whole": self._levels_whole(),
        }  # fmt: skip

    def _levels_whole(self):
        """The depth down to which every folder was listed (the top is 0):
        what is in a folder at that depth or above is all known."""
        found = []
        if self.truncated_reason is not None:
            if self._open_depth is not None:
                found.append(self._open_depth - 1)
            elif self._pending:
                found.append(self._pending[0][1] - 1)
        if self._hole is not None:
            found.append(self._hole - 1)
        return max(-1, min(found)) if found else self.max_depth

    def _unlisted(self, depth):
        if self.first and not self._in_first:
            self._hole = depth if self._hole is None else min(self._hole, depth)

    def _entry(self, absolute, info, link_target=None):
        entry = {
            "path": absolute,
            "type": stat.filemode(info.st_mode)[0],
            "mode": format(stat.S_IMODE(info.st_mode), "04o"),
            "uid": info.st_uid,
            "gid": info.st_gid,
            "size": info.st_size,
            "nlink": info.st_nlink,
            "inode": info.st_ino,
            "mtime": iso_from_timestamp(info.st_mtime),
            "ctime": iso_from_timestamp(info.st_ctime),
        }
        if entry["mtime"] is None or entry["ctime"] is None:
            # Kept as raw seconds: a time out of any date's range is a finding.
            entry["time_out_of_range"] = {"mtime": info.st_mtime, "ctime": info.st_ctime}
        if link_target is not None:
            entry["link_target"] = link_target
        if stat.S_ISCHR(info.st_mode) or stat.S_ISBLK(info.st_mode):
            # Which device it opens: a copy of /dev/urandom in a mail
            # server's chroot is harmless, one of /dev/mem is not.
            entry["device"] = [os.major(info.st_rdev), os.minor(info.st_rdev)]
        if stat.S_ISREG(info.st_mode) and self._wants_hash(info):
            # A hash is no text, but a short file's hash can still be
            # guessed: protected files are never hashed either.
            refusal = self.run.refusal(absolute, info, key_file=True)
            if refusal:
                entry["hash_skipped"] = refusal
            elif info.st_size > self.hash_bytes:
                entry["hash_skipped"] = f"larger than {self.hash_bytes} bytes"
            else:
                digest, problem = hash_file(self.run, absolute, expect=info)
                if digest:
                    entry["sha256"] = digest
                else:
                    entry["hash_skipped"] = problem
        return entry

    def _wants_hash(self, info):
        if self.hash_files == "all":
            return True
        return self.hash_files == "executable" and bool(info.st_mode & 0o111)

    def _stop(self):
        """True, with the reason recorded, once a limit is reached."""
        if self.run.out_of_time():
            self.truncated_reason = "time"
        elif self.entries >= self.max_entries:
            self.truncated_reason = "entries"
        return self.truncated_reason is not None

    def _counted(self, entry, gone=False):
        self.entries += 1
        if ("error" in entry and not gone) or "not_examined" in entry:
            self.unseen += 1
        if "error" in entry:
            self.errors += 1
        if "not_examined" in entry:
            self.unexamined += 1
        if self._in_first and ("error" in entry or "not_examined" in entry):
            self._first_undescended += 1  # part of a version folder not seen
        return entry

    def _first_name(self, name):
        return any(fnmatch.fnmatchcase(name, p) for p in self.first)

    def __iter__(self):
        try:
            top_info = os.lstat(path(self.top))
        except OSError as exc:
            gone = isinstance(exc, FileNotFoundError)
            yield self._counted({"path": self.top, "error": str(exc)}, gone)
            return
        link_target = None
        if stat.S_ISLNK(top_info.st_mode):
            try:
                link_target = os.readlink(path(self.top))
            except OSError as exc:
                yield self._counted({"path": self.top, "error": str(exc)})
                return
        top_entry = self._entry(self.top, top_info, link_target)
        if stat.S_ISDIR(top_info.st_mode) and self.max_depth <= 0:
            top_entry["not_descended"] = "depth"
            self.not_descended["depth"] += 1
        yield self._counted(top_entry)
        if "not_descended" in top_entry or not stat.S_ISDIR(top_info.st_mode):
            return
        # Each directory is opened by path, so it must still be the directory
        # that was listed (same device and inode): if a parent was swapped for
        # a symbolic link meanwhile, the path leads somewhere else, and the
        # walk records that instead of following it.
        pending = [(self.top, 0, (top_info.st_dev, top_info.st_ino))]
        if self.first:
            pending = collections.deque(pending)  # level by level (decision 8)
        self._pending = pending
        first = self._first_pending
        while first or pending:
            if self._stop():
                return
            self._in_first = bool(first)
            if first:
                directory, depth, identity = first.pop()
            elif self.first:
                directory, depth, identity = pending.popleft()
                self._open_depth = depth
            else:
                directory, depth, identity = pending.pop()
            try:
                fd = _open_directory(directory)
            except OSError as exc:
                self._unlisted(depth)
                gone = isinstance(exc, FileNotFoundError)
                yield self._counted({"path": directory, "error": str(exc)}, gone)
                continue
            try:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) != identity:
                    self._unlisted(depth)
                    yield self._counted({"path": directory, "error": "replaced during the walk"})
                    continue
                with os.scandir(fd) as listing:
                    for item in listing:
                        if self._stop():
                            return
                        absolute = _join(directory, item.name)
                        risk = mount_risk(absolute)
                        if risk:  # e.g. an NFS mount inside the directory
                            if self.first and self._first_name(item.name):
                                self._first_undescended += 1
                            self._unlisted(depth + 1)
                            self.unseen_mounts += 1
                            self._left_mount(absolute)
                            yield self._counted({"path": absolute, "not_examined": risk})
                            continue
                        try:
                            info = item.stat(follow_symlinks=False)
                            link_target = None
                            if stat.S_ISLNK(info.st_mode):
                                link_target = os.readlink(item.name, dir_fd=fd)
                        except OSError as exc:
                            if self.first and self._first_name(item.name):
                                self._first_undescended += 1
                            gone = isinstance(exc, FileNotFoundError)
                            if not gone:
                                self._unlisted(depth + 1)  # a file gone mid-walk hides nothing
                            yield self._counted({"path": absolute, "error": str(exc)}, gone)
                            continue
                        entry = self._entry(absolute, info, link_target)
                        if stat.S_ISDIR(info.st_mode):
                            matched = self._in_first or (
                                bool(self.first) and self._first_name(item.name)
                            )
                            if matched and not self._in_first:
                                self._first_found += 1
                            # Compared with the folder it's in: a mount inside one that was
                            # entered is another file system too, and not entered.
                            mounted = info.st_dev != identity[0]
                            if mounted and absolute in self.enter and is_local_disk(absolute):
                                mounted = False
                                self.entered += 1
                            if mounted and _in_places(absolute) and _same_mount(fd, item.name):
                                mounted = False  # a Btrfs subvolume, which is no mount
                            if mounted:
                                self._left_mount(absolute)
                                entry["not_descended"] = "other_filesystem"
                                self.not_descended["other_filesystem"] += 1
                            elif depth + 1 >= self.max_depth:
                                entry["not_descended"] = "depth"
                                self.not_descended["depth"] += 1
                            elif self.prune is not None and self.prune(absolute):
                                entry["not_descended"] = self.prune(absolute)
                                self.not_descended["pruned"] += 1
                            else:
                                into = first if matched else pending
                                into.append((absolute, depth + 1, (info.st_dev, info.st_ino)))
                            if matched and "not_descended" in entry:
                                self._first_undescended += 1
                            elif "not_descended" in entry:
                                self._unlisted(depth + 1)
                        yield self._counted(entry)
            except OSError as exc:  # the listing failed part-way
                self._unlisted(depth)
                yield self._counted({"path": directory, "error": str(exc)})
            finally:
                os.close(fd)
            self._in_first = False  # this folder's listing is done
            self._open_depth = None


# --- Running allow-listed commands -------------------------------------------------

# The only commands the collector may run (DESIGN.md §5.4), each by absolute
# path. Settings can't add to this list or change it; every run records the
# command line, the executable's hash, the exit status and its error output.
COMMANDS = {
    "journalctl": ("/usr/bin/journalctl", "/bin/journalctl"),
    # Firewall rules, read only, and only when the firewall is already
    # loaded (module_network), so listing them never loads a kernel module.
    "nft": ("/usr/sbin/nft", "/sbin/nft"),
    "iptables-legacy-save": ("/usr/sbin/iptables-legacy-save", "/sbin/iptables-legacy-save"),
    "ip6tables-legacy-save": ("/usr/sbin/ip6tables-legacy-save", "/sbin/ip6tables-legacy-save"),
    # Only `sudo -n -ll -U <the account that ran the collector>`, where sudo
    # takes rules from a directory (sudo_input_logging): what sudo applies
    # to that account, read for input logging and never sent.
    "sudo": ("/usr/bin/sudo", "/bin/sudo"),
    # Only `systemctl show --property=UnitPath`: the folders systemd loads units from, which a
    # variable can change (named_unit_folders). It reads; nothing is started or loaded.
    "systemctl": ("/usr/bin/systemctl", "/bin/systemctl"),
}
# A fixed, minimal environment: nothing from the login session reaches a command.
_COMMAND_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}
_STDERR_KEEP = 4096


class CommandFailed(Exception):
    """A command ran but failed: the module's collection is incomplete."""


def find_command(name):
    """The executable for an allow-listed command, if it is safe to run: a
    regular file owned by root (or by the collector's own user, for tests)
    that only its owner can change. Returns (absolute path, stat result,
    None) or (None, None, reason)."""
    reasons = []
    for candidate in COMMANDS[name]:
        try:
            info = os.stat(path(candidate))
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            reasons.append(candidate + " is not a regular file")
        elif info.st_uid not in (0, os.geteuid()):
            reasons.append(candidate + " is not owned by root")
        elif info.st_mode & 0o022:
            reasons.append(candidate + " is writable by group or others")
        else:
            return candidate, info, None
    return None, None, "; ".join(reasons) or "not installed"


def capture_command(run, name, args, limit=256 * 1024, seconds=20.0):
    """Run an allow-listed command for the collector's own use, never sent:
    a dict with its `argv`, `executable_sha256`, and either `status`,
    `output` (at most `limit` bytes), `output_cut` (more than that) and
    `stderr` (its first 4 KiB), or `failed` (why it couldn't run or
    finish). Stopped, its whole process group, after `seconds` or at the
    module's deadline; not started at all past the deadline."""
    executable, _, problem = find_command(name)
    if executable is None:
        return {"failed": problem}
    digest, _ = hash_file(run, executable)
    found = {"argv": [executable] + list(args), "executable_sha256": digest}
    remaining = min(seconds, run.deadline - time.monotonic())
    if remaining <= 0:
        return dict(found, failed="no time left")
    try:
        no_input = os.open(os.devnull, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        return dict(found, failed=str(exc))
    try:
        process = subprocess.Popen(  # noqa: S603 - allow-listed executable, fixed arguments
            [path(executable)] + list(args),
            stdin=no_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_COMMAND_ENV,
            cwd="/",
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        return dict(found, failed=str(exc))
    finally:
        os.close(no_input)
    stopped = {"time": False}

    def stop():
        stopped["time"] = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass

    errors = {"kept": b""}

    def drain():
        while True:
            piece = process.stderr.read(4096)
            if not piece:
                return
            if len(errors["kept"]) < _STDERR_KEEP:
                errors["kept"] += piece[: _STDERR_KEEP - len(errors["kept"])]

    watchdog = threading.Timer(remaining, stop)
    watchdog.daemon = True
    watchdog.start()
    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    try:
        output = process.stdout.read(limit + 1)
        if len(output) > limit:
            os.killpg(process.pid, signal.SIGKILL)  # enough read; nothing more is wanted
        status = process.wait()
    finally:
        watchdog.cancel()
        try:
            os.killpg(process.pid, signal.SIGKILL)  # anything it left behind
        except OSError:
            pass
        reader.join(1)
        process.stdout.close()
        process.stderr.close()
    if stopped["time"]:
        return dict(found, failed="timed out")
    return dict(
        found,
        status=status,
        output=output[:limit],
        output_cut=len(output) > limit,
        stderr=errors["kept"].decode("utf-8", "replace"),
    )


def run_command(run, module, name, args, transform=None):
    """Run an allow-listed command and send its output as a source, masked
    line by line like a file. The command is killed when the module's time
    runs out or its output reaches the size cap. Returns its exit code, or
    None if it could not be run (recorded instead). After closing the
    source, raises ModuleTimeout if time ran out, or CommandFailed if the
    command exited with a non-zero status of its own accord."""
    executable, info, problem = find_command(name)
    if executable is None:
        run.stream.record(module, "command_unavailable", {"command": name, "reason": problem})
        return None
    digest, _ = hash_file(run, executable)
    meta = file_meta(info, None)
    del meta["compressed"]
    meta.update({"argv": [executable] + list(args), "executable_sha256": digest})
    try:
        # Not subprocess.DEVNULL: that opens /dev/null read-write, which is an
        # open-for-write on the target (the read-only proof flags it).
        no_input = os.open(os.devnull, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        run.stream.record(module, "command_unavailable", {"command": name, "reason": str(exc)})
        return None
    try:
        process = subprocess.Popen(  # noqa: S603 - allow-listed executable, fixed arguments
            [path(executable)] + list(args),
            stdin=no_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_COMMAND_ENV,
            cwd="/",
            close_fds=True,
            start_new_session=True,
        )
    except OSError as exc:
        run.stream.record(module, "command_unavailable", {"command": name, "reason": str(exc)})
        return None
    finally:
        os.close(no_input)

    finished_reading = threading.Event()
    killed = {"time": False}

    def kill_group():
        # The whole process group, even after its leader has exited: a child
        # still holding the pipes would otherwise keep the readers waiting.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass

    def on_deadline():
        if not finished_reading.is_set():
            killed["time"] = True
        kill_group()

    watchdog = threading.Timer(max(0.0, run.deadline - time.monotonic()), on_deadline)
    watchdog.daemon = True
    watchdog.start()
    # Drain error output alongside, so a full pipe can't stall the command.
    errors = {"kept": b"", "more": False}

    def drain():
        for block in iter(lambda: process.stderr.read(CHUNK_BYTES), b""):
            room = _STDERR_KEEP - len(errors["kept"])
            if len(block) > room:
                errors["more"] = True
            errors["kept"] += block[: max(room, 0)]

    drainer = threading.Thread(target=drain, daemon=True)
    drainer.start()

    writer = SourceWriter(run, module, "command", shlex.join(meta["argv"]), meta)
    try:
        with process.stdout:
            truncated_reason = pump_lines(run, writer, process.stdout, transform)
            if truncated_reason is not None:
                kill_group()
    finally:
        exit_code = process.wait()
        # Error output can stay open after stdout closes; the watchdog still
        # ends it at the deadline.
        drainer.join(timeout=max(0.0, run.deadline - time.monotonic()) + 5)
        finished_reading.set()
        watchdog.cancel()
        kill_group()  # nothing the command started outlives it
        process.stderr.close()
    if killed["time"]:
        truncated_reason = "time"
    stderr = errors["kept"]
    if (errors["more"] or truncated_reason) and not stderr.endswith(b"\n"):
        errors["more"] = True
    if errors["more"]:
        # Cut at the cap: withhold the partial last line, which masking might
        # not recognise once cut.
        stderr = stderr[: stderr.rfind(b"\n") + 1]
    stderr, stderr_masked = mask_text(stderr)
    for kind, count in stderr_masked.items():
        writer.masker.counts[kind] = writer.masker.counts.get(kind, 0) + count
    extra = {"exit_code": exit_code, "stderr": stderr.decode("utf-8", errors="replace")}
    if errors["more"]:
        extra["stderr_truncated"] = True
    writer.finish(truncated_reason, extra=extra)
    if truncated_reason == "time":
        raise ModuleTimeout()
    if truncated_reason is None and exit_code != 0:
        raise CommandFailed(f"{name} exited with status {exit_code}")
    return exit_code


# --- Resource use -------------------------------------------------------------------


def resource_usage():
    """Peak memory (KiB) and CPU time of the collector and, separately, of
    the commands it ran. None where this Python lacks `resource`."""
    if resource is None:
        return None
    own = resource.getrusage(resource.RUSAGE_SELF)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return {
        "peak_rss_kb": own.ru_maxrss,
        "cpu_seconds": round(own.ru_utime + own.ru_stime, 3),
        "commands_peak_rss_kb": children.ru_maxrss,
        "commands_cpu_seconds": round(children.ru_utime + children.ru_stime, 3),
    }


# --- Priority ---------------------------------------------------------------------

# ioprio_set syscall numbers by machine (see the kernel's syscall tables).
_IOPRIO_SET = {"x86_64": 251, "aarch64": 30, "ppc64le": 273, "s390x": 282}
_IOPRIO_CLASS_IDLE, _IOPRIO_CLASS_SHIFT, _IOPRIO_WHO_PROCESS = 3, 13, 1


def lower_priority():
    """Drop to the lowest CPU and I/O priority, so the collector does not
    disturb the server's normal work. Never fails the run."""
    result = {"nice": None, "io": "unchanged"}
    try:
        os.nice(19)
        result["nice"] = os.getpriority(os.PRIO_PROCESS, 0)
    except OSError:
        pass
    number = _IOPRIO_SET.get(platform.machine())
    if number is not None and ctypes is not None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            value = _IOPRIO_CLASS_IDLE << _IOPRIO_CLASS_SHIFT
            if libc.syscall(number, _IOPRIO_WHO_PROCESS, 0, value) == 0:
                result["io"] = "idle"
        except (OSError, AttributeError):
            pass
    return result


# --- Modules ------------------------------------------------------------------------


def read_os_release():
    for candidate in ("/etc/os-release", "/usr/lib/os-release"):
        text = read_small(candidate)
        if text is None:
            continue
        values = {}
        for line in text.splitlines():
            key, sep, value = line.partition("=")
            if sep and key.strip() and not key.startswith("#"):
                values[key.strip()] = value.strip().strip("\"'")
        return values
    return {}


def read_boot_id():
    text = read_small("/proc/sys/kernel/random/boot_id")
    return text.strip() if text else None


def host_identity():
    release = read_os_release()
    uname = platform.uname()
    return {
        "hostname": socket.gethostname(),
        "os_id": release.get("ID"),
        "os_version_id": release.get("VERSION_ID"),
        "os_pretty_name": release.get("PRETTY_NAME"),
        "kernel": uname.release,
        "machine": uname.machine,
        "boot_id": read_boot_id(),
    }


def module_host_facts(run):
    """Who and what this host is, its clock, and its basic security settings."""
    module = "host_facts"

    def record(module, name, data):
        run.check_time()  # between facts, so the deadline holds here too
        run.stream.record(module, name, data)

    run.check_time()
    uname = platform.uname()

    record(module, "os_release", read_os_release())
    record(
        module,
        "uname",
        {
            "sysname": uname.system,
            "nodename": uname.node,
            "release": uname.release,
            "version": uname.version,
            "machine": uname.machine,
        },
    )

    machine_id = read_small("/etc/machine-id")
    record(module, "machine_id", {"machine_id": machine_id.strip() if machine_id else None})

    uptime = read_small("/proc/uptime")
    boot_time = None
    for line in (read_small("/proc/stat") or "").splitlines():
        if line.startswith("btime "):
            boot_time = iso_from_timestamp(int(line.split()[1]))
    record(
        module,
        "uptime",
        {
            "seconds": float(uptime.split()[0]) if uptime else None,
            "boot_time": boot_time,
            "boot_id": read_boot_id(),
        },
    )

    try:
        localtime = os.readlink(path("/etc/localtime"))
    except OSError:
        localtime = None
    record(
        module,
        "clock",
        {"utc": now_iso(), "tzname": list(time.tzname), "localtime_link": localtime},
    )

    tainted = read_small("/proc/sys/kernel/tainted")
    record(module, "kernel_taint", {"value": int(tainted) if tainted else None})

    selinux = read_small("/sys/fs/selinux/enforce")
    apparmor = read_small("/sys/module/apparmor/parameters/enabled")
    record(
        module,
        "mandatory_access_control",
        {
            "selinux": None
            if selinux is None
            else ("enforcing" if selinux.strip() == "1" else "permissive"),
            "apparmor_enabled": None if apparmor is None else apparmor.strip() == "Y",
        },
    )

    memory_kb = None
    for line in (read_small("/proc/meminfo") or "").splitlines():
        if line.startswith("MemTotal:"):
            memory_kb = int(line.split()[1])
    record(module, "hardware", {"cpus": os.cpu_count(), "memory_kb": memory_kb})


# Authentication logs: RHEL family writes /var/log/secure (rotated with a date
# suffix), Ubuntu writes /var/log/auth.log (rotated .1, .2.gz, ...).
_AUTH_LOG = re.compile(r"^(?:secure|auth\.log)(?:[-.][\w.-]+)?$")


def module_auth_log(run):
    """The authentication log and its rotated copies, within the look-back window."""
    module = "auth_log"
    # If /var/log can't be listed, let the error end the module: main() then
    # marks it "error" and the run "partial", rather than "ok" with no logs.
    names = os.listdir(path("/var/log"))
    candidates = []
    for name in names:
        if not _AUTH_LOG.match(name):
            continue
        absolute = "/var/log/" + name
        try:
            info = os.lstat(path(absolute))
        except OSError:
            continue
        candidates.append((info.st_mtime, absolute, stat.S_ISREG(info.st_mode)))

    since = run.since.timestamp()
    sent = skipped = 0
    for mtime, absolute, regular in sorted(candidates):
        run.check_time()
        # Only a regular file can be "old news". Anything else (a link to
        # /dev/null, a pipe) is always described: the replacement is evidence.
        if regular and mtime < since:
            skipped += 1  # last written before the window: nothing in it is new
            continue
        if send_file(run, module, absolute):
            sent += 1
    run.stream.record(
        module,
        "summary",
        {"files_found": len(candidates), "files_sent": sent, "files_before_window": skipped},
    )


# The journal fields the checks use. Others (the full command line, say) are
# never requested; journalctl adds its cursor, times and boot id itself.
JOURNAL_FIELDS = (
    "_SOURCE_REALTIME_TIMESTAMP",
    "_HOSTNAME",
    "_TRANSPORT",
    "SYSLOG_FACILITY",
    "SYSLOG_IDENTIFIER",
    "SYSLOG_PID",
    "PRIORITY",
    "MESSAGE",
    "_PID",
    "_UID",
    "_GID",
    "_COMM",
    "_EXE",
    "_SYSTEMD_UNIT",
    "_AUDIT_SESSION",
    "_AUDIT_LOGINUID",
    "_BOOT_ID",  # which boot an entry belongs to (DESIGN.md §8.2)
)
# Syslog facilities 4 (auth) and 10 (authpriv): what /var/log/secure and
# auth.log hold. Matches on the same field are alternatives.
JOURNAL_AUTH_MATCHES = ("SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10")


def _field_masker(masker, field):
    """One Masker per journal field for the whole source, so a private key
    logged across several entries' MESSAGE stays masked to its end, while
    one field's state never affects another's."""
    fields = masker.__dict__.setdefault("journal_fields", {})
    if field not in fields:
        fields[field] = Masker()
    return fields[field]


def _mask_bytes(masker, field, data):
    field_masker = _field_masker(masker, field)
    before = dict(field_masker.counts)
    masked = b"".join(field_masker.line(line) for line in data.splitlines(keepends=True))
    for kind, count in field_masker.counts.items():
        added = count - before.get(kind, 0)
        if added:
            masker.counts[kind] = masker.counts.get(kind, 0) + added
    return masked


def _mask_journal_value(value, masker, field):
    """Mask one decoded journal field. journalctl writes a field that is not
    valid UTF-8 as an array of byte values, and a field that occurs more than
    once as an array of values; both are masked item by item."""
    if isinstance(value, str):
        masked = _mask_bytes(masker, field, value.encode("utf-8", errors="surrogatepass"))
        return masked.decode("utf-8", errors="replace")
    if isinstance(value, list):
        if value and all(isinstance(b, int) and 0 <= b <= 255 for b in value):
            return list(_mask_bytes(masker, field, bytes(value)))
        return [_mask_journal_value(item, masker, field) for item in value]
    return value


def mask_journal_line(line, masker):
    """Mask one line of `journalctl --output=json`. Masking works on the
    decoded values, never on the JSON text, where escaping would hide quotes
    from the rules and a rule could swallow JSON delimiters. A line that
    can't be parsed is not sent (fail closed)."""
    try:
        entry = json.loads(line)
    except ValueError:
        entry = None
    if not isinstance(entry, dict):
        masker.counts["unparsed_line"] = masker.counts.get("unparsed_line", 0) + 1
        return b"[MASKED:unparsed_line %d bytes]\n" % len(line)
    entry = {key: _mask_journal_value(value, masker, key) for key, value in entry.items()}
    try:
        return (json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    except UnicodeEncodeError:  # a lone surrogate in a field name
        masker.counts["unparsed_line"] = masker.counts.get("unparsed_line", 0) + 1
        return b"[MASKED:unparsed_line %d bytes]\n" % len(line)


def journal_args(run):
    """journalctl's options for a masked JSON read of the window."""
    return [
        "--output=json",
        "--no-pager",
        "--quiet",
        # Without --all, JSON output replaces any field over 4 KiB with null,
        # silently; the collector's own line limit handles long ones instead.
        "--all",
        f"--since=@{int(run.since.timestamp())}",
        "--output-fields=" + ",".join(JOURNAL_FIELDS),
    ]


def module_auth_journal(run):
    """Authentication messages from the systemd journal, within the window."""
    run_command(
        run,
        "auth_journal",
        "journalctl",
        journal_args(run) + list(JOURNAL_AUTH_MATCHES),
        transform=mask_journal_line,
    )


# --- Accounts and access (DESIGN.md §8.3) ------------------------------------------

ACCOUNT_FILE_BYTES = 8 * 1024 * 1024
ACCOUNTS_TRUNCATED = False
CONFIG_FILE_BYTES = 1024 * 1024
MAX_INCLUDE_DEPTH = 8
MAX_DIR_FILES = 1024


def path_facts(absolute):
    """Type, owner, mode, size and times of a path, without following a final
    symbolic link (its target is recorded instead). None if it doesn't exist."""
    try:
        info = os.lstat(path(absolute))
    except FileNotFoundError:
        return None
    except UnsafePath as exc:
        return {"path": absolute, "not_examined": exc.reason}
    except OSError as exc:
        return {"path": absolute, "error": str(exc)}
    facts = {
        "path": absolute,
        "type": stat.filemode(info.st_mode)[0],
        "mode": format(stat.S_IMODE(info.st_mode), "04o"),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "size": info.st_size,
        "inode": info.st_ino,
        "mtime": iso_from_timestamp(info.st_mtime),
        "ctime": iso_from_timestamp(info.st_ctime),
    }
    if stat.S_ISLNK(info.st_mode):
        try:
            facts["link_target"] = os.readlink(path(absolute))
        except OSError as exc:
            facts["error"] = str(exc)
    return facts


MAX_GLOB_ENTRIES = 10000


def glob_absolute(pattern, skipped=None, run=None):
    """Paths matching a glob pattern, as absolute paths on the target,
    expanded one directory at a time so that nothing is looked inside before
    the mount guard has passed it. Paths it won't look at are appended to
    `skipped` as {"path", "reason"}; so is the pattern, with reason "limit",
    if expansion stops at MAX_GLOB_ENTRIES entries or the run's deadline."""
    found, budget = ["/"], [MAX_GLOB_ENTRIES]

    def spent():
        budget[0] -= 1
        if budget[0] < 0 or (run is not None and run.out_of_time()):
            if skipped is not None:
                skipped.append({"path": pattern, "reason": "limit"})
            return True
        return False

    for part in [p for p in pattern.split("/") if p]:
        following = []
        for base in found:
            names = [part]
            if glob.has_magic(part):
                try:
                    names = []
                    with os.scandir(path(base)) as listing:
                        for item in listing:
                            if spent():
                                return []  # fail closed: never a partial match
                            names.append(item.name)
                    names.sort()
                except UnsafePath as exc:
                    if skipped is not None:
                        skipped.append({"path": exc.target, "reason": exc.reason})
                    continue
                except OSError:
                    continue
                hidden = part.startswith(".")
                names = [
                    n for n in names if fnmatch.fnmatchcase(n, part) and (hidden or n[0] != ".")
                ]
            for name in names:
                if spent():
                    return []
                candidate = _join(base, name)
                try:  # one refused candidate never costs its siblings
                    if os.path.lexists(path(candidate)):
                        following.append(candidate)
                except UnsafePath as exc:
                    if skipped is not None:
                        skipped.append({"path": exc.target, "reason": exc.reason})
        found = following
    return found


def _hash_algorithm(value):
    """Name the password hash scheme from its prefix. Never returns any part
    of the hash itself."""
    if value.startswith("$"):
        ident = value.split("$")[1] if value.count("$") >= 2 else ""
        return {
            "1": "md5",
            "2a": "bcrypt",
            "2b": "bcrypt",
            "2x": "bcrypt",
            "2y": "bcrypt",
            "5": "sha256",
            "6": "sha512",
            "7": "scrypt",
            "y": "yescrypt",
            "gy": "gost-yescrypt",
            "sha1": "sha1",
            "md5": "sun-md5",
        }.get(ident, "unknown")
    if len(value) == 13 and re.match(r"^[./0-9A-Za-z]{13}$", value):
        return "des"
    if len(value) == 20 and value.startswith("_"):
        return "bsdi-des"
    return "unknown"


def password_status(field):
    """What a password field says, never what it holds: "empty" (anyone can
    log in), "no_password" (none set, e.g. "*" or "!!"), "locked" (a hash
    behind "!"), or "set"; with the hash algorithm where there is one."""
    if field == "":
        return {"status": "empty"}
    locked = field.startswith("!")
    value = field.lstrip("!")
    if value == "" or value.startswith("*"):
        return {"status": "no_password"}
    return {"status": "locked" if locked else "set", "algorithm": _hash_algorithm(value)}


def _days(value):
    try:
        return int(value)
    except ValueError:
        return None


def _date_from_days(days):
    if days is None or days < 0:
        return None
    try:
        return (datetime.date(1970, 1, 1) + datetime.timedelta(days=days)).isoformat()
    except OverflowError:
        return None


def read_accounts():
    """Accounts from /etc/passwd as dicts (name, uid, gid, home, shell, and
    the password field's status), plus the numbers of malformed lines.
    None if the file can't be read. A file larger than ACCOUNT_FILE_BYTES is
    read to its last whole line; ACCOUNTS_TRUNCATED then says so."""
    global ACCOUNTS_TRUNCATED
    text, ACCOUNTS_TRUNCATED = read_whole_lines("/etc/passwd", ACCOUNT_FILE_BYTES)
    if text is None:
        return None, []
    accounts, malformed = [], []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7 or not fields[0]:
            malformed.append(number)
            continue
        name, password_field, uid, gid, _gecos, home, shell = fields
        account = {
            "name": name,
            "uid": _days(uid),
            "gid": _days(gid),
            "home": home,
            "shell": shell,
            "line": number,
        }
        # "x": the password is in /etc/shadow. Anything else is the password
        # field itself (a hash in /etc/passwd is a finding), reduced to its status.
        shadowed = password_field == "x"  # noqa: S105 - the marker, not a password
        account["password"] = (
            {"status": "shadowed"} if shadowed else password_status(password_field)
        )
        accounts.append(account)
    return accounts, malformed


# Files collected only as records, status or metadata (policy §7): the account
# files, which can hold password hashes, and old hashes. They sit in /etc, a
# system location, so Run.refusal refuses them by inode however reached.
PROTECTED_FILES = (
    "/etc/passwd",  # can hold hashes too; read only through read_accounts()
    "/etc/passwd-",
    "/etc/group",  # its password field can hold a hash; read only as records
    "/etc/group-",
    "/etc/shadow",
    "/etc/shadow-",
    "/etc/gshadow",
    "/etc/gshadow-",
    "/etc/security/opasswd",
)


# Owner of the hard-linked package files under /usr that may be read
# (Run.refusal). Tests, which can't create root-owned files, change it.
PACKAGE_OWNER_UID = 0

# The only places configuration and log text is sent from (see Run.refusal).
SYSTEM_LOCATIONS = ("/etc/", "/usr/", "/lib/", "/lib64/", "/var/log/", "/run/")
# GnuPG keeps private keys and revocation certificates as text (pacman's keyring in
# /etc/pacman.d/gnupg holds the machine's own signing key, made with no passphrase). Their
# contents are never read, however a path leads to them; in a GnuPG home only the public ring
# and the trust database are, and only hashed.
_GNUPG_PRIVATE_PARTS = frozenset({"private-keys-v1.d", "openpgp-revocs.d"})
_GNUPG_PRIVATE_NAMES = frozenset({"secring.gpg", "secring.gpg~", "secring.kbx"})
_GNUPG_HOMES = frozenset({"gnupg", ".gnupg"})
# GnuPG's own programs and data, which its package puts there: no one's home. Only hashed.
_GNUPG_PROGRAMS = ("/usr/lib/gnupg/", "/usr/share/gnupg/")
_GNUPG_PUBLIC = frozenset({"pubring.gpg", "pubring.kbx", "trustdb.gpg"})
# Cron's and at's spools: crontabs and queued jobs, whose lines are the
# evidence. Users write them only through crontab(1) and at(1). Read only by
# module_cron's classified walk (Run.refusal's `spool`), never through links.
SPOOL_LOCATIONS = ("/var/spool/cron/", "/var/spool/at/")


# Shells that give no interactive session, so leave no shell history.
_NO_LOGIN_SHELLS = frozenset(("nologin", "false", "sync", "halt", "shutdown"))


def _has_login_shell(account):
    return os.path.basename(account["shell"] or "/bin/sh") not in _NO_LOGIN_SHELLS


# GnuPG homes whose private material is protected by inode: pacman's keyring.
GNUPG_HOMES = ("/etc/pacman.d/gnupg",)
PACMAN_KEYRING_SECONDS = 5.0  # for finding pacman.conf's GPGDir


# Whether the last gnupg_private_files found every keyring pacman.conf names. When it didn't
# (a limit, the time, a file cut short), Run.refusal fails closed: no hard link is read at all,
# so a copy of a key in a keyring it missed can't be read under another name.
KEYRING_SEARCH = {"complete": True}


def gnupg_private_files():
    """The private keys, revocation certificates and secret rings in pacman's keyring (and any
    GPGDir pacman.conf or a file it includes names), so a link or a copy's hard link under any
    name is refused. Sets KEYRING_SEARCH["complete"]."""
    homes = list(GNUPG_HOMES)
    complete = [True]

    def gap(absolute, reason):
        complete[0] = False

    def visit(option, value):
        if option == "GPGDir":
            homes.extend(h for h in _pacman_conf_paths(value) if h not in homes)

    def read(absolute):
        # pacman reads a file this can't (outside the system locations, unreadable): it may
        # name a GPGDir, so the search isn't whole.
        resolved = pacman_conf_path(absolute)
        text, cut = read_whole_lines(resolved, CONFIG_FILE_BYTES) if resolved else (None, False)
        if text is None and (absolute != PACMAN_CONF or os.path.lexists(path(PACMAN_CONF))):
            complete[0] = False
        return text, cut

    # Only GPGDir's paths are taken from these reads, and nothing of them is sent, so they can't
    # go through Run.refusal (which needs this list first); they are kept to the system
    # locations, and to a time of their own, since this runs before any module's deadline.
    walk_pacman_conf(read, visit, gap, seconds=PACMAN_KEYRING_SECONDS)
    found = []
    if len(homes) > 8:
        complete[0] = False
    for home in homes[:8]:
        found += [_join(home, name) for name in sorted(_GNUPG_PRIVATE_NAMES)]
        for part in sorted(_GNUPG_PRIVATE_PARTS):
            folder, risk = resolve_links(_join(home, part))
            if risk or not folder:
                continue
            try:
                names, cut = list_directory(folder, 1000)
            except OSError:
                continue
            complete[0] = complete[0] and not cut
            found += [_join(folder, name) for name in names]
    KEYRING_SEARCH["complete"] = complete[0]
    return found


def protected_inodes():
    """(inodes of PROTECTED_FILES and of the history files in /etc/passwd
    accounts' homes, the homes kept out). The history inodes catch aliases
    under any name — a hard link under /usr, say. A home is kept out
    entirely (Run.refusal) only where shell history can exist: an account
    with a login shell uses it, or a history file is already there. Service
    accounts' runtime homes — Ubuntu 22.04's systemd-network at
    /run/systemd, sshd at /run/sshd — stay readable, since /run/systemd/system
    is itself evidence."""
    candidates = list(PROTECTED_FILES)
    accounts, _ = read_accounts()
    homes, kept_out = set(), set()
    system_roots = {r.rstrip("/") for r in SYSTEM_LOCATIONS}
    for account in accounts or ():
        home = account["home"].rstrip("/")
        if not home or home in system_roots:
            continue
        homes.add(home)
        if _has_login_shell(account):
            kept_out.add(home)
    for home in sorted(homes):
        names = [_join(home, name) for name in HISTORY_FILES]
        candidates.extend(names)
        if home not in kept_out:
            try:
                if any(os.path.lexists(path(name)) for name in names):
                    kept_out.add(home)
            except UnsafePath:
                kept_out.add(home)
    candidates.extend(gnupg_private_files())
    inodes = set()
    for absolute in candidates:
        resolved, risk = resolve_links(absolute)
        if risk:
            continue
        try:
            info = os.stat(path(resolved))
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode):
            inodes.add((info.st_dev, info.st_ino))
    return inodes, tuple(home + "/" for home in sorted(kept_out))


HISTORY_FILES = (
    ".bash_history",
    ".zsh_history",
    ".histfile",
    ".sh_history",
    ".ash_history",
    ".history",
    ".local/share/fish/fish_history",
    ".mysql_history",
    ".psql_history",
    ".python_history",
    ".sqlite_history",
)


# Home directories are found on disk as well as in /etc/passwd: domain
# accounts (SSSD, LDAP, Active Directory, winbind) log in through NSS without
# appearing there, and their keys and history count just the same. NSS itself
# is not asked: with SSSD's defaults it lists no domain users, and a lookup
# can reach the directory server and write SSSD's cache on the target.
HOME_ROOTS = ("/home",)
MAX_HOME_ENTRIES = 20000
_SSSD_HOMEDIR = re.compile(r"^\s*(override_homedir|fallback_homedir|homedir_substring)\s*=", re.I)


def to_line_end(head, line, blank=False):
    r"""`head` at the line's start, then `\s*(.+?)\s*$` (`\s+(.+?)\s*$` with blank):
    head's groups and the value, without blanks at either end, or None where that
    pattern doesn't match. Read as one pattern, a lazy value up to the blanks at the
    end retried them from each blank before a last word: a square of their number
    (GHSA-385g-frwq-wq4j)."""
    found = head.match(line)
    if found is None:
        return None
    rest = line[found.end() :]
    value = rest.strip()  # str's blanks are the pattern's \s
    if "\n" in value or (blank and not rest[:1].isspace()):
        return None
    if not value:
        # Nothing but blanks: (.+?) takes the last that isn't a line break, leaving
        # the one `\s+` needs.
        last = len(rest) - 1
        while last >= blank and rest[last] == "\n":
            last -= 1
        if last < blank:
            return None
        value = rest[last]
    return found.groups() + (value,)


def sssd_home_roots():
    """Fixed leading part of SSSD's home directory templates, e.g. /home for
    /home/%d/%u. Only these settings are read; nothing of sssd.conf, which
    can hold a bind password, is ever sent."""
    roots = []
    for absolute in ["/etc/sssd/sssd.conf"] + glob_absolute("/etc/sssd/conf.d/*.conf"):
        for line in (read_small(absolute, CONFIG_FILE_BYTES) or "").splitlines():
            match = to_line_end(_SSSD_HOMEDIR, line)
            if not match:
                continue
            value = match[1].replace("%H", "/home")
            fixed = []
            for part in value.split("/")[1:]:
                if "%" in part or not part:
                    break
                fixed.append(part)
            root = "/" + "/".join(fixed)
            if value.startswith("/") and root != "/" and root not in roots:
                roots.append(root)
    return roots


def _looks_like_home(directory):
    return any(os.path.lexists(path(_join(directory, name))) for name in (".ssh",) + HISTORY_FILES)


def discover_homes(accounts, run=None):
    """Every home directory: each /etc/passwd account's, plus unlisted ones
    found on disk — a directory one or two levels below a home root (/home,
    the parents of regular users' homes, SSSD's templates) holding .ssh or a
    shell history file. Returns (homes, summary): each home is {"home",
    "accounts", "source"}, with "owner_uid" for an unlisted one and
    "skipped" (the reason) for one on a mount it must not touch."""
    homes, not_examined = {}, []

    def skip(directory, reason):
        if len(not_examined) < 1000:
            not_examined.append({"path": directory, "reason": reason})

    for account in accounts or ():
        if account["home"]:
            entry = homes.setdefault(
                account["home"], {"home": account["home"], "accounts": [], "source": "passwd"}
            )
            entry["accounts"].append(account["name"])
    for home, entry in homes.items():
        _, risk = resolve_links(home)  # its parents too: /srv/alice -> NFS
        if risk:
            entry["skipped"] = risk
            skip(home, risk)
    roots = list(HOME_ROOTS)
    for account in accounts or ():
        parent = os.path.dirname(account["home"].rstrip("/"))
        if (account["uid"] or 0) >= 1000 and parent not in ("", "/") and parent not in roots:
            roots.append(parent)
    roots.extend(root for root in sssd_home_roots() if root not in roots)

    examined, truncated, unsearched = 0, False, []
    pending = [(root, 1) for root in roots]
    while pending and not truncated:
        directory, depth = pending.pop(0)
        # A linked root (/home -> /srv/homes) is searched at its target; the
        # homes found keep the path sshd and the templates use.
        listed, risk = resolve_links(directory)
        if risk:
            skip(directory, risk)
            continue
        try:
            fd = _open_directory(listed)
        except FileNotFoundError:
            continue
        except OSError as exc:
            # Couldn't be searched: protection can't assume it has no homes.
            unsearched.append({"path": directory, "error": str(exc)})
            continue
        entries = []
        try:
            with os.scandir(fd) as listing:
                for item in listing:
                    # Limits are checked while reading: a huge directory is
                    # never read, held or sorted whole.
                    examined += 1
                    if examined > MAX_HOME_ENTRIES or (run is not None and run.out_of_time()):
                        truncated = True
                        break
                    if item.is_dir(follow_symlinks=False):
                        entries.append((item.name, False))
                    elif item.is_symlink():
                        entries.append((item.name, True))
        except OSError:
            pass
        finally:
            os.close(fd)
        for name, linked in sorted(entries):
            child = _join(directory, name)
            if child in homes:
                continue
            risk = mount_risk(child)
            if risk:
                skip(child, risk)  # looking inside would mount it, or could hang
                continue
            if linked:
                # A linked home (/home/alice -> /srv/alice): sshd follows it,
                # so look at the directory it leads to; never descend further.
                target, risk = resolve_links(child)
                if risk:
                    skip(child, risk)
                    continue
                try:
                    info = os.stat(path(target))
                except OSError:
                    continue
                try:
                    looks = stat.S_ISDIR(info.st_mode) and _looks_like_home(target)
                except UnsafePath as exc:
                    skip(child, exc.reason)
                    continue
                if looks:
                    homes[child] = {
                        "home": child,
                        "accounts": [],
                        "source": "directory",
                        "owner_uid": info.st_uid,
                        "resolved": target,
                    }
                continue
            try:
                looks = _looks_like_home(child)
            except UnsafePath as exc:  # e.g. a linked .local leading onto a network drive
                skip(child, exc.reason)
                continue
            if looks:
                try:
                    owner = os.lstat(path(child)).st_uid
                except OSError:
                    continue
                homes[child] = {
                    "home": child,
                    "accounts": [],
                    "source": "directory",
                    "owner_uid": owner,
                }
            if depth < 2:  # even a home-like parent: /home/CORP/.ssh and /home/CORP/alice
                pending.append((child, depth + 1))  # e.g. /home/<domain>/<user>
    summary = {
        "roots": roots,
        "examined": examined,
        "truncated": truncated,
        "unsearched": unsearched,
        # False when a history file could exist that the search didn't reach.
        "complete": not truncated and not unsearched,
        "unlisted": sorted(h for h, e in homes.items() if e["source"] == "directory"),
        "not_examined": not_examined,
    }
    return [homes[h] for h in sorted(homes)], summary


_HISTORY_NAMES = frozenset(name.rsplit("/", 1)[-1] for name in HISTORY_FILES)


def module_accounts(run):
    """Local accounts, groups and password status (never hashes), and facts
    about shell history files (never their contents)."""
    module = "accounts"
    record = run.stream.record
    for absolute in ("/etc/passwd", "/etc/group", "/etc/shadow"):
        facts = path_facts(absolute)
        if facts is not None:
            record(module, "account_file", facts)

    accounts, malformed = read_accounts()
    if accounts is None:
        raise OSError("/etc/passwd could not be read")
    if ACCOUNTS_TRUNCATED:
        record(module, "incomplete_file", {"path": "/etc/passwd", "read_bytes": ACCOUNT_FILE_BYTES})
    for account in accounts:
        record(module, "account", account)
    if malformed:
        # Line numbers only: a malformed line could hold anything.
        record(module, "malformed_lines", {"path": "/etc/passwd", "lines": malformed})
    run.check_time()

    text, truncated = read_whole_lines("/etc/group", ACCOUNT_FILE_BYTES)
    if truncated:
        record(module, "incomplete_file", {"path": "/etc/group", "read_bytes": ACCOUNT_FILE_BYTES})
    if text is None:
        details = describe_unreadable("/etc/group")
        details["reason"] = "could not be read"
        record(module, "unreadable_file", details)
    bad = []
    for number, line in enumerate((text or "").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 4 or not fields[0]:
            bad.append(number)
            continue
        members = [m for m in fields[3].split(",") if m]
        record(
            module,
            "group",
            {"name": fields[0], "gid": _days(fields[2]), "members": members, "line": number},
        )
    if bad:
        record(module, "malformed_lines", {"path": "/etc/group", "lines": bad})
    run.check_time()

    # /etc/shadow is reduced to status here, on the server: the hashes are
    # never sent (policy §7; decision 1 of the Phase 1 plan).
    text, truncated = read_whole_lines("/etc/shadow", ACCOUNT_FILE_BYTES)
    if truncated:
        record(module, "incomplete_file", {"path": "/etc/shadow", "read_bytes": ACCOUNT_FILE_BYTES})
    if text is None:
        details = describe_unreadable("/etc/shadow")
        details["reason"] = "could not be read"
        record(module, "unreadable_file", details)
    else:
        bad = []
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            fields = line.split(":")
            if len(fields) != 9 or not fields[0]:
                bad.append(number)
                continue
            last_change, expire = _days(fields[2]), _days(fields[7])
            data = {"name": fields[0], "line": number}
            data.update(password_status(fields[1]))
            data.update(
                {
                    "last_change_days": last_change,
                    "last_change": _date_from_days(last_change),
                    "min_days": _days(fields[3]),
                    "max_days": _days(fields[4]),
                    "warn_days": _days(fields[5]),
                    "inactive_days": _days(fields[6]),
                    "expire_days": expire,
                    "expire": _date_from_days(expire),
                }
            )
            record(module, "password_status", data)
        if bad:
            record(module, "malformed_lines", {"path": "/etc/shadow", "lines": bad})
    run.check_time()

    homes, summary = discover_homes(accounts, run)
    record(module, "homes", summary)
    for home in homes:
        run.check_time()
        if home.get("skipped"):
            continue
        for name in HISTORY_FILES:
            facts = path_facts(_join(home["home"], name))
            if facts is not None:
                facts["accounts"] = home["accounts"]
                if home["source"] == "directory":
                    facts.update({"home_source": "directory", "owner_uid": home["owner_uid"]})
                record(module, "shell_history", facts)


_SUDO_INCLUDE = re.compile(r"^\s*[#@](include|includedir)(?=\s)")  # a head for to_line_end


# --- Mounts that must not be touched ---------------------------------------------
#
# On a server joined to a domain, home folders are often network drives that
# the automounter connects the first time anything looks inside them. That is
# a change to the server, and a lookup on a slow or unreachable file server
# can block in the kernel, past any time limit. So before the collector looks
# inside a path it checks the mount table (/proc/<its PID>/mountinfo, which is
# kernel memory) and leaves alone anything under an autofs mount point or on
# a network file system, recording it as not examined.

NETWORK_FILESYSTEMS = frozenset(
    "nfs nfs4 cifs smb3 smbfs ncpfs ceph glusterfs fuse.glusterfs lustre gpfs afs openafs"
    " 9p fuse.sshfs sshfs davfs fuse.davfs2 fuse.s3fs fuse.rclone beegfs fuse.cephfs".split()
)
# What a start-up disk can hold: a local disk's own. Any other type (FUSE, say) may hang.
BOOT_DISK_FILESYSTEMS = frozenset(
    ("vfat", "msdos", "exfat", "ext2", "ext3", "ext4", "xfs", "btrfs")
)
OVERLAY_FILESYSTEMS = frozenset(("overlay", "aufs", "fuse.fuse-overlayfs"))
_MOUNTS = None
MAX_LEFT_MOUNTS = 50  # paths a walk names of those it left for a mount


def _mount_text(field):
    """A path as /proc/self/mountinfo writes it, with its octal escapes undone."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def _mountinfo():
    """This process's table of mounts, by its PID: the link /proc/self can be mounted over."""
    return _raw_path(f"/proc/{os.getpid()}/mountinfo")


class _HeldTable:
    """This process's table of mounts, opened before anything else (main) and read through that:
    someone who sees the collector start and mounts something over its folder in /proc can't show
    it another table."""

    fd = None
    own = True  # whether what was opened is the kernel's, and this process's

    @classmethod
    def hold(cls):
        folder = None
        try:
            folder = os.open(
                _raw_path(f"/proc/{os.getpid()}"), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
            )
            cls.fd = os.open("mountinfo", os.O_RDONLY | os.O_CLOEXEC, dir_fd=folder)
            cls.own = ROOT != "/" or cls._is_own(folder)
        except OSError:
            cls.own = False  # read by its name instead, for the mounts to keep out of
        finally:
            if folder is not None:
                os.close(folder)

    @classmethod
    def _is_own(cls, folder):
        facts = os.open("stat", os.O_RDONLY | os.O_CLOEXEC, dir_fd=folder)
        try:
            return (
                os.read(facts, 32).split(b" ")[0] == str(os.getpid()).encode()
                and _in_procfs(facts)
                and _in_procfs(cls.fd)
            )
        finally:
            os.close(facts)

    @classmethod
    def release(cls):
        if cls.fd is not None:
            os.close(cls.fd)
        cls.fd, cls.own = None, True


def _in_procfs(fd):
    """Whether an open file is in the kernel's /proc: fstatfs's type, the first number it gives.
    True where the C library can't be asked."""
    try:
        facts = ctypes.create_string_buffer(512)
        if ctypes.CDLL(None, use_errno=True).fstatfs(fd, facts) != 0:
            return False
    except (OSError, AttributeError):
        return True
    return ctypes.c_long.from_buffer(facts).value == 0x9FA0


def _open_mountinfo():
    if _HeldTable.fd is None:
        return open(_mountinfo(), "rb")
    os.lseek(_HeldTable.fd, 0, os.SEEK_SET)  # the kernel then makes the table anew
    return os.fdopen(os.dup(_HeldTable.fd), "rb")


def mount_table():
    """(mount point, file system type), deepest and most recent first."""
    global _MOUNTS
    if _MOUNTS is None:
        mounts = []
        try:  # raw: path() itself consults this table
            with _open_mountinfo() as table:
                # surrogateescape, as the walk's own names: the kernel escapes
                # only spaces, tabs, newlines and backslashes, so a byte that
                # isn't UTF-8 comes raw, and must match the path it guards.
                text = table.read(4 * 1024 * 1024).decode("utf-8", "surrogateescape")
        except OSError:
            text = ""
        # At newlines and spaces only: the kernel escapes those, but not \r, \v and the like,
        # which would move a path into the wrong field.
        for index, line in enumerate(text.split("\n")):
            left, separator, right = line.partition(" - ")
            fields, rest = left.split(" "), right.split(" ")
            if not separator or len(fields) < 5 or not rest:
                continue
            point = _mount_text(fields[4])
            fstype = rest[0]
            options = rest[2].split(",") if len(rest) > 2 else []
            if fstype == "autofs" and ("direct" in options or "offset" in options):
                fstype = "autofs-direct"  # the mount point itself is the trigger
            mounts.append((len(point.rstrip("/")), index, point, fstype))
        mounts.sort(reverse=True)
        _MOUNTS = [(point, fstype) for _, _, point, fstype in mounts]
    return _MOUNTS


def _mount_id(fd):
    """The mount an open file or folder is in, as the kernel numbers them; None if unknown."""
    for line in (read_small(f"/proc/{os.getpid()}/fdinfo/{fd}") or "").splitlines():
        if line.startswith("mnt_id:"):
            return line.split()[-1]
    return None


def _same_mount(fd, name):
    """Whether the folder `name` in the open folder `fd` is in the same mount, although it has a
    device number of its own: a Btrfs subvolume. It isn't in the table of mounts, so a walk that
    left it out would leave files unseen that nothing else says are there."""
    try:
        inside = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    except OSError:
        return False
    try:
        found = _mount_id(inside)
        return found is not None and found == _mount_id(fd)
    finally:
        os.close(inside)


def is_local_disk(point):
    """Whether the file system seen at a mount point is one of BOOT_DISK_FILESYSTEMS."""
    fstype = next((fstype for mounted, fstype in mount_table() if mounted == point), None)
    return fstype in BOOT_DISK_FILESYSTEMS


def has_risky_mounts():
    return any(
        fstype.startswith("autofs") or fstype in NETWORK_FILESYSTEMS for _, fstype in mount_table()
    )


def keeps_creation_times(directory):
    """Whether files in `directory` keep their creation time: not on an overlay filesystem,
    where a file's first write copies it, which keeps its inode number but gives it a new
    creation time. False too where the mount table doesn't say."""
    resolved, _ = resolve_links(directory)
    if resolved is None:
        return False
    for point, fstype in mount_table():
        if resolved == point or resolved.startswith(point.rstrip("/") + "/"):
            return fstype not in OVERLAY_FILESYSTEMS
    return False


def mount_risk(target):
    """Why looking at `target` could connect a network drive or hang:
    "automount", "network_filesystem", or None if it is safe."""
    for point, fstype in mount_table():
        if target == point or target.startswith(point.rstrip("/") + "/"):
            if fstype in NETWORK_FILESYSTEMS:
                return "network_filesystem"
            if fstype == "autofs-direct":
                return "automount"  # a direct map mounts on any access to the point itself
            if fstype == "autofs" and target != point:
                return "automount"  # listing an indirect map's directory is safe
            return None
    return None


def resolve_links(absolute):
    """`absolute` with every symbolic link resolved, one component at a
    time, checking each against the mount table before stepping into it.
    Returns (path, None), or (None, reason) for a path it won't follow: one
    into an automounted or network file system, or a link loop."""
    parts = [p for p in absolute.split("/") if p]
    resolved, hops = "", 0
    while parts:
        part = parts.pop(0)
        if part == ".":
            continue
        if part == "..":
            resolved = resolved.rsplit("/", 1)[0]
            continue
        candidate = resolved + "/" + part
        risk = mount_risk(candidate)
        if risk:
            return None, risk
        try:
            info = os.lstat(_raw_path(candidate))
        except OSError:
            # Missing: the rest is joined as written, as realpath does.
            return "/".join([candidate] + parts), None
        if not stat.S_ISLNK(info.st_mode):
            resolved = candidate
            continue
        hops += 1
        if hops > 40:
            return None, "too many symbolic links"
        try:
            target = os.readlink(_raw_path(candidate))
        except OSError:
            return None, "unreadable symbolic link"
        if target.startswith("/"):
            resolved = ""
        parts = [p for p in target.split("/") if p] + parts
    return resolved or "/", None


def send_config_file(run, module, absolute, text_only=False, transform=None, follow=False):
    """Send a configuration file the way its program reads it: through
    symbolic links (RHEL's authselect and crypto-policies use them by
    design). A link is recorded, then its resolved target is sent, still only
    if that is a regular file. Returns the path sent, or None. With `follow`,
    a file that isn't sent is recorded all the same (record_unsent_file)."""
    named = absolute
    resolved, risk = resolve_links(absolute)
    if risk:  # before any probe of the path: probing could follow the link
        run.stream.record(module, "not_examined", {"path": absolute, "reason": risk})
        return None
    facts = path_facts(absolute)
    if facts is not None and facts.get("type") == "l":
        facts["resolved"] = resolved
        run.stream.record(module, "config_link", facts)
    absolute = resolved
    only_for = getattr(transform, "only_for", None)
    if only_for is not None and absolute not in only_for:
        # A transform for certain files (nsswitch_line), held to the file actually read: a
        # link from its name to another file gets the plain masking (#265's review).
        transform = None
    if send_file(run, module, absolute, text_only, transform=transform):
        return absolute
    if follow:
        record_unsent_file(run, module, named)
    return None


def record_unsent_file(run, module, absolute):
    """A start-up, cron or hook file named by its path (/etc/crontab, /etc/ld.so.preload) whose
    text isn't sent, as it has a second name or is a link to a place not read: what a folder's
    walk records of such a file, so that it shows and an edit does. Never its text."""
    facts = home_file_facts(run, absolute)
    if facts is None:
        return
    add_target_ctime(facts)
    note_packaged_target(run, facts, facts.get("resolved", absolute))
    run.stream.record(module, "file", facts)


def read_config_text(run, module, absolute):
    """A configuration file's text, for finding its directives. Only the
    first CONFIG_FILE_BYTES are searched; a longer file gets a record saying
    its directives may be incomplete."""
    text = read_small(absolute, CONFIG_FILE_BYTES) or ""
    try:
        size = os.stat(path(absolute)).st_size
    except OSError:
        size = 0
    if size > CONFIG_FILE_BYTES:
        run.stream.record(
            module,
            "directives_incomplete",
            {"path": absolute, "size": size, "searched_bytes": CONFIG_FILE_BYTES},
        )
    return text


def _sudo_include_path(target, including):
    target = target.strip()
    if len(target) >= 2 and target[0] == target[-1] == '"':
        target = target[1:-1]
    target = re.sub(r"\\(.)", r"\1", target)  # sudo's escapes: "\ " is a space, "\\" a backslash
    target = target.replace("%h", socket.gethostname().split(".")[0])
    if not target.startswith("/"):  # relative to the including file (sudo 1.9.1+)
        target = _join(os.path.dirname(including), target)
    return target


def _sudo_reads(name):
    """Whether sudo reads a file of this name from an included directory: it
    skips names ending in "~" or containing a "."."""
    return not name.endswith("~") and "." not in name


# sudo's input logging (plan 2.7): log_input or log_stdin set (sudo's lexer
# cancels pairs of !, so !!log_input sets it), or a LOG_INPUT tag on a rule
# (blanks may precede its colon; NOLOG_INPUT turns it off). Where sudo logs
# its input, it writes the collector's program, and so the mail key, to disk.
_SUDO_INPUT_WORD = re.compile(r"(?:log_input|log_stdin)\b")
_SUDO_INPUT_TAG = re.compile(r"(?<!NO)LOG_INPUT\s*:")
# A sudoers comment: # not followed by a digit (#1000 is a user ID) and not
# an #include or #includedir.
_SUDO_COMMENT_LINE = re.compile(r"^\s*#(?!\d|include)")
# sudo.conf plugins that don't record input beyond what sudoers says.
SUDO_PLUGINS_KNOWN = frozenset(("sudoers_policy", "sudoers_io", "sudoers_audit"))
_NSS_SUDOERS = re.compile(r"^\s*sudoers\s*:\s*(.*)$")
SUDO_SETTINGS_BYTES = 65536


def _settings_text(absolute):
    """A small settings file's text as its program reads it, through links:
    ("", True) if it doesn't exist; (None, False) if it exists but can't be
    read whole."""
    resolved, risk = resolve_links(absolute)
    if risk:
        return None, False
    try:
        if not os.path.lexists(path(resolved)):
            return "", True
        if os.stat(path(resolved)).st_size > SUDO_SETTINGS_BYTES:
            return None, False
    except OSError:
        return None, False
    text = read_small(resolved, SUDO_SETTINGS_BYTES)
    return text, text is not None


def sudo_logs_input(line):
    """Whether one sudoers line turns input logging on."""
    if _SUDO_COMMENT_LINE.match(line):
        return False
    if _SUDO_INPUT_TAG.search(line):
        return True
    return any(_sudo_input_flag_on(line, m.start()) for m in _SUDO_INPUT_WORD.finditer(line))


def _sudo_input_flag_on(line, at):
    r"""Whether the flag at `at` is set, as `(?<![\w!])(!*)\s*` before it found: an
    even number of "!" (none included) after something that isn't a word's. Looked
    for back from the flag, over blanks and "!" only, so each part of the line is
    read once (that pattern searched from each blank of a long run of them read
    the rest of the run each time: GHSA-385g-frwq-wq4j)."""
    blanks = at
    while blanks and line[blanks - 1].isspace():
        blanks -= 1
    bangs = blanks
    while bangs and line[bangs - 1] == "!":
        bangs -= 1
    before = line[bangs - 1] if bangs else ""
    if not (before.isalnum() or before == "_"):  # \w: a letter, a digit or "_"
        return (blanks - bangs) % 2 == 0
    # After a word, only from a blank on, with no "!" taken.
    return blanks < at


# Local, fully qualified (scanner@corp.example.com) and domain (CORP\scanner)
# account names; never one sudo could take for an option.
_SUDO_ACCOUNT = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.@\\$-]{0,255}$")
# A pack's version folder pattern, walked first in web roots (plan A.2).
WEB_FIRST = re.compile(r"[A-Za-z0-9._-]{1,62}\*")
_SUDO_LIST_OPTION = re.compile(r"[\s,:]")
# sudo settings that make a look-up leave more traces (mail the
# administrators, send the event to a log server): no look-up then.
_SUDO_LOOKUP_NOISY = re.compile(r"(?<![!\w])(?:mail_always|mail_all_cmnds|log_servers)\b")
SSSD_SUDO_PIPE = "/var/lib/sss/pipes/sudo"
SSSD_PID_FILES = ("/run/sssd.pid", "/var/run/sssd.pid")


def sssd_answering():
    """Whether SSSD's sudo responder can answer: its socket exists and the
    process its pid file names is alive. If it can't, sudo quietly lists
    only the files' rules, which proves nothing about the directory's."""
    try:
        if not stat.S_ISSOCK(os.lstat(path(SSSD_SUDO_PIPE)).st_mode):
            return False
    except OSError:
        return False
    for pid_file in SSSD_PID_FILES:
        text = (read_small(pid_file, 64) or "").strip()
        if text.isdigit() and os.path.isdir(path(f"/proc/{int(text)}")):
            return True
    return False


def sudo_directory_lookup(run, sources):
    """Whether sudo logs the input of the account that ran the collector,
    asked of sudo itself (`sudo -n -ll -U <account>`), so rules it takes
    from a directory count too: ("on" | "off" | why it can't be told, the
    command's argv and executable hash). "off" needs proof the directory
    answered: SSSD's responder running (for sss), a listed LDAP role (for
    ldap), and no warning from sudo. It holds as of the look-up: directory
    rules can change between collections. sudo records the look-up in the
    authentication log."""
    account = os.environ.get("SUDO_USER", "")
    if not _SUDO_ACCOUNT.match(account):
        return "not run under sudo by a named account", None
    ran = capture_command(run, "sudo", ["-n", "-ll", "-U", account])
    trail = {k: ran[k] for k in ("argv", "executable_sha256") if k in ran}
    if "failed" in ran:
        return f"lookup failed: {ran['failed']}", trail or None
    if ran["output_cut"]:  # (stopped once enough was read: its status says nothing)
        return "lookup failed: listing too long to read whole", trail
    if ran["status"] != 0:
        return f"lookup failed: exit status {ran['status']}", trail
    if ran["stderr"].strip():
        return "lookup failed: sudo warned while listing", trail
    text = ran["output"].decode("utf-8", "replace")
    verdict = sudo_list_logs_input(text)
    if verdict != "off":
        return verdict, trail
    if "sss" in sources and not sssd_answering():
        return "lookup failed: SSSD's sudo responder isn't running", trail
    if "ldap" in sources and "LDAP Role:" not in text:
        return "lookup failed: no rule came from LDAP", trail
    return verdict, trail


def sudo_list_logs_input(text):
    """From `sudo -ll`'s listing: "on" if its defaults or a rule's options
    log input, "off" if not, or why the listing can't be read. sudo leaves
    the defaults' header out when none match, and sudo-rs (Ubuntu 26.04),
    which has no input logging, always does; a listing for an account
    with no rules can't be read."""
    if "Matching Defaults entries for" not in text and "may run the following commands" not in text:
        return "lookup failed: not a sudo listing"
    words = set(_SUDO_LIST_OPTION.split(text))
    return "on" if words & {"log_input", "log_stdin", "LOG_INPUT"} else "off"


def sudo_input_logging(texts, complete, run=None):
    """Whether sudo writes its input to disk, from every sudoers file's text
    (`complete`: all of them read whole), sudo.conf's plugins and where
    nsswitch.conf says rules come from. "off" only when sure. Where rules
    may also come from a directory, sudo itself is asked (with `run`)."""
    logged = any(sudo_logs_input(line) for text in texts for line in text.splitlines())
    plugins, redirected = [], False
    conf, readable = _settings_text("/etc/sudo.conf")
    complete = complete and readable
    for line in (conf or "").splitlines():
        words = line.split("#", 1)[0].split()
        if len(words) >= 2 and words[0].lower() == "plugin":
            plugins.append(words[1])
            # Arguments can point sudoers elsewhere (sudoers_file=, ldap_conf=).
            redirected = redirected or len(words) > 3
    unknown = sorted(set(plugins) - SUDO_PLUGINS_KNOWN)
    sources = []
    nss, readable = _settings_text("/etc/nsswitch.conf")
    complete = complete and readable
    for line in (nss or "").splitlines():
        match = _NSS_SUDOERS.match(line.split("#", 1)[0])
        if match:
            sources = match.group(1).split()
    elsewhere = [s for s in sources if s != "files" and not s.startswith("[")]
    lookup = trail = None
    if logged or unknown:
        state = "on"
    elif complete and not redirected and not elsewhere:
        state = "off"
    elif complete and not redirected and run is not None:
        noisy = any(
            _SUDO_LOOKUP_NOISY.search(line)
            for text in texts
            for line in text.splitlines()
            if not _SUDO_COMMENT_LINE.match(line)
        )
        if noisy:
            lookup = "not looked up: sudo would mail or forward the look-up"
        else:
            lookup, trail = sudo_directory_lookup(run, elsewhere)
        state = lookup if lookup in ("on", "off") else "unknown"
    else:
        state = "unknown"
    found = {
        "state": state,
        "sudoers_complete": complete,
        "plugins": plugins,
        "plugin_arguments": redirected,
        "rules_also_from": elsewhere,
    }
    if lookup is not None:
        found["directory_lookup"] = lookup
        if trail:
            found["lookup_command"] = trail
    return found


def module_sudoers(run):
    """/etc/sudoers and everything it includes, masked; and whether sudo
    logs its input (the controller sends the mail key only where it
    doesn't)."""
    module = "sudoers"
    seen = set()
    pending = [("/etc/sudoers", 0)]
    texts, complete = [], True
    while pending:
        run.check_time()
        absolute, depth = pending.pop(0)
        if absolute in seen:
            continue
        seen.add(absolute)
        sent = send_config_file(run, module, absolute)
        if sent is None:
            # A missing include is missing for sudo too; a missing
            # /etc/sudoers means sudo reads its rules from elsewhere.
            missing = not os.path.lexists(path(absolute))
            complete = complete and missing and absolute != "/etc/sudoers"
            continue
        text = read_config_text(run, module, sent)
        texts.append(text)
        try:
            if os.stat(path(sent)).st_size > CONFIG_FILE_BYTES:
                complete = False
        except OSError:
            complete = False
        for line in text.splitlines():
            match = to_line_end(_SUDO_INCLUDE, line, blank=True)
            if not match:
                continue
            target = _sudo_include_path(match[1], absolute)
            if depth + 1 > MAX_INCLUDE_DEPTH:
                complete = False
                run.stream.record(
                    module, "include_not_followed", {"path": target, "reason": "depth"}
                )
                continue
            if match[0] == "include":
                pending.append((target, depth + 1))
                continue
            directory, risk = resolve_links(target)
            if risk:
                complete = False
                run.stream.record(module, "not_examined", {"path": target, "reason": risk})
                continue
            try:
                names, listing_cut = list_directory(directory, MAX_DIR_FILES, run)
            except OSError as exc:
                complete = complete and isinstance(exc, FileNotFoundError)
                run.stream.record(
                    module, "include_dir", {"path": target, "from": absolute, "error": str(exc)}
                )
                continue
            complete = complete and not listing_cut
            run.stream.record(
                module,
                "include_dir",
                {
                    "path": target,
                    "from": absolute,
                    "files": [{"name": n, "sudo_reads": _sudo_reads(n)} for n in names],
                    "truncated": listing_cut,
                },
            )
            # Every file is sent, including those sudo skips: evidence either way.
            pending.extend((_join(target, n), depth + 1) for n in names[:MAX_DIR_FILES])
    run.stream.record(module, "sudo_input_logging", sudo_input_logging(texts, complete, run))


# Who the home_text opt-in's "privileged" setting covers (policy §7: root,
# service accounts and accounts with administrator rights).
ADMIN_GROUPS = ("sudo", "wheel", "admin")
_SUDO_NOT_A_RULE = re.compile(r"^\s*(?:Defaults|Host_Alias|Runas_Alias|Cmnd_Alias|Cmd_Alias)\b")
_SUDO_USER_ALIAS = re.compile(r"^\s*User_Alias\s+(.*)$")
_SUDO_NAME = r'(?:"[^"\n]*"|\\.|[^\s,\\"])+'
_SUDO_RULE_USERS = re.compile(
    r"^\s*((?:" + _SUDO_NAME + r"\s*,\s*)*" + _SUDO_NAME + r")\s+\S[^=]*="
)


def sudo_rule_users(line):
    """_SUDO_RULE_USERS matched on the line up to its last "=": a match ends at an
    "=", so none is lost. Each user the list gives back read on to the line's end
    looking for an "=" past the last one, a square of a long list
    (GHSA-385g-frwq-wq4j); up to it, the first "=" ends the search."""
    return _SUDO_RULE_USERS.match(line, 0, line.rfind("=") + 1)


def _sudo_tokens(text):
    """A sudoers list split at commas outside double quotes, each entry with
    its quotes and backslash escapes removed: "bob", domain\\ admins."""
    tokens, current, quoted, escaped = [], [], False, False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            tokens.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    tokens.append("".join(current).strip())
    return [token for token in tokens if token]


def sudo_grantees(run):
    """Users and groups that sudoers rules grant rights to, read the way
    sudo reads them (includes followed, User_Alias expanded): (user names,
    group names, uids, gids, everyone). Read for names only; nothing of it
    is sent. Negated entries are ignored (they take rights away)."""
    users, groups, uids, gids = set(), set(), set(), set()
    aliases, rule_tokens = {}, []
    seen, pending = set(), [("/etc/sudoers", 0)]
    while pending and not run.out_of_time():
        absolute, depth = pending.pop(0)
        if absolute in seen or depth > MAX_INCLUDE_DEPTH:
            continue
        seen.add(absolute)
        resolved, risk = resolve_links(absolute)
        if risk:
            continue
        text = read_small(resolved, CONFIG_FILE_BYTES) or ""
        text = re.sub(r"\\\n", " ", text)  # continued lines
        for line in text.splitlines():
            include = to_line_end(_SUDO_INCLUDE, line, blank=True)
            if include:
                target = _sudo_include_path(include[1], absolute)
                if include[0] == "include":
                    pending.append((target, depth + 1))
                    continue
                directory, risk = resolve_links(target)
                if risk:
                    continue
                try:
                    names, _ = list_directory(directory, MAX_DIR_FILES, run)
                except OSError:
                    continue
                pending.extend((_join(target, n), depth + 1) for n in names if _sudo_reads(n))
                continue
            line = re.sub(r"(?<!\\)#(?![0-9]).*$", "", line)  # "#1001" is a uid
            alias = _SUDO_USER_ALIAS.match(line)
            if alias:
                for definition in alias.group(1).split(":"):
                    name, _, members = definition.partition("=")
                    aliases[name.strip()] = _sudo_tokens(members)
                continue
            if _SUDO_NOT_A_RULE.match(line):
                continue
            rule = sudo_rule_users(line)
            if rule:
                rule_tokens.extend(_sudo_tokens(rule.group(1)))
    everyone = False
    expanded, stack = set(), list(rule_tokens)
    while stack:
        token = stack.pop()
        if not token or token.startswith("!") or token in expanded:
            continue
        expanded.add(token)
        if token in aliases:
            stack.extend(aliases[token])
        elif token == "ALL":  # noqa: S105 - sudo's keyword, not a password
            everyone = True
        elif token.startswith("%#") and token[2:].isdigit():
            gids.add(int(token[2:]))
        elif token.startswith("%:"):
            groups.add(token[2:])
        elif token.startswith("%"):
            groups.add(token[1:])
        elif token.startswith("#") and token[1:].isdigit():
            uids.add(int(token[1:]))
        elif not token.startswith("+"):  # netgroups aren't resolved
            users.add(token)
    return users, groups, uids, gids, everyone


def _login_defs_uid_range():
    """(UID_MIN, UID_MAX) from /etc/login.defs: outside it, an account is
    a system (service) account."""
    values = {"UID_MIN": 1000, "UID_MAX": 60000}
    for line in (read_small("/etc/login.defs") or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in values and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    return values["UID_MIN"], values["UID_MAX"]


def _short_names(name):
    """A user name and its short forms: alice@corp.example and CORP\\alice
    are alice too."""
    return {name, name.split("@", 1)[0], name.rsplit("\\", 1)[-1]}


def privileged_accounts(run, accounts):
    """The accounts the opt-in's "privileged" setting covers, as (local
    account names, names from sudoers for homes without a local account):
    UID 0; service accounts (UIDs outside login.defs' range for people);
    members of the sudo, wheel or admin groups; and users and local groups
    sudoers grants rights to. A domain group's members can't be seen
    without asking the directory, which the collector never does."""
    uid_min, uid_max = _login_defs_uid_range()
    users, groups, uids, gids, everyone = sudo_grantees(run)
    text, _ = read_whole_lines("/etc/group", ACCOUNT_FILE_BYTES)
    admin_gids, members = set(gids), set()
    for line in (text or "").splitlines():
        fields = line.split(":")
        if len(fields) != 4:
            continue
        if fields[0] in ADMIN_GROUPS or fields[0] in groups or _days(fields[2]) in gids:
            admin_gids.add(_days(fields[2]))
            members.update(m for m in fields[3].split(",") if m)
    # Short forms (alice for alice@corp.example) are only for homes with no
    # local account; a local account must be named exactly.
    # Domain users listed in a local admin group count the same way.
    sudo_names = set()
    for user in users | members:
        sudo_names |= _short_names(user)
    names = set()
    for account in accounts:
        uid = account["uid"]
        if (
            everyone
            or (uid is not None and (uid == 0 or uid < uid_min or uid > uid_max or uid in uids))
            or account["gid"] in admin_gids
            or account["name"] in members
            or account["name"] in users
        ):
            names.add(account["name"])
    return names, (sudo_names | ({"ALL"} if everyone else set()))


def covers_home(home, privileged, sudo_names):
    """Whether "privileged" covers this home: one of its accounts is, or, for
    a home with no local account (a domain user's), sudoers names a user
    whose name is the home's directory name (or grants everyone)."""
    if set(home["accounts"]) & privileged:
        return True
    if home["source"] == "directory":
        return "ALL" in sudo_names or home["home"].rstrip("/").rsplit("/", 1)[-1] in sudo_names
    return False


# --- SSH ------------------------------------------------------------------------------

_SSH_KEY_TYPE = re.compile(
    r"^(?:(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp(?:256|384|521))"
    r"(?:-cert-v01@openssh\.com)?"
    r"|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)(?:-cert-v01)?@openssh\.com)$"
)
# Public-key fields after the nonce in a certificate, by plain key type
# (OpenSSH PROTOCOL.certkeys): what the plain key's blob is rebuilt from.
_CERT_KEY_FIELDS = {
    "ssh-rsa": 2,
    "ssh-dss": 4,
    "ecdsa-sha2-nistp256": 2,
    "ecdsa-sha2-nistp384": 2,
    "ecdsa-sha2-nistp521": 2,
    "ssh-ed25519": 1,
    "sk-ecdsa-sha2-nistp256@openssh.com": 3,
    "sk-ssh-ed25519@openssh.com": 2,
}
# Options sshd accepts in authorized_keys; a line with any other is ignored.
SSH_KEY_OPTIONS = frozenset(
    "agent-forwarding cert-authority command environment expiry-time from"
    " no-agent-forwarding no-port-forwarding no-pty no-touch-required no-user-rc"
    " no-x11-forwarding permitlisten permitopen port-forwarding principals pty restrict"
    " tunnel user-rc verify-required x11-forwarding".split()
)
# environment= variables whose values a check needs: loader and interpreter
# hooks an attacker would set, and a few harmless ones. Any other variable
# is sent as its name and value length only — its value could be anything,
# a secret included, and no pattern can tell.
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SSH_ENV_VALUES_SENT = frozenset(
    "LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT PATH PYTHONPATH PYTHONSTARTUP PERL5LIB PERL5OPT"
    " RUBYOPT RUBYLIB NODE_OPTIONS BASH_ENV ENV PROMPT_COMMAND HOME SHELL LANG LC_ALL TZ".split()
)
DEFAULT_AUTHORIZED_KEYS = (".ssh/authorized_keys", ".ssh/authorized_keys2")
MAX_KEY_FILE_BYTES = 1024 * 1024


def _split_token(text):
    """The first whitespace-delimited token, treating "quoted strings" (with
    backslash escapes) as part of it, and the rest of the text."""
    quoted, escaped = False, False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\" and quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char in " \t" and not quoted:
            return text[:index], text[index:].lstrip(" \t")
    return text, ""


def _mask_str(text):
    return mask_text(text.encode("utf-8"))[0].decode("utf-8", "replace")


def ssh_key_options(options):
    """authorized_keys options as a list of {"name", "value"}, each value
    decoded as sshd decodes it and only then masked, so a quoted secret
    can't leave a fragment behind. An option sshd doesn't know (which makes
    it ignore the line) is masked and marked "known": false."""
    items, current, quoted, escaped = [], "", False, False
    for char in options + ",":
        if escaped:
            escaped = False
        elif char == "\\" and quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            items.append(current)
            current = ""
            continue
        current += char
    result = []
    for item in items:
        if not item:
            continue
        name, has_value, value = item.partition("=")
        name = name.strip().lower()
        if name not in SSH_KEY_OPTIONS:
            # sshd ignores the line; nothing of an unknown option is sent.
            result.append({"known": False, "length": len(item)})
            continue
        option = {"name": name}
        if has_value:
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1].replace('\\"', '"')  # sshd's only escape
            if name != "environment":
                option["value"] = _mask_str(value)
            else:
                variable, _, setting = value.partition("=")
                if not _ENV_NAME.match(variable):
                    variable, setting = None, value  # malformed: send nothing of it
                option["variable"] = _mask_str(variable) if variable else None
                if variable in SSH_ENV_VALUES_SENT:
                    option["value"] = _mask_str(setting)
                else:
                    option["value_length"] = len(setting)
        result.append(option)
    return result


def _ssh_string_end(blob, start):
    """End of the length-prefixed string at `start`; ValueError if it overruns."""
    if start + 4 > len(blob):
        raise ValueError("truncated")
    end = start + 4 + int.from_bytes(blob[start : start + 4], "big")
    if end > len(blob):
        raise ValueError("truncated")
    return end


def _plain_key_complete(blob, key_type):
    """Whether a plain key blob holds exactly its type's public-key fields."""
    count = dict(_CERT_KEY_FIELDS, **{"ssh-ed448": 1}).get(key_type)
    if count is None:
        return False
    try:
        position = _ssh_string_end(blob, 0)
        for _ in range(count):
            position = _ssh_string_end(blob, position)
    except ValueError:
        return False
    return position == len(blob)


def plain_key_blob(blob, cert_type):
    """The plain public key inside a certificate, which is what OpenSSH
    fingerprints (`ssh-keygen -l`, sshd's logs). None if it can't be read."""
    if cert_type.startswith("sk-"):  # the plain type keeps its @openssh.com
        plain = cert_type.replace("-cert-v01", "")
    else:
        plain = cert_type.replace("-cert-v01@openssh.com", "")
    count = _CERT_KEY_FIELDS.get(plain)
    if count is None:
        return None
    try:
        position = _ssh_string_end(blob, 0)  # the certificate type
        position = _ssh_string_end(blob, position)  # the nonce
        start = position
        for _ in range(count):
            position = _ssh_string_end(blob, position)
    except ValueError:
        return None
    name = plain.encode("ascii")
    return len(name).to_bytes(4, "big") + name + blob[start:position]


def parse_authorized_key(line):
    """One authorized_keys line as facts: key type, SHA-256 fingerprint (as
    sshd logs it), options and comment. None if it isn't a public key line.
    The key itself is never returned."""
    first, rest = _split_token(line.strip())
    options = None
    if not _SSH_KEY_TYPE.match(first):
        options = first
        first, rest = _split_token(rest)
        if not _SSH_KEY_TYPE.match(first):
            return None
    blob_text, comment = _split_token(rest)
    try:
        blob = base64.b64decode(blob_text, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(blob) < 4:
        return None
    length = int.from_bytes(blob[:4], "big")
    if length > len(blob) - 4:
        return None
    embedded = blob[4 : 4 + length].decode("ascii", errors="replace")
    if not _SSH_KEY_TYPE.match(embedded):
        return None  # not a key inside: never echo what it holds
    certificate = "-cert-v01" in embedded
    key_blob = plain_key_blob(blob, embedded) if certificate else blob
    if key_blob is None or (not certificate and not _plain_key_complete(blob, embedded)):
        return None
    fingerprint = base64.b64encode(hashlib.sha256(key_blob).digest()).decode("ascii").rstrip("=")
    key = {"type": first, "fingerprint": "SHA256:" + fingerprint, "key_bytes": len(blob)}
    if certificate:
        key["certificate"] = True  # fingerprint of the key inside, as OpenSSH gives it
    if embedded != first:
        key["embedded_type"] = embedded  # the line's type and the key's disagree
    if options is not None:
        key["options"] = ssh_key_options(options)
    comment = comment.strip()
    if comment:
        key["comment"] = _mask_str(comment)
    return key


def _expand_key_path(pattern, account):
    """An AuthorizedKeysFile pattern for one account, or None if it uses a
    token this collector doesn't know."""
    out, index = [], 0
    while index < len(pattern):
        char = pattern[index]
        if char == "%" and index + 1 < len(pattern):
            letter = pattern[index + 1]
            value = {"%": "%", "h": account["home"], "u": account["name"]}.get(letter)
            if letter == "h" and not account["home"]:
                return None
            if letter == "U":
                value = str(account["uid"])
            if value is None:
                return None
            out.append(value)
            index += 2
            continue
        out.append(char)
        index += 1
    expanded = "".join(out)
    if expanded.startswith("~/"):
        expanded = _join(account["home"], expanded[2:])
    if not expanded.startswith("/"):
        expanded = _join(account["home"], expanded)
    return expanded


def links_on_path(absolute):
    """Every symbolic link among the components of `absolute`, the last one
    included, as {"path", "target"} dicts in order from the root."""
    links, current = [], ""
    for part in absolute.strip("/").split("/"):
        current += "/" + part
        try:
            if stat.S_ISLNK(os.lstat(path(current)).st_mode):
                links.append({"path": current, "target": os.readlink(path(current))})
        except OSError:
            break
    return links


def send_authorized_keys(run, module, account, absolute, extra=None):
    """Facts about one authorized_keys file: the file, then one record per key.

    Symbolic links are followed, as sshd follows them: a key reached through
    a link grants access like any other, so it must be listed. The links are
    recorded. Following them is safe because nothing but public keys'
    fingerprints, options and comments is ever taken from the file."""
    record = run.stream.record
    # Every candidate is resolved and mount-checked first, link or not: a
    # plain file on a network file system must not be opened either.
    target, risk = resolve_links(absolute)
    if risk:
        record(
            module, "not_examined", {"account": account["name"], "path": absolute, "reason": risk}
        )
        return
    links = links_on_path(absolute)
    if links:
        record(
            module,
            "authorized_keys_link",
            {"account": account["name"], "path": absolute, "resolved": target, "links": links},
        )
        if target is None:
            return
    try:
        raw, info = open_regular_file(target)
    except (OSError, ValueError) as exc:
        details = describe_unreadable(target)
        details.update({"account": account["name"], "reason": str(exc)})
        record(module, "unreadable_file", details)
        return
    with raw:
        refusal = run.refusal(target, info, key_file=True)
        if refusal:
            details = describe_unreadable(target)
            details.update({"account": account["name"], "reason": refusal})
            record(module, "unreadable_file", details)
            return
        try:
            data = raw.read(MAX_KEY_FILE_BYTES + 1)
        except OSError as exc:
            record(module, "unreadable_file", {"path": absolute, "reason": str(exc)})
            return
    truncated = len(data) > MAX_KEY_FILE_BYTES
    if truncated:
        # Whole lines only: an unfinished one might not mask correctly.
        data = data[: data.rfind(b"\n", 0, MAX_KEY_FILE_BYTES) + 1]
    keys, not_keys = 0, []
    for number, line in enumerate(data.splitlines(), 1):
        text = line.decode("utf-8", errors="replace")
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        key = parse_authorized_key(text)
        if key is None:
            not_keys.append(number)  # line numbers only: it could be anything
            continue
        key.update({"account": account["name"], "path": absolute, "line": number})
        key.update(extra or {})
        if target != absolute:
            key["resolved"] = target
        record(module, "authorized_key", key)
        keys += 1
    facts = file_meta(info, None)
    del facts["compressed"]
    facts.update(
        {
            "account": account["name"],
            "path": absolute,
            "resolved": target,
            "keys": keys,
            "lines_not_keys": not_keys,
            "truncated": truncated,
        }
    )
    facts.update(extra or {})
    record(module, "authorized_keys_file", facts)


class SshdConfig:
    """Reads sshd_config as sshd does: Include lines are expanded in place,
    the first global AuthorizedKeysFile wins, and a Match block lasts to the
    next Match line or the end of its file. Every file read is sent."""

    def __init__(self, run, module):
        self.run, self.module = run, module
        self.sent = {}  # path → the path actually sent (links resolved), or None
        self.global_keys = None  # None: not set, so sshd's defaults apply
        self.match_keys = []

    def read(self, absolute, depth, in_match):
        self.run.check_time()
        if depth > MAX_INCLUDE_DEPTH:
            self.run.stream.record(
                self.module, "include_not_followed", {"path": absolute, "reason": "depth"}
            )
            return
        # Each file is sent once; one included twice is still read again in
        # its new place, as sshd would.
        if absolute not in self.sent:
            self.sent[absolute] = send_config_file(self.run, self.module, absolute)
        if self.sent[absolute] is None:
            return
        text = read_config_text(self.run, self.module, self.sent[absolute])
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = re.split(r"[\s=]+", stripped, maxsplit=1)
            keyword = parts[0].lower()
            try:
                args = shlex.split(parts[1], comments=True) if len(parts) == 2 else []
            except ValueError:
                args = parts[1].split()
            if keyword == "match":
                in_match = True
            elif keyword == "include":
                for pattern in args:
                    if not pattern.startswith("/"):
                        pattern = "/etc/ssh/" + pattern
                    skipped = []
                    for match in glob_absolute(pattern, skipped, self.run):
                        self.read(match, depth + 1, in_match)
                    for gap in skipped:
                        self.run.stream.record(self.module, "not_examined", gap)
            elif keyword == "authorizedkeysfile" and args:
                if in_match:
                    self.match_keys.extend(a for a in args if a not in self.match_keys)
                elif self.global_keys is None:
                    self.global_keys = args


def module_ssh(run):
    """sshd_config and its includes (masked), and every account's authorized
    keys as fingerprints, options and comments — never the keys themselves."""
    module = "ssh"
    config = SshdConfig(run, module)
    config.read("/etc/ssh/sshd_config", 0, False)
    if config.global_keys is None:
        global_patterns = list(DEFAULT_AUTHORIZED_KEYS)
    else:
        global_patterns = [p for p in config.global_keys if p.lower() != "none"]
    patterns = list(global_patterns)
    for value in config.match_keys:
        if value.lower() != "none" and value not in patterns:
            patterns.append(value)
    run.stream.record(
        module,
        "authorized_keys_locations",
        {
            "patterns": patterns,
            "global": global_patterns,
            "global_set": config.global_keys is not None,
            # Locations set inside Match blocks apply only to some logins;
            # their keys are collected too, since any of them may be used.
            "match": config.match_keys,
        },
    )

    accounts, _ = read_accounts()
    if accounts is None:
        raise OSError("/etc/passwd could not be read")
    if ACCOUNTS_TRUNCATED:  # some accounts' keys may not have been looked at
        run.stream.record(
            module, "incomplete_file", {"path": "/etc/passwd", "read_bytes": ACCOUNT_FILE_BYTES}
        )
    homes, summary = discover_homes(accounts, run)
    # The search's coverage matters here too: a cut-short search means some
    # domain users' keys may not have been looked at.
    run.stream.record(module, "homes", summary)
    owners = []  # (account-like dict, extra fields for its records)
    owners.extend((account, None) for account in accounts)
    for home in homes:
        if home.get("skipped"):
            continue
        ssh_dir = path_facts(_join(home["home"], ".ssh"))
        if ssh_dir is not None:
            ssh_dir["accounts"] = home["accounts"]
            if home["source"] == "directory":
                ssh_dir.update({"home_source": "directory", "owner_uid": home["owner_uid"]})
            run.stream.record(module, "ssh_dir", ssh_dir)
        if home["source"] == "directory":
            # A home with no local account (a domain user's): its name is
            # unknown, so only locations that don't need one apply.
            unlisted = {"name": None, "home": home["home"], "uid": home["owner_uid"]}
            extra = {
                "home_source": "directory",
                "home": home["home"],
                "owner_uid": home["owner_uid"],
            }
            owners.append((unlisted, extra))

    read = set()
    for account, extra in owners:
        run.check_time()
        candidates = []
        for pattern in patterns:
            expanded = _expand_key_path(pattern, account)
            if expanded is not None and expanded not in candidates:
                candidates.append(expanded)
        for candidate in candidates:
            _, risk = resolve_links(candidate)
            if risk:
                run.stream.record(
                    module,
                    "not_examined",
                    {"account": account["name"], "path": candidate, "reason": risk},
                )
                continue
            if not os.path.lexists(path(candidate)):  # safe: resolution passed the checks
                continue
            read.add(candidate)
            send_authorized_keys(run, module, account, candidate, extra)

    # Absolute per-user locations (/etc/ssh/keys/%u): files there that no
    # local account accounts for may belong to domain users; list them too.
    for pattern in patterns:
        if not pattern.startswith("/") or not re.search(r"%[uU]", pattern):
            continue
        template = pattern.replace("%%", "\0")
        if re.search(r"%[^uU]", template):
            continue
        wildcard = re.sub(r"%[uU]", "*", template).replace("\0", "%")
        skipped = []
        matches = glob_absolute(wildcard, skipped, run)
        for gap in skipped:
            run.stream.record(module, "not_examined", gap)
        for candidate in matches:
            if candidate not in read:
                run.check_time()
                read.add(candidate)
                nobody = {"name": None, "home": "", "uid": None}
                send_authorized_keys(run, module, nobody, candidate, {"unattributed": True})


# --- PAM ----------------------------------------------------------------------------

# Where a PAM module directory is once links are followed: /usr/lib64/security,
# /usr/lib/x86_64-linux-gnu/security (or /lib... on a system without merged /usr).
PAM_DIR = re.compile(r"/(?:usr/)?(?:lib64|lib(?:/[^/]+)?)/security")
PAM_MODULE_DIRS = (
    "/usr/lib64/security",
    "/usr/lib/security",
    "/usr/lib/*/security",
    "/lib64/security",
    "/lib/security",
    "/lib/*/security",
)


AUTHSELECT_CONF = "/etc/authselect/authselect.conf"
# Where Linux-PAM reads a service's file (or an included stack) that /etc/pam.d lacks: the
# distribution's folder, and openSUSE's vendor folder.
PAM_VENDOR_DIRS = ("/usr/lib/pam.d", "/usr/etc/pam.d")
# The operator's own maps, which authselect merges into the nsswitch.conf it writes (P.5b).
AUTHSELECT_USER_NSSWITCH = "/etc/authselect/user-nsswitch.conf"


def module_pam(run):
    """PAM configuration (masked) and a hashed listing of the PAM module
    directories, so an added or replaced module shows."""
    module = "pam"
    names = []
    if path_facts("/etc/pam.conf") is not None:
        names.append("/etc/pam.conf")
    # authselect's profile and features (#250): what its generated PAM and nsswitch files are
    # made from, so a change of features shows, and the files can be rebuilt from its package.
    authselect = path_facts(AUTHSELECT_CONF) is not None
    if authselect:
        names.append(AUTHSELECT_CONF)
    user_nsswitch = path_facts(AUTHSELECT_USER_NSSWITCH) is not None
    pam_dir, risk = resolve_links("/etc/pam.d")
    listing_cut = False
    try:
        if risk:
            raise UnsafePath("/etc/pam.d", risk)
        entries, listing_cut = list_directory(pam_dir, MAX_DIR_FILES, run)
    except UnsafePath as exc:
        run.stream.record(module, "not_examined", {"path": "/etc/pam.d", "reason": exc.reason})
        entries = []
    except OSError as exc:
        run.stream.record(module, "unreadable_file", {"path": "/etc/pam.d", "reason": str(exc)})
        entries = []
    names.extend("/etc/pam.d/" + name for name in entries[:MAX_DIR_FILES])
    run.stream.record(
        module,
        "config_dir",
        # Whether authselect.conf was looked for (and found): a baseline from a collector
        # that never looked can't say it was absent then (#262's review).
        {"path": "/etc/pam.d", "entries": len(entries), "truncated": listing_cut,
         "authselect_conf": authselect, "user_nsswitch": user_nsswitch,
         # Where the folder really is, when it's a link: the files are read there.
         **({"resolved": pam_dir} if pam_dir and pam_dir != "/etc/pam.d" else {})},
    )  # fmt: skip
    for absolute in names:
        run.check_time()
        send_config_file(run, module, absolute)
    for folder in PAM_VENDOR_DIRS:
        run.check_time()
        record_pam_vendor_dir(run, module, folder)
    record_pam_access(run, module, names)
    if user_nsswitch:
        # Its database lines as they are, as for nsswitch.conf (nsswitch_line).
        run.check_time()
        send_config_file(run, module, AUTHSELECT_USER_NSSWITCH, transform=nsswitch_line)

    seen = set()
    for pattern in PAM_MODULE_DIRS:
        skipped = []
        matches = glob_absolute(pattern, skipped, run)
        for gap in skipped:
            run.stream.record(module, "not_examined", gap)
        for found in matches:
            # Walk the real directory: Walk never follows a link at its top,
            # and the inode seen must be the one walked.
            directory, risk = resolve_links(found)
            if risk:
                run.stream.record(module, "not_examined", {"path": found, "reason": risk})
                continue
            if not PAM_DIR.fullmatch(directory):
                # A module directory that leads somewhere else (itself or a
                # directory above it a link): its files are listed under the
                # other place, so the controller is told where (#226).
                run.stream.record(
                    module, "module_dir_elsewhere", {"path": found, "target": directory}
                )
            try:
                info = os.lstat(path(directory))
            except OSError:
                continue
            if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) in seen:
                continue  # /lib is often a link to /usr/lib: list each directory once
            seen.add((info.st_dev, info.st_ino))
            walk = Walk(
                run, directory, max_depth=2, max_entries=5000, hash_bytes=8 << 20, hash_files="all"
            )
            for entry in walk:
                run.stream.record(module, "module_file", entry)
            run.stream.record(module, "walk_summary", walk.summary())
            run.check_time()


def record_pam_access(run, module, names):
    """Who can change PAM's settings beside what each file's own mode says: the folders they are
    in (whoever can write one can replace its files), and the files with an access list."""
    files = list(names)
    for folder in PAM_VENDOR_DIRS:
        try:
            files += [_join(folder, name) for name in list_directory(folder, MAX_DIR_FILES, run)[0]]
        except OSError:
            continue
    folders, listed = {"/etc/pam.d", *PAM_VENDOR_DIRS}, []
    for absolute in files:
        run.check_time()
        real, risk = resolve_links(absolute)
        if risk or not real:
            continue
        folders.add(real.rsplit("/", 1)[0] or "/")
        if has_access_list(real):
            listed.append(masked(real)[0])
    listed = sorted(set(listed))
    if listed:
        run.stream.record(module, "access_lists", {"paths": listed[:200]})
    # PAM's own first: links in them can lead to any number of others.
    own = ["/etc/pam.d", *PAM_VENDOR_DIRS]
    folders = own + sorted(folders.difference(own))
    if len(listed) > 200 or len(folders) > 100:
        run.stream.record(
            module,
            "not_examined",
            {"path": "/etc/pam.d", "reason": "it leads to more folders than are looked at"},
        )
    done = set()
    for folder in folders[:100]:
        real, risk = resolve_links(folder)
        try:
            info = None if risk or not real or real in done else os.lstat(path(real))
        except OSError:
            info = None
        if info is None or not stat.S_ISDIR(info.st_mode):
            continue
        done.add(real)
        run.stream.record(
            module,
            "pam_folder",
            {"path": masked(real)[0], "mode": f"{stat.S_IMODE(info.st_mode):04o}",
             "uid": info.st_uid, "gid": info.st_gid, "access_list": has_access_list(real)},
        )  # fmt: skip


def record_pam_vendor_dir(run, module, folder):
    """A folder Linux-PAM falls back to for a service or stack /etc/pam.d lacks: each file
    read as /etc/pam.d's are, and a record that it was looked in (whether there or not), so
    the controller can tell a file first looked at from one added."""
    if folder == "/usr/etc/pam.d" and path_facts("/run/ostree-booted") is not None:
        # ostree keeps /etc's defaults in /usr/etc: not a folder Linux-PAM reads there.
        run.stream.record(module, "vendor_dir", {"path": folder, "present": False, "ostree": True})
        return
    real, risk = resolve_links(folder)
    if not risk and real is not None and real != folder and path_facts(real) is not None:
        # PAM reads it there: not followed, so it shows (#285). Not a folder that isn't there
        # under a parent that is a link (resolve_links joins what's missing onto it).
        risk = "a link to " + real
    if risk:
        run.stream.record(module, "not_examined", {"path": folder, "reason": risk})
        run.stream.record(module, "vendor_dir", {"path": folder, "present": None})
        return
    try:
        there = real is not None and os.path.isdir(path(real))
    except OSError:  # a mount changed under it (UnsafePath)
        run.stream.record(module, "vendor_dir", {"path": folder, "present": None})
        return
    if not there:
        run.stream.record(module, "vendor_dir", {"path": folder, "present": False})
        return
    try:
        entries, cut = list_directory(real, MAX_DIR_FILES, run)
    except OSError as exc:
        run.stream.record(module, "unreadable_file", {"path": folder, "reason": str(exc)})
        run.stream.record(module, "vendor_dir", {"path": folder, "present": None})
        return
    run.stream.record(
        module,
        "vendor_dir",
        {"path": folder, "present": True, "entries": len(entries), "truncated": cut,
         **({"resolved": real} if real != folder else {})},
    )  # fmt: skip
    for name in entries[:MAX_DIR_FILES]:
        run.check_time()
        send_config_file(run, module, _join(folder, name))


# --- Persistence (DESIGN.md §8.4) ---------------------------------------------------

SMALL_TEXT_BYTES = 256 * 1024
MAX_TREE_ENTRIES = 5000


def _text(relative):
    return True


def collect_tree(
    run,
    module,
    top,
    seen,
    max_depth=4,
    choose=_text,
    extra=None,
    spool=False,
    home=None,
    transform=None,
    follow=None,
    units=None,
):
    """Walk one directory (see "Directory walks"), recording each entry as a
    `file` record, then send the text of the small text files in it, masked.
    `choose(relative path)` says what to send of each regular file: True for
    its text, False for nothing, or a function rewriting its bytes before
    masking. `seen` holds the directories already walked (by device and
    inode: /lib/systemd/system is often /usr/lib/systemd/system) and the
    files already sent (by path), so each is done once per module; a linked
    top is recorded as a `config_link` (with `extra`) even when its target
    was walked already. `spool` marks cron's spool walks and `home` a home
    whose text the opt-in allows (see send_file). `follow`: what links
    in the folder lead to is hashed, unless one of the module's own walks reads it: their
    folders, and how deep they go (followed_link_facts). `units`: what module_systemd
    keeps of the unit folders' walks: a link that leads out of them is followed
    (unit_link_facts).
    A missing top is skipped without a record."""
    directory, risk = resolve_links(top)
    if risk:
        run.stream.record(module, "not_examined", {"path": top, "reason": risk})
        return
    try:
        info = os.lstat(path(directory))
    except FileNotFoundError:
        return
    except UnsafePath as exc:
        run.stream.record(module, "not_examined", {"path": top, "reason": exc.reason})
        return
    except OSError as exc:
        run.stream.record(module, "unreadable_file", {"path": top, "reason": str(exc)})
        return
    if not stat.S_ISDIR(info.st_mode):
        return
    if spool and directory != top:
        # A spool's files are told apart by where they lie under it; one
        # reached through a link (/var/spool/cron -> /var/spool/at) can't be,
        # so it is listed and hashed without text.
        run.stream.record(
            module,
            "not_examined",
            {"path": top, "resolved": directory, "reason": "spool reached through a link; no text"},
        )
        choose = _no_text
    # A spool listed through such a link leaves its target to its own,
    # classified walk.
    unclassified = spool and directory != top
    # A walk with a home's text allowed is not the same visit as one
    # without (or for another home): neither may stand in for the other.
    visit = (info.st_dev, info.st_ino, home[0] if home else None)
    walked = visit in seen
    if directory != top or walked:
        # Each alias is evidence of its own: a user's unit directory linked
        # to another's, or to a system one, still shows.
        facts = path_facts(top) or {"path": top}
        facts["resolved"] = directory
        if walked:
            facts["already_walked"] = True
        if extra:
            facts.update(extra)
        run.stream.record(module, "config_link", facts)
    if walked:
        return
    if not unclassified:
        seen.add(visit)
    walk = Walk(
        run,
        directory,
        max_depth=max_depth,
        max_entries=MAX_TREE_ENTRIES,
        hash_bytes=8 << 20,
        hash_files="all",
    )
    texts = []
    for entry in walk:
        if extra:
            entry.update(extra)
        if units is not None:
            units["recorded"].add(entry["path"])
            if entry.get("type") == "l" and "error" not in entry:
                unit_link_facts(run, module, entry, units)
            elif entry.get("type") == "-" and "made_from" in units:
                made_from, source = unit_made_from(entry["path"], units["made_from"])
                if made_from:
                    entry["made_from"] = made_from
                if source:
                    entry["made_from_file"] = masked(source)[0]
        if follow is not None and entry.get("type") == "l" and "error" not in entry:
            followed_link_facts(run, module, entry, follow, system=not extra)
        run.stream.record(module, "file", entry)
        if entry.get("type") != "-" or "error" in entry:
            continue
        what = choose(entry["path"][len(directory) :].lstrip("/"))
        if not what:
            continue
        if entry["size"] > SMALL_TEXT_BYTES:
            reason = f"larger than {SMALL_TEXT_BYTES} bytes"
            run.stream.record(module, "content_skipped", {"path": entry["path"], "reason": reason})
            continue
        texts.append((entry["path"], what))
    summary = walk.summary()
    if extra:
        summary.update(extra)
    run.stream.record(module, "walk_summary", summary)
    run.check_time()
    for absolute, what in texts:
        run.check_time()
        if absolute in seen:
            continue
        rewrite = None if what is True else what
        if home is not None and is_environment_file(run, absolute):
            rewrite = environment_without_values  # e.g. a unit directory linked to ~/.ssh
        # Marked sent only once sent: a refused route (outside its home)
        # must not stop a later, permitted one.
        if send_file(
            run,
            module,
            absolute,
            text_only=True,
            rewrite=rewrite,
            spool=spool,
            walked=True,
            home=home,
            transform=transform,
        ):
            seen.add(absolute)


NOT_A_FILE = "not a regular file"  # home_file_facts' hash_skipped: a linked folder, a device
MAX_LINKED_FOLDERS = 50  # folders of drop-ins or units reached through a link, for one home
MAX_LINKED_FILES = 500  # and the files read in them
UNIT_FOLDERS = (".d", ".wants", ".requires", ".upholds")
UNIT_SUFFIXES = (
    ".service", ".socket", ".timer", ".path", ".target", ".mount", ".automount", ".swap",
    ".slice", ".scope", ".device",
)  # fmt: skip


def collect_linked_folders(run, module, units, extra=None, leave=()):
    """The files systemd reads behind each linked folder `units` names (`.conf` files of drop-ins,
    else units), one level deep: facts and a hash, never text. After the walks, and never a file
    one recorded: a link to someone's unit folder mustn't stand in for its own walk. First, a
    file a link names in the places read that their walks didn't reach (deeper than they go).
    One inside `leave` (the homes' unit folders, walked later) waits in units["later"]."""
    record_linked_files(run, module, units, extra, units["within"], leave)
    for count, link in enumerate(units["linked"]):
        run.check_time()
        if count >= MAX_LINKED_FOLDERS:
            reason = f"{len(units['linked']) - count} linked folder(s) are past the limit"
            run.stream.record(module, "not_examined", {"path": link, "reason": reason})
            return
        folder, risk = resolve_links(link)
        names, cut = [], False
        try:
            if not risk:
                names, cut = list_directory(folder, MAX_TREE_ENTRIES, run)
        except UnsafePath as exc:
            risk = exc.reason
        except OSError as exc:
            risk = str(exc)
        ending = ".conf" if link.endswith(".d") else UNIT_SUFFIXES
        wanted = [(link, _join(folder, name)) for name in names if name.endswith(ending)]
        if cut:
            risk = "more files than the limit"
        if risk:
            run.stream.record(module, "not_examined", {"path": link, "reason": risk})
        record_linked_files(run, module, units, extra, wanted, leave)


def record_linked_files(run, module, units, extra, files, leave=()):
    """Record each of these (link, file) no walk has, until the limit for all of `units`."""
    files = [pair for pair in files if pair[1] not in units["recorded"]]
    for count, (link, file) in enumerate(files):
        run.check_time()
        if file.startswith(leave):
            units["later"].append((link, file))
        elif units["left"] <= 0:
            reason = f"more files than the limit: {len(files) - count} not read"
            run.stream.record(module, "not_examined", {"path": link, "reason": reason})
            return
        elif file not in units["recorded"]:
            units["left"] -= record_linked_file(run, module, units, extra, link, file)


def record_linked_file(run, module, units, extra, link, file):
    """1 when this file behind a link was recorded, 0 when it isn't there."""
    facts = home_file_facts(run, file)
    if facts is None:
        return 0
    add_target_ctime(facts)
    units["recorded"].add(file)
    run.stream.record(module, "file", {**facts, **(extra or {}), "reached_from": link})
    return 1


def followed_link_facts(run, module, entry, follow, system):
    """Where a link in a start-up, cron or hook folder leads (/etc/cron.daily/backup ->
    /opt/backup.sh; stow's ~/.config/hypr/autostart.lua -> ~/dotfiles/...) and, unless a walk in
    `follow` reads it, the hash of the file there, under the rules for files in homes, so an edit
    shows. Never its text."""
    target, risk = resolve_links(entry["path"])
    if risk:
        entry["target_not_examined"] = risk
        run.stream.record(module, "not_examined", {"path": entry["path"], "reason": risk})
        return
    entry["resolved"] = target
    places, depth = follow
    if any(target.startswith(p) and target[len(p) :].count("/") < depth for p in places):
        return
    facts = home_file_facts(run, entry["path"]) or {}
    for key in ("target_sha256", "target_not_examined", "hash_skipped", "target_ctime"):
        if key in facts:
            entry[key] = facts[key]
    if system:
        add_target_ctime(entry)
        note_packaged_target(run, entry, target)


def note_packaged_target(run, entry, target):
    """Whose package is what a link of the system's leads to: see record_unowned_boot_files."""
    if "target_ctime" in entry and target.startswith("/usr/"):
        run.link_targets.add(target)


def add_target_ctime(facts):
    """When the file a link leads to last changed: against an older baseline, or for a file that
    can't be hashed (Run.refusal, or its size), that is all there is."""
    if facts.get("type") == "l" and (
        "target_sha256" in facts or facts.get("hash_skipped", NOT_A_FILE) != NOT_A_FILE
    ):
        try:
            target = os.lstat(path(facts.get("resolved") or facts["path"]))
            facts["target_ctime"] = iso_from_timestamp(target.st_ctime)
        except (OSError, UnsafePath):
            pass


def unit_link_facts(run, module, entry, units):
    """Where a link in a unit folder leads in the end, and, out of the places read (`systemctl
    link` makes one), the hash of the file there, so an edit shows. A linked folder of drop-ins
    or units is noted in `units`, for collect_linked_folders. Never any text."""
    target, risk = resolve_links(entry["path"])
    if risk:
        entry["target_not_examined"] = risk
        run.stream.record(module, "not_examined", {"path": entry["path"], "reason": risk})
        return
    entry["resolved"] = target
    if target in ("/dev/null", "/etc/environment"):
        return  # masked; read by module_startup
    folder = False
    if entry["path"].endswith(UNIT_FOLDERS):
        try:
            folder = stat.S_ISDIR(os.lstat(path(target)).st_mode)
        except (OSError, UnsafePath):
            pass  # a link to nothing, or onto a network mount: the link itself is recorded
    if folder:
        units["linked"].append(entry["path"])
    if target.startswith(units["places"]):
        if not folder:
            units["within"].append((entry["path"], target))
        return
    facts = home_file_facts(run, entry["path"]) or {}
    for key in ("target_sha256", "target_not_examined", "hash_skipped"):
        if key in facts:
            entry[key] = facts[key]
    add_target_ctime(entry)
    if units["system"]:
        note_packaged_target(run, entry, target)


def send_config_files(run, module, names, seen, transform=None, follow=False):
    """Send each of these single files that exists, through links, as text,
    unless already sent (`seen`, as in collect_tree); with `transform`, its
    lines go through it (see pump_lines); `follow` as in send_config_file."""
    for absolute in names:
        run.check_time()
        resolved, risk = resolve_links(absolute)
        if risk:
            run.stream.record(module, "not_examined", {"path": absolute, "reason": risk})
        elif not os.path.lexists(path(absolute)):
            continue
        elif resolved not in seen:
            seen.add(resolved)
            send_config_file(
                run, module, absolute, text_only=True, transform=transform, follow=follow
            )
        else:
            # Its target was sent already; the link itself is still evidence
            # (/etc/profile -> /etc/rc.d/rc.local).
            facts = path_facts(absolute)
            if facts is not None and facts.get("type") == "l":
                facts.update({"resolved": resolved, "already_sent": True})
                run.stream.record(module, "config_link", facts)


# Cron. RHEL keeps crontabs in /var/spool/cron/<user> and at jobs in
# /var/spool/at (their output in /var/spool/at/spool); Ubuntu keeps them in
# /var/spool/cron/crontabs/<user> and /var/spool/cron/atjobs (output in
# /var/spool/cron/atspool).
CRON_FILES = (
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/cron.allow",
    "/etc/cron.deny",
    "/etc/at.allow",
    "/etc/at.deny",
)
CRON_DIRS = (
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/cron.yearly",
)

_AT_UMASK = re.compile(rb"^umask [0-7]+\s*$")
_AT_EXPORT = re.compile(rb"; export ([A-Za-z_][A-Za-z0-9_]*)\s*$")
_AT_CD = re.compile(rb"^cd .* \|\| \{\s*$")


def at_job_without_environment(data):
    """An at job with its copy of the submitter's environment left out. at(1)
    writes a header of comments, `umask`, one `NAME=value; export NAME`
    line per variable (values escaped, so none can start a line of its own
    with `cd `), then `cd <directory> || {` and the commands. The variables
    are replaced by a comment naming them; a file laid out any other way
    keeps only its leading comments."""
    lines = data.splitlines(keepends=True)
    head = 0
    while head < len(lines) and lines[head].startswith(b"#"):
        head += 1
    withheld = b"# [collector: not laid out like an at job; the rest is withheld]\n"
    if head == len(lines) or not _AT_UMASK.match(lines[head]):
        return b"".join(lines[:head]) + withheld
    names = []
    for end in range(head + 1, len(lines)):
        if _AT_CD.match(lines[end]):
            break
        match = _AT_EXPORT.search(lines[end])
        if match:
            names.append(match.group(1))
    else:
        return b"".join(lines[: head + 1]) + withheld
    note = b"# [collector: %d environment lines withheld; variables: %s]\n" % (
        end - head - 1,
        b" ".join(names),
    )
    return b"".join(lines[: head + 1]) + note + b"".join(lines[end:])


def _cron_spool_text(relative):
    first = relative.split("/", 1)[0]
    if first == "atspool":
        return False  # jobs' output: anything at all
    if first == "atjobs":
        return _at_spool_text(relative.split("/", 1)[1]) if "/" in relative else False
    return True


def _at_spool_text(relative):
    if "/" in relative:  # spool/: jobs' output
        return False
    if relative == ".SEQ":  # the next job number
        return True
    return at_job_without_environment


def module_cron(run):
    """System cron configuration and every user's crontab and queued at jobs,
    masked; at jobs without their copy of the user's environment."""
    module = "cron"
    seen = set()
    send_config_files(run, module, CRON_FILES, seen, follow=True)
    places = tuple(d + "/" for d in CRON_DIRS)
    for directory in CRON_DIRS:
        collect_tree(run, module, directory, seen, max_depth=2, follow=(places, 2))
    collect_tree(
        run,
        module,
        "/var/spool/cron",
        seen,
        max_depth=3,
        choose=_cron_spool_text,
        spool=True,
        follow=(("/var/spool/cron/",), 3),  # cronie runs a crontab that is a link
    )
    collect_tree(run, module, "/var/spool/at", seen, max_depth=2, choose=_at_spool_text, spool=True)


# systemd: the system's and the users' unit directories, generators (programs that write units
# or the managers' environment at boot), what it runs at a shutdown or around sleep, the
# managers' settings and the environment files users' managers read. The persistence check
# has those not read before 0.3.12 (NEW_UNIT_PLACES).
SYSTEMD_DIRS = (
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/run/systemd/generator",
    "/run/systemd/generator.late",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/user",
    "/run/systemd/user",
    "/usr/local/lib/systemd/user",
    "/usr/lib/systemd/user",
    "/lib/systemd/user",
    "/etc/systemd/system-generators",
    "/run/systemd/system-generators",
    "/usr/local/lib/systemd/system-generators",
    "/usr/lib/systemd/system-generators",
    "/lib/systemd/system-generators",
    "/etc/systemd/user-generators",
    "/run/systemd/user-generators",
    "/usr/local/lib/systemd/user-generators",
    "/usr/lib/systemd/user-generators",
    "/lib/systemd/user-generators",
    "/etc/systemd/system.conf.d",
    "/etc/systemd/user.conf.d",
    # Units of attached portable services; drop-ins and .wants folders there count too.
    "/etc/systemd/system.attached",
    "/run/systemd/system.attached",
    "/etc/xdg/systemd/user",
    "/usr/local/share/systemd/user",
    "/usr/share/systemd/user",
    "/etc/systemd/system-environment-generators",
    "/run/systemd/system-environment-generators",
    "/usr/local/lib/systemd/system-environment-generators",
    "/usr/lib/systemd/system-environment-generators",
    "/etc/systemd/user-environment-generators",
    "/run/systemd/user-environment-generators",
    "/usr/local/lib/systemd/user-environment-generators",
    "/usr/lib/systemd/user-environment-generators",
    "/usr/lib/systemd/system-shutdown",
    "/usr/lib/systemd/system-sleep",
    "/run/systemd/system.conf.d",
    "/usr/local/lib/systemd/system.conf.d",
    "/usr/lib/systemd/system.conf.d",
    "/run/systemd/user.conf.d",
    "/usr/local/lib/systemd/user.conf.d",
    "/usr/lib/systemd/user.conf.d",
    "/etc/environment.d",
    "/run/environment.d",
    "/usr/local/lib/environment.d",
    "/usr/lib/environment.d",
    # What its services apply at each start: files made or written, modules loaded, and with
    # what commands, programs run for other formats.
    "/etc/tmpfiles.d",
    "/run/tmpfiles.d",
    "/usr/local/lib/tmpfiles.d",
    "/etc/modules-load.d",
    "/run/modules-load.d",
    "/usr/local/lib/modules-load.d",
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/usr/local/lib/modprobe.d",
    "/etc/binfmt.d",
    "/run/binfmt.d",
    "/usr/local/lib/binfmt.d",
    "/usr/lib/tmpfiles.d",
    "/usr/lib/modules-load.d",
    "/usr/lib/modprobe.d",
    "/usr/lib/binfmt.d",
)
# Packages put many files in these (tmpfiles.d: 20 to 60): those none owns, or has a
# checksum for, are named (record_unowned_boot_files), so one planted among them shows.
BOOT_VENDOR_DIRS = SYSTEMD_DIRS[-4:]
SYSTEMD_FILES = (
    "/etc/systemd/system.conf",
    "/etc/systemd/user.conf",
    "/run/systemd/system.conf",
    "/run/systemd/user.conf",
    "/usr/local/lib/systemd/system.conf",
    "/usr/local/lib/systemd/user.conf",
    "/usr/lib/systemd/system.conf",
    "/usr/lib/systemd/user.conf",
)
# Of these, a package's own files whose owners are sent (_config_owner_places): the few read
# since 0.3.12, so that an update of them is told as one.
SYSTEMD_VENDOR = (
    "/usr/lib/environment.d",
    "/usr/lib/systemd/system-environment-generators",
    "/usr/lib/systemd/user-environment-generators",
    "/usr/lib/systemd/system-shutdown",
    "/usr/lib/systemd/system-sleep",
    "/usr/lib/systemd/system.conf.d",
    "/usr/lib/systemd/user.conf.d",
    "/usr/share/systemd/user",
)
SYSTEMD_VENDOR_FILES = ("/usr/lib/systemd/system.conf", "/usr/lib/systemd/user.conf")
# Users whose own units start at boot, without a login.
LINGER_DIR = "/var/lib/systemd/linger"
HOME_UNIT_DIRS = (
    ".config/systemd/user.control",
    ".config/systemd/user",
    ".config/systemd/user.attached",
    ".local/share/systemd/user",
)


# What a signed-in account's systemd keeps in memory, in /run/user/<uid>.
RUNTIME_DIR = "/run/user"
RUNTIME_UNIT_DIRS = tuple(
    "systemd/" + name
    for name in (
        "user.control", "transient", "generator.early", "user", "user.attached", "generator",
        "generator.late",
    )
)  # fmt: skip
MAX_RUNTIME_USERS = 200
AUTOSTART_DIR = "/etc/xdg/autostart"
DBUS_SERVICE_DIRS = ("/usr/share/dbus-1/services", "/usr/share/dbus-1/accessibility-services")
# Settings that start nothing and hand nothing to what is started.
QUIET_SETTINGS = frozenset((
    "After", "Before", "CollectMode", "Description", "Documentation", "ExitType", "KillMode",
    "PartOf", "RemainAfterExit", "Restart", "Slice", "SourcePath", "TimeoutSec", "TimeoutStartSec",
    "TimeoutStopSec", "Type",
))  # fmt: skip
# What systemd puts before an autostart entry's command: its own test of the desktop, and GNOME's
# and KDE's of an entry's condition. They read settings and start nothing.
AUTOSTART_CONDITIONS = frozenset((
    "/usr/lib/systemd/systemd-xdg-autostart-condition",
    "/lib/systemd/systemd-xdg-autostart-condition",  # Ubuntu 22.04
    "/usr/libexec/gnome-systemd-autostart-condition",
    "/usr/lib/gnome-systemd-autostart-condition",
    "/usr/bin/kde-systemd-start-condition",
))  # fmt: skip
_UNIT_LINE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)=(.*)")
_DBUS_UNIT = re.compile(r"dbus-:[0-9.]+-([A-Za-z0-9_.-]+)@[0-9]+\.service")


def _unit_settings(text):
    """A unit file's settings as (name, value), or None if any of it could be read another way
    than this does: systemd joins lines at a backslash and ends them at \r too."""
    if text is None or len(text) >= 65536 or any(c < " " and c not in "\n\t" for c in text):
        return None
    found = []
    for line in text.split("\n"):
        if not line or line[0] in "#;[":
            if line.endswith("\\"):
                return None
            continue
        match = _UNIT_LINE.fullmatch(line)
        if match is None or line.endswith("\\"):
            return None
        found.append(match.groups())
    return found


def _words(text):
    try:
        return shlex.split(text)
    except ValueError:
        return None


def _same_command(unit, source):
    """Whether a unit's command is the one in the file it was made from: systemd gives the
    program's whole path, and leaves out what stands for a file (%u)."""
    unit = [w.replace("$$", "$").replace("%%", "%") for w in _words(unit.lstrip(":")) or []]
    source = [w for w in _words(source) or [] if not re.fullmatch(r"%[A-Za-z]", w)]
    if not unit or not source or unit[1:] != source[1:]:
        return False
    return unit[0] == source[0] or (
        "/" not in source[0]
        and unit[0].rpartition("/")[0] in SYSTEM_COMMAND_DIRS
        and unit[0].endswith("/" + source[0])
    )


def _started_by(text, group):
    """The command (Exec=) in a .desktop or D-Bus service file's own group, if it has just one.
    Other groups hold a menu's actions, which nothing starts by itself."""
    found, inside, groups = [], False, 0
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("["):
            inside = line == group
            groups += inside
        elif inside and line.partition("=")[0].strip() == "Exec":
            found.append(line.partition("=")[2].strip())
    return found[0] if len(found) == 1 and groups == 1 else None


def unit_made_from(absolute, homes):
    """Why a unit in memory says nothing new, and the file it was made from: "nothing" if it starts
    and sets nothing (a drop-in with an order), "autostart" if it is what systemd makes of an
    entry in an autostart folder that module_startup reads, "dbus" if D-Bus started it for a
    service file (whether a package owns that is for system_files to say). Else (None, None)."""
    settings = _unit_settings(read_small(absolute))
    if settings is None:
        return None, None
    more = [(k, v) for k, v in settings if k not in QUIET_SETTINGS and not k.startswith("X-")]
    if not more:
        return "nothing", None
    commands = [v for k, v in more if k == "ExecStart" and v]
    checks = [v for k, v in more if k == "ExecCondition"]
    if len(commands) != 1 or any(k not in ("ExecStart", "ExecCondition") for k, _ in more):
        return None, None
    if any(";" in v for v in commands + checks):
        return None, None  # it can part two commands on one line
    folder, _, name = absolute.rpartition("/")
    if folder.endswith("/systemd/generator.late"):
        source = next((v for k, v in settings if k == "SourcePath"), "")
        places = [AUTOSTART_DIR, *(_join(h["home"], ".config/autostart") for h in homes)]
        if source.rpartition("/")[0] not in places or any(
            (_words(c) or [""])[0] not in AUTOSTART_CONDITIONS for c in checks
        ):
            return None, None
        wanted = _started_by(read_small(source), "[Desktop Entry]")
        if wanted and _same_command(commands[0], wanted):
            return "autostart", source
        return None, None
    match = _DBUS_UNIT.fullmatch(name)
    if match and not checks and folder.endswith("/systemd/transient"):
        for place in DBUS_SERVICE_DIRS:
            source = f"{place}/{match.group(1)}.service"
            wanted = _started_by(read_small(source), "[D-BUS Service]")
            if wanted and _same_command(commands[0], wanted):
                return "dbus", source
    return None, None


def collect_runtime_units(run, module, seen, places, recorded, homes):
    """Units in memory for each signed-in account: they run without a file on a disk."""
    try:
        names, cut = list_directory(RUNTIME_DIR, MAX_RUNTIME_USERS, run)
    except FileNotFoundError:
        return
    except OSError as exc:
        reason = exc.reason if isinstance(exc, UnsafePath) else str(exc)
        run.stream.record(module, "not_examined", {"path": RUNTIME_DIR, "reason": reason})
        return
    if cut:
        reason = f"more than {MAX_RUNTIME_USERS} accounts"
        run.stream.record(module, "not_examined", {"path": RUNTIME_DIR, "reason": reason})
    accounts, _ = read_accounts()
    for name in names:
        if not re.fullmatch(r"[0-9]{1,10}", name):
            continue
        own = [f"{RUNTIME_DIR}/{name}/{d}" for d in RUNTIME_UNIT_DIRS]
        who = sorted(a["name"] for a in accounts or [] if str(a.get("uid")) == name)[:5]
        extra = {"accounts": who, "runtime_uid": int(name)}
        units = linked_from(places + tuple(d + "/" for d in own), recorded)
        units["made_from"] = homes
        for directory in own:
            collect_tree(
                run, module, directory, seen, choose=_no_text, extra=extra, units=units
            )  # fmt: skip
        collect_linked_folders(run, module, units, extra)


# Variables that name folders for systemd to look in instead of its own, and what it adds to
# each. The XDG ones count for an account's systemd alone.
UNIT_PATH_VARIABLES = {
    "SYSTEMD_UNIT_PATH": ("",),
    "SYSTEMD_GENERATOR_PATH": ("",),
    "SYSTEMD_ENVIRONMENT_GENERATOR_PATH": ("",),
    "XDG_CONFIG_HOME": ("/systemd/user.control", "/systemd/user", "/systemd/user.attached"),
    "XDG_CONFIG_DIRS": ("/systemd/user",),
    "XDG_DATA_HOME": ("/systemd/user",),
    "XDG_DATA_DIRS": ("/systemd/user",),
}
MAX_UNIT_FOLDERS = 20
MAX_SETTINGS_BYTES = 1 << 20  # of a system.conf or user.conf
MAX_MANAGERS = 200


def _named_folders(name, value, system, start="/"):
    """The folders a variable names, as systemd would look in them: one that isn't a whole path
    counts from the folder systemd runs in."""
    if system and name.startswith("XDG_"):
        return
    for part in value.split(":"):
        if part:
            for more in UNIT_PATH_VARIABLES[name]:
                yield os.path.normpath("/" + (_join(start, part) + more).lstrip("/"))


_ESCAPED = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|([0-7]{3})|(.))")
_ESCAPES = {"s": " ", "n": "\n", "t": "\t"}


def _unescaped(word):
    """A word of a settings file as systemd reads it: \\x2f is a slash."""

    def one(match):
        if match.group(3) is not None:
            return _ESCAPES.get(match.group(3), match.group(3))
        code = int(match.group(1), 16) if match.group(1) else int(match.group(2), 8)
        return chr(code & 0xFF)

    return _ESCAPED.sub(one, word)


def _settings_variables(text):
    """(name, value) of each of these variables in the ManagerEnvironment= lines of a system.conf
    or user.conf: systemd sets them for itself, which its table of variables in /proc lacks.
    (None, line) for a line whose words can't be told surely."""
    lines, held = [], ""
    for line in (text or "").splitlines():
        if held and line.lstrip()[:1] in ("#", ";"):
            continue  # a comment inside a continued line: systemd leaves it out
        held += line
        if held.endswith("\\"):
            held = held[:-1] + " "
            continue
        lines.append(held)
        held = ""
    for line in [*lines, held]:
        name, _, value = line.strip().partition("=")
        if name.strip() != "ManagerEnvironment":
            continue
        # Quotes hold words together; what is escaped is put back after that.
        words = None if re.search(r"\\[\"']|\0", value) else _words(value.replace("\\", "\0"))
        if words is None:
            yield None, line
            continue
        for word in words:
            variable, _, folder = _unescaped(word.replace("\0", "\\")).partition("=")
            if variable in UNIT_PATH_VARIABLES:
                yield variable, folder  # a "%V" in it stays as it is: it was named all the same
            elif "%" in variable:
                yield None, line


def _conf_files(run, folders):
    """The settings files in these folders and their .d folders: [(file, text)]."""
    for file in folders:
        found = [file]
        try:
            names, _ = list_directory(file + ".d", 1000, run)
            found += [f"{file}.d/{n}" for n in names if n.endswith(".conf")]
        except OSError:
            pass
        for name in found:
            target, risk = resolve_links(name)
            text = None if risk else read_small(target, MAX_SETTINGS_BYTES)
            if text:
                yield name, text


def _home_settings(homes):
    """(uid, [its systemd's settings file]) of each home; -1 if it isn't known whose it is."""
    uids = {a["name"]: a["uid"] for a in read_accounts()[0] or []}
    for home in homes:
        owner = home.get("owner_uid", next((uids.get(n) for n in home["accounts"]), None))
        yield -1 if owner is None else owner, [_join(home["home"], ".config/systemd/user.conf")]


def named_unit_folders(run, homes):
    """What systemd was told of folders to look in, besides its own: {folder: {(uid, variable)}}
    (uid None for the server's systemd, -1 for every account's), the command run to ask it, and
    the settings files that couldn't be read surely. Asked of systemd (`systemctl show`, which
    only reads), and read from its processes' variables and its settings files."""
    found, unclear = {}, []

    def add(folder, variable, uid):
        found.setdefault(folder, set()).add((uid, variable))

    asked = capture_command(run, "systemctl", ["show", "--property=UnitPath"], seconds=10.0)
    shown = (asked.get("output") or b"").decode("utf-8", "surrogateescape").strip("\n")
    used = {k: asked[k] for k in ("argv", "executable_sha256") if k in asked}
    if asked.get("status") != 0 or asked.get("output_cut") or not shown.startswith("UnitPath="):
        used["problem"] = asked.get("failed") or f"exit status {asked.get('status')}"
    else:
        # Parted by spaces, with no quotes: for a name that has one, "[unprintable]" is shown.
        for folder in filter(None, shown.partition("=")[2].split(" ")):
            whole = folder.startswith("/")
            add(os.path.normpath(folder) if whole else folder, "SYSTEMD_UNIT_PATH", None)
    for uid, environ, start in systemd_managers(run):
        for item in environ.split(b"\0"):
            name, _, value = item.decode("utf-8", "surrogateescape").partition("=")
            if name in UNIT_PATH_VARIABLES:
                for folder in _named_folders(name, value, uid is None, start):
                    add(folder, name, uid)
    settings = [
        (None, [f for f in SYSTEMD_FILES if f.endswith("/system.conf")]),
        (-1, [f for f in SYSTEMD_FILES if f.endswith("/user.conf")]),  # every account's
        *_home_settings(homes),
    ]
    for uid, files in settings:
        for file, text in _conf_files(run, files):
            if len(text) >= MAX_SETTINGS_BYTES:
                unclear.append(file)
            for name, value in _settings_variables(text):
                if name is None:
                    unclear.append(file)
                    continue
                for folder in _named_folders(name, value, uid is None):
                    add(folder, name, uid)
    return found, used, sorted(set(unclear))


def systemd_managers(run):
    """(uid, its variables, the folder it runs in) of each systemd that loads units: the server's
    (uid None), and the one of each signed-in account. Not a container's, whose folders are
    others."""
    try:
        pids = sorted(int(n) for n in os.listdir(path("/proc")) if n.isdigit())
    except OSError:
        return
    here, left = read_link("/proc/1/ns/mnt"), MAX_MANAGERS
    for pid in pids:
        base = f"/proc/{pid}"
        if left <= 0 or run.out_of_time():
            return
        if pid != 1:
            if (read_proc(base + "/comm", 64) or b"").strip() != b"systemd":
                continue
            args = (read_proc(base + "/cmdline", 4096) or b"").split(b"\0")
            if b"--user" not in args or read_link(base + "/ns/mnt") != here:
                continue
        try:
            uid = None if pid == 1 else os.stat(path(base)).st_uid
        except OSError:
            continue
        left -= 1
        environ, _ = read_proc_bounded(base + "/environ", ENVIRON_BYTES)
        start = read_link(base + "/cwd") or "/"
        yield uid, environ or b"", start if start.startswith("/") else "/"


def collect_named_folders(run, module, seen, recorded, homes):
    """What is in those folders, as in systemd's own, but never any text. Each is recorded, also
    one that is empty or missing: it was named for a reason. All are recorded before any is
    searched, so that a folder full of files can't keep the others out of the report."""
    own = set(SYSTEMD_DIRS)
    private = {_join(h["home"], d) for h in homes for d in HOME_UNIT_DIRS}
    private |= {resolve_links(d)[0] or d for d in private}
    found, used, unclear = named_unit_folders(run, homes)
    wanted = {}
    for folder, told in found.items():
        in_memory = re.fullmatch(RUNTIME_DIR + r"/[0-9]+/(.*)", folder)
        ordinary = folder in private or (in_memory and in_memory.group(1) in RUNTIME_UNIT_DIRS)
        told = {(uid, v) for uid, v in told if uid is None or not ordinary}
        if folder not in own and told:
            wanted[folder] = told

    def order(folder):  # the server's first, and the desktops' own variables last
        told = wanted[folder]
        return (
            all(uid is not None for uid, _ in told),
            all(v.startswith("XDG_") for _, v in told),
            folder,
        )

    chosen = sorted(wanted, key=order)[:MAX_UNIT_FOLDERS]
    for folder in chosen:
        told = sorted(wanted[folder], key=lambda t: (t[0] is not None, t[0] or 0, t[1]))
        for uid, variable in told:
            run.stream.record(
                module,
                "unit_folder",
                {
                    "path": masked(folder)[0],
                    "variable": variable,
                    "uid": uid,
                    "system": uid is None,
                },
            )
    run.stream.record(
        module,
        "unit_folders_summary",
        {
            "named": len(wanted),
            "complete": len(wanted) <= MAX_UNIT_FOLDERS,
            "unclear": [masked(file)[0] for file in unclear[:20]],
            "command": used,
            "running": os.path.isdir(path("/run/systemd/system")),  # systemd runs this server
        },
    )
    for folder in chosen:
        if not folder.startswith("/"):
            continue  # one whose name systemd can't show
        units = linked_from((folder.rstrip("/") + "/", *(d + "/" for d in SYSTEMD_DIRS)), recorded)
        extra = {"unit_folder": masked(folder)[0]}
        collect_tree(run, module, folder, seen, choose=_no_text, extra=extra, units=units)
        collect_linked_folders(run, module, units, extra)


def _no_text(relative):
    return False


def _home_fields(home):
    fields = {"accounts": home["accounts"], "home": home["home"]}
    if home["source"] == "directory":
        fields.update({"home_source": "directory", "owner_uid": home["owner_uid"]})
    return fields


def homes_for(run, module):
    """The home directories to look in, after recording the search. Each
    carries "text" when the home_text opt-in covers it, else None: (its path
    prefixes, itself and where it leads; the prefixes of every home not
    covered, which stay closed even inside it). A `home_text` record says
    which homes are covered."""
    accounts, _ = read_accounts()
    if accounts is None:
        raise OSError("/etc/passwd could not be read")
    homes, summary = discover_homes(accounts, run)
    run.stream.record(module, "homes", summary)
    homes = [home for home in homes if not home.get("skipped")]
    privileged, privileged_names = set(), set()
    if run.home_text == "privileged":
        privileged, privileged_names = privileged_accounts(run, accounts)
    # "/" as a home (some service accounts' on systemd hosts) would make
    # every file one of its own: it is never a home for text, nor a prefix
    # for or against one.
    prefixes = {}
    for home in homes:
        resolved, risk = resolve_links(home["home"])
        paths = {home["home"]} if risk else {home["home"], resolved}
        prefixes[home["home"]] = tuple(sorted({p.rstrip("/") + "/" for p in paths} - {"/"}))
    covered = set()
    for home in homes:
        if prefixes[home["home"]] and (
            run.home_text == "all" or covers_home(home, privileged, privileged_names)
        ):
            covered.add(home["home"])
    # Homes not covered stay closed even inside a covered one (Run.refusal).
    closed = tuple(
        prefix for name, own in prefixes.items() if name not in covered for prefix in own
    )
    for home in homes:
        home["text"] = (prefixes[home["home"]], closed) if home["home"] in covered else None
    # Where every home's environment files really are, before any text is
    # read, so no route to one escapes the value filter.
    run.environment_targets = set()
    for home in homes:
        for relative in HOME_ENVIRONMENT_FILES:
            target, risk = resolve_links(_join(home["home"], relative))
            if not risk:
                run.environment_targets.add(target)
    run.stream.record(module, "home_text", {"setting": run.home_text, "homes": sorted(covered)})
    return homes


def module_systemd(run):
    """systemd units, timers and generators in every system and user unit
    directory, masked; users' own units in their homes as hashes, and as
    masked text only where the home_text opt-in covers the home."""
    module = "systemd"
    seen = set()
    # Where this collector looks, as module_startup says it.
    run.stream.record(
        module,
        "systemd_scope",
        {
            "files": [],
            "dirs": list(HOME_UNIT_DIRS),
            "system": [*SYSTEMD_FILES, *SYSTEMD_DIRS, LINGER_DIR, RUNTIME_DIR],
            "links": True,  # and follows links out of them
        },
    )
    places, recorded = tuple(d + "/" for d in SYSTEMD_DIRS), set()
    system = linked_from(places, recorded, system=True)
    linked = []
    send_config_files(run, module, SYSTEMD_FILES, seen, follow=True)
    for directory in SYSTEMD_DIRS:
        collect_tree(run, module, directory, seen, max_depth=4, units=system)
    collect_tree(run, module, LINGER_DIR, seen, max_depth=1, choose=_no_text)
    try:
        homes = homes_for(run, module)
    except OSError:
        collect_linked_folders(run, module, system)
        raise
    theirs = []  # each home's unit folders, also as reached through a link
    in_homes = ()
    for home in homes:
        own = [_join(home["home"], relative) for relative in HOME_UNIT_DIRS]
        own += [resolve_links(d)[0] or d for d in own]
        theirs.append(own)
        # Only those inside the home: a link to / there mustn't put off the system's files.
        real = resolve_links(home["home"])[0] or home["home"]
        inside = (home["home"].rstrip("/") + "/", real.rstrip("/") + "/")
        in_homes += tuple(d.rstrip("/") + "/" for d in own if d.startswith(inside))
    # Before the homes: files there, however large, mustn't use up the time for the system's.
    collect_linked_folders(run, module, system, leave=in_homes)
    for home, own in zip(homes, theirs):
        units = linked_from(places + tuple(d.rstrip("/") + "/" for d in own), recorded)
        linked.append((units, _home_fields(home)))
        for directory in own[: len(HOME_UNIT_DIRS)]:
            collect_tree(
                run,
                module,
                directory,
                seen,
                max_depth=4,
                choose=_text if home["text"] else _no_text,
                extra=_home_fields(home),
                home=home["text"],
                units=units,
            )
    record_linked_files(run, module, system, None, system["later"])
    for units, extra in linked:
        collect_linked_folders(run, module, units, extra)
    collect_runtime_units(run, module, seen, places, recorded, homes)
    collect_named_folders(run, module, seen, recorded, homes)


def linked_from(places, recorded, system=False):
    """What the walks of the system's unit folders, or of one home's, keep of the links there."""
    return {
        "places": places,
        "recorded": recorded,
        "system": system,
        "linked": [],
        "within": [],
        "later": [],
        "left": MAX_LINKED_FILES,
    }


# Run at boot or at login. System files are sent as text; files in homes
# only as hashes, since homes are never read as configuration.
STARTUP_FILES = (
    "/etc/rc.local",
    "/etc/rc.d/rc.local",
    "/etc/environment",
    "/etc/security/pam_env.conf",
    "/etc/profile",
    "/etc/bashrc",
    "/etc/bash.bashrc",
    "/etc/bash.bash_logout",
    "/etc/zshrc",
    "/etc/zshenv",
    "/etc/zprofile",
    "/etc/zlogin",
    "/etc/zlogout",
    "/etc/csh.cshrc",
    "/etc/csh.login",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    # The display manager's own settings: which session it starts, and with what command
    # (the Arch and Omarchy plan, decision 2; greetd is Omarchy's).
    "/etc/sddm.conf",
    "/etc/gdm/custom.conf",
    "/etc/gdm3/custom.conf",
)
STARTUP_DIRS = (
    "/etc/profile.d",
    "/etc/zsh",
    "/etc/fish",
    "/etc/update-motd.d",
    "/etc/ld.so.conf.d",
    "/etc/init.d",
    "/etc/rc.d",
    "/etc/xdg/autostart",
    # Desktop sessions a display manager offers, and its settings (decision 2).
    "/usr/share/wayland-sessions",
    "/usr/share/xsessions",
    "/etc/greetd",
    "/etc/sddm.conf.d",
    "/etc/lightdm",
)
HOME_STARTUP_FILES = (
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".bashrc",
    ".bash_logout",
    ".zshenv",
    ".zprofile",
    ".zshrc",
    ".zlogin",
    ".zlogout",
    ".cshrc",
    ".tcshrc",
    ".login",
    ".config/fish/config.fish",
    ".pam_environment",
    ".xprofile",
    ".xsession",
    ".ssh/rc",
    ".ssh/environment",
    # What the stock start-up files read: Debian's and Ubuntu's .bashrc, ~/.bash_aliases;
    # the RHEL family's, every file in ~/.bashrc.d.
    ".bash_aliases",
    # systemd's user manager: DefaultEnvironment= there reaches every user unit, the desktop
    # session among them under uwsm (OMARCHY_PATH, XDG_CONFIG_HOME).
    ".config/systemd/user.conf",
    # The Omarchy theme's Hyprland settings, which Omarchy's configuration loads.
    ".local/state/omarchy/current/theme/hyprland.lua",
)
HOME_STARTUP_DIRS = (
    ".config/fish/conf.d",
    ".config/autostart",
    ".bashrc.d",
    # A desktop's start-up places (the Arch and Omarchy plan, decision 2): Hyprland's
    # configuration (Omarchy 4's is Lua; a file or a key binding can run any command), the
    # user's environment for the session (where OMARCHY_PATH, which moves where Omarchy's
    # defaults load from, would be set), and the user's own desktop sessions.
    ".config/hypr",
    # Omarchy's Lua looks for a module in ~/.local/state, then ~/.config, then its own defaults:
    # a file in these takes the place of Hyprland's or Omarchy's own ("hypr.*", "default.*").
    # Its toggles and workspace layouts are loaded whole.
    ".local/state/hypr",
    ".local/state/default",
    ".config/default",
    ".local/state/omarchy/toggles/hypr",
    ".local/state/omarchy/workspace-layouts",
    ".config/systemd/user.conf.d",
    # Omarchy's hooks: hooks/NAME and every file in hooks/NAME.d run on that event, post-boot at
    # every boot (John, 2026-12-18).
    ".config/omarchy/hooks",
    ".config/environment.d",
    ".config/uwsm",
    ".local/share/wayland-sessions",
    ".local/share/xsessions",
)
# Put ahead of the system's folders on PATH by the stock .profile and .bashrc: a file there
# named like a system command takes it over for that user. Hashed and listed, never read.
HOME_BIN_DIRS = ("bin", ".local/bin")
SYSTEM_COMMAND_DIRS = (
    "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/snap/bin",
)  # fmt: skip
MAX_HOME_BIN_FILES = 5000
MAX_SYSTEM_COMMANDS = 50000


def _lua(relative):
    return relative in (
        ".config/hypr",
        ".local/state/hypr",
        ".local/state/default",
        ".config/default",
    )


def home_file_facts(run, absolute):
    """path_facts of a file in a home, with its SHA-256 if it is a regular
    file the protection rules allow hashing. A link (~/.bashrc ->
    ~/.dotfiles/bashrc) keeps its own facts and gets the SHA-256 of the
    regular file it leads to, as `resolved` and `target_sha256`, under the
    same checks; `resolved` is also set when a parent directory is a link.
    Never any text. None if it doesn't exist."""
    facts = path_facts(absolute)
    if facts is None or facts.get("type") not in ("-", "l"):
        return facts
    # Every component resolved, parents included (~/.ssh -> ../amy/.ssh):
    # the file actually reached is what the home rules judge.
    target, risk = resolve_links(absolute)
    if risk:
        facts["target_not_examined"] = risk
        return facts
    key = "target_sha256" if facts["type"] == "l" else "sha256"
    if target != absolute:
        facts["resolved"] = target
    try:
        info = os.lstat(path(target))
    except UnsafePath as exc:
        facts["target_not_examined"] = exc.reason
        return facts
    except OSError as exc:
        facts["hash_skipped"] = str(exc)
        return facts
    if not stat.S_ISREG(info.st_mode):
        facts["hash_skipped"] = NOT_A_FILE
        return facts
    refusal = run.refusal(target, info, key_file=True, walked=True)
    if refusal:
        facts["hash_skipped"] = refusal
    elif info.st_size > 8 << 20:
        facts["hash_skipped"] = "larger than 8388608 bytes"
    else:
        digest, problem = hash_file(run, target, expect=info)
        if digest:
            facts[key] = digest
        else:
            facts["hash_skipped"] = problem
    if "hash_skipped" in facts and facts["type"] == "l":
        facts["target_ctime"] = iso_from_timestamp(info.st_ctime)  # all that tells of an edit
    return facts


# Files of `NAME=value` settings: their values are left out, as in at jobs,
# except for the variables whose value is the evidence (SSH_ENV_VALUES_SENT).
HOME_ENVIRONMENT_FILES = (".ssh/environment", ".pam_environment")
_ENV_LINE = re.compile(rb"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)")


def environment_without_values(data):
    """An environment file with every value withheld except those of the
    variables in SSH_ENV_VALUES_SENT; comments and blank lines are kept."""
    out = []
    for line in data.splitlines(keepends=True):
        stripped = line.strip()
        if not stripped or stripped.startswith(b"#"):
            out.append(line)
            continue
        match = _ENV_LINE.match(line)
        if match and match.group(1).decode() in SSH_ENV_VALUES_SENT:
            out.append(line)
        elif match:
            out.append(match.group(1) + b" [collector: value withheld]\n")
        else:
            out.append(b"[collector: line withheld]\n")
    return b"".join(out)


def is_environment_file(run, absolute):
    """Whether a home file, by its resolved path, is an environment file:
    named like one, or what some home's environment file resolves to (an
    ~/.ssh linked to ~/.config/env/ssh). However it is reached (.bashrc ->
    .ssh/environment, a unit directory linked to ~/.ssh), its values are
    withheld."""
    return absolute.endswith(tuple("/" + name for name in HOME_ENVIRONMENT_FILES)) or (
        absolute in run.environment_targets
    )


def send_home_text(run, module, resolved, home, seen):
    """Send a home file's text under the opt-in, once per module, by its
    resolved path (so each route to it gets the same treatment); marked
    sent only once sent."""
    if resolved in seen:
        return
    rewrite = environment_without_values if is_environment_file(run, resolved) else None
    if send_file(run, module, resolved, text_only=True, rewrite=rewrite, home=home["text"]):
        seen.add(resolved)


SKEL = "/etc/skel"


def _startup_depth(relative):
    # bash reads .bashrc.d's top only; Lua modules nest ("hypr.a.b" is hypr/a/b.lua).
    return 1 if relative == ".bashrc.d" else 2 if not _lua(relative) else 5


def skel_startup_places():
    """/etc/skel read as a home is (useradd -m copies it into each new one): its start-up files
    and folders only, at a home's depths, so a new home's copies can be told by it. Omarchy's
    /etc/skel holds thousands of other files, which no check compares."""
    return (
        tuple(_join(SKEL, f) for f in HOME_STARTUP_FILES),
        tuple(_join(SKEL, d) for d in HOME_STARTUP_DIRS + HOME_BIN_DIRS),
    )


def _skel_reached_directly(run, module, place):
    """Whether /etc/skel's file or folder `place` is reached without a link on the way, as
    the walk of all /etc/skel only ever reached them. One that isn't: a not_examined record
    (if it is there at all), and not read."""
    real, risk = resolve_links(place)
    if not risk and real == place:
        return True
    if not risk:
        try:
            if not os.path.lexists(path(real)):  # where it leads, link by link
                return False
        except UnsafePath as exc:
            risk = exc.reason
    reason = risk or "reached through a symbolic link"
    run.stream.record(module, "not_examined", {"path": place, "reason": reason})
    return False


def collect_skel_file(run, module, file, seen):
    """One of /etc/skel's start-up files, as the walk of all /etc/skel recorded it: listed and
    hashed where it is, never following a link (the file's own bytes, which a new home's copy
    is matched by), and its text sent if it is a regular file. Not one reached through a linked
    folder, which that walk never entered either."""
    parent = file.rsplit("/", 1)[0]
    real, risk = resolve_links(parent)
    if risk or real != parent:
        # A linked folder on the way: the file itself is judged by the folder's rule.
        _skel_reached_directly(run, module, file)
        return
    try:
        if not os.path.lexists(path(file)):
            return
    except UnsafePath as exc:
        run.stream.record(module, "not_examined", {"path": file, "reason": exc.reason})
        return
    walk = Walk(run, file, max_depth=0, max_entries=1, hash_bytes=8 << 20, hash_files="all")
    for entry in walk:
        run.stream.record(module, "file", entry)
        if entry.get("type") != "-" or "error" in entry or file in seen:
            continue
        if entry["size"] > SMALL_TEXT_BYTES:
            reason = f"larger than {SMALL_TEXT_BYTES} bytes"
            run.stream.record(module, "content_skipped", {"path": file, "reason": reason})
        elif send_file(run, module, file, text_only=True, walked=True):
            seen.add(file)


# Folders inside STARTUP_DIRS whose files with this ending a program reads (every fish shell;
# lightdm, which runs commands as root), also where the folder is a link.
LINKED_FOLDERS = (
    ("/etc/fish/conf.d", ".fish"),
    ("/etc/fish/functions", ".fish"),
    ("/etc/fish/completions", ".fish"),
    ("/etc/lightdm/lightdm.conf.d", ".conf"),
)
# The same inside HOOK_DIRS: dnf's and dnf5's plugins run each line as root.
LINKED_HOOK_FOLDERS = (
    ("/etc/dnf/plugins/pre-transaction-actions.d", ".action"),
    ("/etc/dnf/plugins/post-transaction-actions.d", ".action"),
    ("/etc/dnf/libdnf5-plugins/actions.d", ".actions"),
)
# In a home: Omarchy runs every file in a hook's NAME.d here.
OMARCHY_HOOKS = ".config/omarchy/hooks"


def record_behind_folder(run, module, link, ending="", extra=None):
    """The files a program reads in such a folder (LINKED_FOLDERS) that is a link, which the
    walk around it doesn't enter: their facts and hashes, never their text."""
    folder, risk = resolve_links(link)
    if risk or not os.path.islink(path(link)):
        return  # what isn't followed, the walk has said
    try:
        names, cut = list_directory(folder, MAX_DIR_FILES, run)
    except UnsafePath as exc:
        names, cut, risk = [], False, exc.reason
    except (FileNotFoundError, NotADirectoryError):
        return  # it leads to nothing that is read; the link itself is recorded
    except OSError as exc:
        names, cut, risk = [], False, str(exc)
    if cut:
        risk = "more files than the limit"
    if risk:
        run.stream.record(module, "not_examined", {"path": link, "reason": risk})
    for name in names:
        run.check_time()
        facts = home_file_facts(run, _join(folder, name)) if name.endswith(ending) else None
        if facts is not None:
            add_target_ctime(facts)
            run.stream.record(module, "file", {**facts, **(extra or {}), "reached_from": link})


def record_linked_home_hooks(run, module, home, extra):
    """What Omarchy runs behind each linked NAME.d in a home's OMARCHY_HOOKS."""
    hooks = _join(home, OMARCHY_HOOKS)
    try:
        names, _ = list_directory(hooks, MAX_DIR_FILES, run)
    except OSError:
        return  # its walk has said why
    links = [_join(hooks, n) for n in names if n.endswith(".d")]
    links = [link for link in links if os.path.islink(path(link))]
    for link in links[:MAX_LINKED_FOLDERS]:
        record_behind_folder(run, module, link, extra=extra)
    if len(links) > MAX_LINKED_FOLDERS:
        reason = f"{len(links) - MAX_LINKED_FOLDERS} linked folder(s) are past the limit"
        run.stream.record(module, "not_examined", {"path": hooks, "reason": reason})


def module_startup(run):
    """Boot scripts, login shell start-up files, the dynamic loader's
    preload and search paths, and update-motd.d, masked; start-up files in
    homes as hashes, and as masked text only where the home_text opt-in
    covers the home."""
    module = "startup"
    seen = set()
    skel_files, skel_dirs = skel_startup_places()
    # What a home is looked at for, so a file this collector looks for and an older one didn't
    # isn't read as new against that one's baseline.
    run.stream.record(
        module, "home_startup_scope",
        {
            "files": list(HOME_STARTUP_FILES),
            "dirs": list(HOME_STARTUP_DIRS + HOME_BIN_DIRS),
            # The system's too: a file in a folder an older collector didn't read isn't new.
            "system": list(STARTUP_FILES + STARTUP_DIRS + skel_files + skel_dirs),
            "links": True,  # and follows links, LINKED_FOLDERS among them
        },
    )  # fmt: skip
    system_dirs = record_system_commands(run, module)
    send_config_files(run, module, STARTUP_FILES, seen, follow=True)
    places = tuple(d + "/" for d in STARTUP_DIRS)
    for directory in STARTUP_DIRS:
        collect_tree(run, module, directory, seen, max_depth=3, follow=(places, 3))
    for link, ending in LINKED_FOLDERS:
        record_behind_folder(run, module, link, ending)
    for file in skel_files:
        collect_skel_file(run, module, file, seen)
    for relative in HOME_STARTUP_DIRS + HOME_BIN_DIRS:
        # A home's bin folders are listed one level deep (record_home_bin), and a copy of
        # theirs is matched by its hash too.
        folder = _join(SKEL, relative)
        if _skel_reached_directly(run, module, folder):
            depth = 1 if relative in HOME_BIN_DIRS else _startup_depth(relative)
            collect_tree(run, module, folder, seen, max_depth=depth)
    for home in homes_for(run, module):
        fields = _home_fields(home)
        for relative in HOME_STARTUP_FILES:
            run.check_time()
            target = _join(home["home"], relative)
            _, risk = resolve_links(target)
            if risk:
                run.stream.record(module, "not_examined", {"path": target, "reason": risk})
                continue
            facts = home_file_facts(run, target)
            if facts is None:
                continue
            facts.update(fields)
            run.stream.record(module, "home_startup_file", facts)
            if home["text"] and ("sha256" in facts or "target_sha256" in facts):
                # Only what was hashed: the same checks have passed.
                send_home_text(run, module, facts.get("resolved", target), home, seen)
        for relative in HOME_STARTUP_DIRS:
            collect_tree(
                run,
                module,
                _join(home["home"], relative),
                seen,
                max_depth=_startup_depth(relative),
                choose=_text if home["text"] else _no_text,
                # Which start-up place, wherever it leads (a dotfiles link): what the check
                # leaves out there (Hyprland's backups, Omarchy's hook examples) goes by it.
                extra=dict(fields, startup_dir=relative),
                home=home["text"],
                follow=((), 0),
            )
        record_linked_home_hooks(run, module, home["home"], dict(fields, startup_dir=OMARCHY_HOOKS))
        for relative in HOME_BIN_DIRS:
            record_home_bin(run, module, home, relative, fields, system_dirs)


def record_system_commands(run, module):
    """The names of the system's own commands, so a home's bin file named like one shows.
    Returns the system's command folders, as they really are."""
    names, truncated, seen_dirs = set(), False, set()
    for directory in SYSTEM_COMMAND_DIRS:
        real, risk = resolve_links(directory)
        if risk:
            truncated = True  # not read (a network mount, say): its names may be missing
            continue
        if real is None or real in seen_dirs:
            continue
        seen_dirs.add(real)
        try:
            listed, cut = list_directory(real, MAX_SYSTEM_COMMANDS, run)
        except FileNotFoundError:
            continue  # not on this system (/snap/bin, say)
        except OSError:
            truncated = True  # couldn't be listed: what's missing may be a command
            continue
        names.update(listed)
        truncated = truncated or cut
    run.stream.record(module, "system_commands", {"names": sorted(names), "truncated": truncated})
    return seen_dirs


def record_home_bin(run, module, home, relative, fields, system_dirs):
    """A home's bin folder (~/bin, ~/.local/bin), listed, each entry's facts and hash under its
    path in the home, as for start-up files (never read, a link's target hashed). Not a "home"
    of "/" (system accounts' /bin is /usr/bin), nor a folder that leads into the system's
    command folders: those are the system's files."""
    if home["home"].rstrip("/") == "":
        return
    folder = _join(home["home"], relative)
    real, risk = resolve_links(folder)
    if risk:
        run.stream.record(module, "not_examined", {"path": folder, "reason": risk})
        return
    if real is None or real in system_dirs or not os.path.isdir(path(real)):
        return
    try:
        names, cut = list_directory(real, MAX_HOME_BIN_FILES, run)
    except OSError as exc:
        run.stream.record(module, "unreadable_file", {"path": folder, "reason": str(exc)})
        return
    if cut:
        run.stream.record(
            module, "listing_truncated", {"path": folder, "limit": MAX_HOME_BIN_FILES}
        )
    for name in names:
        run.check_time()
        facts = home_file_facts(run, _join(folder, name))
        if facts is None or facts.get("type") == "d":
            continue  # gone, or a folder in it (not on PATH)
        if facts.get("type") not in ("-", "l", None):
            continue  # a pipe or a device: nothing to run
        # One that couldn't be examined (a link onto a network mount, a loop) is kept too, with
        # why: its name alone says whether it takes a command over.
        facts.update(fields)
        facts["home_bin"] = True
        run.stream.record(module, "home_startup_file", facts)


# Hooks run by package managers and by udev. pacman's run as root on every install, upgrade or
# removal they match: its own folder, the packages' folder, and any HookDir pacman.conf adds.
HOOK_FILES = (
    "/etc/apt/apt.conf",
    "/etc/dpkg/dpkg.cfg",
    "/etc/dnf/dnf.conf",
    "/etc/yum.conf",
    "/etc/pacman.conf",
)
# pacman reads only *.hook files directly in each of its hook folders.
PACMAN_HOOK_DIRS = ("/etc/pacman.d/hooks", "/usr/share/libalpm/hooks")
HOOK_DIRS = (
    "/etc/apt/apt.conf.d",
    "/etc/dpkg/dpkg.cfg.d",
    "/etc/dnf/plugins",
    "/etc/dnf/libdnf5-plugins",
    "/etc/yum/pluginconf.d",
    "/usr/lib64/libdnf5/plugins",
    "/usr/lib/libdnf5/plugins",
    "/etc/udev/rules.d",
    "/run/udev/rules.d",
    "/usr/local/lib/udev/rules.d",
    "/usr/lib/udev/rules.d",
    "/lib/udev/rules.d",
)
DNF_PLUGIN_DIRS = ("/usr/lib/python3*/site-packages/dnf-plugins",)


def module_hooks(run):
    """apt, dpkg, dnf and pacman hook configuration, dnf plugins, pacman's
    hooks, and udev rules, masked."""
    module = "hooks"
    seen = set()
    send_config_files(run, module, HOOK_FILES, seen, follow=True)
    places = tuple(d + "/" for d in HOOK_DIRS)
    for directory in HOOK_DIRS:
        collect_tree(run, module, directory, seen, max_depth=3, follow=(places, 3))
    for link, ending in LINKED_HOOK_FOLDERS:
        record_behind_folder(run, module, link, ending)
    conf = pacman_conf(run, module)
    hook_dirs = PACMAN_HOOK_DIRS + tuple(conf["HookDir"])
    for directory in hook_dirs:
        collect_tree(
            run,
            module,
            directory,
            seen,
            max_depth=1,
            choose=lambda r: r.endswith(".hook"),
        )
        # pacman follows a hook that is a link: send what it points to, under the same rules
        # (a link to /dev/null, the usual way to turn a packaged hook off, sends nothing), or
        # record it unread.
        try:
            names, _ = list_directory(directory, MAX_DIR_FILES, run)
        except OSError:
            names = []
        for name in names:
            absolute = _join(directory, name)
            if name.endswith(".hook") and os.path.islink(path(absolute)):
                send_config_files(run, module, [absolute], seen, follow=True)
    for pattern in DNF_PLUGIN_DIRS:
        skipped = []
        matches = glob_absolute(pattern, skipped, run)
        for gap in skipped:
            run.stream.record(module, "not_examined", gap)
        for directory in matches:
            collect_tree(run, module, directory, seen, max_depth=2, follow=((directory + "/",), 2))


# --- Logs, boots and the kernel (DESIGN.md §8.1, §8.2) -------------------------------

# Kernel messages, systemd's own (units started and stopped, shutdown),
# logind's (power-off and reboot requests) and core-dump reports. Terms
# joined by "+" are alternatives, as are values of one field.
JOURNAL_SYSTEM_MATCHES = (
    "_TRANSPORT=kernel",
    "+",
    "_PID=1",
    "+",
    "SYSLOG_IDENTIFIER=systemd-logind",
    "SYSLOG_IDENTIFIER=systemd-coredump",
    "SYSLOG_IDENTIFIER=systemd-shutdown",
)


def module_system_journal(run):
    """Kernel, systemd, logind and core-dump messages from the journal,
    within the window: out-of-memory kills, segfaults, oopses, module
    loads, unit starts and stops, shutdowns and reboots."""
    run_command(
        run,
        "system_journal",
        "journalctl",
        journal_args(run) + list(JOURNAL_SYSTEM_MATCHES),
        transform=mask_journal_line,
    )


def module_boots(run):
    """The journal's list of boots, as text (JSON output needs systemd 251,
    newer than Ubuntu 22.04's)."""
    run_command(run, "boots", "journalctl", ["--list-boots", "--no-pager"])


# Login records. wtmp (logins, logouts, boots, shutdowns) and btmp (failed
# logins) are binary, so masking can't run on them as they are: they are
# parsed here and only their text fields, masked, are sent. btmp's user
# field is where a password typed at the login prompt by mistake ends up.
# glibc's record: type, pid, line, id, user, host, exit status, session,
# time (seconds, microseconds), address, reserved. Most 64-bit
# architectures keep 32-bit session and time fields there (384 bytes);
# AArch64 has 64-bit ones (400 bytes). Any other architecture is reported
# as unsupported rather than guessed at.
UTMP_LAYOUTS = {
    "x86_64": struct.Struct("=hxxi32s4s32s256shhiii16s20s"),
    "ppc64le": struct.Struct("=hxxi32s4s32s256shhiii16s20s"),
    "s390x": struct.Struct("=hxxi32s4s32s256shhiii16s20s"),
    "aarch64": struct.Struct("=hxxi32s4s32s256shhqqq16s20s4x"),
}


def utmp_layout():
    """This server's login-record layout, or None if it isn't known."""
    return UTMP_LAYOUTS.get(platform.machine())


UTMP_TYPES = {
    0: "empty",
    1: "run_level",
    2: "boot_time",
    3: "new_time",
    4: "old_time",
    5: "init_process",
    6: "login_process",
    7: "user_process",
    8: "dead_process",
    9: "accounting",
}
_LOGIN_RECORD_FILE = re.compile(r"^(?:wtmp|btmp)(?:[-.][\w.-]+)?$")
MAX_LOGIN_RECORDS = 200000
LATEST_RECORD_TIME = 253402300799  # 9999-12-31T23:59:59Z, the last a timestamp can show
# Newer systems keep login records in SQLite instead (wtmpdb, lastlog2):
# described here, read in a later version.
LOGIN_DATABASES = ("/var/lib/wtmpdb/wtmp.db", "/var/lib/lastlog/lastlog2.db")


def _utmp_text(raw, counts):
    text = raw.split(b"\0", 1)[0]
    if not text:
        return ""
    masked, found = mask_text(text + b"\n")
    for kind, count in found.items():
        counts[kind] = counts.get(kind, 0) + count
    return masked.rstrip(b"\n").decode("utf-8", errors="replace")


def _utmp_user(raw, counts, failed):
    """A record's user name, masked; in btmp (failed logins), withheld
    unless it names a local account, since a name typed at the prompt by
    mistake can be a password."""
    name = raw.split(b"\0", 1)[0]
    if failed and name and name not in local_account_names():
        counts["unknown_user"] = counts.get("unknown_user", 0) + 1
        return (MASK % b"unknown_user").decode("ascii")
    return _utmp_text(raw, counts)


def _utmp_address(raw):
    if not any(raw):
        return None
    if not any(raw[4:]):
        return socket.inet_ntop(socket.AF_INET, raw[:4])
    return socket.inet_ntop(socket.AF_INET6, raw)


def send_login_records(run, module, absolute, layout):
    """Parse one wtmp or btmp file: a `login_record` for each record in the
    window, then a `login_file` summary (records before the window, blank
    records — zeroed, as log cleaners leave them — and a partial record at
    the end). Masked text fields only; nothing else of the file is sent."""
    suffix = os.path.splitext(absolute)[1]
    if suffix in _COMPRESSED and suffix not in _OPENERS:
        details = describe_unreadable(absolute)
        details["reason"] = f"{_COMPRESSED[suffix]}-compressed; this server's Python can't open it"
        run.stream.record(module, "unreadable_file", details)
        return
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        details = describe_unreadable(absolute)
        details["reason"] = str(exc)
        run.stream.record(module, "unreadable_file", details)
        return
    refusal = run.refusal(absolute, info)
    if refusal:
        raw.close()
        details = describe_unreadable(absolute)
        details["reason"] = refusal
        run.stream.record(module, "unreadable_file", details)
        return
    opener = _OPENERS.get(suffix, (None, None))[1]
    since = run.since.timestamp()
    failed = absolute.rsplit("/", 1)[-1].startswith("btmp")
    summary = {
        "path": absolute,
        "meta": file_meta(info, _COMPRESSED.get(suffix)),
        "record_size": layout.size,
    }
    counts = {"records": 0, "blank": 0, "bad_time": 0, "before_window": 0, "sent": 0}
    masked, first, last, partial, cut, error = {}, None, None, 0, None, None
    try:
        with raw:
            reader = opener(raw) if opener else raw
            with reader:
                while True:
                    if run.out_of_time():
                        cut = "time"
                        break
                    block = reader.read(layout.size * 1024)
                    if not block:
                        break
                    whole = len(block) - len(block) % layout.size
                    if whole < len(block):  # only possible at the end of the file
                        more = reader.read(layout.size)
                        if more:
                            block += more
                            whole = len(block) - len(block) % layout.size
                        partial = len(block) - whole
                    for offset in range(0, whole, layout.size):
                        piece = block[offset : offset + layout.size]
                        counts["records"] += 1
                        if not any(piece):
                            counts["blank"] += 1
                            continue
                        fields = layout.unpack(piece)
                        kind, pid, line, ident, user, host = fields[:6]
                        term, status, session, seconds, micros, address = fields[6:12]
                        if not (0 <= seconds <= LATEST_RECORD_TIME and 0 <= micros < 1000000):
                            # Damaged or forged: counted, never allowed to stop
                            # the file's other records or skew its first/last times.
                            counts["bad_time"] += 1
                            continue
                        first = seconds if first is None else min(first, seconds)
                        last = seconds if last is None else max(last, seconds)
                        if seconds < since:
                            counts["before_window"] += 1
                            continue
                        if counts["sent"] >= MAX_LOGIN_RECORDS:
                            cut = "records"
                            continue
                        counts["sent"] += 1
                        run.stream.record(
                            module,
                            "login_record",
                            {
                                "path": absolute,
                                "index": counts["records"] - 1,
                                "type": UTMP_TYPES.get(kind, kind),
                                "pid": pid,
                                "line": _utmp_text(line, masked),
                                "id": _utmp_text(ident, masked),
                                "user": _utmp_user(user, masked, failed),
                                "host": _utmp_text(host, masked),
                                "exit": [term, status],
                                "session": session,
                                "time": iso_from_timestamp(seconds + micros / 1e6),
                                "address": _utmp_address(address),
                            },
                        )
    except _DECOMPRESS_ERRORS as exc:
        error = f"{type(exc).__name__}: {exc}"
    summary.update(counts)
    summary.update(
        {
            "partial_bytes": partial,
            "first_time": iso_from_timestamp(first) if first is not None else None,
            "last_time": iso_from_timestamp(last) if last is not None else None,
            "masked": masked,
            "truncated": cut is not None,
            "truncated_reason": cut,
        }
    )
    if error:
        summary["error"] = error
    run.stream.record(module, "login_file", summary)
    if cut == "time":
        raise ModuleTimeout()


def module_login_records(run):
    """wtmp and btmp and their rotations, parsed (see send_login_records);
    the SQLite login databases of newer systems described, not yet read."""
    module = "login_records"
    try:
        names, listing_cut = list_directory("/var/log", MAX_DIR_FILES * 4, run)
    except OSError as exc:
        raise OSError(f"/var/log could not be listed: {exc}") from exc
    if listing_cut:
        run.stream.record(module, "listing_truncated", {"path": "/var/log"})
    found = sorted(n for n in names if _LOGIN_RECORD_FILE.match(n))
    layout = utmp_layout()
    run.stream.record(
        module,
        "login_files",
        {"names": found, "machine": platform.machine(), "supported": layout is not None},
    )
    for name in found if layout is not None else ():
        run.check_time()
        send_login_records(run, module, "/var/log/" + name, layout)
    for absolute in LOGIN_DATABASES:
        facts = path_facts(absolute)
        if facts is not None:
            run.stream.record(module, "login_database", facts)


# Where core dumps and crash reports are kept: listed, never read (a dump
# or an apport report holds the crashed program's memory).
CRASH_DIRS = ("/var/lib/systemd/coredump", "/var/crash", "/var/lib/apport/coredump")


def module_crash_dumps(run):
    """Listings of the core-dump and crash-report directories."""
    module = "crash_dumps"
    seen = set()
    for top in CRASH_DIRS:
        directory, risk = resolve_links(top)
        if risk:
            run.stream.record(module, "not_examined", {"path": top, "reason": risk})
            continue
        try:
            info = os.lstat(path(directory))
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) in seen:
            continue
        seen.add((info.st_dev, info.st_ino))
        walk = Walk(run, directory, max_depth=2, max_entries=5000, hash_files=None)
        for entry in walk:
            run.stream.record(module, "file", entry)
        run.stream.record(module, "walk_summary", walk.summary())
        run.check_time()


# name size refcount used-by state address [(taint letters, then "+" while
# loading or "-" while unloading)]; the refcount is -1 while unloading.
_PROC_MODULE = re.compile(r"^(\S+) (\d+) (-?\d+|-) (\S+) (\S+) \S+(?: \(([A-Z]*)([+-]?)\))?$")
# The kernel's settings for loading modules: signatures enforced, loading
# switched off, lockdown.
MODULE_POLICY_FILES = {
    "sig_enforce": "/sys/module/module/parameters/sig_enforce",
    "modules_disabled": "/proc/sys/kernel/modules_disabled",
    "lockdown": "/sys/kernel/security/lockdown",
    "tainted": "/proc/sys/kernel/tainted",
}


def module_kernel_modules(run):
    """Loaded kernel modules (/proc/modules) with each one's taint flags
    (unsigned, out-of-tree, proprietary), and the module-loading policy.
    Load addresses are left out: they would reveal the kernel's layout."""
    module = "kernel_modules"
    text = read_small("/proc/modules", 4 * 1024 * 1024)
    if text is None:
        raise OSError("/proc/modules could not be read")
    for line in text.splitlines():
        run.check_time()
        match = _PROC_MODULE.match(line)
        if not match:
            run.stream.record(module, "unparsed_line", {"length": len(line)})
            continue
        name, size, refcount, used_by, state, taint, transition = match.groups()
        safe = name.replace("/", "")
        sys_taint = (
            read_small(f"/sys/module/{safe}/taint", 64) if safe not in ("", ".", "..") else None
        )
        run.stream.record(
            module,
            "kernel_module",
            {
                "name": name,
                "size": int(size),
                "refcount": None if refcount == "-" else int(refcount),
                "used_by": [u for u in used_by.split(",") if u and u != "-"],
                "state": state,
                "taint": taint or "",
                "transition": {"+": "loading", "-": "unloading"}.get(transition or ""),
                "sys_taint": sys_taint.strip() if sys_taint is not None else None,
            },
        )
    policy = {}
    for key, absolute in MODULE_POLICY_FILES.items():
        value = read_small(absolute, 4096)
        policy[key] = value.strip() if value is not None else None
    run.stream.record(module, "module_policy", policy)


# --- Package verification (DESIGN.md §8.5) ------------------------------------------

# rpm's database (SQLite, RHEL 9 and later), at its old and new locations.
RPM_DATABASES = ("/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite")
DPKG_STATUS = "/var/lib/dpkg/status"
DPKG_INFO = "/var/lib/dpkg/info"
DPKG_DIVERSIONS = "/var/lib/dpkg/diversions"
DPKG_CONFIG = "/etc/dpkg/dpkg.cfg"
DPKG_CONFIG_DIR = "/etc/dpkg/dpkg.cfg.d"
_DPKG_PATH_FILTER = re.compile(r"^\s*(path-exclude|path-include)[=\s]\s*(\S+)\s*$")
# Checked first, so a short time limit still covers what an intruder
# replaces: programs, PAM modules, the dynamic loader and libc, sshd.
CRITICAL_PACKAGE_PATHS = re.compile(
    r"^/(?:usr/)?(?:s?bin/|lib(?:64|exec|/[^/]+-linux-gnu)?/(?:security/|ld-|libc\.|libpam|openssh/))"
)
# Data that runs nowhere: present or missing is checked, contents aren't
# hashed — on a server they can be gigabytes (firmware, documentation) and
# would use the time limit up before what matters. Kernel modules are code
# and stay hashed.
BULK_PACKAGE_PATHS = re.compile(
    r"^/(?:usr/)?(?:share/(?:doc|man|info|locale|i18n|icons|fonts|zoneinfo|help|gtk-doc|javadoc)"
    r"|lib/firmware)/"
)
MAX_PACKAGE_FILES = 500000


def record_checksum_stores(run, module, directory, hash_files, depth=1):
    """List where the package manager keeps the checksums it is checked
    against. They live on the same server, so root can rewrite them along
    with the file they describe; their hashes and change times let a
    rewrite show against the baseline (and a list changed long after its
    package's other files stand out on a first check)."""
    top, risk = resolve_links(directory)
    if risk:
        run.stream.record(module, "not_examined", {"path": directory, "reason": risk})
        return
    if not os.path.isdir(path(top)):
        return
    walk = Walk(run, top, max_depth=depth, max_entries=MAX_PACKAGE_FILES, hash_files=hash_files)
    for entry in walk:
        run.stream.record(module, "checksum_store", entry)
    run.stream.record(module, "walk_summary", walk.summary())
    run.check_time()


def dpkg_diversions():
    """{original path: (diverted-to path, diverting package)} from dpkg's
    diversions file (groups of three lines; ":" is a local diversion)."""
    lines = (read_small(DPKG_DIVERSIONS, 4 * 1024 * 1024) or "").splitlines()
    return {lines[i]: (lines[i + 1], lines[i + 2]) for i in range(0, len(lines) - 2, 3) if lines[i]}


def dpkg_path_filters():
    """dpkg's path-exclude and path-include options, in the order dpkg reads
    them (dpkg.cfg.d's files in name order, then dpkg.cfg): a package file
    a filter excludes was never installed (minimised images leave out
    documentation this way), so its absence is not a finding."""
    names = []
    try:
        listing, _ = list_directory(DPKG_CONFIG_DIR, MAX_DIR_FILES)
        names = [_join(DPKG_CONFIG_DIR, n) for n in listing]
    except OSError:
        pass
    filters = []
    for absolute in names + [DPKG_CONFIG]:
        for line in (read_small(absolute, CONFIG_FILE_BYTES) or "").splitlines():
            match = _DPKG_PATH_FILTER.match(line)
            if match:
                filters.append((match.group(1) == "path-exclude", match.group(2)))
    return filters


def dpkg_excluded(filters, absolute):
    """Whether dpkg's filters leave this path out: the last matching filter
    decides (dpkg matches with fnmatch, "*" crossing "/")."""
    excluded = False
    for exclude, pattern in filters:
        if fnmatch.fnmatchcase(absolute, pattern):
            excluded = exclude
    return excluded


REFUSED = "refused: "


def store_refusal(run, absolute):
    """Why a package manager's own list or status file must not be read (a
    hard link to a protected file, say: what's parsed from it ends up in
    records), or None."""
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError):
        return None  # the read itself reports this
    with raw:
        return run.refusal(absolute, info, key_file=True)


def digest_of(run, absolute, algorithm="md5", walked=False):
    """(hex digest, None) of a regular file, or (None, why not): "missing",
    "time", REFUSED + the reason for a protected file, or an error. With
    `walked` (a file found by walking, not named by a package), no hard
    link is hashed, even a root-owned one under /usr."""
    try:
        raw, info = open_regular_file(absolute)
    except FileNotFoundError:
        return None, "missing"
    except UnsafePath as exc:
        return None, exc.reason
    except (OSError, ValueError) as exc:
        return None, str(exc)
    # A package list could name a protected file (or a diversion lead to
    # one): the same rules as for any hash apply before a byte is read.
    opened = absolute
    if info.st_nlink > 1:  # judged by where it is: /bin can be a link to /usr/bin
        folder, name = absolute.rsplit("/", 1)
        opened = (resolve_links(folder or "/")[0] or "").rstrip("/") + "/" + name
    refusal = run.refusal(opened, info, key_file=True, walked=walked)
    if refusal:
        raw.close()
        return None, REFUSED + refusal
    # The packages' own formats (dpkg: MD5), not a security choice.
    digest = hashlib.new(algorithm, usedforsecurity=False)
    with raw:
        try:
            while True:
                if run.out_of_time():
                    return None, "time"
                block = raw.read(CHUNK_BYTES * 4)
                if not block:
                    break
                digest.update(block)
        except OSError as exc:
            return None, str(exc)
    return digest.hexdigest(), None


def not_a_file_now(absolute):
    """What stands where a package put a regular file, or None if it's still one: the program
    started is then the one a link leads to, and no digest would say so."""
    try:
        mode = os.lstat(path(absolute)).st_mode
        if stat.S_ISREG(mode):
            return None
        if stat.S_ISLNK(mode):
            return "a link to " + masked(os.readlink(path(absolute))[:500])[0] + " now"
    except OSError:
        return None
    return "not a regular file now"


def _package_order(item):
    absolute = item[1]
    if CRITICAL_PACKAGE_PATHS.match(absolute):
        return 0
    return 2 if BULK_PACKAGE_PATHS.match(absolute) else 1


def dpkg_conffiles():
    """([(package, path, md5)], truncated) of installed packages'
    configuration files, from dpkg's status file (their md5sums aren't in
    the .md5sums lists). Raises OSError if the status file can't be read."""
    text, truncated = read_whole_lines(DPKG_STATUS, 64 * 1024 * 1024)
    if text is None:
        raise OSError(f"{DPKG_STATUS} could not be read")
    found, package, in_conffiles = [], None, False
    for line in text.splitlines():
        if line.startswith("Package: "):
            package, in_conffiles = line[9:].strip(), False
        elif line.startswith("Conffiles:"):
            in_conffiles = True
        elif in_conffiles and line.startswith(" /"):
            parts = line.split()
            if len(parts) >= 2 and "obsolete" not in parts[2:]:
                found.append((package, parts[0], parts[1]))
        else:
            in_conffiles = False
    return found, truncated


def verify_dpkg(run, module):
    """Each package file's MD5 against dpkg's .md5sums lists, critical paths
    first, then configuration files against dpkg's status file. Sends only
    the differences (`package_file_changed`, `conffile_changed`) and a
    summary; a changed configuration file is usually an administrator's
    edit, so it is kept apart."""
    # The status file holds the configuration files' checksums: listed and
    # hashed with the other stores, so a rewrite of either shows.
    record_checksum_stores(run, module, DPKG_INFO, hash_files="all")
    status = path_facts(DPKG_STATUS) or {"path": DPKG_STATUS}
    digest, problem = digest_of(run, DPKG_STATUS, "sha256")  # under the protection rules
    if digest:
        status["sha256"] = digest
    else:
        status["hash_skipped"] = problem
    run.stream.record(module, "checksum_store", status)
    names, listing_cut = list_directory(DPKG_INFO, MAX_PACKAGE_FILES, run)
    diversions = dpkg_diversions()
    filters = dpkg_path_filters()
    entries, packages, malformed = [], 0, 0
    unreadable_lists, truncated_lists, cut = [], [], None
    for name in names:
        if not name.endswith(".md5sums"):
            continue
        if run.out_of_time():
            cut = "time"
            break
        if len(entries) >= MAX_PACKAGE_FILES:
            listing_cut = True
            break
        packages += 1
        package = name[: -len(".md5sums")].split(":", 1)[0]
        absolute = _join(DPKG_INFO, name)
        text, list_cut = (
            (None, False)
            if store_refusal(run, absolute)
            else read_whole_lines(absolute, 16 * 1024 * 1024, "surrogateescape")
        )
        if text is None:
            unreadable_lists.append(name)  # its files go unchecked: a gap, said so
            continue
        if list_cut:
            truncated_lists.append(name)
        for line in text.splitlines():
            digest, _, relative = line.partition("  ")
            if len(digest) != 32 or not relative:
                malformed += 1
                continue
            entries.append((package, "/" + relative.lstrip("/"), digest.lower()))
            if len(entries) >= MAX_PACKAGE_FILES:
                listing_cut = True
                break
    entries.sort(key=_package_order)
    counts = {
        "checked": 0,
        "changed": 0,
        "missing": 0,
        "excluded": 0,
        "unreadable": 0,
        "refused": 0,
        "not_hashed": 0,
    }
    critical_total = sum(1 for e in entries if _package_order(e) == 0)
    critical_checked = 0
    for package, absolute, expected in entries if cut is None else ():
        if run.out_of_time():
            cut = "time"
            break
        diverted = diversions.get(absolute)
        actual_path = diverted[0] if diverted and diverted[1] != package else absolute
        if _package_order((package, absolute)) == 2:
            try:
                os.lstat(path(actual_path))
                counts["not_hashed"] += 1  # data that runs nowhere: present is enough
                continue
            except FileNotFoundError:
                actual, problem = None, "missing"
            except OSError as exc:
                actual, problem = None, str(exc)
        else:
            actual, problem = digest_of(run, actual_path)
        if problem == "time":
            cut = "time"
            break
        counts["checked"] += 1
        if _package_order((package, absolute)) == 0:
            critical_checked += 1
        if actual == expected:
            continue
        if problem == "missing" and dpkg_excluded(filters, absolute):
            counts["excluded"] += 1  # never installed: left out by path-exclude
            continue
        kind = "missing" if problem == "missing" else "unreadable" if problem else "changed"
        if problem and problem.startswith(REFUSED):
            kind = "refused"  # a protected file: never read, not even to hash
        elif kind == "unreadable" and not_a_file_now(actual_path):
            kind, problem = "changed", not_a_file_now(actual_path)
        counts[kind] += 1
        details = {"package": package, "path": absolute, "result": kind}
        if actual_path != absolute:
            details["diverted_to"] = actual_path
        if problem and problem != "missing":
            details["reason"] = problem
        run.stream.record(module, "package_file_changed", details)
    conffiles = {"checked": 0, "changed": 0, "missing": 0, "unreadable": 0}
    status_truncated = False
    status_refused = bool(store_refusal(run, DPKG_STATUS))
    if cut is None and not status_refused:
        found, status_truncated = dpkg_conffiles()
        for package, absolute, expected in found:
            if run.out_of_time():
                cut = "time"
                break
            actual, problem = digest_of(run, absolute)
            if problem == "time":
                cut = "time"
                break
            conffiles["checked"] += 1
            if actual == expected:
                continue
            kind = "missing" if problem == "missing" else "unreadable" if problem else "changed"
            conffiles[kind] += 1
            details = {"package": package, "path": absolute, "result": kind}
            if kind == "unreadable":
                details["reason"] = problem
            run.stream.record(module, "conffile_changed", details)
    run.stream.record(
        module,
        "package_verify_summary",
        {
            "manager": "dpkg",
            "packages": packages,
            "files": len(entries),
            "malformed_lines": malformed,
            "critical_files": critical_total,
            "critical_checked": critical_checked,
            "files_result": counts,
            "conffiles": conffiles,
            "diversions": len(diversions),
            "path_filters": len(filters),
            "listing_truncated": listing_cut,
            "lists_unreadable": unreadable_lists,
            "lists_truncated": truncated_lists,
            "status_truncated": status_truncated,
            "status_refused": status_refused,
            # False when some package's files went unchecked for any reason.
            "complete": cut is None
            and not (
                listing_cut
                or unreadable_lists
                or truncated_lists
                or status_truncated
                or status_refused
                or malformed
            ),
            "truncated": cut is not None,
            "truncated_reason": cut,
        },
    )
    if cut == "time":
        raise ModuleTimeout()


# rpm's header tags used here, and its file flags and verify flags.
RPMTAG_NAME = 1000
RPMTAG_FILEMODES = 1030
RPMTAG_FILESTATES = 1029
RPMTAG_FILEDIGESTS = 1035
RPMTAG_FILELINKTOS = 1036
RPMTAG_FILEFLAGS = 1037
RPMTAG_FILEUSERNAME = 1039
RPMTAG_FILEGROUPNAME = 1040
RPMTAG_FILEVERIFYFLAGS = 1045
RPMTAG_DIRINDEXES = 1116
RPMTAG_BASENAMES = 1117
RPMTAG_DIRNAMES = 1118
RPMTAG_FILECAPS = 5010
RPMTAG_FILEDIGESTALGO = 5011
RPMFILE_CONFIG = 1 << 0
RPMFILE_MISSINGOK = 1 << 3
RPMFILE_GHOST = 1 << 6
RPMVERIFY_FILEDIGEST = 1 << 0
RPMVERIFY_LINKTO = 1 << 2
RPMVERIFY_USER = 1 << 3
RPMVERIFY_GROUP = 1 << 4
RPMVERIFY_MODE = 1 << 6
RPMVERIFY_CAPS = 1 << 8
RPM_DIGESTS = {1: "md5", 2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}


class RpmHeader:
    """One package header, as rpm stores it in its database: a count of
    index entries and of data bytes, the entries (tag, type, offset,
    count), then the data. Every read is bounds-checked: a damaged or
    hostile header raises ValueError, never reads past its own data."""

    def __init__(self, blob):
        if len(blob) < 8:
            raise ValueError("short header")
        entries, size = struct.unpack(">II", blob[:8])
        start = 8 + 16 * entries
        if entries > 100000 or start + size > len(blob):
            raise ValueError("header sizes don't fit")
        self.data = blob[start : start + size]
        self.tags = {}
        for i in range(entries):
            tag, kind, offset, count = struct.unpack(">iiii", blob[8 + 16 * i : 24 + 16 * i])
            self.tags[tag] = (kind, offset, count)

    def get(self, tag):
        if tag not in self.tags:
            return None
        kind, offset, count = self.tags[tag]
        if offset < 0 or count < 0 or offset > len(self.data):
            raise ValueError("entry outside the header")
        if kind == 6:  # one string
            end = self.data.index(b"\0", offset)
            return self.data[offset:end].decode("utf-8", errors="replace")
        if kind in (8, 9):  # string array, translated strings
            values, at = [], offset
            for _ in range(count):
                end = self.data.index(b"\0", at)
                values.append(self.data[at:end].decode("utf-8", errors="surrogateescape"))
                at = end + 1
            return values
        # char and int8 (file states), int16 (modes), int32, int64
        widths = {1: "B", 2: "B", 3: "H", 4: "I", 5: "Q"}
        if kind in widths:
            item = struct.Struct(">" + widths[kind])
            end = offset + item.size * count
            if end > len(self.data):
                raise ValueError("entry outside the header")
            return [v[0] for v in item.iter_unpack(self.data[offset:end])]
        return None


def rpm_entries(run, module, database):
    """Every packaged file's record from rpm's database (rpm_headers).
    Returns (entries, packages, malformed headers, truncated, pending
    bytes); each entry is (package, path, expected
    digest, algorithm, mode, file flags, verify flags, link target, owner,
    group, capabilities as cap_to_text writes them). Reading stops at
    MAX_PACKAGE_FILES entries (truncated is then True) and at the module's
    deadline (ModuleTimeout)."""

    with rpm_headers(run, database) as (headers, pending):
        return (*_rpm_entries(run, headers), pending)


def _rpm_entries(run, headers):
    # Headers one at a time, so only the file entries are held in memory.
    entries, packages, malformed, truncated = [], 0, 0, False
    for blob in headers:
        if len(entries) >= MAX_PACKAGE_FILES:
            truncated = True
            break
        run.check_time()
        try:
            header = RpmHeader(bytes(blob))
            names = header.get(RPMTAG_BASENAMES)
            if not names:
                continue  # gpg-pubkey and other file-less entries
            packages += 1
            package = header.get(RPMTAG_NAME) or "?"
            dirs = header.get(RPMTAG_DIRNAMES)
            indexes = header.get(RPMTAG_DIRINDEXES)
            digests = header.get(RPMTAG_FILEDIGESTS) or [""] * len(names)
            modes = header.get(RPMTAG_FILEMODES) or [0] * len(names)
            states = header.get(RPMTAG_FILESTATES) or [0] * len(names)
            flags = header.get(RPMTAG_FILEFLAGS) or [0] * len(names)
            verify = header.get(RPMTAG_FILEVERIFYFLAGS) or [0xFFFFFFFF] * len(names)
            links = header.get(RPMTAG_FILELINKTOS) or [""] * len(names)
            users = header.get(RPMTAG_FILEUSERNAME) or [None] * len(names)
            groups = header.get(RPMTAG_FILEGROUPNAME) or [None] * len(names)
            capabilities = header.get(RPMTAG_FILECAPS) or [""] * len(names)
            numbers = (*modes, *states, *flags, *verify)
            if not isinstance(package, str) or not all(isinstance(n, int) for n in numbers):
                raise ValueError("a name or flags of another type")
            algorithm = RPM_DIGESTS.get((header.get(RPMTAG_FILEDIGESTALGO) or [1])[0])
            for i, name in enumerate(names):
                if states[i] != 0:  # not installed (excluded docs, other arch)
                    continue
                entries.append(
                    (
                        package,
                        dirs[indexes[i]] + name,
                        digests[i],
                        algorithm,
                        modes[i],
                        flags[i],
                        verify[i],
                        links[i],
                        users[i],
                        groups[i],
                        capabilities[i],
                    )
                )
        except (ValueError, IndexError, TypeError, struct.error):
            malformed += 1
    return entries, packages, malformed, truncated


SERVICE_DIR = "/usr/lib/systemd/system/"
# What a unit says of the folders systemd makes and opens for its service.
SERVICE_FOLDER_KEYS = tuple(
    f"{kind}Directory{what}" for kind in ("State", "Cache", "Logs") for what in ("", "Mode")
) + ("DynamicUser",)
MAX_SERVICES = 200


def service_folder_lines(data):
    """The `Key=value` lines of a unit's [Service] section that set its folders, in order; None
    when one is continued on the next line, is over the limit, or stands where an earlier line
    (or a section's name) continues: what the unit sets isn't known then."""
    lines, section, continued = [], None, False
    for line in data.decode("utf-8", errors="replace").split("\n"):  # as systemd splits them
        line = line.strip()
        if line.startswith(("#", ";")):
            continue  # inside a continued line too
        inside, continued = continued, line.endswith("\\")
        key, found, value = line.partition("=")
        key = key.strip()
        folders = bool(found) and key in SERVICE_FOLDER_KEYS
        if line.startswith("["):
            if inside or continued:
                return None
            section = line
        elif folders and (inside or continued or len(line) > MAX_DECLARED_LINE):
            return None
        elif folders and section == "[Service]":
            lines.append(f"{key}={value.strip()}")
    return lines


def record_package_services(run, module, entries, packages):
    """`package_service` records, {path, package, lines}: what the services of the packages with
    a folder whose mode changed say of their own folders, each only when its unit is exactly its
    package's, by the digest in rpm's database. systemd sets a service's state, cache and log
    folders to the mode its unit asks for (0755 unless it says) at each start: Alma 10's fwupd
    ships /var/lib/fwupd closed, and its service opens it."""
    sent = 0
    for package, absolute, expected, algorithm, mode, flags, *_ in entries:
        if package not in packages or not absolute.startswith(SERVICE_DIR):
            continue
        name = absolute[len(SERVICE_DIR) :]
        if "/" in name or not name.endswith(".service") or not stat.S_ISREG(mode):
            continue
        if flags & (RPMFILE_GHOST | RPMFILE_CONFIG) or not expected:
            continue
        if algorithm not in ("sha256", "sha384", "sha512"):  # md5 and sha1 can be matched
            continue
        if sent >= MAX_SERVICES or run.out_of_time():
            return  # the folders left over keep their finding
        data, _ = _declared_read(run, absolute)
        if data is None or hashlib.new(algorithm, data).hexdigest() != expected:
            continue
        lines = service_folder_lines(data)
        if lines:
            sent += 1
            run.stream.record(
                module, "package_service", {"path": absolute, "package": package, "lines": lines}
            )


_KERNEL = re.compile(r"^(?:/usr)?/lib/modules/([^/]+)/vmlinuz$")


def verify_kernel_copies(run, module, entries, counts):
    """Each installed kernel's copy in /boot against the digest its package has for the one in
    /lib/modules: the package lists the copy as %ghost, with no content. One that is missing is
    said only if another is there: a server can start its kernels from elsewhere. Returns "time"
    if that ran out."""
    digests = {}
    for entry in entries:
        found = _KERNEL.match(entry[1])
        if found and entry[2] and entry[3]:
            digests[found.group(1)] = entry[2], entry[3]
    missing, there = [], 0
    for entry in entries:
        package, absolute = entry[:2]
        known = digests.get(absolute[len("/boot/vmlinuz-") :])
        if not absolute.startswith("/boot/vmlinuz-") or not entry[5] & RPMFILE_GHOST or not known:
            continue
        actual, problem = digest_of(run, absolute, known[1])
        if problem == "time":
            return "time"
        if problem == "missing":
            missing.append((package, absolute))
            continue
        there += 1
        if actual == known[0]:
            continue
        other = not_a_file_now(absolute) if problem else None
        kind = "changed" if other or not problem else "unreadable"
        if problem and problem.startswith(REFUSED):
            kind = "refused"
        counts[kind] += 1
        reason = other or problem
        report_package_change(run, module, package, absolute, kind, False, reason)
    for package, absolute in missing if there else ():
        counts["missing"] += 1
        report_package_change(run, module, package, absolute, "missing", False)
    return None


def verify_rpm(run, module, database):
    """rpm -V's checks, done here from rpm's own database: digest, symlink
    target, mode, owner and group of every installed file (owners compared
    by name, as rpm does, through /etc/passwd and /etc/group) and file
    capabilities, critical paths first. %ghost
    files are skipped, a missing %missingok file is fine, and each file's
    verify flags are honoured. Sends only the differences and a summary."""
    try:
        entries, packages, malformed, listing_cut, pending = rpm_entries(run, module, database)
    except ImportError:
        run.stream.record(module, "package_verify_unsupported", {"reason": "no sqlite3 module"})
        return
    entries.sort(key=_package_order)
    counts = {
        "checked": 0,
        "changed": 0,
        "missing": 0,
        "mode": 0,
        "owner": 0,
        "group": 0,
        "capabilities": 0,
        "link": 0,
        "unreadable": 0,
        "refused": 0,
        "not_hashed": 0,
    }
    config = {"checked": 0, "changed": 0, "missing": 0}
    critical_total = sum(1 for e in entries if _package_order(e) == 0 and not e[5] & RPMFILE_GHOST)
    critical_checked, cut = 0, verify_kernel_copies(run, module, entries, counts)
    folders_changed = set()  # the packages with a folder whose mode isn't theirs
    uid_names, gid_names = local_id_names()
    for (
        package,
        absolute,
        expected,
        algorithm,
        mode,
        flags,
        verify,
        link,
        user,
        group,
        recorded_caps,
    ) in entries:
        if run.out_of_time():
            cut = "time"
            break
        if flags & RPMFILE_GHOST:
            continue
        is_config = bool(flags & RPMFILE_CONFIG)
        tally = config if is_config else counts
        tally["checked"] += 1
        if _package_order((package, absolute)) == 0:
            critical_checked += 1
        try:
            info = os.lstat(path(absolute))
        except FileNotFoundError:
            if not flags & RPMFILE_MISSINGOK:
                tally["missing"] += 1
                report_package_change(run, module, package, absolute, "missing", is_config)
            continue
        except OSError as exc:
            counts["unreadable"] += 1
            report_package_change(run, module, package, absolute, "unreadable", is_config, str(exc))
            continue
        owner = uid_names.get(info.st_uid)
        if verify & RPMVERIFY_USER and user and owner != user:
            counts["owner"] += 1
            report_package_change(
                run,
                module,
                package,
                absolute,
                "owner",
                is_config,
                expected_owner=user,
                owner=owner,
                uid=info.st_uid,
            )
        owning_group = gid_names.get(info.st_gid)
        if verify & RPMVERIFY_GROUP and group and owning_group != group:
            counts["group"] += 1
            report_package_change(
                run,
                module,
                package,
                absolute,
                "group",
                is_config,
                expected_group=group,
                group=owning_group,
                gid=info.st_gid,
            )
        if verify & RPMVERIFY_MODE and info.st_mode != mode:
            counts["mode"] += 1
            if stat.S_ISDIR(mode):
                folders_changed.add(package)
            report_package_change(
                run,
                module,
                package,
                absolute,
                "mode",
                is_config,
                expected_mode=format(mode, "o"),
                mode=format(info.st_mode, "o"),
            )
        if stat.S_ISREG(mode) and verify & RPMVERIFY_CAPS:
            try:
                expected_caps = parse_capabilities_text(recorded_caps)
            except ValueError:
                expected_caps = None  # rpm's text unreadable: compared as unknown
            try:
                actual_caps = file_capabilities(absolute)[0]
            except ValueError:
                actual_caps = {"(unreadable)": "?"}  # a damaged attribute is a finding
            except UnsafePath:
                actual_caps = expected_caps
            if expected_caps is not None and expected_caps != actual_caps:
                counts["capabilities"] += 1
                report_package_change(
                    run,
                    module,
                    package,
                    absolute,
                    "capabilities",
                    is_config,
                    expected_capabilities=recorded_caps or None,
                    capabilities=capabilities_text(actual_caps) if actual_caps else None,
                )
        if stat.S_ISLNK(mode):
            if verify & RPMVERIFY_LINKTO:
                try:
                    target = os.readlink(path(absolute))
                except OSError:
                    target = None
                if target != link:
                    counts["link"] += 1
                    report_package_change(run, module, package, absolute, "link", is_config)
            continue
        if not (stat.S_ISREG(mode) and expected and algorithm and verify & RPMVERIFY_FILEDIGEST):
            continue
        if _package_order((package, absolute)) == 2:
            counts["not_hashed"] += 1  # data that runs nowhere: mode and owner were checked
            continue
        actual, problem = digest_of(run, absolute, algorithm)
        if problem == "time":
            cut = "time"
            break
        if actual != expected:
            if problem:
                kind = "refused" if problem.startswith(REFUSED) else "unreadable"
                counts[kind] += 1
                problem = not_a_file_now(absolute) or problem
                report_package_change(run, module, package, absolute, kind, is_config, problem)
            else:
                tally["changed"] += 1
                report_package_change(run, module, package, absolute, "changed", is_config)
    if cut is None and folders_changed:
        record_package_services(run, module, entries, folders_changed)
    run.stream.record(
        module,
        "package_verify_summary",
        {
            "manager": "rpm",
            "database": database,
            "packages": packages,
            "files": len(entries),
            "malformed_headers": malformed,
            "critical_files": critical_total,
            "critical_checked": critical_checked,
            "files_result": counts,
            "conffiles": config,
            # The write-ahead log couldn't be read: recently changed
            # packages may look stale.
            "wal_pending": bool(pending),
            "listing_truncated": listing_cut,
            # False when some installed file went unchecked for any reason.
            "complete": cut is None and not (listing_cut or malformed),
            "truncated": cut is not None,
            "truncated_reason": cut,
        },
    )
    if cut == "time":
        raise ModuleTimeout()


def local_id_names():
    """({uid: name}, {gid: name}) from /etc/passwd and /etc/group (the first
    name for an id, as getpwuid would give)."""
    accounts, _ = read_accounts()
    uids = {}
    for account in accounts or ():
        uids.setdefault(account["uid"], account["name"])
    gids = {}
    text, _ = read_whole_lines("/etc/group", ACCOUNT_FILE_BYTES)
    for line in (text or "").splitlines():
        fields = line.split(":")
        if len(fields) == 4 and fields[0]:
            gids.setdefault(_days(fields[2]), fields[0])
    return uids, gids


def report_package_change(run, module, package, absolute, result, is_config, reason=None, **extra):
    details = {"package": package, "path": absolute, "result": result}
    if reason:
        details["reason"] = reason
    details.update(extra)
    run.stream.record(module, "conffile_changed" if is_config else "package_file_changed", details)


def module_package_verify(run):
    """Package verification: rpm's checks from its own database on the RHEL
    family, dpkg's checksums on Ubuntu, pacman's on the Arch family (DESIGN.md
    §8.5). No package-manager command is run."""
    module = "package_verify"
    databases, seen = [], set()
    for candidate in RPM_DATABASES:
        resolved, risk = resolve_links(candidate)
        if risk or resolved in seen or not os.path.isfile(path(resolved)):
            continue
        seen.add(resolved)
        databases.append(resolved)
    has_dpkg = os.path.lexists(path(DPKG_STATUS))
    has_pacman = os.path.isdir(path(PACMAN_LOCAL))
    run.stream.record(
        module, "package_managers", {"rpm": databases, "dpkg": has_dpkg, "pacman": has_pacman}
    )
    if has_dpkg:
        verify_dpkg(run, module)
    for database in databases:
        record_checksum_stores(run, module, os.path.dirname(database), hash_files=None)
        verify_rpm(run, module, database)
    if has_pacman:
        verify_pacman(run, module)


# pacman's local database (Arch Linux and its family, Omarchy among them): a folder per
# installed package, NAME-[EPOCH:]VERSION-RELEASE, holding `desc` (name, version, dates, how it
# was validated), `files` (its paths, and the configuration files it backs up) and `mtree` (gzip:
# every file's type, mode, owner and SHA-256). An intruder can plant or rewrite any of them, so
# each is read with a cap on its size, its lines and the time it takes.
PACMAN_LOCAL = "/var/lib/pacman/local"
PACMAN_CONF = "/etc/pacman.conf"
PACMAN_DESC_BYTES = 256 * 1024  # a real desc is a few KB
PACMAN_FILES_BYTES = 32 * 1024 * 1024  # a real files list is at most a few MB
PACMAN_MTREE_BYTES = 32 * 1024 * 1024  # decompressed; a real mtree is at most a few MB
PACMAN_LINE_BYTES = 64 * 1024
# The fields of desc the collector uses; the rest (dependencies, the packager…) aren't kept.
_PACMAN_DESC_FIELDS = (
    "NAME",
    "VERSION",
    "ARCH",
    "BUILDDATE",
    "INSTALLDATE",
    "VALIDATION",
    "REASON",
)
# The mtree keywords the check uses: /set keeps only these, so a long /set line costs nothing.
_MTREE_KEYS = ("type", "mode", "uid", "gid", "sha256digest", "md5digest", "link")
# The package's own metadata, listed in its mtree but never installed.
_PACMAN_METADATA = frozenset({"/.BUILDINFO", "/.PKGINFO", "/.INSTALL", "/.MTREE", "/.CHANGELOG"})
_MTREE_ESCAPE = re.compile(rb"\\([0-7]{3})")
_MTREE_TYPES = {"file": stat.S_IFREG, "dir": stat.S_IFDIR, "link": stat.S_IFLNK}
_PACMAN_FOLDER = re.compile(r"^[a-zA-Z0-9@._+:-]{1,255}$")


def pacman_lines(raw, limit):
    """(lines, state): a generator of a file object's lines as text (names keep their bytes,
    by surrogateescape), at most `limit` bytes in all, and a dict whose "cut" turns True if the
    limit stopped it. A line longer than PACMAN_LINE_BYTES comes as None, never held whole."""
    state = {"cut": False}

    def lines():
        total = 0
        while True:
            line = raw.readline(PACMAN_LINE_BYTES)
            if not line:
                return
            total += len(line)
            if total > limit:
                state["cut"] = True
                return
            if not line.endswith(b"\n") and len(line) == PACMAN_LINE_BYTES:
                while True:  # the rest of an over-long line, skipped within the same budget
                    more = raw.readline(PACMAN_LINE_BYTES)
                    total += len(more)
                    if total > limit:
                        state["cut"] = True
                        return
                    if not more or more.endswith(b"\n"):
                        break
                yield None
                continue
            yield line.rstrip(b"\n").decode("utf-8", errors="surrogateescape")

    return lines(), state


def pacman_fields(lines, wanted, most=64):
    """({FIELD: [values]}, damaged) of the `wanted` fields of a pacman database file: a %FIELD%
    line, then its values, one to a line, up to a blank line. `damaged` is True when a line was
    too long to read, or a wanted field had more than `most` values: what was kept may then be
    missing some."""
    fields, current, damaged = {}, None, False
    for line in lines:
        if line is None:
            damaged = True  # an over-long line: it may have been a field's name or value
            continue
        if line.startswith("%") and line.endswith("%") and len(line) > 2:
            current = fields.setdefault(line[1:-1], []) if line[1:-1] in wanted else None
        elif not line:
            current = None
        elif current is not None:
            if len(current) < most:
                current.append(line)
            else:
                damaged = True
    return fields, damaged


def _mtree_text(value):
    """A value as libarchive's mtree writes it: bytes outside plain ASCII as \\ooo."""
    raw = value.encode("utf-8", errors="surrogateescape")
    raw = _MTREE_ESCAPE.sub(lambda m: bytes([int(m.group(1), 8) & 0xFF]), raw)
    return raw.decode("utf-8", errors="surrogateescape")


def _mtree_path(word):
    """The absolute path an mtree entry names, or None for one pacman would never install
    (a NUL, an empty, "." or ".." part)."""
    if not word.startswith("./"):
        return None
    absolute = _mtree_text(word[1:])
    parts = absolute.split("/")[1:]
    if "\0" in absolute or any(part in ("", ".", "..") for part in parts):
        return None
    return absolute


def mtree_entries(run, lines, budget):
    """([(path, (type, mode, uid, gid, digest, algorithm, link))], malformed, cut) from a
    package's mtree, the /set defaults applied, at most `budget` entries (cut is then True).
    Its own metadata files are left out. Raises ModuleTimeout when time runs out."""
    defaults, entries, malformed = {}, [], 0
    for count, line in enumerate(lines):
        if count % 4096 == 0:
            run.check_time()
        if line is None:
            malformed += 1
            continue
        if not line or line.startswith("#"):
            continue
        words = line.split()
        if not words:
            continue  # blanks only
        if words[0] in ("/set", "/unset"):
            for word in words[1:]:
                key, _, value = word.partition("=")
                if key not in _MTREE_KEYS:
                    continue
                if words[0] == "/set":
                    defaults[key] = value
                else:
                    defaults.pop(key, None)
            continue
        if len(entries) >= budget:
            return entries, malformed, True
        absolute = _mtree_path(words[0])
        if absolute is None:
            malformed += 1
            continue
        if absolute in _PACMAN_METADATA:
            continue
        attributes = dict(defaults)
        for word in words[1:]:
            key, sep, value = word.partition("=")
            if not sep:
                attributes = None
                break
            if key in _MTREE_KEYS:
                attributes[key] = value
        if attributes is None:
            malformed += 1
            continue
        kind = attributes.get("type", "file")
        digest, algorithm = attributes.get("sha256digest"), "sha256"
        if not digest and attributes.get("md5digest"):
            digest, algorithm = attributes["md5digest"], "md5"
        digest = (digest or "").lower() or None
        try:
            entry = (
                kind,
                int(attributes["mode"], 8) if "mode" in attributes else None,
                int(attributes["uid"]) if "uid" in attributes else None,
                int(attributes["gid"]) if "gid" in attributes else None,
                digest,
                algorithm,
                _mtree_text(attributes["link"]) if "link" in attributes else None,
            )
        except ValueError:
            malformed += 1
            continue
        length = 64 if algorithm == "sha256" else 32
        if kind not in _MTREE_TYPES or (digest and len(digest) != length):
            malformed += 1
            continue
        entries.append((absolute, entry))
    return entries, malformed, False


def _pacman_open(run, absolute):
    """(file object, None), or (None, "unreadable" / "refused"): a hard link to a protected
    file is never read, since what's parsed from it ends up in records. The file checked is the
    one opened, so swapping the list between the check and the read changes nothing."""
    try:
        raw, info = open_regular_file(absolute)
    except UnsafePath:
        return None, "refused"
    except (OSError, ValueError):
        return None, "unreadable"
    if run.refusal(absolute, info, key_file=True):
        raw.close()
        return None, "refused"
    return raw, None


def pacman_packages(run):
    """([(folder, {field: [values]})] of the installed packages, from each folder's desc; the
    folders that couldn't be read (not a real folder, an odd name, a desc refused, unreadable
    or cut short); whether the listing was cut. Raises OSError if the database can't be listed."""
    names, listing_cut = list_directory(PACMAN_LOCAL, MAX_PACKAGE_FILES, run)
    packages, unreadable = [], []
    for name in names:
        if name == "ALPM_DB_VERSION":
            continue
        run.check_time()
        folder = _join(PACMAN_LOCAL, name)
        try:
            real_folder = stat.S_ISDIR(os.lstat(path(folder)).st_mode)
        except OSError:
            real_folder = False
        if not real_folder or not _PACMAN_FOLDER.match(name):
            unreadable.append(name)  # a symlink is never followed: its target isn't listed
            continue
        raw, _ = _pacman_open(run, _join(folder, "desc"))
        if raw is None:
            unreadable.append(name)
            continue
        try:
            with raw:
                lines, state = pacman_lines(raw, PACMAN_DESC_BYTES)
                fields, damaged = pacman_fields(lines, _PACMAN_DESC_FIELDS)
        except OSError:
            unreadable.append(name)
            continue
        if state["cut"] or damaged:
            unreadable.append(name)
            continue
        packages.append((name, fields))
    return packages, unreadable, listing_cut


def pacman_backup(run, absolute):
    """(the paths a package backs up, None) from its files list's %BACKUP% section, or (None,
    why not). These are its configuration files."""
    raw, problem = _pacman_open(run, absolute)
    if raw is None:
        return None, problem
    try:
        with raw:
            lines, state = pacman_lines(raw, PACMAN_FILES_BYTES)
            fields, damaged = pacman_fields(lines, ("BACKUP",), most=MAX_PACKAGE_FILES)
    except OSError:
        return None, "unreadable"
    if state["cut"] or damaged:
        return None, "truncated"
    return {"/" + line.rsplit("\t", 1)[0].lstrip("/") for line in fields.get("BACKUP", [])}, None


def pacman_mtree(run, absolute, budget):
    """(entries, malformed, cut) of a package's mtree, or (None, 0, why not)."""
    raw, problem = _pacman_open(run, absolute)
    if raw is None:
        return None, 0, problem
    try:
        with raw, gzip.GzipFile(fileobj=raw) as unpacked:
            lines, state = pacman_lines(unpacked, PACMAN_MTREE_BYTES)
            # libarchive starts every mtree with this line: an empty or headless file (a
            # zero-byte one decompresses to nothing, without error) is no list at all.
            if next(lines, None) != "#mtree":
                return None, 0, "unreadable"
            entries, malformed, cut = mtree_entries(run, lines, budget)
    except _DECOMPRESS_ERRORS:
        return None, 0, "unreadable"
    return entries, malformed, cut or state["cut"]


def pacman_options(run, module):
    """pacman.conf's NoExtract and NoUpgrade patterns (its includes' too), in order, each
    (negated, pattern)."""
    conf = pacman_conf(run, module)
    options = {"NoExtract": [], "NoUpgrade": []}
    for option in options:
        for word in conf[option]:
            negated = word.startswith("!")
            options[option].append((negated, word[1:] if negated else word))
    return options


PACMAN_INCLUDES = 64  # files pacman.conf and its includes may name, in all
PACMAN_INCLUDE_DEPTH = 10  # pacman's own limit on nested includes


def _pacman_conf_paths(value):
    """[the path] a pacman.conf value names, if it is absolute and has no ".." part (without a
    trailing "/"), else []."""
    if value.startswith("/") and "\0" not in value and ".." not in value.split("/"):
        return [value.rstrip("/") or "/"]
    return []


def _read_pacman_conf(run, module, absolute):
    """(text, cut) of a pacman.conf or a file it includes, read under the protection rules (an
    Include naming a protected file, a history file or anything outside the system locations
    isn't read, judged by where it leads after links), or (None, False)."""
    resolved = pacman_conf_path(absolute)
    if resolved is None:
        reason = "is outside the system locations configuration and logs are read from"
        run.stream.record(
            module,
            "not_examined",
            {"path": absolute, "section": "software_files", "reason": reason},
        )
        return None, False

    def unread(reason):
        where = {"path": absolute, "section": "software_files", "reason": reason}
        run.stream.record(module, "not_examined", where)
        return None, False

    try:
        raw, info = open_regular_file(resolved)
    except FileNotFoundError as exc:
        # No pacman.conf: not pacman (the hooks module looks on every machine). A missing
        # include is a gap, as pacman refuses one.
        return (None, False) if absolute == PACMAN_CONF else unread(f"couldn't be read: {exc}")
    except (OSError, ValueError) as exc:
        return unread(f"couldn't be read: {exc}")
    with raw:
        refusal = run.refusal(resolved, info)
        if refusal:
            run.stream.record(
                module,
                "not_examined",
                {"path": absolute, "section": "software_files", "reason": refusal},
            )
            return None, False
        try:
            data = raw.read(CONFIG_FILE_BYTES + 1)
        except OSError as exc:
            return unread(f"couldn't be read: {exc}")
    cut = len(data) > CONFIG_FILE_BYTES
    if cut:
        data = data[: data.rfind(b"\n", 0, CONFIG_FILE_BYTES) + 1]
    return data.decode("utf-8", errors="replace"), cut


C_SPACE = " \t\n\v\f\r"  # what C's isspace trims, as pacman's strtrim does
PACMAN_GLOBS = 256  # Include globs expanded, in all
PACMAN_REPOSITORIES = 64  # repositories, and sections with SigLevel lines, sent at most
PACMAN_GAPS = 64  # gaps one walk records, at most
PACMAN_LIST_OPTIONS = ("HookDir", "NoExtract", "NoUpgrade")  # values split on blanks
PACMAN_OPTIONS = PACMAN_LIST_OPTIONS + ("GPGDir", "LogFile")  # read only in [options]


def pacman_conf_path(absolute):
    """Where a path pacman.conf names leads after links, if a file there may be read for it:
    inside the system locations only, so never /proc, /sys or /dev (/proc/kmsg is a regular file
    whose read never ends, and reading it takes kernel messages from the system log). None
    otherwise."""
    resolved, risk = resolve_links(absolute)
    if risk or not resolved or not resolved.startswith(SYSTEM_LOCATIONS):
        return None
    return resolved


_SIG_ASPECTS = {"Package": ("package",), "Database": ("database",), "": ("package", "database")}


def _sig_level(aspects, value):
    """pacman's SigLevel words applied to a section's `aspects` ({"package", "package_trust",
    "database", "database_trust"}: only those set): Never, Optional, Required, TrustedOnly,
    TrustAll, each for both or with a Package or Database prefix. A word pacman doesn't know
    makes it refuse the file: "invalid"."""
    for word in value.split():
        prefix = next((p for p in ("Package", "Database") if word.startswith(p)), "")
        rest = word[len(prefix) :]
        for kind in _SIG_ASPECTS[prefix]:
            if rest in ("Never", "Optional", "Required"):
                aspects[kind] = rest
            elif rest in ("TrustedOnly", "TrustAll"):
                aspects[kind + "_trust"] = rest
            else:
                aspects["invalid"] = "yes"


def walk_pacman_conf(read, visit, gap, run=None, seconds=None):
    """pacman.conf and the files it includes, as pacman reads them: an Include is read where it
    stands, before the lines after it, and again each time it is named (NoExtract and NoUpgrade
    patterns keep pacman's order); a glob's matches in byte order (pacman's in the C locale);
    "#" ends a line; the options are taken only in [options]. Includes nest up to pacman's
    depth; at most PACMAN_INCLUDES reads and PACMAN_GLOBS globs in all, then the walk stops.
    `read(absolute)` gives (text, cut), once per file; `visit(option, value)` gets each option's
    whole value, ("file", absolute) for each included file, ("section", name) for each section
    header and ("SigLevel", value) in any section; `gap(absolute, reason)` gets
    what was cut short, at most PACMAN_GAPS times. `run` bounds it by the module's time,
    `seconds` by its own."""
    deadline = time.monotonic() + seconds if seconds is not None else None
    state = {"section": None, "reads": 0, "globs": 0, "gaps": 0, "stopped": False}
    texts = {}

    def note(absolute, reason):
        if state["gaps"] < PACMAN_GAPS:
            state["gaps"] += 1
            gap(absolute, reason)

    def stop(absolute, reason):
        state["stopped"] = True
        note(absolute, reason)

    def timed_out(absolute):
        if run is not None:
            run.check_time()
        if deadline is not None and time.monotonic() > deadline:
            stop(absolute, "time limit")
        return state["stopped"]

    def walk(absolute, depth):
        if timed_out(absolute):
            return
        if state["reads"] >= PACMAN_INCLUDES or depth > PACMAN_INCLUDE_DEPTH:
            stop(absolute, "pacman.conf include limit")
            return
        state["reads"] += 1
        if absolute != PACMAN_CONF:
            visit("file", absolute)
        if absolute not in texts:
            texts[absolute] = read(absolute)
            if texts[absolute][1]:
                note(absolute, "too long")
        # As pacman reads it: lines end at "\n" only, "#" ends one, C's whitespace is trimmed
        # (not Unicode's), and a section's name is all between its brackets, spaces included.
        for number, line in enumerate((texts[absolute][0] or "").split("\n")):
            if state["stopped"] or (number % 1000 == 999 and timed_out(absolute)):
                return
            line = line.split("#", 1)[0].strip(C_SPACE)
            if line.startswith("[") and line.endswith("]"):
                state["section"] = line[1:-1]
                visit("section", state["section"])
                continue
            key, sep, value = line.partition("=")
            key, value = key.strip(C_SPACE), value.strip(C_SPACE)
            if not sep or not value:
                continue
            if key == "Include":
                if timed_out(value):
                    return
                matches = _pacman_conf_paths(value)
                if matches and any(c in value for c in "*?["):
                    state["globs"] += 1
                    if state["globs"] > PACMAN_GLOBS:
                        stop(value, "pacman.conf include limit")
                        return
                    skipped = []
                    # Byte order, as glibc's glob sorts in the C locale (pacman-conf's).
                    matches = sorted(glob_absolute(matches[0], skipped, run), key=os.fsencode)
                    for found in skipped:
                        note(found["path"], found["reason"])
                for included in matches:
                    walk(included, depth + 1)
            elif key in PACMAN_OPTIONS and state["section"] == "options":
                visit(key, value)
            elif key == "SigLevel":
                visit(key, value)

    walk(PACMAN_CONF, 0)


def pacman_conf(run, module):
    """pacman.conf read as pacman reads it (walk_pacman_conf), each file under the protection
    rules: {"files": the included files in order, "HookDir", "GPGDir", "LogFile": the paths
    they name, "NoExtract", "NoUpgrade": their patterns in order, "repositories": the
    repositories in pacman's order (the first that has a package is the one it installs from),
    "sig_levels": each section's SigLevel lines, "[options]"'s as "options"}. Anything cut short
    is recorded as not examined, never dropped silently."""
    found = {
        "files": [],
        "HookDir": [],
        "GPGDir": [],
        "LogFile": [],
        "NoExtract": [],
        "NoUpgrade": [],
        "repositories": [],
        "sig_levels": {},
    }
    section, named = [None], set()

    def visit(option, value):
        if option == "section":
            section[0] = value
            if value != "options" and value not in named:
                named.add(value)
                found["repositories"].append(value)
        elif option == "SigLevel" and section[0] is not None:
            # Every line, word by word, as pacman does: a later word overrides an earlier one.
            _sig_level(found["sig_levels"].setdefault(section[0], {}), value)
        elif option == "file":
            found["files"].append(value)
        elif option in ("NoExtract", "NoUpgrade"):  # patterns, relative to "/"
            found[option].extend(value.split())
        else:
            words = value.split() if option in PACMAN_LIST_OPTIONS else [value]
            for word in words:
                for checked in _pacman_conf_paths(word):
                    if checked not in found[option]:
                        found[option].append(checked)

    def gap(absolute, reason):
        # Its section named: the snapshot then says the repositories may be incomplete too.
        where = {"path": absolute, "section": "software_files", "reason": reason}
        run.stream.record(module, "not_examined", where)

    walk_pacman_conf(lambda a: _read_pacman_conf(run, module, a), visit, gap, run)
    return found


def pacman_matches(patterns, absolute):
    """Whether pacman's patterns take in this path: the last one that matches decides, and
    "!" takes a path back out (pacman matches the path without its leading "/", "*" crossing
    "/")."""
    relative, taken = absolute.lstrip("/"), False
    for negated, pattern in patterns:
        if fnmatch.fnmatchcase(relative, pattern):
            taken = not negated
    return taken


# Where a package declares the owner and mode its files take after installing, beyond its file
# list (the Arch and Omarchy plan, A.6): systemd-tmpfiles' rules, which systemd applies at boot
# and pacman's hook after each install, and Postfix's own table, which `postfix set-permissions`
# applies. A file that is exactly its package's, by the SHA-256 the package lists, is sent with
# the fields the check reads (type, path, mode, user, group: never a line's argument, where a
# secret could be); every other tmpfiles file only with each line's type and path, since
# systemd-tmpfiles uses the first line for a path and an earlier one may take its place.
TMPFILES_DIRS = (
    "/etc/tmpfiles.d",
    "/run/tmpfiles.d",
    "/usr/local/lib/tmpfiles.d",
    "/usr/lib/tmpfiles.d",
)
POSTFIX_FILES = "/etc/postfix/postfix-files"
MAX_DECLARED_BYTES = 256 * 1024
MAX_DECLARED_LINES = 20000
MAX_DECLARED_LINE = 512
MAX_TMPFILES_NAMES = 1000


def _pacman_state(info, absolute):
    """A file's whole state now, with each mode, owner or group difference: what a package's
    declaration must match all of (the controller's declared.py)."""
    return {
        "now_mode": format(info.st_mode, "o"),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "access_list": has_access_list(absolute),
    }


def _declared_read(run, absolute):
    """(bytes, None) of a declaration file, or (None, why not)."""
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        return None, str(exc) or "unreadable"
    with raw:
        if run.refusal(absolute, info, key_file=True):
            return None, "refused"
        try:
            data = raw.read(MAX_DECLARED_BYTES + 1)
        except OSError as exc:
            return None, str(exc) or "unreadable"
    if len(data) > MAX_DECLARED_BYTES:
        return None, "too large"
    return data, None


def _declared_lines(data, fields, separator):
    """Each line's first `fields` fields, without comments or blank lines; None if a line is
    longer than the limit (left out, it could hide which line takes a path)."""
    lines = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if len(line) > MAX_DECLARED_LINE:
            return None
        if line and not line.startswith("#"):
            parts = line.split(separator) if separator else line.split()
            lines.append((separator or " ").join(parts[:fields]))
    return lines


def record_declared_states(run, module, entries):
    """`declared_state_file` records: {path, package, lines} for a declaration file that is
    exactly its package's; {path, lines: type and path only} for every other tmpfiles file; and
    {path, unreadable} for one that couldn't be read, listed or sent whole, after which the check
    explains nothing from tmpfiles."""
    left = MAX_DECLARED_LINES
    owned = {}
    for package, absolute, entry, is_config in entries:
        kind_name, digest, algorithm = entry[0], entry[4], entry[5]
        if is_config or kind_name != "file" or not digest or algorithm != "sha256":
            continue
        if absolute == POSTFIX_FILES or (
            absolute.startswith("/usr/lib/tmpfiles.d/") and absolute.endswith(".conf")
        ):
            owned[absolute] = (package, digest)

    def send(data):
        nonlocal left
        lines = data.get("lines", ())
        if lines is None:
            data = {"path": data["path"], "unreadable": "a line over the limit"}
        elif len(lines) > left:
            data = {"path": data["path"], "unreadable": "too many lines in all"}
        else:
            left -= len(lines)
        run.stream.record(module, "declared_state_file", data)

    if POSTFIX_FILES in owned:
        package, digest = owned[POSTFIX_FILES]
        data, _ = _declared_read(run, POSTFIX_FILES)
        if data is not None and hashlib.sha256(data).hexdigest() == digest:
            send(
                {"path": POSTFIX_FILES, "package": package, "lines": _declared_lines(data, 5, ":")}
            )
    for directory in TMPFILES_DIRS:
        if run.out_of_time():
            send({"path": directory, "unreadable": "time"})
            return
        try:
            names, truncated = list_directory(directory, MAX_TMPFILES_NAMES, run)
        except FileNotFoundError:
            continue
        except OSError as exc:
            send({"path": directory, "unreadable": str(exc) or "unreadable"})
            continue
        if truncated:
            send({"path": directory, "unreadable": "too many files"})
        for name in names:
            if not name.endswith(".conf"):
                continue
            absolute = _join(directory, name)
            if run.out_of_time():
                send({"path": absolute, "unreadable": "time"})
                return
            try:
                target = os.readlink(path(absolute))
            except OSError:
                target = None
            if target == "/dev/null":
                send({"path": absolute, "lines": []})  # masked: it hides the same name below
                continue
            data, problem = _declared_read(run, absolute)
            if data is None:
                send({"path": absolute, "unreadable": problem})
                continue
            package, digest = owned.get(absolute, (None, None))
            if package is not None and hashlib.sha256(data).hexdigest() == digest:
                send(
                    {"path": absolute, "package": package, "lines": _declared_lines(data, 5, None)}
                )
            else:
                send({"path": absolute, "lines": _declared_lines(data, 2, None)})


def verify_pacman(run, module):
    """pacman -Qkk's checks, done here from pacman's own database: each installed file's type,
    mode, owner and group (as numbers, as pacman records them), a link's target and a file's
    SHA-256, critical paths first. A file the package backs up (`%BACKUP%`) or that pacman.conf
    says not to upgrade is a configuration file, kept apart like dpkg's conffiles; a missing file
    pacman.conf says not to extract was never installed. Sends only the differences and a
    summary."""
    # A folder per package, its lists inside: two levels.
    record_checksum_stores(run, module, PACMAN_LOCAL, hash_files="all", depth=2)
    options = pacman_options(run, module)
    packages, unreadable, listing_cut = pacman_packages(run)
    entries, malformed, truncated, seen_dirs = [], 0, [], set()
    for folder, fields in packages:
        budget = MAX_PACKAGE_FILES - len(entries)
        if budget <= 0:
            listing_cut = True
            break
        run.check_time()
        package = _pacman_value(fields, "NAME") or folder
        base = _join(PACMAN_LOCAL, folder)
        backup, problem = pacman_backup(run, _join(base, "files"))
        if backup is None:
            # Its configuration files can't be told apart: they'd be rated as program changes.
            (truncated if problem == "truncated" else unreadable).append(folder)
            continue
        found, bad, problem = pacman_mtree(run, _join(base, "mtree"), budget)
        if found is None:
            unreadable.append(folder)  # its files go unchecked: a gap, said so
            continue
        if problem:
            truncated.append(folder)
        malformed += bad
        for absolute, entry in found:
            if entry[0] == "dir":
                if absolute in seen_dirs:
                    continue  # a directory many packages share is checked once
                seen_dirs.add(absolute)
            is_config = absolute in backup or pacman_matches(options["NoUpgrade"], absolute)
            entries.append((package, absolute, entry, is_config))
    entries.sort(key=_package_order)
    counts = {
        "checked": 0,
        "changed": 0,
        "missing": 0,
        "excluded": 0,
        "mode": 0,
        "owner": 0,
        "group": 0,
        "link": 0,
        "unreadable": 0,
        "refused": 0,
        "not_hashed": 0,
        "no_digest": 0,
    }
    config = {"checked": 0, "changed": 0, "missing": 0}
    critical_total = sum(1 for e in entries if _package_order(e) == 0)
    critical_checked, cut = 0, None
    uid_names, gid_names = local_id_names()
    for package, absolute, entry, is_config in entries:
        if run.out_of_time():
            cut = "time"
            break
        kind_name, mode, uid, gid, digest, algorithm, link = entry
        tally = config if is_config else counts
        tally["checked"] += 1
        if _package_order((package, absolute)) == 0:
            critical_checked += 1
        try:
            info = os.lstat(path(absolute))
        except FileNotFoundError:
            if pacman_matches(options["NoExtract"], absolute):
                counts["excluded"] += 1  # never installed: left out by NoExtract
            else:
                tally["missing"] += 1
                report_package_change(run, module, package, absolute, "missing", is_config)
            continue
        except OSError as exc:
            counts["unreadable"] += 1
            report_package_change(run, module, package, absolute, "unreadable", is_config, str(exc))
            continue
        kind = _MTREE_TYPES[kind_name]
        if stat.S_IFMT(info.st_mode) != kind:
            # Sent as a mode difference, as rpm's is: the whole modes show the type changed.
            counts["mode"] += 1
            report_package_change(
                run,
                module,
                package,
                absolute,
                "mode",
                is_config,
                expected_mode=format(kind | (mode or 0), "o"),
                mode=format(info.st_mode, "o"),
                **_pacman_state(info, absolute),
            )
            continue
        if uid is not None and info.st_uid != uid:
            counts["owner"] += 1
            report_package_change(
                run,
                module,
                package,
                absolute,
                "owner",
                is_config,
                expected_owner=uid_names.get(uid, str(uid)),
                owner=uid_names.get(info.st_uid),
                **_pacman_state(info, absolute),
            )
        if gid is not None and info.st_gid != gid:
            counts["group"] += 1
            report_package_change(
                run,
                module,
                package,
                absolute,
                "group",
                is_config,
                expected_group=gid_names.get(gid, str(gid)),
                group=gid_names.get(info.st_gid),
                **_pacman_state(info, absolute),
            )
        if kind == stat.S_IFLNK:
            try:
                target = os.readlink(path(absolute))
            except OSError:
                target = None
            if target != link:
                counts["link"] += 1
                report_package_change(run, module, package, absolute, "link", is_config)
            continue
        if mode is not None and stat.S_IMODE(info.st_mode) != mode:
            counts["mode"] += 1
            report_package_change(
                run,
                module,
                package,
                absolute,
                "mode",
                is_config,
                expected_mode=format(kind | mode, "o"),
                mode=format(info.st_mode, "o"),
                **_pacman_state(info, absolute),
            )
        if kind != stat.S_IFREG:
            continue
        if not digest:
            counts["no_digest"] += 1  # its contents can't be checked: a gap, said so
            continue
        if _package_order((package, absolute)) == 2:
            counts["not_hashed"] += 1  # data that runs nowhere: mode and owner were checked
            continue
        actual, problem = digest_of(run, absolute, algorithm)
        if problem == "time":
            cut = "time"
            break
        if actual != digest:
            if problem:
                result = "refused" if problem.startswith(REFUSED) else "unreadable"
                counts[result] += 1
                report_package_change(run, module, package, absolute, result, is_config, problem)
            else:
                tally["changed"] += 1
                report_package_change(run, module, package, absolute, "changed", is_config)
    if cut is None:
        record_declared_states(run, module, entries)
    run.stream.record(
        module,
        "package_verify_summary",
        {
            "manager": "pacman",
            "packages": len(packages),
            "files": len(entries),
            "malformed_lines": malformed,
            "critical_files": critical_total,
            "critical_checked": critical_checked,
            "files_result": counts,
            "conffiles": config,
            "path_filters": len(options["NoExtract"]) + len(options["NoUpgrade"]),
            "listing_truncated": listing_cut,
            "lists_unreadable": unreadable,
            "lists_truncated": truncated,
            # False when some installed file went unchecked for any reason.
            "complete": cut is None
            and not (listing_cut or malformed or unreadable or truncated or counts["no_digest"]),
            "truncated": cut is not None,
            "truncated_reason": cut,
        },
    )
    if cut == "time":
        raise ModuleTimeout()


def _pacman_value(fields, key):
    values = fields.get(key) or []
    return values[0] if values else None


def _pacman_number(value):
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def pacman_package_records(run, module):
    """Each installed package for the software inventory: name, version, architecture, when it
    was installed and built, and how pacman validated it ("pgp" for a signed repository package,
    "none" for one built here, such as from the AUR). The packager isn't sent: on a package built
    here it is whoever built it."""
    packages, unreadable, listing_cut = pacman_packages(run)
    for folder, fields in packages:
        name = _pacman_value(fields, "NAME")
        if not name:
            run.stream.record(module, "malformed_header", {"path": _join(PACMAN_LOCAL, folder)})
            continue
        run.stream.record(
            module,
            "package",
            {
                "name": name,
                "version": _pacman_value(fields, "VERSION"),
                "arch": _pacman_value(fields, "ARCH"),
                "manager": "pacman",
                "installed": _pacman_number(_pacman_value(fields, "INSTALLDATE")),
                "built": _pacman_number(_pacman_value(fields, "BUILDDATE")),
                "validation": " ".join(fields.get("VALIDATION") or []) or None,
                # 1: installed as another package's dependency, not asked for by name
                "reason": _pacman_number(_pacman_value(fields, "REASON")),
            },
        )
    for folder in unreadable:
        run.stream.record(module, "malformed_header", {"path": _join(PACMAN_LOCAL, folder)})
    if listing_cut:
        run.stream.record(module, "listing_truncated", {"path": PACMAN_LOCAL})


# --- Privileged and unowned files (DESIGN.md §8.5) ---------------------------------

# Capability names by bit number (linux/capability.h); later bits as cap_<n>.
CAP_NAMES = (
    "cap_chown cap_dac_override cap_dac_read_search cap_fowner cap_fsetid cap_kill"
    " cap_setgid cap_setuid cap_setpcap cap_linux_immutable cap_net_bind_service"
    " cap_net_broadcast cap_net_admin cap_net_raw cap_ipc_lock cap_ipc_owner cap_sys_module"
    " cap_sys_rawio cap_sys_chroot cap_sys_ptrace cap_sys_pacct cap_sys_admin cap_sys_boot"
    " cap_sys_nice cap_sys_resource cap_sys_time cap_sys_tty_config cap_mknod cap_lease"
    " cap_audit_write cap_audit_control cap_setfcap cap_mac_override cap_mac_admin cap_syslog"
    " cap_wake_alarm cap_block_suspend cap_audit_read cap_perfmon cap_bpf"
    " cap_checkpoint_restore"
).split()
# The security.capability attribute (struct vfs_cap_data): a little-endian
# word holding the revision and the effective flag, then (permitted,
# inheritable) pairs — one for revision 1, two for 2 and 3 — and, for 3,
# the user namespace's root id.
_CAP_REVISIONS = {0x01000000: (1, 12), 0x02000000: (2, 20), 0x03000000: (2, 24)}
_CAP_FLAG_ORDER = "eip"


def decode_capabilities(raw):
    """{capability name: flags} from a security.capability value, flags in
    cap_to_text's letters (e effective, i inheritable, p permitted), plus
    the root id of a revision-3 value. Raises ValueError on a malformed one."""
    if len(raw) < 4:
        raise ValueError("too short")
    magic = int.from_bytes(raw[:4], "little")
    pairs, size = _CAP_REVISIONS.get(magic & 0xFF000000, (None, None))
    if pairs is None or len(raw) != size:
        raise ValueError("unknown revision or size")
    effective = bool(magic & 0x000001)
    permitted = inheritable = 0
    for i in range(pairs):
        at = 4 + 8 * i
        permitted |= int.from_bytes(raw[at : at + 4], "little") << (32 * i)
        inheritable |= int.from_bytes(raw[at + 4 : at + 8], "little") << (32 * i)
    caps = {}
    for bit in range(64):
        flags = ""
        if permitted >> bit & 1:
            flags += "p"
        if inheritable >> bit & 1:
            flags += "i"
        if flags:
            if effective:
                flags += "e"
            name = CAP_NAMES[bit] if bit < len(CAP_NAMES) else f"cap_{bit}"
            caps[name] = "".join(f for f in _CAP_FLAG_ORDER if f in flags)
    root = int.from_bytes(raw[20:24], "little") if size == 24 else None
    return caps, root


def capabilities_text(caps):
    """cap_to_text's form: names sharing flags grouped, e.g.
    "cap_net_admin,cap_net_raw=ep cap_sys_time=p"."""
    groups = {}
    for name, flags in caps.items():
        groups.setdefault(flags, []).append(name)
    return " ".join(
        ",".join(sorted(names)) + "=" + flags for flags, names in sorted(groups.items())
    )


_CAP_CLAUSE = re.compile(r"^([a-z0-9_,]*)((?:[=+-][eip]*)+)$")
_CAP_OP = re.compile(r"([=+-])([eip]*)")


def parse_capabilities_text(text):
    """{name: flags} from cap_to_text's form, as rpm records it ("" for
    none). Raises ValueError on text it can't read."""
    caps = {}
    for clause in (text or "").split():
        match = _CAP_CLAUSE.match(clause.lower())
        if not match:
            raise ValueError(f"unreadable capabilities: {clause!r}")
        names = [
            (CAP_NAMES[int(n)] if int(n) < len(CAP_NAMES) else f"cap_{n}") if n.isdigit() else n
            for n in match.group(1).split(",")
            if n
        ] or list(CAP_NAMES)  # libcap writes numbers it has no name for as digits
        for op, flags in _CAP_OP.findall(match.group(2)):
            for name in names:
                current = set(caps.get(name, ""))
                if op == "=":
                    current = set(flags)
                elif op == "+":
                    current |= set(flags)
                else:
                    current -= set(flags)
                caps[name] = "".join(f for f in _CAP_FLAG_ORDER if f in current)
    return {name: flags for name, flags in caps.items() if flags}


_NO_ATTRIBUTE = {errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP}


def file_capabilities(absolute):
    """(capabilities dict, root id) of a file, ({}, None) if it has none.
    Raises ValueError for an attribute that can't be read or decoded, and
    UnsafePath for a path the mount guard won't touch."""
    target = path(absolute)  # outside the try: a refusal is not "no capabilities"
    try:
        raw = os.getxattr(target, "security.capability", follow_symlinks=False)
    except OSError as exc:
        if exc.errno in _NO_ATTRIBUTE or exc.errno == errno.ENOENT:
            return {}, None  # none set, unsupported here, or the file is gone
        raise ValueError(f"capability attribute unreadable: {exc}") from exc
    return decode_capabilities(raw)


def has_access_list(absolute):
    """Whether a file has an access list (setfacl) naming accounts or groups of its own. With one,
    the mode's group bits are the list's mask, so they don't say who the access is for. None when
    that can't be read, or the file system keeps no such lists (it may keep another kind)."""
    try:
        os.getxattr(path(absolute), "system.posix_acl_access", follow_symlinks=False)
    except OSError as exc:
        return False if exc.errno == errno.ENODATA else None
    return True


# Where the system's programs and libraries live: an executable here that no
# package installed is a finding (DESIGN.md §8.5). /usr/local and /opt are
# administrators' own places; their files are reported apart.
SYSTEM_FILE_ROOTS = (
    "/usr",
    "/usr/local",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/opt",
    "/etc",
    "/boot",
)
# Where many servers mount the firmware's start-up disk: a few files, so it's searched too.
BOOT_DISK = "/boot/efi"
PROGRAM_DIRS = re.compile(r"^/(?:usr/)?(?:s?bin|lib(?:32|64|x32|exec)?)/")
LIBRARY_DIRS = re.compile(r"^/(?:usr/)?lib(?:32|64|x32)?/")
SHARED_LIBRARY = re.compile(r"\.so(?:\.[0-9.]+)?$")
LOCAL_ROOTS = ("/usr/local", "/opt")
# Directories that are links on merged-/usr systems (and /usr/sbin -> bin on
# Fedora 42 and later), and /opt and /usr/local, which image-based systems
# (RHEL image mode, Fedora CoreOS) move under /var: a package's "/bin/ls"
# and the walk's "/usr/bin/ls" must be the same file.
MERGED_DIRS = ("/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr/sbin") + LOCAL_ROOTS
MAX_SYSTEM_ENTRIES = 2000000
MAX_FILE_FINDINGS = 10000


def merged_dirs():
    """{"/bin": "/usr/bin", ...} for the top-level directories that are
    links, so a package's "/bin/ls" and the walk's "/usr/bin/ls" match."""
    links = {}
    for directory in MERGED_DIRS:
        try:
            if not os.path.islink(path(directory)):
                continue
        except UnsafePath:
            continue
        resolved, risk = resolve_links(directory)
        if not risk and resolved != directory:
            links[directory] = resolved
    return links


def canonical_path(absolute, links):
    for directory, resolved in links.items():
        if absolute == directory or absolute.startswith(directory + "/"):
            return resolved + absolute[len(directory) :]
    return absolute


def rpm_owners(run, database, links):
    """{canonical path: package} from rpm's database, reading only each
    header's names (lighter than rpm_entries). Returns (owners, complete,
    {"arches": {canonical path: the owner's architecture}, "contested":
    {canonical paths more than one package lists}})."""

    owners, complete, arches, contested, claims, problems = {}, True, {}, set(), {}, []
    facts = {"arches": arches, "contested": contested, "claims": claims, "problems": problems}
    with rpm_headers(run, database) as (headers, _pending):
        for blob in headers:
            run.check_time()
            if len(owners) >= MAX_PACKAGE_FILES:
                problems.append("more package files than the limit")
                return owners, False, facts
            try:
                header = RpmHeader(bytes(blob))
                names = header.get(RPMTAG_BASENAMES)
                if not names:
                    continue
                package = header.get(RPMTAG_NAME) or "?"
                arch = header.get(RPMTAG_ARCH)
                dirs = header.get(RPMTAG_DIRNAMES)
                indexes = header.get(RPMTAG_DIRINDEXES)
                states = header.get(RPMTAG_FILESTATES) or [0] * len(names)
                for i, name in enumerate(names):
                    if states[i] == 0:
                        canonical = canonical_path(dirs[indexes[i]] + name, links)
                        if canonical not in owners:
                            owners[canonical] = package
                            arches[canonical] = arch if isinstance(arch, str) else None
                        elif owners[canonical] != package:
                            contested.add(canonical)
                            _claim(claims, canonical, owners[canonical], arches[canonical])
                            _claim(
                                claims, canonical, package, arch if isinstance(arch, str) else None
                            )
            except (ValueError, IndexError, TypeError, struct.error):
                complete = False
                if len(problems) < 5:
                    problems.append("a package header couldn't be read")
    return owners, complete, facts


MAX_CLAIMS = 8  # packages sent for one path more than one lists


def _claim(claims, canonical, package, arch):
    """Every package that lists a contested path (#217), in the order met,
    so the controller can check the file against each of them."""
    found = claims.setdefault(canonical, [])
    # One past the limit is kept, so the record can say the list was cut.
    if (package, arch) not in found and len(found) <= MAX_CLAIMS:
        found.append((package, arch))


def _dpkg_list_paths(run, package_list):
    text, truncated = (
        (None, False)
        if store_refusal(run, package_list)
        else read_whole_lines(package_list, 16 * 1024 * 1024, "surrogateescape")
    )
    return [line for line in (text or "").splitlines() if line.startswith("/")], (
        text is not None and not truncated
    )


def package_owners(run, module, links):
    """({canonical path: package}, which manager, complete, {canonical
    path: diverting package}, facts) for every file a package installed:
    dpkg's .list files and diversions, rpm's database, or pacman's files lists. facts holds
    "arches" ({canonical path: the owner's architecture, None if its list
    doesn't say}) and "contested" (paths more than one package lists).
    (None, None, False, {}, facts) when there is none; complete is False
    when a list was unreadable or cut short. A database with no packages in it (Arch's dpkg
    package installs an empty status file, and root can make one) gives way to pacman's when
    that has packages, so it can't switch the check off; one that can't be listed is a
    problem, never silence."""
    problems = []
    facts = {"arches": {}, "contested": set(), "claims": {}, "problems": problems}
    try:
        pacman_has_packages = bool(list_directory(PACMAN_LOCAL, 2, run)[0])
    except OSError:
        pacman_has_packages = False
    if os.path.lexists(path(DPKG_STATUS)):
        try:
            names, cut = list_directory(DPKG_INFO, MAX_PACKAGE_FILES, run)
        except OSError:
            problems.append("dpkg's status file is there but its package lists couldn't be read")
            names, cut = None, False
        if names is not None and any(n.endswith(".list") for n in names):
            return _dpkg_owners(run, links, names, cut, facts)
        if not pacman_has_packages:
            if names is None:
                return None, None, False, {}, facts
            return _dpkg_owners(run, links, names, cut, facts)
        if names is not None:
            problems.append("dpkg's status file is there but it has no package lists")
    for candidate in RPM_DATABASES:
        resolved, risk = resolve_links(candidate)
        if risk or not os.path.isfile(path(resolved)):
            continue
        rpm_found, rpm_complete, rpm_facts = rpm_owners(run, resolved, links)
        if rpm_found or not pacman_has_packages:
            return rpm_found, "rpm", rpm_complete, {}, rpm_facts
        problems.append("rpm's database lists no files: pacman's records are used")
        break
    if os.path.isdir(path(PACMAN_LOCAL)):
        owners, complete = pacman_owners(run, links, facts)
        return owners, "pacman", complete, {}, facts
    problems.append(NO_PACKAGE_RECORDS)
    return None, None, False, {}, facts


def _dpkg_owners(run, links, names, cut, facts):
    """package_owners' answer from dpkg's .list files (`names`, the info folder's) and
    diversions."""
    owners, diversions = {}, {}
    arches, contested, claims, problems = (
        facts["arches"],
        facts["contested"],
        facts["claims"],
        facts["problems"],
    )
    complete = not cut
    if cut:
        problems.append("more package lists than the limit")
    for name in names:
        if not name.endswith(".list"):
            continue
        run.check_time()
        listed, whole = _dpkg_list_paths(run, _join(DPKG_INFO, name))
        complete = complete and whole
        if not whole and len(problems) < 5:
            problems.append(f"a package list couldn't be read whole: {name[:100]}")
        # "libpam-modules:amd64.list" for a Multi-Arch: same package
        package, _, arch = name[: -len(".list")].partition(":")
        for line in listed:
            canonical = canonical_path(line, links)
            if canonical not in owners:
                owners[canonical] = package
                arches[canonical] = arch or None
            elif owners[canonical] != package:
                contested.add(canonical)
                _claim(claims, canonical, owners[canonical], arches[canonical])
                _claim(claims, canonical, package, arch or None)
    # A diversion moves the original package's file aside: that package
    # now owns the diverted-to path, and the file at the original path
    # belongs to the diverting package only if its own list has it —
    # never after a local diversion ("dpkg-divert --local" and a
    # replacement dropped in its place).
    list_names = {}
    for name in names:
        if name.endswith(".list"):
            list_names.setdefault(name[: -len(".list")].split(":", 1)[0], []).append(name)
    for original, (diverted, diverter) in dpkg_diversions().items():
        key = canonical_path(original, links)
        owners[canonical_path(diverted, links)] = owners.get(key)
        arches[canonical_path(diverted, links)] = arches.get(key)
        claimed, claimed_arch = False, None
        for name in list_names.get(diverter, ()):
            paths, _ = _dpkg_list_paths(run, _join(DPKG_INFO, name))
            # Compared after mapping merged /usr: Ubuntu's t64 packages
            # divert /lib/... and list the file as /usr/lib/....
            if not claimed and key in {canonical_path(p, links) for p in paths}:
                claimed = True
                claimed_arch = name[: -len(".list")].partition(":")[2] or None
        if claimed:
            owners[key] = diverter
            arches[key] = claimed_arch
        else:
            owners.pop(key, None)
            arches.pop(key, None)
        diversions[key] = diverter
    return owners, "dpkg", complete, diversions, facts


def pacman_owners(run, links, facts):
    """({canonical path: package}, complete) from each installed package's `files` list (its
    %FILES% section: paths without the leading "/", folders ending in one), filling `facts` as
    package_owners describes. Incomplete when a package folder or its list couldn't be read
    whole. Raises OSError if the database can't be listed."""
    owners, complete = {}, True
    arches, contested, claims, problems = (
        facts["arches"],
        facts["contested"],
        facts["claims"],
        facts["problems"],
    )
    packages, unreadable, listing_cut = pacman_packages(run)
    if listing_cut:
        complete = False
        problems.append("more package lists than the limit")
    for folder in unreadable[:5]:
        problems.append(f"a package list couldn't be read whole: {folder[:100]}")
    complete = complete and not unreadable
    for folder, fields in packages:
        run.check_time()
        package = _pacman_value(fields, "NAME") or folder
        arch = _pacman_value(fields, "ARCH")
        raw, _ = _pacman_open(run, _join(_join(PACMAN_LOCAL, folder), "files"))
        listed, whole = [], False
        if raw is not None:
            try:
                with raw:
                    lines, state = pacman_lines(raw, PACMAN_FILES_BYTES)
                    found, damaged = pacman_fields(lines, ("FILES",), most=MAX_PACKAGE_FILES)
                listed, whole = found.get("FILES", []), not (state["cut"] or damaged)
            except OSError:
                pass
        complete = complete and whole
        if not whole and len(problems) < 5:
            problems.append(f"a package list couldn't be read whole: {folder[:100]}")
        if len(owners) + len(listed) > MAX_OWNED_PATHS:
            complete = False
            problems.append("more packaged paths than the limit")
            break
        for line in listed:
            canonical = canonical_path("/" + line.rstrip("/"), links)
            if canonical not in owners:
                owners[canonical] = package
                arches[canonical] = arch
            elif owners[canonical] != package and not line.endswith("/"):
                # Folders are shared by many packages; a file listed twice is contested.
                contested.add(canonical)
                _claim(claims, canonical, owners[canonical], arches[canonical])
                _claim(claims, canonical, package, arch)
    return owners, complete


MAX_OWNED_PATHS = 2_000_000  # paths pacman's lists give owners for, in all (325,000 on Omarchy)
NO_PACKAGE_RECORDS = "no dpkg, rpm or pacman records were found"
OUT_OF_TIME = "the package records couldn't be read in the time allowed"
OWNERS_TIME_SHARE = 0.4  # of the module's remaining time, at most
MAX_PAM_OWNERS = 2000  # owner records for PAM module files (a system has a few hundred)


def load_owners(run, module, links):
    """package_owners within a share of the module's time, so the walk for
    set-user-ID and capability files never depends on it: if it fails or
    runs out of time, those are still reported (without packages) and
    nothing is called unowned. Returns (owners, manager, complete,
    diversions, facts, problem)."""
    deadline = run.deadline
    run.deadline = min(
        deadline, time.monotonic() + OWNERS_TIME_SHARE * max(0.0, deadline - time.monotonic())
    )
    try:
        return package_owners(run, module, links) + (None,)
    except ModuleTimeout:
        return None, None, False, {}, {}, "time"
    except ImportError as exc:  # no sqlite3 module
        return None, None, False, {}, {}, f"{type(exc).__name__}: {exc}"
    except Exception as exc:  # noqa: BLE001 - a damaged database must not cancel the walk
        return None, None, False, {}, {}, f"{type(exc).__name__}: {exc}"
    finally:
        run.deadline = deadline


def module_system_files(run):
    """A bounded walk of the system directories, reporting set-user-ID and
    set-group-ID files, files with capabilities, and executables and shared
    libraries in the program and library directories that no package
    installed — each with its SHA-256 (under the protection rules) and
    owning package. Ordinary files are counted, not listed."""
    module = "system_files"
    links = merged_dirs()
    owners, manager, owners_complete, diversions, facts, owners_problem = load_owners(
        run, module, links
    )
    local_roots = tuple(links.get(r, r).rstrip("/") + "/" for r in LOCAL_ROOTS)
    counts = {"files": 0, "privileged": 0, "capabilities": 0, "unowned": 0, "bad_capabilities": 0}
    findings = {"privileged_file": 0, "unowned_executable": 0}
    dropped = {"privileged_file": 0, "unowned_executable": 0}
    seen, walked, cut = set(), [], None
    for root in SYSTEM_FILE_ROOTS:
        directory, risk = resolve_links(root)
        if risk:
            run.stream.record(module, "not_examined", {"path": root, "reason": risk})
            continue
        try:
            info = os.lstat(path(directory))
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) or (info.st_dev, info.st_ino) in seen:
            continue
        if any(directory.startswith(done.rstrip("/") + "/") for done in walked):
            continue  # /bin -> /usr/bin: already inside the /usr walk
        seen.add((info.st_dev, info.st_ino))
        walked.append(directory)
        walk = Walk(
            run,
            directory,
            max_depth=32,
            max_entries=MAX_SYSTEM_ENTRIES,
            hash_files=None,
            enter=(BOOT_DISK,),
        )
        for entry in walk:
            if entry.get("type") != "-":
                continue
            counts["files"] += 1
            mode = int(entry["mode"], 8)
            absolute = entry["path"]
            caps, root_id = {}, None
            try:
                caps, root_id = file_capabilities(absolute)
            except ValueError as exc:
                counts["bad_capabilities"] += 1
                entry["capabilities_unreadable"] = str(exc)
            except UnsafePath as exc:
                entry["not_examined"] = exc.reason
            canonical = canonical_path(absolute, links)
            package = owners.get(canonical) if owners is not None else None
            special = bool(mode & 0o6000)
            local = canonical.startswith(local_roots)
            runnable = bool(mode & 0o111) or bool(
                LIBRARY_DIRS.match(canonical) and SHARED_LIBRARY.search(canonical)
            )  # a library plant (ld.so.preload) is usually mode 0644
            unowned = (
                owners is not None
                and package is None
                and runnable
                and bool(PROGRAM_DIRS.match(canonical) or local)
            )
            if not (special or caps or unowned or "capabilities_unreadable" in entry):
                continue
            name = "unowned_executable" if unowned and not (special or caps) else "privileged_file"
            counts["privileged"] += special
            counts["capabilities"] += bool(caps)
            counts["unowned"] += unowned
            # Each kind has its own limit: a flood of unowned files under
            # /opt can't crowd out set-user-ID ones. Past it, counted only.
            if findings[name] >= MAX_FILE_FINDINGS:
                dropped[name] += 1
                cut = cut or "findings"
                continue
            findings[name] += 1
            entry.update(
                {
                    "package": package,
                    "setuid": bool(mode & 0o4000),
                    "setgid": bool(mode & 0o2000),
                    "capabilities": capabilities_text(caps) if caps else None,
                    "local": local,
                }
            )
            if canonical in diversions:
                entry["diverted_by"] = diversions[canonical]
            if root_id:
                entry["capabilities_root_id"] = root_id
            if entry["size"] <= 8 << 20:
                digest, problem = digest_of(run, absolute, "sha256", walked=True)
                if digest:
                    entry["sha256"] = digest
                else:
                    entry["hash_skipped"] = problem
            run.stream.record(module, name, entry)
        summary = walk.summary()
        run.stream.record(module, "walk_summary", summary)
        if walk.truncated_reason:
            cut = walk.truncated_reason
        if walk.truncated_reason == "time":
            break
    run.stream.record(
        module,
        "system_files_summary",
        {
            "owners": manager,
            "owners_complete": owners_complete,
            "owners_problem": owners_problem,
            "merged_dirs": links,
            "counts": counts,
            "dropped": dropped,
            "truncated": cut is not None,
            "truncated_reason": cut,
        },
    )
    if owners_problem:
        facts = dict(facts or {})
        facts["problems"] = [
            OUT_OF_TIME if owners_problem == "time"
            else f"the package records couldn't be read: {owners_problem}"[:200]
        ]  # fmt: skip
    record_pam_owners(run, module, owners, owners_complete, facts, links)
    record_config_owners(run, module, owners, owners_complete, facts, links)
    record_repository_owners(run, module, owners, owners_complete, facts, links)
    record_unowned_boot_files(run, module, manager, owners, owners_complete, facts, links)
    record_dbus_services(run, module, owners, owners_complete, links)
    record_start_programs(run, module, manager, owners, owners_complete, links)
    run.check_time()


# Where servers mount the start-up disk. It is one only if it has the EFI folder; a start-up entry
# can then name a program anywhere on it.
START_DISKS = ("/boot/efi", "/efi", "/boot")
START_SETTINGS = "grub.cfg"
# Packages' own copies of such programs: shim's and grub's on Ubuntu, systemd's, fwupd's.
# Also the kernels that Arch and others copy to a start-up disk mounted on /boot.
START_PROGRAM_COPY = re.compile(r"(?:\.efi(?:\.[a-z.]+)?|/modules/[^/]+/vmlinuz)$", re.IGNORECASE)
MAX_START_FILES = 2000
MAX_START_PROGRAMS = 200
# To hash, in all: a start-up program can hold a kernel and its archive.
MAX_START_BYTES = 2 << 30


# The forms the RHEL family's installer and its grub package write (gen_grub_cfgstub).
_GRUB_SEARCH = re.compile(
    r"search((?: --(?:no-floppy|root-dev-only|fs-uuid))*) --set=([a-z]+) ([0-9A-Fa-f-]{4,64})"
)
_GRUB_PREFIX = re.compile(r"set prefix=\(\$([a-z]+)\)((?:/[A-Za-z0-9@_-]+)+)")
_GRUB_NEXT = re.compile(r"configfile (?:\$prefix|\(\$([a-z]+)\)((?:/[A-Za-z0-9@_-]+)+))/grub\.cfg")


def grub_starts(text):
    """ "<disk's UUID> <file>" for a grub.cfg that only hands over to another one on a disk it
    names, or None for one that says anything else. The package writes the installer's again in
    other words."""
    lines = [line for line in (" ".join(raw.split()) for raw in text.splitlines()) if line]
    if len(lines) == 4 and lines[2] == "export $prefix":
        del lines[2]
    if len(lines) != 3:
        return None
    found = [p.fullmatch(x) for p, x in zip((_GRUB_SEARCH, _GRUB_PREFIX, _GRUB_NEXT), lines)]
    if not all(found) or "--fs-uuid" not in found[0].group(1):
        return None
    disk, folder = found[1].groups()
    named = (found[2].group(1) or disk, found[2].group(2) or folder)
    if disk != found[0].group(2) or named != (disk, folder):
        return None
    return f"{found[0].group(3).lower()} {folder}/grub.cfg"


def _is_program(run, absolute):
    """Whether a file is one the firmware can start, by its first two bytes: a start-up entry can
    name a file of any name."""
    try:
        raw, _ = open_regular_file(absolute)
    except (OSError, ValueError):
        return False
    with raw:
        try:
            return raw.read(2) == b"MZ"
        except OSError:
            return False


def _start_disks():
    """The start-up disks that can be looked at: [(folder, whether something is mounted there)]."""
    found, seen = [], set()
    mounted = {point for point, _ in mount_table()}
    for disk in START_DISKS:
        directory, risk = resolve_links(disk)
        try:
            there = not risk and stat.S_ISDIR(os.lstat(path(_join(directory, "EFI"))).st_mode)
            info = os.lstat(path(directory)) if there else None
        except OSError:
            info = None
        # None, or a disk that isn't connected; or the same one again (/efi and /boot/efi).
        if info is not None and (info.st_dev, info.st_ino) not in seen:
            seen.add((info.st_dev, info.st_ino))
            found.append((directory, directory in mounted))
    return found


def _kernel_copies(run, disks):
    """The kernels in /boot on an rpm or a pacman system that has its start-up disk elsewhere, and
    whether they were all seen. Each is a copy of the one in /lib/modules, made when it's
    installed: an rpm package lists it with no content to compare, and Arch's doesn't list it, so
    package_verify can't."""
    if any(disk == "/boot" for disk, _ in disks):
        return [], None
    try:
        names, cut = list_directory("/boot", MAX_START_FILES, run)
    except OSError:
        return [], None
    found = []
    for name in names:
        if name.startswith("vmlinuz"):
            try:
                info = os.lstat(path("/boot/" + name))
            except OSError:
                continue
            entry = {"path": masked("/boot/" + name)[0], "size": info.st_size, "uid": info.st_uid,
                     "gid": info.st_gid, "mode": f"{stat.S_IMODE(info.st_mode):04o}"}  # fmt: skip
            if stat.S_ISLNK(info.st_mode):
                # The boot loader follows it: the kernel it leads to is what starts.
                real, risk = resolve_links("/boot/" + name)
                entry["real"] = None if risk else real
                try:
                    entry["size"] = os.lstat(path(real)).st_size if entry["real"] else 0
                except OSError:
                    entry["real"] = None
            elif not stat.S_ISREG(info.st_mode):
                entry["real"] = None
            found.append(entry)
    return found, not cut


def record_start_programs(run, module, manager, owners, complete, links):
    """Each start-up program that no package owns, with its hash and whether an installed package
    has the same file elsewhere: grub's and shim's packages on Ubuntu put copies of theirs on the
    start-up disk. Those a package owns are package_verify's. Also each grub.cfg in the EFI folder,
    whose ever it is: on Rocky a package lists it, but has no content for it to compare. The same
    goes for the kernels in /boot there, and on Arch."""
    disks = _start_disks()
    kernels, every = _kernel_copies(run, disks) if manager in ("rpm", "pacman") else ([], None)
    run.stream.record(
        module,
        "start_programs_summary",
        {
            "looked": [disk for disk, _ in disks] + ["/boot"] * (every is not None),
            "mounted": [disk for disk, mounted in disks if mounted],
            "compared": bool(complete) and owners is not None,
        },
    )
    files, whole = [(kernel, False) for kernel in kernels], every is not False
    for disk, _ in disks:
        walk = Walk(run, disk, max_depth=32, max_entries=MAX_START_FILES, hash_files=None)
        inside = _join(disk, "efi").lower() + "/"  # its file system takes EFI and efi for one
        for entry in walk:
            if "error" in entry:
                whole = False
            if entry.get("type") != "-" or "error" in entry:
                continue
            name = entry["path"].lower()
            # Not /boot/grub/grub.cfg, which each kernel update can make again.
            settings = name.startswith(inside) and name.endswith("/" + START_SETTINGS)
            owned = (owners or {}).get(canonical_path(entry["path"], links)) is not None
            kernel = name.rsplit("/", 1)[-1].startswith("vmlinuz")
            if manager == "rpm" and kernel:
                owned = False  # as in _kernel_copies: its package has nothing to compare
            # grub starts a kernel whatever its first bytes are.
            if settings or (not owned and (kernel or _is_program(run, entry["path"]))):
                files.append((entry, settings))
        depths = walk.not_descended["depth"]
        whole = whole and walk.truncated_reason is None and not (walk.errors or depths)
    copies, left = set(), MAX_START_BYTES
    if any(not settings for _, settings in files):
        for file in owners or ():
            if START_PROGRAM_COPY.search(file):
                run.check_time()
                copies.add(digest_of(run, file, "sha256", walked=True)[0])
    for entry, settings in files[:MAX_START_PROGRAMS]:
        run.check_time()
        sent = {k: entry[k] for k in ("path", "size", "mode", "uid", "gid", "mtime") if k in entry}
        sent["settings"] = settings
        digest, problem = None, "larger than the limit"
        where = entry.get("real", entry["path"])
        if where is None:
            problem = "a link that leads to no file here, or not a regular file"
        elif entry["size"] <= left:
            left -= entry["size"]
            digest, problem = digest_of(run, where, "sha256", walked=True)
        sent["sha256"] = digest
        if digest is None:
            sent["hash_skipped"] = problem
        elif not settings:
            sent["packaged"] = digest in copies
        elif entry["size"] <= 4096:
            text, _ = read_whole_lines(where, 4096, "surrogateescape")
            said = (text or "").encode("utf-8", "surrogateescape")
            if hashlib.sha256(said).hexdigest() == digest and grub_starts(text):
                sent["starts"] = grub_starts(text)
        run.stream.record(module, "start_program", sent)
    run.stream.record(
        module, "start_programs_done", {"complete": whole and len(files) <= MAX_START_PROGRAMS}
    )


def record_dbus_services(run, module, owners, complete, links):
    """The D-Bus service files that no package owns: what such a file starts isn't explained by it
    (persistence.changes)."""
    unowned, whole = [], bool(complete) and owners is not None
    for place in DBUS_SERVICE_DIRS:
        try:
            names, cut = list_directory(place, 5000, run)
        except FileNotFoundError:
            continue
        except OSError:
            names, cut = [], True
        whole = whole and not cut
        for name in names:
            file = f"{place}/{name}"
            if (owners or {}).get(canonical_path(file, links)) is None:
                unowned.append(masked(file)[0])
    run.stream.record(
        module,
        "dbus_services",
        {"unowned": unowned[:1000], "complete": whole and len(unowned) <= 1000},
    )


def record_pam_owners(run, module, owners, complete, facts, links):
    """The package (and its architecture) that owns each file in a PAM
    module directory (#189), so the controller can fetch that package's
    official copy and compare a changed module against it. These are the
    server's own claims, used only to find the package: a false one finds
    nothing to match. Only paths the PAM listing itself walks count (the
    directory, then one or two levels: `*` matches one path part, never
    "/"). A path too long or a package or architecture name that is odd is
    left out and the owners called incomplete. The summary always comes, so "no owner
    recorded" is never mistaken for "owned by nothing"."""
    facts = facts or {}
    dirs = sorted({tuple(canonical_path(p, links).split("/")) for p in PAM_MODULE_DIRS})
    prefixes = tuple(
        "/".join(parts[: next((i for i, x in enumerate(parts) if "*" in x), len(parts))])
        for parts in dirs
    )
    selected = []
    for i, file in enumerate(owners or ()):
        if i % 4096 == 0:
            run.check_time()
        if file.startswith(prefixes) and _in_pam_dir(file, dirs):
            selected.append(file)
    # Only files that are there: a package list naming made-up paths can't
    # fill the limit and push a real module's owner out.
    present = []
    for i, file in enumerate(selected):
        if i % 256 == 0:
            run.check_time()
        try:
            there = os.path.lexists(path(file))
        except UnsafePath:
            there = True  # onto a network mount: not looked at, so kept, as before
        if there:
            present.append(file)
    send_owners(
        run, module, owners, complete, facts, present,
        ("pam_module_owner", "pam_owners_summary", MAX_PAM_OWNERS, "a PAM module path"),
    )  # fmt: skip


def send_owners(run, module, owners, complete, facts, present, kind):
    """The owner records for the files in `present` (each there, and each a
    package's), then always a summary. `kind`: (record name, summary name,
    limit, what a file is, for a problem's text)."""
    record, summary, limit, what = kind
    arches, claims, cut = facts.get("arches") or {}, facts.get("claims") or {}, None
    problems = list(facts.get("problems") or [])
    count = 0
    # /etc/skel last: Omarchy's package puts many start-up files there, and the limit must cut
    # those copies' owners, not the system's (/etc/systemd, /etc/udev, PAM).
    for file in sorted(present, key=lambda f: (f.startswith("/etc/skel/"), f)):
        package, arch = owners[file], arches.get(file)
        if not package:
            continue
        if not _sendable_path(file):
            complete = False
            if len(problems) < 5:
                problems.append(f"{what} that can't be sent")
            continue
        if count >= limit:
            complete, cut = False, "limit"
            break
        named = [(package, arch)] + [c for c in claims.get(file, ()) if c != (package, arch)]
        # A name dpkg and rpm never make is left out, the others still sent: one
        # odd name mustn't drop the real owner beside it (#224's review).
        valid = [
            (p, a) for p, a in named if OWNER_NAME.match(p) and (a is None or OWNER_NAME.match(a))
        ]
        if not valid:
            entry = {"path": file, "odd_owner": True}
        else:
            entry = {"path": file, "package": valid[0][0]}
            if valid[0][1]:
                entry["arch"] = valid[0][1]
            if len(valid) > 1:
                entry["several"] = True  # more than one package lists it: the owner is a guess
                entry["claims"] = [
                    {"package": p, **({"arch": a} if a else {})} for p, a in valid[:MAX_CLAIMS]
                ]
                if len(claims.get(file, ())) > MAX_CLAIMS:
                    entry["claims_cut"] = True
            if len(valid) < len(named):
                entry["odd_claims"] = len(named) - len(valid)
        run.stream.record(module, record, entry)
        count += 1
    run.stream.record(
        module,
        summary,
        {
            "complete": bool(complete) and owners is not None,
            "count": count,
            **({"cut": cut} if cut else {}),
            **({"problems": problems[:5]} if problems else {}),
        },  # fmt: skip
    )


# Config and start-up files the checks read (#250): their owners, so the controller can check
# a changed one against its package as it does a PAM module. Only under /etc (and PAM's vendor
# folders): files a package keeps elsewhere in /usr/lib are already low when its package
# changed, and are a thousand or more.
MAX_CONFIG_OWNERS = 4000  # owner records for those (a system has a few hundred)


def _config_owner_places(links):
    """(the files named, the directory prefixes) whose owners are sent: what the PAM,
    persistence and network modules read, under /etc, and a few vendor folders. Built here,
    from those modules' own lists, so the two can't drift apart."""
    skel_files, skel_dirs = skel_startup_places()
    named = ("/etc/pam.conf", *CRON_FILES, *STARTUP_FILES, *skel_files, *HOOK_FILES, *NETWORK_FILES)
    dirs = ("/etc/pam.d", "/etc/systemd", "/etc/environment.d", "/etc/xdg/systemd", "/etc/udev",
            "/etc/tmpfiles.d", "/etc/modules-load.d", "/etc/modprobe.d", "/etc/binfmt.d",
            "/etc/security", *CRON_DIRS, *STARTUP_DIRS, *skel_dirs, *HOOK_DIRS,
            *NETWORK_DIRS)  # fmt: skip
    files = {canonical_path(f, links) for f in named if f.startswith("/etc/")}
    files |= {canonical_path(f, links) for f in SYSTEMD_VENDOR_FILES}
    # And PAM's vendor folders (a few dozen files): read as /etc/pam.d is, so a package's own
    # file there is checked against its package too.
    places = [d for d in dirs if d.startswith("/etc/")] + [*PAM_VENDOR_DIRS, *SYSTEMD_VENDOR]
    prefixes = tuple(sorted({canonical_path(d, links).rstrip("/") + "/" for d in places}))
    return files, prefixes


def record_config_owners(run, module, owners, complete, facts, links):
    """The package that owns each config and start-up file the PAM, persistence and network
    modules read (#250), as record_pam_owners does for PAM modules: the server's claims,
    used only to find the package (_config_owner_places says which)."""
    present = _owned_files_there(run, owners, *_config_owner_places(links))
    send_owners(
        run, module, owners, complete, facts or {}, present,
        ("config_file_owner", "config_owners_summary", MAX_CONFIG_OWNERS, "a config file path"),
    )  # fmt: skip


MAX_UNOWNED_BOOT_FILES = 200


def checksummed_files(run, manager, package, arch, links):
    """The canonical paths a package has a checksum for, by dpkg's or pacman's own lists: a line
    in the list of its files alone claims a file and checks nothing."""
    listed = set()
    if manager == "dpkg":
        for name in (f"{package}:{arch}.md5sums", f"{package}.md5sums"):
            absolute = _join(DPKG_INFO, name)
            if store_refusal(run, absolute):
                continue
            text, _ = read_whole_lines(absolute, 16 * 1024 * 1024, "surrogateescape")
            for line in (text or "").splitlines():
                digest, _, relative = line.partition("  ")
                if len(digest) == 32 and relative:
                    listed.add(canonical_path("/" + relative.lstrip("/"), links))
        return listed
    try:
        folders, _ = list_directory(PACMAN_LOCAL, MAX_PACKAGE_FILES, run)
    except OSError:
        return listed
    for folder in folders:
        if folder.rsplit("-", 2)[0] == package:
            base = _join(PACMAN_LOCAL, folder)
            entries, _, _ = pacman_mtree(run, _join(base, "mtree"), MAX_PACKAGE_FILES)
            listed.update(canonical_path(entry[0], links) for entry in entries or ())
    return listed


def record_unowned_boot_files(run, module, manager, owners, complete, facts, links):
    """The files in BOOT_VENDOR_DIRS no package owns, or whose package has no checksum for them,
    by the server's own package records. Always recorded: without it, or incomplete, none counts
    as a package's. What the system's links lead to (note_packaged_target) is looked up as well,
    and named in `linked` when a package owns it: a file never looked up mustn't pass for a
    package's."""
    unowned, linked, linked_unowned, whole = [], [], [], bool(complete) and owners is not None
    arches, checked = (facts or {}).get("arches") or {}, {}
    files = []
    for directory in BOOT_VENDOR_DIRS:
        run.check_time()
        try:
            names, cut = list_directory(directory, MAX_TREE_ENTRIES, run)
        except FileNotFoundError:
            continue
        except (OSError, UnsafePath):
            whole = False
            continue
        files += [directory + "/" + name for name in names]
        whole = whole and not cut
    for file in sorted({*files, *run.link_targets}):
        canonical = canonical_path(file, links)
        package = (owners or {}).get(canonical)
        if package and manager in ("dpkg", "pacman"):  # rpm keeps both in one header
            key = (package, arches.get(canonical))
            if key not in checked:
                run.check_time()
                checked[key] = checksummed_files(run, manager, *key, links)
            if canonical not in checked[key]:
                package = None
        if file in run.link_targets and package:
            linked.append(file)
        elif file in run.link_targets and complete and owners is not None:
            linked_unowned.append(file)  # else its package may just not have been read
        if file in files and not package:
            unowned.append(file)
    # Each its own limit: links to many files mustn't push a planted one off the list.
    sent = [f for f in unowned if _sendable_path(f)][:MAX_UNOWNED_BOOT_FILES]
    run.stream.record(
        module,
        "unowned_boot_files",
        {
            "paths": sent,
            "complete": whole and len(sent) == len(unowned),
            "linked": [f for f in linked if _sendable_path(f)][:MAX_UNOWNED_BOOT_FILES],
            "linked_unowned": [f for f in linked_unowned if _sendable_path(f)][
                :MAX_UNOWNED_BOOT_FILES
            ],
        },
    )


MAX_REPOSITORY_OWNERS = 500  # owner records for repository files (a system has a few)


def record_repository_owners(run, module, owners, complete, facts, links):
    """The package that owns each file in REPOSITORY_FILES and REPOSITORY_DIRS (Rocky's own
    .repo files are rocky-repos'), as record_config_owners does; not one that only a pacman.conf
    Include names, which keeps its finding as before. In records of their own: a list of
    config owners from before these were sent says it is complete, and has none of them."""
    files = {canonical_path(f, links) for f in REPOSITORY_FILES}
    dirs = tuple(canonical_path(d, links).rstrip("/") + "/" for d in REPOSITORY_DIRS)
    present = _owned_files_there(run, owners, files, dirs)
    send_owners(
        run, module, owners, complete, facts or {}, present,
        ("repository_file_owner", "repository_owners_summary", MAX_REPOSITORY_OWNERS,
         "a repository file path"),
    )  # fmt: skip


def _owned_files_there(run, owners, files, dirs):
    """The files a package owns that are there, among `files` and below `dirs`."""
    present = []
    looked = 0
    for i, file in enumerate(owners or ()):
        if i % 4096 == 0:
            run.check_time()
        if file in files or file.startswith(dirs):
            looked += 1
            if looked % 256 == 0:
                run.check_time()
            try:
                info = os.lstat(path(file))
            except UnsafePath:
                present.append(file)  # onto a network mount: not looked at, kept as PAM's are
                continue
            except (OSError, ValueError):
                # Not there (a package list's made-up path can't fill the limit), or a name
                # no file can have (a NUL in a planted list line): skipped, never an error.
                continue
            if not stat.S_ISDIR(info.st_mode):  # a package's directory isn't a file to check
                present.append(file)
    return present


# A package or architecture name as dpkg and rpm make them.
OWNER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_~:-]{0,127}\Z")


def _in_pam_dir(file, dirs):
    """Whether `file` is one or two levels inside one of the PAM module
    directories `dirs` (each a tuple of path parts, glob patterns allowed)."""
    parts = file.split("/")
    for pattern in dirs:
        below = len(parts) - len(pattern)
        if 1 <= below <= 2 and all(
            fnmatch.fnmatchcase(part, want) for part, want in zip(parts, pattern)
        ):
            return True
    return False


def _sendable_path(file):
    # A name that isn't UTF-8 is fine: Stream.emit writes it as the walk's own
    # records write the same path (collector-protocol.md).
    return len(file) <= 4096


# --- Files in unusual places (DESIGN.md §8.6) ---------------------------------------

# Where intruders drop tools: every entry is listed.
SCRATCH_DIRS = ("/tmp", "/var/tmp", "/dev/shm")  # noqa: S108 - inspected, not used
# /dev holds device nodes; anything else there (a regular file, a hidden
# directory) is out of place.
DEV_DIR = "/dev"
# Web roots listed when the host has none of its own (Phase 1 decision 3).
DEFAULT_WEB_ROOTS = ("/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html")
# Files a web server could run; in web roots only these, executables and
# hidden files are listed — not every upload, whose names can be personal.
# Matched anywhere in the name, not only at its end: Apache runs
# "shell.php.jpg" when a handler maps .php (AddHandler).
WEB_SCRIPT = re.compile(
    r"\.(?:php[0-9]?|phtml|phar|pht|phps|inc|shtml?|cfm|jsp|jspx|jspf|war|asp|aspx|ashx|asmx"
    r"|cgi|pl|py|sh|rb|lua)(?:\.|$)",
    re.I,
)
# Set-user-ID and capability files outside the system directories (which
# system_files walks): every other top-level directory is searched, the
# kernel's own file systems excepted.
NOT_SEARCHED_TOP = frozenset(("/proc", "/sys", "/dev"))
# Container runtimes whose storage is skipped — only when one is installed;
# without one, those directories are just directories.
CONTAINER_RUNTIMES = (
    "/usr/bin/dockerd",
    "/usr/bin/podman",
    "/usr/bin/containerd",
    "/usr/bin/lxc-start",
    "/usr/bin/lxd",
    "/snap/bin/lxd",
    "/usr/sbin/lxd",
)
CONTAINER_STORES = (
    "/var/lib/docker",
    "/var/lib/containers",
    "/var/lib/containerd",
    "/var/lib/lxc",
    "/var/lib/lxd",
    "/var/snap/lxd",
)
# Names that pass for system ones at a glance.
SYSTEM_LOOKALIKES = frozenset(
    "sshd bash sh crond cron systemd init kworker kthreadd ksoftirqd dbus-daemon"
    " rsyslogd syslogd ps ls netstat top httpd nginx php-fpm python python3 perl".split()
)
MAX_SCRATCH_ENTRIES = 50000
MAX_WEB_ENTRIES = 200000
MAX_PRIVILEGED_ENTRIES = 2000000


def name_flags(name, path_from_top):
    """What makes a file name suspicious at a glance (DESIGN.md §8.6)."""
    flags = []
    if any(part.startswith(".") for part in path_from_top.split("/") if part):
        flags.append("hidden")
    if name.strip(". ") == "":
        flags.append("dots_or_spaces_only")
    elif name != name.strip():
        flags.append("leading_or_trailing_space")
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        flags.append("control_characters")
    if any(ord(c) > 127 for c in name):
        flags.append("non_ascii")
    if name.startswith("[") and name.endswith("]"):
        flags.append("kernel_thread_name")
    if name.lstrip(".") in SYSTEM_LOOKALIKES:
        flags.append("system_name")
    return flags


def file_kind(run, absolute):
    """("elf" | "script" | None, refusal) from a regular file's first bytes,
    read under the protection rules for walked files."""
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError):
        return None, None
    with raw:
        refusal = run.refusal(absolute, info, key_file=True, walked=True)
        if refusal:
            return None, refusal
        try:
            head = raw.read(4)
        except OSError:
            return None, None
    if head == b"\x7fELF":
        return "elf", None
    if head[:2] == b"#!":
        return "script", None
    return None, None


def describe_unusual(run, entry, top, hash_it):
    """Annotate a walk entry: name flags, kind, change time after
    modification time (a back-dated file), and a SHA-256 where wanted."""
    absolute = entry["path"]
    relative = absolute[len(top) :]
    name = absolute.rsplit("/", 1)[-1]
    flags = name_flags(name, relative)
    if flags:
        entry["name_flags"] = flags
    if entry.get("type") != "-":
        return entry
    kind, refusal = file_kind(run, absolute)
    if kind:
        entry["kind"] = kind
    mtime, ctime = entry.get("mtime"), entry.get("ctime")
    if mtime and ctime and ctime > mtime:
        try:
            gap = parse_time(ctime).timestamp() - parse_time(mtime).timestamp()
        except ValueError:
            gap = 0
        if gap > 86400:
            entry["changed_after_modified_seconds"] = int(gap)
    if not hash_it(entry, kind):
        pass
    elif entry.get("size", 0) > 8 << 20:
        entry["hash_skipped"] = "larger than 8388608 bytes"
    else:
        if refusal:
            entry["hash_skipped"] = REFUSED + refusal
        else:
            digest, problem = digest_of(run, absolute, "sha256", walked=True)
            if digest:
                entry["sha256"] = digest
            else:
                entry["hash_skipped"] = problem
    return entry


def _runnable(entry, kind):
    return bool(kind) or bool(int(entry.get("mode", "0"), 8) & 0o111)


def mask_names(entry):
    """Names in scratch places and web roots are whatever anyone chose, so
    the path, a link's target and any error text that repeats them are
    masked like log text (a file named after a password or token, say);
    what masking replaced is counted."""
    found = {}
    # Error texts repeat the name (an OSError's message carries the path).
    for key in ("path", "link_target", "error", "hash_skipped", "capabilities_unreadable"):
        value = entry.get(key)
        if isinstance(value, str):
            masked, counts = mask_text(value.encode("utf-8", "surrogateescape") + b"\n")
            if counts:
                entry[key] = masked[:-1].decode("utf-8", "replace")
                for kind, count in counts.items():
                    found[kind] = found.get(kind, 0) + count
    if found:
        entry["masked"] = found


def walk_place(
    run, module, top, limit, keep, hash_it, record="unusual_file", prune=None, missed=None,
    first=(), phase=None,
):  # fmt: skip
    """Walk one place; send each entry `keep(entry)` accepts as `record`,
    annotated (hashed where `hash_it(entry, kind)` says), and count the
    rest. Returns the walk's summary, or None if the place isn't there, or
    is there but couldn't be walked (then appended to `missed`, if given)."""
    directory, risk = resolve_links(top)
    if risk:
        run.stream.record(module, "not_examined", {"path": top, "reason": risk})
        if missed is not None:
            missed.append(top)
        return None
    try:
        info = os.lstat(path(directory))
    except FileNotFoundError:
        return None
    except OSError as exc:
        run.stream.record(module, "unreadable_file", {"path": top, "reason": str(exc)})
        if missed is not None:
            missed.append(top)
        return None
    if not stat.S_ISDIR(info.st_mode):
        return None
    walk = Walk(run, directory, max_depth=32, max_entries=limit, hash_files=None, prune=prune,
                first=first)  # fmt: skip
    sent = counted = 0
    for entry in walk:
        if "error" in entry:
            mask_names(entry)
            run.stream.record(module, record, entry)
            continue
        if entry["path"] == directory:
            continue
        if keep(entry):
            describe_unusual(run, entry, directory, hash_it)
            entry["place"] = top
            mask_names(entry)
            run.stream.record(module, record, entry)
            sent += 1
        else:
            counted += 1
    summary = walk.summary()
    summary.update({"place": top, "resolved": directory, "sent": sent, "not_listed": counted})
    # Whole only if nothing was cut short or left undescended: a place
    # listed only in part is still searched for privileged files.
    summary["whole"] = not summary["truncated"] and not any(summary["not_descended"].values())
    if phase is not None:
        summary["phase"] = phase
        # Whole, and nothing in it failed or was refused on the way (plan A.2):
        # what applications are judged by.
        summary["seen_whole"] = summary["whole"] and not summary["errors"] and not walk.unexamined
    run.stream.record(module, "walk_summary", summary)
    return summary


# A site's own PHP settings (plan 4.4c): PHP-FPM reads .user.ini in each
# folder of a request's path, Apache .htaccess; either can set a setting
# again for that site (a pack's mitigation, say).
SITE_PHP_FILES = (".user.ini", ".htaccess")
MAX_SITE_PHP_FILES = 500
_HTACCESS_PHP = re.compile(rb"^\s*php_(?:admin_)?(?:value|flag)\s+([A-Za-z0-9_.\[\]-]+)", re.I)
_HTACCESS_SETENV = re.compile(rb"^(\s*SetEnv\s+PHP_(?:ADMIN_)?VALUE\s+)", re.I)
_HTACCESS_PHP_VALUE = re.compile(rb"\bPHP_(?:ADMIN_)?VALUE\b", re.I)
# Directives that can set PHP_VALUE some other way (conditionally, or as a
# rewrite's environment flag): named, their values never sent.
_HTACCESS_OTHER = re.compile(
    rb"^\s*(SetEnvIf(?:NoCase|Expr)?|BrowserMatch(?:NoCase)?|ProxyFCGISetEnvIf|RewriteRule"
    rb"|RewriteCond|SetEnv|PassEnv|Define)\b",
    re.I,
)
_INI_SECTION_LINE = re.compile(rb"^\s*\[")


def _php_value_masked(value, masker):
    """A PHP_VALUE's "a=1\\nb=2" with each secret setting's value masked whole."""
    quoted = len(value) >= 2 and value[:1] == b'"' and value[-1:] == b'"'
    inner = value[1:-1] if quoted else value
    parts = re.split(rb"(\\n|;)", inner)
    for n, part in enumerate(parts):
        name, sep, _ = part.partition(b"=")
        if sep and _PHP_SECRET_NAME.search(name.strip()):
            parts[n] = name + b"=[MASKED:php_secret]"
            masker.counts["php_secret"] = masker.counts.get("php_secret", 0) + 1
    inner = b"".join(parts)
    return b'"' + inner + b'"' if quoted else inner


def htaccess_php_line(line, masker):
    """An .htaccess line as sent: only a PHP setting (php_value, php_flag,
    their admin forms, or SetEnv PHP_VALUE / PHP_ADMIN_VALUE), masked (a
    secret setting's whole value). Another directive naming PHP_VALUE
    (SetEnvIf, a rewrite's E= flag) is sent only as a marker naming the
    directive, its arguments left out; everything else is left out."""
    found = _HTACCESS_PHP.match(line)
    if found:
        if _PHP_SECRET_NAME.search(found.group(1)):
            masker.counts["php_secret"] = masker.counts.get("php_secret", 0) + 1
            return line[: found.end(1)] + b" [MASKED:php_secret]\n"
        return masker.line(line)
    text = line.rstrip(b"\r\n")
    setenv = _HTACCESS_SETENV.match(text)
    # Its value, up to the blanks at the end: found in one pass, as a lazy value before
    # them took a square of their number (GHSA-385g-frwq-wq4j).
    value = text[setenv.end() :].rstrip() if setenv else None
    if value is not None and b"\n" not in value:
        return masker.line(setenv.group(1) + _php_value_masked(value, masker) + b"\n")
    if _HTACCESS_PHP_VALUE.search(line):
        other = _HTACCESS_OTHER.match(line)
        what = other.group(1) if other else b"another directive"
        return b"[PHP_VALUE set by " + what + b": not read]\n"
    return b""


def user_ini_line(line, masker):
    """A .user.ini line as sent: a directive only, as from php.ini (PHP
    reads no sections there)."""
    return b"" if _INI_SECTION_LINE.match(line) else php_ini_line(line, masker)


def _site_php(run, module, summary, sites):
    """Each .user.ini and .htaccess the walk of a web root found: their PHP
    lines only, and only the very file the walk listed (a folder swapped
    for a link since can't lead elsewhere: the file opened must have the
    walked inode, on the root's filesystem, which the walk never left). One
    not read — a link (never followed), a path that masking would change
    (a source's path is sent as it is), refused, unreadable, or past the
    limit — or a walk not whole or cut short by time, may hide a setting:
    said so (`site_php_partial`), however the reading ends."""
    root = summary.get("resolved") or summary.get("place")
    read = 0
    try:
        try:
            device = os.stat(path(root)).st_dev
        except OSError:
            device = None
        for absolute, kind, inode in sites[:MAX_SITE_PHP_FILES]:
            run.check_time()
            if kind != "-" or device is None:
                continue
            _, masked = mask_text(absolute.encode("utf-8", "surrogateescape") + b"\n")
            if masked:
                continue
            transform = user_ini_line if absolute.endswith(".user.ini") else htaccess_php_line
            if send_file(run, module, absolute, text_only=True, walked=True, transform=transform,
                         site_root=root, expect=(device, inode)):  # fmt: skip
                read += 1
    finally:
        if read < len(sites) or not summary.get("whole"):
            run.stream.record(
                module,
                "site_php_partial",
                {"path": summary.get("place"), "found": len(sites), "read": read},
            )


def _is_web_listed(entry, root):
    name = entry["path"].rsplit("/", 1)[-1]
    kind = entry.get("type")
    if kind == "d":
        return name.startswith(".")
    if kind == "l":
        # Every link: one leading out of the web root (shared hosting's
        # "root.txt -> /"), and one inside it, which the controller follows
        # to tell what is served (public/bundles/x -> vendor/...).
        return True
    if kind != "-":
        return True  # a device, pipe or socket has no business in a web root
    privileged = privileged_elsewhere(entry)
    return (
        privileged
        or bool(WEB_SCRIPT.search(name))
        or name.startswith(".")
        or bool(int(entry.get("mode", "0"), 8) & 0o111)
    )


def _web_hashed(entry, kind):
    # Hidden data files (.env, .htpasswd, .user.ini, .my.cnf in www-data's
    # home) are listed but not hashed: a short secret's hash can be guessed.
    name = entry["path"].rsplit("/", 1)[-1]
    if name.startswith(".") and not (
        WEB_SCRIPT.search(name) or kind or int(entry.get("mode", "0"), 8) & 0o111
    ):
        return False
    return True


def _everything(entry):
    if entry.get("type") == "-":
        privileged_elsewhere(entry)  # annotates set-user-ID and capabilities
    return True


def _out_of_place_in_dev(entry):
    kind = entry.get("type")
    name = entry["path"].rsplit("/", 1)[-1]
    if kind == "-":
        privileged_elsewhere(entry)
        return True
    if kind in ("d", "l"):
        return name.startswith(".")
    # Device nodes, pipes and sockets belong here — unless hidden (a copy of
    # /dev/mem named .m, say).
    return name.startswith(".")


def _always(entry, kind):
    return True


def container_runtime_installed():
    return any(os.path.lexists(path(p)) for p in CONTAINER_RUNTIMES)


# Shares of the module's remaining time: no search can use up another's.
SCRATCH_TIME_SHARE = 0.25
WEB_TIME_SHARE = 0.5


@contextlib.contextmanager
def time_share(run, module, phase, share):
    """Run a phase within `share` of the module's remaining time. If the
    phase runs out, it stops there (recorded as `phase_time_limit`) and the
    module goes on; if the module itself runs out, ModuleTimeout passes."""
    deadline = run.deadline
    now = time.monotonic()
    run.deadline = min(deadline, now + share * max(0.0, deadline - now))
    try:
        yield
    except ModuleTimeout:
        if time.monotonic() >= deadline:
            raise
        run.stream.record(module, "phase_time_limit", {"phase": phase, "share": share})
    finally:
        run.deadline = deadline


# Programs that build a start-up image (RHEL and new Ubuntu, older Ubuntu, Arch): on a kernel
# update, and for RHEL's crash kernel at the first boot. Each unpacks a small system in /tmp or
# /var/tmp, programs, `init` and device nodes included, and removes it at the end.
IMAGE_BUILDERS = frozenset(("dracut", "mkinitramfs", "mkinitcpio"))
# Arch's starts through /usr/bin/env, so it runs under its shell's name.
SCRIPT_SHELLS = frozenset(("bash", "sh", "dash"))
IMAGE_BUILD_WAIT = 60.0
IMAGE_BUILD_SHARE = 0.25  # of the collection's remaining time, at most
IMAGE_BUILD_POLL = 0.5


def building_image(unreadable):
    """Whether root runs one of IMAGE_BUILDERS now. `unreadable`: the processes whose command
    line couldn't be read, which are left alone from then on (see read_proc_bounded)."""
    try:
        names = os.listdir(path("/proc"))
    except OSError:
        return False
    for name in names:
        if not name.isdigit():
            continue
        facts = {}
        for line in (read_small(f"/proc/{name}/status") or "").splitlines():
            key, _, value = line.partition(":")
            facts[key] = value.split()
        # Real and effective: `su` run by a user through a link named dracut is root's only by
        # the second, and would hold up every check from its password prompt.
        if facts.get("Uid", [])[:2] != ["0", "0"] or facts.get("State", [])[:1] == ["Z"]:
            continue
        program = " ".join(facts.get("Name", []))
        if program in SCRIPT_SHELLS and name not in unreadable:
            cmdline, blocked = read_proc_bounded(f"/proc/{name}/cmdline", PROC_READ_BYTES)
            if blocked:
                unreadable.add(name)
            words = (cmdline or b"").decode("utf-8", "replace").split("\0")[1:]
            script = next((word for word in words if not word.startswith("-")), "")
            program = script.rsplit("/", 1)[-1]
        if program in IMAGE_BUILDERS:
            return True
    return False


def wait_for_image_build(run, module):
    """Let a build that is running end, up to a minute, so that its files aren't taken for an
    intruder's. Nothing is left out by it: whatever is there afterwards is listed as ever, so a
    program that only carries such a name hides nothing."""
    unreadable = set()
    if not building_image(unreadable):
        return
    started = time.monotonic()
    until = started + min(IMAGE_BUILD_WAIT, IMAGE_BUILD_SHARE * max(0.0, run.overall - started))
    building = True
    while building and time.monotonic() < until:
        time.sleep(IMAGE_BUILD_POLL)
        building = building_image(unreadable)
    waited = time.monotonic() - started
    run.deadline = min(run.overall, run.deadline + waited)  # the searches keep their time
    run.stream.record(
        module, "image_build", {"waited_seconds": round(waited, 1), "finished": not building}
    )


def module_unusual_files(run):
    """Files in places intruders use (DESIGN.md §8.6): every entry of /tmp,
    /var/tmp and /dev/shm; what doesn't belong in /dev; scripts,
    executables and hidden files in web roots; and set-user-ID,
    set-group-ID and capability files and device nodes in every top-level
    directory the system walk doesn't cover. Each search has its own share
    of the time. Names, metadata, name flags and SHA-256s of runnable files
    — never contents."""
    module = "unusual_files"
    listed = []  # places listed whole: the privileged search skips them

    def note(summary):
        if summary and summary["whole"]:
            listed.append(summary["resolved"])

    wait_for_image_build(run, module)
    with time_share(run, module, "scratch", SCRATCH_TIME_SHARE):
        for top in SCRATCH_DIRS:
            run.check_time()
            note(walk_place(run, module, top, MAX_SCRATCH_ENTRIES, _everything, _runnable))
        run.check_time()
        walk_place(run, module, DEV_DIR, MAX_SCRATCH_ENTRIES, _out_of_place_in_dev, _runnable)

    configured = run.settings.get("web_roots")
    roots = list(DEFAULT_WEB_ROOTS) if configured is None else list(configured)
    run.stream.record(
        module,
        "web_roots",
        # walks: the web roots' walk summaries say phase "web_roots" (plan A.2),
        # so a later walk of the same folder (the privileged search) isn't read as theirs.
        {"roots": roots, "source": "default" if configured is None else "host", "walks": "tagged"},
    )
    with time_share(run, module, "web_roots", WEB_TIME_SHARE):
        done = 0
        try:
            for top in roots:
                run.check_time()
                sites, missed = [], []

                def web_listed(entry, root=top, sites=sites):
                    # A site's own PHP settings are read after the walk; a
                    # link isn't followed, so it counts as one not read.
                    name = entry["path"].rsplit("/", 1)[-1]
                    if name in SITE_PHP_FILES and entry.get("type") in ("-", "l"):
                        sites.append((entry["path"], entry.get("type"), entry.get("inode")))
                    return _is_web_listed(entry, root)

                summary = walk_place(run, module, top, MAX_WEB_ENTRIES, web_listed, _web_hashed,
                                     "web_file", missed=missed, phase="web_roots",
                                     first=run.settings.get("web_first") or ())  # fmt: skip
                note(summary)
                done += 1
                if summary is not None:
                    _site_php(run, module, summary, sites)
                elif missed:  # there, but not examined or not readable
                    run.stream.record(module, "site_php_partial", {"path": top, "read": 0})
            # Every web root's sites were read, or what wasn't is said: a
            # collection without this record (an older collector's) didn't.
            run.stream.record(module, "site_php", {"roots": len(roots)})
        finally:
            for top in roots[done:]:  # time ran out first
                run.stream.record(module, "site_php_partial", {"path": top, "read": 0})

    # The rest of the time: every top-level directory the system walk
    # doesn't cover.
    runtime = container_runtime_installed()

    def prune(absolute):
        if runtime and absolute.rstrip("/") in CONTAINER_STORES:
            return "container_storage"  # whole container filesystems (DESIGN.md §8.13)
        if absolute in listed:
            return "listed_above"
        return None

    covered = set(SYSTEM_FILE_ROOTS) | set(MERGED_DIRS) | NOT_SEARCHED_TOP
    try:
        names, cut = list_directory("/", MAX_DIR_FILES, run)
    except OSError as exc:
        names, cut = [], False
        run.stream.record(module, "unreadable_file", {"path": "/", "reason": str(exc)})
    if cut:
        run.stream.record(module, "listing_truncated", {"path": "/"})
    for name in names:
        run.check_time()
        top = "/" + name
        facts = path_facts(top)
        if facts is None or facts.get("type") == "l":
            continue  # a link: what it leads to is walked under its own name
        if facts.get("type") != "d":
            entry = dict(facts)  # a file right in /
            if privileged_elsewhere(entry):
                mask_names(entry)
                run.stream.record(module, "privileged_file", entry)
            continue
        if top in covered or top in listed:
            continue
        walk_place(
            run,
            module,
            top,
            MAX_PRIVILEGED_ENTRIES,
            privileged_elsewhere,
            _always,
            "privileged_file",
            prune=prune,
        )


def privileged_elsewhere(entry):
    """Whether a walk entry is set-user-ID, set-group-ID, carries
    capabilities, or is a device node outside /dev (recorded on the
    entry)."""
    if entry.get("type") in ("b", "c"):
        entry["device_node"] = True
        return True
    if entry.get("type") != "-":
        return False
    mode = int(entry.get("mode", "0"), 8)
    try:
        caps, root_id = file_capabilities(entry["path"])
    except ValueError as exc:
        entry["capabilities_unreadable"] = str(exc)
        return True
    except UnsafePath as exc:
        entry["not_examined"] = exc.reason
        return False
    if caps:
        entry["capabilities"] = capabilities_text(caps)
        if root_id:
            entry["capabilities_root_id"] = root_id
    entry["setuid"], entry["setgid"] = bool(mode & 0o4000), bool(mode & 0o2000)
    return bool(mode & 0o6000) or bool(caps)


# --- Live processes (DESIGN.md §8.7) ------------------------------------------------

# The only environment variables sent: the loader's, whose values are the
# evidence of an injected library. Nothing else of a process's environment
# leaves the server.
LOADER_VARIABLES = (b"LD_PRELOAD", b"LD_LIBRARY_PATH", b"LD_AUDIT")
MAX_PROCESSES = 100000
MAX_FDS_LISTED = 200  # interesting open files listed per process; all are counted
MAX_FDS_EXAMINED = 100000  # open files looked at per process, then fds_truncated
PROC_READ_BYTES = 256 * 1024
ENVIRON_BYTES = 16 * 1024 * 1024  # read to the end: LD_PRELOAD can sit past any padding
MAPS_BYTES = 4 * 1024 * 1024
MAX_MAPPINGS_LISTED = 20
# Reading a process's command line, environment or maps waits on its memory
# lock, which a process stuck on a hung NFS or FUSE mapping can hold for
# ever: each such read gets this long in a helper thread, then is abandoned.
BLOCKING_READ_SECONDS = 2.0
MAX_ABANDONED_READS = 8
LISTING_TIME_SHARE = 0.4
MOUNTS_TIME_SHARE = 0.1  # before it: the table of mounts, read whole
# The kernel's PID_MAX_LIMIT on 64-bit: probed even if pid_max is lower now,
# since root can lower it after starting a process above it.
PID_MAX_LIMIT = 4194304
# The probe for hidden processes gets this share of the module's time.
PROBE_TIME_SHARE = 0.5
TCP_STATES = {
    "01": "established",
    "02": "syn_sent",
    "03": "syn_recv",
    "04": "fin_wait1",
    "05": "fin_wait2",
    "06": "time_wait",
    "07": "close",
    "08": "close_wait",
    "09": "last_ack",
    "0A": "listen",
    "0B": "closing",
}
SOCKET_TABLES = ("tcp", "tcp6", "udp", "udp6", "raw", "raw6")  # packet: read_packet
SOCKET_TABLE_BYTES = 16 * 1024 * 1024
SCRATCH_PREFIXES = tuple(d + "/" for d in SCRATCH_DIRS)


def read_proc(absolute, limit=PROC_READ_BYTES):
    """Up to `limit` bytes of a /proc file, or None if it is gone or
    unreadable (a process can exit at any moment)."""
    try:
        fd = os.open(path(absolute), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        chunks, total = [], 0
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def read_link(absolute):
    """A /proc link's target, read as text: the kernel's own links are never
    followed here, so the mount guard (which would refuse a target on a
    network drive and lose it) doesn't apply."""
    try:
        return os.readlink(_raw_path(absolute))
    except OSError:
        return None


_ABANDONED_READS = [0]


def read_proc_bounded(absolute, limit):
    """(data, blocked): read_proc in a helper thread that is abandoned after
    BLOCKING_READ_SECONDS (see there). After MAX_ABANDONED_READS, such reads
    are not tried again in this run."""
    if _ABANDONED_READS[0] >= MAX_ABANDONED_READS:
        return None, True
    result = {}

    def read():
        result["data"] = read_proc(absolute, limit)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(BLOCKING_READ_SECONDS)
    if reader.is_alive():
        _ABANDONED_READS[0] += 1
        return None, True
    return result.get("data"), False


_CONTROL_TO_SPACE = bytes(32 if b < 32 or b == 127 else b for b in range(256))


def masked(text):
    """Text from a process (a command line, a name, a path anyone could
    choose), masked like log text; (masked text, what masking replaced)."""
    if text is None:
        return None, {}
    if isinstance(text, bytes):
        raw = text
    else:
        try:
            raw = text.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:  # a lone surrogate from JSON a server wrote
            raw = text.encode("utf-8", "surrogatepass")
    # Every control character becomes a space: masking splits lines at
    # some of them (\r), which would part a label from its value.
    raw = raw.translate(_CONTROL_TO_SPACE)
    out, counts = mask_text(raw + b"\n")
    return out[:-1].decode("utf-8", "replace"), counts


def _add_counts(into, counts):
    for kind, count in counts.items():
        into[kind] = into.get(kind, 0) + count


def parse_proc_stat(raw):
    """(comm, fields after it) from /proc/<pid>/stat; the name can hold
    spaces and parentheses, so it ends at the last ')'."""
    text = raw.decode("utf-8", "replace")
    start, end = text.find("("), text.rfind(")")
    if start < 0 or end < start:
        raise ValueError("unreadable stat")
    return text[start + 1 : end], text[end + 2 :].split()


def _ids(status, key):
    for line in status.splitlines():
        if line.startswith(key + ":"):
            return [int(v) for v in line.split()[1:5]]
    return None


def describe_process(run, pid, boot_time, ticks, sockets_of):
    """One process from /proc, or None if it is gone."""
    base = f"/proc/{pid}"
    stat_raw = read_proc(base + "/stat", 4096)
    if not stat_raw:
        return None
    try:
        comm, fields = parse_proc_stat(stat_raw)
        state, ppid = fields[0], int(fields[1])
        cpu = (int(fields[11]) + int(fields[12])) / ticks
        threads = int(fields[17])
        start = boot_time + int(fields[19]) / ticks if boot_time is not None else None
    except (ValueError, IndexError):
        return {"pid": pid, "unreadable": "stat"}
    status = (read_proc(base + "/status", 65536) or b"").decode("utf-8", "replace")
    found = {}
    process = {
        "pid": pid,
        "ppid": ppid,
        "state": state,
        "uids": _ids(status, "Uid"),
        "gids": _ids(status, "Gid"),
        "threads": threads,
        "cpu_seconds": round(cpu, 2),
        "start_time": iso_from_timestamp(start) if start is not None else None,
    }
    # The login session it descends from (audit's login UID): a web server
    # an administrator started by hand carries theirs.
    loginuid = (read_proc(base + "/loginuid", 64) or b"").strip()
    if loginuid.isdigit():
        process["loginuid"] = int(loginuid)
    process["comm"], counts = masked(comm)
    _add_counts(found, counts)
    exe = read_link(base + "/exe")
    if exe is None:
        if ppid == 2 or pid == 2:
            process["kernel_thread"] = True
        else:
            process["exe_unreadable"] = True
    else:
        process["exe_deleted"] = exe.endswith(" (deleted)")
        process["exe_memfd"] = exe.startswith("/memfd:")
        process["exe"], counts = masked(exe)
        _add_counts(found, counts)
    for key in ("cwd", "root"):
        value = read_link(base + "/" + key)
        if value is not None:
            process[key], counts = masked(value)
            _add_counts(found, counts)
    cmdline, blocked = read_proc_bounded(base + "/cmdline", PROC_READ_BYTES)
    if blocked:
        process["memory_reads_blocked"] = True  # cmdline, environ and maps not read
        cmdline = None
    if cmdline:
        args = cmdline.rstrip(b"\0").split(b"\0")
        process["argc"] = len(args)
        process["cmdline"], counts = masked(b" ".join(args))
        _add_counts(found, counts)
        process["cmdline_truncated"] = len(cmdline) >= PROC_READ_BYTES
    environ = None
    if not blocked:
        environ, blocked = read_proc_bounded(base + "/environ", ENVIRON_BYTES)
        if environ is not None and len(environ) >= ENVIRON_BYTES:
            process["environ_truncated"] = True
    loader = {}
    for item in (environ or b"").split(b"\0"):
        name, sep, value = item.partition(b"=")
        if sep and name in LOADER_VARIABLES:
            loader[name.decode()], counts = masked(value)
            _add_counts(found, counts)
    if loader:
        process["loader_environment"] = loader
    cgroup = read_proc(base + "/cgroup", 8192)
    if cgroup:
        process["cgroup"], counts = masked(
            cgroup.decode("utf-8", "replace").strip().splitlines()[-1]
        )
        _add_counts(found, counts)
    if not blocked:
        describe_mappings(base, process, found)
    net = read_link(base + "/ns/net")
    if net:
        process["netns"] = net
    describe_open_files(run, base, process, found, sockets_of)
    if found:
        process["masked"] = found
    return process


def describe_mappings(base, process, found):
    """Executable mappings from deleted files, memory-only files or scratch
    places (a library injected with dlopen or ptrace shows here, not in the
    environment). Only those paths, masked; nothing of the memory."""
    data, blocked = read_proc_bounded(base + "/maps", MAPS_BYTES)
    if blocked:
        process["memory_reads_blocked"] = True
        return
    listed, seen = [], set()
    for line in (data or b"").decode("utf-8", "replace").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or "x" not in parts[1]:
            continue
        target = parts[5]
        if target in seen:
            continue
        if (
            target.endswith(" (deleted)")
            or target.startswith("/memfd:")
            or target.startswith(SCRATCH_PREFIXES)
        ):
            seen.add(target)
            text, counts = masked(target)
            _add_counts(found, counts)
            if len(listed) < MAX_MAPPINGS_LISTED:
                listed.append(text)
    if listed:
        process["suspicious_mappings"] = listed


def describe_open_files(run, base, process, found, sockets_of):
    """Counts of a process's open files by kind, and the interesting ones:
    deleted files, files in scratch places, memory-only files, and sockets
    (tied to /proc/net's tables by inode)."""
    try:
        names = sorted(os.listdir(path(base + "/fd")), key=lambda n: (len(n), n))  # numeric
    except OSError:
        process["fds_unreadable"] = True
        return
    kinds, listed, std = {}, [], {}
    for number, name in enumerate(names):
        if number >= MAX_FDS_EXAMINED or (number & 0xFF == 0 and run.out_of_time()):
            process["fds_truncated"] = True
            break
        target = read_link(base + "/fd/" + name)
        if target is None:
            kinds["unreadable"] = kinds.get("unreadable", 0) + 1
            continue
        if target.startswith("socket:["):
            kind = "socket"
            sockets_of.setdefault(target[8:-1], set()).add(process["pid"])
        elif target.startswith("pipe:["):
            kind = "pipe"
        elif target.startswith("anon_inode:"):
            kind = "anon_inode"
        elif target.startswith("/memfd:"):
            kind = "memfd"
        else:
            kind = "file"
        kinds[kind] = kinds.get(kind, 0) + 1
        if name in ("0", "1", "2"):
            # A shell whose input or output is a socket: a reverse shell.
            stream = {"kind": kind}
            if kind == "socket":
                stream["inode"] = target[8:-1]
            std[name] = stream
        interesting = (
            kind == "memfd"
            or target.endswith(" (deleted)")
            or (kind == "file" and target.startswith(SCRATCH_PREFIXES))
        )
        if interesting and len(listed) < MAX_FDS_LISTED:
            text, counts = masked(target)
            _add_counts(found, counts)
            listed.append({"fd": name, "target": text})
    process["fds"] = kinds
    if std:
        process["std_streams"] = std
    if listed:
        process["open_files"] = listed


def _address(hex_address):
    """'0100007F:0016' -> ('127.0.0.1', 22): /proc/net writes each 32-bit
    word of the address in the host's byte order."""
    host, _, port = hex_address.partition(":")
    raw = bytes.fromhex(host)
    words = b"".join(
        int.from_bytes(raw[i : i + 4], sys.byteorder).to_bytes(4, "big")
        for i in range(0, len(raw), 4)
    )
    family = socket.AF_INET if len(words) == 4 else socket.AF_INET6
    return socket.inet_ntop(family, words), int(port, 16)


def _table_lines(absolute):
    """(lines after the header, truncated) of a /proc/net table; lines None if it couldn't be
    read."""
    data = read_proc(absolute, SOCKET_TABLE_BYTES)
    if data is None:
        return None, False
    truncated = len(data) >= SOCKET_TABLE_BYTES
    lines = data.decode("ascii", "replace").splitlines()[1:]
    if truncated and lines:
        lines.pop()  # cut part-way
    return lines, truncated


def read_sockets(run, module, sockets_of, namespaces):
    """TCP, UDP, raw and packet sockets from each network namespace's
    tables (read through one process in it), each with the processes
    holding it. Returns (count, inodes seen, truncated)."""
    count, seen, truncated = 0, set(), False
    for netns, reader in sorted(namespaces.items()):
        base = f"/proc/{reader}/net" if reader else "/proc/net"
        for table in SOCKET_TABLES:
            lines, cut = _table_lines(f"{base}/{table}")
            if lines is None:
                # The server's own TCP table there but unreadable: its listeners aren't all
                # known (another namespace's reader may simply have exited; a table that
                # isn't there, tcp6 with IPv6 off, holds nothing).
                if (
                    not reader
                    and table in ("tcp", "tcp6")
                    and os.path.exists(path(f"{base}/{table}"))
                ):
                    cut = True
                lines = []
            truncated = truncated or cut
            for line in lines:
                run.check_time()
                parts = line.split()
                if len(parts) < 10:
                    continue
                try:
                    local, remote = _address(parts[1]), _address(parts[2])
                except (ValueError, OSError):
                    continue
                inode = parts[9]
                seen.add(inode)
                state = TCP_STATES.get(parts[3], parts[3]) if table.startswith("tcp") else None
                run.stream.record(
                    module,
                    "socket",
                    {
                        "protocol": table,
                        "netns": netns,
                        "local": list(local),
                        "remote": list(remote),
                        "state": state,
                        "uid": int(parts[7]) if parts[7].isdigit() else None,
                        "inode": inode,
                        "pids": sorted(sockets_of.get(inode, ())),
                    },
                )
                count += 1
        # Packet sockets (sniffers, and implants like BPFDoor): sk RefCnt
        # Type Proto Iface R Rmem User Inode.
        lines, cut = _table_lines(f"{base}/packet")
        truncated = truncated or cut
        for line in lines or []:
            parts = line.split()
            if len(parts) < 9:
                continue
            inode = parts[8]
            seen.add(inode)
            run.stream.record(
                module,
                "socket",
                {
                    "protocol": "packet",
                    "netns": netns,
                    "type": parts[2],
                    "ethertype": parts[3],
                    "interface": parts[4],
                    "uid": int(parts[7]) if parts[7].isdigit() else None,
                    "inode": inode,
                    "pids": sorted(sockets_of.get(inode, ())),
                },
            )
            count += 1
    return count, seen, truncated


def _start_ticks(pid):
    raw = read_proc(f"/proc/{pid}/stat", 4096)
    try:
        return int(parse_proc_stat(raw)[1][19]) if raw else None
    except (ValueError, IndexError):
        return None


def probe_hidden(run, module, listed, threads, listed_at_ticks):
    """Look up /proc/<pid> for every possible PID and report those that
    exist but weren't in /proc's listing (a rootkit hides a process by
    hooking the listing, not the lookup). Thread IDs answer too and are
    skipped. A candidate is reported only if, at a re-check, it still
    exists, is missing from a fresh listing, is a process (its Tgid is
    itself) and started before the first listing — so a short-lived process
    started meanwhile is never one. Returns (probed up to, upper end,
    hidden PIDs)."""
    current = (read_small("/proc/sys/kernel/pid_max") or "").strip()
    pid_max = max(int(current) if current.isdigit() else 0, PID_MAX_LIMIT)
    candidates, reached = [], 0
    # Names looked up in the open /proc directory: millions of lookups, so
    # no path is built or re-checked for each (/proc is the kernel's own).
    proc = os.open(path("/proc"), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    try:
        for pid in range(1, pid_max + 1):
            if pid & 0xFFF == 0 and run.out_of_time():
                break
            reached = pid
            if pid in listed or pid in threads:
                continue
            try:
                os.stat(str(pid), dir_fd=proc, follow_symlinks=False)
            except OSError:
                continue
            candidates.append(pid)
    finally:
        os.close(proc)
    try:
        fresh = {int(n) for n in os.listdir(path("/proc")) if n.isdigit()}
    except OSError:
        fresh = set()
    hidden = []
    for pid in candidates:
        if pid in fresh:
            continue  # listed now: it started after the first listing
        status = read_small(f"/proc/{pid}/status")
        if status is None:
            continue  # gone: a short-lived process, not a hidden one
        tgid = None
        for line in status.splitlines():
            if line.startswith("Tgid:"):
                tgid = int(line.split()[1])
        if tgid != pid:
            continue  # a thread
        started = _start_ticks(pid)
        if started is None or listed_at_ticks is None or started >= listed_at_ticks:
            continue  # started after the first listing
        hidden.append(pid)
    return reached, pid_max, hidden


_PROCESS_MOUNT = re.compile(r"/proc/([0-9]{1,10}|self|thread-self)(/.*)?", re.S)
# The system's own places: a mount on one, in one, or over a folder that holds one hides files
# this collector reads, and the server's programs too.
MOUNT_PLACES = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/etc",
    "/boot",
    "/efi",
    "/opt",
    "/var/spool/cron",
    "/var/lib/dpkg",
    "/var/lib/rpm",
    "/var/lib/pacman",
    "/var/spool/at",
    "/var/log",
    "/var/lib/systemd/linger",  # whose services start without a login
    "/var/lib/dnf",  # what was installed, and when
    "/var/lib/wtmpdb",  # logins
    "/var/lib/lastlog",
    "/run/udev/rules.d",
    *(place for place in SYSTEMD_DIRS + SYSTEMD_FILES if place.startswith("/run/")),
)
# The kernel's own lists and settings that this collector reads, apart from the processes', and
# from boot_id, which LXC gives each of its containers by a mount.
KERNEL_PLACES = (
    "/proc/modules",
    "/proc/stat",
    "/proc/uptime",
    "/proc/sys/kernel/modules_disabled",
    "/proc/sys/kernel/pid_max",
    "/proc/sys/kernel/tainted",
    "/sys/class/net",
    "/sys/fs/selinux",
    "/sys/kernel/security",
    "/sys/module",
)
_MOUNT_TOPS = frozenset(place.split("/")[1] for place in MOUNT_PLACES + KERNEL_PLACES)
MAX_SYSTEM_MOUNTS = 1000  # looked at
# File systems a local disk can hold: those of a start-up disk, and others. ZFS mounts each of
# its datasets as one (Ubuntu's installer makes one for /var/lib/dpkg).
DISK_FILESYSTEMS = BOOT_DISK_FILESYSTEMS | {"zfs", "f2fs", "jfs", "bcachefs"}
NOT_DISKS = ("/dev/loop", "/dev/ram", "/dev/zram", "/dev/nbd")
NOT_DISK_NUMBERS = ("1", "7", "43")  # ram, loop and nbd, whatever their node is called
# The network interfaces' own files are somewhere in here. Containers have mounts over the rest.
DEVICE_FILES = "/sys/devices"
DEVICE_FILES_UNREAD = ("/sys/devices/system", "/sys/devices/virtual/powercap")


def _under(path_, folder):
    return path_ == folder or path_.startswith(folder + "/")


# A signed-in account's units in memory. Every account that is signed in has a file system of its
# own one folder up, so only a mount from here down hides something.
_MEMORY_PLACE = re.compile(r"/run/user/[0-9]+/systemd(?:/|$)")


def _in_places(absolute):
    return _MEMORY_PLACE.match(absolute) is not None or any(
        _under(absolute, place) for place in MOUNT_PLACES
    )


def _touches(point):
    """Whether a mount point is one of MOUNT_PLACES or KERNEL_PLACES, in one, or holds one. The
    root folder isn't counted: every server has a file system there."""
    if point.partition("/")[2].partition("/")[0] not in _MOUNT_TOPS:
        return False  # quickly, as there can be very many mounts
    if _under(point, DEVICE_FILES):
        return not any(_under(point, place) for place in DEVICE_FILES_UNREAD)
    return _MEMORY_PLACE.match(point) is not None or any(
        _under(point, place) or _under(place, point) for place in MOUNT_PLACES + KERNEL_PLACES
    )


def _own_file_system(device, root, fstype, source, options):
    """Whether a mount shows a local disk's whole file system (for Btrfs, a whole subvolume), as
    /etc/fstab's do: not a folder of one, nor one kept in a file, in memory or elsewhere."""
    if fstype not in DISK_FILESYSTEMS or source.startswith(NOT_DISKS):
        return False
    if device.partition(":")[0] in NOT_DISK_NUMBERS:
        return False
    return root == "/" or (fstype == "btrfs" and f"subvol={root}" in options)


def read_mounts(run, covered, system):
    """What is mounted where it can hide something. Processes with something mounted on or in
    their /proc folder go into `covered`, by PID: where (the folder itself, if that is covered),
    what is mounted there, and how many such mounts there are. Someone with root does it to hide
    a process: ps and this collector then read what lies on top, an empty folder or another
    process's (MITRE's T1564.013). Mounts that touch MOUNT_PLACES or KERNEL_PLACES go into
    `system`, by the kernel's number for each (system_mounts). The kernel's table of mounts still
    says so. It is read to its end, a line at a time, as root can make any number of mounts
    before the one that matters; not mount_table()'s copy, which stops at a size and was made
    earlier. A mount over the link /proc/self counts as one over this process. Returns True once
    all of it was read: False for an empty table, which no server has, and for one that isn't
    this process's own (_HeldTable)."""
    index = None
    with _open_mountinfo() as table:
        for index, line in enumerate(table):
            if index % 1024 == 0:
                run.check_time()
            left, _, right = line.decode("utf-8", "surrogateescape").partition(" - ")
            # At spaces only: the kernel escapes those, but not \r, \v and the like.
            fields = left.split(" ")
            point = _mount_text(fields[4]) if len(fields) > 4 else ""
            match = _PROCESS_MOUNT.fullmatch(point)
            if match is None:
                if _touches(point) and len(system) <= MAX_SYSTEM_MOUNTS:
                    system[fields[0]] = _system_mount(fields, right.rstrip("\n").split(" "))
                continue
            name, inside = match.groups()
            whole = name.isdigit() and not inside
            cover = covered.setdefault(int(name) if name.isdigit() else os.getpid(), {"mounts": 0})
            cover["mounts"] += 1
            if cover.get("whole") and not whole:
                continue  # inside what is covered already
            cover["whole"] = whole  # the last one is on top
            cover["point"], _ = masked(point)
            cover["root"], _ = masked(_mount_text(fields[3]))
            cover["fstype"], _ = masked(right.split(" ")[0])
    return index is not None and _HeldTable.own


def _system_mount(fields, rest):
    """A mount's line in the table, read."""
    fstype, source, options = (rest + ["", "", ""])[:3]
    root, source = _mount_text(fields[3]), _mount_text(source)
    return {
        "parent": fields[1],
        "device": fields[2],
        "root": root,
        "point": _mount_text(fields[4]),
        "fstype": fstype,
        "own": _own_file_system(fields[2], root, fstype, source, _mount_text(options).split(",")),
        "loop": source.startswith("/dev/loop") or fields[2].startswith("7:"),
        "partial": fstype == "proc" and "subset=pid" in options.split(","),  # only processes
    }


def _over_itself(mount, parent):
    """Whether a mount shows the same folder or file as was there: it hides nothing. Containers
    and services have such mounts, to make a folder read-only."""
    inside = mount["point"][len(parent["point"].rstrip("/")) :]
    return mount["device"] == parent["device"] and (
        mount["root"] == (parent["root"].rstrip("/") + inside or "/")
    )


def _another_kernel(mount, places):
    """Whether a proc or sysfs isn't the one this server's programs would see at that place: one
    that leaves out the kernel's lists, or another copy than the one at /proc or /sys, such as a
    network namespace's own, which shows other interfaces."""
    if mount["partial"]:
        return True
    top = "/" + mount["point"].split("/")[1]
    whole = [
        m for m in places.get(top, {}).values()
        if m is not mount and m["fstype"] == mount["fstype"] and m["root"] == "/"
    ]  # fmt: skip
    if mount["fstype"] == "proc" and mount["point"] == "/proc":
        return False  # a service can have a copy of its own, which shows the same lists
    return bool(whole) and all(m["device"] != mount["device"] for m in whole)


def system_mounts(system):
    """What is seen at each mount point in `system`, as the records to send. Which mount is on top
    is told by the kernel's numbers, as one that was moved there keeps its earlier line: it is the
    one that no other at that place is mounted on. Under a folder mounted over itself it's the one
    below that counts, and if there is none, the folder isn't sent."""
    wanted = {m["parent"] for m in system.values()} - set(system)
    parents = dict(system)
    with _open_mountinfo() as table:
        for line in table:
            left, _, right = line.decode("utf-8", "surrogateescape").partition(" - ")
            fields = left.split(" ")
            if fields[0] in wanted and len(fields) > 4:
                parents[fields[0]] = _system_mount(fields, right.rstrip("\n").split(" "))
    places = {}
    for number, mount in system.items():
        places.setdefault(mount["point"], {})[number] = mount
    for point, layers in places.items():
        below = {m["parent"] for m in layers.values()}
        kinds = [m["fstype"] for m in layers.values()]
        for number in [n for n in layers if n not in below] or list(layers):
            mount = layers[number]
            for _ in layers:
                parent = parents.get(mount["parent"])
                if parent is None or not _over_itself(mount, parent):
                    break
                if parent["point"] != point:
                    mount = None
                    break
                mount = parent
            if mount is None:
                continue
            found = {key: mount[key] for key in ("own", "loop")}
            for key in ("point", "root", "fstype"):
                found[key], _ = masked(mount[key])
            # systemd or autofs connects a drive when it's used, and may leave it again.
            found["auto"] = "autofs" in kinds
            found["mounts"] = len(kinds) - kinds.count("autofs")
            if point.startswith(("/proc", "/sys")) and mount["fstype"] in ("proc", "sysfs"):
                found["other"] = _another_kernel(mount, places)
            yield found


def module_processes(run):
    """Every process from /proc (DESIGN.md §8.7): executable (deleted or
    memory-only), working directory, root, parent, user, start and CPU time,
    cgroup, network namespace, masked command line, only the loader's
    environment variables, suspicious executable mappings, and open files;
    a check for processes hidden from /proc's listing, or by a mount over
    their folder in it (`covered`); mounts over the system's own places and
    the kernel's lists (`system_mount`); and TCP, UDP, raw and packet sockets
    in every network namespace with the processes holding them. The listing
    and the probe each get a share of the time, and the summary is always
    written."""
    module = "processes"
    boot_time = None
    for line in (read_small("/proc/stat") or "").splitlines():
        if line.startswith("btime "):
            boot_time = int(line.split()[1])
    ticks = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    uptime = (read_small("/proc/uptime") or "").split()
    listed_at_ticks = int(float(uptime[0]) * ticks) if uptime else None
    names = os.listdir(path("/proc"))
    listed = sorted(int(n) for n in names if n.isdigit())
    sockets_of, threads, namespaces = {}, set(), {}
    counts = {"processes": 0, "gone": 0, "covered": 0, "threads": 0, "sockets": 0}
    summary = {
        "listing_complete": False,
        "mounts_complete": False,
        "probe": None,
        "sockets_truncated": False,
    }
    covered, system = {}, {}
    # This process's own namespace, read through /proc/net, even when its
    # name can't be read.
    namespaces[read_link("/proc/self/ns/net") or "self"] = None
    try:
        with time_share(run, module, "mounts", MOUNTS_TIME_SHARE):
            try:
                summary["mounts_complete"] = read_mounts(run, covered, system)
            except OSError:
                pass  # no table to read: said in the summary
        summary["system_mounts_complete"] = (
            summary["mounts_complete"] and len(system) <= MAX_SYSTEM_MOUNTS
        )
        try:
            for found in system_mounts(system):
                run.stream.record(module, "system_mount", found)
        except OSError:
            summary["system_mounts_complete"] = False
        counts["covered"] = len(covered)
        if len(covered) > MAX_PROCESSES:
            summary["mounts_complete"] = False  # not each of them is said below
        # Said first, and nothing in such a folder is read: what lies on top is what someone
        # chose to show, and one file can be made to fail or hold up the rest (a pipe, say).
        for pid in sorted(covered)[:MAX_PROCESSES]:
            run.stream.record(module, "process", {"pid": pid, "covered": covered[pid]})
        with time_share(run, module, "listing", LISTING_TIME_SHARE):
            for pid in listed[:MAX_PROCESSES]:
                run.check_time()
                if pid in covered:
                    continue
                process = describe_process(run, pid, boot_time, ticks, sockets_of)
                if process is None:
                    counts["gone"] += 1
                    continue
                try:
                    tasks = {int(t) for t in os.listdir(path(f"/proc/{pid}/task")) if t.isdigit()}
                except OSError:
                    tasks = set()
                threads |= tasks
                counts["threads"] += len(tasks)
                counts["processes"] += 1
                if process.get("netns"):
                    namespaces.setdefault(process["netns"], pid)
                run.stream.record(module, "process", process)
            else:
                summary["listing_complete"] = len(listed) <= MAX_PROCESSES
        with time_share(run, module, "hidden_process_probe", PROBE_TIME_SHARE):
            reached, pid_max, hidden = probe_hidden(
                run, module, set(listed) | set(covered), threads, listed_at_ticks
            )
            summary["probe"] = {
                "reached": reached,
                "upper_end": pid_max,
                "complete": reached >= pid_max,
                "hidden": len(hidden),
            }
            # Before the sockets, so a hidden process's sockets name it.
            for pid in hidden:
                details = describe_process(run, pid, boot_time, ticks, sockets_of) or {"pid": pid}
                details["hidden_from_listing"] = True
                run.stream.record(module, "hidden_process", details)
        counts["sockets"], seen, summary["sockets_truncated"] = read_sockets(
            run, module, sockets_of, namespaces
        )
        unmatched = {inode: sorted(pids) for inode, pids in sockets_of.items() if inode not in seen}
        if unmatched:
            # Sockets of other kinds (unix, netlink...) or in tables not read.
            run.stream.record(module, "unmatched_sockets", {"count": len(unmatched)})
    finally:
        loadavg = (read_small("/proc/loadavg") or "").split()
        kernel_tasks = None
        if len(loadavg) >= 4 and "/" in loadavg[3]:
            kernel_tasks = int(loadavg[3].split("/")[1])
        summary.update(
            {
                "counts": counts,
                "listed": len(listed),
                "kernel_tasks": kernel_tasks,
                "network_namespaces": len(namespaces),
            }
        )
        run.stream.record(module, "process_summary", summary)


# Collection modules, by name, in their default order.
# --- Network (DESIGN.md §8.8) ----------------------------------------------------------

# nsswitch.conf's database lines ("passwd:     files sss systemd") say where accounts, groups
# and hosts come from. The password rule took "passwd:" for a password and masked the first
# source, so a change of where accounts come from could pass unseen (#250's P.5 check). In
# nsswitch.conf only (never elsewhere, where "passwd: db" may be a password), a database line
# of source names and [STATUS=action] items is sent as it is, whatever the names (Google's
# oslogin, or one an intruder made up, must show); a comment after it, and any other line,
# is masked as usual.
_NSS_STATUS = rb"!?(?i:success|notfound|unavail|tryagain)=(?i:return|continue|merge)"
_NSS_ACTION = rb"\[[ \t]*" + _NSS_STATUS + rb"(?:[ \t]+" + _NSS_STATUS + rb")*[ \t]*\]"
_NSS_SOURCE = rb"[A-Za-z0-9_.-]+"
# Each way through is the only one (a source after a space, an action after optional space;
# no two runs of blanks side by side), so a hostile line can't make it backtrack badly.
_NSS_ITEMS = (
    rb"(?:[ \t]*(?:" + _NSS_SOURCE + rb"|" + _NSS_ACTION + rb")"
    rb"(?:[ \t]*" + _NSS_ACTION + rb"|[ \t]+" + _NSS_SOURCE + rb")*)?"
)
_NSS_DATABASES = (
    rb"(?i:passwd|shadow|group|gshadow|initgroups|hosts|networks|services|protocols|rpc|ethers"
    rb"|netmasks|netgroup|publickey|bootparams|automount|aliases|sudoers|subid)"
)
_NSS_LINE = re.compile(
    rb"([ \t]*" + _NSS_DATABASES + rb"[ \t]*:" + _NSS_ITEMS + rb"[ \t]*)(#[^\r\n]*)?(\r?\n?)"
)
# A commented-out database line ("# passwd:    db files", in glibc's own nsswitch.conf) is kept
# too (P.5b), but only with known source names: a comment is free text, where a password or a
# token can be pasted ("# passwd: Winter2026"), so anything else on it is masked as usual
# (masking 8: #269's reviews).
_NSS_KNOWN = (
    rb"(?:files|db|dns|nis|nisplus|compat|ldap|sss|systemd|winbind|wins|hesiod|altfiles|cache"
    rb"|usrfiles|extrausers|myhostname|mymachines|resolve|mdns[46]?(?:_minimal)?|oslogin"
    rb"|cache_oslogin|libvirt|libvirt_guest)"
)
_NSS_KNOWN_ITEMS = (
    rb"(?:[ \t]*(?:" + _NSS_KNOWN + rb"|" + _NSS_ACTION + rb")(?![A-Za-z0-9_.-])"
    rb"(?:[ \t]*" + _NSS_ACTION + rb"|[ \t]+" + _NSS_KNOWN + rb"(?![A-Za-z0-9_.-]))*)?"
)
_NSS_COMMENTED = re.compile(
    rb"([ \t]*#[ \t]*" + _NSS_DATABASES + rb"[ \t]*:" + _NSS_KNOWN_ITEMS + rb"[ \t]*)"
    rb"(#[^\r\n]*)?(\r?\n?)"
)
NSSWITCH = "/etc/nsswitch.conf"


def nsswitch_line(line, masker):
    """A line of nsswitch.conf (a send_file transform): a database line as it is, a comment
    after it masked; any other line masked as usual."""
    match = _NSS_COMMENTED.fullmatch(line) or _NSS_LINE.fullmatch(line)
    if match is None:
        return masker.line(line)
    head, comment, end = match.groups()
    return head + (masker.line(comment + end) if comment else end)


nsswitch_line.only_for = frozenset(
    {NSSWITCH, "/etc/authselect/nsswitch.conf", "/etc/authselect/user-nsswitch.conf"}
)


NETWORK_FILES = (
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/hosts.allow",
    "/etc/hosts.deny",
    # Firewall configuration: what loads at boot.
    "/etc/nftables.conf",
    "/etc/sysconfig/nftables.conf",
    "/etc/iptables/rules.v4",
    "/etc/iptables/rules.v6",
    "/etc/sysconfig/iptables",
    "/etc/sysconfig/ip6tables",
    "/etc/default/ufw",
    "/etc/ufw/ufw.conf",
    "/etc/ufw/before.rules",
    "/etc/ufw/after.rules",
    "/etc/ufw/user.rules",
    "/etc/ufw/before6.rules",
    "/etc/ufw/after6.rules",
    "/etc/ufw/user6.rules",
)
NETWORK_DIRS = ("/etc/firewalld", "/etc/nftables.d", "/etc/sysconfig/nftables.d")
IFF_PROMISC = 0x100
# A set with more elements or lines than this (a fail2ban or CrowdSec
# blocklist) is sent as its element count and a SHA-256 of its masked
# lines, never element by element; nor are its lines held past these.
NFT_SET_LIMIT = 50
NFT_SET_HELD_BYTES = 256 * 1024
# `nft -j`'s one line. Parsing takes 12 to 20 times this in memory, measured, and
# this runs on the server being checked: past it, only the text listing counts.
NFT_JSON_BYTES = 8 * 1024 * 1024
_NFT_ELEMENTS = re.compile(rb"^(\s*)elements = \{")
ROUTE_BYTES = 1024 * 1024
ROUTE_LINES = 2000


def nft_sets_reduced():
    """A transform for `nft list ruleset` lines: a set whose elements fit in
    the limits goes as it is; a longer one becomes one line with its element
    count and a SHA-256 of its masked lines. Every line sent or hashed is
    masked first. Stateful (one per command run); `transform.open()` says
    whether a set was still open when the output ended."""
    state = {"open": None}

    def transform(line, masker):
        held = state["open"]
        if held is None:
            match = _NFT_ELEMENTS.match(line)
            if not match:
                return masker.line(line)
            held = {
                "indent": match.group(1),
                "lines": [],
                "bytes": 0,
                "count": 0,
                "digest": hashlib.sha256(),
            }
            state["open"] = held
            body = line.split(b"{", 1)[1]
        else:
            body = line
        masked = masker.line(line)
        held["digest"].update(masked)
        held["count"] += len([e for e in body.split(b"}")[0].split(b",") if e.strip()])
        if held["lines"] is not None:
            held["lines"].append(masked)
            held["bytes"] += len(masked)
            if (
                len(held["lines"]) > NFT_SET_LIMIT
                or held["count"] > NFT_SET_LIMIT
                or held["bytes"] > NFT_SET_HELD_BYTES
            ):
                held["lines"] = None  # too long to send: count and hash only
        if b"}" not in line:
            return b""
        state["open"] = None
        if held["lines"] is not None:
            return b"".join(held["lines"])
        return held["indent"] + b"elements = { [%d elements, sha256 %s] }\n" % (
            held["count"],
            held["digest"].hexdigest().encode(),
        )

    transform.open = lambda: state["open"] is not None
    return transform


def _nft_stable(value):
    """A parsed nft value without what changes while the rules don't, for a hash."""
    if isinstance(value, list):
        return [_nft_stable(item) for item in value]
    if isinstance(value, dict):
        gone = ("handle", "packets", "bytes", "used", "used_unit", "expires", "last")
        return {key: _nft_stable(item) for key, item in value.items() if key not in gone}
    return value


def nft_json_lines(run):
    """A transform for `nft -j list ruleset`, one long line of JSON: a list of
    lines, one per object, every string value masked, a set or map with more
    elements than the limit as their count and a SHA-256, and an object too long
    for a line as its name and a SHA-256. Parsed, so a comment is a comment.
    `transform.parsed()` says whether it was read whole. Anything unexpected in
    it leaves this listing unread and the collection going: the text listing has
    the rules. (The size limit is what guards memory: no limit on it is set, so
    on Linux running out would be the kernel's to answer, not this.)"""
    state = {"parsed": False}

    def masked_value(value, masker):
        if isinstance(value, str):
            line = masker.line(value.encode("utf-8", "surrogateescape") + b"\n")
            # A value is whole: a key block one opens must not blank the next.
            masker._in_key_block, masker._key_tail = False, None
            return line.rstrip(b"\n").decode("utf-8", "backslashreplace")
        if isinstance(value, list):
            return [masked_value(item, masker) for item in value]
        if isinstance(value, dict):
            return {key: masked_value(item, masker) for key, item in value.items()}
        return value

    def one_line(item, masker):
        item = masked_value(item, masker)
        for kind in ("set", "map"):
            body = item.get(kind)
            if isinstance(body, dict) and len(body.get("elem") or ()) > NFT_SET_LIMIT:
                elements = sorted(json.dumps(e, sort_keys=True) for e in _nft_stable(body["elem"]))
                text = json.dumps(elements).encode()
                body["elem"] = {
                    "count": len(body["elem"]),
                    "sha256": hashlib.sha256(text).hexdigest(),
                }
        line = json.dumps(item, sort_keys=True).encode() + b"\n"
        if len(line) <= MAX_LINE:
            return line
        ((kind, body),) = item.items()
        named = {k: body.get(k) for k in ("family", "table", "chain", "name") if k in body}
        stable = json.dumps(_nft_stable(item), sort_keys=True).encode()
        named["oversized_sha256"] = hashlib.sha256(stable).hexdigest()
        return json.dumps({kind: named}, sort_keys=True).encode() + b"\n"

    def transform(line, masker):
        out = []
        try:
            for item in json.loads(line.decode("utf-8", "surrogateescape"))["nftables"]:
                if run.out_of_time():
                    return []
                out.append(one_line(item, masker))
        except Exception:  # noqa: BLE001 - see the docstring
            return []
        state["parsed"] = True
        return out

    transform.max_line = NFT_JSON_BYTES
    transform.parsed = lambda: state["parsed"]
    return transform


def _nft_listing(run, module):
    """The loaded nftables rules, both ways, because neither is enough. The
    text has what JSON leaves out (iptables-nft rules' arguments, on ufw and
    Docker hosts), but prints a comment raw, so one can pass for structure;
    JSON can't be fooled that way."""
    _firewall_command(run, module, "nft", ["list", "ruleset"], nft_sets_reduced())
    if find_command("nft")[0] is None:
        return
    transform = nft_json_lines(run)
    reason = "not JSON, or longer than the tool reads"
    try:
        run_command(run, module, "nft", ["-j", "list", "ruleset"], transform=transform)
    except CommandFailed as exc:
        transform = None
        reason = str(exc)
    if transform is None or not transform.parsed():
        run.stream.record(module, "nft_json_unread", {"reason": reason})


def _read_int(absolute):
    text = read_small(absolute, 64)
    try:
        return int(text.strip(), 0) if text is not None else None
    except ValueError:
        return None


def _encodable_path(text):
    """Whether `text` can name a file here (a lone surrogate from JSON can't)."""
    try:
        text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return False
    return True


def _escaped(value):
    """`value` with every text in it (dict keys too) made sendable by
    _printable; anything else as it is."""
    if isinstance(value, str):
        return _printable(value)
    if isinstance(value, dict):
        return {_escaped(k): _escaped(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_escaped(v) for v in value]
    return value


# collector-protocol.md, "Names that aren't UTF-8": a byte that isn't UTF-8 is
# written \xHH (lowercase, 80-ff), and a run of literal backslashes right before
# such a byte or before a literal "x" and two such hex digits is doubled. Reading
# back: an odd run of backslashes before xHH ends in a byte, an even one doesn't.
_RAW_BYTE = re.compile("[\udc80-\udcff]")
_OTHER_SURROGATE = re.compile("[\ud800-\udc7f\udd00-\udfff]")
# (?<!\\) starts a run only at its first backslash: without it, a long run that
# isn't followed by an escape is tried from every place in it (quadratic time).
_AMBIGUOUS = re.compile("(?<!\\\\)(\\\\+)(?=x[89a-f][0-9a-f]|[\udc80-\udcff])")
_NEEDS_PRINTING = re.compile("[\ud800-\udfff]|\\\\x[89a-f][0-9a-f]")


def _printable(name):
    """Text that can always be sent, with different texts kept different:
    bytes that aren't UTF-8 (surrogateescape's U+DC80-U+DCFF) as \\xHH, any
    other lone surrogate (from JSON a server wrote) as the bytes of its own
    UTF-8 form, and literal backslashes doubled only where they could be read
    as such an escape. Anything else, systemd's \\x2d among it, is unchanged."""
    if not _NEEDS_PRINTING.search(name):
        return name
    name = _OTHER_SURROGATE.sub(
        lambda m: "".join(chr(0xDC00 + b) for b in m.group().encode("utf-8", "surrogatepass")),
        name,
    )
    name = _AMBIGUOUS.sub(lambda m: m.group(1) * 2, name)
    return _RAW_BYTE.sub(lambda m: "\\x%02x" % (ord(m.group()) - 0xDC00), name)


def _built_in(module_name):
    """Whether the running kernel has this module built in (so listing its
    rules can't load it): modules.builtin lists it."""
    text = read_small(f"/lib/modules/{platform.release()}/modules.builtin", 4 * 1024 * 1024)
    if not text:
        return False
    return any(line.rsplit("/", 1)[-1] == module_name + ".ko" for line in text.splitlines())


def _tables_named(absolute):
    """Whether legacy iptables has tables loaded: None when its list is there but can't be
    read (unknown, which the outside port scan's check won't take as none)."""
    text = read_small(absolute, 4096)
    if text is None:
        return None if os.path.exists(path(absolute)) else False
    return bool(text.strip())


def firewall_state():
    """Which firewalls are loaded. nft_compat (iptables-nft rules: ufw,
    Docker) is reported: the 2.4b experiment listed such rules 45 times on
    Ubuntu 22.04, 24.04 and 26.04 with ufw and Docker running, and no
    module was ever loaded, so they are listed too, and the read-only proof
    keeps checking it."""
    nf_tables = os.path.isdir(path("/sys/module/nf_tables")) or _built_in("nf_tables")
    return {
        "nf_tables": nf_tables,
        "nft_compat": os.path.isdir(path("/sys/module/nft_compat")),
        "ip_tables": _tables_named("/proc/net/ip_tables_names"),
        "ip6_tables": _tables_named("/proc/net/ip6_tables_names"),
    }


def _firewall_command(run, module, name, args, transform=None):
    """One firewall listing; a failure is recorded and the others still run."""
    try:
        run_command(run, module, name, args, transform=transform)
    except CommandFailed as exc:
        run.stream.record(module, "command_failed", {"command": name, "reason": str(exc)})
    if transform is not None and transform.open():
        run.stream.record(module, "set_unterminated", {"command": name})


def module_network(run):
    """Resolver, hosts and TCP-wrapper files; firewall configuration;
    interfaces (flags, state, byte counters), routes; and the firewall's
    loaded rules, read with `nft` or `iptables-legacy-save` only when that
    firewall is already loaded (decision 2): listing an unloaded one could
    make the kernel load its module; and fail2ban's starts and bans, from
    its own log."""
    module = "network"
    seen = set()
    for name in NETWORK_FILES:
        transform = nsswitch_line if name == NSSWITCH else None
        send_config_files(run, module, (name,), seen, transform=transform)
    for directory in NETWORK_DIRS:
        collect_tree(run, module, directory, seen, max_depth=3)
    try:
        names, truncated = list_directory("/sys/class/net", 256, run)
    except OSError as exc:
        run.stream.record(module, "not_examined", {"path": "/sys/class/net", "reason": str(exc)})
        names, truncated = [], False
    if truncated:
        run.stream.record(module, "listing_truncated", {"path": "/sys/class/net"})
    for name in names:
        run.check_time()
        if "/" in name or name in (".", ".."):
            continue
        base = f"/sys/class/net/{name}"
        flags = _read_int(f"{base}/flags")
        state = read_small(f"{base}/operstate", 64)
        run.stream.record(
            module,
            "interface",
            {
                "name": name,  # Stream.emit writes names that aren't UTF-8
                "flags": flags,
                "promiscuous": bool(flags & IFF_PROMISC) if flags is not None else None,
                "state": state.strip() if state else None,
                "type": _read_int(f"{base}/type"),
                "bridge": os.path.isdir(path(f"{base}/bridge")),
                "bridge_port": os.path.isdir(path(f"{base}/brport")),
                # Enslaved to a bridge, bond or Open vSwitch: promiscuous by design.
                "master": os.path.lexists(path(f"{base}/master")),
                "rx_bytes": _read_int(f"{base}/statistics/rx_bytes"),
                "tx_bytes": _read_int(f"{base}/statistics/tx_bytes"),
            },
        )
    for table in ("/proc/net/route", "/proc/net/ipv6_route"):
        text, cut = read_whole_lines(table, ROUTE_BYTES)
        if text is None:
            continue
        lines = text.splitlines()
        run.stream.record(
            module,
            "routes",
            {
                "table": table,
                "lines": lines[:ROUTE_LINES],
                "truncated": cut or len(lines) > ROUTE_LINES,
            },
        )
    run.stream.record(module, "addresses", local_addresses())
    # The kernel's own load balancer (IPVS): a port it serves answers with no listener on the
    # server, so the outside port scan's check leaves its ports out. Only there if it's loaded.
    text, cut = read_whole_lines("/proc/net/ip_vs", IP_VS_BYTES)
    if text is None and os.path.exists(path("/proc/net/ip_vs")):
        # There but unreadable: its services aren't known, which isn't the same as none.
        run.stream.record(module, "ip_vs", {"lines": [], "truncated": True})
    elif text is not None:
        lines = text.splitlines()
        run.stream.record(
            module,
            "ip_vs",
            {"lines": lines[:IP_VS_LINES], "truncated": cut or len(lines) > IP_VS_LINES},
        )
    loaded = firewall_state()
    run.stream.record(module, "firewall_loaded", loaded)
    if loaded["nf_tables"]:
        _nft_listing(run, module)
    if loaded["ip_tables"]:
        _firewall_command(run, module, "iptables-legacy-save", [])
    if loaded["ip6_tables"]:
        _firewall_command(run, module, "ip6tables-legacy-save", [])
    fail2ban_history(run, module)
    fail2ban_database(run, module)


ADDRESS_COUNT = 1024  # of each family: more is a router, not a server
IP_VS_BYTES = 1024 * 1024
IP_VS_LINES = 20000
FIB_TRIE_BYTES = 4 * 1024 * 1024


def local_addresses():
    """The server's own addresses, so the controller can try its ports from outside and tell
    whether the address it logs in to is the server's (plans/outside-port-scan-plan-2026-12-11.md).
    IPv6 from /proc/net/if_inet6 (address, interface index, prefix, scope, flags, name), IPv4
    from /proc/net/fib_trie: each "/32 host LOCAL" leaf is one of the host's addresses. Only
    global IPv6 addresses, and IPv4 outside 127.0.0.0/8 (loopback) and 169.254.0.0/16
    (link-local): nothing outside can reach those, and an IPv6 link-local one often holds the
    network card's hardware address."""
    found = {"ipv4": [], "ipv6": [], "truncated": False}
    text, cut = read_whole_lines("/proc/net/if_inet6", 256 * 1024)
    found["truncated"] = found["truncated"] or cut
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 6 or len(parts[0]) != 32:
            continue
        try:
            address = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(parts[0]))
            prefix, scope, flags = int(parts[2], 16), int(parts[3], 16), int(parts[4], 16)
        except ValueError:
            continue
        if scope != 0:  # link-local, host (loopback) or site: not reachable from outside
            continue
        if len(found["ipv6"]) >= ADDRESS_COUNT:
            found["truncated"] = True
            break
        found["ipv6"].append(
            {"address": address, "prefix": prefix, "scope": scope, "flags": flags,
             "interface": parts[5]}
        )  # fmt: skip
    text, cut = read_whole_lines("/proc/net/fib_trie", FIB_TRIE_BYTES)
    found["truncated"] = found["truncated"] or cut
    leaf = None
    seen = set()
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("|-- "):
            leaf = stripped[4:]
        elif leaf and stripped.split()[:3] == ["/32", "host", "LOCAL"] and leaf not in seen:
            try:
                socket.inet_pton(socket.AF_INET, leaf)
            except (OSError, ValueError):  # ValueError: a NUL in the text
                continue
            if leaf.startswith(("127.", "169.254.")):  # loopback, link-local
                continue
            if len(found["ipv4"]) >= ADDRESS_COUNT:
                found["truncated"] = True
                break
            seen.add(leaf)
            found["ipv4"].append(leaf)
    return found


# fail2ban's own log (plans/f2b-table-after-reboot-plan-2026-11-30.md; John, 2026-11-30):
# when its server started and stopped, and when it banned or unbanned, so that its nftables
# table, which it makes at its first ban, missing after a reboot can be told from one deleted.
# The lines are parsed here, and only each one's time, jail, process id and kind are sent:
# never an address, nor anything else of the line (decision 5).
MAX_FAIL2BAN_ENTRIES = 20000  # the newest kept
# logrotate numbers its copies 1, 2, 3… up to its `rotate` count, far below this in practice: a
# copy numbered above it (a dateformat like `.%Y%m%d` gives `fail2ban.log.20261130`) is read, but
# not counted among the numbered copies, so no gap is looked for above it (John, 2026-11-30).
MAX_FAIL2BAN_COPY = 1000
FAIL2BAN_LOG_BYTES = 256 * 1024 * 1024  # read of each file, decompressed
FAIL2BAN_TOTAL_BYTES = 512 * 1024 * 1024  # read of them all
FAIL2BAN_LINE_BYTES = 4096
FAIL2BAN_TIME_SHARE = 0.5  # of the time the network module has left
# fail2ban.log, fail2ban.log.1, fail2ban.log.2.gz, and logrotate's dateext names (-20261130, or
# with dashes as a `dateformat` may give them, -2026-11-30), as the check reads a rotated live log
# (`_F2B_RENAMED` in checker/checks/network.py).
_FAIL2BAN_LOG = re.compile(r"^fail2ban\.log(?:\.\d+|-\d[\d-]*)?(?:\.(?:gz|xz|bz2))?$")
_FAIL2BAN_NUMBERED = re.compile(r"^fail2ban\.log\.(\d+)(?:\.(?:gz|xz|bz2))?$")
_FAIL2BAN_TIME = re.compile(rb"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:[,.]\d+)? ")
# fail2ban's own format: "%(asctime)s %(name)-24s[%(process)d]: %(levelname)-7s %(message)s".
# Any jail's ban counts, whatever its name: only a plain name is sent.
_FAIL2BAN_LINE = re.compile(
    rb"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:[,.]\d+)? fail2ban\.(?:server|actions) *"
    rb"\[(\d{1,10})\]: +[A-Z]+ +(?:\[([^\]\r\n]{0,256})\] +)?"
    rb"(Restore Ban|Ban|Unban|Starting Fail2ban|Exiting Fail2ban)(?= |\r?\n|$)"
)
# A ban whose jail the line above can't read (a "]" in its name, or a very long one) is still
# a ban: no jail is sent for it.
_FAIL2BAN_ANY_BAN = re.compile(
    rb"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:[,.]\d+)? fail2ban\.actions *"
    rb"\[(\d{1,10})\]: .*?\] (Restore Ban|Ban)(?= |\r?\n|$)"
)
_FAIL2BAN_JAIL = re.compile(rb"[\w.-]{1,64}")
_FAIL2BAN_ACTIONS = {
    b"Restore Ban": "restore_ban",
    b"Ban": "ban",
    b"Unban": "unban",
    b"Starting Fail2ban": "start",
    b"Exiting Fail2ban": "stop",
}
_FAIL2BAN_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def _fail2ban_seconds(text):
    """A fail2ban log time, written in the host's local time as this process
    reads it (fail2ban is a Python program reading the same zone), as
    (seconds since the epoch, uncertain); (None, False) if it isn't one. An
    hour that happens twice (the clocks going back) is read as the later of
    the two, and one the clocks skipped as mktime places it, both said to be
    uncertain: a time read wrong can only seem later, which the check reads
    cautiously. Both readings are tried every time, so the answer never
    depends on what was read before."""
    try:
        parsed = tuple(time.strptime(text, _FAIL2BAN_TIME_FORMAT))
    except ValueError:
        return None, False
    readings = set()
    for dst in (0, 1):
        try:
            seconds = time.mktime(parsed[:8] + (dst,))
        except (OverflowError, ValueError):
            continue
        if tuple(time.localtime(seconds))[:6] == parsed[:6]:
            readings.add(seconds)
    if readings:
        return max(readings), len(readings) > 1
    try:
        return time.mktime(parsed[:8] + (-1,)), True
    except (OverflowError, ValueError):
        return None, False


def fail2ban_history(run, module):
    """fail2ban's log and its rotated copies, oldest first, in their own
    share of the module's time: each start, stop, ban and unban within the
    look-back window (a day's slack), the newest MAX_FAIL2BAN_ENTRIES kept as
    `fail2ban_entry` records, then one `fail2ban_log` saying which files were
    read, from when what was sent is complete (`complete_from`), and whether
    anything was cut short, not read, or missing from the numbered copies
    (`cut`, `missing`). No log: `files` is empty."""
    since = run.since.timestamp() - 86400
    cutoff = time.strftime(_FAIL2BAN_TIME_FORMAT, time.localtime(since)).encode("ascii")
    try:
        names = os.listdir(path("/var/log"))
    except OSError:
        names = []
    logs = []
    numbers = set()
    for name in names:
        if not _FAIL2BAN_LOG.match(name):
            continue
        numbered = _FAIL2BAN_NUMBERED.match(name)
        if numbered:
            number = int(numbered.group(1))
            if number <= MAX_FAIL2BAN_COPY:
                numbers.add(number)
        absolute = "/var/log/" + name
        try:
            info = os.lstat(path(absolute))
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_mtime >= since:
            logs.append((info.st_mtime, absolute == "/var/log/fail2ban.log", absolute))
    # logrotate numbers its copies 1, 2, 3…: one gone from the middle took its lines with it.
    missing = sorted(set(range(1, max(numbers) + 1)) - numbers) if numbers else []
    entries = collections.deque(maxlen=MAX_FAIL2BAN_ENTRIES)  # (seconds, data): the newest stay
    state = {"found": 0, "earliest": None, "problem": False, "budget": FAIL2BAN_TOTAL_BYTES}
    read = []
    finished = False
    with time_share(run, module, "fail2ban_log", FAIL2BAN_TIME_SHARE):
        # Oldest first; the live log is the newest of any written in the same second.
        for _, _, absolute in sorted(logs):
            read.append(absolute)
            _fail2ban_log(run, module, absolute, cutoff, entries, state)
        finished = True
    for _, data in entries:
        run.stream.record(module, "fail2ban_entry", data)
    complete = None
    if state["earliest"] is not None:
        complete = max(state["earliest"], since)
        if state["found"] > len(entries):  # the oldest were dropped: complete from the first kept
            complete = max(complete, entries[0][0])
    run.stream.record(
        module,
        "fail2ban_log",
        {
            "files": read,
            "complete_from": iso_from_timestamp(complete) if complete is not None else None,
            "cut": state["problem"] or not finished or bool(missing),
            "missing": [f"/var/log/fail2ban.log.{n}" for n in missing[:20]],
            "kept": len(entries),
            "found": state["found"],
        },
    )


def _fail2ban_log(run, module, absolute, cutoff, entries, state):
    """One fail2ban log's matching lines from `cutoff` (local time, as
    written) on. A line longer than FAIL2BAN_LINE_BYTES is skipped whole: a
    piece of one is never read as a line of its own. Anything that stops the
    file being read to its end sets state["problem"]."""
    suffix = os.path.splitext(absolute)[1]
    if suffix in (".gz", ".xz", ".bz2") and suffix not in _OPENERS:
        state["problem"] = True
        run.stream.record(
            module, "not_examined", {"path": absolute, "reason": f"can't open {suffix} here"}
        )
        return
    try:
        raw, _ = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        state["problem"] = True
        run.stream.record(module, "not_examined", {"path": absolute, "reason": str(exc)})
        return
    budget = FAIL2BAN_LOG_BYTES
    whole = True  # the previous read ended a line
    try:
        with raw, _OPENERS[suffix][1](raw) if suffix in _OPENERS else raw as opened:
            while True:
                run.check_time()
                line = opened.readline(FAIL2BAN_LINE_BYTES)
                if not line:
                    return
                budget -= len(line)
                state["budget"] -= len(line)
                if budget < 0 or state["budget"] < 0:
                    state["problem"] = True
                    run.stream.record(
                        module, "listing_truncated", {"path": absolute, "bytes": FAIL2BAN_LOG_BYTES}
                    )
                    return
                starts, whole = whole, line.endswith(b"\n")
                if not starts or not whole and len(line) >= FAIL2BAN_LINE_BYTES:
                    continue  # a long line's piece, or one cut at the read's limit
                stamp = _FAIL2BAN_TIME.match(line)
                if stamp is None:
                    continue
                if state["earliest"] is None:
                    state["earliest"] = _fail2ban_seconds(stamp.group(1).decode("ascii"))[0]
                if stamp.group(1) < cutoff:
                    continue
                found = _FAIL2BAN_LINE.match(line)
                if found is not None:
                    when, pid, jail, action = found.groups()
                else:
                    found = _FAIL2BAN_ANY_BAN.match(line)
                    if found is None:
                        continue
                    (when, pid, action), jail = found.groups(), None
                when = when.decode("ascii")
                seconds, uncertain = _fail2ban_seconds(when)
                if seconds is None:
                    continue
                state["found"] += 1
                data = {
                    "time": iso_from_timestamp(seconds),
                    "local_time": when,
                    "action": _FAIL2BAN_ACTIONS[action],
                    "jail": jail.decode("ascii")
                    if jail is not None and _FAIL2BAN_JAIL.fullmatch(jail)
                    else None,
                    "pid": int(pid),
                    "source": absolute,
                }
                if uncertain:
                    data["time_uncertain"] = True
                entries.append((seconds, data))
    except _DECOMPRESS_ERRORS as exc:
        state["problem"] = True
        run.stream.record(module, "not_examined", {"path": absolute, "reason": str(exc)})


# fail2ban's own database (decision 8 of plans/f2b-table-after-reboot-plan-2026-11-30.md; John,
# 2026-11-30): fail2ban records each ban there as well as in its log, a second record of a ban
# since a reboot. Only the newest ban's time is sent: never an address,
# nor any other column.
FAIL2BAN_DB = "/var/lib/fail2ban/fail2ban.sqlite3"
_FAIL2BAN_DB_TABLES = ("bans", "bips")  # bips: fail2ban 0.11 and later, one row per address


def fail2ban_database(run, module):
    """The time of the newest ban fail2ban's database holds (its `bans` and `bips` tables),
    read as `sqlite_readonly` reads the package databases: immutable, read-only, nothing
    written. Sent as one `fail2ban_db`: whether it was found (a regular file, not through a
    link) and read (its `bans` table there, a table and not a view), the newest ban's time
    (None if it holds none), and `pending` when a `-wal` or `-journal` file beside it may hold
    changes the immutable read doesn't see. Anything that stops the read (no sqlite3 in this
    Python, the path changing under it) leaves it not read: never the module's failure."""
    try:
        import sqlite3

        problems = (sqlite3.Error, ValueError, OverflowError, OSError)
    except ImportError:
        sqlite3, problems = None, (ValueError, OverflowError, OSError)
    data = {"path": FAIL2BAN_DB, "found": False, "read": False, "pending": False}
    data["newest_ban"] = None
    try:
        info = os.lstat(path(FAIL2BAN_DB))
    except OSError:
        info = None
    if info is None or not stat.S_ISREG(info.st_mode):
        run.stream.record(module, "fail2ban_db", data)
        return
    data["found"] = True
    for suffix in ("-wal", "-journal"):
        try:
            beside = os.lstat(path(FAIL2BAN_DB + suffix))
        except OSError:
            continue
        if not stat.S_ISREG(beside.st_mode) or beside.st_size:
            data["pending"] = True
    newest = None
    try:
        if sqlite3 is None:
            raise OSError("this Python has no sqlite3")
        connection = sqlite_readonly(run, FAIL2BAN_DB)
        try:
            if _tables(connection, ("bans",)):
                for table in _FAIL2BAN_DB_TABLES:
                    if not _tables(connection, (table,)):
                        continue
                    (value,) = connection.execute(
                        f"SELECT MAX(timeofban) FROM {table}"  # noqa: S608 - a fixed name
                    ).fetchone()
                    if value is None:
                        continue
                    if not isinstance(value, (int, float)) or isinstance(value, bool):
                        raise ValueError(f"{table}.timeofban isn't a number")
                    newest = value if newest is None else max(newest, value)
                data["read"] = True
        finally:
            connection.close()
    except problems as exc:
        data["read"] = False
        newest = None
        run.stream.record(module, "not_examined", {"path": FAIL2BAN_DB, "reason": str(exc)})
    if newest is not None:
        data["newest_ban"] = iso_from_timestamp(newest)
        if data["newest_ban"] is None:
            data["read"] = False  # a time no date can show: not a time to rely on
    run.stream.record(module, "fail2ban_db", data)


# --- Logging, audit and mandatory access control (DESIGN.md §8.10) --------------------

LOGGING_FILES = (
    "/etc/systemd/journald.conf",
    "/usr/lib/systemd/journald.conf",
    "/etc/rsyslog.conf",
    "/etc/audit/auditd.conf",
    "/etc/audit/audit.rules",
    "/etc/selinux/config",
)
LOGGING_DIRS = (
    "/etc/systemd/journald.conf.d",
    "/run/systemd/journald.conf.d",
    "/usr/lib/systemd/journald.conf.d",
    "/etc/rsyslog.d",
    "/etc/audit/rules.d",
)
LOG_TREE = "/var/log"
LOG_TREE_DEPTH = 3
LOG_TREE_ENTRIES = 5000
AUDIT_LOGS = ("/var/log/audit/audit.log",) + tuple(
    f"/var/log/audit/audit.log.{n}" for n in range(1, 5)
)
# Only records about the audit system and SELinux themselves: never the
# commands, logins or file accesses audit also records.
AUDIT_TYPES = (
    b"type=CONFIG_CHANGE ",
    b"type=DAEMON_START ",
    b"type=DAEMON_END ",
    b"type=DAEMON_ABORT ",
    b"type=MAC_STATUS ",
    b"type=MAC_POLICY_LOAD ",
)
AUDIT_LINES = 2000
AUDIT_BYTES = 64 * 1024 * 1024
_AUDIT_TIME = re.compile(rb"msg=audit\((\d+)\.\d+:\d+\)")
# With auditd's name_format set, each record starts with its node's name.
_AUDIT_NODE = re.compile(rb"^node=\S+ ")
# Walked first, so a cut-short listing still holds what matters most.
LOG_TREE_FIRST = ("/var/log/audit", "/var/log/journal")


# statx(2), which os.stat doesn't offer: the C library's own call, so no
# system call numbers. Its flags, then where the kernel's struct statx (256
# bytes) holds the inode number and the creation time.
_AT_FDCWD, _AT_SYMLINK_NOFOLLOW, _STATX_INO, _STATX_BTIME = -100, 0x100, 0x100, 0x800
_STRUCT_STATX_BYTES, _INODE_OFFSET, _CREATED_OFFSET = 256, 32, 80


def creation_time_reader():
    """A function giving when a file was created, in seconds, or None where the
    C library or the filesystem doesn't say. It reads a file's metadata as lstat
    does: nothing is opened, and a final link isn't followed."""
    try:
        statx = ctypes.CDLL(None, use_errno=True).statx
    except (OSError, AttributeError):  # no ctypes, or a C library without it
        return lambda name, inode: None
    statx.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_char_p,
    ]
    statx.restype = ctypes.c_int

    wanted = _STATX_INO | _STATX_BTIME

    def created(name, inode):
        found = ctypes.create_string_buffer(_STRUCT_STATX_BYTES)
        if statx(_AT_FDCWD, os.fsencode(name), _AT_SYMLINK_NOFOLLOW, wanted, found) != 0:
            return None
        if struct.unpack_from("=I", found, 0)[0] & wanted != wanted:
            return None
        if struct.unpack_from("=Q", found, _INODE_OFFSET)[0] != inode:
            return None  # replaced since lstat: another file's time
        seconds, nanoseconds = struct.unpack_from("=qI", found, _CREATED_OFFSET)
        return seconds + nanoseconds / 1e9

    return created


def _log_manifest(run, module):
    """Every file and link under /var/log (three levels, at most 5,000
    entries), breadth first, the audit and journal folders first: name,
    type, size, inode, times. Never contents."""
    count, truncated = 0, False
    created = creation_time_reader()
    pending = collections.deque([(LOG_TREE, 0)])
    while pending:
        run.check_time()
        if count >= LOG_TREE_ENTRIES:
            truncated = True
            break
        directory, depth = pending.popleft()
        try:
            names, cut = list_directory(directory, LOG_TREE_ENTRIES - count, run)
        except OSError as exc:
            run.stream.record(module, "not_examined", {"path": directory, "reason": str(exc)})
            continue
        truncated = truncated or cut
        kept = keeps_creation_times(directory)
        deeper = []
        for name in names:
            if count >= LOG_TREE_ENTRIES:
                truncated = True
                break
            absolute = f"{directory}/{name}"
            try:
                real = path(absolute)
                info = os.lstat(real)
            except OSError:
                continue
            count += 1
            kind = (
                "d"
                if stat.S_ISDIR(info.st_mode)
                else "l"
                if stat.S_ISLNK(info.st_mode)
                else "f"
                if stat.S_ISREG(info.st_mode)
                else "o"
            )
            data = {
                "path": absolute,
                "type": kind,
                "size": info.st_size,
                "inode": info.st_ino,
                "mtime": info.st_mtime,
                "ctime": info.st_ctime,
            }
            if kind == "f":
                # None where the filesystem doesn't keep it, or may change it.
                data["created"] = created(real, info.st_ino) if kept else None
            if kind == "l":
                try:
                    data["link"] = os.readlink(real)
                except OSError:
                    data["link"] = None
            run.stream.record(module, "log_file", data)
            if kind == "d" and depth + 1 < LOG_TREE_DEPTH:
                deeper.append((absolute, depth + 1))
        deeper.sort(key=lambda d: (not d[0].startswith(LOG_TREE_FIRST), d[0]))
        pending.extend(deeper)
    run.stream.record(module, "log_manifest", {"entries": count, "truncated": truncated})


def _audit_records(run, module):
    """From the audit logs, within the look-back, only the records about
    audit and SELinux themselves (AUDIT_TYPES), masked: rules changed,
    audit started or stopped, enforcement switched. The newest are kept
    (rotated files read oldest first), so a flood of earlier records can't
    push the latest out."""
    since = run.since.timestamp()
    found = collections.deque(maxlen=AUDIT_LINES)
    matched, read = 0, 0
    files = audit_files()
    cut = bool(files) and files[0][1] > 0
    for absolute, skip in files:
        run.check_time()
        try:
            raw, _ = open_regular_file(absolute)
        except (OSError, ValueError):
            continue
        with raw:
            for line in read_audit_lines(raw, skip):
                read += len(line)
                record = _AUDIT_NODE.sub(b"", line, count=1)
                if not record.startswith(AUDIT_TYPES):
                    continue
                when = _AUDIT_TIME.search(record)
                if when is None or int(when.group(1)) < since:
                    continue
                masked, _ = mask_text(record.rstrip(b"\n")[:4096])
                found.append(masked.decode("utf-8", "replace"))
                matched += 1
    run.stream.record(
        module,
        "audit_records",
        {
            "lines": list(found),
            "truncated": cut,
            "older_left_out": max(0, matched - AUDIT_LINES),
            "bytes_read": read,
        },
    )


def _mac_state(run, module):
    """SELinux's mode and AppArmor's loaded profiles (names and modes)."""
    selinux = "absent"
    if os.path.isdir(path("/sys/fs/selinux")):
        value = read_small("/sys/fs/selinux/enforce", 16)
        selinux = {"1": "enforcing", "0": "permissive"}.get((value or "").strip(), "unknown")
    apparmor = None
    text = read_small("/sys/kernel/security/apparmor/profiles", 4 * 1024 * 1024)
    if text is not None:
        profiles = {}
        for line in text.splitlines()[:5000]:
            name, _, mode = line.rpartition(" (")
            if name:
                profiles[name] = mode.rstrip(")")
        apparmor = {"profiles": profiles}
    elif os.path.isdir(path("/sys/kernel/security/apparmor")):
        apparmor = {"profiles": {}, "unreadable": True}
    run.stream.record(module, "mac_state", {"selinux": selinux, "apparmor": apparmor})


def module_logging_state(run):
    """What anti-forensics touches (DESIGN.md §8.10): the logs' own
    manifest (sizes, inodes, times: a truncated or deleted log shows), the
    logging and audit configuration (masked text), the audit records about
    audit and SELinux themselves, and the SELinux and AppArmor state."""
    module = "logging_state"
    seen = set()
    send_config_files(run, module, LOGGING_FILES, seen)
    for directory in LOGGING_DIRS:
        collect_tree(run, module, directory, seen, max_depth=1)
    _log_manifest(run, module)
    _audit_records(run, module)
    _mac_state(run, module)


# --- Software changes (DESIGN.md §8.11) -----------------------------------------------

# pacman.conf names its repositories in order (the first that has a package wins) and the
# mirror lists it includes, which are sent too.
REPOSITORY_FILES = (
    "/etc/apt/sources.list",
    "/etc/dnf/dnf.conf",
    "/etc/yum.conf",
    "/etc/pacman.conf",
    "/etc/pacman.d/mirrorlist",
)
REPOSITORY_DIRS = ("/etc/apt/sources.list.d", "/etc/yum.repos.d", "/etc/dnf/vars", "/etc/yum/vars")
# Signing keys: hashed and listed, never sent (a key is no secret, but its
# bytes say nothing a hash doesn't).
# pacman's keyring: only its public ring and trust database. Never anything else in
# /etc/pacman.d/gnupg, which holds the machine's own private signing key.
KEY_FILES = (
    "/etc/apt/trusted.gpg",
    "/etc/pacman.d/gnupg/pubring.gpg",
    "/etc/pacman.d/gnupg/trustdb.gpg",
)
KEY_DIRS = (
    "/usr/share/pacman/keyrings",
    "/etc/apt/trusted.gpg.d",
    "/etc/apt/keyrings",
    "/usr/share/keyrings",
    "/etc/pki/rpm-gpg",
)
GLOBAL_PYTHON = (
    "/usr/local/lib/python3*/dist-packages",
    "/usr/local/lib/python3*/site-packages",
    "/usr/local/lib64/python3*/site-packages",
)
GLOBAL_NODE = ("/usr/lib/node_modules", "/usr/local/lib/node_modules")
RPMTAG_VERSION, RPMTAG_RELEASE, RPMTAG_EPOCH = 1001, 1002, 1003
RPMTAG_INSTALLTIME, RPMTAG_ARCH = 1008, 1022
MAX_PACKAGES = 20000
_DIST_INFO = re.compile(
    r"^(?P<name>.+?)-(?P<version>[^-]+?)(?:-py\d+(?:\.\d+)*)?\.(?:dist|egg)-info$"
)


def _first(value):
    return value[0] if isinstance(value, list) and value else value


def rpm_packages(run, module, database):
    """Installed packages from rpm's database (rpm_headers): name, version,
    architecture, install time. `packages_pending` says that its write-ahead
    log couldn't be read, so a very recent install may be missing."""
    count = 0
    with rpm_headers(run, database) as (headers, pending):
        if pending:
            run.stream.record(
                module, "packages_pending", {"path": database + "-wal", "bytes": pending}
            )
        for blob in headers:
            run.check_time()
            if count >= MAX_PACKAGES:
                run.stream.record(module, "listing_truncated", {"path": database})
                break
            try:
                header = RpmHeader(blob)
                epoch = _first(header.get(RPMTAG_EPOCH))
                version = f"{header.get(RPMTAG_VERSION)}-{header.get(RPMTAG_RELEASE)}"
                run.stream.record(
                    module,
                    "package",
                    {
                        "manager": "rpm",
                        "name": header.get(RPMTAG_NAME),
                        "version": f"{epoch}:{version}" if epoch else version,
                        "arch": header.get(RPMTAG_ARCH),
                        "installed": _first(header.get(RPMTAG_INSTALLTIME)),
                    },
                )
                count += 1
            except (ValueError, struct.error):
                run.stream.record(module, "malformed_header", {"path": database})


# Package history (DESIGN.md §5.5): what was installed, upgraded or removed,
# and when, so a threat pack's fix is dated by when it arrived, not by a
# package's last update. dpkg's log on Debian and Ubuntu (rotated monthly,
# a year kept), dnf's history database on the RHEL family. Package names
# and versions only; the log's lines are parsed here and nothing else of
# them is sent. The newest changes are kept when there are too many.
PACKAGE_HISTORY_DAYS = 400
MAX_PACKAGE_CHANGES = 20000
DNF_HISTORY = "/var/lib/dnf/history.sqlite"
# dpkg.log, dpkg.log.1, dpkg.log.2.gz, and logrotate's dateext names
# (dpkg.log-20260901.gz), in any compression this collector can open.
_DPKG_LOG = re.compile(r"^dpkg\.log(?:[.-]\d+)?(?:\.(?:gz|xz|bz2|zst))?$")
# pacman's log (Arch family): local time with its offset, then what happened.
_PACMAN_LOG = re.compile(r"^pacman\.log(?:[.-]\d+)?(?:\.(?:gz|xz|bz2|zst))?$")
_PACMAN_LOG_LINE = re.compile(
    rb"^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4})\] \[ALPM\]"
    rb" (installed|upgraded|downgraded|reinstalled|removed)"
    rb" ([a-zA-Z0-9@._+-]+) \(([^ ()]+)(?: -> ([^ ()]+))?\)\s*$"
)
_PACMAN_ACTIONS = {
    b"installed": "install",
    b"upgraded": "upgrade",
    b"downgraded": "downgrade",
    b"reinstalled": "reinstall",
    b"removed": "remove",
}
_DPKG_LOG_LINE = re.compile(
    rb"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge|disappear)"
    rb" ([a-z0-9][a-z0-9+.-]*)(?::([a-z0-9-]+))? (\S+) (\S+)\s*$"
)
# dnf's (libdnf's) TransactionItemAction values: the ones that leave a
# version installed (an obsoleting package arrives as another's
# replacement), and the ones that take one away.
_DNF_ACTIONS = {1: "install", 2: "downgrade", 4: "install", 6: "upgrade", 9: "reinstall",
                5: "remove", 8: "remove"}  # fmt: skip
# The versions those put in replaced, each a row of its own: downgraded, upgraded.
_DNF_REPLACED = (3, 7)
# Rows a SQLite statement may step through between deadline checks.
SQLITE_PROGRESS_STEPS = 10000


def package_history(run, module, pacman_logs=()):
    """Package changes from dpkg's log, pacman's (and any LogFile pacman.conf names, in
    `pacman_logs`) and dnf's history, within
    PACKAGE_HISTORY_DAYS or the look-back window, whichever reaches further
    (a threat's window may have opened months ago); the newest kept."""
    since = min(time.time() - PACKAGE_HISTORY_DAYS * 86400, run.since.timestamp())
    changes = collections.deque(maxlen=MAX_PACKAGE_CHANGES)  # the newest stay
    total = [0]

    def change(data):
        changes.append(data)
        total[0] += 1

    found = False
    sources = [
        ("/var/log", _DPKG_LOG, "/var/log/dpkg.log", _dpkg_log),
        ("/var/log", _PACMAN_LOG, "/var/log/pacman.log", _pacman_log),
    ]
    for live in pacman_logs:
        if live != "/var/log/pacman.log":
            # A log pacman.conf moved, and its rotated copies beside it: read under the protection
            # rules, since this path comes from a file on the server; only parsed changes are sent.
            folder, base = live.rsplit("/", 1)
            rotated = re.compile("^" + re.escape(base) + r"(?:[.-]\d+)?(?:\.(?:gz|xz|bz2|zst))?$")
            checked = functools.partial(_pacman_log, checked=True)
            sources.append((folder or "/", rotated, live, checked))
    for folder, pattern, live, reader in sources:
        logs = _history_logs(run, folder, pattern)
        found = found or bool(logs)  # the manager keeps a log, even if nothing changed lately
        # Oldest first, so the newest end up kept; the live log is the newest of
        # any written in the same second.
        for _, _, absolute, regular in sorted(
            (t, a == live, a, r) for a, (_, t, r) in logs.items()
        ):
            if not regular:
                _history_gap(run, module, absolute, "a link, or not a regular file")
            elif logs[absolute][1] >= since:
                reader(run, module, absolute, since, change)
        after = _history_logs(run, folder, pattern)
        if {a: log[0] for a, log in logs.items()} != {a: log[0] for a, log in after.items()}:
            _history_gap(run, module, live, "the logs were rotated while they were read")
    if os.path.isfile(path(DNF_HISTORY)):
        found = True
        _dnf_history(run, module, since, change)
    for data in changes:
        run.stream.record(module, "package_change", data)
    if total[0] > len(changes):
        run.stream.record(
            module,
            "listing_truncated",
            {"path": "package history", "kept": len(changes), "found": total[0]},
        )
    if not found:
        run.stream.record(module, "package_history_absent", {})


def _history_logs(run, folder, pattern):
    """A package manager's logs in a folder, by path: which file it is, when it was last written,
    and whether it's a regular file."""
    try:
        if folder == "/var/log":
            names = os.listdir(path(folder))
        else:
            names, _ = list_directory(folder, MAX_DIR_FILES, run)
    except OSError:
        names = []
    logs = {}
    for name in names:
        if pattern.match(name):
            absolute = _join(folder, name)
            try:
                info = os.lstat(path(absolute))
            except OSError:
                continue
            if not stat.S_ISDIR(info.st_mode):
                logs[absolute] = (
                    (info.st_dev, info.st_ino),
                    info.st_mtime,
                    stat.S_ISREG(info.st_mode),
                )
    return logs


def _history_gap(run, module, absolute, reason):
    """A part of the package history that wasn't read."""
    run.stream.record(
        module,
        "not_examined",
        {"path": absolute, "section": "package_history", "reason": reason},
    )


def _dpkg_log(run, module, absolute, since, change):
    """One dpkg log's install, upgrade and remove lines within `since`
    (local time, as dpkg writes it: a day's slack for the zone)."""
    try:
        raw, _ = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        run.stream.record(module, "not_examined", {"path": absolute, "reason": str(exc)})
        return
    suffix = os.path.splitext(absolute)[1]
    if suffix in _COMPRESSED and suffix not in _OPENERS:
        raw.close()
        reason = _COMPRESSED[suffix] + " can't be opened here"
        run.stream.record(module, "not_examined", {"path": absolute, "reason": reason})
        return
    earliest = datetime.datetime.fromtimestamp(since - 86400, datetime.timezone.utc)
    earliest = earliest.strftime("%Y-%m-%d").encode()
    try:
        with raw, _OPENERS[suffix][1](raw) if suffix in _OPENERS else raw as opened:
            for line in _log_lines(run, opened):
                found = _DPKG_LOG_LINE.match(line)
                if not found or found.group(1)[:10] < earliest:
                    continue
                when, action, name, arch, before, after = (
                    g.decode("ascii", "replace") if g is not None else None for g in found.groups()
                )
                if action == "disappear":  # another package took over all its files
                    action, after = "remove", "<none>"
                change(
                    {
                        "manager": "dpkg",
                        "local_time": when,
                        "action": action,
                        "name": name,
                        "arch": arch,
                        "previous": None if before == "<none>" else before,
                        "version": None if after == "<none>" else after,
                        "source": absolute,
                    }
                )
    except _DECOMPRESS_ERRORS as exc:
        run.stream.record(module, "not_examined", {"path": absolute, "reason": str(exc)})


def _log_lines(run, opened, limit=1024):
    """A log's lines, each at most `limit` bytes: a longer one is dropped whole, never read on
    as if its rest were a line of its own (a padded line could otherwise forge one)."""
    while True:
        run.check_time()
        line = opened.readline(limit)
        if not line:
            return
        if not line.endswith(b"\n") and len(line) == limit:
            while True:
                rest = opened.readline(limit)
                if not rest or rest.endswith(b"\n"):
                    break
                run.check_time()
            continue
        yield line


def _pacman_log(run, module, absolute, since, change, checked=False):
    """One pacman log's installs, upgrades, downgrades, reinstalls and removals within `since`.
    pacman writes the local time with its offset, so each is sent as UTC. Lines in the old
    format (before pacman 5.1, no offset) are skipped. `checked`: a path pacman.conf named, read
    only if the protection rules allow."""
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        run.stream.record(
            module,
            "not_examined",
            {"path": absolute, "section": "package_history", "reason": str(exc)},
        )
        return
    refusal = run.refusal(absolute, info) if checked else None
    if refusal:
        raw.close()
        run.stream.record(
            module,
            "not_examined",
            {"path": absolute, "section": "package_history", "reason": refusal},
        )
        return
    suffix = os.path.splitext(absolute)[1]
    if suffix in _COMPRESSED and suffix not in _OPENERS:
        raw.close()
        reason = _COMPRESSED[suffix] + " can't be opened here"
        run.stream.record(
            module,
            "not_examined",
            {"path": absolute, "section": "package_history", "reason": reason},
        )
        return
    try:
        with raw, _OPENERS[suffix][1](raw) if suffix in _OPENERS else raw as opened:
            for line in _log_lines(run, opened):
                found = _PACMAN_LOG_LINE.match(line)
                if not found:
                    continue
                stamp, action, name, first, second = found.groups()
                try:
                    moment = datetime.datetime.strptime(
                        stamp.decode("ascii"), "%Y-%m-%dT%H:%M:%S%z"
                    ).timestamp()
                except ValueError:
                    continue
                if moment < since:
                    continue
                kind = _PACMAN_ACTIONS[action]
                first = first.decode("utf-8", "replace")
                second = second.decode("utf-8", "replace") if second else None
                change(
                    {
                        "manager": "pacman",
                        "time": iso_from_timestamp(moment),
                        "action": kind,
                        "name": name.decode("ascii"),
                        "arch": None,
                        "previous": first if kind in ("upgrade", "downgrade", "remove") else None,
                        "version": None if kind == "remove" else (second or first),
                        "source": absolute,
                    }
                )
    except _DECOMPRESS_ERRORS as exc:
        run.stream.record(
            module,
            "not_examined",
            {"path": absolute, "section": "package_history", "reason": str(exc)},
        )


def sqlite_readonly(run, database):
    """A server's SQLite database, opened so that reading it writes
    nothing anywhere and can't outrun the module's time: immutable and
    read-only (no locks, no -wal, -shm or journal file), sorts kept in
    memory (a big ORDER BY would otherwise spill to a file in /tmp), no
    functions run from its schema, and a deadline check every
    SQLITE_PROGRESS_STEPS steps (a crafted view could loop in SQLite
    itself, never returning a row)."""
    import sqlite3
    from urllib.parse import quote

    uri = "file:" + quote(path(database)) + "?immutable=1&mode=ro"
    connection = sqlite3.connect(uri, uri=True)
    connection.text_factory = lambda b: b.decode("utf-8", "replace")
    connection.execute("PRAGMA temp_store=MEMORY")
    try:
        connection.execute("PRAGMA trusted_schema=OFF")
    except sqlite3.Error:
        pass  # older SQLite: no such setting
    connection.set_progress_handler(lambda: 1 if run.out_of_time() else 0, SQLITE_PROGRESS_STEPS)
    return connection


def _tables(connection, names):
    """Whether these are tables in the database (not views a crafted
    database could put in their place)."""
    found = {
        row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    return all(n in found for n in names)


WAL_MAX_BYTES = 128 * 1024 * 1024  # the database and its log together, held in memory
# A server's own bytes decide what these parse, so each is bounded. All far above a real dnf's.
PAYLOAD_MAX_BYTES = 1024 * 1024
TABLE_MAX_BYTES = 128 * 1024 * 1024
TABLE_MAX_ROWS = 1000000
RECORD_HEADER_MAX_BYTES = 4096
SCHEMA_MAX_CHARS = 64 * 1024
LOG_TIME_SHARE = 0.25  # of the module's remaining time, at most


def _wal_sum(data, big_endian, first, second):
    """SQLite's write-ahead log checksum, carried on from (first, second)."""
    words = struct.unpack((">" if big_endian else "<") + str(len(data) // 4) + "I", data)
    for i in range(0, len(words), 2):
        first = (first + words[i] + second) & 0xFFFFFFFF
        second = (second + words[i + 1] + first) & 0xFFFFFFFF
    return first, second


def apply_wal(run, main, wal, index=b""):
    """The database as its write-ahead log says it now is: every committed transaction applied,
    in memory (in `main` itself, if it's a bytearray), stopping at the first frame whose salt
    or checksum is wrong, as SQLite itself does. None wherever SQLite could see something else:
    a log's header that isn't sound or whose page size isn't the database's, a database SQLite
    takes for empty, a commit frame past where reading stopped, or SQLite's shared-memory index
    (`index`) counting other frames than were found. Then the log can't be said to have been
    read."""
    if len(wal) < 32:
        return None
    magic, version, page_size, _, salt1, salt2, sum1, sum2 = struct.unpack(">8I", wal[:32])
    if magic not in (0x377F0682, 0x377F0683) or version != 3007000:
        return None
    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        return None
    if len(main) < page_size or _page_size(main) != page_size:
        return None
    big_endian = bool(magic & 1)
    running = _wal_sum(wal[:24], big_endian, 0, 0)
    if running != (sum1, sum2):
        return None
    pages, pending, size, committed = {}, {}, None, 0  # pages: where in the log each one is
    offset, frame_size = 32, 24 + page_size
    while offset + frame_size <= len(wal):
        run.check_time()
        number, commit, frame_salt1, frame_salt2, frame_sum1, frame_sum2 = struct.unpack(
            ">6I", wal[offset : offset + 24]
        )
        if (frame_salt1, frame_salt2) != (salt1, salt2) or not number:
            break
        checked = _wal_sum(wal[offset : offset + 8], big_endian, *running)
        checked = _wal_sum(wal[offset + 24 : offset + frame_size], big_endian, *checked)
        if checked != (frame_sum1, frame_sum2):
            break
        running = checked
        pending[number] = offset + 24
        offset += frame_size
        if commit:  # a transaction's last frame: only now does it count
            pages.update(pending)
            pending, size, committed = {}, commit, (offset - 32) // frame_size
    # Frames still to come with this log's salts, one of them a commit: something was missed.
    for later in range(offset, len(wal) - frame_size + 1, frame_size):
        run.check_time()
        commit, frame_salt1, frame_salt2 = struct.unpack(">3I", wal[later + 4 : later + 16])
        if commit and (frame_salt1, frame_salt2) == (salt1, salt2):
            return None
    image = main if isinstance(main, bytearray) else bytearray(main)
    changed, missing = False, []  # missing: frames whose page the database itself hasn't got
    if size is not None:
        if size * page_size > WAL_MAX_BYTES:
            raise ValueError("database size")
        changed = len(image) != size * page_size
        del image[size * page_size :]
        image.extend(bytes(size * page_size - len(image)))
        for number, at in pages.items():
            if number <= size:
                place = slice((number - 1) * page_size, number * page_size)
                page = wal[at : at + page_size]
                if image[place] != page:
                    changed = True
                    missing.append((at - 32) // frame_size + 1)
                image[place] = page
    if len(index) >= 48 and any(index[:48]):
        # While a program has the database open, SQLite goes by this and not by the log.
        counted = struct.unpack("=I", index[16:20])[0]
        if index[32:40] != wal[16:24]:
            # A log started over: everything in it is in the database already.
            if counted or changed:
                return None
        elif counted != committed:
            return None
        elif len(index) >= 100:
            # Frames up to this one SQLite takes from the database: it must have them.
            moved = struct.unpack("=I", index[96:100])[0]
            if any(frame <= moved for frame in missing):
                return None
    return image if _page_size(image) == page_size else None


def _page_size(data):
    size = struct.unpack(">H", data[16:18])[0]
    return 65536 if size == 1 else size


def _file_state(absolute):
    found = os.lstat(path(absolute))
    return found.st_ino, found.st_size, found.st_mtime_ns


def _read_limited(absolute, limit, whole=True):
    """A file's bytes, through the same safe open as everything else: up to `limit` of them, or
    if it must be `whole`, None when it's over."""
    raw, _ = open_regular_file(absolute)
    with raw:
        data = raw.read(limit + 1 if whole else limit)
    return None if whole and len(data) > limit else data


def _read_in_place(absolute, limit):
    """A whole file as a bytearray, never held twice; None when it's over `limit`."""
    raw, info = open_regular_file(absolute)
    size = info.st_size
    with raw:
        if size > limit:
            return None
        data, filled = bytearray(size), 0
        with memoryview(data) as view:
            while filled < size:
                got = raw.readinto(view[filled : filled + 1024 * 1024])
                if not got:
                    raise ValueError("the file became shorter")
                filled += got
    return data


def _varint(data, at):
    value = 0
    for i in range(9):
        byte = data[at + i]
        if i == 8:
            return (value << 8) | byte, at + 9
        value = (value << 7) | (byte & 0x7F)
        if byte < 0x80:
            return value, at + i + 1
    raise ValueError("varint")


class _SqliteImage:
    """Just enough of SQLite's file format to read whole tables from bytes in memory, for a
    database with its write-ahead log applied: SQLite itself can't open memory-only files by
    name, and Python before 3.11 can't load bytes. The bytes are the server's, so every page
    number and length is checked, and anything odd raises ValueError or IndexError: the caller
    then says the log wasn't read."""

    def __init__(self, run, data, largest=PAYLOAD_MAX_BYTES):
        self.largest = largest  # the longest row it reads
        if len(data) < 100 or data[:16] != b"SQLite format 3\0":
            raise ValueError("not a database")
        self.page_size = _page_size(data)
        if self.page_size < 512 or self.page_size & (self.page_size - 1):
            raise ValueError("page size")
        if struct.unpack(">I", data[56:60])[0] != 1:
            raise ValueError("not UTF-8")
        # What SQLite itself refuses to open: a format or payload fractions it doesn't know.
        if max(data[18:20]) > 2 or data[21:24] != b"\x40\x20\x20":
            raise ValueError("file format")
        if struct.unpack(">I", data[44:48])[0] not in (1, 2, 3, 4):
            raise ValueError("schema format")
        # Its own page count, where that was written with the last change (SQLite's own test).
        counted = struct.unpack(">I", data[28:32])[0]
        if data[24:28] == data[92:96] and counted > len(data) // self.page_size:
            raise ValueError("fewer pages than it says it has")
        self.usable = self.page_size - data[20]
        if self.usable < 480:
            raise ValueError("usable size")
        self.data, self.run = data, run
        self.budget = TABLE_MAX_BYTES

    def _page(self, number):
        start = (number - 1) * self.page_size
        if number < 1 or start + self.page_size > len(self.data):
            raise ValueError("page number")
        return bytes(self.data[start : start + self.page_size])

    def _payload(self, page, at, size):
        """A cell's record, following its overflow pages if it has them."""
        # Many cells can share one chain, so the total is bounded as well as each.
        self.budget -= size
        if size > self.largest or self.budget < 0:
            raise ValueError("payload too large")
        usable = self.usable
        limit = usable - 35
        if size <= limit:
            return page[at : at + size]
        least = (usable - 12) * 32 // 255 - 23
        local = least + (size - least) % (usable - 4)
        if local > limit:
            local = least
        out = bytearray(page[at : at + local])
        following = struct.unpack(">I", page[at + local : at + local + 4])[0]
        seen = set()
        while len(out) < size:
            self.run.check_time()
            if following in seen:
                raise ValueError("overflow loop")
            seen.add(following)
            spill = self._page(following)
            out += spill[4:usable]
            following = struct.unpack(">I", spill[:4])[0]
        return bytes(out[:size])

    def rows(self, root):
        """(rowid, values) of a table, in rowid order."""
        stack, seen = [root], set()
        while stack:
            self.run.check_time()
            number = stack.pop()
            if number in seen:
                raise ValueError("page loop")
            seen.add(number)
            page = self._page(number)
            head = 100 if number == 1 else 0
            kind = page[head]
            count = struct.unpack(">H", page[head + 3 : head + 5])[0]
            cells = head + (12 if kind == 5 else 8)
            pointers = [
                struct.unpack(">H", page[cells + 2 * n : cells + 2 * n + 2])[0]
                for n in range(count)
            ]
            if kind == 5:
                rightmost = struct.unpack(">I", page[head + 8 : head + 12])[0]
                children = [struct.unpack(">I", page[p : p + 4])[0] for p in pointers]
                # Each page is in one place only, so there can't be more to visit than pages.
                if (len(seen) + len(stack) + len(children)) * self.page_size > len(self.data):
                    raise ValueError("more pages than the database has")
                stack.extend(reversed([*children, rightmost]))
            elif kind == 13:
                for pointer in pointers:
                    self.run.check_time()
                    size, at = _varint(page, pointer)
                    rowid, at = _varint(page, at)
                    if rowid >= 1 << 63:  # a varint is the two's complement of a negative rowid
                        rowid -= 1 << 64
                    yield rowid, _record(self._payload(page, at, size))
            else:
                raise ValueError("not a table page")

    def table(self, name, columns_of=None):
        """A table's rows as dicts by column name, the integer primary key filled in.
        `columns_of` reads its columns from its CREATE TABLE (_columns, unless given)."""
        self.budget = TABLE_MAX_BYTES
        found = [
            values
            for _, values in self.rows(1)
            if len(values) >= 5 and values[0] == "table" and str(values[1]).lower() == name.lower()
        ]
        if len(found) != 1 or found[0][1] != name:
            raise ValueError("no such table")
        columns, key = (columns_of or _columns)(found[0][4])
        self.budget = TABLE_MAX_BYTES
        for count, (rowid, values) in enumerate(self.rows(found[0][3])):
            if count >= TABLE_MAX_ROWS:
                raise ValueError("too many rows")
            row = dict(zip(columns, values))
            if key is not None:
                row[key] = rowid
            yield row


def _record(payload):
    size, at = _varint(payload, 0)
    if size > RECORD_HEADER_MAX_BYTES:
        raise ValueError("record header")
    types = []
    while at < size:
        kind, at = _varint(payload, at)
        types.append(kind)
    at, values = size, []
    widths = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 7: 8, 8: 0, 9: 0}
    for kind in types:
        width = widths[kind] if kind < 10 else (kind - 12) // 2 if kind >= 12 else None
        if width is None or at + width > len(payload):
            raise ValueError("record")
        raw = payload[at : at + width]
        at += width
        if kind == 0:
            values.append(None)
        elif kind == 7:
            values.append(struct.unpack(">d", raw)[0])
        elif kind in (8, 9):
            values.append(kind - 8)
        elif kind < 7:
            values.append(int.from_bytes(raw, "big", signed=True))
        else:
            values.append(raw.decode("utf-8", "replace") if kind % 2 else raw)
    return values


def _columns(sql):
    """Column names from a CREATE TABLE, and which is the integer primary key."""
    if not isinstance(sql, str) or "(" not in sql or len(sql) > SCHEMA_MAX_CHARS:
        raise ValueError("no schema")
    # dnf's own schema has comments between its columns.
    sql = re.sub(r"/\*.*?(?:\*/|\Z)|--[^\n]*", " ", sql, flags=re.DOTALL)
    if "'" in sql.replace("''", ""):  # dnf's has only empty ones: a comma in one would mislead
        raise ValueError("text in the schema")
    body = sql[sql.index("(") + 1 : sql.rindex(")")]
    parts, depth, current = [], 0, ""
    for char in body:
        depth += (char == "(") - (char == ")")
        if char == "," and not depth:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    columns, key = [], None
    for part in parts:
        words = part.split()
        if words and words[0].upper() == "PRIMARY":
            raise ValueError("a table-level key: its rowid can't be told")  # not dnf's schema
        if not words or words[0].upper() in ("FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT"):
            continue
        name = words[0].strip('"`[]')
        columns.append(name)
        if "INTEGER PRIMARY KEY" in " ".join(words[1:]).upper():
            key = name
    return columns, key


def _with_log(run, absolute):
    """A database's bytes with its write-ahead log applied, in memory. None if that can't be
    had whole and unchanging; OSError or ValueError where a file can't be read."""
    log = absolute + "-wal"
    before = (_file_state(absolute), _file_state(log))
    wal = _read_limited(log, WAL_MAX_BYTES)
    main = _read_in_place(absolute, WAL_MAX_BYTES)
    if wal is None or main is None or len(wal) + len(main) > WAL_MAX_BYTES:
        return None
    if (_file_state(absolute), _file_state(log)) != before:
        return None  # written to as we read: the two may not belong together
    try:
        index = _read_limited(absolute + "-shm", 4096, whole=False)
    except FileNotFoundError:
        index = b""  # no program has the database open
    return apply_wal(run, main, wal, index or b"")


def _log_bytes(absolute):
    """The size of a database's write-ahead log, 0 if there's none. Anything there that isn't
    a plain file can't be read, whatever size it claims: then 1."""
    try:
        found = os.lstat(path(absolute + "-wal"))
    except OSError:
        return 0
    return found.st_size if stat.S_ISREG(found.st_mode) else 1


@contextlib.contextmanager
def log_time(run):
    """At most LOG_TIME_SHARE of the module's remaining time: a log's bytes are the server's,
    and running out of time on them mustn't cost the other checks."""
    deadline, now = run.deadline, time.monotonic()
    run.deadline = min(deadline, now + LOG_TIME_SHARE * max(0.0, deadline - now))
    try:
        yield
    finally:
        run.deadline = deadline


_LOG_PROBLEMS = (
    OSError,
    ValueError,
    IndexError,
    KeyError,
    TypeError,
    struct.error,
    RecursionError,
    MemoryError,
)
RPM_HEADER_MAX_BYTES = 32 * 1024 * 1024  # a kernel's modules package has about 3 MB


_RPM_SCHEMA = re.compile(
    r"CREATE TABLE ['\"]?Packages['\"]? ?\( ?hnum INTEGER PRIMARY KEY(?: AUTOINCREMENT)?"
    r" ?, ?blob BLOB(?: NOT NULL)? ?\)",
    re.IGNORECASE,
)


def _rpm_columns(sql):
    """The columns of rpm's own Packages table, and no other's: this reader's idea of a
    schema mustn't differ from SQLite's."""
    if not isinstance(sql, str) or not _RPM_SCHEMA.fullmatch(sql):
        raise ValueError("not rpm's table")
    return ["hnum", "blob"], "hnum"


def _rpm_headers_with_log(run, database):
    """Every package's header from rpm's database with its write-ahead log applied, or None
    if the log can't be read: then the file alone is, as if it weren't there. All of it is
    read once before any is given out, so what's given can't stop halfway."""

    def headers():
        for row in tables.table("Packages", _rpm_columns):
            if not isinstance(row.get("blob"), bytes):
                raise ValueError("a header")
            yield row["blob"]

    try:
        with log_time(run):
            image = _with_log(run, database)
            if image is None:
                return None
            tables = _SqliteImage(run, image, largest=RPM_HEADER_MAX_BYTES)
            for _ in headers():
                pass
    except (*_LOG_PROBLEMS, ModuleTimeout):
        return None
    return headers()


@contextlib.contextmanager
def rpm_headers(run, database):
    """(every package's header, bytes of a write-ahead log that couldn't be read or 0) from
    rpm's database. rpm can leave its newest installs in the log only, as AlmaLinux 10's cloud
    image has them, so the log is applied in memory, checked by SQLite's own checksums (John,
    2026-12-27).
    Without one, or where it can't be read, SQLite reads the file, opened immutable: no locks,
    and no -shm or -wal file made (running rpm itself as root does both)."""
    pending = _log_bytes(database)
    headers = _rpm_headers_with_log(run, database) if pending else None
    if headers is not None:
        yield headers, 0
        return
    connection = sqlite_readonly(run, database)
    try:
        yield (row[0] for row in connection.execute("SELECT blob FROM Packages")), pending
    finally:
        connection.close()


def _history_from_log(run, since):
    """Each completed change in dnf's database with its write-ahead log applied, as the query
    below finds them, oldest first. None if it can't be had whole and unchanging, and then
    what's recorded says the latest transactions may be missing."""
    try:
        image = _with_log(run, DNF_HISTORY)
        if image is None:
            return None
        database = _SqliteImage(run, image)
        began = {r.get("id"): r.get("dt_begin") for r in database.table("trans")}
        fields = ("name", "epoch", "version", "release", "arch")
        packages = {r.get("item_id"): {f: r.get(f) for f in fields} for r in database.table("rpm")}
        changes = []
        for item in database.table("trans_item"):
            when = began.get(item.get("trans_id"))
            package = packages.get(item.get("item_id"))
            if (
                isinstance(when, (int, float))
                and when >= since
                and item.get("action") in (1, 2, 3, 4, 5, 6, 7, 8, 9)
                and package is not None
            ):
                changes.append(
                    (
                        when,
                        item.get("id"),
                        item["action"] if item.get("state") == 1 else -item["action"],
                        package.get("name"),
                        package.get("epoch"),
                        package.get("version"),
                        package.get("release"),
                        package.get("arch"),
                        item.get("trans_id"),
                    )
                )
    except _LOG_PROBLEMS:
        return None
    changes.sort(key=lambda c: (c[0], c[1] if isinstance(c[1], int) else 0))
    return [(c[0], *c[2:]) for c in changes]


def _dnf_changes(run, rows, change):
    """Each row of dnf's history as one package change, an update's with the version it replaced:
    the one row of that transaction for the same name and architecture, or for the same name if
    the architecture changed. None where there are several versions, or none. A replaced one with
    no update is a removal: libdnf (PackageKit, microdnf) records one so if another of that name is
    installed."""

    def evr(row):
        _, _, name, epoch, version, release, arch, _ = row
        if not name or not isinstance(name, str):
            return None
        if not all(isinstance(v, (str, int, type(None))) for v in (epoch, version, release, arch)):
            return None
        return f"{epoch}:{version}-{release}" if epoch else f"{version}-{release}"

    updated = {(row[7], row[2], row[6]) for row in rows if row[1] in (2, 6)}
    had = {(row[7], row[2], row[6]) for row in rows if row[1] in _DNF_REPLACED}
    moved = {own[:2] for own in updated - had}  # to another architecture, if anything was replaced
    replaced = {}
    for row in rows:
        run.check_time()
        if row[1] in _DNF_REPLACED and evr(row):
            own = (row[7], row[2], row[6])
            # Under no architecture if there's no update for its own: that changed.
            replaced.setdefault(own if own in updated else (*own[:2], None), set()).add(evr(row))
    for row in rows:
        run.check_time()
        began, action, name, _, _, _, arch, transaction = row
        kind, version = _DNF_ACTIONS.get(action), evr(row)
        if action in _DNF_REPLACED and (transaction, name, arch) not in updated:
            kind = None if (transaction, name) in moved else "remove"
        if kind is None or version is None or not isinstance(began, (int, float)):
            continue
        found = ()
        if kind in ("upgrade", "downgrade"):
            found = replaced.get((transaction, name, arch)) or replaced.get(
                (transaction, name, None), ()
            )
        before = next(iter(found)) if len(found) == 1 else None
        change(
            {
                "manager": "rpm",
                "time": iso_from_timestamp(began),
                "action": kind,
                "name": name,
                "arch": arch,
                "previous": version if kind == "remove" else before,
                "version": None if kind == "remove" else version,
                "source": DNF_HISTORY,
            }
        )


def _dnf_rows_on_disk(run, module, since):
    """Each change SQLite can read from the database file alone, or None: with the action
    made negative for one that dnf didn't finish: it was interrupted, or is at it now."""
    import sqlite3

    connection = sqlite_readonly(run, DNF_HISTORY)
    try:
        if not _tables(connection, ("trans", "trans_item", "rpm")):
            run.stream.record(
                module, "not_examined", {"path": DNF_HISTORY, "reason": "not dnf's tables"}
            )
            return None
        found = []
        for row in connection.execute(
            "SELECT t.dt_begin, CASE WHEN ti.state = 1 THEN ti.action ELSE -ti.action END, r.name,"
            " r.epoch, r.version, r.release, r.arch, t.id"
            " FROM trans_item ti JOIN trans t ON t.id = ti.trans_id"
            " JOIN rpm r ON r.item_id = ti.item_id"
            " WHERE t.dt_begin >= ?"
            " AND ti.action IN (1, 2, 3, 4, 5, 6, 7, 8, 9)"
            " ORDER BY t.dt_begin, ti.id",
            (int(since),),
        ):
            run.check_time()
            found.append(row)
        return found
    except sqlite3.OperationalError as exc:
        if run.out_of_time():
            raise ModuleTimeout() from None
        run.stream.record(module, "not_examined", {"path": DNF_HISTORY, "reason": str(exc)})
    except sqlite3.Error as exc:
        run.stream.record(module, "not_examined", {"path": DNF_HISTORY, "reason": str(exc)})
    finally:
        connection.close()
    return None


def _dnf_history(run, module, since, change):
    """dnf's history database: each completed package change since `since`. Transactions may
    still be only in its write-ahead log. Those are read too, and what that finds must include
    everything SQLite finds in the file: otherwise it's said that the newest may be missing."""
    pending = _log_bytes(DNF_HISTORY)
    on_disk = _dnf_rows_on_disk(run, module, since)
    if on_disk is None:
        return
    if pending:
        try:
            with log_time(run):
                with_log = _history_from_log(run, int(since))
        except ModuleTimeout:
            with_log = None
        done = {row for row in on_disk if row[1] > 0}  # the log can have finished it
        if with_log is not None and done <= set(with_log):
            on_disk = with_log
        else:
            run.stream.record(
                module, "package_history_pending", {"path": DNF_HISTORY + "-wal", "bytes": pending}
            )
    # Done again later, just the same, it hadn't been done. Otherwise rpm may have done it, though
    # dnf didn't: a change whose line isn't there.
    again = {}
    for row in on_disk:
        if row[1] > 0 and isinstance(row[7], int):
            again[row[1:7]] = max(again.get(row[1:7], row[7]), row[7])
    if any(
        row[1] < 0
        and not (isinstance(row[7], int) and again.get((-row[1], *row[2:7]), -1) > row[7])
        for row in on_disk
    ):
        run.stream.record(
            module,
            "not_examined",
            {"path": DNF_HISTORY, "reason": "has an update that dnf didn't finish"},
        )
    _dnf_changes(run, on_disk, change)


def dpkg_packages(run, module):
    """Installed packages from dpkg's status file: name, version,
    architecture, and as install time the modification time of the
    package's file list (dpkg rewrites it when it installs or upgrades)."""
    text, truncated = read_whole_lines(DPKG_STATUS, 64 * 1024 * 1024)
    if text is None:
        raise OSError(f"{DPKG_STATUS} could not be read")
    if truncated:
        run.stream.record(module, "listing_truncated", {"path": DPKG_STATUS})
    count = 0
    for stanza in text.split("\n\n"):
        run.check_time()
        fields = {}
        for line in stanza.splitlines():
            key, sep, value = line.partition(":")
            if sep and not line.startswith((" ", "\t")):
                fields[key] = value.strip()
        if not fields.get("Package") or "installed" not in fields.get("Status", "").split():
            continue
        if fields.get("Status", "").split()[-1] != "installed":
            continue
        if count >= MAX_PACKAGES:
            run.stream.record(module, "listing_truncated", {"path": DPKG_STATUS})
            break
        name, arch = fields["Package"], fields.get("Architecture")
        installed = None
        for candidate in (f"{name}:{arch}.list", f"{name}.list"):
            try:
                installed = os.lstat(path(f"{DPKG_INFO}/{candidate}")).st_mtime
                break
            except OSError:
                continue
        run.stream.record(
            module,
            "package",
            {
                "manager": "dpkg",
                "name": name,
                "version": fields.get("Version"),
                "arch": arch,
                "installed": installed,
            },
        )
        count += 1


def _key_files(run, module, gnupg_homes=()):
    """Signing-key files: facts and SHA-256, never their bytes. `gnupg_homes`: other folders
    pacman.conf names as its keyring (GPGDir), whose public ring and trust database are hashed
    too."""
    names = list(KEY_FILES)
    for home in gnupg_homes:
        names += [f"{home}/pubring.gpg", f"{home}/trustdb.gpg"]
    for directory in KEY_DIRS:
        try:
            listed, cut = list_directory(directory, 1000, run)
        except OSError:
            continue
        if cut:
            run.stream.record(module, "listing_truncated", {"path": directory})
        names += [f"{directory}/{n}" for n in listed]
    for absolute in names:
        run.check_time()
        facts = path_facts(absolute)
        if facts is None or facts.get("type") not in ("-", "l"):
            continue
        target = absolute
        if facts.get("type") == "l":
            # A link's own facts don't change when its target does: hash
            # what it points to.
            target, risk = resolve_links(absolute)
            if risk:
                facts["problem"] = risk
        if target and not facts.get("problem"):
            digest, problem = digest_of(run, target, "sha256")
            facts["sha256"] = digest
            if problem:
                facts["problem"] = problem
        run.stream.record(module, "signing_key", facts)


def _global_packages(run, module):
    """Names and versions of Python and Node packages installed system-wide
    by hand (pip as root, npm -g), from their folders' names."""
    skipped = []
    for pattern in GLOBAL_PYTHON:
        for directory in glob_absolute(pattern, skipped, run):
            try:
                listed, _ = list_directory(directory, 5000, run)
            except OSError:
                continue
            for name in listed:
                match = _DIST_INFO.match(name)
                if match:
                    run.stream.record(
                        module,
                        "global_package",
                        {
                            "kind": "python",
                            "name": match.group("name"),
                            "version": match.group("version"),
                            "where": directory,
                        },
                    )
    for directory in GLOBAL_NODE:
        try:
            listed, _ = list_directory(directory, 5000, run)
        except OSError:
            continue
        for name in listed:
            names = [name]
            if name.startswith("@"):
                try:
                    scoped, _ = list_directory(f"{directory}/{name}", 1000, run)
                except OSError:
                    scoped = []
                names = [f"{name}/{s}" for s in scoped]
            for package in names:
                if package.startswith("."):
                    continue
                run.stream.record(
                    module,
                    "global_package",
                    {"kind": "node", "name": package, "version": None, "where": directory},
                )
    for gap in skipped:
        run.stream.record(module, "not_examined", dict(gap, section="global_packages"))


def module_software(run):
    """What software is installed and where it comes from (DESIGN.md
    §8.11): the installed packages (rpm's, dpkg's and pacman's, each one
    present), the repositories (masked text), the signing keys (hashes),
    and packages installed system-wide with pip or npm. Each part fails
    alone: a gap for its own section, the rest still collected."""
    module = "software"

    def part(section, work, *args):
        try:
            work(*args)
        except ModuleTimeout:
            raise
        except Exception as exc:  # noqa: BLE001 - recorded, the other parts still run
            run.stream.record(
                module,
                "not_examined",
                {"path": section, "section": section, "reason": f"{type(exc).__name__}: {exc}"},
            )

    def packages():
        found = False
        for database in RPM_DATABASES:
            resolved, risk = resolve_links(database)
            if risk or not resolved or not os.path.isfile(path(resolved)):
                continue
            found = True
            rpm_packages(run, module, resolved)
            break
        if os.path.isfile(path(DPKG_STATUS)):
            found = True
            dpkg_packages(run, module)
        if os.path.isdir(path(PACMAN_LOCAL)):
            found = True
            pacman_package_records(run, module)
        if not found:
            raise OSError("no rpm, dpkg or pacman database")

    # pacman.conf can include more files, and move pacman's log and keyring elsewhere.
    pacman = {"files": [], "GPGDir": [], "LogFile": []}

    def read_pacman_conf():
        if os.path.lexists(path(PACMAN_CONF)):
            pacman.update(pacman_conf(run, module))
            order = pacman["repositories"][:PACMAN_REPOSITORIES]
            levels = pacman["sig_levels"]
            run.stream.record(
                module,
                "pacman_repositories",
                {
                    "order": [r[:256] for r in order],
                    "more": max(len(pacman["repositories"]) - PACMAN_REPOSITORIES, 0),
                    "long_names": sum(len(r) > 256 for r in order),
                    # Resolved, so nothing of them is cut: a few words for each section sent.
                    "sig_levels": {k[:256]: levels[k] for k in ["options", *order] if k in levels},
                },
            )

    def repositories():
        seen = set()
        send_config_files(run, module, REPOSITORY_FILES, seen)
        send_config_files(run, module, pacman["files"], seen)
        for directory in REPOSITORY_DIRS:
            collect_tree(run, module, directory, seen, max_depth=1)
        _key_files(run, module, pacman["GPGDir"])

    part("software_files", read_pacman_conf)
    part("packages", packages)
    part("package_history", package_history, run, module, pacman["LogFile"])
    part("software_files", repositories)
    part("global_packages", _global_packages, run, module)


# --- Outgoing mail (DESIGN.md §8.9) ---------------------------------------------------

MAIL_CONFIG_FILES = (
    "/etc/postfix/main.cf",
    "/etc/postfix/master.cf",
    "/etc/exim4/update-exim4.conf.conf",
    "/etc/exim4/exim4.conf.template",
    "/etc/exim4/exim4.conf",
    "/etc/exim/exim.conf",
)
# Debian's split Exim configuration. Postfix's lookup tables (sasl_passwd
# and the rest) and Exim's passwd.client are never read: they hold
# passwords and addresses.
MAIL_CONFIG_DIRS = ("/etc/exim4/conf.d",)
# syslog's mail logs (Debian's mail.log, RHEL's maillog), Postfix's own
# (maillog_file), and Exim's main logs, with their rotated copies.
MAIL_LOG_DIRS = (
    ("/var/log", re.compile(r"^(?:mail\.log|maillog|postfix\.log)(?:[-.][\w.-]+)?$")),
    ("/var/log/exim4", re.compile(r"^mainlog(?:[-.][\w.-]+)?$")),
    ("/var/log/exim", re.compile(r"^main\.log(?:[-.][\w.-]+)?$")),
)
JOURNAL_MAIL_MATCHES = ("SYSLOG_FACILITY=2",)  # mail
MAIL_KEY_HEX = re.compile(r"^[0-9a-f]{64}$")
MAIL_FINGERPRINT_HEX = 12
# Words of a log line, any one of which may be an address: a quoted local
# part with its domain, or a run of characters that can't end one. Matched
# left to right, each character once (no backtracking over a long line).
_MAIL_TOKEN = re.compile(rb'"(?:[^"\\\r\n]|\\.){0,256}"@[^\s<>,;:"\'()]*|[^\s<>,;:"]+')
# Log fields an address may follow directly (sasl_username=alice@x.org):
# their name stays. Anything else before an = is part of the local part
# (VERP: list-bounces+alice=example.com@lists.org).
_MAIL_FIELDS = frozenset(
    b"from to orig_to sasl_username sasl_sender user sender recipient rcpt orig_rcpt"
    b" envelope_from mail_from rcpt_to id msgid message-id resent-message-id a f u r".split()
)
# Account names and recipients without a domain: Postfix's from=<www-data>,
# Dovecot's user=<alice>, SASL logins, Exim's authenticated id (A=plain:alice),
# and local's bounce reason (unknown user: "alice").
_MAIL_BARE = (
    re.compile(rb"\b((?:from|to|orig_to|user)=<)([^<>@\s]{1,512})(>)"),
    re.compile(rb"\b(sasl_username=)([^\s,;@]{1,512})(?=[\s,;]|$)"),
    re.compile(rb"(?:^|(?<=\s))(A=[\w-]{1,64}:)([^\s@]{1,512})(?=\s|$)"),
    re.compile(rb'(unknown user: ")([^"\r\n]{1,512})(")'),
)
# What a remote server answered can name the recipient in any form
# ("550 5.1.1 alice... User unknown"): only its status codes are kept.
_MAIL_REPLY = (
    re.compile(rb"( said: \d{3}(?:[ -]\d\.\d{1,3}\.\d{1,3})?)[^)\r\n]*"),
    re.compile(
        rb"(SMTP error from remote mail server after [^\r\n]{0,600}?: \d{3}"
        rb"(?:[ -]\d\.\d{1,3}\.\d{1,3})?)[^\r\n]*"
    ),
)
# Exim's arrival and delivery lines, in its main log or through syslog: the
# message id, the flag, and the first address (which for a local delivery
# may have no domain).
_EXIM_FLAG = re.compile(
    rb"(?:^|(?<=\s))[0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4} "
    rb"(<=|=>|->|\*>|\*\*|==) (\S*)"
)
# Exim's subject (log_selector +subject), on arrival lines only: on
# delivery lines T= names the transport.
_EXIM_SUBJECT = re.compile(rb'(?<= )T=(?:"(?:[^"\\\r\n]|\\.)*"?|\S+)')
# Postfix's header_checks and body_checks log the header or body line they
# matched, then where the message came from and its envelope; only that
# envelope is kept, taken after the last "from <client>;" so that text in
# the header can't pass for it.
_POSTFIX_CONTENT = re.compile(
    rb": (?:warning|info|reject|hold|discard|redirect|filter|replace|prepend|bcc|defer"
    rb"|dunno|ignore|strip): (?:header|body|mime-header|nested-header) "
)
_POSTFIX_ENVELOPE = re.compile(
    rb" from (?:local|[^\s;\[]{1,255}\[[^\]\s]{0,64}\]); "
    rb"(from=<[^<>\r\n]{0,512}> to=<[^<>\r\n]{0,512}>(?: proto=\S{1,32} helo=<[^<>\r\n]{0,512}>)?)"
)
# Programs whose mail log lines are sent; the mail logs' other writers
# (Dovecot, spam filters) log user names and subjects in their own ways.
MAIL_PROGRAMS = re.compile(r"^(?:postfix[\w.-]*/[\w-]+|exim\d?)$")
_MAIL_SYSLOG_PROGRAM = re.compile(
    rb"^(?:\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) \S+ ([^:\[\s]+)"
)


def mail_key(run):
    """The organization's mail key from the settings, or None."""
    value = run.settings.get("mail_key")
    return bytes.fromhex(value) if isinstance(value, str) and MAIL_KEY_HEX.match(value) else None


def mail_key_id(value):
    """What the manifest shows instead of the mail key: an identifier that
    tells keys apart, from which the key can't be found."""
    if not isinstance(value, str) or not MAIL_KEY_HEX.match(value):
        return "withheld (not a valid key)"
    digest = hashlib.sha256(b"compromise-checker mail key id\0" + bytes.fromhex(value))
    return "id:" + digest.hexdigest()[:12]


def mail_fingerprint(key, local):
    """A local part's keyed fingerprint (policy §7): the same address always
    gives the same one, and without the key none can be turned back. With
    no key, only a marker."""
    if key is None:
        return MASK % b"mail_address"
    digest = hmac.new(key, local.lower(), hashlib.sha256).hexdigest()
    return b"h:" + digest[:MAIL_FINGERPRINT_HEX].encode()


def mask_mail(data, key, counts):
    """Mail log or configuration text (bytes) with no address left in it:
    each local part replaced by its fingerprint, the domain kept
    (lowercased); account names without a domain fingerprinted too; the
    header or body text Postfix's checks matched, Exim's subject, and what
    remote servers answered, masked. Run before secret masking, so that no
    secret rule can take an address's @ and leave its local part."""

    def count(kind):
        counts[kind] = counts.get(kind, 0) + 1

    ending = data[len(data.rstrip(b"\r\n")) :]
    found = _POSTFIX_CONTENT.search(data)
    if found:
        envelopes = list(_POSTFIX_ENVELOPE.finditer(data, found.end()))
        envelope = envelopes[-1] if envelopes else None
        data = data[: found.end()] + MASK % b"mail_content"
        data += (b"; " + envelope.group(1) if envelope else b"") + ending
        count("mail_content")
    exim = _EXIM_FLAG.search(data)
    if exim and exim.group(1) == b"<=":
        data, subjects = _EXIM_SUBJECT.subn(b"T=" + MASK % b"mail_subject", data)
        if subjects:
            count("mail_subject")
    for reply in _MAIL_REPLY:
        data, replies = reply.subn(lambda m: m.group(1) + b" " + MASK % b"remote_reply", data)
        if replies:
            count("remote_reply")

    def address(match):
        token = match.group(0)
        if b"@" not in token:
            return token
        if token.startswith(b'"'):
            close = token.rindex(b'"@')
            prefix, local, domain = b"", token[: close + 1], token[close + 2 :]
        else:
            local, _, domain = token.rpartition(b"@")
            prefix = b""
            name, equals, rest = local.partition(b"=")
            if equals and name.lower() in _MAIL_FIELDS:
                prefix, local = name + b"=", rest
            lead = len(local) - len(local.lstrip(b"([{'`"))
            prefix, local = prefix + local[:lead], local[lead:]
        if not local:
            return token
        if domain.startswith(b"["):
            trimmed = domain[: domain.find(b"]") + 1] if b"]" in domain else domain
        else:
            trimmed = domain.rstrip(b".)]}'`")
        count("mail_address")
        return (
            prefix + mail_fingerprint(key, local) + b"@" + trimmed.lower() + domain[len(trimmed) :]
        )

    data = _MAIL_TOKEN.sub(address, data)
    for bare in _MAIL_BARE:
        data, n = bare.subn(
            lambda m: (
                m.group(1)
                + mail_fingerprint(key, m.group(2))
                + (m.group(3) if m.lastindex >= 3 else b"")
            ),
            data,
        )
        if n:
            counts["mail_address"] = counts.get("mail_address", 0) + n
    exim = _EXIM_FLAG.search(data)
    first = exim.group(2) if exim else b""
    if first and b"@" not in first and first != b"<>" and not first.startswith((b"/", b"|", b":")):
        count("mail_address")
        data = data[: exim.start(2)] + mail_fingerprint(key, first) + data[exim.end(2) :]
    return data


def mail_line_masker(key, exim_log=False):
    """pump_lines' transform for a mail log file: only Postfix's and Exim's
    lines (all of an Exim main log), addresses first, then secrets."""

    def transform(line, masker):
        if not exim_log:
            program = _MAIL_SYSLOG_PROGRAM.match(line)
            if program is None or not MAIL_PROGRAMS.match(program.group(1).decode("latin-1")):
                masker.counts["mail_other_line"] = masker.counts.get("mail_other_line", 0) + 1
                return b""
        return masker.line(mask_mail(line, key, masker.counts))

    return transform


def mail_text_masker(key):
    """pump_lines' transform for mail configuration: addresses, then secrets."""

    def transform(line, masker):
        return masker.line(mask_mail(line, key, masker.counts))

    return transform


def mail_journal_masker(key):
    """pump_lines' transform for the journal's mail messages: only Postfix's
    and Exim's entries, every field's addresses fingerprinted, then masked
    like any journal line."""

    def value(item, counts):
        if isinstance(item, str):
            masked = mask_mail(item.encode("utf-8", "surrogatepass"), key, counts)
            return masked.decode("utf-8", "replace")
        if isinstance(item, list):
            if item and all(isinstance(b, int) and 0 <= b <= 255 for b in item):
                return list(mask_mail(bytes(item), key, counts))
            return [value(x, counts) for x in item]
        return item

    def transform(line, masker):
        try:
            entry = json.loads(line)
        except ValueError:
            entry = None
        if not isinstance(entry, dict):
            masker.counts["unparsed_line"] = masker.counts.get("unparsed_line", 0) + 1
            return b"[MASKED:unparsed_line %d bytes]\n" % len(line)
        program = entry.get("SYSLOG_IDENTIFIER")
        if not isinstance(program, str) or not MAIL_PROGRAMS.match(program):
            masker.counts["mail_other_line"] = masker.counts.get("mail_other_line", 0) + 1
            return b""
        entry = {name: value(item, masker.counts) for name, item in entry.items()}
        text = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        return mask_journal_line(text.encode("utf-8", "surrogatepass"), masker)

    return transform


def _mail_logs(run, module, key):
    """The mail log files last written within the window, and the journal's
    mail messages, each address fingerprinted before it is sent."""
    since = run.since.timestamp()
    found = sent = skipped = 0
    for directory, pattern in MAIL_LOG_DIRS:
        transform = mail_line_masker(key, exim_log=directory != "/var/log")
        try:
            names = os.listdir(path(directory))
        except FileNotFoundError:
            continue
        except OSError as exc:
            run.stream.record(module, "unreadable_file", {"path": directory, "reason": str(exc)})
            continue
        candidates = []
        for name in names:
            if not pattern.match(name):
                continue
            absolute = _join(directory, name)
            try:
                info = os.lstat(path(absolute))
            except OSError:
                continue
            candidates.append((info.st_mtime, absolute, stat.S_ISREG(info.st_mode)))
        found += len(candidates)
        for mtime, absolute, regular in sorted(candidates):
            run.check_time()
            if regular and mtime < since:
                skipped += 1
                continue
            if send_file(run, module, absolute, transform=transform):
                sent += 1
    run.stream.record(
        module,
        "mail_log_summary",
        {"files_found": found, "files_sent": sent, "files_before_window": skipped},
    )
    run_command(
        run,
        module,
        "journalctl",
        journal_args(run) + list(JOURNAL_MAIL_MATCHES),
        transform=mail_journal_masker(key),
    )


POSTFIX_QUEUES = ("maildrop", "incoming", "active", "deferred", "hold", "corrupt")
POSTFIX_SPOOL = "/var/spool/postfix"
EXIM_SPOOLS = ("/var/spool/exim4", "/var/spool/exim")
MAX_QUEUE_FILES = 200000


def _count_files(run, top, depth, suffix=b""):
    """Regular files under `top`, `depth` levels down at most (with
    `suffix`, only names ending so), never opened: (count, cut short)."""
    count = 0
    pending = [(top, 0)]
    while pending:
        run.check_time()
        directory, level = pending.pop()
        with os.scandir(os.fsencode(path(directory))) as listing:
            for entry in listing:
                if entry.is_dir(follow_symlinks=False):
                    if level < depth:
                        pending.append((_join(directory, os.fsdecode(entry.name)), level + 1))
                elif entry.is_file(follow_symlinks=False) and entry.name.endswith(suffix):
                    count += 1
                    if count >= MAX_QUEUE_FILES:
                        return count, True
    return count, False


def _mail_queue(run, module, server, directory, queues, depth, suffix=b""):
    counts, cut, errors = {}, [], {}
    for queue in queues:
        try:
            counts[queue], truncated = _count_files(run, _join(directory, queue), depth, suffix)
        except FileNotFoundError:
            continue
        except OSError as exc:
            errors[queue] = str(exc)
            continue
        if truncated:
            cut.append(queue)
    run.stream.record(
        module,
        "mail_queue",
        {"server": server, "directory": directory, "queues": counts, "cut": cut, "errors": errors},
    )


def _postfix_spool():
    """Postfix's queue directory: main.cf's queue_directory, if it names
    one plainly, or the default."""
    text = read_small("/etc/postfix/main.cf", CONFIG_FILE_BYTES) or ""
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep and name.strip() == "queue_directory" and not line[:1].isspace():
            value = value.strip()
            if value.startswith("/") and "$" not in value and ".." not in value.split("/"):
                return value.rstrip("/") or "/"
    return POSTFIX_SPOOL


def module_mail(run):
    """Outgoing mail (DESIGN.md §8.9): Postfix's and Exim's configuration
    (masked text; never their password or lookup tables), the queue sizes,
    counted from the spool directories (never by running mailq), and the
    mail logs within the window, every address's local part replaced on
    the server by a fingerprint keyed with the organization's mail key
    (policy §7). Without that key, no mail log is sent."""
    module = "mail"
    seen = set()
    key = mail_key(run)
    # Configuration can name addresses too (always_bcc, notice recipients):
    # fingerprinted like the logs', or without a key replaced by a marker.
    text = mail_text_masker(key)
    send_config_files(run, module, MAIL_CONFIG_FILES, seen, text)
    for directory in MAIL_CONFIG_DIRS:
        collect_tree(run, module, directory, seen, max_depth=2, transform=text)
    postfix = path_facts("/etc/postfix/main.cf") is not None
    exim = any(path_facts(p) is not None for p in ("/etc/exim4", "/etc/exim/exim.conf"))
    run.stream.record(module, "mail_servers", {"postfix": postfix, "exim": exim})
    if postfix:
        # Deferred mail sits two levels down (hash_queue_depth).
        _mail_queue(run, module, "postfix", _postfix_spool(), POSTFIX_QUEUES, 3)
    for spool in EXIM_SPOOLS if exim else ():
        if path_facts(spool) is not None:
            # One -H file per message, a level down with split_spool_directory.
            _mail_queue(run, module, "exim", spool, ("input",), 1, b"-H")
    if key is None:
        run.stream.record(
            module,
            "mail_logs_withheld",
            {
                "reason": run.settings.get("mail_key_withheld")
                or "no mail key in the settings; mail logs are sent only fingerprinted"
            },
        )
        return
    _mail_logs(run, module, key)


# --- Web applications (DESIGN.md §8.12) -------------------------------------------------

WEB_CONFIG_FILES = (
    "/etc/nginx/nginx.conf",
    "/etc/apache2/apache2.conf",
    "/etc/apache2/envvars",
    "/etc/httpd/conf/httpd.conf",
    "/etc/php-fpm.conf",
    "/etc/php/php-fpm.conf",  # Arch's
)
# Debian and Ubuntu enable sites and configuration by linking them into
# these folders: the links are followed, as the server follows them.
WEB_CONFIG_DIRS = (
    "/etc/nginx/conf.d",
    "/etc/nginx/sites-enabled",
    "/etc/apache2/sites-enabled",
    "/etc/apache2/conf-enabled",
    "/etc/httpd/conf.d",
    "/etc/php-fpm.d",
    "/etc/php/php-fpm.d",  # Arch's
)
WEB_CONFIG_GLOBS = (
    "/etc/php/*/fpm/php-fpm.conf",
    "/etc/php/*/fpm/pool.d",
    "/etc/opt/remi/php*/php-fpm.conf",
    "/etc/opt/remi/php*/php-fpm.d",
)
# PHP's own settings, for the threat packs' mitigations (decision D4): each
# installed PHP's php.ini and conf.d, by file, never by running php. Only
# directive and section lines are sent (PHP_INI_LINE): php.ini is mostly
# comments. The web-facing ones: FPM, Apache's module, CGI (not the CLI).
# Arch's one PHP keeps its settings in /etc/php itself, for FPM and the CLI alike.
PHP_INI_FILES = ("/etc/php.ini", "/etc/php/php.ini")
PHP_INI_DIRS = ("/etc/php.d", "/etc/php/conf.d")
PHP_INI_GLOBS = (
    "/etc/php/*/fpm/php.ini",
    "/etc/php/*/apache2/php.ini",
    "/etc/php/*/cgi/php.ini",
    "/etc/php/*/fpm/conf.d",
    "/etc/php/*/apache2/conf.d",
    "/etc/php/*/cgi/conf.d",
    "/etc/opt/remi/php*/php.ini",
    "/etc/opt/remi/php*/php.d",
)
_PHP_INI_LINE = re.compile(rb"^\s*(?:\[[^\]]*\]|[A-Za-z0-9_.\[\]-]+\s*=)")
_PHP_INI_DIRECTIVE = re.compile(rb"^(\s*([A-Za-z0-9_.\[\]-]+)\s*=)")
# Directives whose value is a secret, or may hold one (a password in a
# session store's address): the whole value is masked, whatever it looks
# like (mysqli.default_pw, newrelic.license, session.save_path …).
_PHP_SECRET_NAME = re.compile(
    rb"(?i)(?:_pw\b|pass|license|secret|token|auth|key|dsn|save_path|credential)"
)


def php_ini_line(line, masker):
    """A php.ini line as sent: a directive or a section, masked (a secret
    directive's whole value); comments and blank lines are left out."""
    if not _PHP_INI_LINE.match(line):
        return b""
    directive = _PHP_INI_DIRECTIVE.match(line)
    if directive and _PHP_SECRET_NAME.search(directive.group(2)):
        masker.counts["php_secret"] = masker.counts.get("php_secret", 0) + 1
        return directive.group(1) + b" [MASKED:php_secret]\n"
    return masker.line(line)


# Where web servers log when their configuration doesn't say otherwise.
WEB_LOG_DIRS = ("/var/log/nginx", "/var/log/apache2", "/var/log/httpd", "/var/log/php-fpm")
_PHP_FPM_LOG = re.compile(r"^php[\d.]*-fpm\.log(?:[-.][\w.-]+)?$")
# Log directives: nginx's access_log and error_log, Apache's CustomLog,
# TransferLog and ErrorLog, PHP-FPM's error_log, slowlog and access.log.
# One run of blanks or two around an "=": as `\s*=?\s*` the two runs could share a long
# run of blanks every way, a square of its length (GHSA-385g-frwq-wq4j).
_WEB_LOG_DIRECTIVE = re.compile(
    r"^\s*(access_log|error_log|CustomLog|TransferLog|ErrorLog|slowlog|access\.log)"
    r"\s*(?:=\s*)?\"?([^\"\s;]+)",
    re.IGNORECASE,
)
_WEB_ACCESS_DIRECTIVES = ("access_log", "customlog", "transferlog", "access.log")
WEB_USERS = ("www-data", "apache", "nginx", "http", "wwwrun", "lighttpd")
# Values in a query string or referrer that match an attack are replaced
# by a marker naming the attack, not just masked (policy §7).
WEB_EXPLOITS = (
    ("traversal", re.compile(rb"\.\.[/\\]|[/\\]\.\.(?:[/\\]|$)")),
    ("php_wrapper", re.compile(rb"\b(?:php|phar|expect|zip|data)://")),
    ("php_code", re.compile(rb"<\?(?:php|=)")),
    ("jndi", re.compile(rb"\$\{\s*(?:jndi|lower|upper|env|sys)\s*:")),
    # Its blanks one run each: as \s*:?\s*;?\s* they could trade characters, and a long
    # run of blanks (a "+" decodes to one) took time growing with its cube.
    ("shellshock", re.compile(rb"\(\s*\)\s*\{\s*(?::\s*)?(?:;\s*)?\}\s*;")),
    ("shell", re.compile(rb"[;|`&]\s*(?:sh|bash|curl|wget|nc|python3?|perl|id|whoami)\b|\$\(")),
    ("nul", re.compile(rb"\x00")),
    ("sql", re.compile(rb"\bunion\b[\s+/*]+(?:all[\s+/*]+)?select\b|\bsleep\s*\(\s*\d")),
)
# A query string: to the end of its field (a space or quote), escaped
# characters (Apache's \") and fragments included.
_WEB_QUERY = re.compile(rb'\?((?:[^\s"\\]|\\.)*)')
_WEB_PERCENT = re.compile(rb"%([0-9A-Fa-f]{2})")
_WEB_QUOTED = rb'"((?:[^"\\\n]|\\.)*)"'
# A combined-format line, with an optional virtual host first (Apache's
# vhost_combined): [vhost:port] client ident user [time] "request" status
# size "referrer" "user agent", then anything a custom format adds.
_WEB_COMBINED = re.compile(
    rb"^((?:\S+ )?\S+ \S+ \S+ \[[^\]\n]*\] "
    + _WEB_QUOTED
    + rb" \d{3} (?:\d+|-) )"
    + _WEB_QUOTED
    + rb" "
    + _WEB_QUOTED
)
# A referrer named in an error log, quoted or not.
_WEB_REFERRER_FIELD = re.compile(rb'((?:referrer|referer): "?)([^"\s]+)')
# Any quoted URL (custom and JSON formats name referrers their own way).
_WEB_QUOTED_URL = re.compile(rb'"([A-Za-z][A-Za-z0-9+.-]{0,30}://(?:[^"\\\n]|\\.)*)"')
_WEB_URL_HEAD = re.compile(rb"^([A-Za-z][A-Za-z0-9+.-]{0,30}://[^/?#\s\"\\]*)")
_WEB_LONG_QUOTED = re.compile(rb'"((?:[^"\\\n]|\\.){257,})"')
# name=value outside the request: cookies, form fields, custom fields.
_WEB_PAIR = re.compile(rb"([\w.\[\]-]{1,128})=([^\s;&\"',]+)")
WEB_AGENT_CHARS = 256


def _unquote(value):
    """A value percent-decoded twice (attackers encode twice), and "+" read
    as a space, lowercased: what the attack patterns are matched on."""
    for _ in range(2):
        value = _WEB_PERCENT.sub(lambda m: bytes([int(m.group(1), 16)]), value.replace(b"+", b" "))
    return value.lower()


def web_attack(value):
    """The name of the attack a value matches, or None."""
    decoded = _unquote(value)
    for name, pattern in WEB_EXPLOITS:
        if pattern.search(decoded):
            return name
    return None


def _count(counts, kind):
    counts[kind] = counts.get(kind, 0) + 1


def _web_marker(value, counts, plain=b"value"):
    if not value or value.startswith(b"[MASKED:"):
        return value
    attack = web_attack(value)
    if attack:
        _count(counts, "web_exploit")
        return MASK % (b"exploit:" + attack.encode())
    _count(counts, "web_" + plain.decode())
    return MASK % plain


def _mask_query(match, counts):
    pairs = []
    for pair in re.split(rb"([&;])", match.group(1)):
        if pair in (b"&", b";"):
            pairs.append(pair)
            continue
        name, equals, value = pair.partition(b"=")
        if equals:
            pairs.append(name + b"=" + _web_marker(value, counts))
        else:  # a bare value (?secret): no name to keep
            pairs.append(_web_marker(name, counts))
    return b"?" + b"".join(pairs)


def _mask_referrer(value, counts):
    """A referrer or other URL: where it came from (scheme and host) kept,
    the rest a marker; a value that isn't a URL, wholly a marker."""
    if value in (b"", b"-"):
        return value
    head = _WEB_URL_HEAD.match(value)
    rest = value[head.end() :] if head else value
    if not rest or rest == b"/":
        return value
    return (head.group(1) + b"/" if head else b"") + _web_marker(rest, counts, b"referrer")


def _cut(value, counts):
    """A field cut to 256 characters (not bytes: no character is split)."""
    text = value.decode("utf-8", "surrogateescape")
    if len(text) <= WEB_AGENT_CHARS:
        return value
    _count(counts, "web_field_cut")
    return text[:WEB_AGENT_CHARS].encode("utf-8", "surrogateescape") + b"[cut]"


def _mask_fields(data, counts):
    """What a custom format adds (cookies, form fields, timings, JSON):
    every quoted URL cut to its scheme and host, every name=value's value
    masked, every quoted field over 256 characters cut."""
    data = _WEB_QUOTED_URL.sub(lambda m: b'"' + _mask_referrer(m.group(1), counts) + b'"', data)
    data = _WEB_PAIR.sub(lambda m: m.group(1) + b"=" + _web_marker(m.group(2), counts), data)
    return _WEB_LONG_QUOTED.sub(lambda m: b'"' + _cut(m.group(1), counts) + b'"', data)


def mask_web(data, counts, kind="access"):
    """A web server log line with every query-string value and referrer
    masked (names kept; an attack's value replaced by a marker naming it)
    and user agents cut to 256 characters (policy §7). An access-log line
    in no known format is masked field by field (`_mask_fields`). Each
    pattern reads the line left to right once."""
    queries = lambda text: _WEB_QUERY.sub(lambda m: _mask_query(m, counts), text)  # noqa: E731
    if kind == "access":
        combined = _WEB_COMBINED.match(data)
        if combined:
            head, referrer, agent = combined.group(1), combined.group(3), combined.group(4)
            return (
                queries(head)
                + b'"'
                + _mask_referrer(referrer, counts)
                + b'" "'
                + _cut(agent, counts)
                + b'"'
                + _mask_fields(queries(data[combined.end() :]), counts)
            )
        return _mask_fields(queries(data), counts)
    data = _WEB_REFERRER_FIELD.sub(lambda m: m.group(1) + _mask_referrer(m.group(2), counts), data)
    data = _WEB_QUOTED_URL.sub(lambda m: b'"' + _mask_referrer(m.group(1), counts) + b'"', data)
    return queries(data)


def web_line_masker(kind):
    """pump_lines' transform for one kind of web server log: queries,
    referrers and fields, then secrets."""

    def transform(line, masker):
        return masker.line(mask_web(line, masker.counts, kind))

    return transform


def _web_log_paths(texts):
    """Log files the configuration names, as {path: "access" | "error"}:
    absolute paths, or Apache's ${APACHE_LOG_DIR} and RHEL's relative
    logs/; never pipes or syslog."""
    found = {}
    for _config_path, text in texts:
        for line in text.splitlines():
            match = _WEB_LOG_DIRECTIVE.match(line)
            if not match:
                continue
            directive, target = match.group(1).lower(), match.group(2)
            target = target.replace("${APACHE_LOG_DIR}", "/var/log/apache2")
            if target.startswith("logs/"):
                target = "/var/log/httpd/" + target[5:]
            if not target.startswith("/") or ".." in target.split("/"):
                continue
            kind = "access" if directive in _WEB_ACCESS_DIRECTIVES else "error"
            # Named as both: access (sent only with the opt-in).
            found[target] = "access" if found.get(target) == "access" else kind
    return found


def _web_kind(name):
    """A log's kind by its name: error only when it says so and not
    "access"; anything else counts as access (sent only with the opt-in)."""
    lowered = name.lower()
    if "access" not in lowered and (
        "error" in lowered or "slow" in lowered or _PHP_FPM_LOG.match(name)
    ):
        return "error"
    return "access"


def _named_kind(absolute, named):
    """The kind the configuration gives a file: its own path's, else the
    longest configured path it is a rotated copy of (path.1, path-2026…)."""
    if absolute in named:
        return named[absolute]
    bases = [p for p in named if absolute.startswith(p + ".") or absolute.startswith(p + "-")]
    return named[max(bases, key=len)] if bases else None


def _web_logs(run, module, texts):
    """The web servers' log files last written within the window, newest
    first: error logs always, access logs only with the organization's
    opt-in. The summary is written however this ends."""
    named = _web_log_paths(texts)
    candidates = {}  # path: kind
    directories = set(WEB_LOG_DIRS) | {p.rsplit("/", 1)[0] for p in named}
    for directory in sorted(directories):
        try:
            names = os.listdir(path(directory))
        except OSError:
            continue
        for name in names:
            absolute = _join(directory, name)
            kind = _named_kind(absolute, named)
            if kind is None and directory in WEB_LOG_DIRS:
                kind = _web_kind(name)
            if kind:
                candidates[absolute] = kind
    try:
        for name in os.listdir(path("/var/log")):
            if _PHP_FPM_LOG.match(name):
                candidates.setdefault("/var/log/" + name, "error")
    except OSError:
        pass
    since = run.since.timestamp()
    counts = {"access": [0, 0], "error": [0, 0]}  # found, sent
    entries = []
    for absolute, kind in candidates.items():
        try:
            info = os.lstat(path(absolute))
        except OSError:
            continue
        counts[kind][0] += 1
        entries.append((info.st_mtime, absolute, kind, stat.S_ISREG(info.st_mode)))
    access = bool(run.settings.get("web_access_logs"))
    try:
        for mtime, absolute, kind, regular in sorted(entries, reverse=True):
            run.check_time()
            if kind == "access" and not access:
                continue
            if regular and mtime < since:
                continue
            if send_file(run, module, absolute, transform=web_line_masker(kind)):
                counts[kind][1] += 1
    finally:
        run.stream.record(
            module,
            "web_logs_summary",
            {
                "access_logs_opted_in": access,
                "access_found": counts["access"][0],
                "access_sent": counts["access"][1],
                "error_found": counts["error"][0],
                "error_sent": counts["error"][1],
            },
        )


# Program starts from the audit log (policy §7): execve and execveat, by
# architecture.
EXEC_SYSCALLS = {
    "c000003e": ("59", "322"),  # x86_64
    "c00000b7": ("221", "281"),  # aarch64
    "40000003": ("11", "358"),  # i386
    "40000028": ("11", "387"),  # 32-bit ARM
    "c0000015": ("11", "362"),  # ppc64le
    "80000016": ("11", "354"),  # s390x
}
EXEC_TYPES = (b"type=SYSCALL ", b"type=EXECVE ", b"type=CWD ")
MAX_EXEC_RECORDS = 20000
MAX_EXEC_ARGV = 4096
_AUDIT_SERIAL = re.compile(rb"msg=audit\((\d+)\.(\d+):(\d+)\)")
# A field starts where a word does: tried from inside a long word, the name read
# the rest of it each time (GHSA-385g-frwq-wq4j). A start inside a word finds no
# field the word's start doesn't.
_AUDIT_FIELD = re.compile(rb'(?<!\w)(\w+(?:\[\d+\])?)=("[^"]*"|\S+)')


def audit_files():
    """The audit logs to read, oldest first, as (path, bytes to skip at its
    start): the newest AUDIT_BYTES of them, so a cap never leaves out the
    current log."""
    chosen, left = [], AUDIT_BYTES
    for absolute in AUDIT_LOGS:  # newest first
        if left <= 0:
            break
        try:
            size = os.stat(path(absolute)).st_size
        except OSError:
            continue
        chosen.append((absolute, max(0, size - left)))
        left -= size
    return list(reversed(chosen))


def read_audit_lines(raw, skip):
    """An audit log's lines from `skip` bytes in (the first, partial line
    after a skip left out)."""
    if skip:
        raw.seek(skip)
        raw.readline(65536)
    while True:
        line = raw.readline(65536)  # an over-long line comes in pieces
        if not line:
            return
        yield line


def _audit_value(raw):
    """An audit field's value: quoted text, or hex-encoded bytes."""
    if raw.startswith(b'"') and raw.endswith(b'"'):
        return raw[1:-1]
    if raw and len(raw) % 2 == 0 and all(c in b"0123456789ABCDEFabcdef" for c in raw):
        try:
            return binascii.unhexlify(raw)
        except binascii.Error:
            return raw
    return raw


def _exec_uids(run):
    """The UIDs whose program starts are collected, or None for all."""
    choice = run.settings.get("exec_records") or "web"
    if choice == "all":
        return None
    accounts, _ = read_accounts()
    accounts = accounts or []
    names = set(WEB_USERS) | set(run.settings.get("web_users") or ())
    if choice == "privileged":
        privileged, _ = privileged_accounts(run, accounts)
        names |= privileged
    return {a["uid"] for a in accounts if a["name"] in names and a["uid"] is not None}


def _exec_record(parts, uids):
    """One program start from its audit records, if it is one and its
    account is chosen: user, program, parent, and masked arguments."""
    syscall = parts.get(b"SYSCALL")
    if syscall is None:
        return None
    fields = dict(_AUDIT_FIELD.findall(syscall))
    if fields.get(b"syscall", b"").decode() not in EXEC_SYSCALLS.get(
        fields.get(b"arch", b"").decode(), ()
    ):
        return None

    def number(name):
        value = fields.get(name, b"")
        return int(value) if value.isdigit() else None

    uid, euid = number(b"uid"), number(b"euid")
    if uids is not None and uid not in uids and euid not in uids:
        return None
    # A long argument list comes in several EXECVE records: their fields
    # together.
    execve = {}
    for line in parts.get(b"EXECVE", ()):
        execve.update(_AUDIT_FIELD.findall(line))
    argc = int(execve.get(b"argc", b"0")) if execve.get(b"argc", b"0").isdigit() else 0
    argv = []
    for n in range(min(argc, 512)):
        key = b"a%d" % n
        if key in execve:
            argv.append(_audit_value(execve[key]))
        else:  # a long argument, logged in pieces a<n>[0], a<n>[1]…
            pieces, i = [], 0
            while b"%s[%d]" % (key, i) in execve:
                pieces.append(_audit_value(execve[b"%s[%d]" % (key, i)]))
                i += 1
            argv.append(b"".join(pieces))
    joined = b" ".join(argv)
    # Masked whole, then cut: a cut could leave part of a secret unmasked.
    command, _ = masked(joined)
    cwd = dict(_AUDIT_FIELD.findall(parts.get(b"CWD", b""))).get(b"cwd")

    def text(value):
        return masked(_audit_value(value))[0] if value else None

    return {
        "time": iso_from_timestamp(parts["time"]),
        "serial": parts["serial"],
        "pid": number(b"pid"),
        "ppid": number(b"ppid"),
        "uid": uid,
        "euid": euid,
        "auid": number(b"auid"),
        "session": number(b"ses"),
        "success": fields.get(b"success", b"").decode("ascii", "replace") or None,
        "comm": text(fields.get(b"comm")),
        "exe": text(fields.get(b"exe")),
        "cwd": text(cwd),
        "argc": argc,
        "argv": command[:MAX_EXEC_ARGV],
        "argv_cut": len(command) > MAX_EXEC_ARGV,
    }


def _exec_records(run, module):
    """Program starts within the look-back from the audit logs, for the
    chosen accounts (policy §7), newest kept, arguments masked like any
    command line. Without them, a record says why."""
    files = audit_files()
    if not files:
        run.stream.record(
            module,
            "exec_records_unavailable",
            {"reason": "no audit log: program starts aren't recorded on this server"},
        )
        return
    uids = _exec_uids(run)
    since = run.since.timestamp()
    found = collections.deque(maxlen=MAX_EXEC_RECORDS)
    pending = collections.OrderedDict()  # (seconds, serial): {type: line(s)}
    starts, read = 0, 0

    def settle(keep=0):
        nonlocal starts
        while len(pending) > keep:
            _, parts = pending.popitem(last=False)
            record = _exec_record(parts, uids)
            if record is not None:
                found.append(record)
                starts += 1

    for absolute, skip in files:
        run.check_time()
        try:
            raw, _ = open_regular_file(absolute)
        except (OSError, ValueError):
            continue
        with raw:
            for line in read_audit_lines(raw, skip):
                read += len(line)
                record = _AUDIT_NODE.sub(b"", line, count=1)
                if not record.startswith(EXEC_TYPES):
                    continue
                stamp = _AUDIT_SERIAL.search(record)
                if stamp is None or int(stamp.group(1)) < since:
                    continue
                seconds, serial = int(stamp.group(1)), int(stamp.group(3))
                parts = pending.setdefault((seconds, serial), {"time": seconds, "serial": serial})
                kind = record.split(b" ", 1)[0][5:]
                if kind == b"EXECVE":
                    parts.setdefault(kind, []).append(record.rstrip(b"\n"))
                else:
                    parts[kind] = record.rstrip(b"\n")
                if len(pending) > 256:
                    settle(128)
    settle()
    for record in found:
        run.stream.record(module, "exec_record", record)
    run.stream.record(
        module,
        "exec_records_summary",
        {
            "accounts": run.settings.get("exec_records") or "web",
            "starts": starts,
            "kept": len(found),
            "older_left_out": max(0, starts - MAX_EXEC_RECORDS),
            "older_logs_left_out": files[0][1] > 0
            or len(files) < len([p for p in AUDIT_LOGS if os.path.exists(path(p))]),
            "bytes_read": read,
        },
    )


def module_web_logs(run):
    """Web applications (DESIGN.md §8.12): from the audit log, program
    starts by the web server's accounts (more with the opt-in), read first
    so long logs can't crowd them out; the web servers' configuration
    (masked text); their error logs within the window, newest first; and
    their access logs only where the organization opted in (policy §7:
    query and referrer values masked, user agents cut)."""
    module = "web_logs"
    # Which accounts count as the web server's: the checks judge these.
    run.stream.record(
        module,
        "web_accounts",
        {"names": sorted(set(WEB_USERS) | set(run.settings.get("web_users") or ()))},
    )
    _exec_records(run, module)
    seen = set()
    send_config_files(run, module, WEB_CONFIG_FILES, seen)
    for directory in WEB_CONFIG_DIRS:
        collect_tree(run, module, directory, seen, max_depth=2)
        try:
            names = sorted(os.listdir(path(directory)))
        except OSError:
            names = []
        links = [_join(directory, n) for n in names if os.path.islink(path(_join(directory, n)))]
        send_config_files(run, module, links[:MAX_DIR_FILES], seen)
    for pattern in WEB_CONFIG_GLOBS:
        for found in glob_absolute(pattern, run=run):
            if os.path.isdir(path(found)):
                collect_tree(run, module, found, seen, max_depth=1)
            else:
                send_config_files(run, module, (found,), seen)
    configured = sorted(p for p in seen if isinstance(p, str))
    _php_ini(run, module, seen)
    # PHP's ini files name PHP's own error log; it isn't collected (plan
    # 4.4: reading them mustn't widen what is), so they don't lead to logs.
    texts = [(absolute, read_config_text(run, module, absolute)) for absolute in configured]
    with time_share(run, module, "logs", 1.0):
        _web_logs(run, module, texts)


def _php_ini(run, module, seen):
    """Each installed PHP's ini files (PHP_INI_*): a conf.d folder holds
    links into mods-available on Debian and Ubuntu, followed as PHP
    follows them."""
    send_config_files(run, module, PHP_INI_FILES, seen, transform=php_ini_line)
    folders = list(PHP_INI_DIRS)
    for pattern in PHP_INI_GLOBS:
        for found in glob_absolute(pattern, run=run):
            if os.path.isdir(path(found)):
                folders.append(found)
            else:
                send_config_files(run, module, (found,), seen, transform=php_ini_line)
    for folder in folders:
        try:
            names, _ = list_directory(folder, MAX_DIR_FILES, run)
        except OSError:
            continue
        inis = [_join(folder, n) for n in names if n.endswith(".ini")]
        send_config_files(run, module, inis, seen, transform=php_ini_line)


# --- Containers (DESIGN.md §8.13) -------------------------------------------------------
#
# Decision 4: the runtimes' state files only, never their sockets (Podman's
# is usually socket-activated: connecting would start podman.service).
# Only the fields listed here leave the server; never a container's
# environment (it holds secrets) or labels.

DOCKER_DAEMON_JSON = "/etc/docker/daemon.json"
DOCKER_ROOTS = ("/var/lib/docker", "/var/snap/docker/common/var-lib-docker")
PODMAN_STORAGE_CONF = "/etc/containers/storage.conf"
PODMAN_ROOT = "/var/lib/containers/storage"
PODMAN_RUNROOT = "/run/containers/storage"
CONTAINER_JSON_BYTES = 4 * 1024 * 1024
MAX_CONTAINERS = 2000
_STORAGE_SETTING = re.compile(r'^\s*(graphroot|runroot|driver)\s*=\s*["\']([^"\']*)["\']')
CONTAINERD_TASKS = "/run/containerd/io.containerd.runtime.v2.task"
# What's there but not inventoried: a coverage note, never "no containers".
# (Docker runs its own containers through containerd, in its "moby"
# namespace: only other namespaces are someone else's.)
CONTAINER_NOT_INVENTORIED = (
    ("/var/lib/kubelet", "Kubernetes (kubelet)"),
    ("/var/lib/rancher/k3s", "k3s"),
    ("/var/snap/microk8s", "MicroK8s"),
    ("/var/lib/lxd/containers", "LXD"),
    ("/var/snap/lxd/common/lxd/containers", "LXD"),
    ("/var/lib/lxc", "LXC"),
)


def read_json(absolute, limit=CONTAINER_JSON_BYTES):
    """A JSON file, read safely and whole: (value, None) or (None, why not)."""
    try:
        raw, info = open_regular_file(absolute)
    except (OSError, ValueError) as exc:
        return None, str(exc)
    try:
        with raw:
            if info.st_size > limit:
                return None, f"larger than {limit} bytes"
            data = raw.read(limit + 1)
    except OSError as exc:
        return None, str(exc)
    try:
        return json.loads(data.decode("utf-8", "replace")), None
    except ValueError as exc:
        return None, f"not JSON: {exc}"


def _container_text(value, limit=512):
    """A name, image or path from a container's state, masked like any
    text a user chose."""
    if value is None:
        return None
    return masked(str(value)[:limit])[0]


def capability(name):
    """A capability's canonical name: SYS_ADMIN for sys_admin or CAP_SYS_ADMIN."""
    name = str(name).upper()
    return name[4:] if name.startswith("CAP_") else name


def _mount(source, destination, rw, kind):
    return {
        "type": kind,
        "source": _container_text(source) if source else None,
        "destination": _container_text(destination),
        "rw": bool(rw),
    }


def _docker_container(directory):
    """One Docker container from its state files: the listed fields only."""
    config, problem = read_json(_join(directory, "config.v2.json"))
    if config is None:
        return None, problem
    host, host_problem = read_json(_join(directory, "hostconfig.json"))
    state = config.get("State") or {}
    inner = config.get("Config") or {}
    mounts = []
    for point in (config.get("MountPoints") or {}).values():
        if not isinstance(point, dict):
            continue
        # A volume an image declares (postgres's data) or a tmpfs has no
        # host path: Source is empty. Only binds name one.
        kind = point.get("Type") or ("bind" if point.get("Source") else "volume")
        source = point.get("Source") if kind == "bind" else None
        mounts.append(
            _mount(source, point.get("Destination"), point.get("RW"), kind)
            | ({"volume": _container_text(point.get("Name"), 128)} if point.get("Name") else {})
        )
    found = {
        "runtime": "docker",
        "id": str(config.get("ID") or "")[:64],
        "name": _container_text(str(config.get("Name") or "").lstrip("/")),
        "image": _container_text(inner.get("Image")),
        "created": config.get("Created"),
        "running_state": bool(state.get("Running")),
        "mounts": mounts,
    }
    if not isinstance(host, dict):
        # Without it, nothing can be said of privilege: a gap, not "no".
        found["hostconfig_unreadable"] = host_problem or "not an object"
        return found, None
    found.update(
        {
            "privileged": bool(host.get("Privileged")),
            "capabilities": sorted(capability(c) for c in host.get("CapAdd") or [] if c),
            "host_pid": host.get("PidMode") == "host",
            "host_network": host.get("NetworkMode") == "host",
            "host_ipc": host.get("IpcMode") == "host",
            "devices": sorted(
                _container_text(d.get("PathOnHost"))
                for d in host.get("Devices") or []
                if isinstance(d, dict) and d.get("PathOnHost")
            ),
            "security_opt": sorted(
                _container_text(o, 128) for o in host.get("SecurityOpt") or [] if o
            ),
        }
    )
    return found, None


def _docker_roots():
    """Docker's data roots (daemon.json's data-root or the old graph, and
    the snap's), each with its userns-remap subdirectories (<uid>.<gid>)."""
    roots = list(DOCKER_ROOTS)
    settings, _ = read_json(DOCKER_DAEMON_JSON, 1024 * 1024)
    if isinstance(settings, dict):
        chosen = settings.get("data-root") or settings.get("graph")
        if (
            isinstance(chosen, str)
            and chosen.startswith("/")
            and ".." not in chosen.split("/")
            and _encodable_path(chosen)
        ):
            roots = [chosen.rstrip("/") or "/"]
    found = []
    for root in roots:
        found.append(root)
        try:
            found += [
                _join(root, n) for n in sorted(os.listdir(path(root))) if re.match(r"^\d+\.\d+$", n)
            ]
        except OSError:
            pass
    return found


def _podman_storage():
    """Podman's storage root, run root and driver from storage.conf's
    [storage] table (comments and other tables ignored), or the defaults."""
    found = {"graphroot": PODMAN_ROOT, "runroot": PODMAN_RUNROOT, "driver": ""}
    section = ""
    for line in (read_small(PODMAN_STORAGE_CONF) or "").splitlines():
        stripped = line.split("#", 1)[0].strip()
        if stripped.startswith("["):
            section = stripped
            continue
        match = _STORAGE_SETTING.match(stripped)
        if match and section in ("", "[storage]"):
            name, value = match.groups()
            if name == "driver":
                found[name] = value
            elif value.startswith("/") and ".." not in value.split("/"):
                found[name] = value.rstrip("/") or "/"
    return found


def _oci_container(listed, bundle, storage):
    """One Podman container from containers.json's entry and its OCI
    config.json (the runtime's own view: namespaces, capabilities, mounts,
    devices), the listed fields only."""
    config, problem = read_json(_join(bundle, "userdata/config.json"))
    if config is None:
        return None, problem
    linux = config.get("linux") or {}
    kinds = {n.get("type") for n in linux.get("namespaces") or [] if isinstance(n, dict)}
    caps = (config.get("process") or {}).get("capabilities") or {}
    # The bounding set: a non-root container's effective set is empty, but a
    # set-user-ID program in it regains these.
    held = caps.get("bounding") or caps.get("effective") or []
    annotations = config.get("annotations") or {}
    names = listed.get("names") or []
    try:
        metadata = json.loads(listed.get("metadata") or "{}")
    except ValueError:
        metadata = {}
    own = (storage["graphroot"] + "/", storage["runroot"] + "/")
    return {
        "runtime": "podman",
        "id": str(listed.get("id") or "")[:64],
        "name": _container_text(names[0] if names else metadata.get("name")),
        "image": _container_text(metadata.get("image-name") or listed.get("image")),
        "created": listed.get("created"),
        "privileged": str(annotations.get("io.podman.annotations.privileged")).upper() == "TRUE"
        or ("CAP_SYS_ADMIN" in held and len(held) >= 38),
        "capabilities": sorted(capability(c) for c in held if c),
        "host_pid": "pid" not in kinds,
        "host_network": "network" not in kinds,
        "host_ipc": "ipc" not in kinds,
        "devices": sorted(
            _container_text(d.get("path"))
            for d in linux.get("devices") or []
            if isinstance(d, dict) and d.get("path")
        ),
        "security_opt": [],
        # Podman's own mounts (the container's /etc/hosts, /dev/shm) come
        # from its storage, named by the container's ID: left out.
        "mounts": [
            _mount(
                m.get("source"), m.get("destination"), "ro" not in (m.get("options") or []), "bind"
            )
            for m in config.get("mounts") or []
            if isinstance(m, dict)
            and m.get("type") in ("bind", None)
            and not str(m.get("source") or "").startswith(own)
        ],
    }, None


def _not_inventoried():
    """Container runtimes present whose containers aren't read."""
    found = [label for where, label in CONTAINER_NOT_INVENTORIED if _has_entries(where)]
    try:
        namespaces = [n for n in os.listdir(path(CONTAINERD_TASKS)) if n != "moby"]
    except OSError:
        namespaces = []
    if any(_has_entries(_join(CONTAINERD_TASKS, n)) for n in namespaces):
        found.append("containerd (" + ", ".join(sorted(namespaces)) + ")")
    return found


def _has_entries(absolute):
    try:
        with os.scandir(path(absolute)) as listing:
            return any(True for _ in listing)
    except OSError:
        return False


def module_containers(run):
    """Containers (DESIGN.md §8.13), from the runtimes' state files only
    (decision 4): Docker's per-container config.v2.json and hostconfig.json
    under its data roots, Podman's <driver>-containers/containers.json and
    each container's OCI config.json under its storage root. Only the
    listed fields leave the server, never the environment. A layout not
    recognised, and runtimes not inventoried (Kubernetes, containerd, LXD,
    rootless Podman), are recorded so the coverage says so; the controller
    also matches running containers' cgroups against what was read."""
    module = "containers"
    found, created = 0, 0

    def gap(where, reason):
        run.stream.record(module, "containers_unreadable", {"path": where, "reason": reason})

    for root in _docker_roots():
        directory = _join(root, "containers")
        try:
            names = sorted(os.listdir(path(directory)))
        except FileNotFoundError:
            continue
        except OSError as exc:
            gap(directory, str(exc))
            continue
        for name in names[:MAX_CONTAINERS]:
            run.check_time()
            container, problem = _docker_container(_join(directory, name))
            if container is None:
                gap(_join(directory, name), problem)
                continue
            if "hostconfig_unreadable" in container:
                gap(_join(directory, name) + "/hostconfig.json", container["hostconfig_unreadable"])
            run.stream.record(module, "container", container)
            found += 1
        if len(names) > MAX_CONTAINERS:
            run.stream.record(module, "containers_cut", {"path": directory, "count": len(names)})
    storage = _podman_storage()
    listings = []
    if storage["driver"]:
        listings.append(
            _join(storage["graphroot"], storage["driver"] + "-containers/containers.json")
        )
    listings += [
        p
        for p in glob_absolute(storage["graphroot"] + "/*-containers/containers.json", run=run)
        if p not in listings
    ]
    for listing_path in listings:
        listing, problem = read_json(listing_path)
        if listing is None:
            if path_facts(listing_path) is not None:
                gap(listing_path, problem)
            continue
        if not isinstance(listing, list):
            gap(listing_path, "not a list")
            continue
        for listed in listing[:MAX_CONTAINERS]:
            run.check_time()
            if not isinstance(listed, dict) or not re.match(
                r"^[0-9a-f]{64}$", str(listed.get("id"))
            ):
                continue
            try:
                metadata = json.loads(listed.get("metadata") or "{}")
            except ValueError:
                metadata = {}
            if not metadata.get("image-name") and not metadata.get("name"):
                continue  # a Buildah working container, not one Podman runs
            bundle = _join(listing_path.rsplit("/", 1)[0], listed["id"])
            container, problem = _oci_container(listed, bundle, storage)
            if container is None:
                # Created but never started: no runtime spec yet, nothing runs.
                created += 1
                continue
            run.stream.record(module, "container", container)
            found += 1
        if len(listing) > MAX_CONTAINERS:
            run.stream.record(
                module, "containers_cut", {"path": listing_path, "count": len(listing)}
            )
    others = _not_inventoried()
    if glob_absolute("/home/*/.local/share/containers/storage", run=run):
        others.append("rootless Podman in home directories")
    if glob_absolute("/home/*/.local/share/docker/containers", run=run):
        others.append("rootless Docker in home directories")
    run.stream.record(
        module,
        "containers_summary",
        {
            "inventoried": found,
            "created_not_started": created,
            "not_inventoried": sorted(set(others)),
        },
    )


MODULES = {
    "host_facts": module_host_facts,
    "auth_log": module_auth_log,
    "auth_journal": module_auth_journal,
    "accounts": module_accounts,
    "sudoers": module_sudoers,
    "ssh": module_ssh,
    "pam": module_pam,
    "cron": module_cron,
    "systemd": module_systemd,
    "startup": module_startup,
    "hooks": module_hooks,
    "system_journal": module_system_journal,
    "boots": module_boots,
    "login_records": module_login_records,
    "crash_dumps": module_crash_dumps,
    "kernel_modules": module_kernel_modules,
    "package_verify": module_package_verify,
    "system_files": module_system_files,
    "unusual_files": module_unusual_files,
    "processes": module_processes,
    "network": module_network,
    "logging_state": module_logging_state,
    "software": module_software,
    "mail": module_mail,
    "web_logs": module_web_logs,
    "containers": module_containers,
}


# --- Settings and the run -------------------------------------------------------------


def settings_problems(settings):
    """Return a list of reasons to refuse these settings (empty if fine)."""
    if not isinstance(settings, dict):
        return ["settings must be a JSON object"]
    problems = []
    if settings.get("protocol") != PROTOCOL:
        problems.append(
            f"protocol {settings.get('protocol')!r} requested, this collector speaks {PROTOCOL}"
        )
    if not isinstance(settings.get("run_id"), str) or not settings.get("run_id"):
        problems.append("run_id must be a non-empty string")
    try:
        parsed = parse_time(settings.get("since"))
    except ValueError:
        parsed = None
    if parsed is None or parsed.tzinfo is None:
        problems.append("since must be an ISO 8601 time with a UTC offset")
    modules = settings.get("modules")
    if modules is not None:
        if not isinstance(modules, list) or not all(isinstance(m, str) for m in modules):
            problems.append("modules must be null or a list of names")
        else:
            unknown = [m for m in modules if m not in MODULES]
            if unknown:
                problems.append("unknown modules: " + ", ".join(unknown))
    if not isinstance(settings.get("web_access_logs", False), bool):
        problems.append("web_access_logs must be true or false")
    if settings.get("exec_records", "web") not in ("web", "privileged", "all"):
        problems.append("exec_records must be web, privileged or all")
    web_users = settings.get("web_users", [])
    if not (
        isinstance(web_users, list)
        and len(web_users) <= 64
        and all(isinstance(u, str) and _SUDO_ACCOUNT.match(u) for u in web_users)
    ):
        problems.append("web_users must be a list of at most 64 account names")
    web_first = settings.get("web_first", [])
    if not (
        isinstance(web_first, list)
        and len(web_first) <= 20
        and all(isinstance(p, str) and WEB_FIRST.fullmatch(p) for p in web_first)
    ):
        problems.append("web_first must be a list of at most 20 folder patterns (prefix*)")
    withheld = settings.get("mail_key_withheld")
    if withheld is not None and not (isinstance(withheld, str) and len(withheld) <= 300):
        problems.append("mail_key_withheld must be null or text of at most 300 characters")
    mail = settings.get("mail_key")
    if mail is not None and not (isinstance(mail, str) and MAIL_KEY_HEX.match(mail)):
        problems.append("mail_key must be null or 64 lowercase hexadecimal digits")
    if settings.get("home_text", "off") not in ("off", "privileged", "all"):
        problems.append("home_text must be off, privileged or all")
    web_roots = settings.get("web_roots")
    if web_roots is not None and not (
        isinstance(web_roots, list)
        and len(web_roots) <= 64
        and all(
            isinstance(r, str)
            and r.startswith("/")
            and "\0" not in r
            and ".." not in r.split("/")
            and len(r) <= 4096
            for r in web_roots
        )
    ):
        problems.append("web_roots must be null or at most 64 absolute paths without '..'")
    limits = settings.get("limits")
    if not isinstance(limits, dict):
        problems.append("limits must be an object")
    else:
        for key in ("overall_seconds", "module_seconds", "source_bytes"):
            value = limits.get(key)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                problems.append(f"limits.{key} must be a positive number")
    return problems


def settings_shown(settings):
    """The settings as the manifest repeats them, with the mail key replaced
    by its identifier: the key itself never leaves the server's memory."""
    if not isinstance(settings, dict):
        return None
    shown = dict(settings)
    if "mail_key" in shown and shown["mail_key"] is not None:
        shown["mail_key"] = mail_key_id(shown["mail_key"])
    return shown


def main(settings_json, out=None):
    """Run one collection and write the result stream. Returns the exit status."""
    _HeldTable.hold()  # first of all
    try:
        return _collect(settings_json, out)
    finally:
        _HeldTable.release()


def _collect(settings_json, out):
    started = time.monotonic()
    priority = lower_priority()
    stream = Stream(out if out is not None else sys.stdout.buffer)
    try:
        settings = json.loads(settings_json)
    except ValueError as exc:
        settings = None
        problems = [f"settings are not valid JSON: {exc}"]
    else:
        problems = settings_problems(settings)

    run_id = settings.get("run_id") if isinstance(settings, dict) else None
    planned = []
    if not problems:
        requested = settings.get("modules")  # omitted or null: all; []: none
        planned = list(MODULES) if requested is None else requested

    stream.emit(
        {
            "type": "manifest",
            "protocol": PROTOCOL,
            "collector_version": COLLECTOR_VERSION,
            "run_id": run_id if isinstance(run_id, str) else None,
            "started_at": now_iso(),
            "host": host_identity(),
            "python": {"version": platform.python_version(), "executable": sys.executable},
            "effective_uid": os.geteuid(),
            "settings": settings_shown(settings),
            "modules_planned": planned,
            "masking_version": MASKING_VERSION,
            "priority": priority,
            "commands_allowed": {name: list(paths) for name, paths in COMMANDS.items()},
        }
    )
    # The controller timestamps the manifest's arrival to measure clock offset
    # (protocol §3.1), and an interrupted run should still leave a manifest.
    stream.flush()

    results = {}
    if problems:
        for problem in problems:
            stream.error(None, "refused: " + problem)
        status = "refused"
    else:
        limits = settings["limits"]
        overall_deadline = started + limits["overall_seconds"]
        link_targets = set()
        for name in planned:
            module_started = time.monotonic()
            if module_started >= overall_deadline:
                results[name] = {"status": "skipped", "seconds": 0.0}
                continue
            deadline = min(overall_deadline, module_started + limits["module_seconds"])
            try:
                MODULES[name](Run(stream, settings, deadline, overall_deadline, link_targets))
                outcome = "ok"
            except ModuleTimeout:
                stream.error(name, "time limit reached; module stopped early")
                outcome = "timeout"
            except Exception as exc:  # one module failing must not stop the rest
                stream.error(name, f"{type(exc).__name__}: {exc}")
                outcome = "error"
            results[name] = {
                "status": outcome,
                "seconds": round(time.monotonic() - module_started, 3),
            }
            stream.flush()
        status = "complete" if all(r["status"] == "ok" for r in results.values()) else "partial"

    stream.emit(
        {
            "type": "trailer",
            "finished_at": now_iso(),
            "duration_seconds": round(time.monotonic() - started, 3),
            "status": status,
            "counts": dict(stream.counts),
            "modules": results,
            "resources": resource_usage(),
        }
    )
    stream.close()
    return 0
