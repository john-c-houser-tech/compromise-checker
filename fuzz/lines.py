"""Fuzz harness: the line parsers, fed lines directly.

The analysis harness (fuzz/analysis.py) reaches these through whole
collections; fed lines here, each parser gets far more inputs a second, which
is what finds a regular expression a crafted line makes run for minutes.
Every line comes from a server's files, logs or command output, so root on
that server writes them (a log line: any local user).

The first byte picks the parser, the second the program a log line is from;
the rest is the text, one line per newline, read as the controller reads it
(UTF-8, bad bytes replaced). A parser may raise only what its caller in the
snapshot builder catches; anything else is a failure.

See docs/fuzzing.md and plans/fuzzing-scorecard-plan-2026-12-05.md.
"""

from datetime import UTC, datetime

from checker.events import EventBuilder, classify, classify_exim, classify_mail
from checker.protocol import SourceEnd, SourceStart
from checker.snapshot import (
    f2b_chain_rules_iptables,
    f2b_chain_rules_json,
    firewall_json_lines,
    firewall_lines,
    firewall_text_is_odd,
    nft_json_odd_strings,
    nft_text_beyond_json,
    pam_lines,
    php_settings,
    resolver_directives,
    sshd_lines,
    sudoers_lines,
    web_served,
)

MAX_LEN = 64 * 1024

# Programs whose log lines the event rules know, and one they don't.
PROGRAMS = (
    "sshd",
    "sudo",
    "su",
    "systemd",
    "systemd-logind",
    "systemd-coredump",
    "useradd",
    "usermod",
    "userdel",
    "groupadd",
    "gpasswd",
    "passwd",
    "postfix/smtp",
    "postfix/pickup",
    "kernel",
    "cron",
    "other",
)

# What the snapshot builder catches around nft's JSON (SnapshotBuilder._close_text).
_JSON_ERRORS = (ValueError, TypeError, RecursionError)

try:  # what the event builder's guards catch is a failure here
    from checker import record_shapes

    record_shapes.STRICT = True
except ImportError:  # before GHSA-96cr-658g-hm2c
    pass


def _logs(program: str, lines: list[str]) -> None:
    for line in lines:
        classify(program, line)
        classify_mail(program, line)
        classify_exim(line)


# The sources whose lines the event builder reads, each in its own way: the
# syslog header (or RFC 3339's) then the rules, Exim's log, the journal's
# JSON, boots, web access and error logs.
_SOURCES = (
    ("auth_log", "file", "/var/log/auth.log"),
    ("mail", "file", "/var/log/mail.log"),
    ("mail", "file", "/var/log/exim4/mainlog"),
    ("auth_journal", "command", "journalctl --output=json"),
    ("system_journal", "command", "journalctl --output=json"),
    ("mail", "command", "journalctl --output=json --unit=postfix"),
    ("boots", "command", "journalctl --list-boots"),
    ("web_logs", "file", "/var/log/nginx/access.log"),
    ("web_logs", "file", "/var/log/apache2/error.log"),
)


def _source(name: str, module: str) -> str:
    """The program byte that picks this source (for the seeds)."""
    return PROGRAMS[[(m, n) for m, _, n in _SOURCES].index((module, name))]


def _sources(program: str, lines: list[str]) -> None:
    module, kind, name = _SOURCES[PROGRAMS.index(program) % len(_SOURCES)]
    builder = EventBuilder(controller_started=datetime(2027, 1, 2, 12, 0, tzinfo=UTC))
    start = SourceStart(type="source_start", source_id=1, module=module, kind=kind, name=name)
    builder.source_start(start)
    for line in lines:
        builder.line(start, line.encode() + b"\n")
    builder.source_end(
        start, SourceEnd(type="source_end", source_id=1, chunks=1, bytes=0, truncated=False)
    )


def _nft_json(_program: str, lines: list[str]) -> None:
    firewall_json_lines(lines)
    nft_json_odd_strings(lines)
    f2b_chain_rules_json(lines)
    half = len(lines) // 2  # the JSON, then the text: each checked against the other
    f2b_chain_rules_json(lines[:half], lines[half:])
    nft_text_beyond_json(lines[half:], lines[:half])


def _nft_text(_program: str, lines: list[str]) -> None:
    firewall_lines(lines)
    firewall_lines(lines, literal=True)
    firewall_text_is_odd(lines)
    f2b_chain_rules_iptables(lines)


def _config(_program: str, lines: list[str]) -> None:
    pam_lines(lines)
    sshd_lines(lines)
    sudoers_lines(lines)
    resolver_directives(lines)


_WEB_PATHS = (
    "/etc/php/8.3/fpm/php.ini",
    "/var/www/site/.user.ini",
    "/var/www/site/.htaccess",
    "/etc/nginx/sites-enabled/site",
    "/etc/httpd/conf/httpd.conf",
)


def _web(program: str, lines: list[str]) -> None:
    # The file's path decides how its lines are read.
    path = _WEB_PATHS[PROGRAMS.index(program) % len(_WEB_PATHS)]
    php_settings(path, lines)
    php_settings(path, lines, site=True)
    web_served(path, lines)


# (name, parse, exceptions it may raise)
PARSERS = (
    ("logs", _logs, ()),
    ("nft-json", _nft_json, _JSON_ERRORS),
    ("firewall-text", _nft_text, ()),
    ("config", _config, ()),
    ("web", _web, ()),
    ("sources", _sources, ()),
)


def one_input(data: bytes) -> None:
    if len(data) < 2:
        return
    _, parse, allowed = PARSERS[data[0] % len(PARSERS)]
    program = PROGRAMS[data[1] % len(PROGRAMS)]
    lines = data[2:].decode("utf-8", "replace").split("\n")
    try:
        parse(program, lines)
    except allowed:
        pass


# --- Seeds ------------------------------------------------------------------------
#
# Made up, never from a real server; documentation addresses only.

# name: (parser, program, text); each log seed's program is the one its lines
# are from, since the rules are kept apart by program.
_SEEDS = {
    "logs-sshd": (
        "logs",
        "sshd",
        "Accepted password for jch from 203.0.113.5 port 5000 ssh2\n"
        "Accepted publickey for deploy from 192.0.2.50 port 41000 ssh2: ED25519 SHA256:abc\n"
        "Failed password for invalid user admin from 198.51.100.9 port 6000 ssh2\n"
        "Invalid user test from 198.51.100.9 port 6001\n"
        "pam_unix(sshd:session): session opened for user jch(uid=1000) by (uid=0)\n"
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=198.51.100.9\n",
    ),
    "logs-sudo": (
        "logs",
        "sudo",
        " jch : TTY=pts/0 ; PWD=/home/jch ; USER=root ; COMMAND=/usr/bin/apt update\n"
        " eve : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh\n",
    ),
    "logs-su": ("logs", "su", "FAILED SU (to root) jch on pts/0\n(to root) jch on pts/0\n"),
    "logs-systemd": (
        "logs",
        "systemd",
        "Started Daily apt download activities.\n"
        "nginx.service: Failed with result 'exit-code'.\n"
        "Time has been changed\n"
        "Reached target Shutdown.\n",
    ),
    "logs-logind": (
        "logs",
        "systemd-logind",
        "New session 12 of user jch.\nRemoved session 12.\nSystem is rebooting.\n",
    ),
    "logs-coredump": (
        "logs",
        "systemd-coredump",
        "Process 812 (php-fpm) of user 33 dumped core.\n",
    ),
    "logs-useradd": (
        "logs",
        "useradd",
        "new user: name=backup, UID=1001, GID=1001, home=/home/backup, shell=/bin/bash\n",
    ),
    "logs-usermod": (
        "logs",
        "usermod",
        "add 'backup' to group 'sudo'\nlock user 'backup'\nchange user 'backup' shell\n",
    ),
    "logs-userdel": ("logs", "userdel", "delete user 'backup'\n"),
    "logs-groupadd": ("logs", "groupadd", "new group: name=deploy, GID=1002\n"),
    "logs-gpasswd": (
        "logs",
        "gpasswd",
        "user backup added by root to group sudo\nmembers of group sudo set by root to jch\n",
    ),
    "logs-passwd": ("logs", "passwd", "pam_unix(passwd:chauthtok): password changed for jch\n"),
    "logs-kernel": (
        "logs",
        "kernel",
        "Out of memory: Killed process 812 (php-fpm)\n"
        "a.out[123]: segfault at 0 ip 0 sp 0 error 4\n"
        "rootkit: loading out-of-tree module taints kernel.\n"
        "INFO: task sh:1 blocked for more than 120 seconds.\n",
    ),
    "logs-mail": (
        "logs",
        "postfix/smtp",
        "2027-01-02 12:00:00 1abcDE-000001-AB <= root@web01 U=root P=local S=400\n"
        "2027-01-02 12:00:01 1abcDE-000001-AB => x@example.com R=dnslookup T=remote_smtp\n"
        "4F1A2B3C4D: to=<x@example.com>, relay=mx.example.com[192.0.2.25]:25, status=sent\n",
    ),
    "logs-pickup": ("logs", "postfix/pickup", "4F1A2B3C4D: uid=33 from=<www-data>\n"),
    "nft-json": (
        "nft-json",
        "other",
        '{"metainfo": {"json_schema_version": 1, "version": "1.0.9"}}\n'
        '{"table": {"family": "inet", "handle": 1, "name": "filter"}}\n'
        '{"chain": {"family": "inet", "handle": 1, "hook": "input", "name": "input",'
        ' "policy": "drop", "table": "filter"}}\n'
        '{"rule": {"chain": "input", "comment": "web", "expr": [{"accept": null}],'
        ' "family": "inet", "handle": 4, "table": "filter"}}\n'
        '{"set": {"elem": ["192.0.2.1"], "family": "inet", "handle": 2,'
        ' "name": "addr-set-sshd", "table": "f2b-table", "type": "ipv4_addr"}}\n'
        '{"rule": {"chain": "f2b-chain", "expr": [{"match": {"right": "@addr-set-sshd"}}],'
        ' "family": "inet", "table": "f2b-table"}}\n'
        "table inet filter {\n"
        "\tchain input {\n"
        "\t\ttype filter hook input priority filter; policy drop;\n"
        '\t\taccept comment "web"\n'
        "\t}\n"
        "}\n",
    ),
    "firewall-text": (
        "firewall-text",
        "other",
        "table inet filter {\n"
        "\tchain input {\n"
        "\t\ttype filter hook input priority filter; policy drop;\n"
        "\t\ttcp dport 22 counter packets 10 bytes 600 accept\n"
        "\t}\n"
        "}\n"
        "*filter\n"
        ":INPUT ACCEPT [0:0]\n"
        ":f2b-sshd - [0:0]\n"
        "-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n"
        "-A f2b-sshd -s 198.51.100.9/32 -j REJECT --reject-with icmp-port-unreachable\n"
        "-A f2b-sshd -j RETURN\n"
        "COMMIT\n",
    ),
    "config": (
        "config",
        "other",
        "# comment\n"
        "auth required pam_unix.so \\\n"
        "  nullok\n"
        "@include common-auth\n"
        "PermitRootLogin no\n"
        "Match User backup\n"
        "  PasswordAuthentication=yes\n"
        "Defaults env_reset\n"
        "jch ALL=(ALL) NOPASSWD: ALL\n"
        "#includedir /etc/sudoers.d\n"
        "nameserver 192.0.2.53\n"
        "search example.com\n"
        "options edns0 trust-ad\n",
    ),
    "web": (
        "web",
        "other",
        "[PHP]\n"
        "disable_functions = exec,system\n"
        "php_value auto_prepend_file /tmp/x.php\n"
        "auto_prepend_file = /var/www/site/pre.php\n"
        "root /var/www/site;\n"
        "DocumentRoot /var/www/html\n"
        "include /etc/nginx/conf.d/*.conf;\n"
        'Alias /static "/srv/static"\n',
    ),
    "sources-auth-log": (
        "sources",
        _source("/var/log/auth.log", "auth_log"),
        "Jan  2 12:00:05 web01 sshd[11]: Accepted password for jch from 203.0.113.5 port 5"
        " ssh2\n"
        "2027-01-02T12:00:06.000000+00:00 web01 sudo[12]:  jch : PWD=/ ; USER=root ;"
        " COMMAND=/bin/id\n"
        "Jan  2 12:00:07 web01 kernel: [  5.1] a.out[1]: segfault at 0 ip 0\n",
    ),
    "sources-exim": (
        "sources",
        _source("/var/log/exim4/mainlog", "mail"),
        "2027-01-02 12:00:00 1abcDE-000001-AB <= root@web01 U=root P=local S=400\n"
        "2027-01-02 12:00:01 1abcDE-000001-AB ** x@example.com R=dnslookup: unrouteable\n",
    ),
    "sources-journal": (
        "sources",
        _source("journalctl --output=json", "auth_journal"),
        '{"__REALTIME_TIMESTAMP": "1798890005000000", "MESSAGE": "Accepted password for jch'
        ' from 203.0.113.5 port 5 ssh2", "SYSLOG_IDENTIFIER": "sshd", "_PID": "11"}\n'
        '{"__REALTIME_TIMESTAMP": "1798890006000000", "MESSAGE": [106, 99, 104],'
        ' "SYSLOG_IDENTIFIER": "sudo", "_PID": "12"}\n',
    ),
    "sources-boots": (
        "sources",
        _source("journalctl --list-boots", "boots"),
        "-1 0123456789abcdef0123456789abcdef Fri 2027-01-01 10:00:00 UTC"
        "-Sat 2027-01-02 11:59:00 UTC\n"
        " 0 fedcba9876543210fedcba9876543210 Sat 2027-01-02 11:59:30 UTC"
        "-Sat 2027-01-02 12:00:30 UTC\n",
    ),
    "sources-web-access": (
        "sources",
        _source("/var/log/nginx/access.log", "web_logs"),
        '203.0.113.7 - - [02/Jan/2027:12:00:16 +0000] "GET /index.php HTTP/1.1" 200 512 "-"'
        ' "curl/8"\n'
        '192.0.2.8 - - [02/Jan/2027:12:00:18 +0000] "GET /up.php?cmd=id HTTP/1.1" 500 9 "-"'
        ' "x"\n',
    ),
    "sources-web-error": (
        "sources",
        _source("/var/log/apache2/error.log", "web_logs"),
        "[Sat Jan 02 12:00:19.000000 2027] [php:error] [pid 5] [client 192.0.2.8:5] PHP Fatal"
        " error: x\n"
        "2027/01/02 12:00:20 [error] 6#6: *1 open() failed, client: 192.0.2.8, request:"
        ' "GET /x HTTP/1.1"\n',
    ),
}


def seeds() -> dict[str, bytes]:
    names = [name for name, _, _ in PARSERS]
    return {
        f"seed-{name}": bytes([names.index(parser), PROGRAMS.index(program)]) + text.encode()
        for name, (parser, program, text) in _SEEDS.items()
    }
