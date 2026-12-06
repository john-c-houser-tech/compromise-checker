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

from checker.events import classify, classify_exim, classify_mail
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
    "systemd-logind",
    "useradd",
    "usermod",
    "passwd",
    "postfix/smtp",
    "postfix/pickup",
    "kernel",
    "cron",
    "other",
)

# What the snapshot builder catches around nft's JSON (SnapshotBuilder._close_text).
_JSON_ERRORS = (ValueError, TypeError, RecursionError)


def _logs(program: str, lines: list[str]) -> None:
    for line in lines:
        classify(program, line)
        classify_mail(program, line)
        classify_exim(line)


def _nft_json(_program: str, lines: list[str]) -> None:
    firewall_json_lines(lines)
    nft_json_odd_strings(lines)
    f2b_chain_rules_json(lines)
    half = len(lines) // 2
    f2b_chain_rules_json(lines[half:], lines[:half])  # the JSON, checked against the text
    nft_text_beyond_json(lines[:half], lines[half:])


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

_SEEDS = {
    "logs": (
        "sshd",
        "Accepted password for jch from 203.0.113.5 port 5000 ssh2\n"
        "Accepted publickey for deploy from 192.0.2.50 port 41000 ssh2: ED25519 SHA256:abc\n"
        "Failed password for invalid user admin from 198.51.100.9 port 6000 ssh2\n"
        "pam_unix(sshd:session): session opened for user jch(uid=1000) by (uid=0)\n"
        " jch : TTY=pts/0 ; PWD=/home/jch ; USER=root ; COMMAND=/usr/bin/apt update\n"
        "New session 12 of user jch.\n"
        "new user: name=backup, UID=1001, GID=1001, home=/home/backup, shell=/bin/bash\n"
        "2027-01-02 12:00:00 1abcDE-000001-AB <= root@web01 U=root P=local S=400\n"
        "2027-01-02 12:00:01 1abcDE-000001-AB => x@example.com R=dnslookup T=remote_smtp\n"
        "4F1A2B3C4D: to=<x@example.com>, relay=mx.example.com[192.0.2.25]:25, status=sent\n"
        "4F1A2B3C4D: uid=33 from=<www-data>\n",
    ),
    "nft-json": (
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
}


def seeds() -> dict[str, bytes]:
    names = [name for name, _, _ in PARSERS]
    return {
        f"seed-{name}": bytes([names.index(name), PROGRAMS.index(program)]) + text.encode()
        for name, (program, text) in _SEEDS.items()
    }
