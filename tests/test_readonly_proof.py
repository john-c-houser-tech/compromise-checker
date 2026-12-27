"""The read-only proof's audit parsing and safety (the proof itself runs by hand).

Records are in `ausearch --raw` form, shaped like the real runs on Ubuntu
24.04 and Rocky 9 (2026-10-26).
"""

import argparse
import asyncio
import dataclasses
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location(
    "readonly_proof", Path(__file__).parent / "integration" / "readonly_proof.py"
)
proof = importlib.util.module_from_spec(_spec)
sys.modules["readonly_proof"] = proof  # dataclasses look their module up while loading
_spec.loader.exec_module(proof)

X86 = "c000003e"
SYSCALLS = {
    (X86, "2"): "open",
    (X86, "49"): "bind",
    (X86, "82"): "rename",
    (X86, "83"): "mkdir",
    (X86, "91"): "fchmod",
    (X86, "93"): "fchown",
    (X86, "190"): "fsetxattr",
    (X86, "257"): "openat",
    (X86, "258"): "mkdirat",
    (X86, "259"): "mknodat",
    (X86, "265"): "linkat",
    (X86, "266"): "symlinkat",
    (X86, "77"): "ftruncate",
    (X86, "263"): "unlinkat",
}
NUMBERS = {name: number for (_, number), name in SYSCALLS.items()}
_serial = 0


def quoted_or_hex(value: str) -> str:
    """How audit writes a value: quoted, or hex if it has spaces or oddities."""
    if all(c.isalnum() or c in "/._-:@" for c in value):
        return f'"{value}"'
    return value.encode().hex().upper()


def event(comm, exe, syscall, *paths, cwd=None):
    global _serial
    _serial += 1
    stamp = f"msg=audit(1792968000.{_serial:03d}:{_serial})"
    lines = [
        f"type=SYSCALL {stamp}: arch={X86} syscall={NUMBERS[syscall]} success=yes exit=0"
        f" auid=1000 uid=0 comm={quoted_or_hex(comm)} exe={quoted_or_hex(exe)}"
        ' key="cc-write"'
    ]
    if cwd:
        lines.append(f"type=CWD {stamp}: cwd={quoted_or_hex(cwd)}")
    for n, (name, kind, *dev) in enumerate(paths):
        device = f" dev={dev[0]}" if dev else ""
        lines.append(
            f"type=PATH {stamp}: item={n} name={quoted_or_hex(name)}{device} nametype={kind}"
        )
    return "\n".join(lines) + "\n"


MEMORY, DISK = "00:2a", "fd:01"  # tmpfs (/run/user/…), and a disk


def judge(text, memory=frozenset({MEMORY}), cgroups=frozenset()):
    return proof.classify(proof.parse_audit(text, SYSCALLS), set(memory), set(cgroups))


SUDO, SSHD, SYSTEMD = "/usr/bin/sudo", "/usr/sbin/sshd", "/usr/lib/systemd/systemd"
SESSION = "".join(
    [
        event("sudo", SUDO, "openat", ("/run/sudo/ts/", "PARENT"), ("/run/sudo/ts/u", "CREATE")),
        event("sshd", SSHD, "openat", ("/var/log/wtmp", "NORMAL")),
        event("systemd", SYSTEMD, "mkdirat", ("/run/user/1000/systemd", "CREATE")),
        event(
            "systemd",
            SYSTEMD,
            "symlinkat",
            ("5e45d22cda4d", "UNKNOWN"),
            ("/run/user/1000/systemd/units/x", "CREATE"),
        ),
        event("sshd", SSHD, "rename", ("/run/", "PARENT"), ("/run/motd.dynamic", "CREATE")),
        event(
            "sshd",
            SSHD,
            "openat",
            ("/home/scanner/.cache/", "PARENT"),
            ("/home/scanner/.cache/motd.legal-displayed", "CREATE"),
        ),
        event("sudo", SUDO, "bind"),
        event("systemd", SYSTEMD, "fchmod"),
    ]
)


def test_ordinary_login_and_session_setup_is_disclosed():
    verdict = judge(SESSION)
    assert verdict.collector == [] and verdict.unexpected == []
    assert len(verdict.disclosed) == 7  # PARENT entries and the link's content don't count
    assert verdict.sockets == ["sudo (/usr/bin/sudo) bind"]


def test_any_write_by_the_collector_fails():
    python = event("python3", "/usr/bin/python3.12", "openat", ("/dev/null", "NORMAL"))
    assert judge(SESSION + python).collector == ["python3 (/usr/bin/python3.12) openat /dev/null"]


def test_landscape_s_login_summary_is_login_machinery_but_only_in_its_own_folders():
    py = "/usr/bin/python3.14"
    writes = event(
        "landscape-sysin", py, "openat", ("/var/log/landscape/sysinfo.log", "NORMAL")
    ) + event("landscape-sysin", py, "bind")
    verdict = judge(SESSION + writes)
    assert verdict.collector == [] and verdict.unexpected == []
    elsewhere = event("landscape-sysin", py, "openat", ("/etc/passwd", "NORMAL"))
    assert judge(elsewhere).unexpected == [f"landscape-sysin ({py}) openat /etc/passwd"]
    # The collector can't pass for it by name alone: python3 is still the collector.
    assert judge(event("python3", py, "bind")).collector


def test_rhel_10_s_boot_flag_and_sudo_s_mail_are_disclosed():
    writes = event(
        "grub2-set-bootf",
        "/usr/sbin/grub2-set-bootflag",
        "rename",
        ("/boot/grub2/grubenv.1000", "DELETE"),
        ("/boot/grub2/grubenv", "CREATE"),
    ) + event(
        "postdrop",
        "/usr/sbin/postdrop",
        "openat",
        ("/var/spool/postfix/maildrop/300725.5186", "CREATE"),
    )
    verdict = judge(writes)
    assert verdict.unexpected == [] and len(verdict.disclosed) == 3
    elsewhere = event(
        "grub2-set-bootf", "/usr/sbin/grub2-set-bootflag", "openat", ("/boot/x", "CREATE")
    )
    assert judge(elsewhere).unexpected


def test_postdrop_s_queue_files_and_grub_s_open_file_are_disclosed():
    queued = event(
        "postdrop",
        "/usr/sbin/postdrop",
        "openat",
        ("maildrop/883674.5178", "CREATE", "fd:01"),
        cwd="/var/spool/postfix",
    ) + event("grub2-set-bootf", "/usr/sbin/grub2-set-bootflag", "ftruncate")
    verdict = judge(queued)
    assert verdict.unexpected == [] and len(verdict.disclosed) == 2
    # The same relative name from another folder, or another program: not excused.
    other = event(
        "postdrop", "/usr/sbin/postdrop", "openat", ("maildrop/x", "CREATE", "fd:01"), cwd="/etc"
    ) + event(
        "evil", "/tmp/evil", "openat", ("maildrop/x", "CREATE", "fd:01"), cwd="/var/spool/postfix"
    )
    assert len(judge(other).unexpected) == 2
    assert judge(event("evil", "/tmp/evil", "ftruncate")).unexpected
    # Arch's postdrop is /usr/bin/postdrop (/usr/sbin links there): the same, and as kept in.
    arch = event(
        "postdrop",
        "/usr/bin/postdrop",
        "openat",
        ("maildrop/883674.5178", "CREATE", "fd:01"),
        cwd="/var/spool/postfix",
    ) + event("postdrop", "/usr/bin/postdrop", "fchmod")
    assert judge(arch).unexpected == []
    elsewhere = event(
        "postdrop", "/usr/bin/postdrop", "openat", ("maildrop/x", "CREATE", "fd:01"), cwd="/etc"
    )
    assert judge(elsewhere).unexpected


def test_the_user_manager_clearing_generator_output_in_memory_is_disclosed():
    cleared = event(
        "systemd",
        SYSTEMD,
        "unlinkat",
        ("app-snap\\x2duserd\\x2dautostart@autostart.service", "DELETE", MEMORY),
    ) + event(
        "systemd", SYSTEMD, "unlinkat", ("xdg-desktop-autostart.target.wants", "DELETE", MEMORY)
    )
    verdict = judge(cleared)
    assert verdict.unexpected == [] and len(verdict.disclosed) == 2
    # On a disk, by another program, or something that isn't generator output: not excused.
    assert judge(event("systemd", SYSTEMD, "unlinkat", ("x.service", "DELETE", "fd:01"))).unexpected
    assert judge(event("evil", "/tmp/evil", "unlinkat", ("x.service", "DELETE", MEMORY))).unexpected
    assert judge(event("systemd", SYSTEMD, "unlinkat", ("passwd", "DELETE", MEMORY))).unexpected


def test_an_undisclosed_write_by_login_machinery_fails():
    verdict = judge(SESSION + event("sshd", SSHD, "openat", ("/etc/passwd", "NORMAL")))
    assert verdict.unexpected == ["sshd (/usr/sbin/sshd) openat /etc/passwd"]


def test_a_filename_with_spaces_is_read_whole():
    # Hex-encoded by audit; must not be mistaken for the disclosed /var/log/wtmp.
    verdict = judge(event("sshd", SSHD, "openat", ("/var/log/wtmp backup", "CREATE")))
    assert verdict.unexpected == ["sshd (/usr/sbin/sshd) openat /var/log/wtmp backup"]


def test_a_process_name_with_spaces_is_not_lost():
    worker = event("python worker", "/usr/bin/python3.12", "openat", ("/srv/x", "CREATE"))
    assert judge(worker).collector == ["python worker (/usr/bin/python3.12) openat /srv/x"]


def test_relative_symlink_destinations_are_resolved_and_judged():
    link = event(
        "sshd", SSHD, "symlinkat", ("target", "UNKNOWN"), ("evil", "CREATE"), cwd="/etc/cron.d"
    )
    assert judge(link).unexpected == ["sshd (/usr/sbin/sshd) symlinkat /etc/cron.d/evil"]


def test_pathless_permission_changes_count_only_from_the_session_manager():
    verdict = judge(SESSION + event("sshd", SSHD, "fchmod"))
    assert verdict.unexpected == ["sshd (/usr/sbin/sshd) fchmod (no path)"]


def titled(text, command):
    """An event with its PROCTITLE record: the command line, NUL-separated, hex-encoded."""
    serial = text.split("msg=audit(")[1].split(")")[0]
    title = command.replace(" ", "\0").encode().hex().upper()
    return text + f"type=PROCTITLE msg=audit({serial}): proctitle={title}\n"


COLLECTOR_COMMAND = "command: /usr/bin/sudo -n -ll -U scanner"


def test_arch_s_login_changes_on_open_files_are_disclosed_by_program_and_call():
    login = (
        event("sshd-session", "/usr/lib/ssh/sshd-session", "fchown")
        + event("sshd-session", "/usr/lib/ssh/sshd-session", "fsetxattr")
        + event("(sd-pam)", "/usr/lib/systemd/systemd-executor", "fsetxattr")
        + titled(event("sudo", "/usr/bin/sudo", "fsetxattr"), proof.LOGIN_SUDO)
    )
    verdict = judge(login)
    assert verdict.unexpected == [] and len(verdict.disclosed) == 4
    # The sudo the collector starts (its sudo rules) labels its connections to systemd's user
    # database the same way (Omarchy, traced 2026-12-18): that call, by that exact command line.
    listing = titled(event("sudo", "/usr/bin/sudo", "fsetxattr"), proof.COLLECTOR_SUDO)
    assert proof.COLLECTOR_SUDO == "/usr/bin/sudo -n -ll -U scanner"
    verdict = judge(listing)
    assert verdict.unexpected == [] and "systemd's user database" in verdict.disclosed[0]
    # Anything else by it is the collector's: not excused.
    assert judge(titled(event("sudo", "/usr/bin/sudo", "fchown"), proof.COLLECTOR_SUDO)).unexpected
    for other in ("sudo -n -ll -U scanner", "/usr/bin/sudo -n -ll -U root", "/usr/bin/sudo -l"):
        assert judge(titled(event("sudo", "/usr/bin/sudo", "fsetxattr"), other)).unexpected
    # The open file it changed, where the kernel records its type (a nameless PATH record):
    # a socket is accepted; a regular file never, and the report says which.
    stamp = listing.split("msg=audit(")[1].split(")")[0]

    def on(mode):
        return listing + f"type=PATH msg=audit({stamp}): item=0 name=(null) mode={mode}\n"

    assert judge(on("0140777")).unexpected == []
    [line] = judge(on("0100644")).unexpected
    assert "open file's mode 0100644" in line and COLLECTOR_COMMAND in line
    assert judge(event("sudo", "/usr/bin/sudo", "fsetxattr")).unexpected  # no command line
    # Another call by the same programs, or the same call by another: not excused.
    assert judge(event("sudo", "/usr/bin/sudo", "fchown")).unexpected
    assert judge(event("x", "/tmp/x", "fsetxattr")).unexpected


def test_dot_dot_cannot_climb_out_of_a_disclosed_prefix():
    escape = event("sshd", SSHD, "openat", ("../../../etc/passwd", "CREATE"), cwd="/run/user/1000")
    assert judge(escape).unexpected == [
        "sshd (/usr/sbin/sshd) openat /run/user/1000/../../../etc/passwd"
    ]


def test_audit_rule_changes_are_not_events():
    rule_added = (
        "type=CONFIG_CHANGE msg=audit(1792968000.500:500): auid=0 ses=1 op=add_rule"
        ' key="cc-write" list=4 res=1\n'
    )
    assert judge(rule_added + SESSION).unexpected == []


def test_sigterm_cancels_the_task_so_cleanup_runs():
    cleaned = []

    async def job():
        proof._cancel_on_sigterm()
        try:
            os.kill(os.getpid(), signal.SIGTERM)
            await asyncio.sleep(5)
        except asyncio.CancelledError:
            cleaned.append(True)
            raise
        finally:
            asyncio.get_running_loop().remove_signal_handler(signal.SIGTERM)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(job())
    assert cleaned == [True]


def test_an_event_without_its_syscall_record_is_an_error():
    orphan = 'type=PATH msg=audit(1792968000.999:999): item=0 name="/etc/x" nametype=CREATE\n'
    with pytest.raises(ValueError, match="no SYSCALL record"):
        proof.parse_audit(orphan, SYSCALLS)


def test_no_events_parse_to_nothing():
    assert proof.parse_audit("<no matches>\n", SYSCALLS) == []


async def test_cancelling_during_creation_still_deletes_the_server():
    deleted = []

    class SlowApi:
        def create(self, *args, **more):
            time.sleep(0.3)  # the request is already on its way
            return {"id": 42, "label": "cc-test-x"}

        def delete(self, linode_id):
            deleted.append(linode_id)

    task = asyncio.ensure_future(proof._create_server(SlowApi(), "a", "b", "c", "d"))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert deleted == [42]


def test_the_user_managers_placeholders_and_generators_are_disclosed():
    """systemd 256+: at login the user manager makes its placeholder nodes
    through a directory handle (bare names, on the runtime area's tmpfs),
    and the user-unit generators link units into their output directory."""
    generator = "/usr/lib/systemd/user-generators/systemd-xdg-autostart-generator"
    text = "".join(
        [
            event("systemd", SYSTEMD, "mkdirat", ("inaccessible", "CREATE", MEMORY), cwd="/"),
            event("systemd", SYSTEMD, "mknodat", ("chr", "CREATE", MEMORY), cwd="/"),
            event("systemd", SYSTEMD, "linkat", ("", "CREATE", MEMORY), cwd="/"),
            # Ubuntu 26.04: an unnamed file linked into the runtime area.
            event(
                "systemd",
                SYSTEMD,
                "linkat",
                ("", "NORMAL", MEMORY),
                ("/run/user/1000/systemd/inaccessible/reg", "CREATE", MEMORY),
                cwd="/",
            ),
            event(
                "systemd-xdg-aut",
                generator,
                "symlinkat",
                ("/x.desktop", "UNKNOWN"),
                ("../app-x@autostart.service", "CREATE", MEMORY),
                cwd="/",
            ),
        ]
    )
    verdict = judge(text)
    assert verdict.unexpected == [] and len(verdict.disclosed) == 5  # one linkat / twice


def test_placeholders_and_generators_excuse_nothing_on_a_disk():
    generator = "/usr/lib/systemd/user-generators/x"
    verdict = judge(
        # The names, but absolute (a real /sock in /), or on a disk.
        event("systemd", SYSTEMD, "mknodat", ("/sock", "CREATE", MEMORY), cwd="/")
        + event("systemd", SYSTEMD, "mkdirat", ("dir", "CREATE", DISK), cwd="/")
        # A generator's link anywhere but its in-memory output.
        + event("x", generator, "symlinkat", ("t", "UNKNOWN"), ("/etc/cron.d/evil", "CREATE", DISK))
        + event("x", generator, "symlinkat", ("t", "UNKNOWN"), ("evil", "CREATE", DISK), cwd="/")
        # A relative name joined to a runtime-area cwd but written on a disk
        # (through an /etc directory handle).
        + event("sshd", SSHD, "openat", ("passwd", "CREATE", DISK), cwd="/run/user/1000")
    )
    assert sorted(verdict.unexpected) == [
        "sshd (/usr/sbin/sshd) openat /run/user/1000/passwd",
        "systemd (/usr/lib/systemd/systemd) mkdirat /dir",
        "systemd (/usr/lib/systemd/systemd) mknodat /sock",
        "x (/usr/lib/systemd/user-generators/x) symlinkat /etc/cron.d/evil",
        "x (/usr/lib/systemd/user-generators/x) symlinkat /evil",
    ]


def test_the_end_of_run_sweep_deletes_only_this_runs_servers():
    class Fake:
        deleted = []

        def tagged(self):
            mine = proof.run_label("rocky9")
            return [
                {"id": 1, "label": mine},
                {"id": 2, "label": mine + "x"},  # also this run's (same prefix)
                {"id": 3, "label": "cc-test-zzzzzz-rocky9-ab12"},  # another run's
            ]

        def delete(self, linode_id):
            if linode_id == 1:
                raise RuntimeError("404: already gone")
            self.deleted.append(linode_id)

    api = Fake()
    proof.sweep_run(api)
    assert api.deleted == [2]  # the failed delete didn't stop it; run 3 untouched


def test_placeholder_names_are_accepted_from_the_session_manager_only():
    verdict = judge(
        event("sshd", SSHD, "mknodat", ("chr", "CREATE", MEMORY), cwd="/")
        + event("systemd", SYSTEMD, "mknodat", ("evil", "CREATE", MEMORY), cwd="/")
        + event("systemd", SYSTEMD, "openat", ("dir", "CREATE", DISK), cwd="/")
    )
    assert verdict.unexpected == [
        "sshd (/usr/sbin/sshd) mknodat /chr",
        "systemd (/usr/lib/systemd/systemd) mknodat /evil",
        "systemd (/usr/lib/systemd/systemd) openat /dir",
    ]
    collector = event("python3", "/usr/bin/python3", "mknodat", ("chr", "CREATE"), cwd="/")
    assert judge(collector).collector == ["python3 (/usr/bin/python3) mknodat /chr"]


def test_systemd_opening_its_control_group_s_files_again_is_known_by_their_device():
    """systemd 263 opens its pressure files again with an empty name (Arch, 2026-12-26)."""
    cgroup = "00:1e"

    def opened(*paths, comm="(systemd)", exe=SYSTEMD, call="openat", mode="0100644"):
        text = event(comm, exe, call, *paths, cwd="/")
        text = text.replace(" nametype=", f" mode={mode} nametype=")
        return judge(text, {MEMORY, cgroup}, {cgroup})

    again = opened(("", "NORMAL", cgroup))
    assert again.unexpected == [] and proof.REOPENED in again.disclosed[0]
    for other in (
        opened(("", "NORMAL", DISK)),
        opened(("", "NORMAL", MEMORY)),  # in memory, but not a control group's
        opened(("", "NORMAL")),  # no device told
        opened(("x", "NORMAL", cgroup)),
        opened(("", "CREATE", cgroup)),
        opened(("", "NORMAL", cgroup), mode="060660"),  # a disk's own device node
        opened(("", "NORMAL", cgroup), call="unlinkat"),
        opened(("", "NORMAL", cgroup), exe=SSHD),
        # Beside another record: one of them is on the disk.
        opened(("", "NORMAL", DISK), ("", "NORMAL", cgroup)),
        opened(("", "NORMAL", DISK), ("", "PARENT", cgroup)),
        opened(("/", "NORMAL", DISK), ("", "NORMAL", cgroup)),
    ):
        assert other.unexpected, other
    nowhere = judge(event("(systemd)", SYSTEMD, "openat", ("", "NORMAL", cgroup), cwd="/"))
    assert nowhere.unexpected  # no mount table: no control groups known
    mounts = "30 1 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n25 1 0:42 / /run rw - tmpfs tmpfs"
    assert proof.devices_of(mounts) == {MEMORY, cgroup}
    assert proof.devices_of(mounts, proof.CONTROL_GROUPS) == {cgroup}


def test_an_unknown_write_says_what_tells_a_file_in_memory_from_one_on_disk():
    line = event("x", "/usr/bin/x", "openat", ("", "NORMAL", DISK), cwd="/").replace(
        " auid=1000", " a0=9 a1=7f a2=4080902 a3=0 pid=7 ppid=1 auid=1000"
    )
    [said] = judge(line).unexpected
    assert "names: '' NORMAL on fd:01" in said and "arguments 9 7f 4080902 0" in said


def test_what_a_failed_command_said_is_printed_and_kept_out_of_the_result(capsys):
    """The result's error reaches docs/scoring.md, which is public."""
    exc = proof.asyncssh.ProcessError(
        env=None, command="set -eu\nfalse", subsystem=None, exit_status=1, exit_signal=None,
        returncode=1, stdout="", stderr="no\nroom",
    )  # fmt: skip
    for said, shown in (
        ("no\nroom", "no room"),
        (b"no\xff room", "no\ufffd room"),
        ("", "nothing"),
    ):
        exc.stderr = said
        assert proof.broke("arch", exc) == f"ProcessError: {exc}" and "room" not in str(exc)
        assert capsys.readouterr().out == f"arch: broke off: 'set -eu false' said: {shown}\n"
    assert proof.broke("arch", ValueError("x")) == "ValueError: x"
    assert capsys.readouterr().out == ""
    try:
        list(zip([1], [], strict=True))
    except ValueError as exc:  # its text names no place: where it was raised is printed
        assert proof.broke("arch", exc).startswith("ValueError: zip()")
    assert "arch: broke off in test_readonly_proof.py:" in capsys.readouterr().out
    try:
        json.loads("{")  # raised deep in a library: our own line is said as well
    except ValueError as exc:
        proof.broke("arch", exc)
    said = capsys.readouterr().out.splitlines()
    assert "test_readonly_proof.py:" in said[0] and "decoder.py:" in said[-1] and len(said) == 2


class Server:
    """What `asyncssh.connect` gives, answering the last state's script with `answer`."""

    def __init__(self, answer):
        self.answer = answer

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc):
        return False

    async def run(self, command, **kwargs):
        assert kwargs["errors"] == "replace" and kwargs["timeout"] <= 60
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def told(monkeypatch, tmp_path, capsys, answer, node=None):
    monkeypatch.setattr(proof.asyncssh, "connect", lambda *_a, **_k: Server(answer))
    node = {"ipv4": ["192.0.2.1"]} if node is None else node
    asyncio.run(proof.last_state("arch", node, tmp_path / "known", None))
    return capsys.readouterr().out.splitlines()


def test_a_server_too_slow_to_finish_still_says_what_it_had(tmp_path, monkeypatch, capsys):
    done = {"env": None, "command": "sh", "subsystem": None, "exit_signal": None,
            "returncode": None, "stderr": ""}  # fmt: skip
    whole = proof.asyncssh.SSHCompletedProcess(**done, exit_status=0, stdout="== uptime\n up")
    said = ["arch: last state: == uptime", "arch: last state:  up"]
    assert told(monkeypatch, tmp_path, capsys, whole) == said
    slow = proof.asyncssh.TimeoutError(**done, exit_status=None, stdout="== uptime\n up")
    [*lines, cut] = told(monkeypatch, tmp_path, capsys, slow)
    assert lines == said and "cut short, no more came in 60 seconds" in cut
    lost = proof.asyncssh.SSHCompletedProcess(**done, exit_status=None, stdout="== uptime\n up")
    [*lines, cut] = told(monkeypatch, tmp_path, capsys, lost)
    assert lines == said and "the connection was lost" in cut
    for answer, node in ((OSError("no route"), None), (whole, {})):  # {}: no address yet
        [cut] = told(monkeypatch, tmp_path, capsys, answer, node)
        assert "it couldn't be read" in cut


class Hangs:
    async def __aenter__(self):
        await asyncio.Event().wait()

    async def __aexit__(self, *_exc):
        return False


@pytest.mark.parametrize("name", ["readonly_proof", "detection_proof", "deploy_day_proof"])
@pytest.mark.parametrize("ends", ["at its limit", "cancelled"])
def test_a_proof_that_breaks_off_asks_its_server_and_deletes_it(
    name, ends, tmp_path, monkeypatch, capsys
):
    monkeypatch.syspath_prepend(str(Path(__file__).parent / "integration"))
    module = importlib.import_module(name)
    used = module if name == "readonly_proof" else module.proof
    run = getattr(module, "detect" if name == "detection_proof" else "prove")

    class Api(Linodes):
        def create(self, label, *_args, **_kwargs):
            return {"id": label, "status": "running", "ipv4": ["192.0.2.1"]}

    async def never_up(*_args, **_kwargs):
        raise OSError("never came up")

    asked = []

    def connect(address, **_kwargs):
        asked.append(address)
        return Hangs()

    monkeypatch.setattr(used, "wait_for_ssh", never_up)
    monkeypatch.setattr(used.asyncssh, "connect", connect)
    if ends == "at its limit":
        monkeypatch.setattr(used, "LAST_STATE_CONNECT", 0.05)
        monkeypatch.setattr(used, "LAST_STATE_WAIT", 0.05)
    api = Api()

    async def going():
        task = asyncio.ensure_future(run(api, "rocky9", "us-sea", False, tmp_path))
        while not asked and not task.done():
            await asyncio.sleep(0.01)
        if ends == "cancelled":
            task.cancel()
        [result] = await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), 5)
        return result

    result = asyncio.run(going())
    assert asked == ["192.0.2.1"] and len(api.deleted) == 1
    if ends == "at its limit":
        assert result.error == "OSError: never came up"
        assert "last state: cut short, it couldn't be read: TimeoutError" in capsys.readouterr().out
    else:
        assert isinstance(result, asyncio.CancelledError)


def test_the_last_state_script_runs_to_its_end():
    said = subprocess.run(  # noqa: S603
        ["/bin/sh", "-s"], input=proof.LAST_STATE + "say echo from 192.0.2.7 port 9\n",
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "SSH_CLIENT": "192.0.2.7 9 22"},
    )  # fmt: skip
    assert said.returncode == 0 and said.stdout.endswith("from (this side) port 9\n")
    assert "== uptime" in said.stdout and "== journalctl -b --no-pager -q -u sshd" in said.stdout


def test_in_memory_comes_from_the_mount_table_not_the_device_number():
    mountinfo = "\n".join(
        [
            "25 1 0:22 / /run rw - tmpfs tmpfs rw",
            "26 25 0:42 / /run/user/1000 rw - tmpfs tmpfs rw",
            "27 1 0:31 / / rw - btrfs /dev/vda2 rw",  # anonymous device, on disk
            "28 1 253:1 / /boot rw - xfs /dev/vda1 rw",
        ]
    )
    memory = proof.devices_of(mountinfo)
    assert memory == {"00:16", "00:2a"}
    btrfs = event("systemd", SYSTEMD, "mknodat", ("chr", "CREATE", "00:1f"), cwd="/")
    assert judge(btrfs, memory).unexpected == ["systemd (/usr/lib/systemd/systemd) mknodat /chr"]
    # Without a mount table nothing is in memory: relative names aren't excused.
    tmpfs = event("systemd", SYSTEMD, "mknodat", ("chr", "CREATE", MEMORY), cwd="/")
    assert judge(tmpfs, set()).unexpected == ["systemd (/usr/lib/systemd/systemd) mknodat /chr"]


# --- the setup's container, and what it says when it couldn't start one ---------------------


def docker_step(tmp_path, apt_ends: int):
    """SETUP's ufw-and-Docker part, run here with stand-ins for the commands it calls."""
    import re
    import subprocess

    # ufw turned on (Ubuntu's and Omarchy's), then Docker (Ubuntu's, where apt-get is).
    part = re.search(
        r"^if command -v ufw .*?^fi\nif command -v ufw .*?^fi$",
        proof.SETUP,
        re.DOTALL | re.MULTILINE,
    ).group(0)
    tools = tmp_path / "bin"
    tools.mkdir()
    calls = tmp_path / "calls"
    for name in ("ufw", "systemctl", "docker", "apt-get"):
        ends = apt_ends if name == "apt-get" else 0
        said = "E: containerd: Connection timed out [IP: 2600:3c01::f03c 80]" if ends else ""
        (tools / name).write_text(
            f'#!/bin/sh\necho "{name} $*" >> "{calls}"\n'
            f'[ -z "{said}" ] || echo "{said}" >&2\nexit {ends}\n'
        )
        (tools / name).chmod(0o755)
    done = subprocess.run(
        ["bash", "--norc", "--noprofile", "-eu", "-c", part],  # noqa: S607
        env={"PATH": f"{tools}:/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return done, calls.read_text().splitlines()


def test_the_setups_docker_is_fetched_over_ipv4_and_tried_again(tmp_path):
    done, calls = docker_step(tmp_path, 0)
    assert done.returncode == 0 and done.stderr == "" and done.stdout == ""
    fetch = next(line for line in calls if line.startswith("apt-get"))
    assert "-o Acquire::ForceIPv4=true -o Acquire::Retries=3 install -y -qq docker.io" in fetch
    assert calls[-1] == "docker run -d --name cc-proof-web docker.io/library/nginx:alpine"


def test_a_container_that_couldnt_start_says_why_and_the_setup_goes_on(tmp_path, capsys):
    done, calls = docker_step(tmp_path, 100)
    assert done.returncode == 0  # the proofs that don't need the container still run
    assert not any(line.startswith(("systemctl", "docker")) for line in calls)
    notes = proof.setup_notes(done.stderr)
    assert notes == [
        "proof setup: Docker not started",
        "proof setup:   E: containerd: Connection timed out [IP: 2600:3c01::f03c 80]",
    ]

    class Conn:
        async def run(self, script, check, timeout):
            assert check and script == "the setup"
            return type("Done", (), {"stderr": done.stderr})

    asyncio.run(proof.set_up(Conn(), "the setup", "ubuntu24.04"))
    assert capsys.readouterr().out.splitlines() == [f"ubuntu24.04: {note}" for note in notes]
    assert proof.setup_notes(None) == [] and proof.setup_notes(b"proof setup: x\nother\n") == [
        "proof setup: x"
    ]


def test_a_podman_container_that_couldnt_start_says_why_too(tmp_path):
    import re
    import subprocess

    part = re.search(
        r"^if ! command -v apt-get .*?^fi$", proof.SETUP, re.DOTALL | re.MULTILINE
    ).group(0)
    import shutil

    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("tail", "sed"):  # what the step uses, and nothing else this machine has (apt-get)
        (tools / name).symlink_to(shutil.which(name))
    (tools / "dnf").write_text("#!/bin/sh\necho 'Error: Failed to download metadata' >&2\nexit 1\n")
    (tools / "dnf").chmod(0o755)
    done = subprocess.run(  # noqa: S603
        [shutil.which("bash"), "--norc", "--noprofile", "-eu", "-c", part],
        env={"PATH": str(tools)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0
    assert proof.setup_notes(done.stderr) == [
        "proof setup: Podman container not started",
        "proof setup:   Error: Failed to download metadata",
    ]


def test_the_setup_script_is_shell_that_parses():
    import subprocess

    done = subprocess.run(
        ["bash", "-n"],  # noqa: S607
        input=proof.SETUP,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr


def test_a_failed_setup_says_its_last_lines_and_the_failing_command(capsys):
    import subprocess

    import asyncssh

    # The trap names the command that stopped the setup.
    head = proof.SETUP.split("\n")[1:4]
    for body, line in ((["true", "false"], 5), (["f() { true; false; }", "f"], 4)):
        # The second fails inside a function, as `again` does when its last try fails.
        done = subprocess.run(
            ["bash", "--norc", "--noprofile", "-c", "\n".join([*head, *body, "echo never"])],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 1 and "never" not in done.stdout
        assert done.stderr.count("proof setup: failed") == 1
        assert f"proof setup: failed (status 1) at line {line}: false" in done.stderr

    class Conn:
        async def run(self, *args, **kwargs):
            raise asyncssh.ProcessError(
                None, "setup", None, 1, None, 1, "", "a\n" * 20 + "pacman: error\n"
            )

    with pytest.raises(asyncssh.ProcessError):
        asyncio.run(proof.set_up(Conn(), "the setup", "arch"))
    printed = capsys.readouterr().out.splitlines()
    assert len(printed) == 15 and printed[-1] == "arch: setup said: pacman: error"


def test_arch_s_setup_tries_pacman_again_from_arch_s_own_mirror(tmp_path):
    import re
    import shutil
    import subprocess

    # The Arch block alone, with a pacman that times out twice and a mirrorlist of one.
    block = re.search(r"^if command -v pacman .*?^fi$", proof.SETUP, re.DOTALL | re.MULTILINE)[0]
    mirrors = tmp_path / "mirrorlist"
    mirrors.write_text("Server = https://mirrors.kernel.org/archlinux/$repo/os/$arch\n")
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("sed", "grep", "cat", "mv"):
        (tools / name).symlink_to(shutil.which(name))
    calls = tmp_path / "calls"
    fakes = {
        # Fails its first two upgrades, as a mirror timing out would.
        "pacman": f'echo "pacman $*" >> {calls}\n'
        f'case "$*" in *-Su*) [ "$(grep -c -- -Su {calls})" -ge 3 ] || exit 1;; esac\n',
        "sleep": "",
        "systemctl": "",
        "pacman-key": "",
    }
    for name, body in fakes.items():
        (tools / name).write_text("#!/bin/sh\n" + body)
        (tools / name).chmod(0o755)
    script = block.replace("/etc/pacman.d/mirrorlist", str(mirrors)).replace(
        "/etc/pacman.d/gnupg/pubring.gpg", str(mirrors)
    )
    done = subprocess.run(  # noqa: S603
        [shutil.which("bash"), "--norc", "--noprofile", "-eu", "-c", script],
        env={"PATH": str(tools)},
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    first, *rest = mirrors.read_text().splitlines()
    assert first == "Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch"
    assert rest == ["Server = https://mirrors.kernel.org/archlinux/$repo/os/$arch"]
    upgrades = [c for c in calls.read_text().splitlines() if "-Su" in c]
    assert len(upgrades) == 3 and "--ignore linux,linux-lts,linux-firmware*" in upgrades[0]


# --- Omarchy: an Arch server turned into Omarchy as Omarchy's ISO does it (plan A.6) ----------


def test_omarchy_is_an_arch_server_and_its_setup_comes_after_arch_s_packages():
    assert proof.IMAGES["omarchy"] == "linode/arch"
    setup = proof.setup_script("omarchy", "192.0.2.7", "ssh-ed25519 AAAAscanner")
    assert "{" + "omarchy" not in setup and "{controller}" not in setup
    assert 'from="192.0.2.7"' in setup and "ssh-ed25519 AAAAscanner" in setup
    # After Arch's packages (the `again` helper and an up-to-date system), before the scanner.
    arch_packages = setup.index("podman curl >/dev/null")
    omarchy = setup.index("omarchy-apply-system --install-user owner --first-install")
    assert arch_packages < omarchy < setup.index("useradd --create-home --shell /bin/sh")
    # Omarchy's key is the one the checker pins, trusted locally: nothing fetched unchecked.
    keys = proof.Path(proof.__file__).resolve().parents[2] / "checker" / "verify" / "keys"
    assert (keys / "omarchy.asc").read_text().strip() in setup
    for fingerprint in (keys / "omarchy.txt").read_text().split():
        assert fingerprint in setup.split("for fingerprint in ", 1)[1].split(";", 1)[0]
    assert "--first-install" in setup.split("omarchy-provision-user", 1)[1].split("\n", 1)[0]


def test_the_other_distributions_setup_has_no_omarchy_in_it():
    for distro in ("arch", "ubuntu24.04", "rocky9"):
        setup = proof.setup_script(distro, "192.0.2.7", "k")
        assert "omarchy-apply-system" not in setup and "pkgs.omarchy.org" not in setup
        assert setup == proof.SETUP.replace("# {omarchy}\n", "").replace(
            "{controller}", "192.0.2.7"
        ).replace("{scanner_key}", "k")


def test_omarchy_s_setup_puts_its_repository_first_and_takes_its_lists(tmp_path):
    import re
    import subprocess

    conf = tmp_path / "pacman.conf"
    conf.write_text("[options]\nSigLevel = Required\n#[core-testing]\n[core]\nInclude = m\n")
    [edit] = re.findall(r"^sed -i '0,.*?/etc/pacman.conf$", proof.OMARCHY_SETUP, re.M | re.S)
    done = subprocess.run(
        ["bash", "-euc", edit.replace("/etc/pacman.conf", str(conf))],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert conf.read_text().splitlines()[3:7] == [
        "[omarchy]",
        "Server = https://pkgs.omarchy.org/stable/$arch",
        "",
        "[core]",
    ]
    lists = tmp_path / "base.packages"
    lists.write_text("# a comment\nhyprland\n\n   \n  # indented\nwaybar\n")
    [pick] = re.findall(r"grep -hv '[^']*'", proof.OMARCHY_SETUP)
    done = subprocess.run(
        ["bash", "-euc", f"{pick} {lists}"],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.stdout.split() == ["hyprland", "waybar"]


def test_omarchy_s_setup_has_longer_and_its_mirror_and_services_after_omarchy_s_steps():
    assert proof.setup_timeout("omarchy") == 3600 and proof.setup_timeout("arch") == 1800
    setup = proof.setup_script("omarchy", "192.0.2.7", "k")
    apply = setup.index("omarchy-apply-system")
    # Omarchy's own copy of Arch from the first upgrade on, and never Arch's live mirror after
    # it: Omarchy's packages are built against that copy (the first run, 2026-12-18).
    assert setup.startswith(f"ARCH_MIRROR='{proof.OMARCHY_ARCH_MIRROR}'\n")
    assert "geo.mirror.pkgbuild.com" not in setup[apply:]
    assert setup.index("docker.socket", apply) > apply  # the detection proof's container
    assert "disable --now limine-snapper-sync.service" in setup
    assert "tail -n 40 /var/log/omarchy-install.log" in setup


def test_the_setup_s_first_mirror_is_omarchy_s_only_on_omarchy():
    import re
    import subprocess

    [pick] = re.findall(r"^    mirror=.*$", proof.SETUP, re.M)
    for distro, server in (
        ("arch", "https://geo.mirror.pkgbuild.com/$repo/os/$arch"),
        ("omarchy", proof.OMARCHY_ARCH_MIRROR),
    ):
        head = proof.setup_script(distro, "192.0.2.7", "k").split("\n", 1)[0]
        prefix = head + "\n" if head.startswith("ARCH_MIRROR=") else ""
        done = subprocess.run(
            ["bash", "-euc", f'{prefix}{pick}\necho "$mirror"'],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.stdout.strip() == server, done.stderr


def test_omarchy_s_mirror_list_is_its_copy_of_arch_alone_and_matches_it(tmp_path):
    import re
    import subprocess

    [block] = re.findall(r"^    list=/etc/pacman.d/mirrorlist.*?^    fi$", proof.SETUP, re.M | re.S)
    for distro, expected in (
        ("arch", ["Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch", "Server = old"]),
        ("omarchy", [f"Server = {proof.OMARCHY_ARCH_MIRROR}"]),
    ):
        mirrors = tmp_path / f"{distro}-mirrorlist"
        mirrors.write_text("Server = old\n")
        head = proof.setup_script(distro, "192.0.2.7", "k").split("\n", 1)[0]
        prefix = head + "\n" if head.startswith("ARCH_MIRROR=") else ""
        [pick] = re.findall(r"^    mirror=.*$", proof.SETUP, re.M)
        script = prefix + pick + "\n" + block.replace("/etc/pacman.d/mirrorlist", str(mirrors))
        done = subprocess.run(
            ["bash", "-euc", script],  # noqa: S607
            capture_output=True,
            text=True,
            check=False,  # noqa: S607
        )
        assert done.returncode == 0, done.stderr
        assert mirrors.read_text().splitlines() == expected
    # -uu on Omarchy only: the image's newer packages go back to Omarchy's copy of Arch.
    assert "pacman -Su${ARCH_MIRROR:+u} " in proof.SETUP
    setup = proof.setup_script("omarchy", "192.0.2.7", "k")
    assert setup.index("again pacman -Sy --noconfirm >/dev/null") > setup.index(
        "omarchy-apply-system"
    )


def test_a_write_the_proof_doesn_t_know_says_which_command_made_it():
    event = {
        "syscall": "fsetxattr",
        "comm": "sudo",
        "exe": "/usr/bin/sudo",
        "cwd": "/",
        "proctitle": "sudo -n -ll -U scanner",
        "pid": "812",
        "ppid": "790",
        "paths": [],
    }
    verdict = proof.classify([event])
    assert verdict.unexpected == [
        "sudo (/usr/bin/sudo) fsetxattr (no path)"
        " [command: sudo -n -ll -U scanner; pid 812, parent 790]"
    ]
    # The login's own sudo is still login machinery.
    login = {**event, "proctitle": proof.LOGIN_SUDO}
    assert proof.classify([login]).unexpected == []
    raw = (
        "type=SYSCALL msg=audit(1.0:7): arch=c000003e syscall=190 success=yes exit=0 a0=3 "
        'ppid=790 pid=812 auid=1001 uid=0 comm="sudo" exe="/usr/bin/sudo" key="cc-write"\n'
        "type=PROCTITLE msg=audit(1.0:7): proctitle=7375646F002D6E\n"
    )
    [parsed] = proof.parse_audit(raw, {("c000003e", "190"): "fsetxattr"})
    assert (parsed["pid"], parsed["ppid"], parsed["proctitle"]) == ("812", "790", "sudo -n")


def test_a_redirect_from_the_api_isnt_followed_so_the_token_goes_nowhere_else(monkeypatch):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    asked = []

    class Moved(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.append(self.path)
            self.send_response(302 if self.path == "/v4/account" else 200)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Moved)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(proof, "API", f"http://127.0.0.1:{server.server_port}/v4")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    try:
        assert proof.Linode("token").call("GET", "/regions") == {}
        with pytest.raises(RuntimeError, match="302"):
            proof.Linode("token").call("GET", "/account")
    finally:
        server.shutdown()
        server.server_close()
    assert asked == ["/v4/regions", "/v4/account"]


@dataclasses.dataclass
class Tried:
    error: str | None = None
    found: tuple = ()

    def failures(self):
        return self.found


class Linodes:
    """Its API, out of reach the first times it's asked."""

    def __init__(self, unreachable=0, left=()):
        self.unreachable, self.asked, self.deleted = unreachable, 0, []
        self.left = [{"id": label, "label": label} for label in left]

    def tagged(self):
        self.asked += 1
        if self.asked <= self.unreachable:
            raise OSError("no route")
        return self.left

    def delete(self, linode_id):
        self.deleted.append(linode_id)


def second_try(tmp_path, monkeypatch, outcomes, api=None, keep=False):
    """What came of these outcomes, one per try, and the folder each try had."""
    folders = []

    async def attempt(api, distro, region, keep, work, golden):
        assert (distro, region, golden, work.is_dir()) == ("arch", "us-sea", "golden", True)
        folders.append(work)
        outcome = outcomes[len(folders) - 1]
        return outcome if isinstance(outcome, Tried) else Tried(outcome)

    async def no_wait(seconds):
        pass

    monkeypatch.setattr(proof.asyncio, "sleep", no_wait)
    api = api or Linodes()
    run = proof.with_a_second_try(attempt, api, "arch", "us-sea", keep, tmp_path, "golden")
    return asyncio.run(run).error, folders


def test_a_proof_that_broke_off_is_tried_once_more_when_linode_answers(tmp_path, monkeypatch):
    api = Linodes(unreachable=3)
    error, folders = second_try(tmp_path, monkeypatch, ["connection lost", None], api)
    assert error is None and api.asked == 4
    assert folders == [tmp_path, tmp_path / "arch-again"]


def test_the_first_try_s_server_goes_before_the_second_and_no_other(tmp_path, monkeypatch):
    mine = proof.run_label("arch")
    others = [proof.run_label("omarchy"), f"{proof.LABEL_PREFIX}abcdef-arch-1234"]
    api = Linodes(left=[mine, *others])
    second_try(tmp_path, monkeypatch, ["lost", None], api)
    assert api.deleted == [mine]


def test_why_the_first_try_broke_off_is_said_on_one_line(tmp_path, monkeypatch, capsys):
    second_try(tmp_path, monkeypatch, ["it said:\n  no\n  more", None])
    [_, line] = capsys.readouterr().out.splitlines()
    assert (
        line.startswith("arch: ") and proof.SECOND_TRY in line and line.endswith("it said: no more")
    )


def test_a_proof_is_not_tried_a_third_time(tmp_path, monkeypatch):
    error, folders = second_try(tmp_path, monkeypatch, ["lost", "lost again", None])
    assert error == "lost again" and len(folders) == 2


def test_one_that_ran_to_its_end_or_is_kept_has_no_second_try(tmp_path, monkeypatch):
    assert len(second_try(tmp_path, monkeypatch, [None])[1]) == 1
    assert len(second_try(tmp_path, monkeypatch, ["lost"], keep=True)[1]) == 1
    monkeypatch.setattr(proof, "REACH_AGAIN", -1)
    assert second_try(tmp_path, monkeypatch, ["lost"], Linodes(unreachable=9)) == (
        "lost",
        [tmp_path],
    )


def test_omarchy_s_server_has_room_for_its_packages(monkeypatch):
    sent = []
    api = proof.Linode("t")
    monkeypatch.setattr(api, "call", lambda method, path, body: sent.append(body["type"]))
    for distro in ("arch", "omarchy"):
        size = proof.SIZES.get(distro, proof.NANODE)
        asyncio.run(proof._create_server(api, "label", "image", "region", "key", size=size))
    assert sent == ["g6-nanode-1", "g6-standard-1"]


def test_a_second_try_never_replaces_a_failure_already_found(tmp_path, monkeypatch, capsys):
    first = Tried("lost", ("the collector wrote: x openat /etc/x",))
    error, folders = second_try(tmp_path, monkeypatch, [first, None])
    assert error == "lost" and len(folders) == 1
    said = capsys.readouterr().out.splitlines()[-1]
    assert proof.NO_SECOND_TRY in said and "the collector wrote: x openat /etc/x" in said


def test_what_each_proof_had_found_wrong_before_it_broke_off():
    assert proof.Result("arch").failures() == []
    wrote = proof.Result("arch", audit=proof.Verdict(collector=["x"], unexpected=["y"]))
    assert wrote.failures() == ["the collector wrote: x", "unexpected write: y"]
    assert proof.Result("arch", checks_failed=["c"], mail_leaks=["m"]).failures() == [
        "left the server unmasked: m",
        "c",
    ]
    scored = [proof.Result("arch", band=band, missing=["m"]) for band in ("Low", "High")]
    assert [r.failures() for r in scored] == [
        ["not collected: m"],
        ["scored High", "not collected: m"],
    ]


def run_all(tmp_path, monkeypatch, api):
    """`prove_all` over two systems whose servers can't be deleted by the proof itself."""

    async def attempt(api, distro, region, keep, work):
        api.nodes.append({"id": distro, "label": proof.run_label(distro)})
        return proof.Result(distro, passed=True)

    async def no_wait(seconds):
        pass

    monkeypatch.setattr(proof.asyncio, "sleep", no_wait)
    monkeypatch.setattr(proof, "linode_token", lambda: "t")
    monkeypatch.setattr(proof, "Linode", lambda token: api)
    monkeypatch.setattr(proof, "sweep", lambda api: api.tagged())
    out = tmp_path / "out.json"
    args = argparse.Namespace(distro=["arch", "rocky9"], region="r", keep=False, json=out)
    results = asyncio.run(proof.prove_all(attempt, args, "cc-test-"))
    assert [r.distro for r in results] == ["arch", "rocky9"]
    assert [r["passed"] for r in json.loads(out.read_text())] == [True, True]


class Flaky:
    """Linode, out of reach for the calls numbered in `down` (all from the first, for None)."""

    def __init__(self, down):
        self.down, self.calls, self.nodes = down, 0, []

    def answer(self):
        self.calls += 1
        if (self.down is None and self.nodes) or self.calls in (self.down or ()):
            raise OSError("no route")

    def tagged(self):
        self.answer()
        return list(self.nodes)

    def delete(self, linode_id):
        self.answer()
        self.nodes = [n for n in self.nodes if n["id"] != linode_id]

    def stackscripts(self):
        return []


# Each call of a run without an outage: the first sweep, the last one's list, its two deletes.
@pytest.mark.parametrize("down", [(), (1, 2), (2, 3), (3,), (4,), (3, 4, 5)])
def test_an_outage_at_either_end_loses_no_result_and_no_server(tmp_path, monkeypatch, down):
    api = Flaky(down)
    run_all(tmp_path, monkeypatch, api)
    assert api.nodes == []


def test_servers_that_could_not_be_deleted_are_named_loudly(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(proof, "REACH_AGAIN", 0.05)
    run_all(tmp_path, monkeypatch, Flaky(None))  # the results are there all the same
    last = capsys.readouterr().out.splitlines()[-1]
    assert last.startswith(proof.LEFT_RUNNING) and f"{proof.LABEL_PREFIX}{proof.RUN}-" in last


def test_stopping_the_last_sweep_while_it_waits_names_the_servers_too(monkeypatch, capsys):
    async def job():
        sweeping = asyncio.ensure_future(proof.sweep_up(Flaky(range(1, 99))))
        await asyncio.sleep(0.1)
        sweeping.cancel()
        with pytest.raises(asyncio.CancelledError):
            await sweeping

    asyncio.run(job())
    waiting, last = capsys.readouterr().out.splitlines()
    assert waiting.startswith("waiting up to 15 minutes") and last.startswith(proof.LEFT_RUNNING)


def test_a_delete_refused_for_now_is_tried_again(monkeypatch):
    class Busy(Flaky):
        def delete(self, linode_id):
            self.calls += 1
            if self.calls < 4:
                raise RuntimeError("Linode API DELETE /linode/instances/1: 429 too many")
            self.nodes = []

    async def no_wait(seconds):
        pass

    monkeypatch.setattr(proof.asyncio, "sleep", no_wait)
    api = Busy(())
    api.nodes = [{"id": 1, "label": proof.run_label("arch")}]
    asyncio.run(proof.sweep_up(api))
    assert api.nodes == []


def test_a_server_made_without_an_answer_is_looked_for_until_linode_answers(monkeypatch):
    class Api:
        looked = 0

        def create(self, *args, size):
            raise TimeoutError("no answer")

        def find(self, label):
            self.looked += 1
            if self.looked < 4:
                raise OSError("no route")
            return {"id": 7, "label": label}

    async def no_wait(seconds):
        pass

    monkeypatch.setattr(proof.asyncio, "sleep", no_wait)
    assert asyncio.run(proof._create_server(Api(), "mine"))["id"] == 7


def test_an_analysis_is_done_again_while_the_package_servers_are_out_of_reach(monkeypatch):
    done = []

    async def analyse():
        done.append(1)
        return len(done)

    async def no_wait(seconds):
        pass

    monkeypatch.setattr(proof.asyncio, "sleep", no_wait)
    again = proof.with_packages_reached
    assert asyncio.run(again("arch", analyse, lambda: len(done) < 3)) == 3
    monkeypatch.setattr(proof, "REACH_AGAIN", -1)
    assert asyncio.run(again("arch", analyse, lambda: True)) == 4  # not for ever


def test_a_connection_lost_during_a_command_is_an_error(tmp_path):
    """Against a real one: asyncssh by itself returns what had arrived, even for check=True."""
    import asyncssh

    async def serve(process):
        process.stdout.write("half of i")
        await process.stdout.drain()
        if process.command == "whole":
            process.exit(0)
        else:
            process.get_extra_info("connection").abort()

    class Open(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    async def job():
        key = asyncssh.generate_private_key("ssh-ed25519")
        async with asyncssh.listen(
            "127.0.0.1", 0, server_host_keys=[key], server_factory=Open, process_factory=serve
        ) as server:
            async with asyncssh.connect(
                "127.0.0.1", server.get_port(), known_hosts=None, config=None, agent_path=None,
                client_keys=None, username="x",
            ) as conn:  # fmt: skip
                conn = proof.Answering(conn)
                assert (await conn.run("whole", check=True, timeout=10)).stdout == "half of i"
                with pytest.raises((OSError, asyncssh.Error)):
                    await conn.run("cut", check=True, timeout=10)

    asyncio.run(job())
