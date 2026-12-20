"""PHP-FPM's JIT buffer told from code a script maps through FFI, by the
server's own PHP settings (plan first-check-false-alarms, decision 1): the
shared-memory kind of process.injected drops to info only for the PHP-FPM
the system runs, when its set-up makes the buffer and FFI is closed to
scripts everywhere."""

from test_checks import of, run
from test_checks_live import proc, snap
from test_pack_mitigation import setting_items

from checker.snapshot import Section

PHP = "/etc/php/8.4/fpm/php.ini"
OPCACHE = "/etc/php/8.4/fpm/conf.d/10-opcache.ini"
POOL = "/etc/php/8.4/fpm/pool.d/www.conf"
FPM = "/usr/sbin/php-fpm8.4"
CONF = "/etc/php/8.4/fpm/php-fpm.conf"
ROOT = [0, 0, 0, 0]


def ubuntu(**extra):
    """A Debian-family PHP 8.4 as Ubuntu ships it, opcache loaded, with
    opcache.jit off: its 64M default buffer is made."""
    files = {
        PHP: ["[PHP]", "engine = On", "[opcache]", "opcache.jit = off"],
        OPCACHE: ["zend_extension=opcache.so"],
        POOL: ["[www]", "user = www-data"],
    }
    files.update(extra)
    return files


def master(exe=FPM, conf=CONF, **fields):
    return proc(
        118248,
        "php-fpm8.4",
        exe=exe,
        cmdline=f"php-fpm: master process ({conf})",
        uids=ROOT,
        **fields,
    )


def worker(exe=FPM, ppid=118248, **fields):
    return {
        **proc(118252, "php-fpm8.4", exe=exe, cmdline="php-fpm: pool www", uids=[33] * 4),
        "ppid": ppid,
        **fields,
    }


def findings(files, processes, complete=True, unread=(), machine="x86_64"):
    items, read = setting_items(files)
    for path in unread:
        read[path] = {}
    snapshot = snap(
        {"processes": processes, "sockets": []},
        php_settings=items,
        web_config=read,
        host={"kernel": {"release": "6.8.0", "machine": machine}},
    )
    snapshot.sections["php_settings"] = Section(dict(items), complete=complete)
    found = of(run([], snapshot), "process.injected")
    return {f.summary.split(" (pid ")[1].split(")")[0]: f for f in found if f.variant != "replaced"}


def judged(files, mappings=("/dev/zero (deleted)",), **kwargs):
    """The master's finding, the master mapping `mappings`."""
    exe = kwargs.pop("exe", FPM)
    conf = kwargs.pop("conf", CONF)
    process = master(exe=exe, conf=conf, suspicious_mappings=list(mappings))
    return findings(files, [process], **kwargs)["118248"]


def test_php_fpm_s_jit_buffer_with_ffi_closed_is_info_and_says_why():
    finding = judged(ubuntu())
    assert (finding.variant, finding.band) == ("shared", "info")
    assert "PHP's JIT buffer: opcache.jit is off with a 64 MB buffer" in finding.summary
    assert "FFI is closed to scripts" in finding.summary


def test_its_workers_too_but_no_php_fpm_the_system_did_not_start():
    mapped = {"suspicious_mappings": ["/dev/zero (deleted)"]}
    found = findings(ubuntu(), [master(**mapped), worker(**mapped)])
    assert found["118248"].band == "info" and found["118252"].band == "info"
    # Anyone can run php-fpm, as any user, with FFI on from its command line.
    mine = {**master(**mapped), "uids": [33] * 4}
    assert findings(ubuntu(), [mine])["118248"].band == "medium"
    reparented = {**master(**mapped), "ppid": 4242}
    assert findings(ubuntu(), [reparented])["118248"].band == "medium"
    plain = {**master(**mapped), "cmdline": "/usr/sbin/php-fpm8.4 -n -d ffi.enable=1"}
    assert findings(ubuntu(), [plain])["118248"].band == "medium"
    # A worker whose parent isn't the system's master, or another program.
    stray = findings(ubuntu(), [worker(ppid=1, **mapped)])
    assert stray["118252"].band == "medium"
    other = findings(ubuntu(), [master(**mapped), worker(exe="/tmp/php-fpm8.4", **mapped)])
    assert other["118252"].band == "medium"
    # A master naming another set-up's configuration.
    assert judged(ubuntu(), conf="/tmp/x.conf").band == "medium"


def test_only_dev_zero_not_system_v_shared_memory():
    assert judged(ubuntu(), mappings=("/SYSV0000abcd (deleted)",)).band == "medium"
    both = ("/dev/zero (deleted)", "/SYSV0000abcd (deleted)")
    assert judged(ubuntu(), mappings=both).band == "medium"


def test_jit_disabled_or_no_buffer_makes_no_buffer_so_it_still_shows():
    assert judged(ubuntu(**{PHP: ["opcache.jit = disable"]})).band == "medium"
    # 8.4's default is disable: set nowhere, there's no buffer.
    assert judged(ubuntu(**{PHP: ["engine = On"]})).band == "medium"
    no_buffer = ubuntu(**{PHP: ["opcache.jit = off", "opcache.jit_buffer_size = 0"]})
    assert judged(no_buffer).band == "medium"
    assert judged(ubuntu(**{PHP: ["opcache.jit = off", "opcache.enable = 0"]})).band == "medium"
    # A value PHP refuses leaves its default (disable on 8.4).
    assert judged(ubuntu(**{PHP: ["opcache.jit = 1255x"]})).band == "medium"
    # Every spelling of off, and the JIT's own modes, keep the buffer.
    for value in ("", "0", "Off", "tracing", "function", "1255"):
        assert judged(ubuntu(**{PHP: [f"opcache.jit = {value}"]})).band == "info", value
    empty = judged(ubuntu(**{PHP: ["opcache.jit ="]}))
    assert "opcache.jit is off with a 64 MB buffer" in empty.summary
    small = judged(ubuntu(**{PHP: ["opcache.jit = off", "opcache.jit_buffer_size = 64K"]}))
    assert "with a 64 KB buffer" in small.summary


def test_opcache_not_loaded_makes_no_buffer():
    files = ubuntu()
    del files[OPCACHE]
    assert judged(files).band == "medium"


def test_ffi_open_to_scripts_anywhere_keeps_the_finding():
    on = ubuntu(**{PHP: ["opcache.jit = off", "ffi.enable = true"]})
    assert judged(on).band == "medium"
    assert judged(ubuntu(**{PHP: ["opcache.jit = off", "ffi.enable = 1"]})).band == "medium"
    # A pool's php_admin_value sets it too, whatever php.ini says.
    pool = ubuntu(**{POOL: ["[www]", "php_admin_value[ffi.enable] = true"]})
    assert judged(pool).band == "medium"
    # And a [PATH=] section.
    section = ubuntu(**{PHP: ["opcache.jit = off", "[PATH=/var/www/x]", "ffi.enable = true"]})
    assert judged(section).band == "medium"
    # Preloaded code's FFI declarations can be reached from scripts.
    preload = ubuntu(**{PHP: ["opcache.jit = off", "opcache.preload = /var/www/p.php"]})
    assert judged(preload).band == "medium"
    # Off, or preload (its default), is closed.
    closed = ubuntu(**{PHP: ["opcache.jit = off", "ffi.enable = preload"]})
    assert judged(closed).band == "info"
    assert judged(ubuntu(**{PHP: ["opcache.jit = off", "ffi.enable = Off"]})).band == "info"


def test_settings_not_known_whole_keep_the_finding():
    assert judged(ubuntu(), complete=False).band == "medium"
    unread = "/etc/php/8.4/fpm/conf.d/20-ffi.ini"
    assert judged(ubuntu(), unread=[unread]).band == "medium"


def test_only_where_php_has_a_jit():
    assert judged(ubuntu(), machine="aarch64").band == "info"
    assert judged(ubuntu(), machine="riscv64").band == "medium"
    assert judged(ubuntu(), machine=None).band == "medium"


def test_only_the_system_s_php_fpm_and_only_shared_memory():
    assert judged(ubuntu(), exe="/tmp/php-fpm8.4").band == "medium"
    assert judged(ubuntu(), exe="/usr/bin/node").band == "medium"
    assert judged(ubuntu(), exe=None).band == "medium"
    # Another version's set-up doesn't speak for this one.
    assert judged(ubuntu(), exe="/usr/sbin/php-fpm8.3").band == "medium"
    # Shared memory and a memory-only file: the memory-only kind leads.
    both = judged(ubuntu(), mappings=("/dev/zero (deleted)", "/memfd:x (deleted)"))
    assert (both.variant, both.band) == ("memory", "medium")


def test_each_version_s_master_is_judged_by_its_own_set_up():
    files = ubuntu(
        **{
            "/etc/php/8.3/fpm/php.ini": ["engine = On", "ffi.enable = true"],
            "/etc/php/8.3/fpm/conf.d/10-opcache.ini": ["zend_extension=opcache.so"],
        }
    )
    # FFI open in 8.3's set-up is open on the host: 8.4's master stays too.
    assert judged(files).band == "medium"
    files["/etc/php/8.3/fpm/php.ini"] = ["engine = On", "opcache.jit_buffer_size = 128M"]
    assert judged(files).band == "info"
    old = judged(files, exe="/usr/sbin/php-fpm8.3", conf="/etc/php/8.3/fpm/php-fpm.conf")
    assert "opcache.jit is tracing with a 128 MB buffer" in old.summary


def test_php_8_3_s_defaults_make_no_buffer_unless_one_is_set():
    files = {
        "/etc/php/8.3/fpm/php.ini": ["engine = On"],
        "/etc/php/8.3/fpm/conf.d/10-opcache.ini": ["zend_extension=opcache.so"],
    }
    conf = "/etc/php/8.3/fpm/php-fpm.conf"
    assert judged(files, exe="/usr/sbin/php-fpm8.3", conf=conf).band == "medium"
    files["/etc/php/8.3/fpm/php.ini"].append("opcache.jit_buffer_size = 128M")
    finding = judged(files, exe="/usr/sbin/php-fpm8.3", conf=conf)
    assert finding.band == "info"
    assert "opcache.jit is tracing with a 128 MB buffer" in finding.summary


def test_a_php_fpm_naming_no_version_needs_every_setting_set():
    rhel = {
        "/etc/php.ini": ["engine = On"],
        "/etc/php.d/10-opcache.ini": ["zend_extension=opcache", "opcache.jit = off"],
    }
    rocky = {"exe": "/usr/sbin/php-fpm", "conf": "/etc/php-fpm.conf"}
    # The buffer's size is PHP's default, which this version doesn't settle.
    assert judged(rhel, **rocky).band == "medium"
    rhel["/etc/php.d/10-opcache.ini"].append("opcache.jit_buffer_size = 64M")
    assert judged(rhel, **rocky).band == "info"
    arch = {
        "/etc/php/php.ini": ["engine = On", "zend_extension=opcache"],
        "/etc/php/conf.d/jit.ini": ["opcache.jit = tracing", "opcache.jit_buffer_size = 32M"],
    }
    assert judged(arch, exe="/usr/bin/php-fpm", conf="/etc/php/php-fpm.conf").band == "info"


def test_the_base_profile_no_longer_lets_php_fpm_through():
    from checker.whitelist import PROFILES

    assert "php" not in (PROFILES / "base.yaml").read_text().lower()
