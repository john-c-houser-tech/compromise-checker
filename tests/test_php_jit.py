"""PHP-FPM's JIT buffer told from code a script maps through FFI, by the
server's own PHP settings (plan first-check-false-alarms, decision 1): the
shared-memory kind of process.injected drops to info only when the
process's set-up makes the buffer and FFI is closed to scripts everywhere."""

from test_checks import of, run
from test_checks_live import proc, snap
from test_pack_mitigation import setting_items

from checker.snapshot import Section

PHP = "/etc/php/8.4/fpm/php.ini"
OPCACHE = "/etc/php/8.4/fpm/conf.d/10-opcache.ini"
POOL = "/etc/php/8.4/fpm/pool.d/www.conf"
FPM = "/usr/sbin/php-fpm8.4"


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


def judged(files, exe=FPM, mappings=("/dev/zero (deleted)",), complete=True, unread=()):
    items, read = setting_items(files)
    for path in unread:
        read[path] = {}
    process = proc(118248, "php-fpm8.4", exe=exe, suspicious_mappings=list(mappings))
    snapshot = snap(
        {"processes": [process], "sockets": []},
        php_settings=items,
        web_config=read,
    )
    snapshot.sections["php_settings"] = Section(dict(items), complete=complete)
    found = [f for f in of(run([], snapshot), "process.injected") if f.variant != "replaced"]
    (finding,) = found
    return finding


def test_php_fpm_s_jit_buffer_with_ffi_closed_is_info_and_says_why():
    finding = judged(ubuntu())
    assert (finding.variant, finding.band) == ("shared", "info")
    assert "PHP's JIT buffer: opcache.jit is off with a 64 MB buffer" in finding.summary
    assert "FFI is closed to scripts" in finding.summary


def test_jit_disabled_or_no_buffer_makes_no_buffer_so_it_still_shows():
    assert judged(ubuntu(**{PHP: ["opcache.jit = disable"]})).band == "medium"
    # 8.4's default is disable: set nowhere, there's no buffer.
    assert judged(ubuntu(**{PHP: ["engine = On"]})).band == "medium"
    assert judged(ubuntu(**{PHP: ["opcache.jit = off", "opcache.jit_buffer_size = 0"]})).band == (
        "medium"
    )
    assert judged(ubuntu(**{PHP: ["opcache.jit = off", "opcache.enable = 0"]})).band == "medium"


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
    # Off, or preload (its default), is closed.
    closed = ubuntu(**{PHP: ["opcache.jit = off", "ffi.enable = preload"]})
    assert judged(closed).band == "info"
    assert judged(ubuntu(**{PHP: ["opcache.jit = off", "ffi.enable = Off"]})).band == "info"


def test_settings_not_known_whole_keep_the_finding():
    assert judged(ubuntu(), complete=False).band == "medium"
    unread = "/etc/php/8.4/fpm/conf.d/20-ffi.ini"
    assert judged(ubuntu(), unread=[unread]).band == "medium"


def test_only_the_system_s_php_fpm_and_only_shared_memory():
    assert judged(ubuntu(), exe="/tmp/php-fpm8.4").band == "medium"
    assert judged(ubuntu(), exe="/usr/bin/node").band == "medium"
    # Another version's set-up doesn't speak for this one.
    assert judged(ubuntu(), exe="/usr/sbin/php-fpm8.3").band == "medium"
    # Shared memory and a memory-only file: the memory-only kind leads.
    both = judged(ubuntu(), mappings=("/dev/zero (deleted)", "/memfd:x (deleted)"))
    assert (both.variant, both.band) == ("memory", "medium")


def test_php_8_3_s_defaults_make_no_buffer_unless_one_is_set():
    files = {
        "/etc/php/8.3/fpm/php.ini": ["engine = On"],
        "/etc/php/8.3/fpm/conf.d/10-opcache.ini": ["zend_extension=opcache.so"],
    }
    assert judged(files, exe="/usr/sbin/php-fpm8.3").band == "medium"
    files["/etc/php/8.3/fpm/php.ini"].append("opcache.jit_buffer_size = 128M")
    finding = judged(files, exe="/usr/sbin/php-fpm8.3")
    assert finding.band == "info"
    assert "opcache.jit is tracing with a 128 MB buffer" in finding.summary


def test_a_php_fpm_naming_no_version_needs_every_setting_set():
    rhel = {
        "/etc/php.ini": ["engine = On"],
        "/etc/php.d/10-opcache.ini": ["zend_extension=opcache", "opcache.jit = off"],
    }
    # The buffer's size is PHP's default, which this version doesn't settle.
    assert judged(rhel, exe="/usr/sbin/php-fpm").band == "medium"
    rhel["/etc/php.d/10-opcache.ini"].append("opcache.jit_buffer_size = 64M")
    assert judged(rhel, exe="/usr/sbin/php-fpm").band == "info"


def test_the_base_profile_no_longer_lets_php_fpm_through():
    from checker.whitelist import PROFILES

    assert "php" not in (PROFILES / "base.yaml").read_text().lower()
