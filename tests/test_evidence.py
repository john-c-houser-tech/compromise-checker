"""Evidence bundles: encryption as data streams in, hashes, custody, verification."""

import asyncio
import gzip
import hashlib
import json
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import asyncssh
import pytest

from checker import cli
from checker import collect as collect_module
from checker.bundle_reader import READER_FAILED
from checker.collect import collect_hosts
from checker.evidence import (
    BUNDLE_COLUMNS,
    BundleWriter,
    EvidenceError,
    Store,
    Summary,
    database_file,
    initialise,
    judge,
    load_config,
    load_identity,
    open_bundle,
    open_text,
    seal_text,
)
from checker.inventory import Host
from checker.protocol import MAX_RECORD, Limits, Settings, StreamReader, build_program
from checker.transport import TransportError

LIMITS = Limits(overall_seconds=60, module_seconds=30, source_bytes=1 << 20)
# One light module: the fake target runs the collector on the machine hosting
# the tests, where the heavy modules (package verification) take minutes.
MODULES = ["host_facts"]


def real_stream(run_id: str = "evidence-run") -> bytes:
    settings = Settings(
        run_id=run_id, since=datetime(2026, 9, 25, tzinfo=UTC), modules=MODULES, limits=LIMITS
    )
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-"],
        input=build_program(settings).encode(),
        capture_output=True,
        timeout=60,
    )
    return result.stdout


@pytest.fixture
def checker_home(tmp_path, monkeypatch):
    monkeypatch.setenv("CHECKER_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def seal(home, data: bytes, pieces: int = 7):
    config, _ = initialise(home)
    writer = BundleWriter(home / "evidence" / "h" / "b.age", config.recipients)

    async def feed():
        step = max(1, len(data) // pieces)
        for start in range(0, len(data), step):
            await writer.write(data[start : start + step])

    asyncio.run(feed())
    return writer.seal(), config


def summary_of(sealed, home) -> dict:
    """The summary a sealed bundle's reader encrypted."""
    identity = load_identity(home / "keys" / "evidence-identity.txt")
    return json.loads(open_text(sealed.summary_sealed, identity))


# --- init -------------------------------------------------------------------------


@pytest.mark.sqlite_only
def test_init_creates_key_config_and_database(checker_home):
    config, identity_path = initialise(checker_home)
    assert identity_path.stat().st_mode & 0o777 == 0o600
    assert (checker_home / "config.yaml").stat().st_mode & 0o777 == 0o600
    assert database_file(checker_home).stat().st_mode & 0o777 == 0o600
    assert str(load_identity(identity_path).to_public()) == config.recipients[0]
    assert load_config(checker_home) == config
    with pytest.raises(EvidenceError, match="already set up"):
        initialise(checker_home)


def test_init_with_an_outside_recipient_keeps_no_private_key(checker_home, tmp_path):
    from pyrage import x25519

    public = str(x25519.Identity.generate().to_public())
    config, identity_path = initialise(checker_home, public)
    assert identity_path is None and config.recipients == [public]
    # Only the mail key, which collection needs: no evidence identity.
    kept = {p.name for p in (checker_home / "keys").iterdir()} - {"mail-key.txt.lock"}
    assert kept == {"mail-key.txt"}
    with pytest.raises(EvidenceError, match="not an age public key"):
        initialise(tmp_path / "other", "age1notakey")


# --- writing bundles ---------------------------------------------------------------


def test_bundle_is_encrypted_hashed_and_checked(checker_home):
    data = real_stream()
    sealed, config = seal(checker_home, data)
    assert sealed.status == "complete"
    assert sealed.plaintext_bytes == len(data)
    assert sealed.path.read_bytes().startswith(b"age-encryption.org/v1")
    assert sealed.path.stat().st_mode & 0o777 == 0o600
    opened = open_bundle(sealed.path, load_identity(checker_home / "keys/evidence-identity.txt"))
    assert opened.sha256.hexdigest() == sealed.plaintext_sha256
    assert opened.status() == "complete"
    assert sealed.manifest["run_id"] == "evidence-run"
    assert summary_of(sealed, checker_home)["manifest"]["run_id"] == "evidence-run"


def test_no_plaintext_reaches_the_controllers_disk(checker_home):
    data = real_stream(run_id="needle-4f1c9a52")
    seal(checker_home, data)
    plain = gzip.decompress(data)
    for path in checker_home.rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            assert b"needle-4f1c9a52" not in content, path
            assert plain[:200] not in content, path


@pytest.mark.parametrize(
    ("data", "status"),
    [
        (b"", "empty"),
        (b"not gzip at all", "broken"),
    ],
)
def test_status_of_bad_streams(checker_home, data, status):
    sealed, _ = seal(checker_home, data)
    assert sealed.status == status


def test_cut_off_stream_is_incomplete(checker_home):
    data = real_stream()
    sealed, _ = seal(checker_home, data[: len(data) // 2])
    assert sealed.status == "incomplete"


@pytest.mark.sqlite_only
def test_store_is_append_only(checker_home):
    initialise(checker_home)
    store = Store(database_file(checker_home))
    row = dict.fromkeys(
        (
            "id host run_id path started_at ended_at status collector_version collector_sha256"
            " plaintext_sha256 plaintext_bytes ciphertext_sha256 ciphertext_bytes recipients"
            " session summary problem"
        ).split(),
        "x",
    )
    store.record_bundle(row)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._db.execute("UPDATE bundles SET status = 'complete'")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._db.execute("DELETE FROM custody")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._db.execute("DELETE FROM bundles")
    assert [r["action"] for r in store.custody_of("x")] == ["collected"]


# --- end to end over SSH --------------------------------------------------------------


def target_host(server, **overrides):
    values = dict(
        name="web01",
        address="127.0.0.1",
        port=server.port,
        user="scanner",
        auth="key",
        key_path=str(server.key_file),
        sudo="nopasswd",
    )
    values.update(overrides)
    return Host(**values)


async def test_a_server_with_the_port_scan_off_is_not_scanned(server, checker_home):
    config, _ = initialise(checker_home)
    told = []
    [outcome] = await collect_hosts(
        checker_home, config, [target_host(server, port_scan=False)],
        known_hosts=server.known, limits=LIMITS, modules=MODULES,
        on_collected=lambda name, status: told.append((name, status)),
    )  # fmt: skip
    assert told == [(outcome.host, outcome.status)], "told as it ended, for a run's progress"
    identity = load_identity(checker_home / "keys/evidence-identity.txt")
    store = Store(database_file(checker_home))
    session = json.loads(open_text(store.bundle(outcome.bundle_id)["session"], identity))
    assert session["outside"] is None


async def test_collect_store_show_verify_and_detect_tampering(server, checker_home, capsys):
    config, _ = initialise(checker_home)
    outcomes = await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    [outcome] = outcomes
    assert outcome.status == "complete" and outcome.error is None

    store = Store(database_file(checker_home))
    row = store.bundle(outcome.bundle_id)
    identity = load_identity(checker_home / "keys/evidence-identity.txt")
    session = json.loads(open_text(row["session"], identity))
    assert session["client_key_fingerprint"] == server.client_key.get_fingerprint("sha256")
    # The outside port scan ran around the collection, and is kept with the session: the
    # login address, reached at its SSH port, its ports tried (two, in tests).
    [scanned] = session["outside"]["addresses"]
    assert scanned["address"] == "127.0.0.1" and scanned["source"] == "login"
    assert scanned["ssh_port"] == "open" and scanned["scanned"] is True
    assert session["outside"]["ports"] == [[1, 2]]
    assert session["outside"]["login_resolved"] is True
    sidecar = json.loads((checker_home / "evidence/web01" / f"{row['id']}.json").read_text())
    assert sidecar["ciphertext_sha256"] == row["ciphertext_sha256"]
    assert set(sidecar) == {
        "id",
        "host",
        "run_id",
        "started_at",
        "ended_at",
        "collector_sha256",
        "plaintext_sha256",
        "ciphertext_sha256",
    }
    store.close()

    args = cli.build_parser().parse_args(["bundle", "verify", outcome.bundle_id])
    assert cli.cmd_bundle_verify(args) == 0
    args = cli.build_parser().parse_args(["bundle", "show", outcome.bundle_id])
    assert cli.cmd_bundle_show(args) == 0
    shown = capsys.readouterr().out
    assert "Status     complete" in shown

    # Flip one byte of the encrypted file: verification must fail, and say so.
    path = checker_home / "evidence/web01" / f"{outcome.bundle_id}.age"
    damaged = bytearray(path.read_bytes())
    damaged[-10] ^= 0xFF
    path.write_bytes(bytes(damaged))
    args = cli.build_parser().parse_args(["bundle", "verify", outcome.bundle_id])
    assert cli.cmd_bundle_verify(args) == 1
    assert "FAIL  encrypted file matches its recorded hash" in capsys.readouterr().out

    store = Store(database_file(checker_home))
    actions = [r["action"] for r in store.custody_of(outcome.bundle_id)]
    assert actions == ["collected", "verified", "viewed", "verified"]
    verdicts = [
        json.loads(r["detail"])["passed"] for r in store.custody_of(outcome.bundle_id)[1::2]
    ]
    assert verdicts == [True, False]


async def test_failed_runs_are_recorded_with_their_session(server, checker_home):
    config, _ = initialise(checker_home)
    server.target.sudo_n_refuses = True
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    assert outcome.status == "empty"
    assert "a password is required" in outcome.error
    store = Store(database_file(checker_home))
    row = store.bundle(outcome.bundle_id)
    identity = load_identity(checker_home / "keys/evidence-identity.txt")
    session = json.loads(open_text(row["session"], identity))
    assert session["exit_status"] == 1  # traces were left: keep the record
    assert "a password is required" in open_text(row["problem"], identity)


def _everything_the_store_holds(home) -> bytes:
    """The file itself, or on a database server, what any table says."""
    from checker.evidence import COPIED_TABLES, Store

    if database_file(home).exists():
        return database_file(home).read_bytes()
    store = Store(database_file(home))
    try:
        rows = [
            dict(row)
            for table in COPIED_TABLES
            for row in store._db.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
        ]
    finally:
        store.close()
    return repr(rows).encode()


async def test_the_index_holds_no_readable_details(server, checker_home):
    config, _ = initialise(checker_home)
    await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    database = _everything_the_store_holds(checker_home)
    # (The custody log names the controller's own host, as the policy says; the
    # fake target is this machine, so its hostname can't be used as a probe here.)
    machine_id = Path("/etc/machine-id").read_bytes().strip()
    for detail in (
        machine_id,  # collected by host_facts from the target
        b"127.0.0.1",  # the target's address
        b"scanner",  # the login account
        server.client_key.get_fingerprint("sha256").encode(),
        b"host_facts",  # what was collected
    ):
        assert detail not in database, detail


async def test_one_unreachable_host_does_not_stop_the_others(server, checker_home):
    config, _ = initialise(checker_home)
    unreachable = target_host(server, name="stranger", address="127.0.0.2")  # nothing listens
    outcomes = await collect_hosts(
        checker_home,
        config,
        [target_host(server), unreachable],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    by_host = {o.host: o for o in outcomes}
    assert by_host["web01"].status == "complete"
    assert by_host["stranger"].status == "empty"
    assert by_host["stranger"].error.startswith("stranger: ")


# --- Review fixes (Copilot on PR #8) ------------------------------------------------


def stream_of(*records) -> bytes:
    return gzip.compress(b"".join(json.dumps(r).encode() + b"\n" for r in records))


def test_errors_never_quote_the_evidence(checker_home):
    manifest = json.loads(gzip.decompress(real_stream()).splitlines()[0])
    secret = "SECRET-PAYLOAD-7f3a"
    bad_chunk = {
        "type": "chunk",
        "source_id": 1,
        "seq": secret,
        "encoding": "utf-8",
        "data": secret,
    }
    start = {"type": "source_start", "source_id": 1, "module": "m", "kind": "file", "name": "/x"}
    sealed, _ = seal(checker_home, stream_of(manifest, start, bad_chunk))
    assert sealed.status == "broken"
    assert "seq" in sealed.problem
    assert secret not in sealed.problem
    not_json = gzip.compress(json.dumps(manifest).encode() + b"\n{" + secret.encode() + b"\n")
    sealed, _ = seal(checker_home / "again", not_json)
    assert secret not in sealed.problem


def test_a_decompression_bomb_is_refused_not_buffered(checker_home):
    bomb = gzip.compress(b"A" * (MAX_RECORD + 1024 * 1024))  # no newline, tiny when compressed
    assert len(bomb) < 100_000
    sealed, _ = seal(checker_home, bomb, pieces=1)
    assert sealed.status == "broken"
    assert "longer than" in sealed.problem


@pytest.mark.parametrize("pieces", [1, 50])
def test_data_after_the_gzip_stream_is_rejected_however_it_arrives(checker_home, pieces):
    sealed, _ = seal(checker_home, real_stream() + b"appended junk", pieces=pieces)
    assert sealed.status == "broken"
    assert "after the end of the gzip stream" in sealed.problem


def test_concurrent_inits_leave_a_readable_setup(tmp_path):
    home = tmp_path / "home"
    code = (
        "import sys; from pathlib import Path; from checker.evidence import initialise;"
        " initialise(Path(sys.argv[1]))"
    )

    def init(_):
        return subprocess.run(
            [sys.executable, "-c", code, str(home)], capture_output=True, timeout=60
        ).returncode

    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(init, range(8)))
    assert codes.count(0) == 1
    config = load_config(home)
    identity = load_identity(Path(config.identity_file))
    assert str(identity.to_public()) == config.recipients[0]


async def test_verify_checks_every_sidecar_field_and_survives_a_damaged_one(
    server, checker_home, capsys
):
    config, _ = initialise(checker_home)
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    sidecar = checker_home / "evidence/web01" / f"{outcome.bundle_id}.json"
    original = json.loads(sidecar.read_text())

    def verify():
        args = cli.build_parser().parse_args(["bundle", "verify", outcome.bundle_id])
        return cli.cmd_bundle_verify(args)

    sidecar.write_text(json.dumps(dict(original, run_id="someone-else")))
    assert verify() == 1
    assert "FAIL  sidecar run_id agrees with the database" in capsys.readouterr().out
    for damaged in ("{not json", "[1, 2]"):
        sidecar.write_text(damaged)
        assert verify() == 1
    store = Store(database_file(checker_home))
    verdicts = [r["action"] for r in store.custody_of(outcome.bundle_id)]
    assert verdicts.count("verified") == 3  # every attempt logged, none crashed


async def test_hosts_whose_bundle_cannot_be_recorded_are_reported(
    server, checker_home, monkeypatch
):
    config, _ = initialise(checker_home)

    def broken_writer(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(collect_module, "BundleWriter", broken_writer)
    told = []
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
        on_collected=lambda name, status: told.append((name, status)),
    )
    assert outcome.status == "not_recorded"
    assert "disk full" in outcome.error
    assert told == [(outcome.host, "not_recorded")], "a running check's page hears of it too"


# --- Copilot's second review of PR #8 -------------------------------------------------


def test_judge_uses_the_run_id_echo_and_the_exit_status():
    manifest = {"run_id": "mine"}
    assert judge("complete", manifest, "mine", 0) == ("complete", None)
    assert judge("complete", {"run_id": "other"}, "mine", 0)[0] == "broken"
    assert judge("complete", manifest, "mine", 1)[0] == "incomplete"
    assert judge("complete", manifest, "mine", None)[0] == "incomplete"
    assert judge("refused", {"run_id": None}, "mine", 0) == ("refused", None)
    assert judge("broken", None, "mine", 0) == ("broken", None)


@pytest.mark.sqlite_only
def test_insert_or_replace_cannot_bypass_append_only(checker_home):
    initialise(checker_home)
    store = Store(database_file(checker_home))
    row = dict.fromkeys(BUNDLE_COLUMNS, "x")
    store.record_bundle(row)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        columns = ", ".join(BUNDLE_COLUMNS)
        marks = ", ".join("?" for _ in BUNDLE_COLUMNS)
        store._db.execute(
            f"INSERT OR REPLACE INTO bundles ({columns}) VALUES ({marks})",  # noqa: S608
            ["x"] + ["forged"] * (len(BUNDLE_COLUMNS) - 1),
        )
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._db.execute(
            "INSERT OR REPLACE INTO custody (seq, bundle_id, at, action, operator, controller)"
            " VALUES (1, 'x', 'now', 'forged', 'me', 'here')"
        )


def test_errors_quote_neither_type_tags_nor_dictionary_keys(checker_home):
    manifest = json.loads(gzip.decompress(real_stream()).splitlines()[0])
    secret = "SECRET-TAG-91b2"
    bad_type = {"type": secret}
    sealed, _ = seal(checker_home, stream_of(manifest, bad_type))
    assert sealed.status == "broken" and secret not in sealed.problem
    trailer_with_bad_key = {
        "type": "trailer",
        "finished_at": "2026-10-25T00:00:00+00:00",
        "duration_seconds": 1,
        "status": "complete",
        "counts": {"records": 0, "sources": 0, "chunks": 0, "errors": 0},
        "modules": {secret: {"status": "nonsense", "seconds": 1}},
    }
    sealed, _ = seal(checker_home / "again", stream_of(manifest, trailer_with_bad_key))
    assert sealed.status == "broken"
    assert secret not in sealed.problem
    assert "modules.?.status" in sealed.problem


def test_records_are_streamed_not_accumulated():
    data = real_stream()
    reader = StreamReader()
    stream = reader.feed(data)
    first = next(stream)  # available before the rest of the input is decoded
    assert first.type == "manifest"
    assert list(stream)[-1].type == "trailer"


async def test_refused_login_keeps_what_was_tried(server, checker_home):
    config, _ = initialise(checker_home)
    stranger_key = checker_home.parent / "stranger_key"
    asyncssh.generate_private_key("ssh-ed25519").write_private_key(stranger_key)
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server, key_path=str(stranger_key))],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    assert "login refused" in outcome.error
    store = Store(database_file(checker_home))
    identity = load_identity(checker_home / "keys/evidence-identity.txt")
    session = json.loads(open_text(store.bundle(outcome.bundle_id)["session"], identity))
    assert session["offered_key_fingerprints"]  # sshd logged this attempt; so do we
    assert session["error"].endswith("login refused for scanner")


async def test_verify_reports_an_unreadable_bundle_instead_of_crashing(
    server, checker_home, capsys
):
    config, _ = initialise(checker_home)
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    path = checker_home / "evidence/web01" / f"{outcome.bundle_id}.age"
    path.unlink()
    path.mkdir()  # now a directory: reading it raises IsADirectoryError
    args = cli.build_parser().parse_args(["bundle", "verify", outcome.bundle_id])
    assert cli.cmd_bundle_verify(args) == 1
    assert "FAIL  encrypted file readable (IsADirectoryError)" in capsys.readouterr().out


# --- Copilot's third review of PR #8 (requested by John) ----------------------------


def test_summary_is_bounded_however_many_errors_a_target_sends(checker_home):
    manifest = json.loads(gzip.decompress(real_stream()).splitlines()[0])
    flood = Summary.MAX_ERRORS + 500
    errors = [{"type": "error", "module": "m", "message": "x" * 2000}] * flood
    trailer = {
        "type": "trailer",
        "finished_at": "2026-10-25T00:00:00+00:00",
        "duration_seconds": 1,
        "status": "complete",
        "counts": {"records": 0, "sources": 0, "chunks": 0, "errors": flood},
        "modules": {},
    }
    sealed, _ = seal(checker_home, stream_of(manifest, *errors, trailer), pieces=3)
    summary = summary_of(sealed, checker_home)
    assert len(summary["errors"]) == Summary.MAX_ERRORS
    assert summary["dropped"] == {"errors": 500}
    assert all(len(e["message"]) == Summary.MAX_MESSAGE for e in summary["errors"])
    assert sealed.status == "complete"  # the bundle itself still holds everything


def test_a_source_cut_off_midway_stays_in_the_summary(checker_home):
    manifest = json.loads(gzip.decompress(real_stream()).splitlines()[0])
    start = {
        "type": "source_start",
        "source_id": 1,
        "module": "auth_log",
        "kind": "file",
        "name": "/var/log/secure",
        "meta": {"size": 10},
    }
    chunk = {"type": "chunk", "source_id": 1, "seq": 0, "encoding": "utf-8", "data": "abc"}
    sealed, _ = seal(checker_home, stream_of(manifest, start, chunk))  # no end, no trailer
    [source] = summary_of(sealed, checker_home)["sources"]
    assert source["name"] == "/var/log/secure"
    assert source["truncated_reason"] == "unfinished" and source["bytes"] is None


async def test_show_displays_why_a_run_failed(server, checker_home, capsys):
    config, _ = initialise(checker_home)
    server.target.sudo_n_refuses = True
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    args = cli.build_parser().parse_args(["bundle", "show", outcome.bundle_id])
    assert cli.cmd_bundle_show(args) == 0
    assert "Problem    web01: sudo refused" in capsys.readouterr().out


async def test_verify_fails_when_the_named_key_cannot_be_loaded(server, checker_home, capsys):
    config, _ = initialise(checker_home)
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    missing = checker_home / "no-such-key.txt"
    args = cli.build_parser().parse_args(
        ["bundle", "verify", outcome.bundle_id, "--identity", str(missing)]
    )
    assert cli.cmd_bundle_verify(args) == 1
    out = capsys.readouterr().out
    assert "FAIL  evidence key loaded" in out and "Verified." not in out


async def test_refused_login_records_both_endpoints(server, checker_home):
    config, _ = initialise(checker_home)
    stranger_key = checker_home.parent / "stranger_key2"
    asyncssh.generate_private_key("ssh-ed25519").write_private_key(stranger_key)
    [outcome] = await collect_hosts(
        checker_home,
        config,
        [target_host(server, key_path=str(stranger_key))],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    store = Store(database_file(checker_home))
    identity = load_identity(checker_home / "keys/evidence-identity.txt")
    session = json.loads(open_text(store.bundle(outcome.bundle_id)["session"], identity))
    assert session["remote_address"] == "127.0.0.1" and session["remote_port"] == server.port
    assert session["local_address"] == "127.0.0.1" and session["local_port"]


async def test_sealing_does_not_block_other_hosts(server, checker_home, monkeypatch):
    config, _ = initialise(checker_home)
    real_seal = collect_module.BundleWriter.seal
    ticks = []
    slow = []

    def slow_seal(self):
        started = time.monotonic()
        time.sleep(1.0)  # a slow evidence disk
        slow.append((started, time.monotonic()))
        return real_seal(self)

    async def ticker():  # until the slow second is over, however long the collection took to start
        for _ in range(2000):
            if slow:
                break
            await asyncio.sleep(0.03)
            ticks.append(time.monotonic())

    monkeypatch.setattr(collect_module.BundleWriter, "seal", slow_seal)
    await asyncio.gather(
        collect_hosts(
            checker_home,
            config,
            [target_host(server)],
            known_hosts=server.known,
            limits=LIMITS,
            modules=MODULES,
        ),
        ticker(),
    )
    # The loop kept turning while the bundle was sealed: about thirty ticks fit in the slow
    # second, and a blocked loop fits none. Counting the ticks inside that second, not the
    # longest gap anywhere, leaves a busy CI runner's pauses out of it (a gap of 1.07 s was
    # seen there once, on code that passes every other time).
    [(started, ended)] = slow
    assert sum(started < tick < ended for tick in ticks) >= 5


async def test_collect_sends_the_configured_home_text(server, checker_home, monkeypatch):
    sent = []
    real = collect_module.build_program

    def capture(settings):
        sent.append(settings)
        return real(settings)

    monkeypatch.setattr(collect_module, "build_program", capture)
    config, _ = initialise(checker_home, home_text="privileged")
    await collect_hosts(
        checker_home,
        config,
        [target_host(server)],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    assert [s.home_text for s in sent] == ["privileged"]


async def test_each_host_gets_its_own_web_roots(server, checker_home, monkeypatch):
    sent = []
    real = collect_module.build_program

    def capture(settings):
        sent.append(settings)
        return real(settings)

    monkeypatch.setattr(collect_module, "build_program", capture)
    config, _ = initialise(checker_home)
    await collect_hosts(
        checker_home,
        config,
        [target_host(server, web_roots=["/srv/app"])],
        known_hosts=server.known,
        limits=LIMITS,
        modules=MODULES,
    )
    assert [s.web_roots for s in sent] == [["/srv/app"]]


@pytest.fixture
def hanging_collection(monkeypatch):
    async def hang(host, program, sink, **kwargs):
        await asyncio.sleep(60)

    monkeypatch.setattr("checker.collect.collect", hang)


def many_hosts(count):
    # The port scan off: a stop during it, before any collection, leaves no bundle (tested in
    # tests/test_outside.py); these are about stopping collections.
    return [
        Host(name=f"h{n}", address="192.0.2.1", user="u", auth="agent", port_scan=False)
        for n in range(count)
    ]


def recorded_and_on_disk(home_path, store, count):
    ids = {row["id"] for n in range(count) for row in store.bundles(f"h{n}")}
    files = list((home_path / "evidence").rglob("*.age"))
    return ids, files


async def test_stopping_many_hosts_keeps_a_record_of_all_that_started(home, hanging_collection):
    """More hosts than run at once: the queued ones ending first mustn't lose others' records."""
    path, store, _, config = home
    task = asyncio.create_task(collect_hosts(path, config, many_hosts(7), parallel=5))
    await asyncio.sleep(0.3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    ids, files = recorded_and_on_disk(path, store, 7)
    assert len(ids) == 5 and len(files) == 5


async def test_a_stop_during_sealing_still_records_it(home, monkeypatch):
    from checker.collect import BundleWriter

    async def quick(host, program, sink, **kwargs):
        raise TransportError(f"{host.name}: nope", None)

    real = BundleWriter.seal

    def slow(self):
        time.sleep(0.5)
        return real(self)

    monkeypatch.setattr("checker.collect.collect", quick)
    monkeypatch.setattr(BundleWriter, "seal", slow)
    path, store, _, config = home
    task = asyncio.create_task(collect_hosts(path, config, many_hosts(2), parallel=5))
    await asyncio.sleep(0.2)
    task.cancel()
    await asyncio.sleep(0.05)
    task.cancel()  # and again, as a second Stop or a restart would
    with pytest.raises(asyncio.CancelledError):
        await task
    ids, files = recorded_and_on_disk(path, store, 2)
    assert len(ids) == 2 and len(files) == 2


async def test_a_host_failing_doesnt_cancel_the_rest(home, monkeypatch):
    async def quick(host, program, sink, **kwargs):
        raise TransportError(f"{host.name}: nope", None)

    monkeypatch.setattr("checker.collect.collect", quick)
    path, store, _, config = home
    outcomes = await collect_hosts(path, config, many_hosts(3), parallel=2)
    assert len(outcomes) == 3


async def test_a_password_a_server_repeats_is_taken_out_before_anything_cuts_it(home, monkeypatch):
    """A disconnect's reason, say, long enough that the shown part would end inside it."""
    from checker import transport

    secret = "CorrectHorseBatteryStaple"  # noqa: S105
    seen = {}

    async def hostile(host, program, sink, session, *rest):
        session.error = f"bye {secret}"
        session.stderr = f"sudo: {secret}"
        seen["session"] = session
        raise TransportError(f"{host.name}: {'x' * 262} {secret}", session)

    monkeypatch.setattr(transport, "_connect_and_run", hostile)
    path = home[0]
    (path / "known_hosts").touch()
    host = Host(name="h", address="192.0.2.1", user="u", auth="password")
    with pytest.raises(TransportError) as caught:
        await transport.collect(
            host, "", lambda data: None, timeout=1, password_provider=lambda h: secret
        )
    assert secret not in str(caught.value) and "[password]" in str(caught.value)
    assert secret not in seen["session"].error and secret not in seen["session"].stderr


# --- A server's stream can't fill memory, stall other hosts or go unrecorded --------
# (GHSA-fx89-rw83-qx2q)


def _record(cls, **values):
    from checker import protocol

    return getattr(protocol, cls).model_validate(values)


def test_a_sources_texts_and_counts_are_kept_bounded():
    summary = Summary()
    summary.add(
        _record("SourceStart", type="source_start", source_id=1, module="m" * 5000,
                kind="file", name="/" + "n" * 100_000, meta={"size": [{}] * 1000})
    )  # fmt: skip
    summary.add(
        _record("SourceEnd", type="source_end", source_id=1, chunks=0, bytes=0, truncated=True,
                truncated_reason="r" * 100_000, error="e" * 100_000,
                masked={f"kind{i}" + "k" * 1000: i for i in range(5000)})
    )  # fmt: skip
    [source] = summary.as_dict()["sources"]
    assert source["size"] is None
    assert len(source["name"]) == len(source["module"]) == Summary.MAX_TEXT
    assert len(source["truncated_reason"]) == len(source["error"]) == Summary.MAX_TEXT
    assert len(source["masked"]) == Summary.MAX_MASKED_KINDS
    assert all(len(kind) == 64 for kind in source["masked"])


@pytest.mark.parametrize("size", [True, -1, 1.5, "12", None])
def test_only_a_whole_size_is_kept(size):
    summary = Summary()
    summary.add(_record("SourceStart", type="source_start", source_id=1, module="m",
                        kind="file", name="/f", meta={"size": size}))  # fmt: skip
    assert summary._open[1]["size"] is None
    summary.add(_record("SourceStart", type="source_start", source_id=2, module="m",
                        kind="file", name="/f", meta={"size": 12}))  # fmt: skip
    assert summary._open[2]["size"] == 12


def test_the_manifest_and_trailer_keep_only_their_own_fields_bounded():
    from tests.test_protocol import MANIFEST, trailer

    summary = Summary()
    host = dict(MANIFEST["host"], hostname="h" * 100_000)
    summary.add(_record("Manifest", **dict(MANIFEST, host=host, extra="x" * 100_000)))
    many = {f"module{i}": {"status": "ok", "seconds": 0.1} for i in range(1000)}
    summary.add(_record("Trailer", **dict(trailer(0, 0), modules=many, extra=[1] * 100_000)))
    assert "extra" not in summary.manifest and "extra" not in summary.trailer
    assert len(summary.manifest["host"]["hostname"]) == Summary.MAX_TEXT
    assert len(summary.trailer["modules"]) == Summary.MAX_MODULES
    assert summary.as_dict()["dropped"]["modules"] == 1000 - Summary.MAX_MODULES


def test_the_stream_is_read_in_a_process_of_its_own(checker_home, monkeypatch):
    # Nothing in this process reads the stream (GHSA-rxrq-m72j-wm7v).
    import checker.bundle_reader

    def nowhere(self, data):
        raise AssertionError("read in the controller's own process")

    monkeypatch.setattr(checker.bundle_reader._Observer, "write", nowhere)
    sealed, _ = seal(checker_home, real_stream())
    assert sealed.status == "complete"


def test_a_stream_hard_to_read_holds_nothing_else_up(checker_home):
    # Lines of millions of numbers, within every limit, each hold the
    # interpreter's lock for about 0.4 s while read in this process (the
    # loop then waits as long); read elsewhere, it waits about 0.01 s.
    config, _ = initialise(checker_home)
    writer = BundleWriter(checker_home / "evidence" / "h" / "b.age", config.recipients)
    manifest = gzip.decompress(real_stream()).splitlines()[0]
    line = (
        b'{"type":"record","module":"m","name":"n","data":{"x":['
        + b",".join([b"1.5e300"] * 2_000_000)
        + b"]}}"
    )
    data = gzip.compress(manifest + b"\n" + (b"\n".join([line] * 4)) + b"\n")
    gaps = []

    async def main():
        loop = asyncio.get_running_loop()

        async def tick():
            last = loop.time()
            while True:
                await asyncio.sleep(0.01)
                now = loop.time()
                gaps.append(now - last)
                last = now

        ticker = asyncio.create_task(tick())
        for start in range(0, len(data), 4096):
            await writer.write(data[start : start + 4096])
        sealed = await asyncio.to_thread(writer.seal)
        ticker.cancel()
        return sealed

    sealed = asyncio.run(main())
    assert sealed.status == "incomplete"  # no trailer
    assert max(gaps) < 0.2


async def test_a_row_the_store_refuses_is_still_recorded(server, checker_home, monkeypatch):
    config, _ = initialise(checker_home)
    real = Store.record_bundle
    rows = []

    def refuse_once(self, row):
        rows.append(dict(row))
        if len(rows) == 1:
            raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
        return real(self, row)

    monkeypatch.setattr(Store, "record_bundle", refuse_once)
    [outcome] = await collect_hosts(
        checker_home, config, [target_host(server)], known_hosts=server.known,
        limits=LIMITS, modules=MODULES,
    )  # fmt: skip
    assert outcome.status == "broken"
    assert "record was refused (UnicodeEncodeError)" in outcome.error
    assert rows[1]["collector_version"] is None and rows[1]["path"] == rows[0]["path"]
    store = Store(database_file(checker_home))
    assert store.bundle(outcome.bundle_id)["status"] == "broken"
    assert [c["action"] for c in store.custody_of(outcome.bundle_id)] == ["collected"]


def test_a_write_waiting_on_a_stalled_reader_at_seal_still_seals(checker_home, monkeypatch):
    # A collection timed out while its write waited on a reader that never
    # caught up: seal stops the reader after SEAL_SECONDS, and the bundle is
    # recorded, broken, with everything this process passed on counted.
    import signal
    import threading

    import checker.evidence as evidence

    monkeypatch.setattr(evidence, "SEAL_SECONDS", 1)
    config, _ = initialise(checker_home)
    writer = BundleWriter(checker_home / "evidence" / "h" / "b.age", config.recipients)
    os.kill(writer._child.pid, signal.SIGSTOP)
    data = os.urandom(1 << 20)
    worker = threading.Thread(target=writer._write_through, args=(data,))
    worker.start()
    sealed = writer.seal()
    worker.join()
    writer._write_through(b"late")  # after the seal: ignored
    assert sealed.status == "broken"
    assert sealed.problem == "the stream's reader failed (stopped by signal 9)"
    assert sealed.plaintext_bytes == len(data)
    assert sealed.ciphertext_bytes == sealed.path.stat().st_size
    assert summary_of(sealed, checker_home)["sources"] == []


@pytest.mark.parametrize("signal_name", ["SIGTERM", "SIGINT", "SIGHUP"])
def test_stopping_a_run_leaves_each_reader_to_seal_what_it_was_given(checker_home, signal_name):
    # Stop signals the run's whole process group or cgroup (web Stop, Ctrl-C,
    # systemctl stop): the reader ignores them, so the bundle is sealed as
    # far as it got, readable, as before readers had processes of their own.
    import signal

    config, identity_path = initialise(checker_home)
    writer = BundleWriter(checker_home / "evidence" / "h" / "b.age", config.recipients)
    data = real_stream()
    asyncio.run(writer.write(data[: len(data) // 2]))
    time.sleep(0.3)  # the reader is running its program, past start-up
    os.kill(writer._child.pid, getattr(signal, signal_name))
    time.sleep(0.1)
    sealed = writer.seal()
    assert sealed.status == "incomplete" and sealed.problem is None
    opened = open_bundle(sealed.path, load_identity(identity_path))
    assert opened.bytes == len(data) // 2 and opened.status() == "incomplete"


def test_a_memory_limit_that_cant_be_set_doesnt_stop_the_reader(monkeypatch):
    import resource

    from checker.bundle_reader import _limit_self

    def refuse(*args):
        raise ValueError("not allowed")

    monkeypatch.setattr(resource, "setrlimit", refuse)
    monkeypatch.setattr(os, "nice", lambda n: (_ for _ in ()).throw(OSError()))
    _limit_self(1 << 29)


def test_only_what_the_controller_needs_comes_back_in_clear(checker_home):
    sealed, _ = seal(checker_home, real_stream())
    assert set(sealed.manifest) == {"run_id", "collector_version"}
    assert sealed.manifest["run_id"] == "evidence-run"


def test_a_manifest_holds_a_bounded_number_of_entries_in_its_summary():
    from checker.bundle_reader import MAX_ENTRIES, _bounded

    nested = {f"k{i}": [["ab"] * 512] * 512 for i in range(12)}
    kept = _bounded(nested, 512)
    entries = 0
    stack = [kept]
    while stack:
        value = stack.pop()
        entries += 1
        if isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    assert entries <= MAX_ENTRIES


async def test_verify_says_when_a_readers_failure_means_the_content_cant_be_checked(
    server, checker_home, monkeypatch, capsys
):
    import checker.evidence as evidence

    monkeypatch.setattr(evidence, "CHILD_PROGRAM", "import sys; sys.exit(3)")
    config, _ = initialise(checker_home)
    [outcome] = await collect_hosts(
        checker_home, config, [target_host(server)], known_hosts=server.known,
        limits=LIMITS, modules=MODULES,
    )  # fmt: skip
    assert outcome.status == "broken"
    args = cli.build_parser().parse_args(["bundle", "verify", outcome.bundle_id])
    assert cli.cmd_bundle_verify(args) == 0
    out = capsys.readouterr().out
    assert "note: the stream's reader failed (exit status 3), so the content was not checked" in out
    assert "ok    encrypted file matches its recorded hash" in out
    assert "ok    recorded status is broken, as its reader failed" in out

    # A row whose status was changed (by someone who can write to the
    # database alone) doesn't pass on that note.
    real = Store.bundle

    def changed(self, ident):
        return dict(real(self, ident), status="complete")

    monkeypatch.setattr(Store, "bundle", changed)
    assert cli.cmd_bundle_verify(args) == 1
    assert "FAIL  recorded status is broken" in capsys.readouterr().out

    # A recorded problem that doesn't decrypt is a failed check, not a crash.
    def garbled(self, ident):
        return dict(real(self, ident), problem=b"not age")

    monkeypatch.setattr(Store, "bundle", garbled)
    assert cli.cmd_bundle_verify(args) == 1
    assert "FAIL  recorded problem decrypts (EvidenceError)" in capsys.readouterr().out


async def test_a_readers_failure_stays_first_in_the_problem_when_the_run_also_failed(
    checker_home, monkeypatch, capsys
):
    import checker.evidence as evidence

    async def refused(host, program, sink, **kwargs):
        await sink(b"\x1f\x8b")  # something reached the reader
        raise TransportError(f"{host.name}: connection lost", None)

    monkeypatch.setattr(evidence, "CHILD_PROGRAM", "import sys; sys.exit(3)")
    monkeypatch.setattr("checker.collect.collect", refused)
    config, _ = initialise(checker_home)
    host = Host(name="h0", address="192.0.2.1", user="u", auth="agent")
    [outcome] = await collect_hosts(checker_home, config, [host], limits=LIMITS, modules=MODULES)
    args = cli.build_parser().parse_args(["bundle", "verify", outcome.bundle_id])
    assert cli.cmd_bundle_verify(args) == 0
    out = capsys.readouterr().out
    assert "note: the stream's reader failed (exit status 3); h0: connection lost, so" in out


def test_a_slow_disk_doesnt_count_against_the_reader(checker_home, monkeypatch):
    # Slow flushes in the reader too: were it to flush, it would be killed.
    import checker.evidence as evidence

    slow = "import os, time; _f = os.fsync; os.fsync = lambda fd: (time.sleep(1.5), _f(fd))[1]; "
    real = os.fsync

    def slow_here(fd):
        time.sleep(1.5)
        real(fd)

    monkeypatch.setattr(evidence, "SEAL_SECONDS", 1)
    monkeypatch.setattr(evidence, "CHILD_PROGRAM", slow + evidence.CHILD_PROGRAM)
    monkeypatch.setattr(evidence.os, "fsync", slow_here)
    sealed, _ = seal(checker_home, real_stream())
    assert sealed.status == "complete" and sealed.problem is None


def test_a_disk_error_at_seal_still_leaves_the_bundle_recorded(checker_home, monkeypatch):
    import checker.evidence as evidence

    def fail(fd):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(evidence.os, "fsync", fail)
    data = real_stream()
    sealed, _ = seal(checker_home, data)
    assert sealed.status == "broken"
    assert sealed.problem == "the bundle couldn't be written to disk (OSError)"
    on_disk = sealed.path.read_bytes()
    assert sealed.ciphertext_sha256 == hashlib.sha256(on_disk).hexdigest()
    assert sealed.plaintext_bytes == len(data)


def test_a_reader_whose_figures_dont_match_the_file_is_a_failed_reader(checker_home, monkeypatch):
    real = BundleWriter._file_hash

    def off_by_one(self):
        digest, size, error = real(self)
        return digest, size + 1, error

    monkeypatch.setattr(BundleWriter, "_file_hash", off_by_one)
    sealed, _ = seal(checker_home, real_stream())
    assert sealed.status == "broken"
    assert sealed.problem == "the stream's reader failed (no good answer)"


def test_a_reader_that_cant_start_leaves_no_file(checker_home, monkeypatch):
    config, _ = initialise(checker_home)

    def fail(*args, **kwargs):
        raise OSError("too many open files")

    monkeypatch.setattr(BundleWriter, "_start", staticmethod(fail))
    path = checker_home / "evidence" / "h" / "b.age"
    with pytest.raises(OSError):
        BundleWriter(path, config.recipients)
    assert not path.exists()


def test_a_reader_that_dies_leaves_its_bundle_recorded_as_broken(checker_home):
    import signal

    config, _ = initialise(checker_home)
    writer = BundleWriter(checker_home / "evidence" / "h" / "b.age", config.recipients)
    data = real_stream()
    asyncio.run(writer.write(data[:1000]))
    os.kill(writer._child.pid, signal.SIGKILL)
    writer._child.wait()
    asyncio.run(writer.write(data[1000:]))
    sealed = writer.seal()
    assert sealed.status == "broken" and "stopped by signal 9" in sealed.problem
    assert sealed.plaintext_bytes == len(data)
    assert sealed.plaintext_sha256 == hashlib.sha256(data).hexdigest()


def test_a_reader_out_of_memory_leaves_its_bundle_recorded_as_broken(checker_home, monkeypatch):
    import checker.bundle_reader

    monkeypatch.setattr(checker.bundle_reader, "MEMORY_LIMIT", 120 * 1024 * 1024)
    manifest = gzip.decompress(real_stream()).splitlines()[0]
    line = (
        b'{"type":"record","module":"m","name":"n","data":{"x":['
        + b",".join([b"1.5"] * 4_000_000)
        + b"]}}"
    )
    sealed, _ = seal(checker_home, gzip.compress(manifest + b"\n" + line + b"\n"))
    assert sealed.status == "broken"
    assert "MemoryError" in sealed.problem


@pytest.mark.parametrize(
    ("program", "why"),
    [
        ("import sys; sys.exit(3)", "exit status 3"),
        ("import sys; sys.stdin.buffer.read(); print('not json')", "no good answer"),
        ('import sys; sys.stdin.buffer.read(); print(\'{"failure": "OSError"}\')', "OSError"),
        # A whole answer, but not of what it was given.
        (
            "import sys, json; sys.stdin.buffer.read(); print(json.dumps({'status': 'complete', "
            "'problem': None, 'plaintext_sha256': '0' * 64, 'plaintext_bytes': 1, "
            "'ciphertext_sha256': '0' * 64, 'ciphertext_bytes': 1, 'run_id': None, "
            "'collector_version': None, 'has_manifest': False, 'sudo_input_logging': None, "
            "'summary': ''}))",
            "no good answer",
        ),
    ],
)
def test_a_reader_with_no_good_answer_leaves_its_bundle_recorded_as_broken(
    checker_home, monkeypatch, program, why
):
    import checker.evidence as evidence

    monkeypatch.setattr(evidence, "CHILD_PROGRAM", "import sys; sys.argv.pop(1); " + program)
    data = real_stream()
    sealed, _ = seal(checker_home, data)
    assert sealed.status == "broken"
    assert sealed.problem == f"the stream's reader failed ({why})"
    assert sealed.plaintext_sha256 == hashlib.sha256(data).hexdigest()
    assert summary_of(sealed, checker_home)["errors"] == []


def test_anything_else_a_stream_raises_makes_it_broken():
    from checker.evidence import UNREADABLE, _Observer

    observer = _Observer()

    def add(record):
        raise KeyError("x")

    observer.summary.add = add
    observer.write(real_stream())
    assert observer.status() == "broken"
    assert observer.problem == f"{UNREADABLE}: KeyError"


def test_counts_too_big_to_be_real_are_left_out_of_the_summary():
    summary = Summary()
    big = 10**19
    summary.add(_record("SourceStart", type="source_start", source_id=1, module="m",
                        kind="file", name="f", meta={"size": big}))  # fmt: skip
    summary.add(_record("SourceEnd", type="source_end", source_id=1, chunks=0, bytes=big,
                        truncated=False, masked={"a": big, "b": 3}))  # fmt: skip
    [source] = summary.as_dict()["sources"]
    assert source["size"] is None and source["bytes"] is None
    assert source["masked"] == {"a": None, "b": 3}


def test_an_errors_module_name_is_cut():
    summary = Summary()
    summary.add(_record("Error", type="error", module="m" * 100_000, message="x"))
    assert len(summary.errors[0]["module"]) == Summary.MAX_TEXT


def test_bundle_show_escapes_the_servers_text(checker_home, capsys):
    from tests.test_protocol import MANIFEST, lines, trailer

    host = dict(MANIFEST["host"], hostname="web\x1b[2J\u202e01", kernel="\ud800")
    data = gzip.compress(b"\n".join(lines(dict(MANIFEST, host=host), trailer(0, 0))) + b"\n")
    sealed, config = seal(checker_home, data)
    store = Store(database_file(checker_home))
    row = dict.fromkeys(BUNDLE_COLUMNS)
    row.update(id="b1", host="h", run_id="r", path=str(sealed.path), status="complete",
               started_at="2026-12-05T00:00:00+00:00", ended_at="2026-12-05T00:00:00+00:00",
               collector_sha256="x", plaintext_sha256=sealed.plaintext_sha256,
               plaintext_bytes=sealed.plaintext_bytes, ciphertext_sha256=sealed.ciphertext_sha256,
               ciphertext_bytes=sealed.ciphertext_bytes,
               recipients=json.dumps(config.recipients),
               problem=seal_text("sudo: \x1b[31mok\\x1b", config.recipients))  # fmt: skip
    store.record_bundle(row)
    store.close()
    args = cli.build_parser().parse_args(["bundle", "show", "b1"])
    assert cli.cmd_bundle_show(args) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out
    assert "web\\x1b[2J\\u202e01" in out and "\\ud800" in out
    assert "Problem    sudo: \\x1b[31mok\\\\x1b" in out


def test_bundle_show_doesnt_read_what_stopped_its_reader(checker_home, capsys, monkeypatch):
    """The reader has a memory limit; this command, reading the same stream, has none."""
    config, _ = initialise(checker_home)
    store = Store(database_file(checker_home))
    row = dict.fromkeys(BUNDLE_COLUMNS)
    row.update(id="b1", host="h", run_id="r", path="/nowhere", status="broken",
               started_at="2026-12-05T00:00:00+00:00", ended_at="2026-12-05T00:00:00+00:00",
               collector_sha256="x", plaintext_sha256="x", plaintext_bytes=1,
               ciphertext_sha256="x", ciphertext_bytes=1, recipients=json.dumps(config.recipients),
               problem=seal_text(f"{READER_FAILED} (MemoryError)", config.recipients))  # fmt: skip
    store.record_bundle(row)
    store.close()
    monkeypatch.setattr(cli, "open_bundle", lambda *a: pytest.fail("read again"))
    args = cli.build_parser().parse_args(["bundle", "show", "b1"])
    assert cli.cmd_bundle_show(args) == 0
    out = capsys.readouterr().out
    assert "broken" in out and "MemoryError" in out and "isn't read here" in out


async def test_a_peer_that_accepts_and_stays_silent_answered(server, monkeypatch):
    """Connected, then no SSH greeting in time (a tarpit, or something else on the port): it
    answered, so it isn't "unreachable", which would also start the try at 22 (#359)."""
    from checker import transport
    from checker.transport import same_server

    monkeypatch.setattr(transport, "SAME_SERVER_SECONDS", 0.5)
    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen()  # the kernel completes the connection; nothing ever speaks
    try:
        port = silent.getsockname()[1]
        assert await same_server(target_host(server), "127.0.0.1", server.known, port) == "unknown"
    finally:
        silent.close()


async def test_a_reset_as_the_connection_is_made_answered(server, monkeypatch):
    """A peer that resets at once answered: not "unreachable" (no try at 22 because of it)."""
    import asyncio

    from checker.transport import same_server

    async def reset(self, sock, address):
        raise ConnectionResetError

    monkeypatch.setattr(type(asyncio.get_running_loop()), "sock_connect", reset)
    assert await same_server(target_host(server), "127.0.0.1", server.known) == "unknown"


async def test_a_key_type_asyncssh_doesnt_know_is_unknown_not_an_error(server, tmp_path):
    """One odd line in known_hosts mustn't stop the whole outside port scan."""
    from checker import transport
    from checker.transport import same_server

    class Bogus:
        def get(self, kind, default=None):
            return ("bogus-alg",)

    real = transport._KEY_ALGS
    try:
        transport._KEY_ALGS = Bogus()
        assert await same_server(target_host(server), "127.0.0.1", server.known) == "unknown"
    finally:
        transport._KEY_ALGS = real


async def test_an_address_presenting_the_servers_trusted_key_is_the_same_server(server, tmp_path):
    """The outside port scan tries a server-named address only when this holds (checker.outside)."""
    import asyncssh

    from checker.transport import same_server

    host = target_host(server)
    assert await same_server(host, "127.0.0.1", server.known) == "same"
    other = tmp_path / "other_known_hosts"
    stranger = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode()
    other.write_text(f"[127.0.0.1]:{server.port} {stranger}")
    assert await same_server(host, "127.0.0.1", other) == "different"
    # Nothing answering at the port: unreachable, not a key that isn't trusted (#359).
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    assert await same_server(host, "127.0.0.1", server.known, port) == "unreachable"
    # Something that accepts and then hangs up answered: not unreachable.
    hangup = socket.socket()
    hangup.bind(("127.0.0.1", 0))
    hangup.listen()
    port = hangup.getsockname()[1]

    async def drop():
        loop = asyncio.get_running_loop()
        conn, _ = await loop.sock_accept(hangup)
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()  # a reset

    hangup.setblocking(False)
    try:
        task = asyncio.ensure_future(drop())
        assert await same_server(host, "127.0.0.1", server.known, port) == "unknown"
        await task
    finally:
        hangup.close()
