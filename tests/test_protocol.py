"""Contract tests: the real collector's output against the controller's models."""

import gzip
import hashlib
import json
import re
import subprocess
import sys
from datetime import UTC, datetime

import pytest

from checker.protocol import (
    MAX_CONTAINERS,
    MAX_DEPTH,
    Chunk,
    Error,
    IncompleteStream,
    Limits,
    Manifest,
    ProtocolError,
    Settings,
    StreamReader,
    Trailer,
    build_program,
    collector_sha256,
    collector_source,
    parse_lines,
    read_stream,
)


def make_settings(**overrides):
    values = {
        "run_id": "run-1",
        "since": datetime(2026, 9, 25, tzinfo=UTC),
        # One light module: these run on the machine hosting the tests.
        "modules": ["host_facts"],
        "limits": Limits(overall_seconds=60, module_seconds=30, source_bytes=1 << 20),
    }
    values.update(overrides)
    return Settings(**values)


def run_program(program: str) -> bytes:
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-"],
        input=program.encode("utf-8"),
        capture_output=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


# --- Contract: real collector, real models ------------------------------------


def test_collector_output_matches_the_models():
    records = read_stream(run_program(build_program(make_settings())))
    manifest, trailer = records[0], records[-1]
    assert isinstance(manifest, Manifest)
    assert isinstance(trailer, Trailer)
    assert manifest.run_id == "run-1"
    assert manifest.settings["run_id"] == "run-1"
    assert trailer.status == "complete"


def test_settings_cannot_break_out_of_the_call():
    hostile = 'x")\nimport os; os.system("touch /tmp/pwned")  # \u2028 \\ "'
    records = read_stream(run_program(build_program(make_settings(run_id=hostile))))
    assert records[0].run_id == hostile
    assert records[-1].status == "complete"


def test_non_ascii_settings_survive_the_trip():
    run_id = "réseau-😀-运行"
    records = read_stream(run_program(build_program(make_settings(run_id=run_id))))
    assert records[0].run_id == run_id
    assert records[-1].status == "complete"


def raw_program(settings_json: str) -> str:
    """A program carrying settings the Settings model would never produce."""
    return collector_source() + "\nmain(" + json.dumps(settings_json) + ")\n"


@pytest.mark.parametrize(
    "settings_json",
    ["[]", '{"protocol": 1, "run_id": 5}', '"just a string"', "{not json"],
)
def test_refusals_of_malformed_settings_are_valid_streams(settings_json):
    records = read_stream(run_program(raw_program(settings_json)))
    assert records[-1].status == "refused"
    assert any(isinstance(r, Error) for r in records)


def test_refusal_is_a_valid_stream():
    settings = make_settings().model_dump(mode="json") | {"protocol": 2}
    records = read_stream(run_program(raw_program(json.dumps(settings))))
    assert records[-1].status == "refused"
    assert any(isinstance(r, Error) and "protocol" in r.message for r in records)


def test_fingerprint_is_sha256_of_the_shipped_text():
    expected = hashlib.sha256(collector_source().encode("utf-8")).hexdigest()
    assert collector_sha256() == expected
    assert build_program(make_settings()).startswith(collector_source().rstrip("\n"))


def test_settings_reject_naive_times_and_unknown_fields():
    with pytest.raises(ValueError):
        make_settings(since=datetime(2026, 9, 25))
    with pytest.raises(ValueError):
        Settings(**make_settings().model_dump(), extra_field=1)


# --- Stream checks on hand-built records --------------------------------------

MANIFEST = {
    "type": "manifest",
    "protocol": 1,
    "collector_version": "0.1.1",
    "run_id": "r",
    "started_at": "2026-10-25T00:00:00+00:00",
    "host": {
        "hostname": "h",
        "os_id": "ubuntu",
        "os_version_id": "24.04",
        "os_pretty_name": "Ubuntu 24.04",
        "kernel": "6.8.0",
        "machine": "x86_64",
        "boot_id": "b",
    },
    "python": {"version": "3.12.3", "executable": "/usr/bin/python3"},
    "effective_uid": 0,
    "settings": {},
    "modules_planned": ["auth_log"],
}
START = {
    "type": "source_start",
    "source_id": 1,
    "module": "auth_log",
    "kind": "file",
    "name": "/var/log/auth.log",
}


def chunk(seq, source_id=1):
    return {"type": "chunk", "source_id": source_id, "seq": seq, "encoding": "utf-8", "data": "x"}


def end(chunks, source_id=1):
    return {
        "type": "source_end",
        "source_id": source_id,
        "chunks": chunks,
        "bytes": chunks,
        "truncated": False,
    }


def trailer(sources=1, chunks=2, records=0, errors=0):
    return {
        "type": "trailer",
        "finished_at": "2026-10-25T00:00:01+00:00",
        "duration_seconds": 1.0,
        "status": "complete",
        "counts": {"records": records, "sources": sources, "chunks": chunks, "errors": errors},
        "modules": {"auth_log": {"status": "ok", "seconds": 0.5}},
    }


def lines(*records):
    return [json.dumps(r).encode() for r in records]


def test_valid_source_sequence():
    records = list(parse_lines(lines(MANIFEST, START, chunk(0), chunk(1), end(2), trailer())))
    assert [type(r).__name__ for r in records] == [
        "Manifest",
        "SourceStart",
        "Chunk",
        "Chunk",
        "SourceEnd",
        "Trailer",
    ]
    assert isinstance(records[2], Chunk)


@pytest.mark.parametrize(
    ("stream", "message"),
    [
        ((START, chunk(0), end(1), trailer(chunks=1)), "first record must be the manifest"),
        ((MANIFEST, START, chunk(1), end(1), trailer(chunks=1)), "expected 0"),
        ((MANIFEST, START, chunk(0), end(2), trailer(chunks=1)), "says 2 chunks"),
        ((MANIFEST, START, {"type": "error", "module": None, "message": "m"}), "not ended"),
        ((MANIFEST, chunk(0), trailer(sources=0, chunks=1)), "not open"),
        ((MANIFEST, START, chunk(0), end(1), trailer(chunks=5)), "trailer counts"),
        ((MANIFEST, trailer(sources=0, chunks=0), MANIFEST), "after the trailer"),
        ((MANIFEST, MANIFEST), "second manifest"),
        ((MANIFEST, {"type": "mystery"}), "line 2"),
        ((dict(MANIFEST, protocol=9),), "unsupported protocol"),
    ],
)
def test_broken_streams_are_rejected(stream, message):
    with pytest.raises(ProtocolError, match=message):
        list(parse_lines(lines(*stream)))


def record_nested(depth):
    """A record nesting `depth` levels in all: the record itself, its data,
    then lists."""
    data = {"x": json.loads("[" * (depth - 2) + "]" * (depth - 2))} if depth > 2 else {}
    return {"type": "record", "module": "m", "name": "n", "data": data}


def test_nesting_up_to_the_limit_is_read():
    records = list(parse_lines(lines(MANIFEST, record_nested(MAX_DEPTH), trailer(0, 0, 1))))
    assert records[1].data["x"]


def test_nesting_past_the_limit_is_a_protocol_error():
    stream = lines(MANIFEST, record_nested(MAX_DEPTH + 1), trailer(0, 0, 1))
    with pytest.raises(ProtocolError, match=f"line 2: nested more than {MAX_DEPTH} levels"):
        list(parse_lines(stream))


# Refused one way or the other: Python 3.14's JSON reader runs out of
# recursion first, 3.15's reads it and the depth check refuses it.
TOO_DEEP = "line 2: nested (too deeply to read|more than 100 levels deep)"


def test_nesting_past_what_json_reads_is_a_protocol_error():
    # Deeper than Python's JSON reader can follow: once a RecursionError that
    # escaped the reader (GHSA-fx89-rw83-qx2q).
    depth = 50_000
    raw = b'{"type": "record", "module": "m", "name": "n", "data": {"x": '
    raw += b"[" * depth + b"]" * depth + b"}}"
    with pytest.raises(ProtocolError, match=TOO_DEEP):
        list(parse_lines([lines(MANIFEST)[0], raw]))


def test_a_recursion_error_from_the_json_reader_is_a_protocol_error(monkeypatch):
    # Whichever Python runs it: the reader's own RecursionError is caught.
    import checker.protocol

    real = json.loads

    def loads(text):
        if '"type": "record"' in text or '"type":"record"' in text:
            raise RecursionError
        return real(text)

    stream = lines(MANIFEST, record_nested(2), trailer(0, 0, 1))
    monkeypatch.setattr(checker.protocol.json, "loads", loads)
    with pytest.raises(ProtocolError, match="line 2: nested too deeply to read"):
        list(parse_lines(stream))


def test_a_deeply_nested_stream_is_stored_as_broken():
    from checker.evidence import _Observer

    depth = 50_000
    raw = b'{"type": "record", "module": "m", "name": "n", "data": {"x": '
    raw += b"[" * depth + b"]" * depth + b"}}"
    observer = _Observer()
    observer.write(gzip.compress(lines(MANIFEST)[0] + b"\n" + raw + b"\n"))
    assert observer.status() == "broken"
    assert re.search(TOO_DEEP, observer.problem)


def record_nested_objects(depth):
    data = {}
    for _ in range(depth - 2):
        data = {"k": data}
    return {"type": "record", "module": "m", "name": "n", "data": data}


def test_nesting_objects_is_held_to_the_same_limit():
    ok = lines(MANIFEST, record_nested_objects(MAX_DEPTH), trailer(0, 0, 1))
    assert len(list(parse_lines(ok))) == 3
    too_deep = lines(MANIFEST, record_nested_objects(MAX_DEPTH + 1), trailer(0, 0, 1))
    with pytest.raises(ProtocolError, match=f"nested more than {MAX_DEPTH} levels"):
        list(parse_lines(too_deep))


def test_nesting_past_pythons_own_recursion_limit_is_judged_without_recursing():
    # Deeper than Python recurses (1000) but readable by json: only an
    # iterative check gets to say "more than 100".
    stream = lines(MANIFEST, record_nested_objects(3000), trailer(0, 0, 1))
    with pytest.raises(ProtocolError, match=f"line 2: nested more than {MAX_DEPTH} levels"):
        list(parse_lines(stream))


def test_a_deep_last_line_without_its_newline_is_refused_too():
    deep = json.dumps(record_nested(MAX_DEPTH + 1)).encode()
    reader = StreamReader()
    data = gzip.compress(lines(MANIFEST)[0] + b"\n" + deep)
    with pytest.raises(ProtocolError, match="nested more than"):
        list(reader.feed(data))
        reader.finish()


def test_a_line_of_too_many_lists_is_refused_before_it_is_read():
    count = MAX_CONTAINERS + 1
    raw = b'{"type":"record","module":"m","name":"n","data":{"x":['
    raw += b"[]," * (count - 3) + b"[]]}}"
    with pytest.raises(ProtocolError, match=f"line 2: more than {MAX_CONTAINERS} objects"):
        list(parse_lines([lines(MANIFEST)[0], raw]))


def test_a_number_longer_than_twenty_digits_is_refused():
    # Thousands of digits take time growing with the square of their length
    # to read and to write out again (GHSA-rxrq-m72j-wm7v).
    record = {"type": "record", "module": "m", "name": "n", "data": {"x": 1}}
    raw = json.dumps(record).encode().replace(b'"x": 1', b'"x": -' + b"9" * 21)
    with pytest.raises(ProtocolError, match="line 2: a number longer than 20 digits"):
        list(parse_lines([lines(MANIFEST)[0], raw]))
    raw = json.dumps(record).encode().replace(b'"x": 1', b'"x": 0.' + b"1" * 21)
    with pytest.raises(ProtocolError, match="longer than 20 digits"):
        list(parse_lines([lines(MANIFEST)[0], raw]))


def test_twenty_digits_and_long_digits_in_text_are_read():
    data = {"x": 2**64 - 1, "y": -(10**19), "text": "1" * 5000}
    record = {"type": "record", "module": "m", "name": "n", "data": data}
    records = list(parse_lines(lines(MANIFEST, record, trailer(0, 0, 1))))
    assert records[1].data == data


def test_brackets_inside_text_are_not_structure():
    # A log line full of brackets (any local user can write one) is text.
    text = '[{"\\"' * (MAX_CONTAINERS // 2 + 1) + "]"
    stream = lines(MANIFEST, START, dict(chunk(0), data=text), end(1), trailer(chunks=1))
    records = list(parse_lines(stream))
    assert records[2].data == text


def test_a_line_that_is_not_utf_8_is_refused():
    utf16 = json.dumps(MANIFEST).encode("utf-16")
    with pytest.raises(ProtocolError, match="line 1: not valid JSON"):
        list(parse_lines([utf16]))


@pytest.mark.parametrize("second", [5, 3])
def test_sources_are_numbered_upwards(second):
    first = dict(START, source_id=5)
    stream = lines(
        MANIFEST, first, chunk(0, source_id=5), end(1, source_id=5), dict(START, source_id=second),
        chunk(0, source_id=second), end(1, source_id=second), trailer(sources=2, chunks=2),
    )  # fmt: skip
    with pytest.raises(ProtocolError, match="source_id not above the previous one"):
        list(parse_lines(stream))


def test_sources_may_skip_numbers():
    stream = lines(
        MANIFEST, START, chunk(0), end(1), dict(START, source_id=7),
        chunk(0, source_id=7), end(1, source_id=7), trailer(sources=2, chunks=2),
    )  # fmt: skip
    assert len(list(parse_lines(stream))) == 8


@pytest.mark.parametrize("version", ["\ud800", "x" * 65, "", "0.1 9", "0.1.9\n"])
def test_the_collector_version_is_a_short_version_text(version):
    with pytest.raises(ProtocolError, match="collector_version"):
        list(parse_lines(lines(dict(MANIFEST, collector_version=version))))


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity"])
def test_durations_are_numbers(value):
    raw = json.dumps(trailer(0, 0)).replace(
        '"duration_seconds": 1.0', f'"duration_seconds": {value}'
    )
    with pytest.raises(ProtocolError, match="duration_seconds"):
        list(parse_lines([lines(MANIFEST)[0], raw.encode()]))


def test_invalid_base64_chunk_is_rejected():
    bad = dict(chunk(0), encoding="base64", data="!!!")
    with pytest.raises(ProtocolError, match="base64"):
        list(parse_lines(lines(MANIFEST, START, bad, end(1), trailer(chunks=1))))


def test_valid_base64_chunk_is_accepted():
    good = dict(chunk(0), encoding="base64", data="AAEC/w==")
    assert len(list(parse_lines(lines(MANIFEST, START, good, end(1), trailer(chunks=1))))) == 5


def test_newer_trailer_counters_are_ignored():
    newer = trailer(chunks=1)
    newer["counts"]["future_counter"] = 7
    records = list(parse_lines(lines(MANIFEST, START, chunk(0), end(1), newer)))
    assert records[-1].status == "complete"


def test_missing_trailer_is_incomplete():
    with pytest.raises(IncompleteStream):
        list(parse_lines(lines(MANIFEST, START, chunk(0), end(1))))


def test_cut_off_gzip_is_incomplete():
    data = gzip.compress(b"\n".join(lines(MANIFEST, trailer(sources=0, chunks=0))))
    with pytest.raises(IncompleteStream):
        read_stream(data[: len(data) // 2])


def test_not_gzip_is_a_protocol_error():
    with pytest.raises(ProtocolError, match="not a valid gzip stream"):
        read_stream(b"plain text")


def test_corrupt_deflate_data_is_a_protocol_error():
    data = bytearray(gzip.compress(b"x" * 1000))
    data[10:14] = b"\xff\xff\xff\xff"  # first bytes after the 10-byte gzip header
    with pytest.raises(ProtocolError, match="not a valid gzip stream") as info:
        read_stream(bytes(data))
    assert not isinstance(info.value, IncompleteStream)


# --- Contract with real modules, against a fixture server ---------------------


def test_modules_output_matches_the_models(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").write_text('ID="ubuntu"\nVERSION_ID="24.04"\n')
    log = tmp_path / "var/log"
    log.mkdir(parents=True)
    (log / "auth.log").write_bytes(
        b"2026-10-25T09:00:00+00:00 h sudo[1]: jch : COMMAND=/usr/bin/mysql -pSecret1\n"
    )
    (log / "auth.log.2.gz").write_bytes(gzip.compress(b"\xff\xfe not utf-8\n"))
    program = build_program(make_settings(modules=["host_facts", "auth_log"]))
    # Test-only: point the collector at the fixture directory (protocol.py never does).
    program = program.replace("\n\nmain(", f"\nROOT = {str(tmp_path)!r}\n\nmain(", 1)
    records = read_stream(run_program(program))

    assert records[0].host.os_id == "ubuntu"
    assert records[0].masking_version == 8
    assert records[-1].status == "complete"
    assert set(records[-1].modules) == {"host_facts", "auth_log"}
    chunks = [r for r in records if isinstance(r, Chunk)]
    assert {c.encoding for c in chunks} == {"utf-8", "base64"}
    assert all("Secret1" not in c.data for c in chunks)


def test_home_text_setting_reaches_the_collector():
    for value in ("off", "privileged", "all"):
        records = read_stream(run_program(build_program(make_settings(home_text=value))))
        assert records[0].settings["home_text"] == value
        assert records[-1].status == "complete"
    with pytest.raises(ValueError):
        make_settings(home_text="everyone")


def test_web_roots_setting():
    assert make_settings(web_roots=["/srv/app"]).web_roots == ["/srv/app"]
    assert make_settings().web_roots is None  # the collector's defaults
    for bad in (["relative/path"], ["/srv/../etc"], ["/a\0b"], ["/x"] * 65):
        with pytest.raises(ValueError):
            make_settings(web_roots=bad)
    records = read_stream(run_program(build_program(make_settings(web_roots=["/srv/app"]))))
    assert records[0].settings["web_roots"] == ["/srv/app"]


def test_counting_text_in_strings_takes_time_in_step_with_the_line():
    # A run of escaped quotes once made the count take time growing with the
    # square of the line: 4 s here, days at 16 MiB (GHSA-fx89-rw83-qx2q).
    import time

    from checker.protocol import _structure

    line = b"[" * (MAX_CONTAINERS + 1) + b'"' + b'\\"' * 16_000
    started = time.monotonic()
    assert _structure(line) == (MAX_CONTAINERS + 1, False)
    assert time.monotonic() - started < 0.5
