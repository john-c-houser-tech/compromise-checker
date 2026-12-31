"""Finding a newer release and getting it ready (installation plan I.6), with nothing fetched."""

import json
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from test_pack_trust import Key

from checker import releases, updates
from checker.evidence import initialise
from checker.packs.pull import PullError

KEY = Key()
REPO_LIST = updates.RELEASES_LIST


def _release(directory: Path, version: str, prerelease=False, security_fix=False) -> dict:
    """A signed release in `directory`, as tests of checker.releases make one."""
    directory.mkdir(parents=True, exist_ok=True)
    files = {}
    for name, content in (
        (releases.wheel_name(version), b"wheel " + version.encode()),
        (releases.REQUIREMENTS, b"django==5.2 --hash=sha256:0\n"),
        (releases.INSTALLER, b"print('install')\n"),
    ):
        (directory / name).write_bytes(content)
        files[name] = {"sha256": releases.sha256_of(directory / name), "size": len(content)}
    manifest = {
        "schema": 1,
        "version": version,
        "commit": "a" * 40,
        "published": "2026-11-20",
        "prerelease": prerelease,
        "security_fix": security_fix,
        "files": files,
    }
    data = json.dumps(manifest).encode()
    (directory / releases.MANIFEST).write_bytes(data)
    (directory / releases.SIGNATURE).write_bytes(KEY.sign(data))
    return manifest


@pytest.fixture
def trusted(monkeypatch):
    monkeypatch.setattr(releases, "RELEASE_KEYS", (KEY.line,))


def listing(*entries) -> bytes:
    return json.dumps(
        [{"tag_name": tag, "draft": draft, "prerelease": pre} for tag, draft, pre in entries]
    ).encode()


def published(work: Path, *versions, **flags) -> dict[str, bytes]:
    """Files as GitHub would serve them, by URL."""
    served = {}
    for version in versions:
        folder = work / version
        _release(folder, version, **flags.get(version, {}))
        for path in folder.iterdir():
            served[f"{updates.DOWNLOADS}/v{version}/{path.name}"] = path.read_bytes()
    return served


def fetcher(served: dict[str, bytes], asked: list | None = None):
    def fetch(url: str, limit: int):
        if asked is not None:
            asked.append(url)
        found = served.get(url)
        if found is not None and len(found) > limit:
            raise PullError("too large")
        return found

    return fetch


def failing(served: dict[str, bytes], part: str):
    """As `fetcher`, but what has this in its address can't be had."""

    def fetch(url: str, limit: int):
        if part in url:
            raise PullError("GitHub answered 503")
        return fetcher(served)(url, limit)

    return fetch


def installed_at(program: Path, version: str, prerelease=False) -> None:
    current = program / "versions" / version
    _release(current, version, prerelease=prerelease)
    (program / "current").symlink_to(current)


def test_versions_listed_reads_only_the_shape_of_github_s_list():
    text = listing(("v0.1.0", False, True), ("v0.2.0", False, False), ("v0.3.0", True, False))
    assert updates.versions_listed(text) == ["0.2.0", "0.1.0"], "drafts left out, newest first"
    odd = json.dumps([{"tag_name": "0.4.0"}, {"tag_name": "v1.2"}, 3, {"tag_name": "v9.9.9x"}])
    assert updates.versions_listed(odd.encode()) == []
    tens = listing(("v0.10.0", False, False), ("v0.9.0", False, False))
    assert updates.versions_listed(tens)[0] == "0.10.0"
    for bad in (b"not json", b'{"a": 1}'):
        with pytest.raises(updates.UpdateError):
            updates.versions_listed(bad)


def test_the_newest_is_what_the_release_key_signed_and_nothing_from_the_list(tmp_path, trusted):
    served = published(tmp_path, "0.2.0", "0.3.0", **{"0.3.0": {"security_fix": True}})
    served[REPO_LIST] = listing(("v0.3.0", False, False), ("v0.2.0", False, False))
    running = {"version": "0.1.0", "prerelease": False}
    found = updates.newest(running, fetcher(served))
    assert found == {
        "version": "0.3.0",
        "published": "2026-11-20",
        "prerelease": False,
        "security_fix": True,
    }
    # A tag the list names but whose files aren't there is passed over.
    served[REPO_LIST] = listing(("v0.4.0", False, False), ("v0.3.0", False, False))
    assert updates.newest(running, fetcher(served))["version"] == "0.3.0"
    # Nothing newer than what runs.
    assert updates.newest({"version": "0.3.0", "prerelease": False}, fetcher(served)) is None
    # A manifest signed by someone else is a refusal, not a version.
    other = Key()
    data = json.loads(served[f"{updates.DOWNLOADS}/v0.3.0/release.json"])
    served[f"{updates.DOWNLOADS}/v0.3.0/release.json.minisig"] = other.sign(
        json.dumps(data).encode()
    )
    with pytest.raises(releases.ReleaseError):
        updates.newest(running, fetcher(served))


def test_a_release_published_under_another_version_s_tag_is_refused(tmp_path, trusted):
    served = published(tmp_path, "0.2.0")
    for name in ("release.json", "release.json.minisig"):
        served[f"{updates.DOWNLOADS}/v0.9.0/{name}"] = served[f"{updates.DOWNLOADS}/v0.2.0/{name}"]
    served[REPO_LIST] = listing(("v0.9.0", False, False))
    with pytest.raises(updates.UpdateError, match="says it's 0.2.0"):
        updates.newest({"version": "0.1.0", "prerelease": False}, fetcher(served))


def test_pre_releases_are_only_for_a_machine_on_one(tmp_path, trusted):
    served = published(tmp_path, "0.2.0", "0.3.0", **{"0.3.0": {"prerelease": True}})
    served[REPO_LIST] = listing(("v0.3.0", False, True), ("v0.2.0", False, False))
    final = {"version": "0.1.0", "prerelease": False}
    assert updates.newest(final, fetcher(served))["version"] == "0.2.0"
    on_one = {"version": "0.1.0", "prerelease": True}
    assert updates.newest(on_one, fetcher(served))["version"] == "0.3.0"
    # The list's own pre-release flag means nothing: the manifest's does.
    served[REPO_LIST] = listing(("v0.3.0", False, False), ("v0.2.0", False, False))
    assert updates.newest(final, fetcher(served))["version"] == "0.2.0"


def test_a_search_that_stops_short_says_so_rather_than_nothing_newer(tmp_path, trusted):
    served = {REPO_LIST: listing(*((f"v0.{n}.0", False, False) for n in range(19, 1, -1)))}
    asked = []
    with pytest.raises(updates.UpdateError, match="more than"):
        updates.newest({"version": "0.1.0", "prerelease": False}, fetcher(served, asked))
    assert len([url for url in asked if url.endswith("release.json")]) == updates.MAX_CANDIDATES
    # Pre-releases above a final one don't hide it, within the bound.
    versions = ["0.5.0", "0.4.0", "0.3.0", "0.2.0"]
    served = published(tmp_path, *versions, **{v: {"prerelease": True} for v in versions[:3]})
    served[REPO_LIST] = listing(*((f"v{v}", False, False) for v in versions))
    final = {"version": "0.1.0", "prerelease": False}
    assert updates.newest(final, fetcher(served))["version"] == "0.2.0"


def test_a_skipped_security_fix_keeps_the_notice_loud(tmp_path, trusted):
    versions = ["0.5.0", "0.4.0", "0.3.0", "0.2.0"]
    served = published(tmp_path, *versions, **{"0.3.0": {"security_fix": True}})
    served[REPO_LIST] = listing(*((f"v{v}", False, False) for v in versions))

    def offered(version, served=served, asked=None):
        running = {"version": version, "prerelease": False}
        found = updates.newest(running, fetcher(served, asked))
        assert found["version"] == "0.5.0" and found["published"] == "2026-11-20"
        return found["security_fix"]

    assert offered("0.1.0") and offered("0.2.0")
    # A machine that has the fix, or a later release, isn't told to hurry.
    assert not offered("0.3.0") and not offered("0.4.0")
    # The search ends at the first mark.
    asked = []
    assert offered("0.1.0", asked=asked)
    assert not any("/v0.2.0/" in url for url in asked)
    # A release that's gone, or signed by someone else, is passed over: the fix below it counts.
    at = f"{updates.DOWNLOADS}/v0.4.0/release.json"
    assert offered("0.1.0", {url: data for url, data in served.items() if url != at})
    assert offered("0.1.0", {**served, f"{at}.minisig": Key().sign(served[at])})
    # Neither says anything of its own mark, nor does one published under another version's tag.
    fix = f"{updates.DOWNLOADS}/v0.3.0/release.json"
    assert not offered("0.1.0", {**served, f"{fix}.minisig": Key().sign(served[fix])})
    moved = {**served, at: served[fix], f"{at}.minisig": served[f"{fix}.minisig"]}
    assert not offered("0.3.0", moved)


def test_a_skipped_pre_release_s_fix_counts_only_when_the_offered_release_has_it(tmp_path, trusted):
    marked = {"prerelease": True, "security_fix": True}
    final = {"version": "0.1.0", "prerelease": False}
    for order, wanted in ((("0.4.0", "0.3.0"), True), (("0.3.0", "0.4.0"), False)):
        offered, pre = order
        served = published(tmp_path / offered, offered, pre, **{pre: marked})
        served[REPO_LIST] = listing(("v0.4.0", False, False), ("v0.3.0", False, False))
        found = updates.newest(final, fetcher(served))
        assert (found["version"], found["security_fix"]) == (offered, wanted)


def test_looking_for_a_skipped_fix_never_hides_the_newer_release_and_has_an_end(
    tmp_path, trusted, monkeypatch
):
    running = {"version": "0.1.0", "prerelease": False}
    served = published(tmp_path, "0.9.0", "0.2.0", **{"0.2.0": {"security_fix": True}})
    served[REPO_LIST] = listing(("v0.9.0", False, False), ("v0.2.0", False, False))

    found = updates.newest(running, failing(served, "/v0.2.0/"))
    assert (found["version"], found["security_fix"]) == ("0.9.0", False)
    # The list isn't signed: a very long one can't keep the check busy.
    served[REPO_LIST] = listing(
        ("v0.9.0", False, False), *((f"v0.8.{n}", False, False) for n in range(500))
    )
    asked = []
    assert updates.newest(running, fetcher(served, asked))["version"] == "0.9.0"
    looked_at = [url for url in asked if "/v0.8." in url and url.endswith("release.json")]
    assert len(looked_at) == updates.MAX_SKIPPED
    # Nor can answers that take very long.
    monkeypatch.setattr(updates, "SKIPPED_SECONDS", -1.0)
    asked = []
    assert updates.newest(running, fetcher(served, asked))["version"] == "0.9.0"
    assert not any("/v0.8." in url for url in asked)


def test_no_list_or_a_huge_one_is_said_so(tmp_path, trusted):
    with pytest.raises(updates.UpdateError, match="no list"):
        updates.newest({"version": "0.1.0", "prerelease": False}, fetcher({}))
    with pytest.raises(PullError):
        updates.newest(
            {"version": "0.1.0", "prerelease": False},
            fetcher({REPO_LIST: b"[" + b" " * updates.MAX_LIST_BYTES + b"]"}),
        )


def test_what_is_installed_comes_from_the_kept_manifest(tmp_path, trusted):
    program = tmp_path / "opt"
    assert updates.installed(program) == {
        "version": updates.__version__,
        "prerelease": None,
        "by_installer": False,
    }
    installed_at(program, "0.1.0", prerelease=True)
    assert updates.installed(program) == {
        "version": "0.1.0",
        "prerelease": True,
        "by_installer": True,
    }
    # A manifest signed by another key is no record at all.
    (program / "current" / releases.SIGNATURE).write_bytes(Key().sign(b"x"))
    assert updates.installed(program)["by_installer"] is False


@pytest.fixture
def base(tmp_path):
    home = tmp_path / "home"
    initialise(home)
    return home


def test_a_check_writes_down_what_it_found_or_why_not(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    served = published(tmp_path, "0.2.0")
    served[REPO_LIST] = listing(("v0.2.0", False, False))
    found = updates.check(base, fetcher(served), program)
    assert found["newest"]["version"] == "0.2.0" and found["installed"] == "0.1.0"
    status = updates.status(base, program)
    assert status["newest"]["version"] == "0.2.0" and status["checked"] is not None
    assert status["problem"] is None and status["enabled"] is True
    assert updates.notice(base, program)["version"] == "0.2.0"
    assert (base / "updates" / "check.json").stat().st_mode & 0o777 == 0o600

    def broken(url, limit):
        raise PullError("the network is down")

    found = updates.check(base, broken, program)
    assert found["newest"] is None and "network is down" in found["problem"]
    assert updates.notice(base, program) is None
    assert "network is down" in updates.status(base, program)["problem"]


def test_a_download_that_fails_doesn_t_quieten_the_notice(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    versions = ["0.5.0", "0.4.0", "0.3.0"]
    served = published(tmp_path, *versions, **{"0.3.0": {"security_fix": True}})
    served[REPO_LIST] = listing(*((f"v{v}", False, False) for v in versions))

    def marked(fetch):
        updates.check(base, fetch, program)
        found = updates.notice(base, program)
        assert found["version"] == "0.5.0"
        return found["security_fix"]

    # One release that can't be had doesn't end the search for the fix below it.
    assert marked(failing(served, "/v0.4.0/"))
    # Nor does the fix's own, once a check has seen it.
    assert marked(failing(served, "/v0.3.0/"))
    # Nor a day when nothing could be had, and then one when the fix's own files can't.
    assert updates.check(base, failing(served, ""), program)["newest"] is None
    assert updates.notice(base, program) is None
    assert marked(failing(served, "/v0.3.0/"))
    # Nor does a newer release still, with the fix gone from the list.
    newer = {**served, **published(tmp_path, "0.6.0")}
    newer[REPO_LIST] = listing(("v0.6.0", False, False), ("v0.5.0", False, False))
    updates.check(base, fetcher(newer), program)
    found = updates.notice(base, program)
    assert (found["version"], found["security_fix"]) == ("0.6.0", True)
    # Seen for another running version, it says nothing of this one.
    (program / "current").unlink()
    installed_at(program, "0.4.0")
    assert not marked(fetcher(served))
    # A file that says something odd is no record.
    here = {"installed": "0.4.0"}
    for odd in ({**here, "version": "x"}, {**here, "version": 5}, here, {"version": "0.5.0"}, "x"):
        text = json.dumps({**here, "newest": None, "fix": odd})
        (base / "updates" / "check.json").write_text(text)
        assert not marked(fetcher(served))


def test_a_check_is_due_once_a_day_unless_turned_off(base, tmp_path, trusted):
    now = datetime(2026, 11, 20, 12, tzinfo=UTC)
    assert updates.due(base, now), "never checked"
    served = {REPO_LIST: listing()}
    updates.check(base, fetcher(served), tmp_path / "opt")
    checked = datetime.fromisoformat(
        json.loads((base / "updates" / "check.json").read_text())["checked"]
    )
    assert not updates.due(base, checked + timedelta(hours=23))
    assert updates.due(base, checked + timedelta(hours=25))
    from checker.settings import change

    change(base, "updates.check", "off")
    assert not updates.due(base, checked + timedelta(days=30))
    assert updates.status(base, tmp_path / "opt")["enabled"] is False


def test_a_background_check_runs_once_at_a_time(base, tmp_path, trusted, monkeypatch):
    import threading

    started = threading.Event()
    release = threading.Event()
    seen = []

    def slow(home, fetch=None, program=None):
        seen.append(home)
        started.set()
        release.wait(5)

    monkeypatch.setattr(updates, "check", slow)
    assert updates.check_in_background(base)
    assert started.wait(5)
    assert not updates.check_in_background(base), "one at a time"
    release.set()
    for _ in range(100):
        if updates._lock.acquire(blocking=False):
            updates._lock.release()
            break
        threading.Event().wait(0.02)
    assert seen == [base]


def test_a_check_that_breaks_keeps_the_fix_it_knew_of(base, monkeypatch):
    path = updates.updates_folder(base) / updates.CHECKED
    fix = {"installed": "0.1.0", "version": "0.3.0"}
    updates._write(path, {"newest": None, "fix": fix})

    def broken(home):
        raise RuntimeError

    monkeypatch.setattr(updates, "check", broken)
    assert updates.check_in_background(base)
    assert updates._lock.acquire(timeout=5)
    updates._lock.release()
    found = updates._read(path)
    assert found["fix"] == fix and "went wrong" in found["problem"]


def no_pip(command, **kwargs):
    Path(command[command.index("-d") + 1], "dep-1.0-py3-none-any.whl").write_bytes(b"dep")
    return subprocess.CompletedProcess(command, 0, "", "")


def test_preparing_downloads_checks_and_hands_over(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    served = published(tmp_path, "0.2.0")
    asked = []
    manifest = updates.prepare(
        base, "0.2.0", fetch=fetcher(served, asked), program=program, python="py", run=no_pip
    )
    assert manifest.version == "0.2.0"
    folder = base / "updates"
    assert (folder / "request").read_text() == "0.2.0\n"
    staged = folder / "incoming" / "0.2.0"
    assert sorted(p.name for p in staged.iterdir()) == sorted(
        [*manifest.files, releases.MANIFEST, releases.SIGNATURE, "wheels"]
    )
    assert (staged / "wheels" / "dep-1.0-py3-none-any.whl").read_bytes() == b"dep"
    assert asked[0].endswith("/v0.2.0/release.json"), "the manifest first"
    assert all(url.startswith(f"{updates.DOWNLOADS}/v0.2.0/") for url in asked)
    assert updates.status(base, program)["requested"] is True
    assert updates.status(base, program)["progress"]["state"] == "handed over"
    assert "ready" in updates.words_for(updates.status(base, program)["progress"])
    assert updates.cancel(base) and not updates.cancel(base)
    assert updates.status(base, program)["requested"] is False
    # The page stops saying the service was asked, and an earlier update's outcome stays away.
    assert updates.status(base, program)["progress"]["state"] == "taken back"
    old = tmp_path / "old-outcome.json"
    old.write_text(json.dumps({"at": "2026-11-01T00:00:00+00:00", "outcome": "failed"}))
    assert updates.status(base, program, old)["outcome"] == {}


def test_taking_back_a_request_says_so_when_it_cant_be_written_down(base, monkeypatch, capsys):
    folder = updates.updates_folder(base)
    updates._progress(base, "0.2.0", "handed over")
    (folder / "request").write_text("0.2.0\n")

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(updates, "_progress", full)
    assert updates.cancel(base) and not (folder / "request").exists()
    said = capsys.readouterr().err
    assert "couldn't be written down: OSError" in said and str(folder) not in said


def test_taking_back_a_request_keeps_the_services_word_and_a_running_preparation(
    base, tmp_path, monkeypatch
):
    folder = updates.updates_folder(base)
    outcome = tmp_path / "outcome.json"
    monkeypatch.setattr(updates, "OUTCOME_FILE", outcome)

    def ask():
        updates._progress(base, "0.2.0", "handed over")
        (folder / "request").write_text("0.2.0\n")

    # The service couldn't clear the request, and said what to do about it.
    ask()
    outcome.write_text(json.dumps({"at": "2099-01-01T00:00:00+00:00", "outcome": "failed"}))
    assert updates.cancel(base)
    assert updates.status(base, tmp_path)["outcome"]["outcome"] == "failed"
    outcome.unlink()
    # A preparation in a terminal has the progress to itself: the request still goes.
    ask()
    with updates.locked(folder / "work", wait=0):
        assert updates.cancel(base)
    assert updates.status(base, tmp_path)["progress"]["state"] == "handed over"
    assert updates.status(base, tmp_path)["requested"] is False
    ask()
    assert updates.cancel(base)
    assert updates.status(base, tmp_path)["progress"]["state"] == "taken back"


def test_preparing_refuses_what_is_not_newer_or_not_asked_for(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.2.0")
    served = published(tmp_path, "0.2.0", "0.1.0", "0.3.0")
    for version, words in (("0.2.0", "isn't newer"), ("0.1.0", "isn't newer")):
        with pytest.raises(updates.UpdateError, match=words):
            updates.prepare(base, version, fetch=fetcher(served), program=program, run=no_pip)
        assert not (base / "updates" / "request").exists()
        assert not list((base / "updates" / "incoming").iterdir())
    with pytest.raises(updates.UpdateError, match="isn't published"):
        updates.prepare(base, "0.9.0", fetch=fetcher(served), program=program, run=no_pip)
    with pytest.raises(updates.UpdateError):
        updates.prepare(base, "../etc", fetch=fetcher(served), program=program, run=no_pip)
    assert updates.status(base, program)["progress"]["state"] == "failed"
    with pytest.raises(updates.UpdateError, match="say which"):
        updates.prepare(base, None, None, fetch=fetcher(served), program=program, run=no_pip)


def test_a_changed_file_or_a_pre_release_for_a_final_machine_is_refused(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    served = published(tmp_path, "0.2.0", "0.3.0", **{"0.3.0": {"prerelease": True}})
    served[f"{updates.DOWNLOADS}/v0.2.0/{releases.REQUIREMENTS}"] = b"evil==1 --hash=sha256:0\n"
    with pytest.raises(updates.UpdateError, match="requirements.lock"):
        updates.prepare(base, "0.2.0", fetch=fetcher(served), program=program, run=no_pip)
    with pytest.raises(updates.UpdateError, match="pre-release"):
        updates.prepare(base, "0.3.0", fetch=fetcher(served), program=program, run=no_pip)
    assert not list((base / "updates" / "incoming").iterdir())
    assert not (base / "updates" / "request").exists()


def test_a_release_copied_over_by_hand_takes_the_same_path(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    source = tmp_path / "copied"
    _release(source, "0.2.0")
    (source / "extra.txt").write_text("not in the manifest")
    manifest = updates.prepare(base, source=source, program=program, run=no_pip)
    assert manifest.version == "0.2.0"
    staged = base / "updates" / "incoming" / "0.2.0"
    assert not (staged / "extra.txt").exists(), "only what the manifest names"
    assert (base / "updates" / "request").exists()


def test_pip_s_failure_is_said_in_words(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    served = published(tmp_path, "0.2.0")

    def failing(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "THESE PACKAGES DO NOT MATCH THE HASHES")

    with pytest.raises(updates.UpdateError, match="DO NOT MATCH"):
        updates.prepare(base, "0.2.0", fetch=fetcher(served), program=program, run=failing)
    assert not (base / "updates" / "request").exists()


def test_an_outcome_from_before_the_current_preparation_is_not_shown(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    outcome = tmp_path / "state" / "outcome.json"
    outcome.parent.mkdir()
    outcome.write_text(json.dumps({"at": "2026-01-01T10:00:00+00:00", "outcome": "installed"}))
    assert updates.status(base, program, outcome)["outcome"]["outcome"] == "installed"
    updates._progress(base, "0.3.0", "getting")  # now: later than that outcome
    assert updates.status(base, program, outcome)["outcome"] == {}
    outcome.write_text(json.dumps({"at": "2099-01-01T00:00:00+00:00", "outcome": "rolled back"}))
    assert updates.status(base, program, outcome)["outcome"]["outcome"] == "rolled back"


def test_a_version_already_installed_is_no_longer_announced(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    served = published(tmp_path, "0.2.0")
    served[REPO_LIST] = listing(("v0.2.0", False, False))
    updates.check(base, fetcher(served), program)
    assert updates.notice(base, program)["version"] == "0.2.0"
    import shutil

    shutil.rmtree(program)
    installed_at(program, "0.2.0")  # the update went through; the day's check still names it
    assert updates.notice(base, program) is None
    assert updates.status(base, program)["newest"] is None


def test_pip_taking_too_long_is_a_failure_in_words(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    served = published(tmp_path, "0.2.0")

    def slow(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 0))

    with pytest.raises(updates.UpdateError, match="within"):
        updates.prepare(base, "0.2.0", fetch=fetcher(served), program=program, run=slow)
    assert updates.status(base, program)["progress"]["state"] == "failed"
    assert not (base / "updates" / "request").exists()


def test_a_wheelhouse_copied_with_the_release_means_nothing_is_fetched(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    source = tmp_path / "copied"
    _release(source, "0.2.0")
    (source / "wheels").mkdir()
    (source / "wheels" / "dep-1.0-py3-none-any.whl").write_bytes(b"dep")

    commands = []

    def offline_pip(command, **kwargs):
        commands.append(command)
        return no_pip(command)

    updates.prepare(base, source=source, program=program, run=offline_pip)
    (command,) = commands
    assert "--no-index" in command and command[command.index("--find-links") + 1] == str(
        source / "wheels"
    ), "pip takes them from the wheelhouse, by hash, and fetches nothing"
    assert (base / "updates" / "request").exists()


def test_one_check_or_preparation_at_a_time_on_the_machine(base, tmp_path, trusted):
    """The page's thread and `checker update` in a terminal share the folder: a file lock."""
    from checker.files import locked

    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    served = published(tmp_path, "0.2.0")
    served[REPO_LIST] = listing(("v0.2.0", False, False))
    assert updates.nobody_working(base)
    with locked(base / "updates" / "work", wait=0):
        assert not updates.nobody_working(base)
        with pytest.raises(updates.UpdateError, match="under way"):
            updates.prepare(base, "0.2.0", fetch=fetcher(served), program=program, run=no_pip)
        with pytest.raises(updates.UpdateError, match="under way"):
            updates.check(base, fetcher(served), program)
        with pytest.raises(updates.UpdateError, match="under way"):
            updates.check_now(base)
    assert updates.nobody_working(base), "released with the lock"


def test_a_preparation_the_web_process_abandoned_is_shown_as_failed(base, tmp_path, trusted):
    program = tmp_path / "opt"
    installed_at(program, "0.1.0")
    updates._progress(base, "0.2.0", "dependencies")
    found = updates.status(base, program)["progress"]
    assert found["state"] == "failed" and "stopped part way" in found["words"]
    from checker.files import locked

    with locked(base / "updates" / "work", wait=0):  # someone is working on it: as it says
        assert updates.status(base, program)["progress"]["state"] == "dependencies"


def test_a_background_start_is_refused_while_a_terminal_holds_the_lock(base, tmp_path, trusted):
    """`checker update` in a terminal holds the file lock for minutes: the page is told, and nothing
    is written over the running preparation's files."""
    from checker.files import locked

    folder = base / "updates"
    before = sorted(p.name for p in folder.iterdir()) if folder.exists() else []
    with locked(folder / "work", wait=0):
        assert not updates.prepare_in_background(base, "0.2.0")
        assert not updates.check_in_background(base)
    after = sorted(p.name for p in folder.iterdir())
    assert "progress.json" not in after and "check.json" not in after, (before, after)
    assert not updates._lock.locked(), "released again"


@pytest.mark.parametrize("bad", [b"[" * 60_000, b'{"a":' * 60_000])
def test_a_list_nested_too_deeply_is_said_so(bad):
    with pytest.raises(updates.UpdateError, match="couldn't be read"):
        updates.versions_listed(bad)


def test_a_version_of_thousands_of_digits_is_left_out():
    """int() refuses more than 4,300 digits, and the list isn't signed."""
    from checker import releases

    text = listing(("v1.2." + "3" * 4301, False, False), ("v0.1.0", False, False))
    assert updates.versions_listed(text) == ["0.1.0"]
    with pytest.raises(releases.ReleaseError):
        releases.version_key("1.2." + "3" * 4301)
