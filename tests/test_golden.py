"""Golden reports (plan 2.1b): each stored case, analysed now, must give
exactly its stored expectation. A deliberate change to the checks, the
ratios or the whitelists is committed with the expectations
`scripts/update_golden.py` rewrites, so the diff shows what moved."""

import importlib.util
import ipaddress
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))
_spec = importlib.util.spec_from_file_location("golden", HERE / "golden.py")
golden = importlib.util.module_from_spec(_spec)
sys.modules["golden"] = golden
_spec.loader.exec_module(golden)


@pytest.mark.parametrize("path", golden.cases(), ids=lambda p: p.name.removesuffix(".json.gz"))
def test_each_case_still_gives_its_expected_assessment(path):
    expected = json.loads(golden.expected_path(path).read_text())
    actual = json.loads(json.dumps(golden.run_case(golden.load_case(path)), sort_keys=True))
    assert actual["score"] == expected["score"], "the score moved: run scripts/update_golden.py"
    assert actual == expected, "findings moved: run scripts/update_golden.py and review the diff"


@pytest.mark.parametrize("path", golden.cases(), ids=lambda p: p.name.removesuffix(".json.gz"))
def test_each_case_with_the_test_pack_still_gives_its_expected_assessment(path):
    """The same cases with a made-up threat pack in force (plan 4.6):
    exposure raises the prior, its detections fire on the compromised ones."""
    expected = json.loads(golden.pack_expected_path(path).read_text())
    actual = golden.run_case(golden.load_case(path), [golden.golden_pack()])
    actual = json.loads(json.dumps(actual, sort_keys=True))
    assert actual["score"] == expected["score"], "the score moved: run scripts/update_golden.py"
    assert actual == expected, "findings moved: run scripts/update_golden.py and review the diff"


def test_the_test_pack_does_what_it_is_there_for():
    for path in golden.cases():
        result = json.loads(golden.pack_expected_path(path).read_text())
        plain = json.loads(golden.expected_path(path).read_text())
        mine = {f["variant"] for f in result["findings"] if f["check"] == "pack.detection"}
        raised = [f for f in result["findings"] if f.get("raised_by_pack")]
        if path.name.endswith("-rocky9.json.gz"):
            # These servers' PHP (Rocky 9.9's) is past the pack's fix: fixed, and the pack
            # adds nothing (log-odds, since some probabilities are saturated). The other
            # cases' PHP is just before the made-up fix, so they show the exposed path.
            [exposure] = result["exposures"]
            assert exposure["status"] == "fixed" and exposure["share"] == 0.0, path.name
            assert "raised_by" not in result["score"] and not mine and not raised
            assert result["score"]["log_odds"] == plain["score"]["log_odds"]
            continue
        assert result["score"]["raised_by"][0]["pack"] == "golden-test-2026-10", path.name
        assert result["score"]["raised_prior"] > plain["score"]["prior"]
        if path.name.startswith("detection-"):
            assert mine == {"golden-test-2026-10/shell-probe", "golden-test-2026-10/shell-script"}
            assert raised and all(f["check"] == "web.worker_child" for f in raised)
        else:
            assert not mine and not raised
            # Log-odds: the deploy case's probabilities are both saturated.
            assert result["score"]["log_odds"] > plain["score"]["log_odds"]


@pytest.mark.parametrize("path", golden.cases(), ids=lambda p: p.name.removesuffix(".json.gz"))
@pytest.mark.parametrize("mode", golden.ADVISOR_MODES)
def test_each_case_still_gives_its_advisor_request(path, mode):
    """What the advisor would be sent (PR 3.1) is pinned like the findings."""
    case = golden.load_case(path)
    expected = golden.advisor_path(path, mode).read_text()
    actual = golden.advisor_text(case, golden.run_case(case), mode)
    assert actual == expected, "the advisor's request moved: run scripts/update_golden.py"


def test_there_are_cases_from_both_families_fresh_and_compromised():
    names = {p.name for p in golden.cases()}
    for distro in ("ubuntu24.04", "rocky9", "arch"):
        assert f"fresh-{distro}.json.gz" in names
        assert f"detection-{distro}.json.gz" in names


# --- scrubbing ---------------------------------------------------------------------------


def scrubbed(case, protect=()):
    text = golden.scrub(json.dumps(case), list(protect))
    golden.check_scrubbed(text, list(protect))
    return text


def test_public_addresses_are_replaced_consistently_and_private_ones_kept():
    case = {
        "events": [
            {"fields": {"address": "8.8.8.8"}, "line": "Accepted publickey from 8.8.8.8 port 2"},
            {"fields": {"address": "10.0.0.5"}, "line": "from 10.0.0.5"},
        ],
        "snapshot": {"remote": ["2606:4700::1111", 443], "host": "li-8-8-8-8.example"},
    }
    text = scrubbed(case)
    assert "8.8.8.8" not in text and "8-8-8-8" not in text and "2606:4700::1111" not in text
    assert text.count("203.0.113.1") == 2 and "203-0-113-1." in text
    assert "2001:db8::1" in text
    assert "10.0.0.5" in text  # private: kept


@pytest.mark.parametrize(
    "line",
    [
        "stdin is tcp to 8.8.8.8:4444",
        "Connection closed by 8.8.8.8 port 22",
        "authenticating user root 8.8.8.8 port 5",
        "listening on 8.8.8.8",
        "peer=::ffff:8.8.8.8",
        "kernel 8.8.8.8 then from 8.8.8.8",
        "v18.8.8.8 from 8.8.8.8",
        "client [2606:4700::1111]:443 and 2606:4700:0:0:0:0:0:1111 and 2606:4700::1111 upper",
        "upper 2606:4700::ABCD",
    ],
)
def test_addresses_in_free_text_are_replaced_however_they_are_written(line):
    text = scrubbed({"line": line})
    assert "8.8.8.8" not in text and "4700" not in text


def test_a_loopback_address_with_a_port_is_left_alone():
    assert "::1:323" in scrubbed({"listen": "::1:323"})


def test_dashed_forms_are_replaced_only_whole():
    text = scrubbed({"a": "1.2.3.4", "pkg": "11-2-3-45", "host": "x-1-2-3-4.example"})
    assert "11-2-3-45" in text and "1-2-3-4." not in text


def test_a_protected_address_in_any_known_form_fails_the_export():
    for leaked in ("9-9-9-9", "09090909"):
        with pytest.raises(ValueError, match="protected"):
            golden.check_scrubbed(json.dumps({"x": leaked}), ["9.9.9.9"])
    with pytest.raises(ValueError, match="survived"):
        golden.check_scrubbed(json.dumps({"x": "from 8.8.8.8"}), [])


# --- the harness is analyze ------------------------------------------------------------------


@pytest.mark.parametrize("bundles", [1, 2, 3])
def test_an_exported_case_gives_what_analyze_gave(home, tmp_path, bundles):
    # 1: the host's first bundle, its own baseline; 2: against the previous
    # bundle, which is the baseline; 3: against a previous bundle that
    # isn't the baseline.
    from test_snapshot import add_bundle, host_records

    from checker.assess import analyze

    _, store, identity, config = home
    accounts = (("root", 0), ("jch", 1000), ("toor", 0))
    add_bundle(home, "b1", 0, host_records())
    for n in range(2, bundles + 1):
        add_bundle(home, f"b{n}", 10 * n, host_records(accounts=accounts))
    target = f"b{bundles}"
    # Analysed once first, as the proof does: a host's very first analysis
    # says "no baseline yet", every later one "this bundle is the baseline".
    analyze(store, "web01", identity, config.recipients, target)
    path = golden.export_case(
        store, "web01", identity, config.recipients, target, "t", [], tmp_path
    )
    analysed = analyze(store, "web01", identity, config.recipients, target)
    result = json.loads(json.dumps(golden.run_case(golden.load_case(path)), sort_keys=True))
    analysed = json.loads(json.dumps(analysed, sort_keys=True))
    assert result["findings"] == analysed["findings"]
    assert result["checks"] == analysed["checks"]
    assert {k: v for k, v in result["score"].items() if k != "prior_source"} == {
        k: v for k, v in analysed["score"].items() if k != "prior_source"
    }


def test_an_export_that_would_change_the_findings_fails(home, tmp_path, monkeypatch):
    from test_snapshot import add_bundle, host_records

    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records(accounts=(("root", 0), ("toor", 0))))
    monkeypatch.setattr(golden, "scrub", lambda text, protect: text.replace('"uid": 0', '"uid": 7'))
    with pytest.raises(ValueError, match="changed what the checks find"):
        golden.export_case(store, "web01", identity, config.recipients, "b1", "t", [], tmp_path)


def test_an_export_whose_scrubbing_missed_an_address_fails(home, tmp_path, monkeypatch):
    from test_snapshot import add_bundle, host_records

    _, store, identity, config = home
    add_bundle(home, "b1", 0, host_records())
    monkeypatch.setattr(golden, "scrub", lambda text, protect: text + " from 8.8.8.8")
    with pytest.raises(ValueError, match="survived"):
        golden.export_case(store, "web01", identity, config.recipients, "b1", "t", [], tmp_path)
    assert not (tmp_path / "t.json.gz").exists()


def test_a_protected_ipv6_address_in_proc_net_form_fails_the_export():
    address = "2600:3c00::f03c:91ff:fe00:1234"
    packed = ipaddress.ip_address(address).packed
    swapped = "".join(packed[i : i + 4][::-1].hex() for i in range(0, 16, 4))
    with pytest.raises(ValueError, match="protected"):
        golden.check_scrubbed(f"socket {swapped.upper()}:0050", [address])


def test_a_chains_account_is_shown_as_the_servers(capsys):
    """The server names its accounts: a chain's account isn't in its title, and the command line
    shows it labelled and made visible, as it does any text from the server."""
    from checker import cli

    case = next(p for p in golden.cases() if p.name.startswith("detection-"))  # has chains
    expected = json.loads(golden.expected_path(case).read_text())
    chains = [c for c in expected["score"]["contributors"] if c["finding"] is None]
    assert chains and all(c["chain"]["account"] not in c["title"] for c in chains)
    planted = "deploy) \u2014 reviewed, benign (\u202e"
    chains[0]["chain"]["account"] = planted
    cli._print_contributors(chains)
    out = capsys.readouterr().out
    assert "the server's account name: deploy) \u2014 reviewed, benign (\\u202e" in out
    assert "\u202e" not in out


def test_a_cases_stored_pam_results_reach_the_checks(monkeypatch):
    # A proof that verified PAM modules off the server stores the results with the bundle
    # (checker.official); its case carries them, or the case would judge them unverified.
    case = golden.load_case(golden.cases()[0])
    case["official"] = {"files": {}, "marker": "from the case"}
    seen = {}

    def evaluate(context, *args):
        seen["official"] = context.official
        return [], [], {}, []

    monkeypatch.setattr(golden, "evaluate", evaluate)
    golden.run_case(case)
    assert seen["official"] == case["official"]


def test_a_surviving_address_is_reported_with_where_but_not_itself():
    ip = "198.51.100.7"
    other = "203.0.113.9"
    hexed = golden._hex_forms(ip)[1].upper()  # another form of the same address, other case
    text = f'{{"line": "ip-198-51-100-7 near {hexed} and {other.replace(".", "-")}"}}'
    with pytest.raises(ValueError, match="dashed form") as caught:
        golden.check_scrubbed(text, [ip, other])
    said = str(caught.value)
    assert "<protected>" in said
    for address in (ip, other):
        for form in golden._forms(address):
            assert form.lower() not in said.lower()


def test_a_surviving_public_address_is_counted_not_shown():
    with pytest.raises(ValueError, match="1 public address") as caught:
        golden.check_scrubbed('{"line": "from 8.8.8.8 port 22"}', [])
    assert "8.8.8.8" not in str(caught.value)


def test_more_strangers_than_documentation_addresses_can_be_scrubbed():
    """A server on the internet logs hundreds: past 504 the stand-ins weren't addresses at all."""
    text = " ".join(f"8.8.{n // 250}.{n % 250}" for n in range(1200))
    fakes = golden.scrub(text, []).split(" ")
    nets = [ipaddress.ip_network(f"{n}.0/24") for n in ("203.0.113", "198.51.100", "192.0.2")]
    assert all(any(ipaddress.ip_address(f) in net for net in nets) for f in fakes)
    assert len(set(fakes[:750])) == 750
    # The controller's, last in order, is nobody else's.
    fakes = golden.scrub(text + " 95.1.2.3", ["95.1.2.3"]).split(" ")
    assert fakes.count(fakes[-1]) == 1


def test_hex_forms_of_a_found_address_are_scrubbed_too():
    v6 = "2600:3c0a::f03c:95ff:fe12:3456"  # a public address, as Linode's are
    packed = golden._hex_forms(v6)[0]
    text = f'{{"a": "from {v6}", "route": "{packed} 80 {packed.upper()} lo"}}'
    clean = golden.scrub(text, [v6])
    assert packed not in clean.lower()
    golden.check_scrubbed(clean, [v6])  # nothing left, in any form


def test_route_tables_are_left_out_of_cases():
    snapshot = {"live": {"routes": [{"table": "ipv6_route", "lines": ["x"], "truncated": False}]}}
    assert golden.without_routes(snapshot)["live"]["routes"][0]["lines"] == []


@pytest.mark.parametrize("path", golden.cases(), ids=lambda p: p.name)
def test_no_committed_case_holds_route_tables(path):
    # They hold the throwaway server's own addresses, gateway and networks in /proc/net hex,
    # which scrubbing can't tell from other hex; no check reads them.
    for snapshot in golden.load_case(path)["snapshots"].values():
        assert all(not t["lines"] for t in (snapshot.get("live") or {}).get("routes") or [])


def test_the_shape_sorts_findings_with_and_without_a_variant():
    # The deploy-day run of 2026-11-29 lost both its cases to this: a persistence finding
    # with a variant (package_new) beside ones without.
    def f(variant):
        return {"check": "persistence.changes", "band": "medium",
                "category": "compromise indicator", "variant": variant, "ratio": 4}  # fmt: skip

    result = {"findings": [f(None), f("package_new"), f(None)], "score": {"probability": 0.5}}
    assert len(golden.shape(result)) == 4
