"""What the page tells someone who has never read a log (PR 5.3). Above all, it must
never sound more reassuring than the evidence."""

from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("django")

from checker.fleet import UNREADABLE, FleetHost  # noqa: E402
from checker.report import OLDER_CHECKS  # noqa: E402
from checker.web.wording import DOUBTS, ago, headline, plain_doubt, row, rows_for  # noqa: E402

NOW = datetime(2027, 1, 2, 12, tzinfo=UTC)


def analysed(band, **extra):
    extra.setdefault("first", False)
    return FleetHost("h", state="analysed", band=band, probability=0.5, **extra)


@pytest.mark.parametrize(
    ("band", "tone", "words"),
    [
        ("Critical", "critical", "Strong signs"),
        ("High", "high", "Signs of a break-in"),
        ("Elevated", "elevated", "warning signs"),
        ("Low", "low", "No strong signs"),
    ],
)
def test_each_band_in_plain_words(band, tone, words):
    made = row(analysed(band), NOW)
    assert made.tone == tone and words in made.verdict


def test_no_verdict_claims_a_server_is_clean_or_safe():
    for band in ("Critical", "High", "Elevated", "Low"):
        made = row(analysed(band), NOW)
        text = f"{made.verdict} {made.action}".lower()
        assert "clean" not in text and "safe" not in text and "no break-in" not in text


@pytest.mark.parametrize("band", ["Low", "Elevated"])
def test_doubt_takes_the_reassurance_away(band):
    made = row(analysed(band, doubts=("collected more than 3 days ago",)), NOW)
    assert made.flags == ("This server hasn't been checked recently.",) and made.old
    assert not any("checked recently" in n for n in made.notes), "said once, under the verdict"
    assert made.tone == ("unknown" if band == "Low" else "elevated")
    if band == "Low":
        assert "fresh check" in made.action
    else:  # the warning stays: a doubt doesn't replace it
        assert "Look into this soon" in made.action and "may have changed" in made.action


@pytest.mark.parametrize("band", ["High", "Critical"])
def test_doubt_never_softens_a_serious_result(band):
    plain = row(analysed(band), NOW)
    made = row(analysed(band, doubts=("its last collection was failed",)), NOW)
    assert made.tone == plain.tone and made.verdict == plain.verdict
    assert made.action.startswith(plain.action) and "may have changed" in made.action


@pytest.mark.parametrize(
    "state",
    ["not_analysed", "no_evidence", "collections_failed", "purged"],
)
def test_no_result_never_reads_as_fine(state):
    made = row(FleetHost("h", state=state), NOW)
    assert made.tone == "unknown" and "othing" in made.verdict and made.action


CAUTIONS = [
    ({"exposed": {"p": "vulnerable"}}, "Open to a known threat", "Update"),
    ({"exposed": {"p": "can't judge"}}, "May be open", "which version"),
    ({"stale_code": 1}, "before a fix", "Restart"),
    ({"unjudged": ("p",)}, "Can't tell", "fresh check"),
    ({"counts": {"hygiene/high": 4}}, "Serious problems", "Look into"),
    ({"counts": {"exposure/critical": 1}}, "Serious problems", "Look into"),
    ({"counts": {"compromise indicator/high": 1}}, "Serious problems", "Look into"),
    ({"hygiene": "critical"}, "Serious problems", "Look into"),
    ({"threat_signs": 1}, "sign of a known threat", "today"),
    ({"band_before": "Elevated"}, "there were last time", "what changed"),
    ({"doubts": ("part of this server couldn't be read: x",)}, "don't rely", "Ask"),
    ({"band_before": "High"}, "there were last time", "what changed"),
    ({"band_before": "Critical"}, "there were last time", "what changed"),
    ({"rescored_from": "Critical"}, "there were last time", "what changed"),
    ({"resolved": 1}, "there were last time", "what changed"),
    ({"not_seen": 1}, "there were last time", "what changed"),
    ({"suppressed": 1}, "there were last time", "what changed"),
    ({"before_unreadable": True}, "history can't be read", "Ask"),
    ({"doubts": ("no authentication log events: x",)}, "can't see this server's logs", "Ask"),
    ({"doubts": ("no system journal events: x",)}, "can't see this server's logs", "Ask"),
    ({"doubts": ("it can see less than before: x",)}, "don't rely", "Ask"),
    ({"doubts": ("checks that couldn't run: x",)}, "don't rely", "Ask"),
    ({"doubts": ("the threat packs in force have changed",)}, "current threat updates", "fresh"),
    ({"doubts": ("collected more than 3 days ago",)}, "don't rely", "fresh"),
]


@pytest.mark.parametrize(("fields", "verdict", "action"), CAUTIONS)
def test_green_has_to_be_earned(fields, verdict, action):
    made = row(analysed("Low", **fields), NOW)
    assert made.tone == "unknown"
    assert verdict in made.verdict and action in made.action
    title, tone = headline([made, row(analysed("Low"), NOW)])
    assert tone == "unknown" and "1 of your 2 servers needs a closer look" in title


def test_a_plain_low_result_is_the_only_green_one():
    made = row(analysed("Low", first=False), NOW)
    assert made.tone == "low" and made.action == "" and made.notes == ()


@pytest.mark.parametrize("fields", [c[0] for c in CAUTIONS])
def test_a_fixed_exposure_alone_or_any_caution_leaves_serious_results_serious(fields):
    made = row(analysed("Critical", **fields), NOW)
    assert made.tone == "critical" and made.verdict == "Strong signs of a break-in"


def test_log_tampering_is_only_mentioned_for_logs():
    assert "covers their tracks" not in plain_doubt("it can see less than before: clock is off")


def test_exposure_lines_alone_do_not_claim_a_sign_was_found():
    line = "h: exposed to threat pack p1 v1 (exposed while the threat was active, fixed since)"
    made = row(analysed("Low", changes=(line,), exposed={"p1": "fixed"}), NOW)
    assert made.tone == "low" and "sign of" not in made.verdict


def test_an_unknown_fix_time_is_not_stated_as_having_been_open():
    records = {"p1": {"status": "fixed", "fix_time_exact": False}}
    made = row(analysed("Low", exposed={"p1": "fixed"}, pack_records=records), NOW)
    assert made.exposures[0].startswith("May have been open")


def test_with_part_of_the_package_history_unread_it_is_not_stated_as_having_been_open():
    made = row(analysed("Low", exposed={"p1": "fixed"}, package_history_incomplete=True), NOW)
    assert made.exposures[0].startswith("May have been open")


def test_an_unknown_fix_time_with_old_code_running_stays_hedged():
    records = {"p1": {"status": "fixed", "fix_time_exact": False}}
    host = analysed("Low", stale_code=1, exposed={"p1": "fixed"}, pack_records=records)
    words = row(host, NOW).exposures[0]
    assert words.startswith("May have been open") and "has a fix installed" in words


def test_a_long_list_of_changes_stays_short_on_the_list_of_servers():
    lines = tuple(f"h: new high: Finding {n}" for n in range(9))
    made = row(analysed("Critical", changes=lines), NOW)
    assert len(made.changes) == 4 and made.changes[3] == "and 6 more on this server's page"


def test_a_fix_not_yet_running_is_not_called_fixed():
    made = row(analysed("Low", stale_code=1, exposed={"p1": "fixed"}), NOW)
    assert "fixed now" not in " ".join(made.exposures)
    assert "fix installed" in made.exposures[0]


def test_a_fixed_exposure_does_not_block_green_but_is_said():
    made = row(analysed("Low", first=False, exposed={"p": "fixed"}), NOW)
    assert made.tone == "low" and "is fixed now: p" in made.exposures[0]


def test_may_have_changed_is_only_said_when_time_explains_it():
    timed = row(analysed("High", doubts=("its last collection was failed",)), NOW)
    assert "may have changed" in timed.action
    blind = row(analysed("High", doubts=("no authentication log events: x",)), NOW)
    assert "may have changed" not in blind.action
    assert any("covers their tracks" in n for n in blind.notes)


def test_a_removed_server_is_not_counted_as_fine_or_told_to_run_a_check():
    made = row(analysed("Low", removed=True, doubts=("collected more than 3 days ago",)), NOW)
    assert made.tone == "removed" and "check" not in made.action.lower()
    assert headline([made]) == ("No servers being checked", "unknown")
    fine = row(analysed("Low", first=False), NOW)
    assert headline([made, fine])[0] == "No strong signs of a break-in on your server"


def test_a_removed_server_with_a_bad_result_stays_loud():
    made = row(analysed("Critical", removed=True), NOW)
    assert made.tone == "critical"
    assert "needs attention" in headline([made, row(analysed("Low"), NOW)])[0]


def test_gaps_and_a_first_check_are_said_without_taking_green_away():
    made = row(analysed("Low", gaps=2, first=True), NOW)
    assert made.tone == "low", "routine gaps don't take green away"
    assert any("2 things couldn't be checked on this server." == n for n in made.notes)
    assert made.flags == () and not made.partial, "nor make a partial check: a quiet note"
    assert made.coverage == "2 things couldn't be checked"
    assert any("first check" in n for n in made.notes)


@pytest.mark.parametrize(
    "doubt",
    ["this collection was partial", "part of this server couldn't be read: not collected: x"],
)
def test_a_check_the_tool_says_saw_only_part_is_flagged_once(doubt):
    made = row(analysed("Low", doubts=(doubt,), gaps=1), NOW)
    assert made.partial and made.flags == ("Part of this server couldn't be checked.",)
    assert made.tone == "unknown" and made.verdict == "No strong signs, but don't rely on this yet"
    assert made.action, "the caution's own action still says what to do"
    assert made.coverage == "Partial check: 1 thing couldn't be checked"
    said = " ".join(made.notes)
    assert "only saw part" not in said and "couldn't be read" not in said
    assert "couldn't be checked" not in said, "the flag says it"
    bare = row(analysed("Elevated", doubts=("this collection was partial",)), NOW)
    assert bare.coverage == "Partial check"


def test_a_full_check_says_nothing_about_coverage():
    whole = row(analysed("Low"), NOW)
    assert whole.flags == () and whole.coverage == "" and not whole.old and not whole.partial


def test_no_estimate_has_no_old_or_partial_flags():
    made = row(
        FleetHost("h", state="not_analysed", gaps=2, doubts=("collected more than 3 days ago",)),
        NOW,
    )
    assert made.flags == () and made.coverage == ""


def test_older_checks_are_said():
    made = row(analysed("Low", first=False, out_of_date=(OLDER_CHECKS,)), NOW)
    assert any("older version" in n for n in made.notes) and made.tone == "low"


@pytest.mark.parametrize(
    ("line", "shown"),
    [
        ("h: now high (was medium): A thing", "A thing (now more serious)"),
        ("h: new medium: A thing (threat pack p)", "A thing (threat pack p)"),
        ("h: newly weighed by a threat pack: A thing", "A thing"),
        ("h: check auth.sudo failed", None),
    ],
)
def test_each_kind_of_change_in_plain_words(line, shown):
    made = row(analysed("High", changes=(line,)), NOW)
    assert made.changes == ((shown,) if shown else ())


def test_a_host_name_with_a_colon_is_not_split():
    host = FleetHost("a: b", state="analysed", band="High", changes=("a: b: Low to High (55.0%)",))
    assert row(host, NOW).changes == ()


@pytest.mark.parametrize("band", [["a"], {"a": 1}, 5, None, "Odd"])
def test_an_odd_band_is_not_a_crash_or_a_pass(band):
    made = row(FleetHost("h", state="analysed", band=band, probability=0.5), NOW)
    assert made.tone in ("unknown", "critical")


def test_a_low_band_with_no_real_probability_is_not_green():
    made = row(FleetHost("h", state="analysed", band="Low", first=False), NOW)
    assert made.tone == "unknown" and made.verdict == "No score"


@pytest.mark.parametrize("why", list(UNREADABLE))
def test_an_unreadable_result_is_loud_and_says_why(why):
    made = row(FleetHost("h", state="unreadable", unreadable_why=why), NOW)
    assert made.tone == "critical"
    assert made.notes[0].lower() == f"{UNREADABLE[why]}.".lower()


def test_the_last_readable_result_is_not_shown_as_the_current_one():
    made = row(FleetHost("h", state="unreadable", last_readable_band="High"), NOW)
    assert made.verdict == "This result can't be read"
    assert any("last result that could be read" in n for n in made.notes)


@pytest.mark.parametrize(
    ("doubt", "words"),
    [
        ("its last collection was failed", "didn't finish"),
        ("this collection was partial (module x: timeout)", "part of this server"),
        ("a newer collection hasn't been analysed", "newer check"),
        ("collected more than 3 days ago", "checked recently"),
        ("checks that couldn't run: a", "couldn't run"),
        ("it can see less than before: no mail log", "covers their tracks"),
        ("it can see less than before: the clock is off", "can see less"),
        ("no authentication log events: y", "logins"),
        ("no system journal events: y", "own log"),
        ("the whitelist has changed", "Settings have changed"),
        ("a whitelist rule has expired", "Settings have changed"),
        ("the threat packs in force have changed", "which ones apply here, have changed"),
        ("the host's starting probability has changed", "Settings have changed"),
        ("its whitelist can't be read", "accepted activity"),
        ("part of its analysis couldn't be worked out", "couldn't be worked out"),
    ],
)
def test_each_doubt_the_tool_gives_has_plain_words(doubt, words):
    assert words in plain_doubt(doubt)


def test_a_doubt_with_no_wording_is_still_shown():
    assert plain_doubt("something new") == "something new"


def test_every_reason_for_doubt_in_the_fleet_has_a_wording():
    """A new reason added to the fleet view must not reach people in the tool's jargon."""
    import re
    from pathlib import Path

    from checker import fleet, report

    text = Path(fleet.__file__).read_text() + Path(report.__file__).read_text()
    starts = [start for start, _, _ in DOUBTS]
    said = re.findall(r'doubts(?:\.append\(|\s*=\s*\()f?"([^"{]+)', text)
    said += re.findall(r'(?:analyse|rescore|reasons)\.append\(f?"([^"{]+)', text)
    said = [s for s in said if s != "analysed by an older version of the checks"]
    assert said
    for reason in said:
        assert any(reason.startswith(s) for s in starts), reason


def test_several_settings_reasons_are_said_once():
    doubts = ("the whitelist has changed", "the host's starting probability has changed")
    assert len(row(analysed("Low", doubts=doubts), NOW).notes) == 1


def test_warnings_not_seen_are_not_called_gone():
    made = row(analysed("Low", not_seen=2), NOW)
    assert any("doesn't mean they've gone" in n for n in made.notes)


def test_warnings_hidden_by_a_list_are_said():
    assert any("hidden" in n for n in row(analysed("Low", suppressed=1), NOW).notes)


def test_warnings_no_longer_found_are_not_good_news():
    made = row(analysed("Low", resolved=1, band_before="High"), NOW)
    assert any("removing what they left behind" in n for n in made.notes)
    assert made.tone == "unknown"


def test_new_findings_are_listed_and_the_band_move_said_once():
    host = analysed(
        "Critical",
        band_before="Low",
        changes=("h: Low to Critical (98.8%)", "h: new critical: An account has UID 0"),
    )
    made = row(host, NOW)
    assert made.changes == ("An account has UID 0",)
    assert any("The check before showed: no strong signs" in n for n in made.notes)


def test_a_finding_whose_title_says_to_is_still_listed():
    made = row(analysed("High", changes=("h: new high: A login to root from a new address",)), NOW)
    assert made.changes == ("A login to root from a new address",)


def test_exposure_lines_are_said_once():
    line = "h: exposed to threat pack p1 v1 (vulnerable now)"
    host = analysed("High", changes=(line,), exposed={"p1": "vulnerable"})
    made = row(host, NOW)
    assert made.changes == () and len(made.exposures) == 1


def test_a_line_in_no_usual_form_is_shown_not_dropped():
    assert row(analysed("High", changes=("odd line",)), NOW).changes == ("odd line",)


def test_exposures_in_plain_words():
    host = analysed("Low", exposed={"p1": "vulnerable", "p2": "fixed", "p3": "can't judge"})
    text = " ".join(row(host, NOW).exposures)
    assert "Open to a known threat now: p1" in text
    assert "is fixed now: p2" in text and "can't tell: p3" in text


@pytest.mark.parametrize(
    ("before", "words"),
    [
        (timedelta(minutes=5), "within the last hour"),
        (timedelta(hours=1), "1 hour ago"),
        (timedelta(hours=5), "5 hours ago"),
        (timedelta(days=1), "1 day ago"),
        (timedelta(days=11), "11 days ago"),
    ],
)
def test_how_long_ago(before, words):
    assert words in ago((NOW - before).isoformat(), NOW)


def test_a_date_that_cannot_be_read_or_is_in_the_future_says_nothing():
    assert ago("not a date", NOW) == "" and ago(None, NOW) == ""
    assert ago((NOW + timedelta(days=400)).isoformat(), NOW) == ""


@pytest.mark.parametrize(
    ("bands", "words", "tone"),
    [
        (["Critical", "Low", "Low"], "1 of your 3 servers needs attention now", "critical"),
        (["Critical", "High", "Low"], "2 of your 3 servers need attention now", "critical"),
        (["Critical"], "Your server needs attention now", "critical"),
        (["Elevated", "Low"], "1 of your 2 servers has some warning signs", "elevated"),
        (["Low", "Low"], "No strong signs of a break-in on your 2 servers", "low"),
        (["Low"], "No strong signs of a break-in on your server", "low"),
    ],
)
def test_the_answer_at_the_top(bands, words, tone):
    assert headline(rows_for([analysed(b) for b in bands], NOW)) == (words, tone)


def test_the_answer_never_reassures_past_a_server_nobody_can_vouch_for():
    rows = rows_for([analysed("Low"), FleetHost("x", state="no_evidence")], NOW)
    assert headline(rows) == ("1 of your 2 servers needs a closer look", "unknown")
    doubted = rows_for([analysed("Low", doubts=("collected more than 3 days ago",))], NOW)
    assert headline(doubted)[1] == "unknown"


def test_a_serious_server_leads_even_with_others_unknown():
    rows = rows_for([FleetHost("x", state="no_evidence"), analysed("High")], NOW)
    assert headline(rows)[1] == "critical"


def test_no_servers():
    assert headline([]) == ("No servers yet", "unknown")


def test_trouble_making_a_row_is_loud_and_keeps_the_rest(monkeypatch):
    def broken(host):
        raise TypeError("odd")

    monkeypatch.setattr("checker.web.wording._cautions", _once(broken))
    made = row(analysed("Low"), NOW)
    assert made.tone == "critical" and made.verdict == "This result can't be read"


def _once(broken):
    calls = []

    def call(host):
        if not calls:
            calls.append(1)
            return broken(host)
        return [], []

    return call


def test_an_unreadable_result_makes_the_answer_urgent():
    rows = rows_for([FleetHost("x", state="unreadable"), analysed("Low")], NOW)
    assert "1 of your 2 servers needs attention" in headline(rows)[0]


def test_only_a_removed_server_with_nothing_worrying_goes_out_of_sight():
    """ "No longer checked" is a filter of its own on the Servers page, out of the list's sight,
    so only a removed server with nothing worrying may go there (U.3-2 review)."""
    stale = analysed(
        "Low",
        removed=True,
        doubts=("collected more than 3 days ago", "the threat packs in force have changed"),
    )
    for host in (
        analysed("Low", removed=True),
        stale,
        FleetHost("never", None, "no_evidence", removed=True),
        FleetHost("deleted", None, "purged", removed=True),
    ):
        assert row(host, NOW).tone == "removed", host
    for host in (
        FleetHost("x", None, "analysis_stopped", last_readable_band="Critical", removed=True),
        FleetHost("x", None, "collections_failed", removed=True),
        analysed("Low", removed=True, doubts=("no authentication log events: x",)),
        analysed("Low", removed=True, exposed={"p": "vulnerable"}),
        analysed("Low", removed=True, band_before="High"),
        analysed("Elevated", removed=True),
        analysed("Low", removed=True, doubts=("a newer collection hasn't been analysed",)),
        analysed("Low", removed=True, doubts=("its last collection was failed",)),
        analysed("Low", removed=True, doubts=("this collection was partial (module auth)",)),
        FleetHost("x", None, "analysed", None, 0.9, removed=True),
        FleetHost("x", None, "analysed", "Severe", 0.02, removed=True),
    ):
        made = row(host, NOW)
        assert made.tone != "removed", host
        assert "No longer on your list of servers" in " ".join(made.notes)


# U.5-1: findings from one check and variant share a card (decision 5, John, 2026-12-12).


def _found(check, variant, band="high", **extra):
    return {
        "check": check,
        "variant": variant,
        "band": band,
        "category": "compromise indicator",
        "title": f"{check} {variant}",
        "summary": "s",
        **extra,
    }


def test_findings_from_one_check_and_variant_share_a_card():
    from checker.web.wording import host_details

    findings = [
        _found("process.web_child", "shell"),
        _found("process.web_child", "recon"),
        _found("process.web_child", "recon"),
        _found("process.web_child", "recon", band="critical"),
        _found("process.web_child", "recon", raised_by_pack="p1 v1 (x)"),
        {**_found("process.web_child", "recon"), "check": None},
        {**_found("process.web_child", "recon"), "check": None},
    ]
    cards = host_details({"findings": findings})["sections"][0]["cards"]
    shapes = sorted([r["number"] for r in c["rows"]] for c in cards)
    # Same check and variant together; another rating, another threat or no check: their own.
    assert shapes == [[1], [2, 3], [4], [5], [6], [7]], shapes
    pair = next(c for c in cards if len(c["rows"]) == 2)
    assert pair["numbers"] == [2, 3] and pair["band_class"] == "high"


def test_findings_that_need_other_words_or_techniques_keep_their_own_cards():
    from checker.web.wording import host_details

    # Same check, no variant, the same rating: the title gives each its own words.
    findings = [
        {**_found("files.dev", None), "title": "A device node outside /dev"},
        {**_found("files.dev", None), "title": "A regular file under /dev"},
        {**_found("pack.exposure", "vulnerable"), "attack": ["T1190"]},
        {**_found("pack.exposure", "vulnerable"), "attack": ["T1505.003"]},
    ]
    cards = host_details({"findings": findings})["sections"][0]["cards"]
    assert all(len(c["rows"]) == 1 for c in cards), [c["numbers"] for c in cards]
    assert len({c["meaning"] for c in cards[:2]}) == 2


def test_a_finding_in_a_chain_says_what_its_linked_with():
    from checker.web.wording import host_details

    findings = [_found("ssh.login", "guessed"), _found("account.changes", "new"), _found("x", "y")]
    chain = {"title": "A guessed login, then a new key", "findings": [0, 1, "odd", True, 9]}
    sections = host_details({"findings": findings, "score": {"chains": [chain, "odd"]}})["sections"]
    rows = {r["number"]: r for c in sections[0]["cards"] for r in c["rows"]}
    assert rows[1]["links"][0]["with"] == [2] and rows[2]["links"][0]["with"] == [1], "no F-10"
    assert rows[1]["links"][0]["title"] == "a guessed login, then a new key"
    assert rows[3]["links"] == []
    twice = {"title": "A guessed login, then a new key", "findings": [0, 0, 1]}
    sections = host_details({"findings": findings, "score": {"chains": [twice, twice]}})["sections"]
    rows = {r["number"]: r for c in sections[0]["cards"] for r in c["rows"]}
    assert rows[1]["links"] == [{"with": [2], "title": "a guessed login, then a new key"}]
    assert rows[2]["links"][0]["with"] == [1], "a number said once"
    findings[1] = {**findings[1], "suppressed_by": {"rule": "r"}}
    sections = host_details({"findings": findings, "score": {"chains": [chain]}})["sections"]
    rows = {r["number"]: r for c in sections[0]["cards"] for r in c["rows"]}
    assert rows[1]["links"] == [{"with": [], "title": "a guessed login, then a new key"}], (
        "F-2 is hidden as accepted: no card to link to, but F-1 still says it's in a pattern"
    )
    findings[1] = {**_found("account.changes", "new"), "band": "info"}
    sections = host_details({"findings": findings, "score": {"chains": [chain]}})["sections"]
    rows = {r["number"]: r for c in sections[0]["cards"] for r in c["rows"]}
    assert rows[1]["links"][0]["with"] == [], "F-2 is folded into For information"
    sections = host_details(
        {"findings": findings, "score": {"chains": [{**chain, "title": "SSH keys added"}]}}
    )["sections"]
    rows = {r["number"]: r for c in sections[0]["cards"] for r in c["rows"]}
    assert rows[1]["links"][0]["title"] == "SSH keys added"
    odd = [{"title": "IPv6 then root", "findings": [0, 1]}, {"title": "  ", "findings": [0, 2]}]
    odd += [{"title": "A b", "findings": [0, 1]}, {"title": "A b", "findings": [0, 1, 0]}]
    sections = host_details({"findings": findings, "score": {"chains": odd}})["sections"]
    rows = {r["number"]: r for c in sections[0]["cards"] for r in c["rows"]}
    assert [x["title"] for x in rows[1]["links"]] == ["IPv6 then root", "", "a b"], rows[1]


# U.5-3: the overview list and the filters.


def _many(count=16, **extra):
    findings = []
    for n in range(count):
        findings.append(
            {
                "check": f"c{n % 3}",
                "variant": "v",
                "band": ("critical", "high", "medium")[n % 3],
                "category": ("compromise indicator", "exposure")[n % 2],
                "title": f"t{n}",
                "summary": "s",
                "new": n == 4,
                **extra,
            }
        )
    findings.append({**findings[0], "band": "info", "title": "minor"})
    return findings


def test_the_filters_show_only_past_fifteen_findings():
    from checker.web.wording import host_details, narrowed

    few = narrowed(host_details({"findings": _many(15)}), {"severity": "critical"})
    assert not few["filters"]["offered"] and len(few["overview"]) == 15, "ignored with none"
    many = narrowed(host_details({"findings": _many(16)}), {})
    assert many["filters"]["offered"] and not many["filters"]["narrowing"]
    assert [b for b, _ in many["filters"]["choices"]["severity"]] == ["critical", "high", "medium"]
    assert [k for k, _ in many["filters"]["choices"]["section"]] == ["signs", "threats"]
    assert many["filters"]["choices"]["new"] is True
    assert sorted(r["number"] for r in many["overview"]) == list(range(1, 17))
    order = [r["number"] for s in many["sections"] for c in s["cards"] for r in c["rows"]]
    assert [r["number"] for r in many["overview"]] == order, "in the cards' order"


@pytest.mark.parametrize(("count", "shown"), [(3, False), (4, True)])
def test_the_overview_shows_from_four_findings(count, shown):
    from checker.web.wording import host_details, narrowed

    found = narrowed(host_details({"findings": _many(count)}), {})
    assert found["overview_shown"] is shown and not found["filters"]["offered"]


def test_the_overview_is_split_by_section_in_the_cards_order():
    from checker.web.wording import host_details, narrowed

    found = narrowed(host_details({"findings": _many(16)}), {})
    titles = [title for title, _ in found["overview_sections"]]
    assert titles == ["Possible signs of a break-in", "Known threats and exposed settings"]
    split = [r["number"] for _, rows in found["overview_sections"] for r in rows]
    assert split == [r["number"] for r in found["overview"]]
    assert all(r["number"] % 2 == 1 for r in found["overview_sections"][0][1]), "signs: odd F-n"


def test_a_finding_in_no_known_section_can_be_filtered_by_its_own():
    from checker.web.wording import host_details, narrowed

    findings = _many(16)
    findings[2] = {**findings[2], "category": "something new"}
    found = narrowed(host_details({"findings": findings}), {"section": "other"})
    assert [r["number"] for r in found["overview"]] == [3]


@pytest.mark.parametrize(
    ("query", "numbers"),
    [
        ({"severity": "critical"}, [1, 4, 7, 10, 13, 16]),
        ({"section": "threats"}, [2, 4, 6, 8, 10, 12, 14, 16]),
        ({"severity": "critical", "section": "threats"}, [4, 10, 16]),
        ({"new": "1"}, [5]),
        ({"severity": "info"}, None),  # not an offered choice: everything
        ({"section": "../x", "new": "yes"}, None),
    ],
)
def test_the_filters_narrow_by_rating_section_and_new(query, numbers):
    from checker.web.wording import host_details, narrowed

    found = narrowed(host_details({"findings": _many(16)}), query)
    shown = sorted(r["number"] for r in found["overview"])
    assert shown == (numbers or list(range(1, 17)))
    assert found["filters"]["narrowing"] is (numbers is not None)
    assert found["shown_numbers"] == set(shown)
    for section in found["sections"]:
        assert section["shown"] == sum(len(c["rows"]) for c in section["cards"])
        assert not (numbers and section["minor"]), "for information goes while filtered"
        for card in section["cards"]:
            assert card["number"] == card["rows"][0]["number"], "the card is its first row's"
            assert card["numbers"] == [r["number"] for r in card["rows"]]


# U.5b-1: what happened, in order.


def _event(corrected, line="a line", source="auth_log:/var/log/secure", time=None):
    from types import SimpleNamespace

    logged = corrected if time is None else time
    return SimpleNamespace(
        corrected=corrected, time=logged, source=source, line=line, fields={}, type="t"
    )


@pytest.mark.parametrize(
    ("seconds", "said"),
    [
        (0, "At the same moment"),
        (0.0001, "At the same moment"),
        (0.0005, "At the same moment"),
        (0.04, "40 ms later"),
        (0.4, "400 ms later"),
        (0.9996, "1.0 s later"),
        (3.14, "3.1 s later"),
        (9.96, "10 s later"),
        (42, "42 s later"),
        (729, "12 min 9 s later"),
        (120, "2 min later"),
        (3 * 3600 + 240, "3 h 4 min later"),
        (86400, "1 day later"),
        (2 * 86400 + 3600, "2 days 1 h later"),
    ],
)
def test_the_time_since_the_step_before_is_said_as_a_person_would(seconds, said):
    from checker.web.wording import _gap

    assert _gap(seconds) == said


@pytest.mark.parametrize(
    ("seconds", "said"), [(0, "In the same second"), (0.4, "In the same second"), (3, "3 s later")]
)
def test_whole_second_logs_give_whole_second_gaps(seconds, said):
    from checker.web.wording import _gap

    assert _gap(seconds, precise=False) == said


def test_the_clock_correction_adds_no_precision_the_log_lacked():
    from checker.web.wording import sequence_of

    events = [
        _event("2026-11-19T05:01:49.612+00:00", "a", time="2026-11-19T05:01:50+00:00"),
        _event("2026-11-19T05:01:52.613+00:00", "b", time="2026-11-19T05:01:53+00:00"),
    ]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]}]
    first, second = sequence_of(listed, events, {})["days"][0]["items"]
    assert (first["clock"], second["clock"], second["gap"]) == ("05:01:50", "05:01:53", "3 s later")
    assert first["when"] == "2026-11-19T05:01:50+00:00"


def test_lines_logged_in_the_same_second_keep_the_logs_order():
    from checker.web.wording import sequence_of

    events = [_event("2026-11-19T05:00:00+00:00", f"line {n}") for n in range(12)]
    listed = [
        {"number": 1, "band": "high", "title": "t", "evidence": [{"event": n} for n in range(12)]}
    ]
    found = sequence_of(listed, events, {})
    items = found["days"][0]["items"]
    assert [i["text"] for i in items] == [f"line {n}" for n in range(12)]
    assert items[1]["gap"] == "In the same second" and found["first_step"] == {1: "#E-0"}


def test_threat_windows_sit_among_the_steps_and_odd_ones_lose_only_themselves():
    from checker.web.wording import sequence_of

    events = [
        _event("2026-11-19T05:00:00+00:00", "before"),
        _event("2026-11-21T05:00:00+00:00", "after"),
    ]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]}]
    exposures = [
        {"pack": "p", "version": 1, "share": 1, "window_start": "2026-11-20T00:00:00+00:00"}
    ]
    days = sequence_of(listed, events, {"exposures": exposures})["days"]
    assert [d["date"] for d in days] == ["19 Nov 2026", "20 Nov 2026", "21 Nov 2026"]
    assert days[1]["items"][0]["kind"] == "mark" and "window opens" in days[1]["items"][0]["text"]
    assert days[1]["items"][0]["clock"] == "00:00:00", "a mark shows its time"
    assert days[2]["items"][0]["gap"] == "2 days later", "a mark doesn't break the steps' gaps"
    for odd in ({"pack": "p"}, ["not a dict"]):
        found = sequence_of(listed, events, {"exposures": odd})
        assert found["count"] == 2, "the steps stay"
    mixed = sequence_of(listed, events, {"exposures": ["not a dict", *exposures]})["days"]
    assert [i["kind"] for d in mixed for i in d["items"]] == ["step", "mark", "step"], (
        "an odd window loses only itself"
    )


@pytest.mark.parametrize(
    ("first", "second", "order", "said"),
    [
        # A finer line at .9, then a whole-second one whose corrected .2 shows as :01.
        (("10:00:00.900", "10:00:00.900"), ("10:00:01.200", "10:00:02"), "ab", "1 s later"),
        # A whole-second line whose corrected .6 shows as :01, then a finer one at .7: in time
        # order, and the gap is never below nothing.
        (
            ("10:00:00.700", "10:00:00.700"),
            ("10:00:00.600", "10:00:01"),
            "ba",
            "In the same second",
        ),
        (("10:00:00", "10:00:00"), ("10:00:00.600", "10:00:00.600"), "ab", "In the same second"),
    ],
)
def test_a_gap_between_a_finer_and_a_whole_second_line_matches_the_clocks(
    first, second, order, said
):
    from checker.web.wording import sequence_of

    day = "2026-11-19T"
    events = [
        _event(f"{day}{first[0]}+00:00", "a", time=f"{day}{first[1]}+00:00"),
        _event(f"{day}{second[0]}+00:00", "b", time=f"{day}{second[1]}+00:00"),
    ]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]}]
    items = sequence_of(listed, events, {})["days"][0]["items"]
    assert [i["text"] for i in items] == list(order) and items[1]["gap"] == said


def test_rounding_a_whole_second_line_never_reverses_the_order():
    from checker.web.wording import sequence_of

    # A finer line logged at .000 looks whole: its corrected .600 shows as :01, yet the line
    # logged .200 later (corrected .800) still comes after it.
    events = [
        _event("2026-11-19T10:00:00.800+00:00", "later", time="2026-11-19T10:00:00.200+00:00"),
        _event("2026-11-19T10:00:00.600+00:00", "first", time="2026-11-19T10:00:00+00:00"),
    ]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]}]
    first, second = sequence_of(listed, events, {})["days"][0]["items"]
    assert (first["text"], first["clock"]) == ("first", "10:00:01")
    assert (second["text"], second["clock"], second["gap"]) == (
        "later",
        "10:00:00.8",
        "In the same second",
    )


def test_a_line_rounded_past_midnight_goes_under_the_next_day():
    from checker.web.wording import sequence_of

    events = [
        _event("2026-11-19T23:59:59.600+00:00", "rounded", time="2026-11-20T00:00:00+00:00"),
        _event("2026-11-19T23:59:59.800+00:00", "finer", time="2026-11-19T23:59:59.800+00:00"),
    ]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]}]
    days = sequence_of(listed, events, {})["days"]
    assert [d["date"] for d in days] == ["20 Nov 2026"], "never back to a day already passed"
    assert [(i["text"], i["clock"]) for i in days[0]["items"]] == [
        ("rounded", "00:00:00"),
        ("finer", "23:59:59.8"),
    ]


def test_a_time_at_the_calendars_end_loses_only_its_own_step():
    from checker.web.wording import sequence_of

    events = [
        _event("9999-12-31T23:59:59.600+00:00", "far", time="9999-12-31T23:59:59+00:00"),
        _event("2026-11-19T05:00:00+00:00", "near"),
    ]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]}]
    found = sequence_of(listed, events, {})
    assert found["count"] == 1 and found["first_step"] == {1: "#E-1"}


def test_which_view_leads_is_decided_over_every_page(monkeypatch):
    from checker.web import wording

    monkeypatch.setattr(wording, "STEPS_PAGE", 3)
    events = [_event(f"2026-11-19T05:00:{n:02d}+00:00", f"line {n}") for n in range(9)]
    noted = [{"event": n} for n in range(9) if n != 4]
    info = [{"number": 2, "band": "info", "title": "i", "evidence": noted}]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 4}]}]
    found = wording.sequence_of(listed, events, {}, also=info)
    assert found["leads"] and found["first_step"] == {1: "?page=2#E-4"}, "its step is on page 2"


def test_a_steps_time_is_to_the_second_and_finer_where_the_log_gives_it():
    from checker.web.wording import _clock, _moment

    assert _clock(_moment("2026-11-19T05:01:50.412000+00:00")) == "05:01:50.412"
    assert _clock(_moment("2026-11-19T05:01:50.700000+00:00")) == "05:01:50.7"
    assert _clock(_moment("2026-11-19T07:01:50+02:00")) == "05:01:50", "in UTC"
    assert _moment("2026-11-19T05:01:50") is None, "no zone: can't be placed"
    assert _moment("odd") is None and _moment(None) is None


def test_the_steps_are_in_order_with_their_findings_and_anchors():
    from checker.web.wording import sequence_of

    events = [
        _event("2026-11-19T05:01:53.508+00:00", "sudo"),
        _event("2026-11-19T05:01:50.412+00:00", "Accepted password"),
        _event(None, "no time"),
        _event("2026-11-20T00:00:01+00:00", "next day"),
    ]
    listed = [
        {"number": 1, "band": "high", "title": "login", "evidence": [{"event": 1}]},
        {
            "number": 2,
            "band": "critical",
            "title": "root",
            "evidence": [{"event": 0}, {"event": 1}],
        },
        {"number": 3, "band": "high", "title": "odd", "evidence": [{"event": 2}, {"event": 9}]},
        {"number": 4, "band": "high", "title": "late", "evidence": [{"event": 3}, {"event": True}]},
    ]
    found = sequence_of(listed, events, {})
    assert found["count"] == 3 and [d["date"] for d in found["days"]] == [
        "19 Nov 2026",
        "20 Nov 2026",
    ]
    first, second = found["days"][0]["items"]
    assert (first["anchor"], first["clock"], first["text"]) == (
        "E-1",
        "05:01:50.412",
        "Accepted password",
    )
    assert [f["number"] for f in first["findings"]] == [1, 2] and "gap" not in first
    assert second["gap"] == "3.1 s later" and second["findings"][0]["band_words"] == "Very serious"
    assert found["days"][1]["items"][0]["gap"] == "18 h 58 min later"
    assert found["first_step"] == {1: "#E-1", 2: "#E-1", 4: "#E-3"}, "no step for an untimed one"
    assert all(f["linked"] for f in first["findings"])


def test_for_information_findings_add_their_steps_without_a_link():
    from checker.web.wording import sequence_of

    events = [_event("2026-11-19T05:00:00+00:00", "useradd"), _event("2026-11-19T05:00:09+00:00")]
    listed = [{"number": 1, "band": "high", "title": "root", "evidence": [{"event": 1}]}]
    info = [{"number": 2, "band": "info", "title": "account changed", "evidence": [{"event": 0}]}]
    found = sequence_of(listed, events, {}, also=info)
    first, second = found["days"][0]["items"]
    assert first["findings"] == [
        {"number": 2, "band_words": "For information", "title": "account changed", "linked": False}
    ]
    assert second["gap"] == "9 s later" and second["findings"][0]["linked"]
    assert found["count"] == 2 and found["first_step"] == {1: "#E-1"}, "no link back from F-2"


def test_a_long_sequence_is_in_pages_and_leaves_nothing_out(monkeypatch):
    from checker.web import wording

    monkeypatch.setattr(wording, "STEPS_PAGE", 4)
    events = [_event(f"2026-11-19T05:00:{n:02d}+00:00", f"line {n}") for n in range(10)]
    listed = [
        {"number": 1, "band": "high", "title": "t", "evidence": [{"event": n} for n in range(10)]},
        {"number": 2, "band": "high", "title": "u", "evidence": [{"event": 6}]},
        {"number": 3, "band": "high", "title": "v", "evidence": [{"snapshot": ["s", "k"]}]},
    ]

    def shown(page):
        found = wording.sequence_of(listed, events, {"span": SPAN}, page=page)
        steps = [i for day in found["days"] for i in day["items"] if i["kind"] == "step"]
        return found, [s["index"] for s in steps], steps

    pages = [shown(n) for n in (1, 2, 3)]
    assert [indexes for _, indexes, _ in pages] == [[0, 1, 2, 3], [4, 5, 6, 7], [8, 9]]
    assert [(f["first"], f["last"], f["count"], f["pages"]) for f, _, _ in pages] == [
        (1, 4, 10, 3), (5, 8, 10, 3), (9, 10, 10, 3),
    ]  # fmt: skip
    assert pages[1][2][0]["gap"] == "1 s later", "since the last step of the page before"
    assert pages[0][0]["first_step"] == pages[2][0]["first_step"]
    assert pages[0][0]["first_step"] == {1: "#E-0", 2: "?page=2#E-6", 3: "?page=3#seen-now-F-3"}
    assert [d["heading"] for d in pages[2][0]["days"]][-1] == "At this check"
    assert shown(0)[1] == [0, 1, 2, 3] and shown(99)[1] == [8, 9], "the nearest page there is"
    monkeypatch.setattr(wording, "STEPS_PAGE", 5)
    assert shown(2)[0]["pages"] == 2 and shown(2)[0]["days"][-1]["heading"] == "At this check"


# U.5b-2: findings about a state, and patterns.

SPAN = {
    "baseline": "2026-11-01T00:00:00+00:00",
    "previous": "2026-11-18T04:00:00+00:00",
    "collected": "2026-11-19T05:00:00+00:00",
}


def _changed(number, band="high", since_previous=True, title="a file changed"):
    finding = {
        "number": number,
        "band": band,
        "title": title,
        "evidence": [{"change": ["b", "s", "k", "added"]}],
    }
    return {**finding, "since_previous": True} if since_previous else finding


def test_a_state_finding_sits_between_the_two_checks_it_fell_between():
    from checker.web.wording import sequence_of

    events = [_event("2026-11-18T12:00:00+00:00", "a step"), _event("2026-11-18T12:00:05+00:00")]
    listed = [
        {"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]},
        _changed(2),
        _changed(3, since_previous=False),
    ]
    info = [_changed(4, band="info")]
    found = sequence_of(listed, events, {"span": SPAN}, also=info)
    items = [i for d in found["days"] for i in d["items"]]
    assert [i["kind"] for i in items] == ["between", "between", "step", "step"]
    baseline, last = items[0], items[1]
    assert (baseline["anchor"], baseline["from"]) == ("since-baseline", "the baseline check")
    assert [f["number"] for f in baseline["findings"]] == [3]
    assert (last["anchor"], last["from"], last["start"], last["end"]) == (
        "since-previous",
        "the last check",
        "18 Nov 2026, 04:00 UTC",
        "19 Nov 2026, 05:00 UTC",
    )
    assert [(f["number"], f["linked"]) for f in last["findings"]] == [(2, True), (4, False)]
    assert items[3]["gap"] == "5 s later", "a between doesn't break the steps' gaps"
    assert found["count"] == 2, "only steps are counted"
    assert found["first_step"] == {
        1: "#E-0",
        2: "#since-previous-F-2",
        3: "#since-baseline-F-3",
    }, "a state finding's own line"
    assert not last["folded"]


def test_a_state_with_no_change_is_seen_at_this_check_at_the_end():
    from checker.web.wording import sequence_of

    state = {"number": 1, "band": "high", "title": "a weak setting", "evidence": [{"setting": "x"}]}
    events = [_event("2026-11-19T05:00:00+00:00", "logged as the check ran")]
    timed = {"number": 3, "band": "high", "title": "t", "evidence": [{"event": 0}]}
    found = sequence_of([state, _changed(2), timed], events, {"span": SPAN})
    assert found["first_step"] == {1: "#seen-now-F-1", 2: "#since-previous-F-2", 3: "#E-0"}
    items = [i for d in found["days"] for i in d["items"]]
    assert [i.get("anchor") for i in items] == ["since-previous", "E-0", "seen-now"]
    seen = items[-1]
    assert seen["seen"] and seen["end"] == "19 Nov 2026, 05:00 UTC", "after a step at that moment"
    assert found["seen"] and found["between"] and found["count"] == 1


def test_seen_at_this_check_is_last_even_after_lines_logged_while_it_ran():
    from checker.web.wording import sequence_of

    state = {"number": 1, "band": "high", "title": "a process", "evidence": [{"item": "x"}]}
    events = [_event("2026-11-20T00:00:05+00:00", "logged after midnight, as the check ran")]
    timed = {"number": 2, "band": "high", "title": "t", "evidence": [{"event": 0}]}
    window = {"pack": "p", "version": 1, "share": 1, "window_end": "2026-11-21T00:00:00+00:00"}
    found = sequence_of([state, timed], events, {"span": SPAN, "exposures": [window]})
    items = [i for d in found["days"] for i in d["items"]]
    assert [i["kind"] for i in items] == ["step", "mark", "between"] and items[-1]["seen"]
    assert items[-1]["end"] == "19 Nov 2026, 05:00 UTC", "its own words keep its date"
    assert [d["heading"] for d in found["days"]] == [
        "20 Nov 2026, UTC",
        "21 Nov 2026, UTC",
        "At this check",
    ], "under a heading of its own, never another day's"


def test_a_finding_on_log_lines_that_cant_be_placed_is_left_to_the_note():
    from checker.web.wording import sequence_of

    untimed = {"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}]}
    beyond = {"number": 2, "band": "high", "title": "u", "evidence": [{"event": 7}]}
    found = sequence_of([untimed, beyond], [_event(None)], {"span": SPAN})
    assert found["days"] == [] and found["first_step"] == {}


def test_a_last_check_after_this_one_falls_back_to_the_baseline():
    from checker.web.wording import sequence_of

    odd = {**SPAN, "previous": "2026-11-30T00:00:00+00:00"}
    assert sequence_of([_changed(1)], [], {"span": odd})["first_step"] == {1: "#since-baseline-F-1"}


def test_a_state_finding_needs_known_checks():
    from checker.web.wording import sequence_of

    assert sequence_of([_changed(2)], [], {})["days"] == [], "no span stored"
    no_last = {**SPAN, "previous": None}
    found = sequence_of([_changed(2)], [], {"span": no_last})
    assert found["first_step"] == {2: "#since-baseline-F-2"}, "with no last check, the baseline"
    odd = {**SPAN, "baseline": SPAN["collected"], "previous": "odd"}
    found = sequence_of([_changed(2)], [], {"span": odd})
    assert found["first_step"] == {2: "#seen-now-F-2"}, "no window to fall in: seen at this check"


@pytest.mark.parametrize(("count", "folded"), [(5, False), (6, True)])
def test_a_long_between_list_folds_past_five(count, folded):
    from checker.web.wording import sequence_of

    found = sequence_of([_changed(n) for n in range(1, count + 1)], [], {"span": SPAN})
    assert found["days"][0]["items"][0]["folded"] is folded


def test_a_step_from_a_pattern_says_so():
    from checker.web.wording import sequence_of

    events = [
        _event("2026-11-18T12:00:00+00:00", "login"),
        _event("2026-11-18T12:00:05+00:00", "other"),
    ]
    listed = [
        {"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}]},
        {"number": 2, "band": "high", "title": "u", "evidence": [{"event": 0}]},
        {"number": 3, "band": "high", "title": "v", "evidence": [{"event": 1}]},
    ]
    chains = [{"findings": [0, 1], "title": "A login, then root"}, {"findings": [1], "title": ""}]
    assessment = {"findings": listed, "score": {"chains": chains}}
    first, second = sequence_of(listed, events, assessment)["days"][0]["items"]
    assert first["patterns"] == ["a login, then root"], "an untitled one only when alone"
    assert second["patterns"] == []
    alone = {"findings": listed, "score": {"chains": [{"findings": [2], "title": ""}]}}
    assert sequence_of(listed, events, alone)["days"][0]["items"][1]["patterns"] == [""]


def test_a_between_items_patterns_are_each_findings_own():
    from checker.web.wording import sequence_of

    listed = [_changed(1), _changed(2), _changed(3)]
    chains = [{"findings": [0], "title": "A web shell"}]
    found = sequence_of(listed, [], {"span": SPAN, "findings": listed, "score": {"chains": chains}})
    item = found["days"][0]["items"][0]
    assert item["patterns"] == [] and [f["patterns"] for f in item["findings"]] == [
        ["a web shell"],
        [],
        [],
    ]


def test_a_last_check_that_was_the_baseline_gives_one_item():
    from checker.web.wording import sequence_of

    span = {**SPAN, "previous": SPAN["baseline"]}
    found = sequence_of([_changed(1), _changed(2, since_previous=False)], [], {"span": span})
    items = found["days"][0]["items"]
    assert [(i["anchor"], i["from"]) for i in items] == [("since-baseline", "the baseline check")]
    assert [f["number"] for f in items[0]["findings"]] == [1, 2]


def test_an_uncertain_change_gets_no_window():
    from checker.web.wording import sequence_of

    found = sequence_of(
        [{**_changed(1), "uncertain": "the baseline was partial"}], [], {"span": SPAN}
    )
    assert found["first_step"] == {1: "#seen-now-F-1"}, "seen at this check: no window"


def test_a_link_into_a_folded_list_asks_for_it_open():
    from checker.web.wording import sequence_of

    found = sequence_of([_changed(n) for n in range(1, 7)], [], {"span": SPAN})
    assert found["first_step"][3] == "?open=since-previous#since-previous-F-3"


@pytest.mark.parametrize(
    ("value", "said"),
    [
        ("2026-11-18T04:15:09", "18 Nov 2026, 04:15:09 UTC"),
        ("2026-11-18T06:15:09+02:00", "18 Nov 2026, 04:15:09 UTC"),
        ("", ""),
        (None, ""),
        ("odd", "odd"),
        ("2026-11-18T04:15:09 (host clock)", "18 Nov 2026, 04:15:09 (server's clock)"),
    ],
)
def test_an_excerpts_time_is_said_to_the_second(value, said):
    from checker.web.wording import _logged_at

    assert _logged_at(value) == said


@pytest.mark.parametrize(
    ("seconds", "said"),
    [
        (0, "0 s"),
        (59.9, "59 s"),
        (61, "1 min 1 s"),
        (3600, "1 h 0 min"),
        (7322, "2 h 2 min"),
        (-3, "0 s"),
    ],
)
def test_how_long_a_check_has_taken(seconds, said):
    from checker.web.wording import elapsed

    assert elapsed(seconds) == said


def test_a_page_never_starts_on_a_day_before_the_last_one(monkeypatch):
    """A whole-second line shows rounded up, here into the next day."""
    from checker.web import wording

    monkeypatch.setattr(wording, "STEPS_PAGE", 1)
    events = [
        _event("2026-11-18T23:59:59.600000+00:00", time="2026-11-18T23:59:59+00:00"),
        _event("2026-11-18T23:59:59.700000+00:00"),
    ]
    listed = [{"number": 1, "band": "high", "title": "t", "evidence": [{"event": 0}, {"event": 1}]}]
    headings = [
        day["heading"]
        for page in (1, 2)
        for day in wording.sequence_of(listed, events, {}, page=page)["days"]
    ]
    together = [d["heading"] for d in _whole(monkeypatch, wording, listed, events)["days"]]
    assert headings == ["19 Nov 2026, UTC"] * 2 and together == headings[:1]


def _whole(monkeypatch, wording, listed, events):
    monkeypatch.setattr(wording, "STEPS_PAGE", 100)
    return wording.sequence_of(listed, events, {})
