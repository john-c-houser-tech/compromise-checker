"""The outside port scan proof's judging (the servers are only in the real run)."""

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).parent / "integration"
sys.path.insert(0, str(HERE))  # it imports readonly_proof beside it
_spec = importlib.util.spec_from_file_location("port_scan_proof", HERE / "port_scan_proof.py")
psp = importlib.util.module_from_spec(_spec)
sys.modules["port_scan_proof"] = psp
_spec.loader.exec_module(psp)

SERVER, NAT = "203.0.113.5", "203.0.113.9"


def assessment(*gaps, finding=False):
    found = [{"check": "net.hidden_listener", "summary": "port 4444"}] if finding else []
    return {
        "findings": found,
        "checks": [{"check": "net.hidden_listener", "status": "ran"}],
        "coverage": {"gaps": list(gaps)},
    }


def outside(address=SERVER, open_=(8443,), again=(8443,), scanned=True):
    entry = {"address": address, "scanned": scanned, "open": list(open_), "again": list(again)}
    return {"format": 2, "addresses": [entry], "intercepted": []}


def judged(a, o, address=SERVER, port=8443, compared=True):
    return psp.judge("phase", a, o, address, port, compared).passed


def test_a_compared_scan_with_the_port_open_both_times_passes():
    assert judged(assessment(), outside())
    # An IPv6 address this machine can't reach is said, and doesn't fail it.
    assert judged(assessment("the outside port scan didn't scan 2001:db8::5: unreachable"),
                  outside())  # fmt: skip


def test_a_finding_fails():
    assert not judged(assessment(finding=True), outside())
    assert not judged(assessment(NAT + " isn't one of the server's own", finding=True),
                      outside(NAT), NAT, None, False)  # fmt: skip


def test_a_scan_that_wasnt_compared_fails():
    for gap in (
        "the outside port scan wasn't compared: the server's listening sockets weren't all read",
        "the outside port scan: a record this version doesn't read",
        f"the outside port scan of {SERVER} wasn't compared: it isn't one of the server's own",
        f"the outside port scan of {SERVER}: ports 8443 answered but weren't tried again after"
        " the collection, so they weren't compared",
    ):
        assert not judged(assessment(gap), outside()), gap


def test_the_test_port_must_have_answered_both_times():
    assert not judged(assessment(), outside(open_=()))
    assert not judged(assessment(), outside(again=()))
    assert not judged(assessment(), outside(scanned=False))
    assert not judged(assessment(), None)


def test_behind_nat_the_nat_address_must_be_named_as_not_the_servers():
    gap = (f"the outside port scan of {NAT} wasn't compared: it isn't one of the server's own"
           " addresses (NAT, a load balancer or a proxy in front)")  # fmt: skip
    assert judged(assessment(gap), outside(NAT), NAT, None, False)
    assert not judged(assessment(), outside(NAT), NAT, None, False)


def test_the_check_must_have_run():
    """A check that raised adds no finding and no gap: only its status says so."""
    for status in ([{"check": "net.hidden_listener", "status": "failed: KeyError"}], []):
        a = assessment()
        a["checks"] = status
        assert not judged(a, outside())


def test_a_failed_start_names_its_cause_not_the_task_group():
    group = ExceptionGroup("unhandled errors in a TaskGroup", [RuntimeError("API said 400")])
    assert psp._causes(group) == ["RuntimeError: API said 400"]
    assert psp._causes(TimeoutError("late")) == ["TimeoutError: late"]
