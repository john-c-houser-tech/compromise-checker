"""Baselines (DESIGN.md §7): a host's first analysed bundle is its baseline;
later snapshots are compared with the previous one and with the baseline,
which an operator moves forward by accepting a reviewed change."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pyrage import x25519

from checker.analysis import snapshot_of
from checker.evidence import EvidenceError, Store, seal_text
from checker.snapshot import compare

# Bundles a snapshot can come from: the collector ran and sent data, even if
# it was cut off (its sections then say they are incomplete).
USABLE = ("complete", "partial", "incomplete")


@dataclass
class Comparison:
    label: str  # "previous" or "baseline"
    bundle_id: str
    differences: dict[str, dict[str, Any]]
    # The other bundle is newer than this one (a baseline accepted later
    # than the bundle asked about): the differences still run from the
    # older to the newer.
    newer: bool = False


@dataclass
class Changes:
    host: str
    bundle_id: str
    baseline_id: str
    baseline_set_now: bool  # the host had no baseline: this call set it
    # It had one, but `purge` removed it: this call chose the next.
    after_purge: bool = False
    comparisons: list[Comparison] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def first(self) -> bool:
        """This bundle is the host's first baseline, set just now."""
        return self.baseline_set_now and not self.after_purge and self.baseline_id == self.bundle_id


def usable_bundles(store: Store, host: str, stopped: bool = False) -> list[Any]:
    """The host's bundles a snapshot can come from, oldest first. Without
    `stopped`, not those whose analysis was stopped past its time: a later
    analysis that read one again would be stopped too, so they are left out
    of comparisons, baselines and earlier events until an analysis of one
    finishes (Store.stopped; John, 2026-12-06)."""
    rows = [row for row in store.bundles(host) if row["status"] in USABLE]
    if stopped:
        return rows
    left_out = store.stopped(host)
    return [row for row in rows if row["id"] not in left_out] if left_out else rows


def when(row: Any) -> str:
    """When a bundle was collected, for a note: to the minute, in UTC."""
    return f"{str(row['started_at'])[:16].replace('T', ' ')} UTC"


def current_baseline(store: Store, host: str) -> Any | None:
    rows = store.baselines(host)
    return rows[-1] if rows else None


def _pick(store: Store, host: str, bundle_id: str | None) -> Any:
    if bundle_id is not None:
        row = store.bundle(bundle_id)
        if row["host"] != host:
            raise EvidenceError(f"bundle {bundle_id} is from {row['host']}, not {host}")
        if row["status"] not in USABLE:
            raise EvidenceError(f"bundle {bundle_id} is {row['status']}: it has no snapshot")
        return row
    rows = usable_bundles(store, host)
    if not rows:
        raise no_usable(store, host)
    return rows[-1]


class OnlyStopped(EvidenceError):
    """Every usable bundle of the host had its analysis stopped past its time."""


def no_usable(store: Store, host: str) -> EvidenceError:
    """Why a host has no bundle to analyse or report on."""
    if store.stopped(host):
        return OnlyStopped(
            f"every usable collection of {host} had its analysis stopped past its time."
            " Someone in control of the server can make a collection take this long:"
            " check this server"
        )
    return EvidenceError(f"no usable bundle for {host}")


def stopped_since(store: Store, host: str, row: Any) -> list[str]:
    """A note for each collection of the host newer than `row` whose analysis
    was stopped: `row` is then the latest that wasn't (D5; John, 2026-12-06)."""
    stopped = store.stopped(host)
    return [
        f"The collection from {when(b)} wasn't analysed: its analysis was stopped after"
        f" {str(stopped[b['id']].get('limit') or 'its time limit')[:40]}. Someone in control"
        " of the server can make a collection take this long: check this server."
        for b in store.bundles(host)
        if b["id"] in stopped and b["started_at"] > row["started_at"]
    ]


def changes(
    store: Store,
    host: str,
    identity: x25519.Identity,
    recipients: list[str],
    bundle_id: str | None = None,
) -> Changes:
    """What changed on `host` in a bundle (by default its latest) since the
    bundle before it and since the baseline. With no baseline yet, the
    host's oldest usable bundle becomes it (and the result says so)."""
    target = _pick(store, host, bundle_id)
    baseline = current_baseline(store, host)
    set_now, after_purge, notes = False, False, []
    after_purge = store.baseline_purged(host, baseline["at"] if baseline else None)
    stopped = store.stopped(host)
    # One chosen automatically from a bundle whose analysis was then stopped is
    # chosen again from the others; one an operator accepted stays.
    chosen_stopped = (
        baseline is not None
        and baseline["how"] in ("first", "after purge")
        and baseline["bundle_id"] in stopped
        and baseline["bundle_id"] != target["id"]
    )
    if baseline is None or after_purge or chosen_stopped:
        # The oldest full collection; a run limited to some modules can't
        # stand for the whole host. If there is none, the oldest at all.
        rows = usable_bundles(store, host) or [target]
        chosen = next(
            (r for r in rows if snapshot_of(store, r, identity, recipients).meta.get("full")),
            None,
        )
        if chosen_stopped:
            left_out = when(store.bundle(baseline["bundle_id"]))
            notes.append(
                f"the host's first baseline, the collection from {left_out}, was left out"
                " because its analysis was stopped, so another was chosen"
            )
        if chosen is None:
            chosen = rows[0]
            notes.append(
                "no bundle of this host collected every module, so the baseline covers only"
                " what its bundle collected"
            )
        store.record_baseline(host, chosen["id"], "after purge" if after_purge else "first", None)
        baseline = current_baseline(store, host)
        set_now = True
    if baseline["how"] == "after purge":
        # On every analysis against it, not only the one that chose it.
        notes.append(
            f"the host's earlier baseline was purged; {baseline['bundle_id']}, then its oldest"
            " remaining bundle, is the baseline, so changes made before it don't show"
        )
    result = Changes(host, target["id"], baseline["bundle_id"], set_now, after_purge, notes=notes)
    snapshot = snapshot_of(store, target, identity, recipients)
    earlier = [r for r in usable_bundles(store, host) if r["started_at"] < target["started_at"]]
    # The gap a stopped bundle leaves between this one and the one it's compared with.
    since = earlier[-1]["started_at"] if earlier else ""
    for row in store.bundles(host):
        if row["id"] in stopped and since < row["started_at"] < target["started_at"]:
            notes.append(
                f"the collection from {when(row)} was left out because its analysis was stopped"
            )
    others = []
    if earlier:
        others.append(("previous", earlier[-1]))
    if baseline["bundle_id"] != target["id"] and (
        not earlier or baseline["bundle_id"] != earlier[-1]["id"]
    ):
        others.append(("baseline", store.bundle(baseline["bundle_id"])))
    for label, row in others:
        other = snapshot_of(store, row, identity, recipients)
        newer = row["started_at"] > target["started_at"]
        differences = compare(snapshot, other) if newer else compare(other, snapshot)
        result.comparisons.append(Comparison(label, row["id"], differences, newer))
    return result


def accept(
    store: Store,
    host: str,
    reason: str,
    identity: x25519.Identity,
    recipients: list[str],
    bundle_id: str | None = None,
) -> tuple[Any, list[str]]:
    """Make a bundle's snapshot (by default the host's latest) the host's
    baseline, recording who accepted it, from where, and why (encrypted).
    Returns the bundle and anything the operator should know."""
    if not reason.strip():
        raise EvidenceError("a reason is required to accept a baseline")
    row = _pick(store, host, bundle_id)
    if not snapshot_of(store, row, identity, recipients).meta.get("full"):
        raise EvidenceError(
            f"bundle {row['id']} collected only some modules; a baseline must cover them all"
        )
    notes = []
    current = current_baseline(store, host)
    if current is not None and store.bundle(current["bundle_id"])["started_at"] > row["started_at"]:
        notes.append(f"it is older than the baseline it replaces ({current['bundle_id']})")
    if row["status"] != "complete":
        notes.append(f"it is {row['status']}; its incomplete sections compare as such")
    store.record_baseline(host, row["id"], "accepted", seal_text(reason.strip(), recipients))
    return row, notes
