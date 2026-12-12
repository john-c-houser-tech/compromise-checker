"""Outside port scan proof (P.3 of plans/outside-port-scan-plan-2026-12-11.md): on throwaway
servers, ordinary setups must not raise `net.hidden_listener`, and the scan must really have
been compared, not skipped.

Two Ubuntu 24.04 Linodes. The first, the server checked, is set up as the read-only proof sets
one up (the scanner account; ufw on, allowing SSH; Docker), with ports 8443 and 8080 allowed
too. The second is a NAT box in front of it. Four collections, each analysed:

1. plain: a visible listener on 8443 (Python's web server);
2. Docker, userland proxy on: an nginx container published on 8080 (docker-proxy listens);
3. Docker, userland proxy off: the same port, forwarded by Docker's DNAT rule alone;
4. NAT: logged in through the second server, which forwards its ports to the first (its port
   2222 to the server's SSH).

Expected each time: no `net.hidden_listener` finding. In 1-3, the server's address was scanned,
the test port answered both times, and the coverage doesn't say the comparison was skipped. In
4, the coverage says the NAT box's address isn't one of the server's own. The server's own
addresses (from its stored snapshot) are tried too, at the SSH port logged in to: in 1-3 they
show its host key and are scanned (an IPv6 one this machine can't reach is named in the
coverage, which is fine); in 4 that port is 2222, which the server doesn't listen on, so they
are named as not scanned.

The servers are deleted afterwards. About an hour of two Nanodes: a few cents.

    python tests/integration/port_scan_proof.py [--region us-sea]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

import asyncssh
import readonly_proof as proof

from checker.assess import analyze
from checker.collect import collect_hosts
from checker.evidence import (
    Store,
    database_file,
    initialise,
    load_config,
    load_identity,
    open_text,
)
from checker.inventory import Host
from checker.protocol import Limits
from checker.schedule import own_addresses

DISTRO = "ubuntu24.04"
PLAIN_PORT, DOCKER_PORT, NAT_SSH_PORT = 8443, 8080, 2222
OPEN_PORTS = f"ufw allow {PLAIN_PORT}/tcp >/dev/null && ufw allow {DOCKER_PORT}/tcp >/dev/null"
PLAIN = (
    f"systemd-run --unit cc-proof-http --property=WorkingDirectory=/tmp"
    f" python3 -m http.server {PLAIN_PORT} >/dev/null"
)
DOCKER_ON = (
    f"docker run -d --name cc-proof-pub -p {DOCKER_PORT}:80 docker.io/library/nginx:alpine"
    " >/dev/null && sleep 3 && pgrep -x docker-proxy >/dev/null"
)
# From clean: the container removed and Docker stopped with any docker-proxy left over from the
# proxy-on phase (docker.service's KillMode=process can leave one holding the port), then started
# again with the proxy off and the container made afresh.
DOCKER_OFF = (
    "set -e; docker rm -f cc-proof-pub >/dev/null; systemctl stop docker docker.socket;"
    " pkill -x docker-proxy || true; mkdir -p /etc/docker;"
    " printf '%s\\n' '{\"userland-proxy\": false}' > /etc/docker/daemon.json;"
    f" systemctl start docker; docker run -d --name cc-proof-pub -p {DOCKER_PORT}:80"
    " docker.io/library/nginx:alpine >/dev/null; sleep 3"
)
# Then the port should answer through Docker's DNAT rule alone, with nothing of the server's
# listening on it over IPv4 (a proxy may still listen over IPv6 for an IPv4-only container).
# What does listen is shown, and fails the phase: it wouldn't be the DNAT-only case.
# A failed listing says so on stdout (its error too), so it fails the phase rather than reading
# as nothing listening.
IPV4_LISTENERS = (
    f"ss -Hltnp4 'sport = :{DOCKER_PORT}' 2>&1 || echo 'the listing failed';"
    " docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown"
)


def nat_rules(server: str) -> str:
    """The NAT box: its port 2222 to the server's SSH, every other port but its own SSH to the
    same port on the server, answers back through it."""
    return (
        "set -e; sysctl -q -w net.ipv4.ip_forward=1;"
        f" iptables -t nat -A PREROUTING -p tcp --dport {NAT_SSH_PORT}"
        f" -j DNAT --to-destination {server}:22;"
        f" iptables -t nat -A PREROUTING -p tcp -m multiport ! --dports 22,{NAT_SSH_PORT}"
        f" -j DNAT --to-destination {server};"
        f" iptables -t nat -A POSTROUTING -d {server} -j MASQUERADE"
    )


def allow_from(address: str) -> str:
    """The scanner's key takes logins from the NAT box too (it masquerades)."""
    return (
        f'sed -i \'s/from="\\([^"]*\\)"/from="\\1,{address}"/\' /home/scanner/.ssh/authorized_keys'
    )


@dataclass
class Result:
    phase: str
    passed: bool = False
    lines: list[str] = field(default_factory=list)


def judge(
    phase: str,
    assessment: dict,
    outside: dict | None,
    address: str,
    port: int | None,
    compared: bool,
) -> Result:
    """Whether one collection's assessment shows what it should: never a hidden-listener
    finding; when `compared`, `address` scanned, `port` open both times, and no gap saying the
    comparison was skipped; when not, a gap saying `address` isn't the server's own."""
    result = Result(phase)
    ran = [c.get("status") for c in assessment.get("checks") or []
           if c.get("check") == "net.hidden_listener"]  # fmt: skip
    found = [f for f in assessment["findings"] if f["check"] == "net.hidden_listener"]
    gaps = [g for g in assessment["coverage"]["gaps"] if "outside port scan" in g]
    entries = [e for e in (outside or {}).get("addresses") or [] if e.get("address") == address]
    entry = entries[0] if entries else {}
    result.lines += [f"finding: {f['summary']}" for f in found]
    result.lines += [f"coverage: {g}" for g in gaps]
    if ran != ["ran"]:
        result.lines.append(f"net.hidden_listener: {ran or 'not run'}")
    result.lines.append(
        f"{address}: scanned {entry.get('scanned')}, open {entry.get('open')},"
        f" again {entry.get('again')}, untried {entry.get('untried')},"
        f" intercepted {(outside or {}).get('intercepted')}"
    )
    if compared:
        # The whole scan set aside, or this address's comparison: not what an IPv6 address
        # this machine can't reach says ("didn't scan").
        skipped = [
            g for g in gaps
            if g.startswith(("the outside port scan wasn't compared", "the outside port scan: "))
            or (address in g and ("wasn't compared" in g or "weren't compared" in g))
        ]  # fmt: skip
        result.passed = (
            ran == ["ran"]
            and not found
            and bool(entry.get("scanned"))
            and port in (entry.get("open") or [])
            and port in (entry.get("again") or [])
            and not skipped
        )
    else:
        result.passed = (
            ran == ["ran"]
            and not found
            and any(address in g and "isn't one of the server's own" in g for g in gaps)
        )
    return result


async def run(conn, command: str, what: str) -> str:
    done = await conn.run(command, timeout=900)
    if done.exit_status != 0:
        raise RuntimeError(f"{what} failed: {(done.stderr or done.stdout)[-500:]}")
    return done.stdout.strip()


async def started(
    api, label: str, key, region: str, work: Path, nodes: list[dict]
) -> tuple[dict, str, Path]:
    node = await proof._create_server(
        api, label, proof.IMAGES[DISTRO], region, key.export_public_key().decode().strip()
    )
    nodes.append(node)  # deleted at the end whatever happens next
    print(f"created {label} (id {node['id']})")
    deadline = time.monotonic() + 600
    while node["status"] != "running":
        if time.monotonic() > deadline:
            raise TimeoutError(f"{label} did not start within 10 minutes")
        await asyncio.sleep(5)
        node = await asyncio.to_thread(api.get, node["id"])
    address = node["ipv4"][0]
    known = work / f"{label}-known_hosts"
    await proof.wait_for_ssh(
        Host(name=label, address=address, user="root", sudo="root"), known, deadline
    )
    return node, address, known


def connect(address: str, key, known: Path, port: int = 22):
    return asyncssh.connect(
        address, port=port, username="root", client_keys=[key], known_hosts=str(known),
        agent_path=None, gss_host=None, config=None,
    )  # fmt: skip


async def prove(api, region: str, work: Path, results: list[Result]) -> None:
    root_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key = asyncssh.generate_private_key("ssh-ed25519")
    scanner_key_file = work / "scanner"
    scanner_key.write_private_key(scanner_key_file)
    nodes: list[dict] = []
    try:
        server_label, nat_label = proof.run_label("scan"), proof.run_label("nat")
        # A task group: if one start fails, the other is cancelled and has finished (its
        # server, once made, noted in `nodes`) before the deletions below look.
        async with asyncio.TaskGroup() as group:
            first = group.create_task(started(api, server_label, root_key, region, work, nodes))
            second = group.create_task(started(api, nat_label, root_key, region, work, nodes))
        _, address, known = first.result()
        _, nat_address, nat_known = second.result()
        home = work / "home"
        config, _ = initialise(home)
        store = Store(database_file(home))
        identity = load_identity(Path(config.identity_file))
        recipients = load_config(home).recipients
        name = "scan-proof"
        try:
            async with connect(address, root_key, known) as conn:
                controller = (await conn.run("echo $SSH_CLIENT", check=True, timeout=60)).stdout
                setup = proof.SETUP.replace("{controller}", controller.split()[0]).replace(
                    "{scanner_key}", scanner_key.export_public_key().decode().strip()
                )
                await proof.set_up(conn, setup, DISTRO)
                await run(conn, OPEN_PORTS, "allowing the test ports")
                await run(conn, PLAIN, "starting the plain listener")

                async def checked(phase, host, port, compared, where, more=()):
                    """`more`: lines of what fails the phase whatever the scan shows."""
                    own = {name: own_addresses(store, name, identity)}
                    [outcome] = await collect_hosts(
                        home, config, [host], known_hosts=host_known[host.address],
                        limits=Limits(overall_seconds=600, module_seconds=300,
                                      source_bytes=1 << 28),
                        server_addresses=own,
                    )  # fmt: skip
                    if outcome.status not in ("complete", "partial"):
                        raise RuntimeError(f"{phase}: collection {outcome.status}: {outcome.error}")
                    assessment = analyze(
                        store, name, identity, recipients, outcome.bundle_id,
                        whitelist=proof.proof_whitelist(home, name),
                    )  # fmt: skip
                    row = store.bundle(outcome.bundle_id)
                    session = json.loads(open_text(row["session"], identity) or "{}")
                    result = judge(phase, assessment, session.get("outside"), where, port, compared)
                    result.lines += list(more)
                    result.passed = result.passed and not more
                    results.append(result)
                    print(f"{phase}: {'PASS' if result.passed else 'FAIL'}")

                direct = Host(
                    name=name, address=address, user="scanner", auth="key",
                    key_path=str(scanner_key_file), sudo="nopasswd",
                )  # fmt: skip
                host_known = {address: known}
                await checked("plain", direct, PLAIN_PORT, True, address)
                await run(conn, DOCKER_ON, "publishing a container's port (proxy on)")
                await checked("docker, proxy on", direct, DOCKER_PORT, True, address)
                await run(conn, DOCKER_OFF, "turning Docker's userland proxy off")
                said = await run(conn, IPV4_LISTENERS, "listing what listens on the port")
                *listeners, version = said.splitlines() or [""]
                print(f"docker, proxy off: Docker {version}; on the port over IPv4: {listeners}")
                await checked(
                    "docker, proxy off", direct, DOCKER_PORT, True, address,
                    more=[f"on the port over IPv4 (ss): {line}" for line in listeners],
                )  # fmt: skip
                results[-1].lines.append(f"Docker {version}")
                await run(conn, allow_from(nat_address), "allowing logins through the NAT box")
            async with connect(nat_address, root_key, nat_known) as conn:
                await run(conn, nat_rules(address), "setting up the NAT box")
            through = Host(
                name=name, address=nat_address, port=NAT_SSH_PORT, user="scanner", auth="key",
                key_path=str(scanner_key_file), sudo="nopasswd",
            )  # fmt: skip
            through_known = work / "through-known_hosts"
            await proof.wait_for_ssh(through, through_known, time.monotonic() + 120)
            host_known[nat_address] = through_known
            await checked("nat", through, None, False, nat_address)
        finally:
            store.close()
    finally:
        for node in nodes:
            try:
                await asyncio.to_thread(api.delete, node["id"])
                print(f"deleted {node['label']}")
            except Exception as exc:  # the end-of-run sweep tries again
                print(f"could not delete {node['label']}: {exc}")


def _causes(exc: BaseException) -> list[str]:
    """What went wrong, each error a task group gathered named (its own message says only how
    many there were)."""
    if isinstance(exc, BaseExceptionGroup):
        return [cause for inner in exc.exceptions for cause in _causes(inner)]
    return [f"{type(exc).__name__}: {exc}"]


async def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--region", default="us-sea")
    args = parser.parse_args()
    proof._cancel_on_sigterm()
    api = proof.Linode(proof.linode_token())
    await asyncio.to_thread(proof.sweep, api)
    error = None
    results: list[Result] = []
    try:
        with tempfile.TemporaryDirectory(prefix="cc-scan-") as work:
            await prove(api, args.region, Path(work), results)
    except Exception as exc:
        error = "; ".join(_causes(exc))
        traceback.print_exception(exc)  # where it came from, for whoever runs it
    finally:
        await asyncio.to_thread(proof.sweep_run, api)
    print()
    for r in results:
        print(f"=== {r.phase}: {'PASS' if r.passed else 'FAIL'}")
        for line in r.lines:
            print(f"  {line}")
    if error:
        print(f"=== error: {error}")
    return 0 if results and len(results) == 4 and all(r.passed for r in results) else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    sys.exit(asyncio.run(main()))
