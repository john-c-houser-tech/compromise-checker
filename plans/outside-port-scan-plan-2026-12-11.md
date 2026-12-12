# An outside view of each server's open ports (2026-12-11)

Draft 2. Item 4 of the list drawn up after the outside evaluation of 0.1.6 (2026-11-26). John
chose it on 2026-12-11. All four decisions were settled by John on 2026-12-11, at the end.

## The problem

Everything the checker knows about a server's listening ports, it learns from the server
itself: the collector reads `/proc/net/tcp` and its neighbours. A kernel rootkit can hide a
socket from those tables (hooking what writes them), the same way one hides a process from
`/proc`'s listing. The checker already catches a hidden process by asking for it two ways and
comparing (`process.hidden`, critical). It has no second way to see a listener.

An outside view is that second way. The controller already reaches each server over the
network. If it connects to a port that answers, and the server's own tables, read at the same
time, show nothing listening there, either the server is hiding the listener or something in
front of it answers for it.

## What changes

- **The controller tries each server's TCP ports** at each public address it can reach (decision
  3), during a run: a plain connection attempt to each port, nothing sent, closed at once. Ports that
  answer are kept in the run's record beside the bundle.
- **A new check, `net.hidden_listener`,** compares the ports that answered with the
  listeners the collector read in the same run. A port that answered from outside, with no
  listening socket for it in any of the server's tables, is a finding.
- **Only what can't be explained otherwise.** Before a port counts, the check rules out what
  makes a port answer with no local listener:
  - a forwarding rule in the server's own firewall (nftables or iptables NAT), such as a
    hand-written forward, or older Docker's published ports with its userland proxy off;
  - a virtual service of the kernel's own load balancer (IPVS, `/proc/net/ip_vs`), as some
    Kubernetes setups use;
  - a listener that came or went between the scan and the collection: a port that answered is
    tried again right after the collection, and must answer both times;
  - the address not being the server's own: when the address the controller logs in to
    isn't one of the server's interface addresses (a load balancer, NAT or a proxy in front),
    the comparison isn't made and the report says why.
- **What it reports:** the port, that it answered from the controller, that no listener in
  the server's tables matched it, and what was ruled out.

## What this doesn't claim

- It sees what the controller can reach. A port that a firewall closes to the controller is
  not tried in any useful sense, and a hidden listener behind it isn't found.
- TCP only. UDP has no reliable answer to a bare attempt, so UDP listeners aren't compared.
- A backdoor that never listens (BPFDoor's raw-socket kind, which waits for a magic packet) has
  no port to find. Packet sockets are already reported by the existing checks.
- It is not a vulnerability scan: nothing is sent to a port that answers.

## Steps

- **P.1** The scan in the controller: the ports, the rate, the time limit, the second try,
  where the result is kept. Tests against listeners on loopback. Done in two parts: P.1a
  (#353), the collector reads the server's own addresses, which it didn't before; P.1b
  (#354), the scan itself, kept in the session record; P.1c (#355), its switch in the web
  page's server form.
- **P.2** The check, `net.hidden_listener`, with the forwarding rules and the address test,
  `SNAPSHOT_VERSION` raised so stored snapshots without the server's addresses are rebuilt
  (deferred from P.1a, John 2026-12-11), the scan's own traces in the server's logs (sshd's
  closed connections from the controller) left out of other checks,
  Done in two parts. P.2a: what the check needs recorded (the ports every forwarding rule
  matches, Docker's and Kubernetes' chains too, which the compared rules summarise; IPVS's
  ports; the address records' shapes; `SNAPSHOT_VERSION` 28), and the SSH port touched once an
  address (fail2ban's aggressive sshd filter counts each touch). No check turns sshd's closed
  pre-authentication connections into events, so none counts the scan's traces (#356).
  P.2b: the check, and a control try before each scan at addresses set aside for documentation
  (192.0.2.1, 2001:db8::1), so a transparent proxy near the controller isn't read as the
  server's open ports (John, 2026-12-11) (T1014 Rootkit only: T1205 Traffic Signaling is a port opened by a knock,
  which a scan of every port doesn't show).
  its band, its ATT&CK ID (T1014 Rootkit), `docs/checks.md` and the golden reports.
  No release before P.2 is in: until then the scan only records, and the form's note and the
  changelog describe it as finding hidden listeners (John, 2026-12-11).
- **P.3** A proof on throwaway servers (John's OK for the cost) that ordinary setups raise no
  alarm: `tests/integration/port_scan_proof.py`, two Ubuntu 24.04 Nanodes for about an hour. A
  plain listener, a Docker published port, a port forwarded by a DNAT rule written by hand with
  nothing listening on it, and the server logged in to through a NAT box: no
  `net.hidden_listener` finding, and each scan really compared (the port answered both times, no
  gap saying it was skipped); behind NAT, the NAT box's address named as not the server's own. Detection itself is proven in the tests
  (`tests/test_hidden_listener.py`: a recorded hidden port carried through a stored bundle and
  analysis), not on a live server: hiding a listener on one isn't part of this proof
  (2026-12-11).
  The second live run (2026-12-11) raised no finding in any phase. It found that Docker 29.1.3,
  with its userland proxy off, still listens on a published port itself (dockerd on
  0.0.0.0:8080), so Docker can't give the forwarded-only case; the proof writes a DNAT rule by
  hand instead.

## Decisions

1. **On by default, with a per-server off switch** (John, 2026-12-11). Its value is catching
   what nobody thought to look for, and an opt-in check mostly stays off. A scan of every port
   can set off an intrusion detection system between the controller and the server, or a
   hosting provider's scan watch: the docs and the setting say so, and the scan goes at a
   gentle rate.
2. **Every TCP port (1 to 65535) on every run** (John, 2026-12-11). Runs are daily by default,
   and a hidden backdoor usually sits on an odd high port that a list of common ones would
   miss. At a gentle rate, a server that silently drops closed ports takes a few minutes, one
   that refuses them seconds. Each server's scan has its own time limit: if it runs out, the
   report names the ports not tried, and the check doesn't count them as clean.
3. **Every public address the controller can reach** (John, 2026-12-11): the one it logs in to,
   and each other public address, IPv4 or IPv6, on the server's own interfaces. A listener can
   be bound to one address only, often IPv6. Each extra address is tried first at the SSH
   port; one that doesn't answer is named in the report as not checked. Most servers have one
   of each, so this about doubles the scan's time.
4. **Critical, like a hidden process** (John, 2026-12-11). A listener hidden from the server's
   own tables is as strong a sign as a hidden process (`process.hidden`). The honest ways a port
   answers with no listener are ruled out first (What changes). One is left: an eBPF load
   balancer, such as Cilium's, answers with neither a listener nor a rule the server lists.
   The finding's text names it as the explanation to check, and a whitelist rule covers such a
   server.
