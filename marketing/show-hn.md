# Show HN post (draft)

Title: Show HN: Compromise Checker – agentless check for signs of a Linux server break-in

Body (keep to ~250 words; HN likes plain):

Compromise Checker logs into each Linux server over SSH, reads logs,
accounts, scheduled jobs, running programs and the network, brings the
evidence back encrypted, and estimates the chance the server was broken into.
It writes nothing to the server. Result is a plain answer per server, with
the evidence behind every finding and what to do next.

Why I built it: I ran too many small-org servers where a "did someone get in"
question meant a week of log archaeology, and the existing tools either need
an agent on every box (Wazuh/OSSEC/Falco) or cannot turn a pile of findings
into one decision (AIDE, Lynis, rkhunter).

Details that matter:
- Reads, never writes: auditd recorded every write on seven Linux images
  during the tool's session; the collector made none.
- Finds real compromises: 30 scripted break-ins (second root account, web
  shell, container mounting the host disk) each scored High or Critical, both
  attack chains linked.
- Fresh servers score low (5.8%). Compromised ones Critical.
- Signed, reproducible releases: each file checked against its hash; rebuild
  and compare hashes yourself (docs/releasing.md).
- Optional AI advisor: explains findings in plain language, proposes
  whitelist rules, never runs anything; redacts names/hostnames before
  anything leaves.
- Free under AGPL. From NouriLoop LLC.

Servers: RHEL 9+ (tested Rocky/Alma 9, 10) and Ubuntu 22.04+, checked from
Ubuntu/Rocky.

Install: one line from https://nouriloop.com/work/compromise-checker/install/
(pre-release, rough edges expected).

Repo: https://github.com/john-c-houser-tech/compromise-checker
I'm here for questions. Field reports very welcome.