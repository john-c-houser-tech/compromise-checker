# How Compromise Checker compares

People searching for a tool like this usually arrive having already tried one
of these. These notes say where Compromise Checker differs, without running
any of them down. Each of the others is good at what it does; this
tool is for a question they are not built to answer.

## The question

Compromise Checker answers one question: **has this server been broken into?**
It estimates a chance of a break-in from evidence on the server, and tells you
what to do about it. It is not a vulnerability scanner, a patching tool, a
monitor, or a file-change detector.

## Against the usual alternatives

| | Compromise Checker | AIDE / Tripwire | Lynis | OSSEC / Wazuh | Falco | rkhunter / chkrootkit | Commercial EDR/XDR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Question it answers | "Has this server been broken into?" | "Did any files change?" | "Is this server hardened?" | "Is anything odd happening now?" | "Is anything odd happening now?" | "Are there known bad signs?" | "Is anything odd happening now?" |
| Needs an agent on the server | No | Installed and run on every server | Installed and run on the server | Yes | Yes | Installed and run on the server | Yes |
| Writes to the server | Nothing | Yes (its database) | Yes (its log and report) | Yes (agent) | Yes (agent) | rkhunter: its database and log; chkrootkit: no | Yes |
| Works from one machine for many servers | Yes | No | No | Yes | Yes | No | Yes |
| Reads evidence as root | Yes, over SSH with a sudo account | Yes | Depends on how it's run | Yes | Yes | Mostly yes | Yes |
| Compares with its own past | Yes, per server baseline and deltas | Yes | No | Yes | No (rules on live events) | rkhunter: file properties; chkrootkit: no | Yes |
| Handles routine findings | Yes: rules with reason, owner, expiry; server profiles | No | No | Partially | No | No | Partially |
| Accountable evidence (hashes, audit trail) | Yes, encrypted store, chain of custody | Hashes only | No | Partially | Event log | No | Usually yes |
| Cost | Free (AGPL) | Free | Free | Free / paid tiers | Free | Free | Paid |

## Where Compromise Checker is weaker

- It is not real time. A server is only checked when you run a check or a
  scheduled one runs, so a break-in in between is not seen until then.
- It needs SSH access with sudo on every server, and a machine of its own to
  hold the keys. There is no "install and forget" magic agent.
- Its collector runs on the server's own Python (3.9 or later), standard
  library only, so it is deliberately limited in what it can parse and carry.
- Threat packs exist for only some attacks. Coverage grows with use and
  sponsorship (see [docs/packs.md](packs.md)).
- It is early (pre-release). Rough edges and the wrong default on an edge
  case are more likely than with a ten-year-old tool.
- It covers RHEL 9+ and Ubuntu 22.04+ servers only. Debian, SUSE and
  others are not yet supported (eligible for sponsorship: see
  [docs/sponsoring.md](sponsoring.md)).

## Choosing

If you want live alerting, or behaviour you can stream to a SIEM, use Falco
or Wazuh: they are built for that. If you want to know whether a file
changed, use AIDE: it is excellent and already deployed everywhere. If you
want to know whether a server is hardened, use Lynis.

If the question you actually have is "did someone get in, and on which of my
servers do I act first," and you do not want to install or trust another
agent on the boxes, Compromise Checker is built for that question. Running both does no harm: Compromise Checker
reads; the others watch.
