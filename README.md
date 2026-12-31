# Compromise Checker

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/john-c-houser-tech/compromise-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/john-c-houser-tech/compromise-checker)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18187/badge)](https://www.bestpractices.dev/projects/18187)

Checks your Linux servers for signs of a break-in, and tells you what it found
and what to do next.

![Your servers, in the order to deal with them: one plain answer at the top, then each server with what's new since the last check and its chance of a break-in](docs/screenshots/fleet.png)

*A demo fleet of throwaway servers, attacked on purpose. Real results from
this tool, with addresses replaced.*

Compromise Checker logs in to each server over SSH and reads the evidence:
logs, accounts, scheduled jobs, running programs, network connections and
more. It brings that back to your own machine and works out how likely it is
that the server has been broken into. **It writes nothing to the server.** Each server
gets a plain answer, the evidence behind every finding, and what to do next.

It answers one question: has this server been broken into? It isn't a
vulnerability scanner or a patching tool.

It is built for small organizations that can't afford commercial security
products, and for organizations that don't want to install a security agent on
their servers. It works from the command line or from a web page with no
command line required. Open source under the AGPL, from NouriLoop LLC.

**Status:** Version 0.3.13 is out and everything described here works
today. [How to install it](https://nouriloop.com/work/compromise-checker/install/).

## What you need

| | |
| --- | --- |
| **Servers to check** | Red Hat Enterprise Linux 9 or later (tested on Rocky Linux and AlmaLinux), Ubuntu 22.04 or later, or Arch Linux and Omarchy, kept up to date. No software is installed on them. Each needs a login account that can use sudo: [how to set one up](docs/scanner-account.md). |
| **A machine for the tool** | One of its own, since it holds keys that act as an administrator on every server it checks. x86, running Ubuntu 24.04 or 26.04 or Rocky Linux 9 or 10, with at least 1 GB of memory and 5 GB of free disk. It also installs on Omarchy, someone's own computer, where it says first what holding the keys there means: [on Omarchy](docs/install.md#on-omarchy). The [install page](https://nouriloop.com/work/compromise-checker/install/) has the line to paste, and [installing](docs/install.md) says what it does. Developers can run it from source on a Linux or macOS machine with Python 3.12 or later. |

## How a check works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/check-dark.svg">
  <img alt="Your machine runs Compromise Checker, which logs in to your server over SSH and sends the collector; the collector runs in memory and reads logs, accounts, programs and the network, and nothing is written on the server; the evidence comes back with secrets masked, is stored encrypted on your machine, and is compared, checked and scored into a report" src="docs/diagrams/check-light.svg">
</picture>

1. **Log in.** The tool connects over SSH, with a key, your SSH agent or a
   password, and checks the server's identity against the key you approved.
2. **Collect.** It streams a small program to the server's own Python, which
   runs in memory, reads the evidence and sends it straight back. Nothing is
   saved on the server. Passwords, keys and the private part of email
   addresses are masked before anything leaves it.
3. **Keep.** The evidence is stored on your machine, encrypted. Its hashes
   and a record of who handled it and when are kept with it, so it can be
   relied on later, in an inquiry or in court.
4. **Compare.** Each server is compared with its own past: the first check is
   its baseline, and every check after that shows what changed, such as new
   accounts, sudo rules, SSH keys, start-up jobs or open ports.
5. **Decide.** The checks run, findings that tell one attack's story are
   linked together, and the server gets a score and a report.

## From evidence to an answer

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/answer-dark.svg">
  <img alt="Evidence from one check is compared with the server's baseline, the checks run and produce findings, a finding that a rule says is routine on this server goes to the report's appendix and counts for nothing, the rest are linked into chains where they tell one attack's story, scored as a chance of a break-in (Low, Elevated, High or Critical) and written up in a report with the evidence behind each finding and what the check couldn't see" src="docs/diagrams/answer-light.svg">
</picture>

| The server scores | Which means |
| --- | --- |
| **Low** | No strong signs of a break-in. A fresh server scores 2.0% to 4.4%. |
| **Elevated** | Some warning signs. Something needs an explanation. |
| **High** | Signs of a break-in. Look into this today. |
| **Critical** | Strong signs of a break-in. Act on this now. |

A clean result is an estimate, not proof: the report also lists what the
check could not see, such as logs that were missing or audit records that
were off, so you know how much to trust it.

**What it looks for** ([checks](docs/checks.md)):

- changes to accounts and logins, a second root account, backdoor SSH keys;
- programs set to start by themselves: cron, systemd, shell start-up files,
  preloaded libraries;
- system programs that have been altered, and files in odd places;
- suspicious running programs, reverse shells and tunnels;
- logging that stopped or was wiped;
- software and package sources that appeared;
- bursts of mail from a web server, web shells, and containers that reach
  the host.

Signed **threat packs** cover only attacks seen in the wild that leave signs on
a server, so the checker knows when a server was open to one and what traces to
look for, without a new release of the tool ([packs](docs/packs.md)).

**What's routine stays quiet.** A rule can mark a finding as normal on a
server, with a reason, an owner and an expiry date. Profiles for web,
database, mail and build servers cover what such servers ordinarily do, and
a planned maintenance window keeps a reboot out of the score
([whitelists](docs/whitelists.md)).

## The AI advisor (optional)

Off unless you turn it on. When asked, it explains a server's result in
plain language, says what would settle it, proposes rules for findings that
are routine, suggests settings that would let the next check see more, and
advises what to do about a break-in, in order: keep the evidence first, then
contain, clean up and recover.

**It only advises. Nothing it says runs.** Nothing is sent until you have
seen the likely cost, and it asks first when that cost is above a limit you
set.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/advisor-dark.svg">
  <img alt="A server's analysis has its names replaced with placeholders, fresh each run; the cost is shown and the tool asks first above your limit; the request goes to an AI model, Anthropic's or one on your own machine; the answer is checked against the real findings, its placeholders turned back into names, and it is stored encrypted and shown in the report labelled as advice" src="docs/diagrams/advisor-light.svg">
</picture>

By default, account names, host names, email and IP addresses and SSH key
fingerprints are replaced with placeholders before anything is sent. That
is not everything: common system accounts, the OS version and names that
appear only inside log lines still go, so the strict setting, which sends
only counts and kinds of finding, is there for when nothing from a server
may leave. A model on your own machine (Ollama, llama.cpp, vLLM) costs
nothing and sends nothing anywhere, as long as the fallback for declined
requests is off or local too, though its answers are weaker. Every answer is
checked against the real case before it is shown, and the report labels it
as advice, apart from the findings ([the advisor](docs/advisor.md), with
[what redaction leaves](docs/advisor.md#redaction)).

## Getting started

**From a web page.** Install the tool on its own machine with the one line
from the [install page](https://nouriloop.com/work/compromise-checker/install/)
([installing](docs/install.md) says what it does). It gives you a link to create your account. Add your servers, press
**Check**, and the servers appear in the order to deal with them. Checks can
run every day by themselves ([the web interface](docs/web.md)). A newer signed
release is looked for once a day, when someone with full access opens a page, and
installed from the Updates page ([updating](docs/install.md#updating)). One thing is set up once at the
command line: a short summary can go to mail or a webhook when a server needs
a look ([scheduling](docs/scheduling.md)).

**From the command line.** The tool isn't on PyPI, the public Python
package index, so install it from the install page as above, or run it from
this repository on a Linux or macOS machine with Python 3.12 or later:

```
git clone https://github.com/john-c-houser-tech/compromise-checker.git
cd compromise-checker
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[web]"       # [web] adds the web page; plain "." for the terminal only
checker init                    # makes the evidence key, database and settings
checker hosts add web01 --address web01.example.org --user svc-maint --auth agent --sudo nopasswd
checker trust web01             # shows the server's SSH key fingerprint; compare it with
                                #   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub, run on the server
checker run --all               # collect, analyse, report, in one pass
checker report --open           # read the report in your browser
checker schedule install --at 03:00   # the same, every day
```

The main commands and their options are described in
[docs/commands.md](docs/commands.md); `checker --help` lists them all.

## How we know it works

- **It writes nothing.** On throwaway servers running nine Linux systems
  (Ubuntu 22.04, 24.04 and 26.04; Rocky Linux 9 and 10; AlmaLinux 9 and 10;
  Arch and Omarchy), the audit system recorded every write made during the tool's session. The
  collector made none. Every other write came from the system's own login
  machinery and matched the traces the
  [policy](docs/security-and-privacy-policy.md) discloses
  ([proof](tests/integration/readonly_proof.py); results in the
  [Phase 1](plans/phase1-build-plan-2026-10-26.md) and
  [Phase 2](plans/phase2-build-plan-2026-10-28.md) plans).
- **It catches break-ins.** In December 2026, thirty-two signs of scripted
  compromises on Ubuntu 24.04 and Rocky Linux 9, from a second root account
  and a backdoor key to a web shell and a container that mounts the host's
  disk, each produced its finding at its band or above. All three attack
  chains were recognised: a new account given sudo and used; a web shell
  answering, then starting a shell; and a large archive made, then a transfer
  to a public address by the same account
  ([proof](tests/integration/detection_proof.py)).
- **It stays calm on clean servers.** Fresh servers on all nine systems score
  Low (2.0% to 4.4%), with the proof's own setup whitelisted and the `base` profile;
  the compromised ones score Critical
  ([calibration](docs/scoring.md#calibration)).
- **It installs.** The published 0.3.8 was installed from its real download on
  new servers of all four supported systems, with and without a web address,
  and each came back after a restart. An installer whose hash is wrong is
  refused before it runs. Separately, an update to a newer test release was
  installed by the root service, and a test release that wouldn't start was
  rolled back. On a server made Omarchy by Omarchy's own setup steps, the
  install asked before changing anything, left the firewall, SSH, sleep and
  packages as they were apart from the ones it asked for, came back after a
  restart, and rebuilt itself when Python was installed again
  ([proof](tests/integration/install_proof.py)).
- **Arch and Omarchy.** The same proofs ran on servers made Arch and Omarchy.
  The collector wrote nothing, every planted compromise produced its
  finding, with all three attack chains recognised, and their fresh servers
  score Low. For Omarchy that takes an internet connection where the tool runs:
  two of Omarchy's login settings files run commands, and the tool checks that
  both match the signed packages. When it can't, a fresh Omarchy server reads
  Elevated (about 27%).
- **One gap.** Red Hat Enterprise Linux itself hasn't been tested. Rocky
  Linux and AlmaLinux, built from the same sources, stand in for it. Red
  Hat's own subscription and Insights services may raise findings no run has
  seen yet.

## What you can count on

From version 1.0.0, every 1.x version keeps these promises:

- **Updates keep your setup working.** Your servers, accounts, settings,
  whitelist rules and stored evidence carry over, with nothing to redo by
  hand.
- **Commands and the JSON report stay compatible.** Scripts you build on them
  keep working. If something has to go, the changelog says so at least one
  release ahead, and it's only removed in version 2.0.
- **Security fixes come in the newest version.** Older versions don't get
  their own fixes, so please keep up to date.

Some things will still change:

- **Findings and scores.** They change as new attacks appear, so the same
  server can score differently after an update. The changelog says when to
  expect that.
- **The look and wording** of the web pages and of the HTML and PDF reports.
- **Anything an urgent security fix requires.** If a fix has to break one of
  these promises, the release notes say so.

## Learn more

| | |
| --- | --- |
| [Security and privacy policy](docs/security-and-privacy-policy.md) | What the tool does on your servers and with your data. |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability. |
| [Installing](docs/install.md) · [Setting up a server](docs/scanner-account.md) · [The web interface](docs/web.md) | Getting it running. |
| [Commands](docs/commands.md) | Every command, and what its options do. |
| [How it compares](docs/comparison.md) | Where it differs from other tools. |
| [Checks](docs/checks.md) · [Scoring](docs/scoring.md) · [Whitelists](docs/whitelists.md) · [Threat packs](docs/packs.md) · [The AI advisor](docs/advisor.md) | How it decides. |
| [Reports](docs/report.md) · [Scheduling](docs/scheduling.md) · [Retention](docs/retention.md) | Day to day. |
| [DESIGN.md](DESIGN.md) · [plans/](plans/) | The architecture, the decisions made so far, and the build plan for each phase. |

## How to help

The tool is new. What it needs most is people running it and saying what
happened:

- **[Say you ran it](https://github.com/john-c-houser-tech/compromise-checker/issues/new?template=field-report.yml).**
  Which systems, and how it went. A "worked fine" counts.
- **[Report a false alarm](https://github.com/john-c-houser-tech/compromise-checker/issues/new?template=false-alarm.yml).**
  A finding about something that was normal.
- **[Report a missed detection](SECURITY.md#reporting-a-missed-detection), privately.**
  Something done to a server that raised no finding. A public report would
  tell an intruder how to hide, so these go the same way as vulnerabilities.

Issues are public, so never paste a report, a bundle or log lines into one.
The check's id, the system and the tool's version are enough.

If the tool saved you time, you can also
[buy me a coffee](https://buy.stripe.com/bJe6oz3Yp3nmcgwgcA2Ji00). It is a
thank-you, paid to NouriLoop LLC; it buys no support or warranty. An
organization can sponsor a threat pack or support for another Linux
distribution, each at a fixed price: [sponsoring](docs/sponsoring.md).

Questions and ideas go in
[Discussions](https://github.com/john-c-houser-tech/compromise-checker/discussions).
A vulnerability in the tool itself goes through [SECURITY.md](SECURITY.md),
privately.

## Development

Each release is signed by hand with a key kept offline, and checked the way a
new machine would check it ([releasing](docs/releasing.md)).

Runs on Python 3.12 or later, on Linux or macOS, on the machine that does the checking.

```
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest -n auto
```

`-n auto` runs the tests on every core, as CI does; plain `pytest` runs them
one at a time.

The collector (`checker/collector/collector.py`) must stay Python 3.9
compatible and standard-library only, because it runs on the servers' own
Python; CI runs its tests with the system `python3` of each supported
distribution.

The README's diagrams are Graphviz sources in `docs/diagrams/*.dot`;
`python scripts/build_diagrams.py` draws them as SVG files, in light and dark.
Edit the sources, not the SVG files.

Golden reports (`tests/golden/`) pin the findings and score of real analyses
of throwaway servers. After a deliberate change to checks or scoring,
`python scripts/update_golden.py` rewrites them and shows what moved
([scoring](docs/scoring.md#golden-reports)).

## Licence

AGPL-3.0 (see [LICENSE](LICENSE)). Threat packs are published separately, in
[compromise-checker-packs](https://github.com/john-c-houser-tech/compromise-checker-packs),
under CC BY 4.0.

Provided as is, without warranty. Findings are estimates, and a clean report
is not proof that a server is clean; see section 14 of the
[security and privacy policy](docs/security-and-privacy-policy.md).
