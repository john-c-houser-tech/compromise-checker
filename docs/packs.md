# Threat packs

A threat pack teaches the tool about one attack seen in the wild, without a
new release of the tool, so it can judge whether a server was broken into that
way: which signs of the attack to look for, when the server was open to it
(which package versions were vulnerable on each Linux release, from the
vendors' own advisories), and which settings help. The tool answers one
question, whether a server has been broken into; it isn't a vulnerability
scanner or a patching tool, so a pack is made only for a threat that is being
exploited and leaves signs on a server ([which threats get a
pack](#which-threats-get-a-pack)). A pack is data, never code. It runs nothing on your servers and doesn't change what
the collector reads; it is applied on your own machine, to evidence already
collected. The policy is [§11](security-and-privacy-policy.md#11-threat-packs-and-trust).
The format is documented in full at the top of `checker/packs/format.py`.

## Using packs

    checker packs pull            # download new packs and a newer key list, verified
    checker analyze --all         # apply them to each host's latest bundle
    checker packs list            # what is in force, and when the last pull was
    checker packs show ID         # what a pack says
    checker packs retire ID --reason "..."

- **`pull`** is the only part of the tool that fetches packs, and only when
  asked. It uses HTTPS, from NouriLoop's public repository or the mirror in
  `packs.source`. It takes a newer key list first, then the signed index,
  then each pack newer than any version accepted here. It warns about an
  index more than 30 days old.
- **Air-gapped sites** copy the files across and use `checker packs keys add
  keys.yaml` and `checker packs add packs/ID/PACK.yaml`.
- **Retiring** keeps the file, so old reports can be reproduced, and holds the
  pack back from pulls until a person adds it again.
- **`checker run` and `checker report`** apply the packs in force as they are.
  A run's "needs a look" says when a host is newly or more exposed, or a
  detection is new or more serious ([scheduling](scheduling.md)).

### Which servers

Every pack in force applies to every server unless a rule says otherwise:
`all`, `none`, `only: ID, ...` or `except: ID, ...`. A host's rule wins, then
its group's, then the configuration's:

    checker hosts packs HOST [RULE|default]
    checker config set packs.group_apply.GROUP RULE
    checker config set packs.apply RULE

Changes made with these commands are in `checker config history`, with who
made them and when; hand edits to the files are not. A pack held back is a
coverage gap in that host's analysis.

## What a pack changes

- **Exposure.** Each host gets a status: vulnerable, fixed, can't judge, not
  affected, or not covered (no entry for its release, which is a coverage gap).
  Being exposed is never itself a sign of compromise: it shows under exposure
  and raises the prior instead.
- **The prior.** A pack states a likelihood ratio for a host exposed through
  its whole window, at most 10. A host exposed for part of it gets that ratio
  scaled by its share of the window, in log-odds, and all packs together add
  at most a ratio of 10 ([scoring](scoring.md)).
- **Exposure's end.** The fix's time comes from the package history when it can
  be read; otherwise the last install time is the latest it can have been, and
  the report says "at the latest". An install time from before the last vulnerable
  version the history names isn't believed: then it's by the first collection
  since that has the fix. Nor is a line that dates a fix or a removal before a
  collection that still listed a vulnerable version, unless by no more than 26
  hours, as a log's times can be hours off: then it's 26 hours after the line at
  the latest. Lines earlier collections stored are put back where
  the history has lost them. A service still running code from before the
  fix keeps the host counted as exposed. If a package's first change in the
  history replaced a version that was fixed already, the fix came before the
  history starts, and the report says it was by then at the latest. The same
  goes for a package removed before the history starts, if its settings were
  left and it is installed again. That takes a history with nothing known to be
  missing: all there is of it was read, each change follows from the one before,
  and every package that this check or an earlier one lists as installed since
  has a line. A history that starts with the server's making should also have
  the package's install. Otherwise, or if an earlier collection shows the
  package vulnerable since, the fix came by that first change. A service is
  always compared with that change. After an Ubuntu release upgrade, each
  earlier version is judged by the entries for the release it was installed on,
  which `base-files`' changes in the package history tell. When they can't, it
  is judged by the release the host has now: a build of the old release then
  counts as one that can't be judged, and a package only the old release's
  entries name isn't counted. What's installed now is always judged by the
  release the host has now. A package removed while it was fixed, and put back
  fixed, keeps the date of its fix, unless part of the history is missing, or
  something else the pack covers was there vulnerable when it came back. A
  package that isn't installed any more counts until it was fixed or removed. If
  it was fixed already at its first change, and the history can lack lines, it
  counts until that change.
- **Exposure's end on Rocky Linux, AlmaLinux and RHEL.** Each version in the
  history is judged by the entries for the release its name says it was built
  for (`.el9`). dnf's history says nothing of an upgrade from 9 to 10, nor of
  what `rpm` does by itself. A fix from before the upgrade keeps its date if
  the next version known was fixed too. Where that is the version installed
  now, the whole history must have been read and the upgrade itself must have
  brought it. If the first change in the history replaced a fixed version that
  the upgrade brought, the date is the upgrade's, since what was there before
  isn't known. A vulnerable version that went without a line in the history
  counts until the latest it can have been there. That is the next line for
  the package, or else the collection. For one that an upgrade to the release
  now replaced or took away, it is the upgrade, which was there by the earliest
  of: an earlier collection made on the new release, the last install of the
  package that names it (`rocky-release` and the like), and the first sign of
  a build for it among the system's core packages (`glibc`, `systemd` and the
  like). Something must show that the version was there before the upgrade: a
  core package's build for the release before, an earlier collection on that
  release, or the version itself, more than a day earlier. Collections from
  before 0.3.14 don't say which version an update replaced, so a first update
  from one says only when the fix had come by. Where the history doesn't show
  it either, that version is taken to have been vulnerable.
- **Mitigations.** A setting not in place is a finding. Being in place is a
  coverage note, because what an application changes as it runs isn't seen.
- **Detections.** See below. Findings a whitelist suppresses stay suppressed.

## Which threats get a pack

Since 2026-11-10, a threat gets a pack only if both hold:

- **It is being exploited:** on CISA's list of known exploited
  vulnerabilities, rated active by CISA, or credibly reported as attacked.
- **It leaves signs on a server that the tool can see:** something in the logs,
  processes, files, accounts or network connections the collector reads, so the
  pack carries detections.

A flaw that fails either, however serious, gets no pack. A pack for it could
only say "update", which is the vendor's updates' job and a vulnerability
scanner's, not this tool's.

## Writing a pack

    checker packs check PACK.yaml     # validates; trusts and adds nothing

- **Versions** come from each vendor's own advisory, with the source in the
  entry. A fixed version carries the vendor's revision or release: `8.3.6` alone
  would count every build of 8.3.6 as fixed, backport or not. A native Ubuntu
  package (`ca-certificates`, `base-files`) has no revision: its whole version is
  Ubuntu's (`20260816ubuntu0.24.04.1`), so its entry says `native: true`, which
  waives the rule for that entry alone. An installed build with a revision can't be
  judged against it (so `native` can't make `8.3.6` fix every 8.3.6 backport), and
  any later build without one is Ubuntu's own. Checker 0.1.1 and earlier refuse such a
  pack: a pull there reports it as a problem every time (keeping the pack's earlier
  version, and pulling the others) until the checker is upgraded. So one goes out
  only after a checker release that reads it.
- **Arch and Omarchy** are one release, `arch`: both are rolling, so there is no
  version to name. An entry judges only its own repository's builds: Arch's
  (`core`, `extra`, `multilib`), or Omarchy's with `repository: omarchy`.

  ```yaml
      - release: arch
        binary_names: [php-fpm]
        fixed: "8.5.12-1"            # with pacman's release, as installed
        source: https://archive.archlinux.org/packages/p/php-fpm/
  ```

  Pacman's records don't say which repository a package came from. On an Omarchy
  machine the checker asks Omarchy's package list whether that repository has its
  own build of a package an entry names. If it has, or the package was built on
  the machine or installed from a file, Arch's fix says nothing about it: it
  reads "can't judge", older or newer. When the list can't be read, or `verify`
  is off, the package is judged as Arch's and a coverage line says so. If the
  pack also has an entry for Omarchy's builds of it, both are tried, and it
  reads "can't judge" unless they agree. An entry for Omarchy's builds alone says
  nothing of Arch's, which read "not affected": when both are affected, name both.
  A coverage line also says when the
  server uses other repositories (`chaotic-aur`, say), since a package may be
  from one of those, and when a collection doesn't record whether a package was
  built on the machine. The list is today's, so a package Omarchy has since
  stopped building reads as Arch's.
  Other systems based on Arch (Manjaro, EndeavourOS) aren't covered.
  `pack_proof.py` proves entries for Arch's builds, not for Omarchy's.
  Checker 0.3.9 and earlier refuse a pack with one, as 0.1.1 did `native`: it
  goes out only after a checker release that reads it.
- **Several repositories on one release** are told apart by a `versions` glob on
  the installed version. A package matching several entries is vulnerable if
  any says so.
- **A version no entry matches** is not affected, unless the pack says
  `other_builds: cant_judge`: use that for a threat in every build of a package,
  so a build from an unlisted repository isn't called safe. Without it, check
  real version strings from each repository, not just the ones you expect.
- **A package an Ubuntu release upgrade left behind** can't be judged, when the
  entries for the release now say nothing of it and an earlier release's call it
  vulnerable. So give an entry with `fixed: null` a `versions` glob that only that
  release's builds match. Without one, and with the package named for one release
  only, a newer release's own build can look left behind.
- **`stale_code`** names programs that must be restarted after a fix. A program
  with a version in its name (`php-fpm8.3`) isn't judged by a package naming
  another version.

### Applications in the web roots

Some web applications aren't installed as packages: they are unpacked into a
web root, with each version's code in a folder of its own. REDCap keeps
`redcap_v17.3.9/`, `redcap_v17.3.10/` and so on beside its entry points. A pack
can judge those by `applications`, beside `packages` or instead of them:

```yaml
exposure:
  applications:
    - name: REDCap
      folder: "redcap_v*"          # a fixed prefix, then the version
      versions: "17.3.*"           # the release line this entry judges
      fixed: "17.3.10"
      source: https://www.cve.org/CVERecord?id=CVE-2026-90817
    - name: REDCap
      folder: "redcap_v*"
      versions: "*"                # every other line
      affected_from: "13.3.0"      # older versions aren't affected
      fixed: "17.4.4"
      source: https://www.cve.org/CVERecord?id=CVE-2026-90817
```

- **An install** is a folder in a collected web root holding folders that
  `folder` matches, the prefix followed by a digit. Each install is judged on
  its own, so a test or UAT install beside production gets its own result.
- **Its running version is its newest version folder.** Old folders left
  behind after an upgrade don't change that; an upgrade unpacked but not
  finished in the browser reads as the new version (a coverage note says so).
  A folder name that isn't a dotted version (`redcap_v17.3.9-test`) makes the
  install "can't judge", never fixed.
- **Versions compare as dotted numbers**, ASCII digits, no leading zeros, and
  `13.3` equals `13.3.0`.
- **The most specific entry decides.** Where several `versions` globs match,
  the one with more literal characters judges the version, so `17.3.*` decides
  17.3.10 before `*` does. Two entries that are equally specific and can both
  match a version are refused, as are one folder under two names and two
  folders where one prefix starts the other. A version on a line with no entry
  of its own falls to the broadest entry: below that entry's fix it reads
  vulnerable (naming every fix, when it's on another line), and at or above it
  fixed, as 17.5 and 18.0 do in the example.
- **The fix arrived** when the first fixed version above every vulnerable one
  was written (its files' earliest ctime), or when the previous or the baseline
  collection listed it, whichever is earlier. It is only ever "at the latest".
- **The walk.** The checker sends the packs' `folder` patterns to the
  collector, which walks matching folders first and then the rest of each web
  root level by level. A web root cut short by its entry limit (a busy upload
  folder) still has its version folders. The installs found there decide when
  the pack's version folders were walked first and whole (with no error inside
  them) and every folder down to 3 levels below the root was listed, however
  the rest of the root was cut short or failed; a coverage note then says a
  deeper install wouldn't be seen. Otherwise, and always when the web roots ran
  out of time, the host reads "can't judge" unless an install found is
  vulnerable. A pack added after a collection wasn't walked first in it, so
  its installs on a cut-short root read "can't judge" until the next one.
- **Checker 0.1.6 and earlier refuse a pack with `applications`**, as 0.1.1 did
  `native`: one goes out only after a checker release that reads it.

### Detections

Each detection counts only for a host the threat reached: `counts:
while_exposed` for an attack attempt, harmless once fixed; `since_exposed`, the
default, because someone already inside stays. There are no regular expressions
and no code: matching is `equals`, `prefix` or `glob` (`*` and `?`, at most ten
stars).

| Kind | Says | Weight |
|---|---|---|
| A check built into the tool | `check: web.worker_child` | Its findings in that time weigh as the pack says: at most 100, and at most one band up |
| Events | `any_of` matchers on `web.request`, `web.error`, `kernel.segfault`...; `count: {at_least, within}`; `by` a field | At most 20 |
| Snapshot items | a section, key and `state`: present, absent, added, changed, removed | At most 20 |

A detection whose data the collection lacks is a coverage gap, not silence. Only
some web requests become events (5xx, attack markers, scripts, sensitive paths),
and no log format the tool reads gives a request's content type. Give thresholds
some room: an ordinary busy site can log a burst of memory errors, and one crash
can log two lines.

### ATT&CK techniques

A pack can name [MITRE ATT&CK](https://attack.mitre.org/) techniques, as the
core checks' findings do ([checks](checks.md#mitre-attck-techniques)). Both are
optional, at most three IDs, most telling first:

- `attack` at the top, beside `cves`: what exploiting the threat is, such as
  `[T1190]` for a flaw in a web application or `[T1068]` for a local privilege
  escalation. The pack's exposure findings that say a host is or was exposed
  name it: vulnerable, a mitigation not in place, exposed while the threat was
  active, a service still running code from before the fix. One that only says
  a version couldn't be judged names none.
- `attack` on one of the pack's own detections (events or snapshot): what its
  findings are evidence of. A detection naming a check can't have one: the
  check's findings keep their own.

A pack may name any technique in ATT&CK Enterprise v20.1 that isn't revoked or
deprecated and lists Linux, Containers, IaaS or PRE among its platforms
(`checker/packs/attack_techniques.json`); anything else is refused when the pack is
read. The tool reads `attack` from 0.1.16 on, and refuses a pack with it
before then, so a pack in the shared repository gains it only in a version
published after that release is out.

## Releasing a pack (maintainers)

Releases are signed by hand; no key is held by CI or any server.

1. Validate it, and check every version and date against the vendor's own page.
2. Prove it on throwaway servers. `tests/integration/pack_proof.py --pack PACK.yaml`
   checks a pack's package entries against the vendor's real builds: on one
   server per release it installs the newest offered build the pack calls
   vulnerable, then the oldest it calls fixed, and checks each reads so through
   a real collection; every other offered build is judged too. Without `--go`
   it only prints the plan; each run costs about a cent a server. Exit status 2
   means nothing failed but something needs a look (listed). It can't tell
   whether the fix version is the vendor's (step 1 does), and doesn't prove
   RHEL module streams yet, nor Omarchy's own builds. Arch's come from its package
   archive. One for a package the server already had, a kernel, or a build pacman
   refuses is only recorded by pacman, which is what a collection reads. A
   pack's detections need a proof of their own:
   `tests/integration/php2shell_proof.py` is the model (it runs no exploit).
3. Sign the pack: `minisign -S -s pack.key -m PACK.yaml -t "ID version N"`.
4. Write the index, in a clone of the packs repository: `checker packs index .`
   (it checks every pack's signature against `keys.yaml`, and refuses a changed
   pack under an old version). Then `minisign -S -s pack.key -m index.yaml`.
5. Open a pull request. Don't touch a file after signing it.

Sign the index again at least monthly, even with nothing new: a serial stops an
older index being swapped in, not the current one being served for ever. To
withdraw a pack: `checker packs index . --withdraw ID=REASON`, and the next pull
retires it.

**A pack key leaks or is lost:** write a new `keys.yaml` with a higher serial,
naming the new key and revoking the old one, and sign it with the root key. It
reaches sites through a pull or a new release of the tool; packs signed by the
revoked key are retired. Someone who holds a leaked key and controls a site's
source could withhold that list, and the staleness warning wouldn't show it.

## Limits

- A pack judges only the packages and applications it lists. Software bundling
  its own PHP, or a hosting panel's own packages, reads as not affected unless
  the pack names them. An application is seen only in the collected web roots,
  and only by its version folders' names: an intruder with the web account
  can make a newer-looking folder, which then reads as the running version.
- A clean result isn't proof: attackers can avoid or remove evidence, and an
  old program start can only be seen where the audit log recorded it.
