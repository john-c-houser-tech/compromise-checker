# Rules in fail2ban's chains that fail2ban doesn't write (2026-11-30)

Advisory GHSA-f9w7-522m-5g6w, worked on in its temporary private fork. This file becomes public
with the fix. John settled decisions 1–11 on 2026-11-30.

## The problem

The snapshot summarises fail2ban's chains (`f2b-*`) into one line, "(managed by other software:
rules not compared)", because fail2ban rewrites them all the time, and `net.managed_chain` only
checks that fail2ban is running. So a rule added inside one of fail2ban's chains was never seen.

That matters with fail2ban's iptables actions, Ubuntu's packaged default (`jail.conf`:
`banaction = iptables-multiport`). fail2ban puts a jump to its chain at the top of `INPUT`
(`-I INPUT -p tcp -m multiport --dports 22 -j f2b-sshd`). An `ACCEPT` inside `f2b-sshd` ends
`INPUT`'s traversal, so `iptables -I f2b-sshd -s <address> -j ACCEPT` let that address past
every later rule in `INPUT`, ufw's included, on the jail's ports, unseen. A return placed
before the bans skipped them; and with fail2ban's nftables action, its chain's own settings and
its one rule per jail were summarised too, so the chain could be moved off the `input` hook, or
the rule deleted, stopping its bans, unseen.

## What fail2ban writes

From its action files (Ubuntu 22.04's and 24.04's packages), in an `f2b-` chain:

- a ban: `-s <address> -j <blocktype>`: `REJECT --reject-with …` by default, `DROP`, `RETURN`
  (the pass2allow jail, which inverts the sense), or a jump to its `f2b-<jail>-log` chain;
- the chain's last rule: `-j <returntype>` (`RETURN`, or `DROP` for pass2allow);
- in a `-log` chain: a rate-limited `LOG`, then the blocktype;
- with its nftables actions (`inet f2b-table`): a base chain on the `input` hook, and one rule
  per jail and protocol, `… saddr @addr-set-<jail> <blocktype>`; bans go into the set.

None of these lets traffic through.

## The rule

A rule in an `f2b-` chain is **fail2ban's own** when it only tests the packet (addresses,
protocol, ports, a set, a rate limit; counters too) and then rejects, drops, logs, or jumps to
another `f2b-` chain (decision 3); a return only as the bare rule ending its chain (one of a
run of them), or testing one source address, or fail2ban's banned-address set in its own
table, with at most a protocol or ports besides; never a goto (decisions 7, 9 and 11). Any other rule there is reported by a new check,
`net.f2b_chain_rule` (medium), whenever it is there, baseline or not (decision 2). The settings
of fail2ban's chains (type, hook, priority, policy), and the rule its nftables action writes in
its own table, are compared like any rule (decisions 7 and 10).

Read from nft's JSON (`nft -j list ruleset`), where each rule is a list of statements and an
iptables extension keeps its name (`{"xt": {"type": "target", "name": "REJECT"}}`), and from
`iptables-legacy-save` / `ip6tables-legacy-save`. Both are read with an allowlist: a statement,
extension, option or target not known to be fail2ban's makes the rule reported. When nft's
rules were read only as text, or a listing was cut short, fail2ban's chains aren't checked and
the report's coverage says so (decision 4): newer nft prints iptables-nft's extension rules
split across lines, with a warning between them, so the text can't be read reliably on its
own. Older nft (Ubuntu 22.04's 1.0.2) names no extension in its JSON (`{"xt": null}`), but its
text translates each one on a line of its own, so such a rule is read from the text's rule in
the same place in the same chain (decision 8): only when neither the text nor the JSON shows a
sign of a comment passing for structure, the whole text has nft's own shape (every table and
block it opens one that nft's JSON lists, as many times), every line of that
chain's text is a plain rule line (two tabs in, no block opened or closed, no comment, no
quote but a log prefix's), the chain has as many rules there as in the JSON, and every one of
its rules agrees with its line (the same source tested, a counter on both or neither, the same
verdict where the JSON names one). Otherwise it can't be judged, and is
counted in the coverage, not reported (decision 6).

Nothing new is collected: the rules are already in the bundle. Apart from the chains' settings
and fail2ban's nftables rule, the compared lines stay as they are (a foreign rule isn't also
reported as "Firewall rules added"); the foreign rules are kept in the snapshot's uncompared
part, which the check reads. The security and privacy policy is
unchanged.

## Steps (one pull request, in the fork, into `dev`)

1. **Snapshot** (`SNAPSHOT_VERSION` 26): find the rules in `f2b-` chains that aren't
   fail2ban's; keep them in live `f2b_chain_rules`, with the listings read whole
   (`f2b_chain_sources`). fail2ban's chains' settings get a compared line of their own.
2. **Check** (`CHECKS_VERSION` 34): `net.f2b_chain_rule`, medium, one finding listing the
   rules; `new` when the previous collection didn't have them; coverage gaps.
3. **Tests** modelled on real container output (documentation addresses only).
4. **Docs:** `docs/checks.md`, `docs/snapshots.md`, `docs/scoring.md` (Tuning), the plain
   words, the CHANGELOG; golden reports regenerated.

## Decisions

1. **Scope:** fail2ban's `f2b-` chains, on the iptables path and nft's (John, 2026-11-30).
2. **How it's reported:** a rule in an `f2b-` chain that fail2ban doesn't write is reported
   whenever it's there, baseline or not, by its own check, medium (John, 2026-11-30). Such
   rules were summarised, so no one reviewing a baseline ever saw them.
3. **What is fail2ban's own:** as in "The rule" above (John, 2026-11-30). A `RETURN` with a
   source address counts, since the pass2allow jail writes exactly that.
4. **Rules read only as text:** fail2ban's chains aren't checked, and the report's coverage
   says so (John, 2026-11-30).
5. **Plain words** for the web pages, in `checker/web/finding_words.py`, as drafted (John,
   2026-11-30).
6. **An extension nft doesn't name** (nft 1.0.2): unknown, not reported, and counted in the
   coverage (John, 2026-11-30). An accept or a jump elsewhere is still named, and reported.
7. **fail2ban's chains' settings, and a return that tests nothing before the chain's end:**
   compared, and reported, in this fix (John, 2026-11-30).
8. **An extension older nft's JSON doesn't name is read from its text**, paired by place, and
   accepted only in fail2ban's own forms (an address, then reject or drop; the rate-limited
   log); left unknown when the text can't be trusted to line up (John, 2026-11-30).
9. **Returns and gotos narrowed to fail2ban's shapes:** a return only bare at its chain's end
   or testing one source address or a set; any goto reported (John, 2026-11-30).
10. **fail2ban's own rule in its nftables tables is compared**, so its going shows, and the
    reboot explanation counts it as the table's own (John, 2026-11-30). With several jails,
    each jail's rule (like its set, already) appears at that jail's first ban after fail2ban
    starts.
11. **Only fail2ban's own banned-address set, in its own table, counts as a return's source**
    (John, 2026-11-30); a return testing any other set is reported.

## As built (2026-11-30, with the reviews' fixes)

- **Snapshot** (`SNAPSHOT_VERSION` 26): `f2b_chain_rules_json` reads `nft -j`'s objects;
  `f2b_chain_rules_iptables` reads `iptables-legacy-save` and `ip6tables-legacy-save`. Each
  rule found is kept with its listing, where it is, why it isn't fail2ban's, and the rule (up
  to 300 characters; nft's statements without counters' numbers). A listing counts as read only
  whole: nft's JSON with its metainfo and every line an object, never one cut short or then
  said unread; what a listing cut short did show is kept all the same. fail2ban's chains'
  settings are compared: `[… / chain f2b-…] settings {…}` from nft's JSON, and the chain's
  `type … hook …` line from its text; so is the rule fail2ban's nftables action writes, in a
  table named `f2b-…` (`f2b_set_rule`, and its text form). The reboot explanation
  (`f2b_after_reboot`) counts those lines, in `f2b-` chains, as fail2ban's table's own.
- **Older nft's unnamed extensions** (decision 8): `_f2b_text_rules` takes the text's rules of
  each `f2b-` chain, cleaned, only when the whole listing has nft's own shape (its tables and
  blocks those of nft's JSON, `_NFT_OBJECTS`) and from a chain
  whose every line is a plain rule line, and none when the text or the JSON is odd; a chain is
  read there only when it has as many rules in the text as in the JSON and every pair agrees
  (`_f2b_pair_agrees`: source, counter, verdict, the extension named), and a rule passes only
  in fail2ban's forms (an address or a network, then reject, with
  any message, or drop; the rate-limited log).
- **iptables-save's text** is read so that a value can't hide a target: wherever `-j` or `-g`
  stands, what follows must be an allowed target, a second one is reported, and a test's value
  that reads as an option (`-m comment --comment -s -j ACCEPT`, which iptables accepts and
  iptables-save prints unquoted) is reported.
- **Check** (`CHECKS_VERSION` 34): `net.f2b_chain_rule`, medium; up to three rules in the
  summary; evidence is the chain's summarised line; `new` against the previous collection. An
  entry not as the snapshot writes it is reported as unread, never dropped. Coverage gaps: nft's
  rules read only as text (or JSON lacking a chain the text shows, or said unread), a legacy
  listing cut short, and rules whose only doubt is an extension nft doesn't name.
- **Golden reports:** only the new check's line in each case's checks; no score moved.
- **Reviews:** two independent reviewers (an adversarial one, and one against AGENTS.md's
  rules), three rounds. What they found is fixed above, through decisions 6–11; the rest were
  the reading's robustness (values, negation, listings cut short or unread, text forged by a
  string printed raw), wording, and the docs.
