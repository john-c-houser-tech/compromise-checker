# Roadmap

This is the direction, not a contract. Items marked **sponsored** have a
named sponsor or an open offer; others are "when time allows." Issues and
discussions shape the order.

## Near term (current pre-release series)

- Work through the open false-alarm and bug issues from real runs, and land
  the remaining application-exposure checks.
- Stable 1.0.0: drop the pre-release designation, with release notes that
  say what "stable" means and doesn't (no backward-compatibility guarantee on
  report layout, for example).
- Verified, reproducible release as the default path (already in place since
  0.1.0) and a public summary of the read-only proof for non-technical buyers.
- Seeded good-first issues for documentation, a new collector on a new
  distribution track, and pack ideas.
- Replace what depends on DSA in the SSH library. `cryptography` (51.0.1 in
  0.2.0) warns that DSA is deprecated and will be removed. The warning comes
  from `asyncssh` loading its DSA support, and shows on commands such as
  `schedule install`. The tool itself never uses DSA: it accepts no DSA host
  keys and logs in with none. The plan: keep the warning out of what people
  see, and take a `cryptography` without DSA only together with an `asyncssh`
  release that works without it (the lock and the full test suite show
  whether one does). DSA keys listed in a server's own key files are read as
  text, so they're still recognised.
- Plan for P-256's retirement. NIST's draft transition plan (IR 8547)
  deprecates elliptic-curve and RSA public-key algorithms after 2030 and
  disallows them after 2035, in favour of post-quantum ones. In this tool
  P-256 is in SSH: a server's ECDSA host key may be P-256 (an ed25519 one is
  preferred when the server has both), and the key exchange can settle on
  `ecdh-sha2-nistp256`. The plan:
  - Name the SSH algorithms the tool offers, instead of taking `asyncssh`'s
    defaults: the post-quantum `mlkem768x25519-sha256` first (`asyncssh`
    already offers it first, and OpenSSH uses it by default), then
    `curve25519-sha256`, and none of the SHA-1 or 1024-bit ones those
    defaults still include.
  - Say on a server's page when it can only use P-256 or older algorithms,
    well before they're disallowed.
  - The same dates cover Ed25519, X25519 and RSA, which the tool uses for
    its own signatures (releases and threat packs), the evidence key and the
    web certificate. Move each one as post-quantum versions reach the tools
    it uses for them: minisign, age and Let's Encrypt.
- Give the account the setup commands make an innocuous name (John,
  2026-12-20). `compromise-checker` tells anyone who lists a server's
  accounts what the account is for, and that a break-in checker watches the
  server. The name isn't the only sign: the sudo rule file
  (`/etc/sudoers.d/compromise-checker`), the account's comment ("Compromise
  Checker") and the key's comment in `authorized_keys` say it too, so change
  them together. The new default has to be free on every supported system
  (Arch's `scanner` group is why the name changed in 0.3.2), and servers
  already set up keep the name they have, as the removal commands depend
  on it.

## Medium term

- Supported distributions: Debian, then SUSE Linux Enterprise / openSUSE
  Leap (sponsorship track). See [docs/sponsoring.md](docs/sponsoring.md).
- More threat packs, and a visible, dated list of which attacks are covered
  this week.
- A public comparison page and a 60-90 second demo video.
- More interaction: GitHub Discussions seeded with Q&A, "threat pack
  ideas," and "field reports"; community packs published under CC BY 4.0.
- Optional hosted or managed-install offer for small organisations without a
  systems administrator.

## Longer term, only if sponsorship allows

- Broader reach on supported systems (LTS tracking, not every rolling
  release).
- A searchable index of reports and findings across a fleet, while keeping
  data on the user's machine (already the case).
- Integration points a user can opt into: sending the short summary to mail
  or a webhook is already there; an incident-response runbook export is a
  possibility.

## Out of scope (deliberately)

- Real-time alerting or a persistent agent (use Falco or Wazuh if you need
  that).
- Becoming a vulnerability scanner or patching tool.
- Cloud-hosted SaaS version of the tool: the holder of the keys is the
  owner, and that stays on the user's machine.
- Bundling as a system package in distributions (no promise has been made;
  the signed, hashed release is the supported path today).
