# Changelog

This file keeps the shape of the project's history. Detailed notes for each
release live on the [GitHub releases
page](https://github.com/john-c-houser-tech/compromise-checker/releases).

The project is pre-release. Versions below 1.0.0 may change behaviour and
output without a deprecation period, although the golden reports in
`tests/golden/` pin findings and scores, so any such change is visible and
reviewed.

## 0.1.7 (2026-11-27)

- Application checks: packs can now judge applications installed as plain
  folders (such as REDCap), each install on its own, with cross-version fix
  rules and a "can't judge" outcome where the tool can't be sure.
- Busy web roots still get an answer: the collector walks version folders
  first, level by level, and reports when it couldn't see everything.
- 412 tests added to the proof set for this area.

## 0.1.6 (2026-11-22) and earlier

- Eight pre-releases between 2026-11-05 and 2026-11-26.
- Features added along the way: server profiles, whitelists and maintenance
  windows, encrypted storage with chain of custody, PDF and web reports,
  scheduling, threat packs with signed keys, the optional AI advisor, and the
  install-and-update machinery.
- See each release's notes for the specifics.