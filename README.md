# SafeNet filters

The block list used by the **SafeNet: Parental Web Filter** app by Smart Daddy
(iPhone, iPad and Mac).

SafeNet blocks adult content, ads and trackers right on the device: every DNS
lookup is checked against this list, and blocked names never leave the device. This
repository is where that list is built and published. The app downloads new
versions from this repository's releases by itself, so publishing a release
here updates every installed copy of the app within a few hours.

## What's in the repository

| Path | What it is |
| --- | --- |
| `sources.json` | The upstream lists we include, with their licence and copyright. |
| `custom/block.txt` | Our own entries: domains to block. |
| `custom/allow.txt` | Our own entries: domains that must never be blocked. |
| `custom/adult-exceptions.txt` | Mainstream sites, CDNs and shared hosts that an adult-content source lists as a whole domain. They are left out of that source; subdomains it lists on their own stay blocked. |
| `custom/must-pass.txt` | Sites that must always work. A list that would block one is never published. |
| `build.py` | Fetches the sources, checks and de-duplicates every entry, and writes `dist/domains.txt`, `dist/version.json` and `dist/summary.json`. |
| `.github/workflows/release.yml` | Runs `build.py` and publishes a release every Monday, or when a version tag is pushed. |
| `LICENSE` | MIT licence for this repository. |
| `THIRD_PARTY_NOTICES.md` | The licences of the upstream lists. |

## List format (`domains.txt`)

One entry per line. Lines starting with `#` are comments.

| Line | Meaning |
| --- | --- |
| `ads.example.com` | Blocks exactly `ads.example.com`. |
| `*.example.com` | Blocks `example.com` and every name under it. |
| `@@ok.example.com` / `@@*.example.com` | Never blocked, even if another entry matches. |

Entries from the ad and tracker hosts lists are exact. Entries from
adblock-style sources (`||example.com^`), from the adult-content sources
(marked `"wide": true` in `sources.json`) and our own entries in `custom/`
are wide (`*.`).
In `custom/block.txt` and `custom/allow.txt`, write one plain domain per line;
it covers the domain and all its subdomains.

## Weekly releases

Every Monday the **Release list** action rebuilds the list from its sources
and, if anything changed, publishes it with the next version number. It stops
without publishing when a source looks broken, a site in
`custom/must-pass.txt` would be blocked, the list is outside the limits the app
accepts, or more than 15% of the list changed. A newly listed domain among the
5,000 most visited is left out and named in the release notes. To accept
either, look at the changes and run the action by hand with "publish them even
if they are large" ticked.

## Publishing a new version by hand

1. Change `custom/block.txt`, `custom/allow.txt` or `sources.json`, and commit.
2. Publish it with the next version number, either way:
   - push a tag: `git tag v1.0.1 && git push origin main v1.0.1`
   - or on GitHub: **Actions → Release list → Run workflow**, enter `1.0.1`,
     or leave it empty for the next number (it tags the latest commit of `main`).

3. The **Release list** action checks the tag (it must look like `vX.Y.Z` and be
   newer than the latest release), builds the list, and publishes two files:
   - `version.json`: the version, entry counts and the SHA-256 of the list.
   - `domains.txt`: the list itself.

   They are published as a GitHub release named after the tag.

The app reads only `version.json` (a few hundred bytes) every 6 hours, from
`https://github.com/paxha/safenet-filters/releases/latest/download/version.json`.
When the version there is newer than the one it has, it downloads
`domains.txt` from the same release, checks its SHA-256 and size, and
switches to it. If anything is wrong, it keeps the list it already has.

### Rolling back

The app only ever moves to a **newer** version. To undo a bad release, revert
the change in `custom/` or `sources.json` and publish it as the next version
(for example `v1.0.3` after a bad `v1.0.2`). Don't delete the bad release
before the new one is out.

### Building locally

```sh
python3 build.py --version 1.0.1 --previous domains.txt
# compares with the latest release's domains.txt, and writes
# dist/domains.txt, dist/version.json and dist/summary.json
```

## Credits and licence

This repository is released under the [MIT licence](LICENSE).

The list includes domains from these projects (full licence texts in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):

- Adult content: [The Block List Project](https://github.com/blocklistproject/Lists), released into the public domain (the Unlicense)
- Adult content: [StevenBlack/hosts](https://github.com/StevenBlack/hosts) (porn-only), MIT licence, Copyright © 2026 Steven Black
- Ads and trackers: [anudeepND/blacklist](https://github.com/anudeepND/blacklist), MIT licence, Copyright (c) 2018 Anudeep ND
- Ads and trackers: [Perflyst/PiHoleBlocklist](https://github.com/Perflyst/PiHoleBlocklist), MIT licence, Copyright (c) 2018 Perflyst
- Ads and trackers: [AdguardTeam/cname-trackers](https://github.com/AdguardTeam/cname-trackers), MIT licence, Copyright 2021 Adguard Software Ltd

Found a domain that should be blocked, or a site that broke? Open an issue.
