#!/usr/bin/env python3
"""Builds SafeNet's DNS block list: adult content, ads and trackers.

Reads the sources in sources.json and our own entries in custom/, and writes
to dist/:

  domains.txt   the list, one entry per line, with a header that credits
                every source:
                  ads.example.com     blocks that exact name
                  *.example.com       blocks example.com and every subdomain
                  @@*.example.com     never blocks example.com or its
                                      subdomains (our allow list)
  version.json  the version, and the size and SHA-256 of domains.txt

The SafeNet app reads version.json from the latest GitHub release every
few hours, and downloads domains.txt only when the version is newer, then
checks its SHA-256 before using it.

Usage:
  python3 build.py --version 1.0.3 [--cache DIR] [--out dist]
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA = 1

# A hostname: labels of letters, digits, hyphens and underscores, at least two
# labels, a top-level label that isn't all digits.
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
HOSTNAME = re.compile(rf"^(?:{LABEL}\.)+(?!\d+$){LABEL}$")
NOT_DOMAINS = {"localhost", "localhost.localdomain", "local", "broadcasthost",
               "ip6-localhost", "ip6-loopback", "0.0.0.0"}


def clean(name):
    name = name.strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    if name in NOT_DOMAINS or len(name) > 253 or not HOSTNAME.match(name):
        return None
    return name


def parse(text, fmt):
    """Returns the domains in a list of the given format."""
    found = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        if fmt == "hosts":
            # "0.0.0.0 example.com" or "127.0.0.1 example.com # comment"
            parts = line.split("#", 1)[0].split()
            if len(parts) < 2 or parts[0] not in ("0.0.0.0", "127.0.0.1", "::", "::1"):
                continue
            candidates = parts[1:]
        elif fmt == "domains":
            candidates = [line.split("#", 1)[0].strip()]
        elif fmt == "adblock":
            # Only plain "||example.com^" rules; anything with options,
            # paths or wildcards isn't a whole domain.
            match = re.fullmatch(r"\|\|([a-z0-9._-]+)\^", line, re.IGNORECASE)
            if not match:
                continue
            candidates = [match.group(1)]
        else:
            raise ValueError(f"unknown format {fmt}")
        for candidate in candidates:
            name = clean(candidate)
            if name:
                found.add(name)
    return found


def fetch(source, cache_dir):
    if cache_dir:
        path = os.path.join(cache_dir, source["id"] + ".txt")
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as handle:
                return handle.read()
    request = urllib.request.Request(source["url"], headers={"User-Agent": "safenet-blocklist-build"})
    with urllib.request.urlopen(request, timeout=60) as response:
        text = response.read().decode("utf-8", errors="replace")
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
        with open(os.path.join(cache_dir, source["id"] + ".txt"), "w", encoding="utf-8") as handle:
            handle.write(text)
    return text


def read_own(path):
    with open(os.path.join(HERE, path), encoding="utf-8") as handle:
        return parse(handle.read(), "domains")


def covered(name, names):
    """Whether name or one of its parent domains is in names."""
    parts = name.split(".")
    return any(".".join(parts[i:]) in names for i in range(len(parts) - 1))


def has_parent(name, names):
    parts = name.split(".")
    return any(".".join(parts[i:]) in names for i in range(1, len(parts) - 1))


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True, help="the release version, like 1.0.3")
    parser.add_argument("--cache", help="keep downloaded sources here and reuse them")
    parser.add_argument("--out", default=os.path.join(HERE, "dist"))
    args = parser.parse_args()
    args.version = args.version.lstrip("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        sys.exit(f"version must look like 1.0.3, not {args.version}")

    with open(os.path.join(HERE, "sources.json"), encoding="utf-8") as handle:
        config = json.load(handle)

    # Hosts files and plain domain lists name exact hosts, so only that name
    # is blocked. Adblock "||example.com^" rules, our own entries and every
    # source marked "wide" (the adult-content lists, whose sites put content
    # on many subdomains) cover the domain and its subdomains.
    exact, wide = set(), set()
    counts = []
    for source in config["sources"]:
        names = parse(fetch(source, args.cache), source["format"])
        # A source that suddenly shrinks is more likely broken than cleaned up.
        if len(names) < source.get("min_count", 1):
            sys.exit(f"{source['name']}: only {len(names)} domains, expected at least {source['min_count']}")
        counts.append((source, len(names)))
        if source.get("skip"):
            # Mainstream sites, CDNs and shared hosts an adult list names as a
            # whole. Only the domain and its www. name are dropped; subdomains
            # the source lists on their own stay.
            skip = read_own(source["skip"])
            names -= skip | {"www." + name for name in skip}
        wide_source = source["format"] == "adblock" or source.get("wide", False)
        (wide if wide_source else exact).update(names)
    own = read_own(config["own_block"])
    wide |= own
    allowed = read_own(config["own_allow"])

    # Allowed domains win, and an entry that a wider entry already covers
    # adds nothing.
    wide = {name for name in wide if not covered(name, allowed)}
    exact = {name for name in exact if not covered(name, allowed)}
    wide = {name for name in wide if not has_parent(name, wide)}
    exact = {name for name in exact if not covered(name, wide)}
    domains = sorted([name for name in exact] + ["*." + name for name in wide],
                     key=lambda entry: entry.lstrip("*."))
    allow = sorted("@@*." + name for name in allowed)

    os.makedirs(args.out, exist_ok=True)
    domains_path = os.path.join(args.out, "domains.txt")

    header = [
        "# SafeNet DNS block list",
        f"# Version: {args.version}",
        f"# Domains: {len(domains)}",
        "# Format: one entry per line. \"ads.example.com\" blocks that exact name;",
        "# \"*.example.com\" blocks example.com and every subdomain of it;",
        "# \"@@*.example.com\" means example.com and its subdomains are never blocked.",
        "#",
        "# Built from these sources, each used under its licence. Their copyright",
        "# and permission notices are in THIRD_PARTY_NOTICES.md and repeated here.",
        "#",
    ]
    for source, count in counts:
        header += [
            f"# - {source['name']}: {count} domains",
            f"#   {source['homepage']}",
            f"#   {source['license']}. {source['copyright']}",
        ]
    header += [
        f"# - SafeNet's own entries: {len(own)} domains",
        "#",
        "# The MIT licence notice, which applies to each MIT-licensed source above:",
        "#",
    ]
    with open(os.path.join(HERE, "LICENSE"), encoding="utf-8") as handle:
        mit = handle.read().split("\n", 3)[3].strip()  # the text after the copyright line
    header += ["# " + line if line else "#" for line in mit.splitlines()]
    header.append("")

    with open(domains_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(header))
        handle.write("# Never blocked:\n")
        handle.write("\n".join(allow))
        handle.write("\n# Blocked:\n")
        handle.write("\n".join(domains))
        handle.write("\n")

    manifest = {
        "schema": SCHEMA,
        "version": args.version,
        "generated": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "list": {
            "name": "domains.txt",
            "blocked": len(domains),
            "allowed": len(allow),
            "size": os.path.getsize(domains_path),
            "sha256": sha256(domains_path),
        },
    }
    with open(os.path.join(args.out, "version.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")

    for source, count in counts:
        print(f"{source['name']}: {count}")
    print(f"Own entries: {len(own)}, allowed: {len(allow)}")
    print(f"Version {args.version}: {len(domains)} domains in {domains_path}")


if __name__ == "__main__":
    main()
