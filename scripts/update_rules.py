#!/usr/bin/env python3
"""Build this repo's Quantumult X rule lists from upstream sources.

Outputs (repo root, QX .list format):
- Advertising.list        merged ad-blocking lists, tag Advertising
- Proxy.list              merged Repcz Proxy + ProxyMedia + ProxyGFW, tag Proxy
- ChinaMax_No_IPv6.list   merged ChinaDomain + ChinaIP + ChinaASN, no IPv6, tag ChinaMax

Usage: python3 scripts/update_rules.py   (run from the repo root)

- Fetches each upstream list (Repcz/Tool, branch X) via raw.githubusercontent.com.
- Merges with dedupe on (rule type, value); every line is retagged to the
  output tag, so QX shows a single tag per list.
- ChinaMax drops all IP6-CIDR lines (the file is No_IPv6 by name).
- Writes a file only when its content differs. Safe to re-run: no change,
  no rewrite. If any source of one output fails to fetch, that output is
  skipped (old file kept) and the others still build.
"""

import os
import urllib.request
from datetime import datetime, timezone

BASE = "https://raw.githubusercontent.com/Repcz/Tool/X/QuantumultX/Rules"

OUTPUTS = [
    {
        "file": "Advertising.list",
        "tag": "Advertising",
        "sources": [
            "Ads_EasyListChina",
            "Ads_EasyListPrivacy",
            "AdGuardChinese",
            "Ads_SukkaW",
            "Ads_limbopro",
        ],
        "drop_ipv6": False,
    },
    {
        "file": "Proxy.list",
        "tag": "Proxy",
        "sources": ["Proxy", "ProxyMedia", "ProxyGFW"],
        "drop_ipv6": False,
    },
    {
        "file": "ChinaMax_No_IPv6.list",
        "tag": "ChinaMax",
        "sources": ["ChinaDomain", "ChinaIP", "ChinaASN"],
        "drop_ipv6": True,
    },
]

TYPE_ORDER = [
    "HOST", "HOST-KEYWORD", "HOST-SUFFIX", "HOST-WILDCARD",
    "IP-ASN", "IP-CIDR", "IP6-CIDR", "USER-AGENT",
]


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "QX-RULES-sync/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "replace")


def parse_rules(text):
    """Yield (type, value) for each rule line; skip blanks and comments."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "," not in line:
            continue
        # Tag is the last comma-separated field; the value itself may
        # contain commas (e.g. USER-AGENT), so split from the right.
        key = line.rsplit(",", 1)[0]
        rtype, _, value = key.partition(",")
        if not rtype or not value:
            continue
        yield rtype.strip(), value.strip()


def build_output(spec, root):
    merged = {}
    dropped_ipv6 = 0
    for name in spec["sources"]:
        url = f"{BASE}/{name}.list"
        try:
            text = fetch(url)
        except Exception as e:
            print(f"[{spec['file']}] source {name} failed ({e}), output skipped")
            return None
        for rtype, value in parse_rules(text):
            if spec["drop_ipv6"] and rtype == "IP6-CIDR":
                dropped_ipv6 += 1
                continue
            merged[(rtype, value)] = True
    counts = {}
    for rtype, _ in merged:
        counts[rtype] = counts.get(rtype, 0) + 1
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    header = [
        f"# NAME: {spec['tag']}",
        "# AUTHOR: thunderfireCN (merged from Repcz/Tool)",
        "# REPO: https://github.com/thunderfireCN/QX-RULES",
        f"# UPDATED: {now} UTC",
        "# SOURCE: " + ", ".join(spec["sources"]) + " (Repcz/Tool)",
    ]
    for t in TYPE_ORDER:
        if t in counts:
            header.append(f"# {t}: {counts[t]}")
    header.append(f"# TOTAL: {len(merged)}")
    rule_lines = [f"{rtype},{value},{spec['tag']}" for (rtype, value) in merged]
    path = os.path.join(root, spec["file"])
    # Compare rule lines only: the header carries a fresh timestamp, so a
    # whole-file compare would rewrite (and re-commit) on every run.
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            existing_rules = [ln.strip() for ln in fh
                              if ln.strip() and not ln.strip().startswith("#")]
        if existing_rules == rule_lines:
            print(f"[{spec['file']}] unchanged ({len(merged)} rules)")
            return False
    body = "\n".join(header + [""] + rule_lines) + "\n"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    print(f"[{spec['file']}] wrote {len(merged)} rules"
          + (f" (dropped {dropped_ipv6} IPv6)" if dropped_ipv6 else ""))
    return True


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    changed = []
    failed = []
    for spec in OUTPUTS:
        result = build_output(spec, root)
        if result is None:
            failed.append(spec["file"])
        elif result:
            changed.append(spec["file"])
    print("changed:", changed if changed else "none")
    if failed:
        print("skipped (source fetch failed):", failed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
