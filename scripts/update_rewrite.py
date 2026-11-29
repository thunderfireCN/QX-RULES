#!/usr/bin/env python3
"""Build the pruned QX rewrite snippet for Lyn's apps.

Sources (fetched fresh on every run):
  - fmz200/wool_scripts QuantumultX/rewrite/rewrite.snippet (main)
  - Repcz/Tool QuantumultX/Rewrite/Kelee/*.snippet (complementary only)

Rules of this build (first principles, most refined set):
  - Keep ONLY rewrite rules (lines containing " url ") for Lyn's apps
    plus the generic ad-SDK sections. Nothing else.
  - DROP all filter rules (host-suffix/host-keyword/host/ip-cidr/
    user-agent lines). The user said the filter lists are finished and
    must not be touched; this file carries rewrite rules only.
  - DROP sections for apps he does not use.
  - DROP bank / brokerage apps entirely (光大银行, 招商银行):
    the user forbids MITM on banks and brokerages, and these rewrite
    rules only work over MITM'd HTTPS, so the rules go with them.
  - DROP YouTube / Spotify: they stay as separate QX rewrite entries
    (ZenmoFeiShi Youtube.snippet, Reukix/ukix Spotify.sgmodule).
  - MITM: the fmz200 source carries ONE consolidated
    "hostname = ..." line at its very end (line 7520) listing every
    host its rules need; the per-section "# hostname" lines are only
    comments. This build does the same for the kept sections only:
    it collects the hostnames from the kept sections' comments,
    dedupes them, and appends one "hostname = ..." line at the end
    (banks/brokerages excluded, since their sections are dropped).
  - Repcz/Kelee rules are added ONLY where they target an endpoint the
    fmz200 rules for the same app do not cover; same-endpoint rules
    are skipped to avoid two scripts fighting over one response.
  - Skipped on purpose: Block_HTTPDNS (targets apps he does not use;
    the rest of it is filter lines), Remove_ads_by_keli (heavy overlap
    with fmz200, personal filter, mostly apps he does not use),
    WexinMiniPrograms (139 lines, cannot verify which mini-programs
    he uses).

Output: rewrite.snippet in the repo root, same plain format as the
fmz200 source (header comments + "# > Section" + "# hostname" comments
+ rewrite rules), so QX treats it exactly like the original.
Idempotent: re-running with unchanged upstreams reports "unchanged"
and does not rewrite the file (the UPDATED line is ignored in the
comparison).
"""

import re
import sys
import urllib.request
from datetime import datetime, timezone

FMZ_URL = (
    "https://raw.githubusercontent.com/fmz200/wool_scripts/"
    "main/QuantumultX/rewrite/rewrite.snippet"
)
KELEE_BASE = (
    "https://raw.githubusercontent.com/Repcz/Tool/X/"
    "QuantumultX/Rewrite/Kelee/"
)

# fmz200 sections to keep: his apps + generic ad-SDK sections.
# (美团 / 云闪付 / Twitter / 广告联盟 / Waps have no rewrite rules at all,
#  so they contribute nothing to a rewrite-only file.)
# Banks / brokerages are EXCLUDED on purpose: no MITM on them.
KEEP_SECTIONS = [
    "12306", "淘宝", "京东", "拼多多", "闲鱼", "大众点评", "豆瓣",
    "高德地图", "彩云天气", "航旅纵横", "携程", "华住会", "酷安",
    "钉钉", "阿里云盘", "中国联通",
    "威锋", "TruthSocial",
    "腾讯广告", "快手联盟,优量汇,穿山甲「广告联盟」",
]

# Kelee files to merge. mode:
#   "all"     -> include every rewrite rule in the file
#   "exclude" -> include all except rules containing any of the substrings
#   "only"    -> include only rules containing any of the substrings
# The substrings are the known duplicates of fmz200 rules for the same app.
KELEE = [
    # Amap: fmz200 has no rule for the aocs ad-config endpoint; the
    # splash rule is covered by fmz200's broader /ws/valueadded/ reject.
    ("Amap_remove_ads.snippet", "高德地图（Repcz 补充）",
     "exclude", ["splash_screen"]),
    # PinDuoDuo: splash endpoint is identical to fmz200's rule.
    ("PinDuoDuo_remove_ads.snippet", "拼多多（Repcz 补充）",
     "exclude", ["cappuccino/splash"]),
    # Taobao: only the two endpoints fmz200 does not cover
    # (Fliggy splash, heic splash image).
    ("Taobao_remove_ads.snippet", "淘宝（Repcz 补充）",
     "only", ["fliggy", "heic"]),
    # JD: the script rule targets the same functionIds as fmz200's
    # script rule; the reject-dict / jsonjq rules are complementary.
    ("JD_remove_ads.snippet", "京东（Repcz 补充）",
     "exclude", ["script-response-body"]),
    # CoolApk: jsonjq rules target the same endpoints as fmz200's
    # scripts; only the hot-search reject is new.
    ("CoolApk_remove_ads.snippet", "酷安（Repcz 补充）",
     "only", ["hotSearch"]),
    # Umetrip: response-header script, fmz200 only has response-body.
    ("Umetrip_remove_ads.snippet", "航旅纵横（Repcz 补充）",
     "all", []),
    # 12306: jsonjq rules hit the same getAdList endpoint as fmz200's
    # script; only the request-header rule is new.
    ("12306_remove_ads.snippet", "12306（Repcz 补充）",
     "exclude", ["jsonjq-response-body"]),
    # BlockAdvertisers: Pinduoduo DSP url-reject rules (the ip-cidr
    # line is a filter rule and is dropped by the parser).
    ("BlockAdvertisers.snippet", "广告平台（Repcz 补充）",
     "all", []),
    # WeChat official-account articles: fmz200 has no such rules.
    ("Weixin_Official_Accounts_remove_ads.snippet",
     "微信公众号（Repcz 补充）", "all", []),
]

OUT_PATH = "rewrite.snippet"


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "QX-RULES/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        if r.status != 200:
            raise RuntimeError(f"{url} -> HTTP {r.status}")
        return r.read().decode("utf-8", errors="replace")


def is_rewrite_rule(line):
    return " url " in line


def parse_fmz(text):
    """Return {section: (hostname_comment, [rewrite rules])}."""
    sections = {}
    cur = None
    host = ""
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("# > "):
            cur = s[4:].strip()
            host = ""
            sections.setdefault(cur, {"hostname": "", "rules": []})
            continue
        if cur is None:
            continue
        if s.startswith("# hostname"):
            host = s
            sections[cur]["hostname"] = host
            continue
        if not s or s.startswith("#"):
            continue
        if is_rewrite_rule(s):
            sections[cur]["rules"].append(s)
        # filter lines are dropped on purpose (rewrite-only file)
    return sections


def parse_kelee(text):
    """Return (hostname line, [rewrite rules]) from a Kelee snippet."""
    host = ""
    rules = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("hostname"):
            host = "# " + s
            continue
        if not s or s.startswith("#"):
            continue
        if is_rewrite_rule(s):
            rules.append(s)
        # filter lines (ip-cidr / user-agent) are dropped on purpose
    return host, rules


def hosts_from_comment(comment):
    """Split a '# hostname = a, b, ...' comment into a list of hosts."""
    if not comment:
        return []
    text = comment.split("=", 1)[1] if "=" in comment else ""
    return [h.strip() for h in text.split(",") if h.strip()]


def main():
    fmz = parse_fmz(fetch(FMZ_URL))

    out = []
    out.append("#!name=去广告重写（精简版）")
    out.append("#!desc=只保留在用 App + 通用规则的重写规则；"
               "源自 fmz200/wool_scripts 与 Repcz/Tool（Kelee），每日自动同步")
    out.append("#!author=thunderfireCN/QX-RULES")
    out.append("# REPO: https://github.com/thunderfireCN/QX-RULES")
    out.append("# SOURCES:")
    out.append("#   fmz200/wool_scripts "
               "QuantumultX/rewrite/rewrite.snippet")
    out.append("#   Repcz/Tool QuantumultX/Rewrite/Kelee/*.snippet")
    out.append("# RULES: 只留重写规则（... url ...），分流规则不在此文件；"
               "YouTube / Spotify 不在此文件（QX 里单独引用）")
    out.append("# UPDATED: " +
               datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    out.append("")

    total = 0
    kept_sections = []
    mitm_hosts = []
    seen_hosts = set()

    def add_hosts(comment):
        for h in hosts_from_comment(comment):
            if h not in seen_hosts:
                seen_hosts.add(h)
                mitm_hosts.append(h)

    for sec in KEEP_SECTIONS:
        entry = fmz.get(sec)
        if not entry or not entry["rules"]:
            continue
        kept_sections.append(sec)
        add_hosts(entry["hostname"])
        out.append(f"# > {sec}")
        if entry["hostname"]:
            out.append(entry["hostname"])
        out.extend(entry["rules"])
        out.append("")
        total += len(entry["rules"])

    for fname, label, mode, words in KELEE:
        host, rules = parse_kelee(fetch(KELEE_BASE + fname))
        if mode == "exclude":
            rules = [r for r in rules
                     if not any(w in r for w in words)]
        elif mode == "only":
            rules = [r for r in rules
                     if any(w in r for w in words)]
        if not rules:
            continue
        kept_sections.append(label)
        add_hosts(host)
        out.append(f"# > {label}")
        if host:
            out.append(host)
        out.extend(rules)
        out.append("")
        total += len(rules)

    # MITM, same as the fmz200 source: one consolidated hostname line
    # at the very end, listing every host the kept rules need.
    out.append("hostname = " + ", ".join(mitm_hosts))

    body = "\n".join(out)
    try:
        old = open(OUT_PATH, encoding="utf-8").read()
    except FileNotFoundError:
        old = None

    def strip_updated(text):
        return "\n".join(
            ln for ln in text.splitlines()
            if not ln.startswith("# UPDATED:"))

    if old is not None and strip_updated(old) == strip_updated(body):
        print(f"rewrite.snippet unchanged "
              f"({total} rewrite rules, {len(kept_sections)} sections, "
              f"{len(mitm_hosts)} MITM hosts)")
        return 0
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        f.write(body)
    print(f"rewrite.snippet written "
          f"({total} rewrite rules, {len(kept_sections)} sections, "
          f"{len(mitm_hosts)} MITM hosts)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
