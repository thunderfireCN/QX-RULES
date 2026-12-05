#!/usr/bin/env python3
"""Build the pruned QX rewrite snippets for Lyn's apps.

Upstreams are checked first (ETag / content hash, recorded in
upstream-state.json): an output whose sources and builder scripts are
all unchanged is skipped entirely; if any source changed, the output
is rebuilt from all of its sources through the normal pruning below.

Sources:
  - fmz200/wool_scripts QuantumultX/rewrite/rewrite.snippet (main)
  - Repcz/Tool QuantumultX/Rewrite/Kelee/*.snippet (complementary only)
  - Reukix/ukix Script/Spotify.sgmodule (Spotify section)
  - ConnersHua/RuleGo Surge/Module/Block/Advertising.sgmodule
    (selected related-app rules only, see CONNERSHUA_SELECT)
  (Instagram was REMOVED 2026-11-30: its MITM broke the app — see
  the note at the Instagram removal site below; do not re-add.)

Rules of this build (first principles, most refined set):
  - Keep ONLY rewrite rules (lines containing " url ") for Lyn's apps
    plus the generic ad-SDK sections. Nothing else.
  - DROP all filter rules (host-suffix/host-keyword/host/ip-cidr/
    user-agent lines). The user said the filter lists are finished and
    must not be touched; this file carries rewrite rules only.
  - DROP sections for apps he does not use.
  - DROP bank / brokerage apps from the MAIN file entirely
    (光大银行, 招商银行): the user forbids MITM on banks and
    brokerages, and these rewrite rules only work over MITM'd HTTPS.
    They go into a SEPARATE file (rewrite-banks.snippet) instead,
    which he adopts at his own discretion.
  - DROP YouTube: it stays as a separate QX rewrite entry
    (ZenmoFeiShi Youtube.snippet). Spotify used to be separate too
    (Reukix/ukix Spotify.sgmodule), but the user asked on 2026-11-29
    to merge it in: its [Rule] filter lines go to Advertising.list
    (see update_rules.py), its [URL Rewrite] / [Map Local] / [Script]
    rules go here, and its [Header Rewrite] rule is skipped (QX has
    no header-del rewrite directive; the proto script still works on
    every fresh config fetch).
  - Repcz/Kelee rules are added ONLY where they target an endpoint the
    fmz200 rules for the same app do not cover; same-endpoint rules
    are skipped to avoid two scripts fighting over one response.
  - Same-app rules live in ONE section, split inside it by author
    (fmz200 / Repcz / the actual script author where it differs).
  - Duplicate efficacy is removed (2026-12-05 audit): exact
    same-endpoint duplicates across authors, rules subsumed by a
    broader earlier rule, and the duplicated Umetrip JS (fmz200's
    script-response-body copy is byte-equivalent to Repcz's
    script-response-header one; the header phase is kept).
  - Same-pattern jsonjq rules are merged into one expression
    (delpaths lists are combined; other expressions are piped in
    order, except def-led expressions, which stay a second rule),
    and rules pointing at the same script are merged into one
    alternation pattern.
  - Skipped on purpose: Block_HTTPDNS (targets apps he does not use;
    the rest of it is filter lines), Remove_ads_by_keli (heavy overlap
    with fmz200, personal filter, mostly apps he does not use).
    WexinMiniPrograms WAS skipped for the same "cannot verify which
    mini-programs he uses" reason, but the user said on 2026-11-29
    14:43 "把微信小程序的加进去，指不定就用上了" — so it is now
    included in full (135 rules), EXCEPT its 2 bank rules
    （交通银行信用卡 creditcardapp.bankcomm.com, 招商银行
    mbmodule-openapi.paas.cmbchina.com): banks stay out of the main
    file, and the 招商银行 one already lives in rewrite-banks.snippet.
  - MITM: the fmz200 source carries ONE consolidated
    "hostname = ..." line at its very end (line 7520) listing every
    host its rules need; the per-section "# hostname" lines are only
    comments. This build does the same for the kept sections only:
    it collects the hostnames from the kept sections' comments AND
    from the rewrite rules themselves (the comments miss a few hosts,
    e.g. wmapi.meituan.com), dedupes them, and appends one
    "hostname = ..." line at the end. Bank hosts are filtered out of
    the main file's MITM line (BANK_HOST_MARKERS).

Outputs:
  - rewrite.snippet (main file, no banks/brokerages)
  - rewrite-banks.snippet (banks/brokerages only, opt-in)
Idempotent: re-running with unchanged upstreams reports "unchanged"
and does not rewrite the files (the UPDATED line is ignored in the
comparison).
"""

import fnmatch
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import upstream_state

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FMZ_URL = (
    "https://raw.githubusercontent.com/fmz200/wool_scripts/"
    "main/QuantumultX/rewrite/rewrite.snippet"
)
KELEE_BASE = (
    "https://raw.githubusercontent.com/Repcz/Tool/X/"
    "QuantumultX/Rewrite/Kelee/"
)
# Old, long-unupdated module, kept as a live upstream on purpose
# (2026-12-05 Lyn): hash check skips it while unchanged, and if
# it ever revives, the selected sections pick the changes up.
CONNERSHUA_URL = (
    "https://raw.githubusercontent.com/ConnersHua/RuleGo/master/"
    "Surge/Module/Block/Advertising.sgmodule"
)
SPOTIFY_URL = (
    "https://raw.githubusercontent.com/Reukix/ukix/main/"
    "Script/Spotify.sgmodule"
)

# fmz200 sections to keep in the MAIN file: his apps + generic ad-SDK
# sections. (美团 / 云闪付 / Twitter / 广告联盟 / Waps have no ACTIVE
# rewrite rules at all — 美团's rules live in "美团 & 美团外卖",
# 云闪付's two rules are commented out in the source — so they
# contribute nothing to a rewrite-only file.)
# Banks / brokerages are EXCLUDED here on purpose: no MITM on them.
KEEP_SECTIONS = [
    "12306", "淘宝", "京东", "拼多多", "闲鱼", "大众点评", "豆瓣",
    "高德地图", "彩云天气", "航旅纵横", "携程", "华住会", "酷安",
    "钉钉", "阿里云盘", "中国联通", "美团 & 美团外卖",
    "威锋", "TruthSocial",
    "腾讯广告", "快手联盟,优量汇,穿山甲「广告联盟」",
]

# Bank / brokerage sections: separate opt-in file, NOT in the main one.
# Label -> fmz200 section names. Covers every bank / brokerage /
# payment app in Lyn's full app screenshot (2026-11-29), including
# ones with no upstream rules yet （支付宝 / AlipayHK / IBKR /
# Reward+ / 云闪付 currently have none): if upstream later adds a
# section under any of these names, it is picked up automatically
# into rewrite-banks.snippet (Lyn 2026-12-05).
BANK_SECTIONS = {
    "光大银行": ["光大银行", "光大银行 阳光惠生活"],
    "招商银行": ["招商银行"],
    "汇丰银行": ["汇丰汇选", "汇丰银行", "汇丰香港", "HSBC"],
    "IBKR": ["IBKR", "盈透证券"],
    "支付宝": ["支付宝", "Alipay"],
    "AlipayHK": ["AlipayHK"],
    "云闪付": ["云闪付"],
    "Reward+": ["Reward+", "Reward"],
}

# Watchlist: Lyn's other apps from the same full screenshot that
# have no rewrite rules upstream yet. Exact section-name match
# only; if fmz200 later adds a section under one of these names
# with active rewrite rules, it joins the main file automatically
# (Lyn 2026-12-05). Instagram stays excluded (MITM cert pinning,
# 2026-11-30) and YouTube stays separate, so neither is watched.
WATCH_SECTIONS = [
    "AdGuard Pro", "AppHunt", "bilibili", "哔哩哔哩", "布丁扫描",
    "ChatGPT", "橙讯", "词光", "Claude", "CloudN", "D2R Mobile",
    "Fitdays", "GitHub", "Hoops", "iPadn", "Kindle", "LiveContainer",
    "LocalSend", "MOJi阅读", "Muse", "Noir", "Picsew", "Piiico",
    "QQ", "ReLoc", "Search It", "圣经", "SideStore", "Stone Grid",
    "Telegram", "Threads", "Twitter", "X", "Voice", "完美计算器",
    "微信", "我的南京", "有道翻译官", "友费控",
]

# Static LOCAL rules: Lyn's own [rewrite_local] entries that live in
# his QX config, merged here so they are managed in one place (he can
# delete them from the local config once they are in this file).
# Each entry is (section label, "# hostname = ..." comment, [rules]).
# The MITM hosts here are exactly the ones from his config — do not
# add more without asking (e.g. the Google rule below matches
# google.cn / www.google.cn / g.cn / www.g.cn, but his MITM only
# lists www.google.cn, and that is what he uses).
LOCAL_SECTIONS = [
    ("Google",
     "# hostname = www.google.cn",
     ["^https?:\\/\\/(www\\.)?(g|google)\\.cn url 302 "
      "https://www.google.com"]),
]

# ConnersHua Advertising.sgmodule is old and mostly covers apps Lyn
# does not use, plus generic /ad/ patterns that would need MITM on
# every host (rejected: privacy + false positives). Absorbed are
# only related apps that his installed apps / WeChat mini-programs
# occasionally pull in (Alibaba / Tencent ecosystems, travel,
# carrier, Baidu, Bilibili, social links) and the Umeng ad SDK.
# Already-covered sections (Taobao, AMap, JD, Pinduoduo, Douban,
# ChinaUnicom) and commented-out rules (Zhihu) are not absorbed;
# Xueqiu is finance-adjacent and stays out (no MITM on brokers).
# Maps module section -> (app label, MITM hosts or None for the
# header hosts, rule substrings to keep or None for all).
CONNERSHUA_SELECT = {
    "YOUKU": ("优酷", ["*.ott.cibntv.net"], None),
    "UC": ("UC浏览器", None, None),
    "eleme": ("饿了么", None, None),
    "Baidu NetDisk": ("百度网盘", None, None),
    "Baidu Map": ("百度地图", None, None),
    "bilibili": ("哔哩哔哩漫画", None, None),
    "ChinaMobile": ("中国移动",
                    ["clientaccess.10086.cn", "wap.js.10086.cn"], None),
    "Caocao": ("曹操出行", None, None),
    "SF Express": ("顺丰速运", ["shopic.sf-express.com"], None),
    "Shouqiyueche": ("首汽约车", None, None),
    "TuNiu": ("途牛", None, None),
    "QYER": ("穷游", ["open.qyer.com"], ["startpage"]),
    "Sina Weibo": ("微博",
                   ["weibointl.api.weibo.cn", "sdkapp.uve.weibo.com"],
                   None),
    "Xiaohongshu": ("小红书", None, None),
    "Tencent Game": ("腾讯广告", ["ssl.kohsocialapp.qq.com"], None),
    "Tencent Map": ("腾讯广告", ["4gimg.map.qq.com"], None),
    "Tencent Video": ("腾讯广告",
                      ["vv.video.qq.com", "vmind.qqvideo.tc.qq.com"],
                      None),
    "Tencent News": ("腾讯广告", ["r.inews.qq.com"], None),
    "Tencent Sports": ("腾讯广告", ["news.ssp.qq.com"], None),
    "Umeng": ("快手联盟,优量汇,穿山甲「广告联盟」",
              ["msg.umengcloud.com"], None),
}

# Kelee files to merge. mode:
#   "all"     -> include every rewrite rule in the file
#   "exclude" -> include all except rules containing any of the substrings
#   "only"    -> include only rules containing any of the substrings
# The substrings are the known duplicates of fmz200 rules for the same app.
KELEE = [
    # Amap: fmz200 has no rule for the aocs ad-config endpoint; the
    # splash rule is covered by fmz200's broader /ws/valueadded/ reject.
    ("Amap_remove_ads.snippet", "高德地图",
     "exclude", ["splash_screen"]),
    # PinDuoDuo: splash endpoint is identical to fmz200's rule.
    ("PinDuoDuo_remove_ads.snippet", "拼多多",
     "exclude", ["cappuccino/splash"]),
    # Taobao: only the two endpoints fmz200 does not cover
    # (Fliggy splash, heic splash image).
    ("Taobao_remove_ads.snippet", "淘宝",
     "only", ["fliggy", "heic"]),
    # JD: the script rule targets the same functionIds as fmz200's
    # script rule; the reject-dict / jsonjq rules are complementary.
    ("JD_remove_ads.snippet", "京东",
     "exclude", ["script-response-body"]),
    # CoolApk: jsonjq rules target the same endpoints as fmz200's
    # scripts; only the hot-search reject is new.
    ("CoolApk_remove_ads.snippet", "酷安",
     "only", ["hotSearch"]),
    # Umetrip: response-header script, fmz200 only has response-body.
    ("Umetrip_remove_ads.snippet", "航旅纵横",
     "all", []),
    # 12306: jsonjq rules hit the same getAdList endpoint as fmz200's
    # script; only the request-header rule is new.
    ("12306_remove_ads.snippet", "12306",
     "exclude", ["jsonjq-response-body"]),
    # BlockAdvertisers: Pinduoduo DSP url-reject rules (the ip-cidr
    # line is a filter rule and is dropped by the parser).
    ("BlockAdvertisers.snippet", "广告平台",
     "all", []),
    # WeChat official-account articles: fmz200 has no such rules.
    ("Weixin_Official_Accounts_remove_ads.snippet",
     "微信公众号", "all", []),
    # WeChat mini-programs: 135 rewrite rules for ~100 mini-program
    # hosts (Starbucks, McDonald's, 12306, 携程, 美团, 拼多多...).
    # The 2 bank rules are excluded (banks stay out of the main file;
    # the 招商银行 one already lives in rewrite-banks.snippet).
    ("WexinMiniPrograms_Remove_ads.snippet",
     "微信小程序", "exclude",
     # 注意：规则里的域名是正则转义过的（bankcomm\\.com），
     # 所以排除词只能用不含点的主体部分，不能写 bankcomm.com。
     ["bankcomm", "cmbchina"]),
]

# Bank host substrings: never in the MAIN file's MITM line.
BANK_HOST_MARKERS = (
    "bankcomm.com", "cmbchina.com", "cebbank.com", "hsbc",
    "alipay", "95516.com", "interactivebrokers", "ibkr",
)

OUT_PATH = os.path.join(ROOT, "rewrite.snippet")
BANKS_OUT_PATH = os.path.join(ROOT, "rewrite-banks.snippet")


def fetch(url, cached_texts=None):
    if cached_texts and url in cached_texts:
        return cached_texts[url]
    req = urllib.request.Request(url, headers={"User-Agent": "QX-RULES/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        if r.status != 200:
            raise RuntimeError(f"{url} -> HTTP {r.status}")
        return r.read().decode("utf-8", errors="replace")


def check_sources(output_file, sources, state):
    """Fingerprint one output's sources before building it.

    sources: list of (label, url).  Returns
    (tokens, fingerprint, changed_labels, cached_texts).
    """
    stored = (state.get("outputs", {}).get(output_file, {})
              .get("sources", {}))
    tokens = {}
    changed = []
    cached_texts = {}
    for label, url in sources:
        key = f"{label}|{url}"
        token, is_changed, cached = upstream_state.remote_token(
            url, stored.get(key))
        if is_changed:
            changed.append(label)
        if cached is not None:
            cached_texts[url] = cached
        tokens[key] = token
    for script in ("scripts/update_rewrite.py", "scripts/upstream_state.py"):
        key = f"builder|{script}"
        token = upstream_state.local_token(os.path.join(ROOT, script))
        if token != stored.get(key):
            changed.append(script)
        tokens[key] = token
    return tokens, upstream_state.fingerprint(tokens), changed, cached_texts


def is_rewrite_rule(line):
    return " url " in line


def parse_spotify(text):
    """Parse Reukix/ukix Spotify.sgmodule into QX rewrite rules.

    Returns (hostname_comment, [QX rewrite rules]).
    - [URL Rewrite] "^pattern - reject" -> "^pattern url reject"
    - [Map Local] "^pattern data-type=... status-code=200 ..."
      -> "^pattern url reject-200" (empty 200 body, same effect)
    - [Script] "name = type=http-response,pattern=...,script-path=..."
      -> "^pattern url script-response-body <url>"; the script URL is
      normalized (drop "refs/heads/" and the "?v=" cache-buster) so it
      always fetches the latest script from main. The module's
      {{{Lyrics}}}/{{{Translate}}}/{{{TargetLanguage}}} arguments are
      NOT carried over: the lyrics script defaults to Lyrics on,
      Translate on, TargetLanguage zh-CN when no argument is passed,
      which is exactly the module's own default.
    - [Header Rewrite] is SKIPPED on purpose: it deletes the
      if-none-match header so the config endpoints never answer 304,
      but QX rewrite has no header-del directive; the proto script
      still works on every fresh (non-304) config fetch.
    - [Rule] is NOT read here: those are filter rules and belong to
      Advertising.list (see update_rules.py).
    """
    section = None
    host = ""
    rules = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("["):
            section = s
            continue
        if not s or s.startswith("#") or section is None:
            continue
        if section == "[MITM]":
            if s.startswith("hostname"):
                hosts = s.split("=", 1)[1].replace("%APPEND%", "")
                hosts = [h.strip() for h in hosts.split(",") if h.strip()]
                host = "# hostname = " + ", ".join(hosts)
            continue
        if section == "[URL Rewrite]":
            if s.endswith(" - reject"):
                rules.append(s[:-len(" - reject")] + " url reject")
            continue
        if section == "[Map Local]":
            pat = s.split(" data-type=")[0]
            rules.append(pat + " url reject-200")
            continue
        if section == "[Script]":
            m = re.search(
                r"pattern=(.+?),(?:requires-body|binary-body-mode"
                r"|max-size|script-path|timeout|argument)=", s)
            u = re.search(r"script-path=(https?://[^\s,]+)", s)
            if not m or not u:
                continue
            url = u.group(1)
            url = url.replace("/refs/heads/", "/").split("?")[0]
            rules.append(
                m.group(1) + " url script-response-body " + url)
            continue
        # [Rule] and [Header Rewrite] are deliberately ignored here.
    return host, rules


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


def parse_connershua(text):
    """Return [(label, hostname_comment, [QX rules])] for the
    selected related-app sections of ConnersHua's Surge module.
    Surge "- reject" becomes QX "url reject"."""
    out = []
    cur = None
    in_rewrite = False
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("["):
            in_rewrite = s == "[URL Rewrite]"
            cur = None
            continue
        if not in_rewrite:
            continue
        if s.startswith("# > "):
            header = s[4:].strip()
            name, _, hosts = header.partition(" - ")
            cur = None
            if name.strip() in CONNERSHUA_SELECT:
                label, host_override, keep = CONNERSHUA_SELECT[
                    name.strip()]
                host_list = host_override or [
                    h.strip() for h in hosts.split(",") if h.strip()]
                cur = {"label": label, "hosts": host_list,
                       "keep": keep, "rules": []}
                out.append(cur)
            continue
        if cur is None or not s or s.startswith("#"):
            continue
        if not s.endswith(" - reject"):
            continue
        rule = s[:-len(" - reject")] + " url reject"
        if cur["keep"] and not any(k in rule for k in cur["keep"]):
            continue
        cur["rules"].append(rule)
    return [(c["label"],
             "# hostname = " + ", ".join(c["hosts"]) if c["hosts"]
             else "",
             c["rules"]) for c in out if c["rules"]]


SCRIPT_AUTHORS = [
    ("raw.githubusercontent.com/kokoryh/", "kokoryh"),
    ("raw.githubusercontent.com/ishowshu/", "ishowshu"),
    ("raw.githubusercontent.com/zirawell/", "zirawell"),
    ("raw.githubusercontent.com/app2smile/", "app2smile"),
    ("raw.githubusercontent.com/Reukix/", "Reukix"),
]


def rule_author(rule, default):
    for marker, author in SCRIPT_AUTHORS:
        if marker in rule:
            return author
    return default


def split_author_groups(rules, default_author):
    """Group rules by author, first-appearance order."""
    groups = []
    by_author = {}
    for rule in rules:
        author = rule_author(rule, default_author)
        if author not in by_author:
            by_author[author] = []
            groups.append((author, by_author[author]))
        by_author[author].append(rule)
    return groups


def normalize_pattern(pattern):
    return (pattern.replace("(?i)", "")
            .replace("https?:\\/\\/", "https://")
            .replace("https?://", "https://")
            .replace("\\/", "/"))


# Rules whose efficacy is already fully covered by another kept rule
# (2026-12-05 audit). Matched as substrings of the rule line.
DUPLICATE_DROPS = [
    # Subset of the earlier \w+\.beacon\.qq\.com reject.
    "mtteve",
    # Subset of the Dianping blk_conf reject (prefix match).
    "blk_conf_73",
    # The app2smile adsense script handles 优量汇 with a no-fill
    # response; the plain reject would pre-empt it.
    "mi\\.gdt\\.qq\\.com\\/gdt_mview\\.fcg url reject",
    # Byte-equivalent duplicate of Repcz's Umetrip header script.
    "umetrip/umetrip_ads.js",
]


# Mini-program rules for a brand that also has an app section move
# into that app's section (same app, one section); mini-only brands
# stay in the 微信小程序 section. Maps rule-host substring -> app
# label. Hosts move with their rules.
MINI_TO_APP = [
    ("mobile\\.12306\\.cn", "12306"),
    ("api\\.pinduoduo\\.com", "拼多多"),
    ("huazhu\\.com", "华住会"),
    ("homeinns\\.com", "华住会"),
    ("bestwehotel\\.com", "华住会"),
    ("bthhotels\\.com", "华住会"),
    ("m\\.ctrip\\.com", "携程"),
    ("rms\\.meituan\\.com", "美团 & 美团外卖"),
    ("minicap\\.caocaokeji\\.cn", "曹操出行"),
    ("gw-passenger-wap\\.01zhuanche\\.com", "首汽约车"),
    ("ucmp\\.sf-express\\.com", "顺丰速运"),
    ("wx\\.10086\\.cn", "中国移动"),
    ("wx\\.online-cmcc\\.cn", "中国移动"),
]


def _hosts_of(section):
    hosts = []
    for comment in section["hosts"]:
        if comment.startswith("# hostname = "):
            hosts.extend(h.strip() for h in
                         comment[len("# hostname = "):].split(",")
                         if h.strip())
    return hosts


def _set_hosts(section, hosts):
    section["hosts"] = (["# hostname = " + ", ".join(hosts)]
                        if hosts else [])


def redistribute_mini(sections):
    by_label = {s["label"]: s for s in sections}
    mini = by_label.get("微信小程序")
    if mini is None:
        return sections
    mini_hosts = _hosts_of(mini)
    moved_hosts = set()
    for author, rules in mini["groups"]:
        kept = []
        for rule in rules:
            target = None
            for needle, label in MINI_TO_APP:
                if needle in rule and label in by_label:
                    target = by_label[label]
                    break
            if target is None:
                kept.append(rule)
                continue
            for g_author, g_rules in target["groups"]:
                if g_author == author:
                    g_rules.append(rule)
                    break
            else:
                target["groups"].append((author, [rule]))
            host = needle.replace("\\.", ".")
            if host in mini_hosts:
                moved_hosts.add(host)
                t_hosts = _hosts_of(target)
                if host not in t_hosts:
                    t_hosts.append(host)
                    _set_hosts(target, t_hosts)
        rules[:] = kept
    _set_hosts(mini, [h for h in mini_hosts if h not in moved_hosts])
    return sections


def dedupe_sections(sections):
    """Drop duplicate-efficacy rules across all sections, in order.

    sections: list of dicts with "groups": [(author, [rules])].
    Keeps the first occurrence of each normalized pattern+action.
    """
    seen = set()
    for section in sections:
        new_groups = []
        for author, rules in section["groups"]:
            kept = []
            for rule in rules:
                if any(d in rule for d in DUPLICATE_DROPS):
                    continue
                pattern, _, action = rule.partition(" url ")
                # Reject-family actions on the same endpoint are
                # the same efficacy; keep the first author's.
                key_action = ("reject" if action.startswith("reject")
                              else action)
                key = (normalize_pattern(pattern), key_action)
                if key in seen:
                    continue
                seen.add(key)
                # The adsense script must also cover query-less
                # 优量汇 requests now that the plain reject is gone.
                rule = rule.replace("gdt_mview\\.fcg\\?",
                                    "gdt_mview\\.fcg")
                # Correct the Umetrip pattern's alternation scope:
                # both hosts, same gateway path.
                if "Umetrip_remove_ads.js" in rule:
                    rule = ("^https?://(114\\.115\\.217\\.129|"
                            "home\\.umetrip\\.com)"
                            "/gateway/api/umetrip/native$ url "
                            + action)
                kept.append(rule)
            if kept:
                new_groups.append((author, kept))
        section["groups"] = new_groups
    return [s for s in sections if s["groups"]]


def merge_jsonjq(rules):
    """Merge same-pattern jsonjq-response-body rules into one."""
    out = []
    by_pattern = {}
    for rule in rules:
        pattern, _, action = rule.partition(" url ")
        if action.startswith("jsonjq-response-body '"):
            by_pattern.setdefault(pattern, []).append(rule)
        else:
            by_pattern.setdefault(None, []).append(rule)
    emitted = set()
    for rule in rules:
        pattern, _, action = rule.partition(" url ")
        if not action.startswith("jsonjq-response-body '"):
            out.append(rule)
            continue
        if pattern in emitted:
            continue
        emitted.add(pattern)
        group = by_pattern[pattern]
        if len(group) == 1:
            out.append(rule)
            continue
        exprs = [r.partition(" url jsonjq-response-body '")[2][:-1]
                 for r in group]
        del_paths = []
        others = []
        for expr in exprs:
            m = re.fullmatch(r"delpaths\((\[.*\])\)", expr)
            if m:
                del_paths.extend(json.loads(m.group(1)))
            else:
                others.append(expr)
        parts = []
        if del_paths:
            parts.append("delpaths("
                         + json.dumps(del_paths, ensure_ascii=False)
                         + ")")
        def_led = [e for e in others if e.startswith("def ")]
        piped = parts + [e for e in others
                         if not e.startswith("def ")]
        if piped:
            out.append(pattern + " url jsonjq-response-body '"
                       + " | ".join(piped) + "'")
        for expr in def_led:
            out.append(pattern + " url jsonjq-response-body '"
                       + expr + "'")
    return out


def merge_same_script(rules):
    """Merge rules pointing at the same script into one pattern."""
    out = []
    by_action = {}
    for rule in rules:
        _pattern, _, action = rule.partition(" url ")
        if "script-" in action and ".js" in action:
            by_action.setdefault(action, []).append(rule)
    emitted = set()
    for rule in rules:
        pattern, _, action = rule.partition(" url ")
        group = by_action.get(action, [])
        if len(group) <= 1:
            out.append(rule)
            continue
        if action in emitted:
            continue
        emitted.add(action)
        alts = []
        for r in group:
            p = r.partition(" url ")[0]
            alts.append(p[1:] if p.startswith("^") else p)
        out.append("^(?:" + "|".join(alts) + ") url " + action)
    return out


def merge_reject_alternation(rules):
    """Merge plain-reject rules into one alternation pattern."""
    rejects = [r for r in rules if r.endswith(" url reject")]
    if len(rejects) <= 1:
        return rules
    alts = []
    for r in rejects:
        pat = r[:-len(" url reject")]
        alts.append(pat[1:] if pat.startswith("^") else pat)
    merged = "^(?:" + "|".join(alts) + ") url reject"
    out = []
    emitted = False
    for r in rules:
        if r.endswith(" url reject"):
            if not emitted:
                out.append(merged)
                emitted = True
        else:
            out.append(r)
    return out


def merge_groups(sections):
    for section in sections:
        groups = []
        for author, rules in section["groups"]:
            rules = merge_same_script(merge_jsonjq(rules))
            if author == "ConnersHua":
                rules = merge_reject_alternation(rules)
            groups.append((author, rules))
        section["groups"] = groups
    return sections


def prune_hosts(hosts):
    """Drop hosts already covered by a label-wise wildcard host."""
    def covered(host):
        labels = host.split(".")
        for pattern in hosts:
            if pattern == host or "*" not in pattern:
                continue
            plabels = pattern.split(".")
            if len(plabels) != len(labels):
                continue
            if all(fnmatch.fnmatchcase(label, plabel)
                   for label, plabel in zip(labels, plabels)):
                return True
        return False
    return [h for h in hosts if not covered(h)]


def hosts_from_comment(comment):
    """Split a '# hostname = a, b, ...' comment into a list of hosts."""
    if not comment:
        return []
    text = comment.split("=", 1)[1] if "=" in comment else ""
    return [h.strip() for h in text.split(",") if h.strip()]


def hosts_from_rules(rules):
    """Extract MITM hostnames from rewrite-rule URL regexes.

    Rules look like: ^https?:\\/\\/wmapi\\.meituan\\.com\\/api\\/... url ...
    Unescape \\/ -> / and \\. -> ., then take the host after :// up
    to the next /, expanding (a|b) alternations. Only hosts made of
    [A-Za-z0-9.*-] are kept (wildcards allowed). The per-section
    '# hostname' comments miss a few hosts (e.g. wmapi.meituan.com),
    so the rules themselves are the second source of truth.
    """
    out = set()
    for r in rules:
        t = r.replace("\\/", "/")
        # host 在 :// 之后（规则写的是 https?://，? 是正则量词不是字面字符）
        m = re.search(r"://([^/]+)", t)
        if not m:
            continue
        h = m.group(1).replace("\\.", ".")
        mm = re.match(r"^(.*)\(([^)]+)\)(.*)$", h)
        if mm:
            for alt in mm.group(2).split("|"):
                cand = mm.group(1) + alt + mm.group(3)
                if re.fullmatch(r"[A-Za-z0-9.*-]+", cand):
                    out.add(cand)
            continue
        if re.fullmatch(r"[A-Za-z0-9.*-]+", h):
            out.add(h)
    return sorted(out)


class HostCollector:
    """Collect MITM hosts (ordered, deduped) from comments and rules."""

    def __init__(self, exclude=()):
        self.hosts = []
        self.seen = set()
        self.exclude = exclude

    def add_comment(self, comment):
        for h in hosts_from_comment(comment):
            self._add(h)

    def add_rules(self, rules):
        for h in hosts_from_rules(rules):
            self._add(h)

    def _add(self, h):
        if any(m in h for m in self.exclude):
            return
        if h not in self.seen:
            self.seen.add(h)
            self.hosts.append(h)


def filter_comment(comment, exclude):
    """Remove hosts containing any excluded substring from a
    '# hostname = a, b, ...' comment (so the comment does not list
    hosts that are not actually in the MITM line)."""
    if not comment or not exclude:
        return comment
    hosts = [h for h in hosts_from_comment(comment)
             if not any(m in h for m in exclude)]
    if not hosts:
        return ""
    return "# hostname = " + ", ".join(hosts)


def build_file(header_lines, sections, collector, exclude=()):
    """sections: list of {"label", "hosts": [comments],
    "groups": [(author, [rules])]}. One section per app; inside it,
    rules are split by author with a "# 作者：X" remark."""
    out = list(header_lines)
    total = 0
    for section in sections:
        groups = [(a, r) for a, r in section["groups"] if r]
        if not groups:
            continue
        hosts = []
        for comment in section["hosts"]:
            collector.add_comment(comment)
            for h in hosts_from_comment(comment):
                if h not in hosts:
                    hosts.append(h)
        for _author, rules in groups:
            collector.add_rules(rules)
        out.append(f"# > {section['label']}")
        host_comment = filter_comment(
            "# hostname = " + ", ".join(hosts) if hosts else "",
            exclude)
        if host_comment:
            out.append(host_comment)
        for author, rules in groups:
            out.append(f"# 作者：{author}")
            out.extend(rules)
            total += len(rules)
        out.append("")
    collector.hosts = prune_hosts(collector.hosts)
    out.append("hostname = " + ", ".join(collector.hosts))
    return "\n".join(out), total


def write_if_changed(path, body):
    def strip_updated(text):
        return "\n".join(
            ln for ln in text.splitlines()
            if not ln.startswith("# UPDATED:"))

    try:
        old = open(path, encoding="utf-8").read()
    except FileNotFoundError:
        old = None
    if old is not None and strip_updated(old) == strip_updated(body):
        return False
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)
    return True


def main():
    state = upstream_state.load_state(ROOT)
    main_sources = [("fmz200", FMZ_URL)]
    main_sources += [(f"Kelee-{fname}", KELEE_BASE + fname)
                     for fname, _label, _mode, _words in KELEE]
    main_sources.append(("Spotify", SPOTIFY_URL))
    main_sources.append(("ConnersHua", CONNERSHUA_URL))
    banks_sources = [("fmz200", FMZ_URL)]
    main_check = check_sources("rewrite.snippet", main_sources, state)
    banks_check = check_sources(
        "rewrite-banks.snippet", banks_sources, state)
    rebuild_main = not upstream_state.output_is_current(
        ROOT, state, "rewrite.snippet", main_check[1])
    rebuild_banks = not upstream_state.output_is_current(
        ROOT, state, "rewrite-banks.snippet", banks_check[1])
    if not rebuild_main:
        print("rewrite.snippet: upstream unchanged, skipped")
    else:
        print(f"rewrite.snippet: upstream changed: "
              f"{main_check[2] or 'output/state mismatch'}, rebuilding")
    if not rebuild_banks:
        print("rewrite-banks.snippet: upstream unchanged, skipped")
    else:
        print(f"rewrite-banks.snippet: upstream changed: "
              f"{banks_check[2] or 'output/state mismatch'}, rebuilding")
    if not rebuild_main and not rebuild_banks:
        return 0

    cached_texts = {}
    cached_texts.update(main_check[3])
    cached_texts.update(banks_check[3])
    fmz = parse_fmz(fetch(FMZ_URL, cached_texts))
    updated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if rebuild_main:
        # ---- main file ----
        main_header = [
            "#!name=去广告重写（精简版）",
            "#!desc=只保留在用 App + 通用规则的重写规则；"
            "源自 fmz200/wool_scripts 与 Repcz/Tool（Kelee），每 48 小时自动同步",
            "#!author=thunderfireCN/QX-RULES",
            "# REPO: https://github.com/thunderfireCN/QX-RULES",
            "# SOURCES:",
            "#   fmz200/wool_scripts "
            "QuantumultX/rewrite/rewrite.snippet",
            "#   Repcz/Tool QuantumultX/Rewrite/Kelee/*.snippet",
            "#   Reukix/ukix Script/Spotify.sgmodule",
            "#   ConnersHua/RuleGo Surge/Module/Block/"
            "Advertising.sgmodule（连带 App 精选）",
            "# RULES: 只留重写规则（... url ...），分流规则不在此文件；"
            "YouTube 不在此文件（QX 里单独引用）；"
            "银行、券商类 App 不在此文件（见 rewrite-banks.snippet）",
            "# UPDATED: " + updated,
            "",
        ]
        # One section per app; author groups inside it. Kelee
        # supplements join their app's existing section.
        main_sections = []
        by_label = {}

        def add_section(label, host, rules, default_author):
            if not rules:
                return
            section = by_label.get(label)
            if section is None:
                section = {"label": label, "hosts": [], "groups": []}
                by_label[label] = section
                main_sections.append(section)
            if host:
                section["hosts"].append(host)
            for author, group_rules in split_author_groups(
                    rules, default_author):
                for existing_author, existing_rules in section["groups"]:
                    if existing_author == author:
                        existing_rules.extend(group_rules)
                        break
                else:
                    section["groups"].append((author, group_rules))

        for sec in KEEP_SECTIONS:
            entry = fmz.get(sec)
            if entry:
                add_section(sec, entry["hostname"], entry["rules"],
                            "fmz200")

        # Watchlist apps: included automatically once upstream
        # gives them active rewrite rules.
        for sec in WATCH_SECTIONS:
            entry = fmz.get(sec)
            if entry and entry["rules"]:
                add_section(sec, entry["hostname"], entry["rules"],
                            "fmz200")

        for fname, label, mode, words in KELEE:
            host, rules = parse_kelee(
                fetch(KELEE_BASE + fname, cached_texts))
            if mode == "exclude":
                rules = [r for r in rules
                         if not any(w in r for w in words)]
            elif mode == "only":
                rules = [r for r in rules
                         if any(w in r for w in words)]
            add_section(label, host, rules, "Repcz")

        # ConnersHua related-app rules (selected sections only).
        for label, host, rules in parse_connershua(
                fetch(CONNERSHUA_URL, cached_texts)):
            add_section(label, host, rules, "ConnersHua")

        # Spotify (Reukix/ukix): URL rewrites + Map Local + scripts.
        spot_host, spot_rules = parse_spotify(
            fetch(SPOTIFY_URL, cached_texts))
        add_section("Spotify", spot_host, spot_rules, "Reukix")

        # Instagram REMOVED 2026-11-30: carlleilzj/Meta_AdBlock_QX
        # broke the Instagram app through MITM cert pinning; do not
        # re-add it.

        # Lyn's own local rules (from his QX [rewrite_local]).
        for label, host, rules in LOCAL_SECTIONS:
            add_section(label, host, rules, "Lyn（本地）")

        main_sections = merge_groups(
            dedupe_sections(redistribute_mini(main_sections)))
        collector = HostCollector(exclude=BANK_HOST_MARKERS)
        main_body, main_total = build_file(
            main_header, main_sections, collector,
            exclude=BANK_HOST_MARKERS)
        main_changed = write_if_changed(OUT_PATH, main_body)
        print(f"rewrite.snippet: "
              f"{'written' if main_changed else 'unchanged'} "
              f"({main_total} rewrite rules, "
              f"{len(main_sections)} sections, "
              f"{len(collector.hosts)} MITM hosts)")
        upstream_state.record_output(
            ROOT, state, "rewrite.snippet", main_check[1], main_check[0])

    if rebuild_banks:
        # ---- banks / brokerages file (opt-in, separate) ----
        banks_header = [
            "#!name=去广告重写（银行/券商·单独）",
            "#!desc=银行、券商类 App 的重写规则，单独成文件，自行酌情采用；"
            "启用它意味着对下列银行域名做 MITM",
            "#!author=thunderfireCN/QX-RULES",
            "# REPO: https://github.com/thunderfireCN/QX-RULES",
            "# SOURCES:",
            "#   fmz200/wool_scripts "
            "QuantumultX/rewrite/rewrite.snippet",
            "# RULES: 只留重写规则（... url ...）；银行、券商类 App 不进主文件，"
            "只在这里；用不用由你定",
            "# UPDATED: " + updated,
            "",
        ]
        banks_sections = []
        for label, sec_names in BANK_SECTIONS.items():
            hosts = []
            rules = []
            for sec in sec_names:
                entry = fmz.get(sec)
                if not entry or not entry["rules"]:
                    continue
                if entry["hostname"]:
                    hosts.append(entry["hostname"])
                rules.extend(entry["rules"])
            if not rules:
                continue
            banks_sections.append({
                "label": label,
                "hosts": hosts,
                "groups": split_author_groups(rules, "fmz200"),
            })
        banks_sections = merge_groups(dedupe_sections(banks_sections))

        banks_collector = HostCollector()
        banks_body, banks_total = build_file(
            banks_header, banks_sections, banks_collector)
        banks_changed = write_if_changed(BANKS_OUT_PATH, banks_body)
        print(f"rewrite-banks.snippet: "
              f"{'written' if banks_changed else 'unchanged'} "
              f"({banks_total} rewrite rules, "
              f"{len(banks_sections)} sections, "
              f"{len(banks_collector.hosts)} MITM hosts)")
        upstream_state.record_output(
            ROOT, state, "rewrite-banks.snippet",
            banks_check[1], banks_check[0])

    upstream_state.save_state(ROOT, state)
    return 0

if __name__ == "__main__":
    sys.exit(main())
