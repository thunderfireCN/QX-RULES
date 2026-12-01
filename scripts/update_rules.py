#!/usr/bin/env python3
"""Build this repo's Quantumult X rule lists from upstream sources.

Outputs (repo root, QX .list format):
- Advertising.list        merged ad-blocking lists, tag Advertising
  (Repcz 5 lists + ConnersHua Tracking + ConnersHua Advertising
  + TG-Twilight AWAvenue)
- Proxy.list              merged Repcz Proxy + ProxyMedia + ProxyGFW
  + ConnersHua AI.list, tag Proxy
- China.list              blackmatrix7 ChinaMax_No_IPv6.list 为底子
  (118,802 条), 再并入 Repcz ChinaDomain + ChinaIP + ChinaASN
  (21,801 条) 去重精简, tag Direct. Lyn 2026-11-30 亲定: China 表
  不怕多、就怕不够多, 覆盖优先于精简; 新出现、漏网的域名以后走
  FINAL 日志慢慢补. 仍不含 IPv6.
- Apple.list              ALL Apple-Inc rules extracted from the three
  lists above (local apple-*.list + upstream true-Apple domains),
  mixed tags Reject/Outer/Direct, in that order. QX entry for this
  file must NOT set force-policy: the file already carries its own
  policy per rule, and force-policy would override all of them to
  one policy. Place it FIRST in QX filter_remote, above the three.
  Apple rules are removed from the three lists, no duplicates.
  Extraction predicate is_apple_rule() below: Apple-owned domains
  only (apple.com / icloud.com / mzstatic.com / aaplimg.com /
  cdn-apple.com / apple-dns.net / apple-mapkit.com / ...). Lookalikes
  stay where they are: hicloud (Huawei), micloud (Xiaomi),
  appleapp.* (third-party resellers), pineapple/smooth words, etc.
  are NOT Apple-Inc and are NOT moved.

Usage: python3 scripts/update_rules.py   (run from the repo root)

- Fetches each upstream list via raw.githubusercontent.com and merges it.
- Repcz sources live under BASE; extra_sources carry their own full URL.
- Surge-style rule types (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
  DOMAIN-WILDCARD, IP-CIDR6) are mapped to the QX equivalents (HOST,
  HOST-SUFFIX, HOST-KEYWORD, HOST-WILDCARD, IP6-CIDR). Two-field lines
  (type,value, no tag) are accepted as well as three-field QX lines.
- Merges with dedupe on (rule type, value); every line is retagged to the
  output tag, so QX shows a single tag per list.
- Then minimizes the merged set: any rule fully covered by another rule
  in the same set is dropped (a HOST/HOST-SUFFIX covered by a broader
  HOST-SUFFIX or by a HOST-KEYWORD substring, a keyword covered by a
  shorter keyword, an IP-CIDR covered by a broader CIDR with the same
  flags). Coverage is transitive, so what the list blocks does not
  change — the set just gets smaller. Smallest set that still blocks
  exactly the same hosts.
- The header names every upstream and, for extra sources, marks how many
  of its rules are in the merged file (the "# FROM ..." line).
- China.list drops all IP6-CIDR lines (still no IPv6, despite the
  shorter name).
- Verifies each built list before writing it (see verify_output /
  verify_apple_list): rule types all known, total in a sane range,
  every upstream actually contributed, no Apple rule leaked into the
  three lists, China.list has no IPv6 and ends with GEOIP,CN, local
  rules and Apple canaries still effective. If any check fails the
  file is NOT written (old file kept) and the script exits 1, so the
  GitHub Actions run fails instead of pushing a bad list. These
  checks are mechanical only — they cannot judge whether a new
  upstream domain belongs in Direct or Proxy; that part still needs
  a human (Muse) to review from time to time, and the fixed canary
  lists must be updated when Lyn changes one of those rules.
- Writes a file only when its content differs apart from the UPDATED
  timestamp. Safe to re-run: no change, no rewrite. If any source of one
  output fails to fetch, that output is skipped (old file kept) and the
  others still build.
"""

import ipaddress
import os
import urllib.request
from datetime import datetime, timezone

BASE = "https://raw.githubusercontent.com/Repcz/Tool/X/QuantumultX/Rules"

OUTPUTS = [
    {
        "file": "Advertising.list",
        "tag": "Reject",
        "sources": [
            "Ads_EasyListChina",
            "Ads_EasyListPrivacy",
            "AdGuardChinese",
            "Ads_SukkaW",
            "Ads_limbopro",
        ],
        "extra_sources": [
            {
                "name": "Tracking",
                "url": "https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/Reject/Tracking.list",
                "repo": "ConnersHua/RuleGo",
                "file": "Tracking.list",
            },
            {
                "name": "Advertising",
                "url": "https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/Reject/Advertising.list",
                "repo": "ConnersHua/RuleGo",
                "file": "Advertising.list",
            },
            {
                "name": "AWAvenue",
                "url": "https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/AWAvenue-Ads-Rule-QuantumultX.list",
                "repo": "TG-Twilight/AWAvenue-Ads-Rule",
                "file": "AWAvenue-Ads-Rule-QuantumultX.list",
            },
            # Spotify (Reukix/ukix) 已于 2026-11-30 移除: 它的 [Rule] 只
            # 有两条, 一条 AND 规则 (禁 spotify.com 的 QUIC) QX 原生
            # 不支持、解析器也是直接丢弃, 另一条 aet.spotify.com 早被
            # 现有 HOST-SUFFIX 覆盖、去重后等于零. 况且 QUIC 已由 QX
            # 的 udp_drop_list 全局拦掉, 这条 AND 本来就没起作用.
            # Spotify 的重写规则不受影响, 仍在 rewrite.snippet 里.
            {
                # fmz200 Twitter.snippet: only its 6 host-suffix reject
                # lines (Twitter ad/tracking domains). The file's one
                # " url " line is a dummy placeholder (no comma, skipped
                # by parse_rules) and the "hostname = ..." line is not
                # a rule either. ads-twitter.com was already in the list;
                # the other 5 are new.
                "name": "Twitter",
                "url": "https://raw.githubusercontent.com/fmz200/wool_scripts/main/QuantumultX/rewrite/split/partT/Twitter.snippet",
                "repo": "fmz200/wool_scripts",
                "file": "Twitter.snippet",
            },
            # Apple 规则不再并入这里: 2026-11-30 起全部提到 Apple.list
            # (本地 apple-reject.list + 上游真 Apple 域名, 见 is_apple_rule),
            # 本表只留非 Apple 规则, 不重复.
        ],
        "drop_ipv6": False,
        # 自检 (verify_output): 条数区间 + 每家上游实际并进来的下限,
        # 2026-11-30 实测在库量的一半左右取整, 留足波动余量.
        "verify": {
            "total_range": (100000, 250000),
            "no_apple": True,
            "from_min": {
                "Ads_EasyListChina": 2500, "Ads_EasyListPrivacy": 15000,
                "AdGuardChinese": 2500, "Ads_SukkaW": 70000,
                "Ads_limbopro": 200, "Tracking": 30, "Advertising": 300,
                "AWAvenue": 100, "Twitter": 5,
            },
        },
    },
    {
        "file": "Proxy.list",
        "tag": "Proxy",
        "sources": ["Proxy", "ProxyMedia", "ProxyGFW"],
        "extra_sources": [
            {
                "name": "AI",
                "url": "https://raw.githubusercontent.com/ConnersHua/RuleGo/refs/heads/master/Surge/Ruleset/Extra/AI.list",
                "repo": "ConnersHua/RuleGo",
                "file": "AI.list",
            },
            # Apple 规则不再并入这里: 2026-11-30 起全部提到 Apple.list.
            {
                # Lyn 的本地 IBKR 规则 (filter_local # IBKR -> Outer):
                # 3 条关键词盖住 interactivebrokers.com / ibkr.com /
                # ibllc.com 及地区站, 另补 clientam.com / portfolioanalyst.com.
                "name": "IBKR-local",
                "url": "local:ibkr-proxy.list",
                "repo": "thunderfireCN/QX-RULES",
                "file": "ibkr-proxy.list",
                "parser": "local",
            },
            {
                # Lyn 的自定义补充规则 (QX 日志里走 FINAL 的非 Apple 域名,
                # 搞不清默认走代理): rumble.cloud / truthsocial.tv.
                "name": "Custom-local",
                "url": "local:custom-proxy.list",
                "repo": "thunderfireCN/QX-RULES",
                "file": "custom-proxy.list",
                "parser": "local",
            },
        ],
        "drop_ipv6": False,
        # 自检: 条数区间 + 上游下限 + 本地补充规则 (IBKR / 自定义) 必须还在.
        "verify": {
            "total_range": (10000, 30000),
            "no_apple": True,
            "local_files": ["ibkr-proxy.list", "custom-proxy.list"],
            "from_min": {
                "Proxy": 6000, "ProxyMedia": 100, "ProxyGFW": 3000,
                "AI": 10,
            },
        },
    },
    {
        "file": "China.list",
        "tag": "Direct",
        # 2026-11-30 Lyn 亲定改造: 以 blackmatrix7 ChinaMax_No_IPv6.list
        # 为底子 (118,802 条), 再把原来 Repcz 的三张表并进来去重精简.
        # China 表不怕多、就怕不够多: 覆盖优先于精简, IP-CIDR 也全留
        # (GEOIP,CN 仍在末尾兜底). 新出现、漏网的域名以后走 FINAL
        # 日志慢慢补. 仍不含 IPv6.
        "note": "Base: blackmatrix7 ChinaMax_No_IPv6.list (118,802 rules, "
                "frozen since 2026-10-28) + Repcz ChinaDomain + ChinaIP + "
                "ChinaASN merged in, deduped + minimized. Coverage first: "
                "the China list is kept big on purpose (Lyn 2026-11-30).",
        "sources": ["ChinaDomain", "ChinaIP", "ChinaASN"],
        "extra_sources": [
            {
                # 底子: blackmatrix7 的 ChinaMax (No_IPv6 版). 2026-10-28
                # 后没再更新, 是死的, 但 11 万条 HOST-SUFFIX 是目前
                # 最全的中国域名集合; Repcz 的 21,801 条并进来补新域名.
                "name": "ChinaMax-base",
                "url": "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/refs/heads/master/rule/QuantumultX/ChinaMax/ChinaMax_No_IPv6.list",
                "repo": "blackmatrix7/ios_rule_script",
                "file": "ChinaMax_No_IPv6.list",
            },
            # Apple 规则不再并入这里: 2026-11-30 起全部提到 Apple.list.
            {
                # GEOIP,CN 兜底: 原在 Lyn filter_local 第 82 行, 2026-11-29
                # 搬进 ChinaMax 末尾. filter_local 先于远程匹配, 放本地
                # 会把大陆 IP 的苹果流量先截去直连, Proxy 抢不到;
                # 放这里则 Proxy 域名规则先命中, 只有前面都没命中的
                # 大陆 IP 才走这条直连.
                "name": "GEOIP-CN",
                "url": "local:geoip-cn.list",
                "repo": "thunderfireCN/QX-RULES",
                "file": "geoip-cn.list",
                "parser": "local",
            },
            {
                # Lyn 的自定义补充规则 (视频 CDN, 走代理 403 / 卡顿,
                # 关 QX 直连就流畅): 韩小圈 cdn.yzzy31-play.com
                # (2026-11-30). 同 iDuanJu/红果, 视频 CDN 走直连.
                "name": "Custom-local",
                "url": "local:custom-direct.list",
                "repo": "thunderfireCN/QX-RULES",
                "file": "custom-direct.list",
                "parser": "local",
            },
        ],
        "drop_ipv6": True,
        # 自检: 条数区间 + 底子必须在 + 不含 IPv6 + GEOIP 在最后.
        "verify": {
            "total_range": (100000, 200000),
            "no_apple": True,
            "no_ipv6": True,
            "geoip_last": True,
            "local_files": ["custom-direct.list"],
            "from_min": {
                "ChinaMax-base": 100000, "ChinaDomain": 5000,
                "ChinaIP": 700, "ChinaASN": 2500,
            },
        },
    },
]

TYPE_ORDER = [
    "HOST", "HOST-KEYWORD", "HOST-SUFFIX", "HOST-WILDCARD",
    "IP-ASN", "IP-CIDR", "IP6-CIDR", "USER-AGENT",
    "GEOIP",
    "AND", "OR",
]

# Surge rule types mapped to the QX equivalents. Repcz lists already use
# the QX names, so the map is a no-op for them.
TYPE_MAP = {
    "DOMAIN": "HOST",
    "DOMAIN-SUFFIX": "HOST-SUFFIX",
    "DOMAIN-KEYWORD": "HOST-KEYWORD",
    "DOMAIN-WILDCARD": "HOST-WILDCARD",
    "IP-CIDR6": "IP6-CIDR",
}

# --- Apple.list 提取口径 (2026-11-30, Lyn 亲定: 单独一条分流, 方便抓包排查) ---
# 只认 Apple 公司自己的域名. 子串匹配会误伤 (hicloud 华为 / micloud
# 小米 / appleapp.* 第三方经销商 / pineapple / smooth 等词都含 apple
# 或 cloud, 全都不是 Apple), 所以用后缀白名单, 不用 "apple" in value.
APPLE_SUFFIXES = [
    ".apple.com", ".apple.com.cn", ".apple.cn",
    ".icloud.com", ".icloud-content.com", ".apple-cloudkit.com",
    ".mzstatic.com", ".aaplimg.com", ".cdn-apple.com",
    ".apple-dns.net", ".apple-mapkit.com", ".applemusic.com",
    ".securemetrics-apple.com", ".ls-apple.com", ".origin-apple.com",
    ".apple",  # token.safebrowsing.apple
]
APPLE_EXACT = {
    "apple.com", "apple.cn", "apple.com.cn", "icloud.com",
    "icloud-content.com", "apple-cloudkit.com", "mzstatic.com",
    "aaplimg.com", "cdn-apple.com", "apple-dns.net", "apple-mapkit.com",
    "applemusic.com", "ls-apple.com", "origin-apple.com",
    "apple.comscoreresearch.com",
}
# 本地 Apple 文件里的规则全部进 Apple.list (含 HOST-KEYWORD amp-api,
# 它不在上面的后缀口径里, 但那是 Lyn 的本地 Apple 规则).
APPLE_LOCAL_FILES = {"apple-reject.list", "apple-proxy.list",
                     "apple-direct.list"}
# apps.mzstatic.com: Repcz 上游的 Proxy 规则, 早年已定删掉 (它会盖住
# mzstatic.com 直连, App Store 下载走不了直连). 提取时也不进 Apple.list.
APPLE_EXCLUDE = {("HOST-SUFFIX", "apps.mzstatic.com")}
# 本地直连优先: apple-direct.list 里点名要直连的 host, 上游的 Proxy
# 拷贝不再进 Apple.list 的池子 (否则池子里同时有 Outer 和 Direct
# 两份, QX 先命中 Outer 那节, 直连那份永远是死规则). 只管上游拷贝,
# 本地文件照常读 (build_apple_list 不在这里拦).
# 2026-11-30: App Store 刷新接口 (amp-api / client-api / lookup /
# uts / hls / bag) 从代理挪到直连, 改善下拉刷新卡顿.
APPLE_DIRECT_OVERRIDE = {
    ("HOST", "client-api.itunes.apple.com"),
    ("HOST", "lookup-api.apple.com"),
    ("HOST", "uts-api.itunes.apple.com"),
    ("HOST", "hls.itunes.apple.com"),
    ("HOST", "hls-amt.itunes.apple.com"),
    # 2026-12-01 从代理移到直连 (Lyn 亲定): 拦住上游的 Proxy 拷贝, 本地直连为准.
    ("HOST", "experiments.apple.com"),
    ("HOST", "apple-relay.apple.com"),
    ("HOST", "ocvideo.apple.com"),
    ("HOST", "linear.tv.apple.com"),
    ("HOST", "cds.apple.com"),
    ("HOST", "cdsassets.apple.com"),
    ("HOST", "ipcdn.apple.com"),
}
# 策略优先级 (沿用原来三张表的 QX 顺序 Advertising > Proxy > ChinaMax):
# Reject 最高, Proxy 其次, Direct 最低. Apple.list 里同理.
APPLE_TAG_ORDER = ["Reject", "Proxy", "Direct"]
# 写进 Apple.list 时的实际策略名: QX 里没有 force-policy 兜底, 文件里写
# 什么策略就走什么. Lyn 的代理策略组叫 Outer (Proxy.list 靠
# force-policy=Outer 才走到 Outer, 文件里写的 Proxy 只是个摆设); 所以
# Apple.list 里代理那组必须写 Outer, 写 Proxy 会走到 QX 内置的 PROXY,
# 不是他的 Outer. Reject / Direct 是 QX 内置策略, 和原来两张表的
# force-policy 一致, 不用改.
APPLE_OUTPUT_TAG = {"Reject": "Reject", "Proxy": "Outer", "Direct": "Direct"}


def is_apple_rule(rtype, value):
    """True if this is an Apple-Inc domain rule (HOST / HOST-SUFFIX)."""
    if rtype not in ("HOST", "HOST-SUFFIX"):
        return False
    v = value.lower()
    return v in APPLE_EXACT or any(v.endswith(s) for s in APPLE_SUFFIXES)


def _covered_by(rtype, value, suffixes, keywords):
    """Return the covering suffix/keyword if value is covered, else None.

    A HOST is covered by a suffix with the SAME value too
    (HOST-SUFFIX,news-events.apple.com covers HOST,news-events.apple.com);
    a HOST-SUFFIX is only covered by a strictly broader parent suffix,
    or by the same suffix in a higher tag (duplicate, drop the lower).
    """
    if any(k in value for k in keywords):
        return True
    if value in suffixes:
        return value
    parts = value.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in suffixes:
            return ".".join(parts[i:])
    return None


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "QX-RULES-sync/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "replace")


def parse_sgmodule_rules(text):
    """Yield (type, value) from the [Rule] section of a Surge module.

    Only the [Rule] section is read; the module's [Script], [URL
    Rewrite], [Map Local], [Header Rewrite] and [MITM] sections belong
    to the rewrite file, not to a filter list. AND/OR composite rules
    keep their structure (inner Surge types are mapped to QX types);
    the trailing policy is dropped — the output tag is applied later.
    """
    in_rule = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_rule = (line == "[Rule]")
            continue
        if not in_rule or not line or line.startswith("#"):
            continue
        if line.startswith("AND,") or line.startswith("OR,"):
            # QX 原生不支持 AND/OR/NOT 复合规则 (resource-parser
            # 也是直接丢弃这行, 见其 "逻辑组合规则无法直接转换"); 留
            # 在表里 QX 更新时就报 "Invalid Line" (2026-11-30 Spotify
            # 那条: 解析器开着能更新就是因为它把这行丢了, 不是因为
            # 空格——空格的说法是错的). 直接跳过, 不输出.
            continue
            if rtype and value:
                yield rtype.strip(), value.strip()
            continue
        fields = line.split(",")
        if len(fields) < 2:
            continue
        rtype = TYPE_MAP.get(fields[0].strip(), fields[0].strip())
        yield rtype, fields[1].strip()


def parse_rules(text):
    """Yield (type, value) for each rule line; skip blanks and comments."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Upstream authors sometimes annotate a rule with an inline
        # "// ..." comment (e.g. ConnersHua Tracking.list). Strip it, but
        # leave USER-AGENT values alone: they may legitimately contain //.
        if " //" in line:
            head = line.split(",", 1)[0].strip()
            if head != "USER-AGENT":
                line = line.split(" //", 1)[0].rstrip()
        if "," not in line:
            continue
        # QX lines end with a tag (type,value,tag); Surge lists have only
        # (type,value). The value itself may contain commas (e.g.
        # USER-AGENT), so strip the tag from the right when the line has
        # more than two fields.
        fields = line.split(",")
        if len(fields) > 2:
            key = line.rsplit(",", 1)[0]
            rtype, _, value = key.partition(",")
        else:
            rtype, _, value = line.partition(",")
        if not rtype or not value:
            continue
        rtype = rtype.strip().upper()
        # 类型名大小写不敏感: 上游有用小写的 (fmz200 Twitter.snippet
        # 写的是 host-suffix), 统一转大写再查 TYPE_MAP; 值不转
        # (域名本身按原样, 常规是小写).
        rtype = TYPE_MAP.get(rtype, rtype)
        value = value.strip()
        # Canonicalize IP networks: upstream lists sometimes write a
        # non-normalized form (e.g. 174.37.243.0/16, which is really
        # 174.37.0.0/16). Without this, two spellings of the same network
        # survive dedupe and make the output order-dependent.
        if rtype in ("IP-CIDR", "IP6-CIDR"):
            net, _, flags = value.partition(",")
            try:
                value = str(ipaddress.ip_network(net, strict=False))
                if flags:
                    value = value + "," + flags
            except ValueError:
                pass
        yield rtype, value


def minimize_rules(merged):
    """Drop rules fully covered by another rule in the same set.
    QX matching semantics used here:
    - HOST-SUFFIX,d matches d itself and every *.d
    - HOST-KEYWORD,k matches every host containing k
    - IP-CIDR covers its subnet (same flags only)
    Coverage is transitive, so a rule removed for being covered by X is
    still covered by whatever covers X, down to a rule that is kept.
    Returns (kept_set, removed_by_reason dict).
    """
    removed = {}
    suffixes = {v for (t, v) in merged if t == "HOST-SUFFIX"}
    keywords = {v for (t, v) in merged if t == "HOST-KEYWORD"}
    kw_sorted = sorted(keywords, key=len)
    redundant_kw = set()
    for i, k in enumerate(kw_sorted):
        for shorter in kw_sorted[:i]:
            if shorter in k:
                redundant_kw.add(k)
                break
    kept = set()
    for (t, v) in merged:
        if t == "HOST-KEYWORD" and v in redundant_kw:
            removed["keyword-covered-by-shorter-keyword"] = \
                removed.get("keyword-covered-by-shorter-keyword", 0) + 1
            continue
        if t in ("HOST", "HOST-SUFFIX") and any(k in v for k in keywords):
            removed["covered-by-keyword"] = \
                removed.get("covered-by-keyword", 0) + 1
            continue
        if t == "HOST":
            if v in suffixes:
                removed["host-covered-by-suffix"] = \
                    removed.get("host-covered-by-suffix", 0) + 1
                continue
            parts = v.split(".")
            if any(".".join(parts[i:]) in suffixes
                   for i in range(1, len(parts))):
                removed["host-covered-by-parent-suffix"] = \
                    removed.get("host-covered-by-parent-suffix", 0) + 1
                continue
        if t == "HOST-SUFFIX":
            parts = v.split(".")
            if any(".".join(parts[i:]) in suffixes
                   for i in range(1, len(parts))):
                removed["suffix-covered-by-parent-suffix"] = \
                    removed.get("suffix-covered-by-parent-suffix", 0) + 1
                continue
        kept.add((t, v))
    # IP subsumption (same flags only)
    nets = {}
    for rule in list(kept):
        t, v = rule
        if t in ("IP-CIDR", "IP6-CIDR"):
            net, _, flags = v.partition(",")
            try:
                nets.setdefault((t, flags), []).append(
                    (ipaddress.ip_network(net, strict=False), rule))
            except ValueError:
                pass
    for (t, flags), lst in nets.items():
        lst.sort(key=lambda x: x[0].prefixlen)
        for i, (net, rule) in enumerate(lst):
            for broader, _ in lst[:i]:
                if net.subnet_of(broader):
                    kept.discard(rule)
                    removed["ip-covered-by-broader-cidr"] = \
                        removed.get("ip-covered-by-broader-cidr", 0) + 1
                    break
    return kept, removed


# --- 自检 (2026-11-30, Lyn 亲定: 核对写进脚本, 省 token) ---
# 只能是机械检查: 类型名都认识、条数在合理区间、每家上游实际并进来
# 了、Apple 没漏、China 不含 IPv6 且 GEOIP 在最后、本地规则和哨兵还
# 在. 它判断不了"这条新域名该走直连还是代理"这种需要人判断的事,
# 也看不出上游某条规则本身对不对; 那部分仍靠 Muse 定期复核.
# 哨兵 (APPLE_CANARIES) 是 Lyn 亲手定的关键规则, 他以后改了其中
# 一条, 这里也要跟着改, 否则会误报、卡住同步. 校验失败时不写文件、
# 旧表留着, 脚本退出码 1, Actions 那步失败、不提交不推送.
class VerifyError(Exception):
    pass


KNOWN_TYPES = {
    "HOST", "HOST-KEYWORD", "HOST-SUFFIX", "HOST-WILDCARD",
    "IP-ASN", "IP-CIDR", "IP6-CIDR", "USER-AGENT", "GEOIP",
}


def rule_effective(rtype, value, rules):
    """True if this rule's effect survives in `rules`: present, or
    covered by a broader rule in the same set (same semantics as
    minimize_rules — coverage is transitive)."""
    if (rtype, value) in rules:
        return True
    if rtype == "HOST-KEYWORD":
        return any(k in value for (t, k) in rules
                   if t == "HOST-KEYWORD")
    if rtype in ("HOST", "HOST-SUFFIX"):
        suffixes = {v for (t, v) in rules if t == "HOST-SUFFIX"}
        keywords = {v for (t, v) in rules if t == "HOST-KEYWORD"}
        return bool(_covered_by(rtype, value, suffixes, keywords))
    return False


def verify_output(spec, merged, per_source, root):
    """Mechanical self-checks on a built list, before it is written.
    Raises VerifyError on the first failure."""
    fname = spec["file"]
    v = spec.get("verify", {})
    # 1. 类型名都认识 (上游返回错误页/垃圾时会冒出怪类型).
    bad = sorted({t for (t, _) in merged if t not in KNOWN_TYPES})
    if bad:
        raise VerifyError(f"{fname}: unknown rule types {bad}")
    # 2. 条数在合理区间 (底子没拉到 / 合并失控都会露馅).
    total = len(merged)
    lo, hi = v.get("total_range", (1, 10 ** 9))
    if not (lo <= total <= hi):
        raise VerifyError(f"{fname}: TOTAL {total} outside [{lo}, {hi}]")
    # 3. Apple 规则没漏进来.
    if v.get("no_apple"):
        leaks = [r for r in merged if is_apple_rule(*r)]
        if leaks:
            raise VerifyError(f"{fname}: {len(leaks)} Apple rules leaked, "
                              f"e.g. {sorted(leaks)[:3]}")
    # 4. China.list: 不含 IPv6, GEOIP 在最后.
    if v.get("no_ipv6"):
        bad6 = [r for r in merged if r[0] == "IP6-CIDR"]
        if bad6:
            raise VerifyError(f"{fname}: {len(bad6)} IP6-CIDR lines survived")
    if v.get("geoip_last"):
        lines = sorted(merged, key=lambda rv: (TYPE_ORDER.index(rv[0]),
                                                rv[1]))
        if not lines or lines[-1] != ("GEOIP", "CN"):
            raise VerifyError(f"{fname}: last rule is not GEOIP,CN "
                              f"(got {lines[-1] if lines else None})")
    # 5. 每家上游实际并进来了 (拉到空文件/截断会露馅).
    for label, minimum in v.get("from_min", {}).items():
        n = len(set(merged) & per_source.get(label, set()))
        if n < minimum:
            raise VerifyError(f"{fname}: FROM {label} only {n} rules "
                              f"(< {minimum})")
    # 6. 本地补充规则还在 (被精简掉也算在, 只要效果还在).
    for lfile in v.get("local_files", []):
        with open(os.path.join(root, lfile), encoding="utf-8") as fh:
            for rtype, value in parse_rules(fh.read()):
                if not rule_effective(rtype, value, merged):
                    raise VerifyError(f"{fname}: local rule {rtype},{value} "
                                      f"from {lfile} lost")


# Apple.list 哨兵: Lyn 亲手定的关键规则, 丢了任何一条都说明构建出问题.
# (内部 tag 名: Proxy 在文件里写成 Outer, 见 APPLE_OUTPUT_TAG.)
APPLE_CANARIES = [
    ("Reject", "HOST", "mesu.apple.com"),        # 防更新
    ("Proxy", "HOST", "ppq.apple.com"),          # 侧载证书验证
    ("Proxy", "HOST-SUFFIX", "push.apple.com"),  # APNs 推送
    ("Proxy", "HOST", "appleid.apple.com"),      # Apple ID
    ("Direct", "HOST", "amp-api.apps.apple.com"),  # App Store 刷新
    ("Direct", "HOST-SUFFIX", "mzstatic.com"),   # App Store 下载
    ("Direct", "HOST-SUFFIX", "aaplimg.com"),    # App Store 下载
]


def verify_apple_list(kept, root):
    """Self-checks on the built Apple.list, before it is written."""
    total = sum(len(v) for v in kept.values())
    if not (100 <= total <= 300):
        raise VerifyError(f"Apple.list: TOTAL {total} outside [100, 300]")
    for tag in APPLE_TAG_ORDER:
        if not kept.get(tag):
            raise VerifyError(f"Apple.list: {tag} section is empty")
    # 本地 Apple 文件的规则全都在 (本节被更高策略盖住也算在).
    tag_of_file = {"apple-reject.list": "Reject",
                   "apple-proxy.list": "Proxy",
                   "apple-direct.list": "Direct"}
    for fname, tag in tag_of_file.items():
        with open(os.path.join(root, fname), encoding="utf-8") as fh:
            for rtype, value in parse_rules(fh.read()):
                if (rtype, value) in APPLE_EXCLUDE:
                    continue
                if rule_effective(rtype, value, kept[tag]):
                    continue
                higher = APPLE_TAG_ORDER[:APPLE_TAG_ORDER.index(tag)]
                hsuffix = {v for ht in higher for (t, v) in kept[ht]
                           if t == "HOST-SUFFIX"}
                hkey = {v for ht in higher for (t, v) in kept[ht]
                        if t == "HOST-KEYWORD"}
                if _covered_by(rtype, value, hsuffix, hkey):
                    continue
                raise VerifyError(f"Apple.list: local rule {rtype},{value} "
                                  f"from {fname} lost")
    for tag, rtype, value in APPLE_CANARIES:
        if not rule_effective(rtype, value, kept[tag]):
            raise VerifyError(f"Apple.list: canary {rtype},{value} "
                              f"({tag}) missing")


def build_output(spec, root, apple_pool=None):
    merged = {}
    dropped_ipv6 = 0
    per_source = {}
    # (label, url, repo, parser) for every upstream of this output.
    # Plain names are Repcz lists under BASE; extra_sources carry their
    # own URL; parser "sgmodule" reads only a module's [Rule] section.
    upstreams = [(n, f"{BASE}/{n}.list", "Repcz/Tool", None)
                 for n in spec["sources"]]
    for extra in spec.get("extra_sources", []):
        upstreams.append((extra["name"], extra["url"], extra["repo"],
                          extra.get("parser")))
    for label, url, repo, parser in upstreams:
        try:
            if parser == "local":
                # 本地文件, 在仓库根目录读, 不走网络.
                with open(os.path.join(root, url.split(":", 1)[1]),
                          encoding="utf-8") as fh:
                    text = fh.read()
            else:
                text = fetch(url)
        except Exception as e:
            print(f"[{spec['file']}] source {label} failed ({e}), output skipped")
            return None
        seen = set()
        rules = (parse_sgmodule_rules(text) if parser == "sgmodule"
                 else parse_rules(text))
        for rtype, value in rules:
            if spec["drop_ipv6"] and rtype == "IP6-CIDR":
                dropped_ipv6 += 1
                continue
            merged[(rtype, value)] = True
            seen.add((rtype, value))
        per_source[label] = seen
    # --- Apple 提取: 上游里真 Apple 公司的规则提到 Apple.list, 不留在这里 ---
    # 本地 apple-*.list 由 build_apple_list() 直接读, 不经过这里.
    apple_here = {r for r in merged if is_apple_rule(*r)}
    apple_here -= APPLE_EXCLUDE
    if apple_pool is not None and apple_here:
        pooled = apple_here - APPLE_DIRECT_OVERRIDE
        apple_pool.setdefault(spec["tag"], set()).update(pooled)
        print(f"[{spec['file']}] extracted {len(pooled)} Apple rules "
              f"to Apple.list")
    merged = {r: True for r in merged if r not in apple_here
              and r not in APPLE_EXCLUDE}
    merged, removed = minimize_rules(merged)
    if removed:
        print(f"[{spec['file']}] minimized: removed "
              f"{sum(removed.values())} redundant rules {removed}")
    # 跨表去重: QX 按 Advertising > Proxy > ChinaMax 的顺序先命中先生效,
    # 所以 Proxy 里一条规则如果被 ChinaMax 的直连后缀盖住, 那条直连
    # 对这个子域名就永远死规则. 目前只有这一条:
    # HOST-SUFFIX,apps.mzstatic.com,Proxy (Repcz 上游) 盖住了
    # HOST-SUFFIX,mzstatic.com,ChinaMax (Apple-local, App Store 直连),
    # 按 Lyn 的要求 App Store 走直连, 把 Proxy 里这条删掉, 下次同步
    # 也不会再回来. Advertising 在最前, 它的 reject 不受影响.
    cross_drop = {
        "Proxy.list": {("HOST-SUFFIX", "apps.mzstatic.com")},
    }.get(spec["file"], set())
    dropped = cross_drop & set(merged)
    if dropped:
        merged = set(merged) - dropped
        print(f"[{spec['file']}] cross-list dropped: {sorted(dropped)}")
    # 写文件前自检: 不通过就不写、旧表留着 (见 verify_output).
    try:
        verify_output(spec, merged, per_source, root)
    except VerifyError as e:
        print(f"[{spec['file']}] VERIFY FAIL: {e} — output skipped, "
              "old file kept")
        return None
    counts = {}
    for rtype, _ in merged:
        counts[rtype] = counts.get(rtype, 0) + 1
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    repos = []
    grouped = {}
    for label, url, repo, _parser in upstreams:
        if repo not in repos:
            repos.append(repo)
        grouped.setdefault(repo, []).append(label)
    source_line = "; ".join(
        f"{', '.join(names)} ({repo})" for repo, names in grouped.items()
    )
    header = [
        f"# NAME: {spec['tag']}",
        f"# AUTHOR: thunderfireCN (merged from {' + '.join(repos)})",
        "# REPO: https://github.com/thunderfireCN/QX-RULES",
        f"# UPDATED: {now} UTC",
        f"# SOURCE: {source_line}",
    ]
    if "note" in spec:
        header.append(f"# NOTE: {spec['note']}")
    for t in TYPE_ORDER:
        if t in counts:
            header.append(f"# {t}: {counts[t]}")
    header.append(f"# TOTAL: {len(merged)}")
    for extra in spec.get("extra_sources", []):
        label = extra["name"]
        n = len(set(merged) & per_source.get(label, set()))
        header.append(f"# FROM {label}: {n} rules "
                      f"({extra['repo']} {extra['file']})")
    # Sort deterministically: minimize_rules returns a set, whose
    # iteration order varies per process (hash randomization). Without a
    # fixed order the file would be rewritten on every run.
    rule_lines = [f"{rtype},{value},{spec['tag']}" for (rtype, value) in
                  sorted(merged, key=lambda rv: (TYPE_ORDER.index(rv[0]),
                                                 rv[1]))]
    path = os.path.join(root, spec["file"])
    new_lines = header + [""] + rule_lines
    # Compare everything except the UPDATED timestamp: the header carries a
    # fresh timestamp, so a whole-file compare would rewrite (and
    # re-commit) on every run.
    comparable = [ln.strip() for ln in new_lines
                  if ln.strip() and not ln.strip().startswith("# UPDATED:")]
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            existing = [ln.strip() for ln in fh
                        if ln.strip()
                        and not ln.strip().startswith("# UPDATED:")]
        if existing == comparable:
            print(f"[{spec['file']}] unchanged ({len(merged)} rules)")
            return False
    body = "\n".join(new_lines) + "\n"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    print(f"[{spec['file']}] wrote {len(merged)} rules"
          + (f" (dropped {dropped_ipv6} IPv6)" if dropped_ipv6 else ""))
    return True


def build_apple_list(apple_pool, root):
    """Build Apple.list from the extracted pool + local apple-*.list files.

    Pool keys are tags (Reject/Proxy/Direct). Minimize is done PER TAG:
    a Proxy suffix must NOT swallow a Reject host, etc. — that would
    change its policy. Then cross-policy shadowing is resolved by
    precedence Reject > Proxy > Direct: a rule fully covered by a
    HIGHER-precedence rule is dropped (it never fired in the old
    setup either, because the higher list was matched first in QX).
    A rule covered only by a LOWER-precedence rule is kept — QX's
    HOST > HOST-SUFFIX type priority makes the specific HOST win.
    Sections are written Reject, Proxy, Direct in that order.
    Returns True if the file changed.
    """
    tag_of_file = {"apple-reject.list": "Reject",
                   "apple-proxy.list": "Proxy",
                   "apple-direct.list": "Direct"}
    for fname, tag in tag_of_file.items():
        with open(os.path.join(root, fname), encoding="utf-8") as fh:
            for rtype, value in parse_rules(fh.read()):
                if (rtype, value) not in APPLE_EXCLUDE:
                    apple_pool.setdefault(tag, set()).add((rtype, value))
    # Per-tag minimize, then cross-policy drop of shadowed rules.
    kept = {}
    for tag in APPLE_TAG_ORDER:
        rules, removed = minimize_rules(apple_pool.get(tag, set()))
        kept[tag] = set(rules)
        if removed:
            print(f"[Apple.list/{tag}] minimized: removed "
                  f"{sum(removed.values())} {removed}")
    for i, tag in enumerate(APPLE_TAG_ORDER):
        higher = APPLE_TAG_ORDER[:i]
        if not higher:
            continue
        hsuffix = {v for ht in higher for (t, v) in kept[ht]
                   if t == "HOST-SUFFIX"}
        hkey = {v for ht in higher for (t, v) in kept[ht]
                if t == "HOST-KEYWORD"}
        drop = set()
        for (t, v) in kept[tag]:
            if t in ("HOST", "HOST-SUFFIX") and _covered_by(t, v, hsuffix, hkey):
                drop.add((t, v))
        if drop:
            kept[tag] -= drop
            print(f"[Apple.list/{tag}] cross-policy dropped (shadowed by "
                  f"higher tag): {sorted(drop)}")
    total = sum(len(v) for v in kept.values())
    # 写文件前自检: 不通过就不写、旧表留着 (见 verify_apple_list).
    try:
        verify_apple_list(kept, root)
    except VerifyError as e:
        print(f"[Apple.list] VERIFY FAIL: {e} — output skipped, "
              "old file kept")
        return None
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    header = [
        "# NAME: Apple",
        "# AUTHOR: thunderfireCN (Apple rules extracted from "
        "Advertising.list + Proxy.list + China.list)",
        "# REPO: https://github.com/thunderfireCN/QX-RULES",
        f"# UPDATED: {now} UTC",
        "# SOURCE: local apple-reject.list + apple-proxy.list + "
        "apple-direct.list (thunderfireCN/QX-RULES); upstream true-Apple "
        "domains from Repcz/Tool + ConnersHua/RuleGo (see is_apple_rule)",
        "# NOTE: mixed tags — Reject/Outer/Direct per rule, do NOT set "
        "force-policy on the QX entry for this file (it would override "
        "all rules to one policy). Place this list FIRST in QX "
        "filter_remote, above Advertising / Proxy / ChinaMax.",
        "# TOTAL: " + str(total),
    ]
    for tag in APPLE_TAG_ORDER:
        header.append(f"# {APPLE_OUTPUT_TAG[tag]}: {len(kept[tag])}")
    lines = list(header) + [""]
    notes = {
        "Reject": "# --- Reject: 防更新 (mesu/gdmf/appldnld/...) + 上报拦截 "
                  "(feedback/metrics/...) ---",
        "Proxy": "# --- Outer: iCloud / Apple ID / Siri / Siri AI / "
                 "PCC / 定位 / 地图 / 天气 / 股票 / 开发者 / TestFlight / "
                 "购买验证 ---",
        "Direct": "# --- Direct: App Store 下载 / 商店 / 音乐 / 官网 / "
                  "系统证书 (公开内容, 无账号无位置) ---",
    }
    for tag in APPLE_TAG_ORDER:
        lines.append(notes[tag])
        for (rtype, value) in sorted(
                kept[tag],
                key=lambda rv: (TYPE_ORDER.index(rv[0]), rv[1])):
            lines.append(f"{rtype},{value},{APPLE_OUTPUT_TAG[tag]}")
        lines.append("")
    path = os.path.join(root, "Apple.list")
    comparable = [ln.strip() for ln in lines
                  if ln.strip() and not ln.strip().startswith("# UPDATED:")]
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            existing = [ln.strip() for ln in fh
                        if ln.strip()
                        and not ln.strip().startswith("# UPDATED:")]
        if existing == comparable:
            print(f"[Apple.list] unchanged ({total} rules)")
            return False
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"[Apple.list] wrote {total} rules "
          f"({', '.join(f'{APPLE_OUTPUT_TAG[t]} {len(kept[t])}' for t in APPLE_TAG_ORDER)})")
    return True


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    changed = []
    failed = []
    apple_pool = {}
    for spec in OUTPUTS:
        result = build_output(spec, root, apple_pool)
        if result is None:
            failed.append(spec["file"])
        elif result:
            changed.append(spec["file"])
    apple_result = build_apple_list(apple_pool, root)
    if apple_result is None:
        failed.append("Apple.list")
    elif apple_result:
        changed.append("Apple.list")
    print("changed:", changed if changed else "none")
    if failed:
        print("skipped (source fetch failed or verification failed):",
              failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
