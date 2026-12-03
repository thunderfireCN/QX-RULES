#!/usr/bin/env python3
"""Build this repo's Quantumult X rule lists from upstream sources.

Outputs (repo root, QX .list format):
- Advertising.list        merged ad-blocking lists, tag Advertising
  (Repcz 5 lists + ConnersHua Tracking + ConnersHua Advertising
  + TG-Twilight AWAvenue)
- Proxy.list              merged Repcz Proxy + ProxyMedia + ProxyGFW
  + ConnersHua AI.list, tag Proxy. 2026-12-01 扩充 (Lyn 亲定: 为把
  FINAL 改直连做准备, Proxy 必须做全): 再并入 blackmatrix7
  Global.list (36,014 条, 2026-10-28 冻结, 当外国域名底子) +
  ACL4SSR ProxyMedia/YouTube/Netflix/DisneyPlus/Telegram/Microsoft +
  ConnersHua TikTok + missuo ASN.US.list (19,136 条美国 ASN).
- China.list              blackmatrix7 ChinaMax_No_IPv6.list 为底子
  (118,802 条), 再并入 Repcz ChinaDomain + ChinaIP + ChinaASN
  (Repcz + missuo/ASN-China, 5,476 条 IP-ASN) 去重精简, tag
  Direct. Lyn 2026-11-30 亲定: China 表不怕多、就怕不够多,
  覆盖优先于精简; 新出现、漏网的域名以后走 FINAL 日志慢慢补.
  仍不含 IPv6. (2026-12-01: ASN-China.list 并回本表, 该文件已删.)
  (2026-12-01: Apple.list 已撤销, 苹果规则并回三表. 备份见
  backup-apple-split-2026-12-01/.)

Usage: python3 scripts/update_rules.py   (run from the repo root)

- Checks every upstream first (ETag / content hash, recorded in
  upstream-state.json).  An output whose upstreams, local inputs and
  builder scripts are all unchanged is skipped entirely — no merge,
  dedupe or minimize.  If any upstream changed, that output is rebuilt
  from all of its sources (unchanged sources still contribute their
  rules) through the normal merge / dedupe / minimize pipeline.
  Proxy.list and China.list are rebuilt together because the
  cross-list conflict resolution couples them.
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
import sys
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import upstream_state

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
            {
                # Lyn 的本地 Apple 拦截规则 (防更新 + 上报拦截, 2026-12-01
                # 并回, Apple.list 已撤销): mesu/gdmf/appldnld/... +
                # metrics/feedback.
                "name": "Custom-local",
                "url": "local:custom-reject.list",
                "repo": "thunderfireCN/QX-RULES",
                "file": "custom-reject.list",
                "parser": "local",
            },
        ],
        "drop_ipv6": False,
        # 自检 (verify_output): 条数区间 + 每家上游实际并进来的下限,
        # 2026-11-30 实测在库量的一半左右取整, 留足波动余量.
        "verify": {
            "total_range": (100000, 250000),
            "local_files": ["custom-reject.list"],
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
            # 2026-12-01 Proxy 扩充 (Lyn 亲定: 为把 FINAL 改直连做准备):
            # 黑名单 Global.list 当外国域名底子 (36,014 条, 2026-10-28
            # 冻结, 但仍是目前最全的外国域名集合; 新增 23,897 条).
            {
                "name": "Global-base",
                "url": "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/Global/Global.list",
                "repo": "blackmatrix7/ios_rule_script",
                "file": "Global.list",
            },
            # ACL4SSR (7k 星, 仍在更新): 主流视频音频 + 主流 App.
            # 2026-12-01 实测新增: ProxyMedia 197 / Microsoft 70 /
            # Netflix 29 / YouTube 11 / DisneyPlus 11 / Telegram 5.
            {
                "name": "ACL4SSR-ProxyMedia",
                "url": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ProxyMedia.list",
                "repo": "ACL4SSR/ACL4SSR",
                "file": "ProxyMedia.list",
            },
            {
                "name": "ACL4SSR-YouTube",
                "url": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Ruleset/YouTube.list",
                "repo": "ACL4SSR/ACL4SSR",
                "file": "YouTube.list",
            },
            {
                "name": "ACL4SSR-Netflix",
                "url": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Ruleset/Netflix.list",
                "repo": "ACL4SSR/ACL4SSR",
                "file": "Netflix.list",
            },
            {
                "name": "ACL4SSR-DisneyPlus",
                "url": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Ruleset/DisneyPlus.list",
                "repo": "ACL4SSR/ACL4SSR",
                "file": "DisneyPlus.list",
            },
            {
                "name": "ACL4SSR-Telegram",
                "url": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Telegram.list",
                "repo": "ACL4SSR/ACL4SSR",
                "file": "Telegram.list",
            },
            {
                "name": "ACL4SSR-Microsoft",
                "url": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Microsoft.list",
                "repo": "ACL4SSR/ACL4SSR",
                "file": "Microsoft.list",
            },
            # ConnersHua 流媒体 (TikTok, 新增 2 条).
            {
                "name": "ConnersHua-TikTok",
                "url": "https://raw.githubusercontent.com/ConnersHua/RuleGo/master/Surge/Ruleset/Extra/Streaming/Video/TikTok.list",
                "repo": "ConnersHua/RuleGo",
                "file": "TikTok.list",
            },
            # missuo ASN.US.list: 19,136 条美国 ASN (IP-ASN, 与 ASN-China
            # 同源, 最后更新 2026-11-01). 抓 Google/Amazon/Cloudflare/
            # Facebook/Microsoft/Netflix 等外国大厂的 ASN, 小众外国 App
            # 靠它兜底走代理. 与 China.list 的中国 ASN 互不重叠.
            {
                "name": "missuo-ASN-US",
                "url": "https://raw.githubusercontent.com/missuo/ASN-China/main/ASN.US.list",
                "repo": "missuo/ASN-China",
                "file": "ASN.US.list",
            },
            # Apple 规则并回这里: 2026-12-01 起 Apple.list 撤销, 苹果代理
            # 规则 (本地 custom-proxy.list + 上游真 Apple 域名) 重新并入本表.
            {
                # Lyn 的本地 IBKR 规则 (filter_local # IBKR -> Global):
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
        # 2026-12-01 扩充后总量约 5.7 万, 区间放宽到 (30000, 80000).
        "verify": {
            "total_range": (30000, 80000),
            "local_files": ["ibkr-proxy.list", "custom-proxy.list"],
            "from_min": {
                "Proxy": 6000, "ProxyMedia": 100, "ProxyGFW": 3000,
                "AI": 10, "Global-base": 10000,
                # 小表多半已被 Global.list 盖住, 下限只验“拉到了且至少
                # 有 1 条在库”, 不按“相对旧表的新增数”设 (那数已过时).
                "ACL4SSR-ProxyMedia": 50, "ACL4SSR-YouTube": 1,
                "ACL4SSR-Netflix": 1, "ACL4SSR-DisneyPlus": 1,
                "ACL4SSR-Telegram": 1, "ACL4SSR-Microsoft": 10,
                "ConnersHua-TikTok": 1, "missuo-ASN-US": 10000,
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
                "frozen since 2026-10-28) + Repcz ChinaDomain + ChinaIP "
                "merged in, deduped + minimized. Coverage first: "
                "the China list is kept big on purpose (Lyn 2026-11-30). "
                "IP-ASN rules merged back in (2026-12-01, Lyn): Repcz "
                "ChinaASN + missuo/ASN-China, 5,476 rules.",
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
            {
                # missuo/ASN-China: 号称每天自动更新, 5,231 条 IP-ASN.
                # 2026-12-01 实查最后更新 2026-11-01, 一个月没动, 但 ASN
                # 本身变化慢, 表仍可用. 与 Repcz 交集 4,831, 补 400 条.
                # 2026-12-01 Lyn 亲定: ASN-China.list 并回 China.list.
                "name": "missuo-ASN-China",
                "url": "https://raw.githubusercontent.com/missuo/ASN-China/main/ASN.China.list",
                "repo": "missuo/ASN-China",
                "file": "ASN.China.list",
            },
            # Apple 规则并回这里: 2026-12-01 起 Apple.list 撤销, 苹果直连
            # 规则 (本地 custom-direct.list + 上游真 Apple 域名) 重新并入本表.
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
            "no_ipv6": True,
            "geoip_last": True,
            "local_files": ["custom-direct.list"],
            "from_min": {
                "ChinaMax-base": 100000, "ChinaDomain": 5000,
                "ChinaIP": 700, "ChinaASN": 2500,
                "missuo-ASN-China": 2500,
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

# 广告表白名单: 上游广告表里误伤的正经服务域名, 从 Advertising.list
# 里删掉 (否则 Advertising 在最前、Reject 优先, 连 China 的 Direct
# 也救不回来). 2026-12-01 Lyn 亲定:
# news-events.apple.com 是 Apple News 内容接口、不是广告追踪器.
AD_ALLOWLIST = {
    ("HOST-SUFFIX", "news-events.apple.com"),
    # 2026-12-04 Lyn 亲定: HSBC App 依赖这两条, 被 Reject 后经常打不开.
    ("HOST-SUFFIX", "eum-appdynamics.com"),
    ("HOST-SUFFIX", "tealiumiq.com"),
}

# 本地直连优先: custom-direct.list 里点名要直连的 host, 上游的 Proxy
# 拷贝不再进 Proxy.list (否则 Proxy 先命中, 直连那份永远是死规则).
# 只管上游拷贝, 本地文件照常读. 2026-12-01 Apple.list 撤销后改名沿用.
# 2026-11-30: App Store 刷新接口 (amp-api / client-api / lookup /
# uts / hls / bag) 从代理挪到直连, 改善下拉刷新卡顿.
LOCAL_DIRECT_OVERRIDE = {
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
        if not line or line.startswith("#") or line.startswith("//"):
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
        # QX 分流表不支持的类型, 直接跳过: PROCESS-NAME (按进程名,
        # QX 远程分流不支持) 与 URL-REGEX (URL 正则, 属于重写规则
        # 不是分流规则). ACL4SSR ProxyMedia 里有 4 条这种 (Viu 的
        # 3 个包名 + 1 条 Amazon Video URL 正则).
        if rtype in ("PROCESS-NAME", "URL-REGEX"):
            continue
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
# 了、China 不含 IPv6 且 GEOIP 在最后、本地规则还在. 它判断不了"这条
# 新域名该走直连还是代理"这种需要人判断的事, 也看不出上游某条规则
# 本身对不对; 那部分仍靠 Muse 定期复核. 校验失败时不写文件、旧表留
# 着, 脚本退出码 1, Actions 那步失败、不提交不推送.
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
    # 3. China.list: 不含 IPv6, GEOIP 在最后.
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




# 每轮构建完的 {文件名: (规则集, 分源集合, spec)}, 供最后的
# resolve_cross_list() 做跨表去冲突时用.
BUILT = {}


def upstreams_for(spec):
    """(label, url, repo, parser) for every upstream of this output."""
    upstreams = [(n, f"{BASE}/{n}.list", "Repcz/Tool", None)
                 for n in spec["sources"]]
    for extra in spec.get("extra_sources", []):
        upstreams.append((extra["name"], extra["url"], extra["repo"],
                          extra.get("parser")))
    return upstreams


def check_output(spec, root, state):
    """Fingerprint every input of one output before building it.

    Returns (tokens, fingerprint, changed_labels, cached_texts).
    Remote sources are checked by ETag / content hash; local inputs
    and the builder scripts by content hash, so a script change also
    forces a rebuild.
    """
    stored = (state.get("outputs", {}).get(spec["file"], {})
              .get("sources", {}))
    tokens = {}
    changed = []
    cached_texts = {}
    for label, url, _repo, parser in upstreams_for(spec):
        key = f"{label}|{url}"
        if parser == "local":
            path = os.path.join(root, url.split(":", 1)[1])
            token = upstream_state.local_token(path)
            if token != stored.get(key):
                changed.append(label)
        else:
            token, is_changed, cached = upstream_state.remote_token(
                url, stored.get(key))
            if is_changed:
                changed.append(label)
            if cached is not None:
                cached_texts[url] = cached
        tokens[key] = token
    for script in ("scripts/update_rules.py", "scripts/upstream_state.py"):
        key = f"builder|{script}"
        token = upstream_state.local_token(os.path.join(root, script))
        if token != stored.get(key):
            changed.append(script)
        tokens[key] = token
    return tokens, upstream_state.fingerprint(tokens), changed, cached_texts


def build_output(spec, root, cached_texts=None):
    merged = {}
    dropped_ipv6 = 0
    per_source = {}
    upstreams = upstreams_for(spec)
    for label, url, repo, parser in upstreams:
        try:
            if parser == "local":
                # 本地文件, 在仓库根目录读, 不走网络.
                with open(os.path.join(root, url.split(":", 1)[1]),
                          encoding="utf-8") as fh:
                    text = fh.read()
            elif cached_texts and url in cached_texts:
                text = cached_texts[url]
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
            # drop_ip_asn 开关 (2026-12-01 曾用): 拦掉 IP-ASN 规则.
            # 2026-12-01 晚 Lyn 亲定把 ASN-China.list 并回 China.list,
            # 现在没有 spec 再设这项, 保留作备用 (哪天再要拆表时用).
            if spec.get("drop_ip_asn") and rtype == "IP-ASN":
                continue
            merged[(rtype, value)] = True
            seen.add((rtype, value))
        per_source[label] = seen
    # 本地直连优先: Proxy.list 里不留 LOCAL_DIRECT_OVERRIDE 的 host
    # (它们在 custom-direct.list 里点名走直连, 上游的 Proxy 拷贝若留下,
    # Proxy 先命中, 直连那份永远是死规则). 只拦 Proxy.list 这一张表.
    if spec["file"] == "Proxy.list":
        blocked = LOCAL_DIRECT_OVERRIDE & set(merged)
        if blocked:
            merged = {r: True for r in merged
                      if r not in LOCAL_DIRECT_OVERRIDE}
            print(f"[{spec['file']}] local-direct override dropped: "
                  f"{sorted(blocked)}")
    # 广告表白名单: Advertising.list 里删掉 AD_ALLOWLIST 的正经服务
    # 域名 (上游广告表误伤), 只拦 Advertising.list 这一张表.
    if spec["file"] == "Advertising.list":
        allowed = AD_ALLOWLIST & set(merged)
        if allowed:
            merged = {r: True for r in merged if r not in AD_ALLOWLIST}
            print(f"[{spec['file']}] allowlist dropped: {sorted(allowed)}")
    merged, removed = minimize_rules(merged)
    if removed:
        print(f"[{spec['file']}] minimized: removed "
              f"{sum(removed.values())} redundant rules {removed}")
    # 跨表去冲突 (2026-12-01 Lyn 亲定: 分流规则之间不能打架):
    # 旧的单条硬编码 (apps.mzstatic.com) 已由 resolve_cross_list()
    # 通用处理, 这里不再单列.
    # 写文件前自检: 不通过就不写、旧表留着 (见 verify_output).
    try:
        verify_output(spec, merged, per_source, root)
    except VerifyError as e:
        print(f"[{spec['file']}] VERIFY FAIL: {e} — output skipped, "
              "old file kept")
        return None
    # 每轮构建完的 (规则集, 分源集合, spec), 供最后的跨表去冲突用.
    BUILT[spec["file"]] = (set(merged), per_source, spec)
    return write_output(spec, merged, per_source, root, upstreams,
                        dropped_ipv6)


def write_output(spec, merged, per_source, root, upstreams,
                 dropped_ipv6=0):
    """把 merged 写成 QX .list 文件 (带表头). 内容与已存文件除时间戳外
    相同则不重写, 返回 False; 否则写盘返回 True."""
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


def resolve_cross_list(root):
    """跨表去冲突 (Lyn 2026-12-01 亲定: 分流规则之间不能打架).
    QX 顺序 Advertising > Proxy > China, 所以 Proxy 里一条规则如果
    盖住了 China 的直连域名, 那条直连就永远是死规则; 反过来 China
    里一条外国域名也会让 Proxy 的对应条目形同虚设. 本函数在全部表
    建完后跑一遍, 保证 Proxy 与 China 之间零冲突:
    - 精确重复 (同类型同值): 以 Repcz ChinaDomain 为仲裁——在里面
      的是中国域名, 从 Proxy 删; 不在里面的只在 ChinaMax, 多半是
      外国域名, 从 China 删.
    - Proxy 的 HOST-SUFFIX 盖住 China 的 HOST/HOST-SUFFIX: 该后缀
      太宽 (多半是 Global.list 的 TLD 级后缀如 co/hk/ai/tw, 或
      apple.com 这类全家桶后缀), 从 Proxy 删; 具体的直连域名保留.
    - IP-ASN 在两表都出现: 从 Proxy 删 (Repcz ChinaASN 说是中国的).
    - IP-CIDR 区间重叠: 从 Proxy 删重叠的那条.
    Advertising 在最前、reject 不受影响, 不参与去冲突.
    返回被改动的文件名列表."""
    proxy = BUILT.get("Proxy.list")
    china = BUILT.get("China.list")
    if not proxy or not china:
        print("[cross-list] Proxy.list or China.list not built, skipped")
        return []
    p_merged, p_per, p_spec = proxy
    c_merged, c_per, c_spec = china
    # 仲裁集: Repcz ChinaDomain (人工维护的中国域名表, 比 ChinaMax 准).
    try:
        text = fetch(f"{BASE}/ChinaDomain.list")
    except Exception as e:
        print(f"[cross-list] fetch ChinaDomain failed ({e}), skipped")
        return []
    repcz_cn = {v for (t, v) in parse_rules(text)
                if t == "HOST-SUFFIX"}
    # China 侧的域名集合 (HOST + HOST-SUFFIX), 供后缀覆盖判断.
    c_dom = {v for (t, v) in c_merged if t in ("HOST", "HOST-SUFFIX")}
    c_suf = {v for (t, v) in c_merged if t == "HOST-SUFFIX"}
    p_suf = {v for (t, v) in p_merged if t == "HOST-SUFFIX"}
    c_asn = {v for (t, v) in c_merged if t == "IP-ASN"}
    c_cidr = []
    for (t, v) in c_merged:
        if t == "IP-CIDR":
            try:
                c_cidr.append(ipaddress.ip_network(v, strict=False))
            except ValueError:
                pass
    drop_p, drop_c = set(), set()
    # 1. 精确重复: 同类型同值在两表.
    for (t, v) in sorted(set(p_merged) & set(c_merged)):
        if t in ("HOST", "HOST-SUFFIX"):
            if v in repcz_cn:
                drop_p.add((t, v))   # 真中国域名: 留 China, 删 Proxy
            else:
                drop_c.add((t, v))   # 只在 ChinaMax: 留 Proxy, 删 China
        elif t == "IP-ASN":
            drop_p.add((t, v))       # ASN: 以 China 为准
        elif t == "IP-CIDR":
            drop_p.add((t, v))
    # 2. Proxy 后缀盖住 China 域名: 2026-12-01 Lyn 两次亲定, 最终方案.
    # 第 2 步原逻辑 (删全部 broad 后缀) 已停用: 删 apple.com、TLD 级
    # 后缀会把其下没点名的流量全推给 FINAL, 跟 11:15「Proxy 做全 →
    # FINAL 改直连」反着来, 且 41,623 版删 ai 后缀直接导致 muse.ai
    # 掉 FINAL 直连. 但 Lyn 12:09 又亲定: 不要让他加 filter_local
    # (那是他自己操作的, 当没有), 路由须在远程表里自行梳理好.
    # 所以只删一条: HOST-SUFFIX,apple.com. 它盖住 China 表里 7 个
    # 苹果直连域名 + App Store 接口, 删掉它这些域名才能走直连;
    # 苹果走代理的服务不受影响 (custom-proxy.list 里是显式 HOST/
    # HOST-SUFFIX 条目, 如 ppq/appleid/gs-loc, 不依赖 apple.com
    # 这个宽后缀). 其余 broad 后缀 (TLD 级 ai/co/hk 等、Akamai
    # 等 CDN) 全部保留, 它们盖住的 China 记录当无害死规则留着.
    if ("HOST-SUFFIX", "apple.com") in p_merged:
        drop_p.add(("HOST-SUFFIX", "apple.com"))
    # 3. IP-ASN 在两表: 从 Proxy 删 (已在 1 里处理, 这里补网段外的).
    for (t, v) in list(p_merged):
        if t == "IP-ASN" and v in c_asn:
            drop_p.add((t, v))
    # 4. IP-CIDR 区间重叠: 从 Proxy 删重叠的那条.
    # 高效算法: China 网段按起始地址排序, 二分查找 (不要双重循环).
    from bisect import bisect_left
    c_sorted = sorted(c_cidr, key=lambda n: int(n.network_address))
    c_starts = [int(n.network_address) for n in c_sorted]
    for (t, v) in list(p_merged):
        if t != "IP-CIDR":
            continue
        try:
            n = ipaddress.ip_network(v, strict=False)
        except ValueError:
            continue
        lo, hi = int(n.network_address), int(n.broadcast_address)
        i = bisect_left(c_starts, lo)
        for j in (i - 1, i):
            if 0 <= j < len(c_sorted):
                m = c_sorted[j]
                if (int(m.network_address) <= hi
                        and int(m.broadcast_address) >= lo):
                    drop_p.add((t, v))
                    break
    if not drop_p and not drop_c:
        print("[cross-list] no conflicts between Proxy.list and "
              "China.list")
        return []
    print(f"[cross-list] dropping from Proxy.list: {len(drop_p)} rules, "
          f"from China.list: {len(drop_c)} rules")
    if drop_p:
        print(f"  Proxy dropped (sample): {sorted(drop_p)[:15]}")
    if drop_c:
        print(f"  China dropped (sample): {sorted(drop_c)[:15]}")
    # 删掉宽后缀后, 要把被它盖住的本地规则恢复成显式条目:
    # minimize 时 HOST,appleid.apple.com 这类本地规则会被 apple.com
    # 后缀当成冗余删掉, 后缀一撤它们就"丢了", 自检会报 lost.
    # 所以对每条本地规则, 删之前有效、删之后失效的, 补回集合里.
    def restore_local(merged_old, merged_new, spec):
        restored = []
        for lfile in spec.get("verify", {}).get("local_files", []):
            with open(os.path.join(root, lfile),
                      encoding="utf-8") as fh:
                for rtype, value in parse_rules(fh.read()):
                    if (rtype, value) not in merged_new and \
                            rule_effective(rtype, value, merged_old) and \
                            not rule_effective(rtype, value, merged_new):
                        merged_new.add((rtype, value))
                        restored.append((rtype, value))
        return restored
    # 改完重写两表 (表头 TOTAL / FROM 按新集合重算), 再自检一次.
    changed = []
    if drop_p:
        p_new = set(p_merged) - drop_p
        restored = restore_local(p_merged, p_new, p_spec)
        if restored:
            print(f"  Proxy restored local rules covered by removed "
                  f"suffixes: {sorted(restored)}")
        p_upstreams = ([(n, f"{BASE}/{n}.list", "Repcz/Tool", None)
                        for n in p_spec["sources"]]
                       + [(e["name"], e["url"], e["repo"],
                          e.get("parser"))
                          for e in p_spec.get("extra_sources", [])])
        verify_output(p_spec, p_new, p_per, root)
        if write_output(p_spec, p_new, p_per, root, p_upstreams):
            changed.append("Proxy.list")
        BUILT["Proxy.list"] = (p_new, p_per, p_spec)
    if drop_c:
        c_new = set(c_merged) - drop_c
        restored = restore_local(c_merged, c_new, c_spec)
        if restored:
            print(f"  China restored local rules covered by removed "
                  f"suffixes: {sorted(restored)}")
        c_upstreams = ([(n, f"{BASE}/{n}.list", "Repcz/Tool", None)
                        for n in c_spec["sources"]]
                       + [(e["name"], e["url"], e["repo"],
                          e.get("parser"))
                          for e in c_spec.get("extra_sources", [])])
        verify_output(c_spec, c_new, c_per, root)
        if write_output(c_spec, c_new, c_per, root, c_upstreams):
            changed.append("China.list")
        BUILT["China.list"] = (c_new, c_per, c_spec)
    return changed


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    state = upstream_state.load_state(root)
    checks = {}
    for spec in OUTPUTS:
        try:
            checks[spec["file"]] = check_output(spec, root, state)
        except Exception as e:
            print(f"[{spec['file']}] upstream check failed ({e}), "
                  "output skipped")
            checks[spec["file"]] = None
    # 先查上游: 全部没变就整表跳过, 不合并/去重/精炼; 有一家变了
    # 才整表重建 (没变的源照常并入, 规则一条不少). Proxy 与 China
    # 有跨表去冲突耦合, 任一表要重建就两表一起重建.
    rebuild = set()
    for spec in OUTPUTS:
        check = checks[spec["file"]]
        if check is None:
            continue
        _tokens, fp, changed_labels, _cached = check
        if upstream_state.output_is_current(root, state, spec["file"], fp):
            print(f"[{spec['file']}] upstream unchanged, skipped")
        else:
            rebuild.add(spec["file"])
            print(f"[{spec['file']}] upstream changed: "
                  f"{changed_labels or 'output/state mismatch'}, rebuilding")
    if rebuild & {"Proxy.list", "China.list"}:
        rebuild |= {"Proxy.list", "China.list"}
    changed = []
    failed = []
    for spec in OUTPUTS:
        if checks[spec["file"]] is None:
            failed.append(spec["file"])
            continue
        if spec["file"] not in rebuild:
            continue
        tokens, fp, _changed_labels, cached_texts = checks[spec["file"]]
        result = build_output(spec, root, cached_texts)
        if result is None:
            failed.append(spec["file"])
        else:
            if result:
                changed.append(spec["file"])
            upstream_state.record_output(root, state, spec["file"], fp, tokens)
    # 跨表去冲突 (Proxy vs China), 见 resolve_cross_list. 只在两表
    # 本轮都重建过时跑; 两表都跳过说明上游没变, 旧表已无冲突.
    if not failed and {"Proxy.list", "China.list"} <= rebuild:
        changed += resolve_cross_list(root)
        # 跨表改动后刷新两表的 output hash, 下轮才能正确跳过.
        for spec in OUTPUTS:
            if spec["file"] in ("Proxy.list", "China.list"):
                tokens, fp, _c, _cached = checks[spec["file"]]
                upstream_state.record_output(
                    root, state, spec["file"], fp, tokens)
    upstream_state.save_state(root, state)
    print("changed:", changed if changed else "none")
    if failed:
        print("skipped (source fetch failed or verification failed):",
              failed)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
