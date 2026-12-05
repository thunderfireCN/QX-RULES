# QX-RULES

自用的 Quantumult X 分流规则库：3 个分流列表 + 1 个精简重写，源头是 Repcz/Tool、blackmatrix7/ios_rule_script、fmz200/wool_scripts，每 48 小时自动同步更新。合并去重之后，还会去掉被其它规则完全覆盖的冗余规则（子域名被父后缀覆盖、被关键词覆盖、IP 被更大网段覆盖），拦截范围不变，只留最精炼的集合。China.list 底子是 blackmatrix7 的 ChinaMax（11.8 万条）；2026-12-04 起枚举 IP-CIDR / IP-ASN 全删，国内 IP 只靠末尾 GEOIP,CN 判定（QX 的 GeoIP 数据库用 Loyalsoldier Country-without-asn.mmdb）。

## 文件

| 文件 | 内容 | QX 里对应的 tag / 策略 |
|---|---|---|
| Advertising.list | Repcz 五个去广告列表 + ConnersHua Tracking / Advertising + AWAvenue + Spotify + Twitter 合并去重 | ⛔BlackMatrix-Ads / reject |
| Proxy.list | Repcz Proxy/ProxyMedia/ProxyGFW + ConnersHua AI/TikTok + blackmatrix7 Global.list + ACL4SSR 六组（ProxyMedia/YouTube/Netflix/DisneyPlus/Telegram/Microsoft）+ missuo 美国 ASN + 本地 IBKR/自定义合并，41,878 条 | 🌐Proxy / Global |
| China.list | blackmatrix7 ChinaMax_No_IPv6.list 为底子（118,802 条）+ Repcz ChinaDomain 合并去重精简，111,510 条，不含 IPv6、不含枚举 IP 规则，国内 IP 靠末尾 GEOIP,CN；另有本地 custom-direct.list（视频 CDN 等直连补充，并进本表，目前为空）；新出现、漏网的域名以后走 Terminus 日志慢慢补 | 🇨🇳China / direct |
| rewrite.snippet | 精简版去广告重写：只留 19 个在用 App + 通用广告联盟 + Spotify + 本地 Google 跳转的重写规则（324 条），文件末尾带一条 MITM hostname 行（197 个主机，银行/券商已排除），源头 fmz200 + Repcz/Kelee + Reukix/ukix + ConnersHua（连带 App 精选）+ 本地 | 👍Nice-Rewrite / 重写 |
| rewrite-banks.snippet | 银行、券商类 App 的重写规则，单独成文件（5 条：光大银行 2、招商银行 2、汇丰银行 1），自行酌情采用；启用它意味着对这 5 个银行域名做 MITM | 另建一条 rewrite_remote，自定 tag |

Apple.list 已于 2026-12-01 撤销：苹果规则并回了三张表（Reject 的进 Advertising.list，代理的进 Proxy.list，直连的进 China.list），QX 里原来那条 Apple.list 可以删了，不用再单独引。

AI.list 已并入 Proxy.list，QX 里原来单独引用的那条 AI（💡AI / Global）可以删了。Proxy.list 文件头有 `# FROM AI: N rules` 一行，标着这次合并进来多少条 AI 规则。

Advertising.list 又并入了 ConnersHua 的 Tracking.list、Advertising.list 和 TG-Twilight 的 AWAvenue-Ads-Rule-QuantumultX.list，以及 Reukix/ukix Spotify.sgmodule 的 [Rule] 和 fmz200 的 Twitter.snippet（6 条 Twitter 广告域名）。文件头有 `# FROM ...: N rules` 行，标着各家合并进来多少条规则。

## QX 里改这 3 行就行

```ini
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/Advertising.list, tag=⛔BlackMatrix-Ads, force-policy=reject, update-interval=-1, opt-parser=false, enabled=true
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/Proxy.list, tag=🌐Proxy, force-policy=Global, update-interval=-1, opt-parser=false, enabled=true
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/China.list, tag=🇨🇳China, force-policy=direct, update-interval=-1, opt-parser=false, enabled=true
```

其余 filter_remote / rewrite_remote 不动。重写那行只换地址，其他不动：

```ini
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/rewrite.snippet
```

YouTube（📺YouTube）不在这个合集里，QX 里继续单独引用原来那条。Spotify（🎵Spotify）已于 2026-11-29 并进合集：分流规则（禁 QUIC + aet.spotify.com）进了 Advertising.list，重写规则（3 条 URL 拦截 + 1 条 Map Local + 7 条脚本）进了 rewrite.snippet 的 Spotify 分区，QX 里原来那条单独的 Spotify 可以删了。Instagram 2026-11-30 先并进来、当天又删掉了：它的 MITM 撞上 Instagram 的证书固定（cert pinning），i.instagram.com 的请求全是 0 字节、内容刷不出来，所以 Instagram 不走 MITM 去广告这条路，别再加。Telegram 没有去广告规则：赞助消息走 MTProto 加密通道，QX 看不到也改不了，去广告是 Premium 专属功能。

## 更新

每 48 小时（北京时间每月奇数日凌晨 3:00）由 GitHub Actions 先检查各家上游（Repcz/Tool、ConnersHua/RuleGo、TG-Twilight/AWAvenue-Ads-Rule、fmz200/wool_scripts、Reukix/ukix、blackmatrix7/ios_rule_script、ACL4SSR/ACL4SSR、missuo/ASN-China）有没有更新：某个输出的上游全没变就整表跳过，不合并、不去重、不精炼；有上游变了才把全部来源纳入重建，合并、梳理、去重、精炼，有变化才提交。手动触发：Actions 页点 Run workflow。构建脚本：scripts/update_rules.py（分流）、scripts/update_rewrite.py（重写）、scripts/upstream_state.py（上游更新检查）。

重写精简的原则：只留重写规则（`... url ...`），分流规则不在此文件；只留 19 个在用 App（12306、淘宝、京东、拼多多、闲鱼、大众点评、豆瓣、高德地图、彩云天气、航旅纵横、携程、华住会、酷安、钉钉、阿里云盘、中国联通、美团、威锋、TruthSocial）+ 通用广告联盟（腾讯广告、快手联盟/优量汇/穿山甲）+ 微信公众号、微信小程序 + Spotify；Repcz/Kelee 的规则只在 fmz200 没覆盖到的接口上补充，同接口的直接跳过、不让两个脚本打架。同一 App 的规则放在同一分区内、按作者（fmz200 / Repcz / 脚本实际作者）分段备注；重复功效的删（同接口重复、被更宽规则覆盖、航旅纵横两份等价 JS 只留响应头版），同接口 jsonjq 合并成一条表达式、同一 JS 的多条规则合并成一条交替模式，每个 JS 只剩一条规则（2026-12-05 审计：387 → 308 条、33 → 26 个分区、MITM 主机 180 → 174）。微信小程序是他 2026-11-29 亲定加进来的（133 条，135 条里扣掉 2 条银行规则：交通银行信用卡、招商银行——银行不进主文件，招商那条已在 rewrite-banks.snippet 里）。Spotify 是他 2026-11-29 亲定并进来的（合并后 8 条：3 条 URL 拦截 + 1 条 Map Local + 4 条脚本规则，歌词脚本的 4 个接口已合并为一条，源头 Reukix/ukix Spotify.sgmodule；[Header Rewrite] 那条去 if-none-match 的没法并，QX 重写没有 header-del 这种写法；分流那 2 条进了 Advertising.list）。Instagram 2026-11-30 并进来当天就删了：MITM 撞上证书固定，内容刷不出来，别再加。原 fmz200 文件 7,521 行、730 个 App，精简后 515 行、324 条规则、40 个分区。MITM：文件末尾有一条 `hostname = ...` 行（197 个主机，只覆盖留下的 App），主机名一半取自各节的 `# hostname` 注释、一半从重写规则本身提取（注释漏了几个，比如 wmapi.meituan.com），和原 fmz200 文件末尾那条的写法一致；银行、券商类 App 不进这个文件（光大银行、招商银行已挪到 rewrite-banks.snippet 单独放），不做 MITM。本地规则：他 QX [rewrite_local] 里那条 Google 跳转（google.cn / g.cn 302 到 www.google.com）也并进来了，MITM 只加了他原来那一个 www.google.cn，不多加。ConnersHua 的 Advertising.sgmodule（2026-12-05 吸收）：只取连带 App（优酷、UC浏览器、饿了么、百度网盘、百度地图、哔哩哔哩漫画、中国移动、曹操出行、顺丰速运、首汽约车、途牛、穷游、微博、小红书，及腾讯游戏/地图/视频/新闻/体育并入腾讯广告分区、友盟并入广告联盟分区），共 16 条合并后规则；通用 /ad/ 类模式（须全主机 MITM）、无关 App、已覆盖的淘宝/高德/京东/拼多多/豆瓣/联通、注释掉的知乎、金融类雪球都不吸收。有对应 App 分区的品牌，其小程序规则并入该 App 分区（12306、拼多多、华住会、携程、美团、曹操出行、首汽约车、顺丰速运、中国移动，共 19 条），只有小程序的品牌留在微信小程序分区。银行合集 rewrite-banks.snippet 现有光大 2 条、招商 2 条、汇丰 1 条，用不用由他定，启用就意味着对那 5 个银行域名做 MITM；他全量 App 截图里的银行、券商、支付类（支付宝、AlipayHK、IBKR、Reward+、云闪付等）已全部列入观察名单，上游一旦新增规则自动进 banks 文件，其余未纳入重写的 App 同样列入观察名单，上游新增后自动进主文件（2026-12-05）。
