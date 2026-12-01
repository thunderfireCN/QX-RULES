# QX-RULES

自用的 Quantumult X 分流规则库：4 个分流列表 + 1 个精简重写，源头是 Repcz/Tool、blackmatrix7/ios_rule_script、fmz200/wool_scripts，每 48 小时自动同步更新。合并去重之后，还会去掉被其它规则完全覆盖的冗余规则（子域名被父后缀覆盖、被关键词覆盖、IP 被更大网段覆盖），拦截范围不变，只留最精炼的集合。China.list 例外：Lyn 亲定覆盖优先、不怕多，底子是 blackmatrix7 的 ChinaMax（11.8 万条）。

## 文件

| 文件 | 内容 | QX 里对应的 tag / 策略 |
|---|---|---|
| Apple.list | 全部 Apple 公司域名规则，从上面三张表里提出来单放：本地 apple-reject/proxy/direct.list + 上游真 Apple 域名（Repcz/ConnersHua 里混进来的），混合策略 Reject/Outer/Direct 各行自带（代理那组写的是 Outer，不是 Proxy），QX 里这条**不要设 force-policy**（设了会把全部规则强制成一个策略），放分流最上面 | 🍎Apple / 混合（Reject/Outer/Direct） |
| Advertising.list | Repcz 五个去广告列表 + ConnersHua Tracking / Advertising + AWAvenue + Spotify + Twitter 合并去重 | ⛔BlackMatrix-Ads / reject |
| Proxy.list | Repcz Proxy + ProxyMedia + ProxyGFW + ConnersHua AI.list 合并 | 🌐Proxy / Outer |
| China.list | blackmatrix7 ChinaMax_No_IPv6.list 为底子（118,802 条）+ Repcz ChinaDomain + ChinaIP + ChinaASN 合并去重精简，125,260 条，不含 IPv6；另有本地 custom-direct.list（视频 CDN 等直连补充，并进本表，目前为空）；China 表不怕多、就怕不够多，覆盖优先，新出现、漏网的域名以后走 FINAL 日志慢慢补 | 🇨🇳China / direct |
| rewrite.snippet | 精简版去广告重写：只留 19 个在用 App + 通用广告联盟 + Spotify + 本地 Google 跳转的重写规则（387 条），文件末尾带一条 MITM hostname 行（180 个主机，银行/券商已排除），源头 fmz200 + Repcz/Kelee + Reukix/ukix + 本地 | 👍Nice-Rewrite / 重写 |
| rewrite-banks.snippet | 银行、券商类 App 的重写规则，单独成文件（3 条：光大银行 1、招商银行 2），自行酌情采用；启用它意味着对这 4 个银行域名做 MITM | 另建一条 rewrite_remote，自定 tag |

AI.list 已并入 Proxy.list，QX 里原来单独引用的那条 AI（💡AI / Outer）可以删了。Proxy.list 文件头有 `# FROM AI: N rules` 一行，标着这次合并进来多少条 AI 规则。

Advertising.list 又并入了 ConnersHua 的 Tracking.list、Advertising.list 和 TG-Twilight 的 AWAvenue-Ads-Rule-QuantumultX.list，以及 Reukix/ukix Spotify.sgmodule 的 [Rule] 和 fmz200 的 Twitter.snippet（6 条 Twitter 广告域名）。文件头有 `# FROM ...: N rules` 行，标着各家合并进来多少条规则。

## QX 里改这 4 行就行

```ini
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/Apple.list, tag=🍎Apple, update-interval=-1, opt-parser=true, enabled=true
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/Advertising.list, tag=⛔BlackMatrix-Ads, force-policy=reject, update-interval=-1, opt-parser=true, enabled=true
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/Proxy.list, tag=🌐Proxy, force-policy=Outer, update-interval=-1, opt-parser=true, enabled=true
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/China.list, tag=🇨🇳China, force-policy=direct, update-interval=-1, opt-parser=true, enabled=true
```

Apple.list 必须放最上面（在 Advertising 之前），且不要 force-policy——它是混合策略的表，每条规则自带 Reject/Outer/Direct，force-policy 会把整张表强制成一个策略。代理那组写的是 Outer（Lyn 的代理策略组就叫 Outer，Proxy.list 是靠 force-policy=Outer 才走到 Outer 的，Apple.list 没有 force-policy 兜底，所以必须直接写 Outer）。Apple 的规则已从下面三张表里全部删去、不重复，抓包查 Apple 流量只看这一张表就行。

其余 filter_remote / rewrite_remote 不动。重写那行只换地址，其他不动：

```ini
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/rewrite.snippet
```

YouTube（📺YouTube）不在这个合集里，QX 里继续单独引用原来那条。Spotify（🎵Spotify）已于 2026-11-29 并进合集：分流规则（禁 QUIC + aet.spotify.com）进了 Advertising.list，重写规则（3 条 URL 拦截 + 1 条 Map Local + 7 条脚本）进了 rewrite.snippet 的 Spotify 分区，QX 里原来那条单独的 Spotify 可以删了。Instagram 2026-11-30 先并进来、当天又删掉了：它的 MITM 撞上 Instagram 的证书固定（cert pinning），i.instagram.com 的请求全是 0 字节、内容刷不出来，所以 Instagram 不走 MITM 去广告这条路，别再加。Telegram 没有去广告规则：赞助消息走 MTProto 加密通道，QX 看不到也改不了，去广告是 Premium 专属功能。

## 更新

每 48 小时（隔天早上 7:00 北京时间）由 GitHub Actions 自动拉取各家上游（Repcz/Tool、ConnersHua/RuleGo、TG-Twilight/AWAvenue-Ads-Rule、fmz200/wool_scripts、Reukix/ukix）最新版重建，有变化才提交。手动触发：Actions 页点 Run workflow。构建脚本：scripts/update_rules.py（分流）、scripts/update_rewrite.py（重写）。

重写精简的原则：只留重写规则（`... url ...`），分流规则不在此文件；只留 19 个在用 App（12306、淘宝、京东、拼多多、闲鱼、大众点评、豆瓣、高德地图、彩云天气、航旅纵横、携程、华住会、酷安、钉钉、阿里云盘、中国联通、美团、威锋、TruthSocial）+ 通用广告联盟（腾讯广告、快手联盟/优量汇/穿山甲）+ 微信公众号、微信小程序 + Spotify；Repcz/Kelee 的规则只在 fmz200 没覆盖到的接口上补充，同接口的直接跳过、不让两个脚本打架。微信小程序是他 2026-11-29 亲定加进来的（133 条，135 条里扣掉 2 条银行规则：交通银行信用卡、招商银行——银行不进主文件，招商那条已在 rewrite-banks.snippet 里）。Spotify 是他 2026-11-29 亲定并进来的（11 条：3 条 URL 拦截 + 1 条 Map Local + 7 条脚本，源头 Reukix/ukix Spotify.sgmodule；[Header Rewrite] 那条去 if-none-match 的没法并，QX 重写没有 header-del 这种写法；分流那 2 条进了 Advertising.list）。Instagram 2026-11-30 并进来当天就删了：MITM 撞上证书固定，内容刷不出来，别再加。原 fmz200 文件 7,521 行、730 个 App，精简后 497 行、387 条规则、33 个分区。MITM：文件末尾有一条 `hostname = ...` 行（180 个主机，只覆盖留下的 App），主机名一半取自各节的 `# hostname` 注释、一半从重写规则本身提取（注释漏了几个，比如 wmapi.meituan.com），和原 fmz200 文件末尾那条的写法一致；银行、券商类 App 不进这个文件（光大银行、招商银行已挪到 rewrite-banks.snippet 单独放），不做 MITM。本地规则：他 QX [rewrite_local] 里那条 Google 跳转（google.cn / g.cn 302 到 www.google.com）也并进来了，MITM 只加了他原来那一个 www.google.cn，不多加。银行合集 rewrite-banks.snippet 只有他两个银行的规则（光大 1 条、招商 2 条），用不用由他定，启用就意味着对那 4 个银行域名做 MITM。
