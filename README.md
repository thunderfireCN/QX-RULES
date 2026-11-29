# QX-RULES

自用的 Quantumult X 分流规则库：3 个列表，源头是 Repcz/Tool，每天自动同步更新。合并去重之后，还会去掉被其它规则完全覆盖的冗余规则（子域名被父后缀覆盖、被关键词覆盖、IP 被更大网段覆盖），拦截范围不变，只留最精炼的集合。

## 文件

| 文件 | 内容 | QX 里对应的 tag / 策略 |
|---|---|---|
| Advertising.list | Repcz 五个去广告列表 + ConnersHua Tracking / Advertising + AWAvenue 合并去重 | ⛔BlackMatrix-Ads / reject |
| Proxy.list | Repcz Proxy + ProxyMedia + ProxyGFW + ConnersHua AI.list 合并 | 🌐Proxy / Outer |
| ChinaMax_No_IPv6.list | ChinaDomain + ChinaIP + ChinaASN 合并，不含 IPv6 | 🇨🇳China / direct |

AI.list 已并入 Proxy.list，QX 里原来单独引用的那条 AI（💡AI / Outer）可以删了。Proxy.list 文件头有 `# FROM AI: N rules` 一行，标着这次合并进来多少条 AI 规则。

Advertising.list 又并入了 ConnersHua 的 Tracking.list、Advertising.list 和 TG-Twilight 的 AWAvenue-Ads-Rule-QuantumultX.list。文件头有 `# FROM Tracking / Advertising / AWAvenue: N rules` 三行，标着各家合并进来多少条规则。

## QX 里改这 3 行就行

```ini
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/Advertising.list, tag=⛔BlackMatrix-Ads, force-policy=reject, update-interval=-1, opt-parser=true, enabled=true
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/Proxy.list, tag=🌐Proxy, force-policy=Outer, update-interval=-1, opt-parser=true, enabled=true
https://raw.githubusercontent.com/thunderfireCN/QX-RULES/main/ChinaMax_No_IPv6.list, tag=🇨🇳China, force-policy=direct, update-interval=-1, opt-parser=true, enabled=true
```

其余 filter_remote / rewrite_remote 不动。

## 更新

每天北京时间 11:00 由 GitHub Actions 自动拉取各家上游（Repcz/Tool、ConnersHua/RuleGo、TG-Twilight/AWAvenue-Ads-Rule）最新版重建，有变化才提交。手动触发：Actions 页点 Run workflow。构建脚本：scripts/update_rules.py。
