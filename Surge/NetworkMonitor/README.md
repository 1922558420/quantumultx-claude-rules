# Surge 网络安全与代理延迟

适用于 Surge iOS 6 / Surge Mac 6.12+。安装 URL：https://raw.githubusercontent.com/1922558420/quantumultx-claude-rules/main/Surge/NetworkMonitor/NetworkMonitor.sgmodule

## 安装
Surge → 模块 → 安装新模块 → 粘贴上面的 URL → 启用。iOS 在策略选择页、Mac 在菜单栏 Panels 查看。点刷新主动测试；600 秒只是打开页面时检查是否到期，不是后台定时任务。

## 检测方式与限制
- 默认显式使用 PROXY 策略组；没有该组时使用第一个发现的代理节点。显示所测路径，不声称代表全部流量。已知组选择 DIRECT/REJECT 时跳过出口测试。不会主动切换策略或测试直连 IP。
- ipify 的 IPv4/IPv6 HTTP 出口；地区/ASN 通过 Surge 自带数据库查询。IPv6 探测失败不证明已禁用。
- 系统 DNS 来源为 $network.dns，不等于实际 DNS。通过 dnsleak.dev 随机域名 HTTPS HEAD 触发所测路径的解析，再读取观测解析器；TLS 失败正常，不关闭验证。可能观测到远端代理 DNS；样本不完整不判定无泄漏。DNS 服务可能接收测试出口 IP、解析器 IP 及测试记录，详见 https://dnsleak.dev/privacy 。不上传账号、Cookie、设备私网地址或配置。
- WebRTC 仅从当前主 Rule 段识别显式 STUN 拒绝规则，不能证明拦截生效或 Safari/Chrome 无泄漏。浏览器真实检测：https://browserleaks.com/webrtc 。
- 延迟为通过具体节点向 https://www.gstatic.com/generate_204 发出 HTTPS HEAD 请求至响应的耗时（204 成功）；不是 ICMP Ping，也不等于 Surge 内置测试值，最多同时测试前 8 个代理节点，避免过量并发。Claude HEAD 仅检查 HTTP 可达性，403/429 等也可能出现，不能证明账户状态。
- 只使用内部只读 API 和主动 HTTP 探测，不启用外部 HTTP API、MITM 或 URL Rewrite，不修改路由，不读取账号凭据。脚本请求可在 Surge 日志中查看。

## V2.0.0
增加本地时区/UTC 偏移、脚本运行时区域语言、接口类型、蜂窝运营商、DNS 解析器地区、ECS 状态、加密 DNS 类型及证书设置、53 端口劫持、QUIC/UDP 回退、IPv6 VIF、ICMP 和 Include All Networks 的配置检查，以及 Claude/Anthropic 近期请求分流统计。所有配置检查仅代表主配置文字，不保证实际生效。ECS 仅在 DNS 服务明确返回可识别网段时显示；否则未验证。Wi-Fi 名称、BSSID、设备本地 IP 不展示或上传。历史日志只做本地聚合，不上传，不读取请求正文或凭据；仅明确记录 DIRECT 才计为直连，无法识别的策略计未知。记录不是完整审计。GPS、浏览器语言和指纹、真实 WebRTC/JA3/JA4 必须另行实测。未确认代理组最终节点时选择已知具体节点，避免不明确的直连路径。脚本更新时间间隔改为3600秒；面板刷新间隔仍为600秒。原订阅地址不变。

## V2.1.0
每项以 🟢（通过该项检查）或 🔴（未知、未通过或风险提示）显示；并不代表整体匿名或泄漏已发生。IP、DNS、ECS 按 GeoIP 或服务返回的国家代码显示旗帜，Anycast 归属不是实际机房位置。时区及语言地区与出口对照只是环境一致性提示；节点旗帜若未实测标记为名称标记。无地区意义的协议配置不添加虚构国旗。延迟超过500ms标红（性能提示）。DNS 请求使用明确 JSON Accept，失败显示 HTTP 状态；读取配置时使用 URL 查询参数及脱敏当前配置的回退接口，所有数据在本地解析，不上传配置。脚本更新采用版本化 URL，模块订阅不变。仅模拟测试，需实际 Surge 客户端验证。

## V2.2.0：Scriptable 主屏幕小组件
1. 更新原 NetworkMonitor 模块。启动 Surge、进入策略组并刷新原面板一次，写入本机快照。
2. 在 Surge 当前配置的 [General] 中添加 `http-api = YOUR_OWN_STRONG_KEY@127.0.0.1:6171`。将 YOUR_OWN_STRONG_KEY 换成自设随机强密码。若已经启用 HTTP API，修改原行即可。仅绑定本机，不开 0.0.0.0；可显式设置 http-api-web-dashboard = false、http-api-mcp = false。此 API 拥有完整控制权限，请勿分享密码。
3. 在 Scriptable 新建脚本，复制 [NetworkMonitorWidget.js](./NetworkMonitorWidget.js) 的完整内容并粘贴，命名 Surge 网络监控。运行脚本，输入 @ 前的密码，预览。
4. 长按 iOS 主屏幕 → 编辑 → 添加小组件 → Scriptable → 大号 → 添加。长按组件编辑，选择脚本 Surge 网络监控。Parameter 可设 overview（默认）、dns、protocol、nodes；建议大号组件。When Interacting 可选运行脚本。
5. 可选安装 [WidgetRefresh.sgmodule](./WidgetRefresh.sgmodule)，Surge 每15分钟尝试更新快照；系统休眠时可能错过。脚本在应用内可主动触发此 cron。若不安装，只需在 Surge 原面板刷新即可。Scriptable 请求15分钟更新，但 iOS 实际调度不保证。超过30分钟或 API 失败时标记旧数据，不把旧结果显示为实时安全状态。
缓存通过 Surge 本机 API /v1/scripting/evaluate 读取，密码仅保存在 Scriptable Keychain，不写入仓库，也不需要 MITM。返回格式兼容结构化结果和编码日志，尚需真实设备验证；若提示无可读缓存，先确认 V2.2 和面板已刷新，再检查接口是否返回脚本结果。小组件不重新探测 DNS 或 IP，只读取面板数据。原检测服务仍与之前一样。

## V2.3.0
只测速 PROXY 策略组当前选中的具体节点（递归解析手动选择组，必要时通过只读 select API 获取当前选择）；IP/DNS/Claude 主动检测也使用同一节点。无法确认、选中 DIRECT/REJECT 或自动组无明确选择时跳过，不回退到首个节点，不测试未选节点。定时刷新模块同步升级，Scriptable 自动读取新快照，无需改脚本。旧版逐节点测速说明已由本节取代。
