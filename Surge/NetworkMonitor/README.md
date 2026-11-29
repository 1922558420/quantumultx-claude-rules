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
