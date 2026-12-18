# HopLine

## 切换内核 · v0.3.0

在「设置 → 首选内核」选择 **Mihomo** 或 **Xray-core**。升级后默认使用 Mihomo。切换不改写节点，无需重新导入。已连接时，切换实际内核会短暂断开并重新连接。连接页显示运行中的内核，切换失败时可选回原内核。

- 系统代理下，Xray-core 支持常用 VLESS（含 TLS、REALITY、WS、HTTPUpgrade、gRPC、XHTTP）、VMess、Trojan、Hysteria 2、部分 Shadowsocks AEAD、HTTP 和 SOCKS5 节点。分流支持全局、代理海外、代理大陆和代理 GFW。两套内核的初始规则来自同一份固定版本的数据。Xray 使用随包列表，Mihomo 沿用原有规则缓存与更新逻辑，两者的 DNS 和规则匹配结果可能有差异。
- TUN、Claude 模式、其他协议或未适配的选项（如跳端口、插件、跳过证书验证）使用 Mihomo，保留首选项。切回兼容的系统代理节点后自动使用 Xray-core。Claude 模式锁定期间禁止切换，需先正常解锁。
- 两个内核随包提供，客户端一次仅使用一个。Xray 切换节点或分流时会重启内核。Xray 的节点测试经独立的本机 HTTP 入口强制走代理，检查 www.gstatic.com 的 204 响应。

## HopLine API

| 接口 | 规范 |
| --- | --- |
| `vless://` | [XTLS 分享链接](https://github.com/XTLS/Xray-core/discussions/716) |
| `hysteria2://`、`hy2://` | [Hysteria 2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/) |
| Mihomo YAML / JSON | [独立节点](https://wiki.metacubex.one/config/proxies/)，接受单个对象、列表或 `proxies` 列表。 |
| `luibrdg://nodes/v1/<payload>` | `payload` 为 UTF-8 JSON 的 Base64URL，无填充。 |

`{"nodes":["<标准节点 URI>"],"requires":[]}`

`nodes` 至少一项，禁止嵌套。`requires: ["mihomo-node"]` 允许 `nodes` 含 Mihomo 节点对象。解析器忽略未知可选字段，遇到未知 `requires` 时拒绝导入。破坏兼容的变更使用新路径版本。Base64URL 可直接解码，节点凭证随链接分享。

## Claude 模式（macOS、Windows）

在「设置」里选好 Claude 固定节点，之后主界面一键开启 TUN、全局和防火墙锁，只需授权一次。没选之前，界面和普通模式一样。

- 锁开着时，流量只能经固定节点出去，VPN 断了就断网。杀掉窗口不影响 VPN。
- 关闭前要先退出 Claude，再通过系统的管理员验证（macOS 输入密码，Windows 确认 UAC）。重启电脑会解锁。
- 固定节点的地址必须是 IP，不能是域名。
- Windows 上第一次开启时，HopLine 会把自己装进 `C:\Program Files\HopLine`，之后的管理员操作只运行这一份，普通权限改不了它。
- Windows 上的锁也管住 WSL2：VPN 断开时它连不出去，开着时也不能直接查局域网里的 DNS。Claude 桌面版 Cowork 的虚拟机经主机上的 `cowork-svc.exe` 联网，本来就在锁里。其他 Hyper-V 虚拟机断网时同样连不出去，但能查局域网 DNS；桥接到物理网卡的虚拟机（Hyper-V 外部交换机、VMware、VirtualBox 桥接）管不到。
- Windows 上开锁期间，HopLine 还会改两处系统设置，关闭 Claude 模式时会自动撤掉：
  - 路由表里四条指向回环网卡的路由（`0.0.0.0/1`、`128.0.0.0/1`、`::/1`、`8000::/1`），重启后消失；
  - Hyper-V 防火墙里的两条规则 `HopLine-ClaudeMode-WSL-DNS-TCP`、`-UDP`，重启后仍在。

  如果没解锁就删掉了 HopLine，用管理员 PowerShell 运行 `Remove-NetFirewallHyperVRule -Name 'HopLine-*'` 删掉规则，再重启电脑。

HopLine 不检查也不安装更新。内核随安装包提供，版本和 SHA-256 固定在 `scripts/upstream.json`。
