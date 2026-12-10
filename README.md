# HopLine API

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
- Windows 上的锁还管不到 WSL2 和虚拟机（包括 Claude 桌面版 Cowork 用的虚拟机）：它们经 WinNAT 联网，绕过了 Windows 筛选平台。VPN 正常时它们也走固定节点，VPN 断开时可能用真实 IP 连出去。

HopLine 不检查也不安装更新。内核随安装包提供，版本和 SHA-256 固定在 `scripts/upstream.json`。
