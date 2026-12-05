# HopLine API

| 接口 | 规范 |
| --- | --- |
| `vless://` | [XTLS 分享链接](https://github.com/XTLS/Xray-core/discussions/716) |
| `hysteria2://`、`hy2://` | [Hysteria 2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/) |
| Mihomo YAML / JSON | [独立节点](https://wiki.metacubex.one/config/proxies/)，接受单个对象、列表或 `proxies` 列表。 |
| `luibrdg://nodes/v1/<payload>` | `payload` 为 UTF-8 JSON 的 Base64URL，无填充。 |

`{"nodes":["<标准节点 URI>"],"requires":[]}`

`nodes` 至少一项，禁止嵌套。`requires: ["mihomo-node"]` 允许 `nodes` 含 Mihomo 节点对象。解析器忽略未知可选字段，遇到未知 `requires` 时拒绝导入。破坏兼容的变更使用新路径版本。Base64URL 可直接解码，节点凭证随链接分享。
