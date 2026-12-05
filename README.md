# HopLine API

| 接口 | 规范 |
| --- | --- |
| `vless://` | [XTLS 分享链接](https://github.com/XTLS/Xray-core/discussions/716) |
| `hysteria2://`、`hy2://` | [Hysteria 2 URI](https://v2.hysteria.network/docs/developers/URI-Scheme/) |
| `luibrdg://nodes/v1/<payload>` | `payload` 为 UTF-8 JSON 的 Base64URL，无填充。 |

`{"nodes":["<标准节点 URI>"],"requires":[]}`

`nodes` 至少一项，禁止嵌套。兼容新增可选字段。非空 `requires` 表示有解析器必须支持的扩展，旧版本应拒绝。破坏兼容的变更使用新路径版本。Base64URL 可直接解码，节点凭证随链接分享。
