use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
};
use url::{Host, Url};
use uuid::Uuid;

mod other;

pub const CORE_NODE: &str = "HopLineNode";
const BATCH_PREFIX: &str = "luibrdg://nodes/v1/";
pub const MAX_SHARE_BYTES: usize = 512 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub label: String,
    pub protocol: String,
    pub endpoint: String,
    pub(crate) outbound: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) standard_uri: Option<String>,
}

impl Node {
    /// The server address, when the node names an IP rather than a hostname.
    pub fn server_ip(&self) -> Option<IpAddr> {
        let server = self.outbound["server"].as_str()?;
        server.trim_matches(['[', ']']).parse().ok()
    }
}

type Query = HashMap<String, String>;

#[derive(Serialize, Deserialize)]
struct Batch {
    nodes: Vec<SharedNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    requires: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum SharedNode {
    Link(String),
    Mihomo(serde_json::Map<String, Value>),
}

const NATIVE_FEATURE: &str = "mihomo-node";

pub fn import(line: &str) -> Result<Vec<Node>> {
    let line = clean(line);
    ensure!(line.len() <= MAX_SHARE_BYTES, "链接太长");
    let Some((scheme, _)) = line.split_once("://") else {
        bail!("缺少协议前缀");
    };
    if !scheme.eq_ignore_ascii_case("luibrdg") {
        return Ok(vec![parse(line)?]);
    }
    let head = line.get(..BATCH_PREFIX.len()).unwrap_or(line);
    ensure!(
        head.eq_ignore_ascii_case(BATCH_PREFIX),
        "不支持这版 luibrdg 分享链接"
    );
    let payload = general_purpose::URL_SAFE_NO_PAD
        .decode(&line[BATCH_PREFIX.len()..])
        .context("批量链接的内容损坏")?;
    let batch: Batch = serde_json::from_slice(&payload).context("批量链接的格式不正确")?;
    ensure!(
        batch
            .requires
            .iter()
            .all(|feature| feature == NATIVE_FEATURE),
        "此链接需要较新版 HopLine"
    );
    ensure!(!batch.nodes.is_empty(), "批量链接里没有节点");
    batch
        .nodes
        .into_iter()
        .enumerate()
        .map(|(index, entry)| {
            let result = match entry {
                SharedNode::Link(link) => parse(&link),
                SharedNode::Mihomo(config)
                    if batch
                        .requires
                        .iter()
                        .any(|feature| feature == NATIVE_FEATURE) =>
                {
                    other::native_node(config)
                }
                SharedNode::Mihomo(_) => bail!("批量链接未声明 Mihomo 节点扩展"),
            };
            result.map_err(|error| anyhow::anyhow!("批量链接内第 {} 个节点 · {error:#}", index + 1))
        })
        .collect()
}

pub fn export_batch(nodes: &[&Node]) -> Result<String> {
    ensure!(!nodes.is_empty(), "请选择要分享的节点");
    let mut entries = Vec::with_capacity(nodes.len());
    let mut requires = vec![];
    for node in nodes {
        if let Some(link) = standard_uri(node)? {
            entries.push(SharedNode::Link(link));
        } else {
            let mut config = node.outbound.as_object().cloned().context("节点配置无效")?;
            config.insert("name".into(), json!(node.label));
            entries.push(SharedNode::Mihomo(config));
            if requires.is_empty() {
                requires.push(NATIVE_FEATURE.into());
            }
        }
    }
    let payload = serde_json::to_vec(&Batch {
        nodes: entries,
        requires,
    })?;
    let link = format!(
        "{BATCH_PREFIX}{}",
        general_purpose::URL_SAFE_NO_PAD.encode(payload)
    );
    ensure!(
        link.len() <= MAX_SHARE_BYTES,
        "选中的节点太多，请分批复制链接"
    );
    Ok(link)
}

pub fn parse(line: &str) -> Result<Node> {
    let line = clean(line);
    ensure!(line.len() <= 16_384, "链接太长");
    let (scheme, suffix) = line.split_once("://").context("缺少协议前缀")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "vless" | "hy2" | "hys2" | "hysteria2") {
        return other::parse_uri(&scheme, suffix);
    }
    let hysteria = scheme != "vless";
    let (authority, tail) = suffix.split_at(suffix.find(['?', '#']).unwrap_or(suffix.len()));
    let authority = if authority.contains('@') {
        authority.trim_end_matches('/').to_owned()
    } else {
        let raw = decode(authority)?;
        decode_legacy_base64(&raw)
            .or_else(|_| decode_legacy_base64(raw.trim_end_matches('/')))
            .context("链接缺少节点凭证")?
    };
    let (user, host_port) = authority.rsplit_once('@').context("链接缺少节点凭证")?;
    let (host, ports) = split_host(host_port)?;
    let (mut port, mut hopping) = parse_ports(ports, hysteria)?;
    let url = Url::parse(&format!("https://example.invalid{tail}")).context("链接参数无效")?;
    ensure!(
        matches!(url.path(), "/" | ""),
        "服务器地址后的路径应写在链接参数里"
    );
    let mut q: Query = url.query_pairs().into_owned().collect();
    normalize_params(&mut q, hysteria);
    if hysteria && let Some(value) = get(&q, "mport") {
        (port, hopping) = parse_ports(Some(value), true)?;
    }
    let endpoint = format!("{host}:{port}");
    let mut outbound = json!({
        "name": CORE_NODE,
        "type": if hysteria { "hysteria2" } else { "vless" },
        "server": host.trim_matches(['[', ']']),
        "port": port,
        "udp": true
    });
    let user = decode(user)?;
    let protocol = if hysteria {
        ensure!(!user.is_empty(), "Hysteria 2 链接缺少密码");
        outbound["password"] = json!(user);
        apply_hysteria(&mut outbound, &q, hopping.as_deref())?;
        "Hysteria 2"
    } else {
        let (uuid, encryption) = parse_vless_user(&user)?;
        if let Some(encryption) = encryption
            && encryption != "auto"
            && encryption != "none"
        {
            q.entry("encryption".into()).or_insert(encryption);
        }
        outbound["uuid"] = json!(uuid.to_string());
        apply_vless(&mut outbound, &q)?;
        "VLESS"
    };
    let label = match url.fragment() {
        Some(fragment) if !fragment.is_empty() => decode(fragment)?,
        _ => get(&q, "remarks")
            .or_else(|| get(&q, "name"))
            .unwrap_or_default()
            .to_owned(),
    };
    let label: String = label
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(100)
        .collect();
    Ok(Node {
        id: Uuid::new_v4().to_string(),
        label: if label.is_empty() {
            endpoint.clone()
        } else {
            label
        },
        protocol: protocol.into(),
        endpoint,
        outbound,
        standard_uri: None,
    })
}

fn clean(value: &str) -> &str {
    value.trim_matches(|ch: char| ch.is_whitespace() || matches!(ch, '\u{feff}' | '\u{200b}'))
}

fn decode_legacy_base64(value: &str) -> Result<String> {
    let bytes = [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(value).ok())
    .context("Base64 无效")?;
    Ok(String::from_utf8(bytes)?)
}

fn parse_vless_user(user: &str) -> Result<(Uuid, Option<String>)> {
    if let Ok(uuid) = Uuid::parse_str(user) {
        return Ok((uuid, None));
    }
    let decoded = decode_legacy_base64(user).unwrap_or_else(|_| user.to_owned());
    if let Ok(uuid) = Uuid::parse_str(&decoded) {
        return Ok((uuid, None));
    }
    let (encryption, uuid) = decoded.rsplit_once(':').context("VLESS 的 UUID 无效")?;
    Ok((
        Uuid::parse_str(uuid).context("VLESS 的 UUID 无效")?,
        Some(encryption.into()),
    ))
}

fn alias(q: &mut Query, canonical: &str, old: &str) {
    if get(q, canonical).is_none()
        && let Some(value) = get(q, old).map(str::to_owned)
    {
        q.insert(canonical.into(), value);
    }
}

fn normalize_params(q: &mut Query, hysteria: bool) {
    alias(q, "sni", "peer");
    if hysteria {
        alias(q, "obfs-password", "obfsParam");
        return;
    }
    alias(q, "fp", "fingerprint");
    alias(q, "pbk", "publicKey");
    alias(q, "sid", "shortId");
    alias(q, "host", "obfsParam");
    alias(q, "type", "obfs");
    if let Some(kind) = get(q, "type") {
        let transport = match kind {
            "websocket" => "ws",
            "none" | "plain" => "tcp",
            "http-upgrade" => "httpupgrade",
            _ => kind,
        }
        .to_owned();
        q.insert("type".into(), transport);
    }
    if get(q, "security").is_none() {
        let security = if get(q, "pbk").is_some() {
            "reality"
        } else if matches!(get(q, "tls"), Some("1" | "true" | "tls"))
            || matches!(get(q, "xtls"), Some("1" | "2"))
        {
            "tls"
        } else {
            "none"
        };
        q.insert("security".into(), security.into());
    }
    if get(q, "flow").is_none() {
        match get(q, "xtls") {
            Some("1") => {
                q.insert("flow".into(), "xtls-rprx-direct".into());
            }
            Some("2") => {
                q.insert("flow".into(), "xtls-rprx-vision".into());
            }
            _ => {}
        }
    }
    if get(q, "type") == Some("grpc") {
        alias(q, "serviceName", "path");
        alias(q, "serviceName", "obfsParam");
        if let Some(service) = get(q, "serviceName")
            .and_then(|name| name.strip_prefix('/'))
            .map(str::to_owned)
        {
            q.insert("serviceName".into(), service);
        }
    }
}

pub fn export(node: &Node) -> Result<String> {
    match standard_uri(node)? {
        Some(link) => Ok(link),
        None => export_batch(&[node]),
    }
}

fn standard_uri(node: &Node) -> Result<Option<String>> {
    if let Some(link) = &node.standard_uri {
        return Ok(Some(link.clone()));
    }
    if !matches!(node.outbound["type"].as_str(), Some("vless" | "hysteria2")) {
        return Ok(None);
    }
    let link = vless_or_hysteria_uri(node)?;
    let parsed = parse(&link)?;
    // Native nodes may contain fields unavailable in standard URIs.
    let equivalent = node.outbound.as_object().is_some_and(|fields| {
        fields
            .iter()
            .all(|(key, value)| parsed.outbound.get(key) == Some(value))
    });
    Ok(equivalent.then_some(link))
}

fn vless_or_hysteria_uri(node: &Node) -> Result<String> {
    let out = &node.outbound;
    let host = out["server"].as_str().context("节点缺少服务器地址")?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    };
    let port = out["port"].as_u64().context("节点缺少端口")?;
    let mut q = Vec::<(&str, String)>::new();
    let (scheme, user, ports) = if out["type"] == "vless" {
        let network = out["network"].as_str().unwrap_or("tcp");
        let reality = out["reality-opts"].is_object();
        let tls = out["tls"] == true;
        let upgrade = out["ws-opts"]["v2ray-http-upgrade"] == true;
        let security = if reality {
            "reality"
        } else if tls {
            "tls"
        } else {
            "none"
        };
        q.extend([
            (
                "encryption",
                out["encryption"].as_str().unwrap_or("none").into(),
            ),
            ("type", if upgrade { "httpupgrade" } else { network }.into()),
            ("security", security.into()),
        ]);
        for (key, value) in [
            ("sni", &out["servername"]),
            ("fp", &out["client-fingerprint"]),
            ("flow", &out["flow"]),
            ("packetEncoding", &out["packet-encoding"]),
            ("pbk", &out["reality-opts"]["public-key"]),
            ("sid", &out["reality-opts"]["short-id"]),
            ("eh", &out["ws-opts"]["early-data-header-name"]),
            ("serviceName", &out["grpc-opts"]["grpc-service-name"]),
            ("mode", &out["xhttp-opts"]["mode"]),
        ] {
            push_param(&mut q, key, value);
        }
        let opts = &out[format!("{network}-opts")];
        push_param(&mut q, "path", &opts["path"]);
        push_param(
            &mut q,
            "host",
            if network == "ws" {
                &opts["headers"]["Host"]
            } else {
                &opts["host"]
            },
        );
        if let Some(count) = out["ws-opts"]["max-early-data"].as_u64() {
            q.push(("ed", count.to_string()));
        }
        if let Some(alpn) = out["alpn"].as_array() {
            q.push((
                "alpn",
                alpn.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(","),
            ));
        }
        if out["skip-cert-verify"] == true {
            q.push(("allowInsecure", "1".into()));
        }
        (
            "vless",
            out["uuid"].as_str().context("节点缺少 UUID")?.to_owned(),
            port.to_string(),
        )
    } else {
        for (key, value) in [
            ("sni", &out["sni"]),
            ("obfs", &out["obfs"]),
            ("obfs-password", &out["obfs-password"]),
            ("pinSHA256", &out["fingerprint"]),
        ] {
            push_param(&mut q, key, value);
        }
        if out["skip-cert-verify"] == true {
            q.push(("insecure", "1".into()));
        }
        let password = out["password"].as_str().context("节点缺少密码")?;
        let ports = out["ports"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| port.to_string());
        (
            "hysteria2",
            utf8_percent_encode(password, NON_ALPHANUMERIC).to_string(),
            ports,
        )
    };
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(q)
        .finish();
    let query = if query.is_empty() {
        query
    } else {
        format!("?{query}")
    };
    let label = utf8_percent_encode(&node.label, NON_ALPHANUMERIC);
    let slash = if scheme == "hysteria2" && !query.is_empty() {
        "/"
    } else {
        ""
    };
    Ok(format!(
        "{scheme}://{user}@{host}:{ports}{slash}{query}#{label}"
    ))
}

pub fn import_text(text: &str) -> Result<Vec<Node>> {
    let text = clean(text);
    ensure!(
        !text.is_empty() && text.len() <= MAX_SHARE_BYTES,
        "请输入节点链接或 Mihomo 节点配置"
    );
    let is_uri = |line: &str| {
        clean(line).split_once("://").is_some_and(|(scheme, _)| {
            !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        })
    };
    if text
        .lines()
        .find(|line| !clean(line).is_empty())
        .is_some_and(is_uri)
    {
        let mut nodes = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if !clean(line).is_empty() {
                nodes.extend(
                    import(line)
                        .map_err(|error| anyhow::anyhow!("第 {} 行 · {error:#}", index + 1))?,
                );
            }
        }
        Ok(nodes)
    } else {
        other::native_text(text)
    }
}

fn push_param(q: &mut Vec<(&'static str, String)>, key: &'static str, value: &Value) {
    if let Some(value) = value.as_str().filter(|v| !v.is_empty()) {
        q.push((key, value.into()));
    }
}

fn split_host(value: &str) -> Result<(String, Option<&str>)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (ip, rest) = rest.split_once(']').context("IPv6 地址缺少右方括号")?;
        let ip = ip.parse::<Ipv6Addr>().context("IPv6 地址无效")?;
        return Ok((
            format!("[{ip}]"),
            if rest.is_empty() {
                None
            } else {
                Some(rest.strip_prefix(':').context("端口格式无效")?)
            },
        ));
    }
    let (host, ports) = value
        .split_once(':')
        .map_or((value, None), |(h, p)| (h, Some(p)));
    ensure!(
        !host.is_empty() && !host.contains(['%', '\\', '[', ']', '@']),
        "服务器地址无效"
    );
    let host = Host::parse(host).context("服务器地址无效")?.to_string();
    Ok((host, ports))
}

fn parse_ports(raw: Option<&str>, hysteria: bool) -> Result<(u16, Option<String>)> {
    let parse_port = |value: &str| -> Result<u16> {
        let port: u16 = value.parse().context("端口无效")?;
        ensure!(port > 0, "端口必须大于零");
        Ok(port)
    };
    let Some(raw) = raw else {
        ensure!(hysteria, "VLESS 链接缺少端口");
        return Ok((443, None));
    };
    if let Ok(port) = parse_port(raw) {
        return Ok((port, None));
    }
    ensure!(hysteria, "VLESS 端口无效");
    let mut primary = None;
    for part in raw.split(',') {
        let (start, end) = part.split_once(['-', ':']).unwrap_or((part, part));
        let start = parse_port(start)?;
        let end = parse_port(end)?;
        ensure!(end >= start, "跳跃端口范围无效");
        primary.get_or_insert(start);
    }
    Ok((primary.context("缺少端口")?, Some(raw.replace(':', "-"))))
}

fn decode(text: &str) -> Result<String> {
    Ok(percent_decode_str(text)
        .decode_utf8()
        .context("链接含无效 UTF-8")?
        .into_owned())
}

fn get<'a>(q: &'a Query, key: &str) -> Option<&'a str> {
    q.get(key)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
}

fn copy(out: &mut Value, q: &Query, source: &str, target: &str) {
    if let Some(value) = get(q, source) {
        out[target] = json!(value);
    }
}

fn insecure(q: &Query) -> bool {
    ["insecure", "allowInsecure", "skip-cert-verify"]
        .into_iter()
        .filter_map(|key| get(q, key))
        .any(|value| matches!(value, "1" | "true"))
}

fn apply_hysteria(out: &mut Value, q: &Query, hopping: Option<&str>) -> Result<()> {
    if let Some(ports) = hopping {
        out["ports"] = json!(ports);
    }
    copy(out, q, "sni", "sni");
    copy(out, q, "pinSHA256", "fingerprint");
    if let Some(obfs) = get(q, "obfs").filter(|obfs| *obfs != "none") {
        ensure!(obfs == "salamander", "不支持这类 Hysteria 2 混淆");
        out["obfs"] = json!(obfs);
        out["obfs-password"] = json!(get(q, "obfs-password").context("缺少混淆密码")?);
    }
    out["skip-cert-verify"] = json!(insecure(q));
    Ok(())
}

fn apply_vless(out: &mut Value, q: &Query) -> Result<()> {
    let security = get(q, "security").unwrap_or("none");
    ensure!(
        matches!(security, "none" | "tls" | "reality"),
        "不支持这类 VLESS 安全层"
    );
    out["tls"] = json!(security != "none");
    for (source, dest) in [
        ("sni", "servername"),
        ("fp", "client-fingerprint"),
        ("flow", "flow"),
        ("encryption", "encryption"),
        ("packetEncoding", "packet-encoding"),
    ] {
        if source != "encryption" || get(q, "encryption") != Some("none") {
            copy(out, q, source, dest);
        }
    }
    if security == "tls" {
        out["skip-cert-verify"] = json!(insecure(q));
    }
    if let Some(alpn) = get(q, "alpn") {
        out["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
    }
    if security == "reality" {
        let key = get(q, "pbk")
            .or_else(|| get(q, "password"))
            .context("REALITY 链接缺少公钥")?;
        ensure!(get(q, "sni").is_some(), "REALITY 链接缺少 SNI");
        out["reality-opts"] = json!({
            "public-key": key,
            "short-id": get(q, "sid").unwrap_or_default()
        });
        if get(q, "fp").is_none() {
            out["client-fingerprint"] = json!("chrome");
        }
    }
    let host = get(q, "host");
    let path = get(q, "path").unwrap_or("/");
    let network = get(q, "type").unwrap_or("tcp");
    match network {
        "tcp" | "raw" => {
            ensure!(
                matches!(get(q, "headerType"), None | Some("none")),
                "暂不支持 TCP 头部伪装"
            );
        }
        "ws" | "httpupgrade" => {
            out["network"] = json!("ws");
            let mut options = json!({"path": path});
            if let Some(host) = host {
                options["headers"] = json!({"Host": host});
            }
            if network == "httpupgrade" {
                options["v2ray-http-upgrade"] = json!(true);
            }
            if let Some(count) = get(q, "ed") {
                options["max-early-data"] =
                    json!(count.parse::<u16>().context("早期数据长度无效")?);
                options["early-data-header-name"] =
                    json!(get(q, "eh").unwrap_or("Sec-WebSocket-Protocol"));
            }
            out["ws-opts"] = options;
        }
        "grpc" => {
            out["network"] = json!("grpc");
            out["grpc-opts"] = json!({
                "grpc-service-name": get(q, "serviceName").unwrap_or_default()
            });
            ensure!(get(q, "mode") != Some("multi"), "暂不支持 gRPC multi 模式");
        }
        "xhttp" | "splithttp" => {
            let mode = get(q, "mode").unwrap_or("auto");
            ensure!(
                matches!(mode, "auto" | "packet-up" | "stream-up" | "stream-one"),
                "不支持这类 XHTTP 模式"
            );
            ensure!(
                matches!(get(q, "extra"), None | Some("{}")),
                "暂不支持含自定义 extra 参数的 XHTTP 链接"
            );
            out["network"] = json!("xhttp");
            out["xhttp-opts"] = json!({"path": path, "mode": mode});
            if let Some(host) = host {
                out["xhttp-opts"]["host"] = json!(host);
            }
        }
        other => bail!(
            "不支持 VLESS 传输类型 {}",
            other.chars().take(24).collect::<String>()
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_and_invalid_input() {
        let node = parse("vless://c5515518-ced0-4489-a2e3-6e5ffd6dc372@[::1]:443?security=reality&sni=example.org&pbk=example&type=tcp#%E6%B5%8B%E8%AF%95").unwrap();
        assert_eq!(node.label, "测试");
        assert_eq!(node.outbound["server"], "::1");
        assert_eq!(node.outbound["reality-opts"]["public-key"], "example");
        let node = parse(
            "hys2://foo%3Abar@example.org:443,5000-5100/?obfs=salamander&obfs-password=secret#Test",
        )
        .unwrap();
        assert_eq!(node.outbound["password"], "foo:bar");
        assert_eq!(node.outbound["ports"], "443,5000-5100");
        assert!(parse("hy2://secret@example.org:0").is_err());
        assert!(parse("https://example.org/sub").is_err());
    }

    #[test]
    fn shadowrocket_aliases_round_trip_as_standard_links() {
        let authority = general_purpose::STANDARD
            .encode("auto:c5515518-ced0-4489-a2e3-6e5ffd6dc372@host.example:443");
        let link = format!(
            "\u{feff}vless://{authority}?obfs=websocket&obfsParam=web.example&path=%2Fproxy&peer=tls.example&tls=1&remarks=%E6%B5%8B%E8%AF%95"
        );
        let node = parse(&link).unwrap();
        assert_eq!(node.outbound["ws-opts"]["headers"]["Host"], "web.example");
        assert_eq!(node.outbound["servername"], "tls.example");
        assert_eq!(node.label, "测试");
        let canonical = export(&node).unwrap();
        assert!(canonical.starts_with("vless://c5515518-ced0-4489-a2e3-6e5ffd6dc372@"));
        assert_eq!(parse(&canonical).unwrap().outbound, node.outbound);
        let hy = parse("hys2://p%40s%3Aword@[::1]:443?mport=5000-6000&obfs=salamander&obfsParam=secret&peer=example.org&insecure=1#Local").unwrap();
        let canonical = export(&hy).unwrap();
        assert!(canonical.starts_with("hysteria2://p%40s%3Aword@[::1]:5000-6000/"));
        assert_eq!(parse(&canonical).unwrap().outbound, hy.outbound);
    }

    #[test]
    fn batch_round_trip_and_version_handling() {
        let first = parse("hy2://secret@example.org:443#first").unwrap();
        let second = parse("hy2://other@example.org:443#second").unwrap();
        let link = export_batch(&[&first, &second]).unwrap();
        assert!(link.starts_with(BATCH_PREFIX));
        let decoded = import(&link).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].outbound, first.outbound);
        assert_eq!(decoded[1].label, "second");
        assert_eq!(import(&export_batch(&[&first]).unwrap()).unwrap().len(), 1);
        assert!(import(&link.replacen("/v1/", "/v2/", 1)).is_err());
        let extra = json!({"nodes":[export(&first).unwrap()],"optional":{"label":"test"}});
        let optional = format!(
            "{BATCH_PREFIX}{}",
            general_purpose::URL_SAFE_NO_PAD.encode(extra.to_string())
        );
        assert!(import(&optional).is_ok());
        let unsupported = json!({"nodes":[export(&first).unwrap()],"requires":["future-type"]});
        let required = format!(
            "{BATCH_PREFIX}{}",
            general_purpose::URL_SAFE_NO_PAD.encode(unsupported.to_string())
        );
        assert!(import(&required).is_err());
        let nested = format!(
            "{BATCH_PREFIX}{}",
            general_purpose::URL_SAFE_NO_PAD.encode(json!({"nodes":[link]}).to_string())
        );
        assert!(import(&nested).is_err());
    }
}
