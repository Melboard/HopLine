use super::*;
use serde_json::Map;

// Standalone outbound adapters in the bundled Mihomo version. Policy
// pseudo-adapters and peer-overlay networks are not standalone proxy nodes.
const ADAPTERS: &[&str] = &[
    "ss",
    "ssr",
    "socks5",
    "http",
    "vmess",
    "vless",
    "snell",
    "trojan",
    "hysteria",
    "hysteria2",
    "wireguard",
    "tuic",
    "shadowquic",
    "gost-relay",
    "ssh",
    "mieru",
    "anytls",
    "sudoku",
    "masque",
    "trusttunnel",
    "openvpn",
];

pub(super) fn native_text(text: &str) -> Result<Vec<Node>> {
    let value: Value = serde_saphyr::from_str(text)
        .map_err(|_| anyhow::anyhow!("无法解析 Mihomo 节点配置，请粘贴节点对象或 proxies 列表"))?;
    let entries = match value {
        Value::Array(entries) => entries,
        Value::Object(mut object) if object.contains_key("proxies") => {
            match object.remove("proxies") {
                Some(Value::Array(entries)) => entries,
                _ => bail!("Mihomo 配置的 proxies 应为节点列表"),
            }
        }
        Value::Object(object) => vec![Value::Object(object)],
        _ => bail!("请输入节点链接或 Mihomo 节点配置"),
    };
    ensure!(!entries.is_empty(), "配置中没有节点");
    entries
        .into_iter()
        .enumerate()
        .map(|(index, entry)| {
            let Value::Object(entry) = entry else {
                bail!("第 {} 个节点应为 Mihomo 节点对象", index + 1);
            };
            native_node(entry)
                .map_err(|error| anyhow::anyhow!("第 {} 个节点 · {error:#}", index + 1))
        })
        .collect()
}

pub(super) fn native_node(mut config: Map<String, Value>) -> Result<Node> {
    let kind = config
        .get("type")
        .and_then(Value::as_str)
        .context("缺少节点 type")?
        .to_ascii_lowercase();
    ensure!(
        ADAPTERS.contains(&kind.as_str()),
        "Mihomo 不支持这类独立节点"
    );
    ensure!(
        config
            .get("dialer-proxy")
            .is_none_or(|v| v.is_null() || v == ""),
        "请使用无需前置代理的节点配置"
    );
    config.remove("dialer-proxy");
    let label = config
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let endpoint = format_endpoint(config.get("server"), config.get("port"));
    config.insert("name".into(), json!(CORE_NODE));
    config.insert("type".into(), json!(kind));
    Ok(node(Value::Object(config), &kind, endpoint, &label, None))
}

pub(super) fn parse_uri(scheme: &str, suffix: &str) -> Result<Node> {
    let (raw, tail) = suffix.split_at(suffix.find(['?', '#']).unwrap_or(suffix.len()));
    let url = Url::parse(&format!("https://example.invalid{tail}")).context("节点参数无效")?;
    let mut q: Query = url.query_pairs().into_owned().collect();
    let label = url
        .fragment()
        .filter(|value| !value.is_empty())
        .map(decode)
        .transpose()?
        .or_else(|| get(&q, "remarks").map(str::to_owned))
        .unwrap_or_default();
    if scheme == "vmess" {
        return vmess(raw, &label);
    }
    if scheme == "ssr" {
        return ssr(suffix);
    }
    let kind = match scheme {
        "ss" | "trojan" | "anytls" | "hysteria" | "tuic" | "ssh" => scheme,
        "socks" | "socks5" => "socks5",
        "http" | "https" => "http",
        _ => bail!("此类分享链接请改用 Mihomo 节点配置"),
    };
    let raw = raw.trim_end_matches('/');
    let expanded = if kind == "ss" && !raw.contains('@') {
        decode_legacy_base64(&decode(raw)?)?
    } else {
        raw.to_owned()
    };
    let (credentials, address) = expanded.rsplit_once('@').unwrap_or(("", &expanded));
    let (host, port) = split_host(address)?;
    let (port, hopping) = parse_ports(port, kind == "hysteria")?;
    let endpoint = format!("{host}:{port}");
    let mut out = json!({
        "name":CORE_NODE,"type":kind,"server":host.trim_matches(['[', ']']),"port":port,
    });
    let credentials = decode(credentials)?;
    let canonical = match kind {
        "ss" => shadowsocks(&mut out, &credentials, &q, &endpoint, &label)?,
        "trojan" | "anytls" => {
            ensure!(!credentials.is_empty(), "缺少节点密码");
            normalize_params(&mut q, false);
            let security = q.entry("security".into()).or_default();
            if security == "none" {
                *security = "tls".into();
            }
            if kind == "trojan" {
                ensure!(
                    matches!(get(&q, "type"), None | Some("tcp" | "ws" | "grpc")),
                    "此 Trojan 传输请改用 Mihomo 节点配置"
                );
                apply_vless(&mut out, &q)?;
                out.as_object_mut().expect("node").remove("tls");
                if let Some(servername) = out.as_object_mut().expect("node").remove("servername") {
                    out["sni"] = servername;
                }
            } else {
                tls(&mut out, &q);
            }
            out["password"] = json!(&credentials);
            out["udp"] = json!(true);
            uri(scheme, &credentials, &endpoint, query(&q), &label)
        }
        "socks5" | "http" | "ssh" => {
            if !credentials.is_empty() {
                let (username, password) =
                    credentials.split_once(':').unwrap_or((&credentials, ""));
                out["username"] = json!(username);
                out["password"] = json!(password);
            }
            if kind == "socks5" {
                out["udp"] = json!(true);
            }
            if scheme == "https" || get(&q, "tls") == Some("1") {
                out["tls"] = json!(true);
                tls(&mut out, &q);
            }
            let password = out["password"].as_str().unwrap_or_default();
            let username = out["username"].as_str().unwrap_or_default();
            let user = if credentials.is_empty() {
                String::new()
            } else {
                format!("{}:{}", escape(username), escape(password))
            };
            format_uri(scheme, &user, &endpoint, query(&q), &label)
        }
        "hysteria" => {
            out["auth-str"] = json!(get(&q, "auth").unwrap_or(&credentials));
            out["protocol"] = json!(get(&q, "protocol").unwrap_or("udp"));
            out["up"] = json!(format!(
                "{} Mbps",
                get(&q, "upmbps")
                    .unwrap_or("100")
                    .parse::<u32>()
                    .context("上行速率无效")?
            ));
            out["down"] = json!(format!(
                "{} Mbps",
                get(&q, "downmbps")
                    .unwrap_or("100")
                    .parse::<u32>()
                    .context("下行速率无效")?
            ));
            if get(&q, "obfs") == Some("xplus") {
                copy(&mut out, &q, "obfsParam", "obfs");
            }
            tls(&mut out, &q);
            if let Some(ports) = hopping {
                out["ports"] = json!(ports);
            }
            format_uri(scheme, &escape(&credentials), address, query(&q), &label)
        }
        "tuic" => {
            if let Some((uuid, password)) = credentials.split_once(':') {
                out["uuid"] = json!(
                    Uuid::parse_str(uuid)
                        .context("TUIC 的 UUID 无效")?
                        .to_string()
                );
                out["password"] = json!(password);
            } else {
                ensure!(!credentials.is_empty(), "缺少 TUIC 凭证");
                out["token"] = json!(&credentials);
            }
            tls(&mut out, &q);
            for (from, to) in [
                ("congestion_control", "congestion-controller"),
                ("udp_relay_mode", "udp-relay-mode"),
            ] {
                copy(&mut out, &q, from, to);
            }
            let raw_user = credentials.split_once(':').map_or_else(
                || escape(&credentials),
                |(id, password)| format!("{id}:{}", escape(password)),
            );
            format_uri(scheme, &raw_user, &endpoint, query(&q), &label)
        }
        _ => unreachable!(),
    };
    Ok(node(out, kind, endpoint, &label, Some(canonical)))
}

fn vmess(raw: &str, label: &str) -> Result<Node> {
    let decoded = decode_legacy_base64(&decode(raw)?)?;
    let data: Value = serde_json::from_str(&decoded).context("VMess 链接应包含节点 JSON")?;
    let host = data["add"].as_str().context("VMess 链接缺少服务器地址")?;
    let (host, _) = split_host(host)?;
    let port = int(&data["port"])
        .filter(|p| (1..=65_535).contains(p))
        .context("VMess 端口无效")?;
    let uuid = Uuid::parse_str(data["id"].as_str().context("VMess 链接缺少 UUID")?)
        .context("VMess 的 UUID 无效")?;
    let mut q = Query::new();
    for (key, from) in [
        ("host", "host"),
        ("path", "path"),
        ("sni", "sni"),
        ("alpn", "alpn"),
        ("fp", "fp"),
    ] {
        if let Some(value) = data[from].as_str().filter(|value| !value.is_empty()) {
            q.insert(key.into(), value.into());
        }
    }
    let network = data["net"].as_str().unwrap_or("tcp");
    let tls = data["tls"] == "tls" || data["tls"] == true;
    q.insert("security".into(), if tls { "tls" } else { "none" }.into());
    let mut out = json!({
        "name": CORE_NODE, "type":"vmess", "server":host.trim_matches(['[',']']), "port":port,
        "uuid":uuid.to_string(), "alterId":int(&data["aid"]).unwrap_or(0),
        "cipher":data["scy"].as_str().filter(|v| !v.is_empty()).unwrap_or("auto"), "udp":true,
    });
    match network {
        "h2" | "http" => {
            apply_vless(&mut out, &q)?;
            out["network"] = json!(network);
            let path = get(&q, "path").unwrap_or("/");
            let hosts: Vec<_> = get(&q, "host")
                .unwrap_or_default()
                .split(',')
                .filter(|s| !s.is_empty())
                .collect();
            out[format!("{network}-opts")] = if network == "http" {
                json!({"path":[path],"headers":{"Host":hosts}})
            } else {
                json!({"path":path,"host":hosts})
            };
        }
        "tcp" | "ws" | "grpc" => {
            if network == "tcp"
                && data["type"]
                    .as_str()
                    .is_some_and(|value| !matches!(value, "" | "none"))
            {
                bail!("此 VMess 传输请改用 Mihomo 节点配置");
            }
            q.insert("type".into(), network.into());
            if network == "grpc"
                && let Some(name) = get(&q, "path").map(str::to_owned)
            {
                q.insert(
                    "serviceName".into(),
                    name.trim_start_matches('/').to_owned(),
                );
            }
            apply_vless(&mut out, &q)?;
        }
        _ => bail!("此 VMess 传输请改用 Mihomo 节点配置"),
    }
    let endpoint = format!("{host}:{port}");
    let label = if label.is_empty() {
        data["ps"].as_str().unwrap_or_default()
    } else {
        label
    }
    .to_owned();
    let mut share = data;
    share["ps"] = json!(label);
    let link = format!(
        "vmess://{}",
        general_purpose::STANDARD.encode(share.to_string())
    );
    Ok(node(out, "vmess", endpoint, &label, Some(link)))
}

fn shadowsocks(
    out: &mut Value,
    user: &str,
    q: &Query,
    endpoint: &str,
    label: &str,
) -> Result<String> {
    let user = if user.contains(':') {
        user.to_owned()
    } else {
        decode_legacy_base64(user)?
    };
    let (cipher, password) = user
        .split_once(':')
        .context("Shadowsocks 缺少密码或加密方法")?;
    ensure!(
        !cipher.is_empty() && !password.is_empty(),
        "Shadowsocks 缺少密码或加密方法"
    );
    out["cipher"] = json!(cipher);
    out["password"] = json!(password);
    out["udp"] = json!(true);
    if let Some(plugin) = get(q, "plugin") {
        let mut parts = plugin.split(';');
        let name = match parts.next() {
            Some("obfs-local" | "simple-obfs" | "obfs") => "obfs",
            Some("v2ray-plugin") => "v2ray-plugin",
            _ => bail!("此 Shadowsocks 插件请改用 Mihomo 节点配置"),
        };
        let mut opts = json!({});
        for option in parts {
            if let Some((key, value)) = option.split_once('=') {
                let key = match key {
                    "obfs" => "mode",
                    "obfs-host" => "host",
                    other => other,
                };
                opts[key] = json!(value);
            } else if !option.is_empty() {
                opts[option] = json!(true);
            }
        }
        out["plugin"] = json!(name);
        out["plugin-opts"] = opts;
    }
    Ok(format_uri(
        "ss",
        &general_purpose::URL_SAFE_NO_PAD.encode(user),
        endpoint,
        query(q),
        label,
    ))
}

fn ssr(raw: &str) -> Result<Node> {
    let content = decode_legacy_base64(raw.trim_end_matches('/'))?;
    let (main, trailing) = content.split_once("/?").unwrap_or((&content, ""));
    let fields: Vec<_> = main.rsplitn(6, ':').collect();
    ensure!(fields.len() == 6, "ShadowsocksR 节点格式无效");
    let (host, _) = split_host(fields[5])?;
    let (port, _) = parse_ports(Some(fields[4]), false)?;
    let q: Query = url::form_urlencoded::parse(trailing.as_bytes())
        .into_owned()
        .collect();
    let param = |key: &str| {
        get(&q, key)
            .map(decode_legacy_base64)
            .transpose()
            .map(Option::unwrap_or_default)
    };
    let out = json!({
        "name":CORE_NODE, "type":"ssr", "server":host.trim_matches(['[',']']), "port":port,
        "password":decode_legacy_base64(fields[0])?, "obfs":fields[1], "cipher":fields[2],
        "protocol":fields[3], "obfs-param":param("obfsparam")?, "protocol-param":param("protoparam")?, "udp":true,
    });
    let canonical = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(content));
    Ok(node(
        out,
        "ssr",
        format!("{host}:{port}"),
        &param("remarks")?,
        Some(canonical),
    ))
}

fn tls(out: &mut Value, q: &Query) {
    if let Some(sni) = get(q, "sni").or_else(|| get(q, "peer")) {
        out["sni"] = json!(sni);
    }
    if let Some(alpn) = get(q, "alpn") {
        out["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
    }
    copy(out, q, "fp", "client-fingerprint");
    if insecure(q) {
        out["skip-cert-verify"] = json!(true);
    }
}

fn node(
    outbound: Value,
    kind: &str,
    endpoint: String,
    label: &str,
    standard_uri: Option<String>,
) -> Node {
    let label: String = label
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(100)
        .collect();
    let protocol = match kind {
        "ss" => "Shadowsocks".into(),
        "ssr" => "ShadowsocksR".into(),
        "vmess" => "VMess".into(),
        "hysteria2" => "Hysteria 2".into(),
        "trojan" => "Trojan".into(),
        "anytls" => "AnyTLS".into(),
        _ => kind.to_ascii_uppercase(),
    };
    Node {
        id: Uuid::new_v4().to_string(),
        label: if label.is_empty() {
            endpoint.clone()
        } else {
            label
        },
        protocol,
        endpoint,
        outbound,
        standard_uri,
    }
}

fn format_endpoint(server: Option<&Value>, port: Option<&Value>) -> String {
    let host = server.and_then(Value::as_str).unwrap_or_default();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.into()
    };
    match port.and_then(int) {
        Some(port) if !host.is_empty() => format!("{host}:{port}"),
        _ if host.is_empty() => "Mihomo".into(),
        _ => host,
    }
}

fn int(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

fn escape(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

fn query(q: &Query) -> String {
    let sorted: std::collections::BTreeMap<_, _> = q
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "remarks" | "name"))
        .collect();
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(sorted)
        .finish()
}

fn uri(scheme: &str, user: &str, endpoint: &str, query: String, label: &str) -> String {
    format_uri(scheme, &escape(user), endpoint, query, label)
}

fn format_uri(scheme: &str, user: &str, endpoint: &str, query: String, label: &str) -> String {
    let user = if user.is_empty() {
        String::new()
    } else {
        format!("{user}@")
    };
    let query = if query.is_empty() {
        query
    } else {
        format!("?{query}")
    };
    format!("{scheme}://{user}{endpoint}{query}#{}", escape(label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_nodes_preserve_protocol_options_through_sharing() {
        let payload = r#"
proxies:
  - name: Test SSH
    type: ssh
    server: example.org
    port: 22
    username: test
    password: local-test
  - name: Test Snell
    type: snell
    server: example.org
    port: 443
    psk: local-test
    version: 4
rules: [MATCH,DIRECT]
"#;
        let nodes = super::super::import_text(payload).unwrap();
        assert_eq!(nodes.len(), 2);
        let encoded = export_batch(&[&nodes[0], &nodes[1]]).unwrap();
        let imported = import(&encoded).unwrap();
        assert_eq!(imported[0].outbound, nodes[0].outbound);
        assert_eq!(imported[1].label, "Test Snell");
        assert_eq!(import(&export(&nodes[0]).unwrap()).unwrap().len(), 1);
    }

    #[test]
    fn common_share_uris_round_trip() {
        let ss = general_purpose::STANDARD.encode("aes-128-gcm:test@main.example:443");
        let vmess = general_purpose::STANDARD.encode(
            json!({
                "v":"2", "ps":"Test VMess", "add":"example.org", "port":"443",
                "id":"c5515518-ced0-4489-a2e3-6e5ffd6dc372", "aid":"0", "net":"ws",
                "path":"/ws", "tls":"tls", "sni":"example.org",
            })
            .to_string(),
        );
        for link in [
            format!("ss://{ss}#Test-SS"),
            format!("vmess://{vmess}"),
            "trojan://test@localhost:443?sni=example.org&type=ws&path=%2Ftest#Test-Trojan".into(),
            "socks5://test:pass@example.org:1080#Test-SOCKS".into(),
            "anytls://test@localhost:443?peer=example.org#Test-AnyTLS".into(),
        ] {
            let node = parse(&link).unwrap();
            let exported = export(&node).unwrap();
            assert_eq!(parse(&exported).unwrap().outbound, node.outbound);
        }
    }
}
