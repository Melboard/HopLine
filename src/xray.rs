//! Adapt the saved node only when launching Xray. Unknown options stay with Mihomo.
use crate::{config::Mode, links::Node};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    time::{Duration, Instant},
};

fn only(value: &Value, fields: &[&str]) -> bool {
    value.is_null()
        || value
            .as_object()
            .is_some_and(|map| map.keys().all(|k| fields.contains(&k.as_str())))
}

pub fn outbound(node: &Node) -> Option<Value> {
    let n = &node.outbound;
    let kind = n["type"].as_str()?;
    let address = n["server"].as_str()?.trim_matches(['[', ']']);
    let port = u16::try_from(n["port"].as_u64()?).ok()?;
    if address.is_empty() || port == 0 || n["skip-cert-verify"] == true || n["udp"] == false {
        return None;
    }
    let common = ["type", "name", "port", "server", "udp"];
    let transport = [
        "tls",
        "sni",
        "servername",
        "skip-cert-verify",
        "alpn",
        "client-fingerprint",
    ];
    let stream_fields = [
        "network",
        "ws-opts",
        "grpc-opts",
        "xhttp-opts",
        "reality-opts",
    ];
    let specific: &[&str] = match kind {
        "vless" => &["uuid", "flow", "encryption"],
        "vmess" => &["uuid", "alterId", "cipher"],
        "socks5" | "http" => &["username", "password"],
        "trojan" | "hysteria2" => &["password"],
        "ss" => &["cipher", "password"],
        _ => return None,
    };
    for key in n.as_object()?.keys().map(String::as_str) {
        if common.contains(&key)
            || specific.contains(&key)
            || (kind != "ss" && transport.contains(&key))
            || (matches!(kind, "vless" | "vmess" | "trojan") && stream_fields.contains(&key))
        {
            continue;
        }
        return None;
    }
    let mut settings = json!({"address":address,"port":port});
    let protocol = match kind {
        "vless" => {
            settings["id"] = json!(n["uuid"].as_str()?);
            settings["encryption"] = json!(n["encryption"].as_str().unwrap_or("none"));
            if let Some(flow) = n["flow"].as_str() {
                if !matches!(flow, "" | "xtls-rprx-vision") {
                    return None;
                }
                settings["flow"] = json!(flow);
            }
            "vless"
        }
        "vmess" => {
            if !n["alterId"].is_null() && n["alterId"] != 0 {
                return None;
            }
            settings["id"] = json!(n["uuid"].as_str()?);
            settings["security"] = json!(n["cipher"].as_str().unwrap_or("auto"));
            "vmess"
        }
        "trojan" => {
            settings["password"] = json!(n["password"].as_str()?);
            "trojan"
        }
        "hysteria2" => {
            settings["version"] = json!(2);
            "hysteria"
        }
        "ss" => {
            let cipher = n["cipher"].as_str()?;
            if !matches!(
                cipher,
                "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" | "chacha20-poly1305"
            ) {
                return None;
            }
            settings["method"] = json!(cipher);
            settings["password"] = json!(n["password"].as_str()?);
            "shadowsocks"
        }
        "socks5" | "http" => {
            if !n["username"].is_null() || !n["password"].is_null() {
                settings["user"] = json!(n["username"].as_str()?);
                settings["pass"] = json!(n["password"].as_str()?);
            }
            if kind == "http" { "http" } else { "socks" }
        }
        _ => return None,
    };
    let mut stream = json!({"network":"tcp"});
    let network = n["network"].as_str().unwrap_or("tcp");
    for name in ["grpc", "ws", "xhttp"] {
        if network != name && !n[format!("{name}-opts")].is_null() {
            return None;
        }
    }
    match network {
        "tcp" | "raw" => {}
        "ws" => {
            let opts = &n["ws-opts"];
            if !only(opts, &["path", "headers", "v2ray-http-upgrade"])
                || !only(&opts["headers"], &["Host"])
            {
                return None;
            }
            let upgrade = opts["v2ray-http-upgrade"] == true;
            stream["network"] = json!(if upgrade { "httpupgrade" } else { "ws" });
            stream[if upgrade {
                "httpupgradeSettings"
            } else {
                "wsSettings"
            }] = json!({
                "path":opts["path"].as_str().unwrap_or("/"),
                "host":opts["headers"]["Host"].as_str().unwrap_or("")
            });
        }
        "grpc" => {
            if !only(&n["grpc-opts"], &["grpc-service-name"]) {
                return None;
            }
            stream["network"] = json!("grpc");
            stream["grpcSettings"] =
                json!({"serviceName":n["grpc-opts"]["grpc-service-name"].as_str().unwrap_or("")});
        }
        "xhttp" => {
            if !only(&n["xhttp-opts"], &["path", "host", "mode"]) {
                return None;
            }
            stream["network"] = json!("xhttp");
            stream["xhttpSettings"] = n["xhttp-opts"].clone();
        }
        _ => return None,
    }
    let sni = n["servername"]
        .as_str()
        .or_else(|| n["sni"].as_str())
        .unwrap_or(address);
    if !n["reality-opts"].is_null() {
        let opts = &n["reality-opts"];
        if !only(opts, &["public-key", "short-id"]) || !n["alpn"].is_null() {
            return None;
        }
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({
            "serverName":sni, "fingerprint":n["client-fingerprint"].as_str().unwrap_or("chrome"),
            "password":opts["public-key"].as_str()?, "shortId":opts["short-id"].as_str().unwrap_or("")
        });
    } else if n["tls"] == true || matches!(kind, "hysteria2" | "trojan") {
        stream["security"] = json!("tls");
        let mut tls = json!({"serverName":sni});
        if let Some(fp) = n["client-fingerprint"].as_str() {
            tls["fingerprint"] = json!(fp);
        }
        if !n["alpn"].is_null() {
            tls["alpn"] = n["alpn"].clone();
        }
        stream["tlsSettings"] = tls;
    }
    if kind == "hysteria2" {
        stream["network"] = json!("hysteria");
        stream["hysteriaSettings"] = json!({"version":2,"auth":n["password"].as_str()?});
    }
    Some(json!({"protocol":protocol,"tag":"proxy","settings":settings,"streamSettings":stream}))
}

fn list(root: &Path, name: &str, domains: bool) -> Result<Value> {
    let raw = fs::read_to_string(root.join(format!("{name}.list")))
        .with_context(|| format!("缺少 Xray 分流规则 {name}"))?;
    let items: Vec<String> = raw
        .lines()
        .filter(|l| !l.is_empty())
        .map(|s| {
            if !domains {
                return s.to_owned();
            }
            if let Some(suffix) = s.strip_prefix("+.") {
                format!("domain:{suffix}")
            } else {
                format!("full:{s}")
            }
        })
        .collect();
    ensure!(!items.is_empty(), "Xray 分流规则为空");
    Ok(json!(items))
}

pub fn render(node: &Node, mode: Mode, port: u16, probe: u16, rules_dir: &Path) -> Result<Value> {
    let proxy = outbound(node).context("当前节点需要 Mihomo")?;
    // The dedicated probe always tests the selected node, even in selective modes.
    let mut rules = vec![json!({"inboundTag":["probe"],"outboundTag":"proxy"})];
    let mut fallback = "proxy";
    if mode != Mode::Global {
        rules.push(json!({"domain":list(rules_dir,"private",true)?,"outboundTag":"direct"}));
        rules.push(json!({"ip":["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","::1/128","fc00::/7","fe80::/10"],"outboundTag":"direct"}));
        if mode == Mode::Gfw {
            rules.push(json!({"domain":list(rules_dir,"gfw",true)?,"outboundTag":"proxy"}));
            rules.push(json!({"ip":list(rules_dir,"telegram",false)?,"outboundTag":"proxy"}));
            fallback = "direct";
        } else {
            let china = if mode == Mode::Mainland {
                fallback = "direct";
                "proxy"
            } else {
                "direct"
            };
            rules.push(json!({"domain":list(rules_dir,"cn-domain",true)?,"outboundTag":china}));
            rules.push(json!({"domain":list(rules_dir,"gfw",true)?,"outboundTag":fallback}));
            rules.push(json!({"ip":list(rules_dir,"cn-ip",false)?,"outboundTag":china}));
        }
    }
    // IPIfNonMatch needs unmatched domains to fall through to the first outbound.
    let direct = json!({"protocol":"freedom","tag":"direct"});
    let outbounds = if fallback == "proxy" {
        [proxy, direct]
    } else {
        [direct, proxy]
    };
    Ok(json!({
        "log":{"loglevel":"warning"},
        "inbounds":[
            {"listen":"127.0.0.1","port":port,"protocol":"socks","tag":"mixed","settings":{"udp":true,"ip":"127.0.0.1"}},
            {"listen":"127.0.0.1","port":probe,"protocol":"http","tag":"probe"}
        ],
        "outbounds":outbounds,
        "routing":{"domainStrategy":if matches!(mode,Mode::Overseas|Mode::Mainland){"IPIfNonMatch"}else{"AsIs"},"rules":rules}
    }))
}

pub fn delay(probe: SocketAddr) -> Result<u64> {
    let start = Instant::now();
    let timeout = Duration::from_secs(5);
    let mut stream = TcpStream::connect_timeout(&probe, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"GET http://www.gstatic.com/generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n")?;
    let mut status = String::new();
    BufReader::new(stream.take(512)).read_line(&mut status)?;
    ensure!(
        status.split_whitespace().nth(1) == Some("204"),
        "节点测试未返回 204"
    );
    Ok(start.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{Capture, Kernel},
        links,
        store::Settings,
    };
    use std::process::Command;
    const VLESS: &str = "vless://c5515518-ced0-4489-a2e3-6e5ffd6dc372@127.0.0.1:443";

    #[test]
    fn preserves_v02_settings_and_shared_node() {
        let node = links::parse(VLESS).unwrap();
        let old = json!({"nodes":[node],"selected":node.id,"claude_node":node.id,"connect_on_open":true,"show_ordinary":true});
        let mut settings: Settings = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(settings.kernel, Kernel::Mihomo);
        settings.kernel = Kernel::Xray;
        let saved = serde_json::to_value(&settings).unwrap();
        for (key, value) in old.as_object().unwrap() {
            assert_eq!(&saved[key], value);
        }
        let restored: Settings = serde_json::from_value(saved).unwrap();
        assert_eq!(restored.kernel, Kernel::Xray);
        assert_eq!(restored.claude_node().unwrap().id, node.id);
        let out = outbound(restored.node().unwrap()).unwrap();
        assert_eq!(out["settings"]["id"], node.outbound["uuid"]);
        assert_eq!(
            links::export(&node).unwrap(),
            links::export(restored.node().unwrap()).unwrap()
        );
    }

    #[test]
    fn never_drops_unsupported_options_or_replaces_guarded_sessions() {
        let mut node = links::parse(VLESS).unwrap();
        assert_eq!(
            Kernel::Xray.resolve(&node, Capture::System, false).0,
            Kernel::Xray
        );
        for (capture, locked) in [
            (Capture::Tun, true),
            (Capture::System, true),
            (Capture::Tun, false),
        ] {
            assert_eq!(
                Kernel::Xray.resolve(&node, capture, locked).0,
                Kernel::Mihomo
            );
        }
        node.outbound["custom-option"] = json!(true);
        assert_eq!(
            Kernel::Xray.resolve(&node, Capture::System, false).0,
            Kernel::Mihomo
        );
        for uri in [
            "hy2://pass@example.org:443?insecure=1",
            "hy2://pass@example.org:443,444",
            "ssh://test:pass@example.org:22",
        ] {
            assert!(outbound(&links::parse(uri).unwrap()).is_none());
        }
    }

    #[test]
    fn bundled_xray_checks_protocols_and_routes() {
        let Some(root) = std::env::var_os("HOPLINE_TEST_RUNTIME") else {
            return;
        };
        let root = Path::new(&root);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let check = |node: &Node, mode: Mode| {
            let cfg = render(node, mode, 18888, 18889, &root.join("rules")).unwrap();
            let expected = if matches!(mode, Mode::Global | Mode::Overseas) {
                "proxy"
            } else {
                "direct"
            };
            assert_eq!(cfg["outbounds"][0]["tag"], expected);
            assert_eq!(cfg["routing"]["rules"][0]["outboundTag"], "proxy");
            crate::store::write(&path, &cfg).unwrap();
            let result = Command::new(root.join(Kernel::Xray.executable()))
                .args(["run", "-test", "-c"])
                .arg(&path)
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
        };
        let node = links::parse(VLESS).unwrap();
        for mode in Mode::ALL {
            check(&node, mode);
        }
        for options in [
            "security=reality&sni=example.org&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234",
            "security=tls&type=ws&path=%2Fws&host=example.org",
            "security=tls&type=httpupgrade&host=example.org",
            "security=tls&type=grpc&serviceName=app",
            "security=tls&type=xhttp&mode=auto",
        ] {
            check(
                &links::parse(&format!("{VLESS}?{options}")).unwrap(),
                Mode::Global,
            );
        }
        for uri in [
            "socks5://user:pass@example.org:1080",
            "http://user:pass@example.org:8080",
            "hy2://pass@example.org:443",
            "trojan://pass@example.org:443",
            "ss://aes-128-gcm:pass@example.org:443",
        ] {
            check(&links::parse(uri).unwrap(), Mode::Global);
        }
        let mut vmess = node;
        vmess.outbound["type"] = json!("vmess");
        check(&vmess, Mode::Global);
    }
}
