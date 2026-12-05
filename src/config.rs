use crate::links::{CORE_NODE, Node};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;

pub const GROUP: &str = "PROXY";
pub const RULES: &[(&str, &str)] = &[
    ("cn-domain", "geosite/cn"),
    ("cn-ip", "geoip/cn"),
    ("private", "geosite/private"),
    ("gfw", "geosite/gfw"),
    ("telegram", "geoip/telegram"),
];

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Global,
    #[default]
    Overseas,
    Mainland,
    Gfw,
}

impl Mode {
    pub const ALL: [Self; 4] = [Self::Global, Self::Overseas, Self::Mainland, Self::Gfw];

    pub fn label(self) -> &'static str {
        match self {
            Self::Global => "全局",
            Self::Overseas => "代理海外",
            Self::Mainland => "代理大陆",
            Self::Gfw => "代理 GFW",
        }
    }

    pub fn detail(self) -> &'static str {
        match self {
            Self::Global => "所有目标通过当前节点连接。",
            Self::Overseas => "中国大陆与局域网直连，其余流量走代理。",
            Self::Mainland => "中国大陆流量走代理，其余流量直连。",
            Self::Gfw => "GFWList 与 Telegram IP 走代理，其余流量直连。",
        }
    }

    fn rules(self) -> (&'static [&'static str], Vec<String>) {
        if self == Self::Global {
            return (&[], vec!["MATCH,PROXY".into()]);
        }
        let mut rules = vec![
            "RULE-SET,private,DIRECT".into(),
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".into(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into(),
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".into(),
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".into(),
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".into(),
            "IP-CIDR6,::1/128,DIRECT,no-resolve".into(),
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve".into(),
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve".into(),
        ];
        if self == Self::Gfw {
            rules.extend([
                "RULE-SET,gfw,PROXY".into(),
                "RULE-SET,telegram,PROXY,no-resolve".into(),
                "MATCH,DIRECT".into(),
            ]);
            return (&["private", "gfw", "telegram"], rules);
        }
        let (china, other) = if self == Self::Mainland {
            ("PROXY", "DIRECT")
        } else {
            ("DIRECT", "PROXY")
        };
        rules.extend([
            // Match known GFW domains before GeoIP so their IPs need not be
            // resolved locally. China GeoIP also covers unlisted hostnames.
            format!("RULE-SET,cn-domain,{china}"),
            format!("RULE-SET,gfw,{other}"),
            format!("RULE-SET,cn-ip,{china}"),
            format!("MATCH,{other}"),
        ]);
        (&["private", "cn-domain", "cn-ip", "gfw"], rules)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Capture {
    #[default]
    System,
    Tun,
}

impl Capture {
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "系统代理",
            Self::Tun => "TUN",
        }
    }
}

pub fn render(
    node: &Node,
    mode: Mode,
    capture: Capture,
    controller: SocketAddr,
    port: u16,
    secret: &str,
) -> Value {
    let (providers, rules) = mode.rules();
    let mut rule_providers = json!({});
    for &(name, path) in RULES.iter().filter(|(name, _)| providers.contains(name)) {
        let provider = json!({
            "type": "http",
            "format": "mrs",
            "behavior": if path.starts_with("geoip/") { "ipcidr" } else { "domain" },
            "url": format!("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/{path}.mrs"),
            "path": format!("./rules/{name}.mrs"),
            "interval": 86400,
            "proxy": GROUP,
        });
        rule_providers[name] = provider;
    }
    let local_dns = ["system", "https://223.5.5.5/dns-query"];
    let tunnel_dns = [
        "https://1.1.1.1/dns-query#PROXY",
        "https://8.8.8.8/dns-query#PROXY",
    ];
    let mut dns = json!({
        "enable": true,
        "ipv6": true,
        "enhanced-mode": if capture == Capture::Tun { "fake-ip" } else { "redir-host" },
        "fake-ip-range": "198.18.0.1/16",
        "fake-ip-filter": ["+.lan", "+.local", "localhost"],
        "default-nameserver": ["223.5.5.5", "1.1.1.1"],
        "nameserver": local_dns,
        "proxy-server-nameserver": local_dns,
    });
    match mode {
        Mode::Global => dns["nameserver"] = json!(tunnel_dns),
        Mode::Gfw | Mode::Overseas => {
            dns["nameserver-policy"] = json!({"rule-set:gfw": tunnel_dns})
        }
        Mode::Mainland => dns["nameserver-policy"] = json!({"rule-set:cn-domain": tunnel_dns}),
    }
    json!({
        "mixed-port": port,
        "allow-lan": false,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": "info",
        "ipv6": true,
        "external-controller": controller.to_string(),
        "secret": secret,
        "profile": {"store-selected": false, "store-fake-ip": false},
        "unified-delay": true,
        "sniffer": {
            "enable": capture == Capture::Tun,
            "parse-pure-ip": true,
            "override-destination": false,
            "sniff": {"HTTP": {"ports": [80, "8080-8880"]}, "TLS": {"ports": [443, 8443]}, "QUIC": {"ports": [443, 8443]}}
        },
        "tun": {
            "enable": capture == Capture::Tun,
            "stack": "mixed",
            "auto-route": true,
            "auto-detect-interface": true,
            "dns-hijack": ["any:53", "tcp://any:53"],
        },
        "dns": dns,
        "proxies": [&node.outbound],
        "proxy-groups": [{"name": GROUP, "type": "select", "proxies": [CORE_NODE]}],
        "rule-providers": rule_providers,
        "rules": rules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_fallbacks_and_tun_dns() {
        let node = crate::links::parse("hy2://test@localhost").unwrap();
        for (mode, expected) in [
            (Mode::Global, "MATCH,PROXY"),
            (Mode::Overseas, "MATCH,PROXY"),
            (Mode::Mainland, "MATCH,DIRECT"),
            (Mode::Gfw, "MATCH,DIRECT"),
        ] {
            let cfg = render(
                &node,
                mode,
                Capture::Tun,
                "127.0.0.1:12000".parse().unwrap(),
                12001,
                "test",
            );
            assert_eq!(cfg["rules"].as_array().unwrap().last().unwrap(), expected);
            assert_eq!(cfg["tun"]["enable"], true);
            assert_eq!(cfg["dns"]["enhanced-mode"], "fake-ip");
            assert_eq!(cfg["allow-lan"], false);
        }
    }
}
