use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Proxy {
    enabled: bool,
    server: String,
    port: String,
    authenticated: bool,
}

#[derive(Serialize, Deserialize)]
struct Service {
    name: String,
    proxies: Vec<Proxy>,
    pac: bool,
    discovery: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    port: String,
    services: Vec<Service>,
}

const KINDS: &[&str] = &["webproxy", "securewebproxy", "socksfirewallproxy"];

fn call(args: &[&str]) -> Result<String> {
    let output = Command::new("/usr/sbin/networksetup")
        .env("LC_ALL", "C")
        .args(args)
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    ensure!(
        output.status.success() && !stdout.starts_with("** Error"),
        "networksetup 无法更新网络服务，请检查当前账户的网络设置权限"
    );
    Ok(stdout.into_owned())
}

fn field<'a>(output: &'a str, key: &str) -> Option<&'a str> {
    output.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name.trim() == key).then_some(value.trim())
    })
}

fn read(service: &str, kind: &str) -> Result<Proxy> {
    let value = call(&[&format!("-get{kind}"), service])?;
    Ok(Proxy {
        enabled: field(&value, "Enabled").context("读取网络代理状态失败")? == "Yes",
        server: field(&value, "Server").unwrap_or_default().into(),
        port: field(&value, "Port").unwrap_or("0").into(),
        authenticated: field(&value, "Authenticated Proxy Enabled") == Some("1"),
    })
}

fn pac(service: &str) -> Result<bool> {
    let value = call(&["-getautoproxyurl", service])?;
    Ok(field(&value, "Enabled") == Some("Yes"))
}

fn discovery(service: &str) -> Result<bool> {
    let value = call(&["-getproxyautodiscovery", service])?;
    Ok(field(&value, "Auto Proxy Discovery") == Some("On"))
}

pub fn capture(port: u16) -> Result<Snapshot> {
    let names = call(&["-listallnetworkservices"])?;
    let mut services = Vec::new();
    for name in names
        .lines()
        .skip(1)
        .filter(|name| !name.is_empty() && !name.starts_with('*'))
    {
        let proxies: Vec<_> = KINDS
            .iter()
            .map(|kind| read(name, kind))
            .collect::<Result<_>>()?;
        ensure!(
            proxies.iter().all(|proxy| !proxy.authenticated),
            "当前网络服务已配置需认证的代理，请使用 TUN 或先关闭该代理"
        );
        services.push(Service {
            name: name.into(),
            proxies,
            pac: pac(name)?,
            discovery: discovery(name)?,
        });
    }
    ensure!(!services.is_empty(), "没有可用的 macOS 网络服务");
    Ok(Snapshot {
        port: port.to_string(),
        services,
    })
}

pub fn activate(snapshot: &Snapshot) -> Result<()> {
    for service in &snapshot.services {
        let name = &service.name;
        for kind in KINDS {
            call(&[&format!("-set{kind}"), name, "127.0.0.1", &snapshot.port])?;
        }
        if service.pac {
            call(&["-setautoproxystate", name, "off"])?;
        }
        if service.discovery {
            call(&["-setproxyautodiscovery", name, "off"])?;
        }
    }
    Ok(())
}

pub fn restore(snapshot: &Snapshot) -> Result<()> {
    let mut result = Ok(());
    for service in &snapshot.services {
        let name = &service.name;
        let current: Vec<_> = match KINDS
            .iter()
            .map(|kind| read(name, kind))
            .collect::<Result<_>>()
        {
            Ok(proxies) => proxies,
            Err(error) => {
                result = Err(error);
                continue;
            }
        };
        let owns = |proxy: &Proxy| proxy.server == "127.0.0.1" && proxy.port == snapshot.port;
        if !current.iter().any(owns) {
            continue;
        }
        let restore_service = || -> Result<()> {
            if service.pac && !pac(name)? {
                call(&["-setautoproxystate", name, "on"])?;
            }
            if service.discovery && !discovery(name)? {
                call(&["-setproxyautodiscovery", name, "on"])?;
            }
            for ((kind, old), now) in KINDS.iter().zip(&service.proxies).zip(&current) {
                if !owns(now) {
                    continue;
                }
                if !old.server.is_empty() && old.port != "0" {
                    call(&[&format!("-set{kind}"), name, &old.server, &old.port])?;
                }
                if !old.enabled || !now.enabled {
                    call(&[&format!("-set{kind}state"), name, "off"])?;
                }
            }
            Ok(())
        };
        if let Err(error) = restore_service() {
            result = Err(error);
        }
    }
    result
}
