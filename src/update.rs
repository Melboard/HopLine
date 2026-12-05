use anyhow::{Context, Result, ensure};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const REPO: &str = "Melboard/HopLine";
const MAX_PACKAGE: u64 = 260 * 1024 * 1024;

#[derive(Clone, Deserialize)]
pub struct Asset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
    size: u64,
}

#[derive(Clone)]
pub struct Update {
    pub version: Version,
    asset: Asset,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

fn client(proxy: Option<u16>, timeout: Duration) -> Result<ureq::Agent> {
    // Use the compact ring backend for GitHub's HTTPS endpoints.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(timeout))
        .timeout_connect(Some(Duration::from_secs(12)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .unversioned_rustls_crypto_provider(std::sync::Arc::new(provider))
                .build(),
        );
    let config = if let Some(port) = proxy {
        config.proxy(Some(ureq::Proxy::new(&format!("http://127.0.0.1:{port}"))?))
    } else {
        config
    };
    Ok(config.build().into())
}

pub fn check(proxy: Option<u16>) -> Result<Option<Update>> {
    let agent = client(proxy, Duration::from_secs(25))?;
    let request = agent
        .get(format!(
            "https://api.github.com/repos/{REPO}/releases/latest"
        ))
        .header("User-Agent", concat!("HopLine/", env!("CARGO_PKG_VERSION")))
        .header("Accept", "application/vnd.github+json");
    let mut response = match request.call() {
        Ok(response) => response,
        Err(ureq::Error::StatusCode(404)) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let release: Release =
        serde_json::from_reader(response.body_mut().as_reader().take(2 * 1024 * 1024))?;
    select(release, &Version::parse(env!("CARGO_PKG_VERSION"))?)
}

fn select(release: Release, current: &Version) -> Result<Option<Update>> {
    let version = Version::parse(
        release
            .tag_name
            .strip_prefix('v')
            .context("发布版本号无效")?,
    )?;
    if version <= *current || !version.pre.is_empty() {
        return Ok(None);
    }
    let (os, ext) = match std::env::consts::OS {
        "windows" => ("windows", "zip"),
        "macos" => ("macos", "dmg"),
        "linux" => ("linux", "tar.gz"),
        _ => anyhow::bail!("没有适用于此系统的安装包"),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        _ => anyhow::bail!("没有适用于此架构的安装包"),
    };
    let name = format!("HopLine-{version}-{os}-{arch}.{ext}");
    let asset = release
        .assets
        .into_iter()
        .find(|asset| asset.name == name)
        .context("没有适用于此设备的更新包")?;
    let expected_url = format!(
        "https://github.com/{REPO}/releases/download/{}/{name}",
        release.tag_name
    );
    ensure!(
        asset.browser_download_url == expected_url,
        "更新包地址与发布记录不一致"
    );
    ensure!((1..=MAX_PACKAGE).contains(&asset.size), "更新包大小无效");
    digest(&asset)?;
    Ok(Some(Update { version, asset }))
}

fn digest(asset: &Asset) -> Result<&str> {
    let value = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .context("发布记录缺少 SHA-256")?;
    ensure!(
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "发布记录的 SHA-256 无效"
    );
    Ok(value)
}

pub fn download(update: Update, root: &Path, proxy: Option<u16>) -> Result<PathBuf> {
    let asset = update.asset;
    let expected = digest(&asset)?;
    let folder = root.join("updates");
    fs::create_dir_all(&folder)?;
    let path = folder.join(&asset.name);
    let agent = client(proxy, Duration::from_secs(180))?;
    let mut response = agent
        .get(&asset.browser_download_url)
        .header("User-Agent", concat!("HopLine/", env!("CARGO_PKG_VERSION")))
        .call()?;
    let mut reading = response.body_mut().as_reader().take(asset.size + 1);
    let mut file = tempfile::NamedTempFile::new_in(&folder)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut total = 0;
    loop {
        let n = reading.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        file.write_all(&buffer[..n])?;
        hash.update(&buffer[..n]);
        total += n as u64;
    }
    let actual = format!("{:x}", hash.finalize());
    ensure!(
        total == asset.size && actual.eq_ignore_ascii_case(expected),
        "更新包校验失败"
    );
    file.as_file().sync_all()?;
    file.persist(&path).map_err(|error| error.error)?;
    Ok(path)
}

pub fn open_folder(path: &Path) -> Result<()> {
    #[cfg(target_os = "windows")]
    let program = "explorer.exe";
    #[cfg(target_os = "macos")]
    let program = "/usr/bin/open";
    #[cfg(target_os = "linux")]
    let program = "xdg-open";
    Command::new(program)
        .arg(path)
        .spawn()
        .context("无法打开更新包目录")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_equal_older_and_prerelease_versions() {
        let current = Version::new(1, 0, 0);
        for tag in ["v0.9.0", "v1.0.0", "v2.0.0-rc.1"] {
            assert!(
                select(
                    Release {
                        tag_name: tag.into(),
                        assets: vec![]
                    },
                    &current
                )
                .unwrap()
                .is_none()
            );
        }
        assert!(
            select(
                Release {
                    tag_name: "v1.0.1".into(),
                    assets: vec![]
                },
                &current
            )
            .is_err()
        );
    }
}
