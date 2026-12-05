use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{io, ptr};
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use winreg::{RegKey, RegValue, enums::*};

const INTERNET_SETTINGS: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    fields: Vec<Change>,
}

#[derive(Serialize, Deserialize)]
struct Change {
    key: String,
    field: String,
    before: Option<Raw>,
    after: Option<Raw>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Raw {
    kind: u32,
    bytes: Vec<u8>,
}

impl Raw {
    fn from_value(value: RegValue<'_>) -> Self {
        Self {
            kind: value.vtype as u32,
            bytes: value.bytes.into_owned(),
        }
    }

    fn to_value(&self) -> Result<RegValue<'_>> {
        let kind = [
            REG_NONE,
            REG_SZ,
            REG_EXPAND_SZ,
            REG_BINARY,
            REG_DWORD,
            REG_DWORD_BIG_ENDIAN,
            REG_LINK,
            REG_MULTI_SZ,
            REG_RESOURCE_LIST,
            REG_FULL_RESOURCE_DESCRIPTOR,
            REG_RESOURCE_REQUIREMENTS_LIST,
            REG_QWORD,
        ]
        .into_iter()
        .find(|kind| kind.clone() as u32 == self.kind)
        .ok_or_else(|| anyhow::anyhow!("未知的注册表类型"))?;
        Ok(RegValue {
            vtype: kind,
            bytes: self.bytes.as_slice().into(),
        })
    }
}

fn key(path: &str) -> Result<RegKey> {
    Ok(RegKey::predef(HKEY_CURRENT_USER).create_subkey(path)?.0)
}

fn read(key: &RegKey, name: &str) -> Result<Option<Raw>> {
    match key.get_raw_value(name) {
        Ok(value) => Ok(Some(Raw::from_value(value))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write(key: &RegKey, name: &str, value: Option<&Raw>) -> Result<()> {
    if let Some(value) = value {
        key.set_raw_value(name, &value.to_value()?)?;
    } else if let Err(error) = key.delete_value(name)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

pub fn capture(port: u16) -> Result<Snapshot> {
    let settings = key(INTERNET_SETTINGS)?;
    let server: Vec<_> = format!("127.0.0.1:{port}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut fields = vec![
        Change {
            key: INTERNET_SETTINGS.into(),
            field: "ProxyServer".into(),
            before: read(&settings, "ProxyServer")?,
            after: Some(Raw {
                kind: REG_SZ as u32,
                bytes: server,
            }),
        },
        Change {
            key: INTERNET_SETTINGS.into(),
            field: "AutoConfigURL".into(),
            before: read(&settings, "AutoConfigURL")?,
            after: None,
        },
        Change {
            key: INTERNET_SETTINGS.into(),
            field: "ProxyEnable".into(),
            before: read(&settings, "ProxyEnable")?,
            after: Some(Raw {
                kind: REG_DWORD as u32,
                bytes: 1_u32.to_le_bytes().to_vec(),
            }),
        },
    ];
    let path = format!("{INTERNET_SETTINGS}\\Connections");
    let connections = key(&path)?;
    // DefaultConnectionSettings stores the active proxy flags and strings.
    // Preserve existing bypass rules and all trailing bytes.
    if let Some(before) = read(&connections, "DefaultConnectionSettings")?
        && before.kind == REG_BINARY as u32
        && before.bytes.len() >= 16
    {
        let mut after = before.clone();
        let old_len = u32::from_le_bytes(after.bytes[12..16].try_into()?) as usize;
        if old_len <= after.bytes.len() - 16 {
            let server = format!("127.0.0.1:{port}");
            let proxy_and_direct = 3_u32;
            after.bytes[8..12].copy_from_slice(&proxy_and_direct.to_le_bytes());
            after.bytes[12..16].copy_from_slice(&(server.len() as u32).to_le_bytes());
            after.bytes.splice(16..16 + old_len, server.bytes());
            fields.push(Change {
                key: path,
                field: "DefaultConnectionSettings".into(),
                before: Some(before),
                after: Some(after),
            });
        }
    }
    Ok(Snapshot { fields })
}

fn notify() {
    unsafe {
        InternetSetOptionW(
            ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            ptr::null(),
            0,
        );
        InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
    }
}

pub fn activate(snapshot: &Snapshot) -> Result<()> {
    for change in &snapshot.fields {
        write(&key(&change.key)?, &change.field, change.after.as_ref())?;
    }
    notify();
    Ok(())
}

pub fn restore(snapshot: &Snapshot) -> Result<()> {
    let mut result = Ok(());
    // A changed endpoint or connection blob means another application has
    // taken ownership. Keep the newer proxy configuration intact.
    let endpoint = &snapshot.fields[0];
    let settings = key(&endpoint.key)?;
    if read(&settings, &endpoint.field)? != endpoint.after {
        return Ok(());
    }
    for change in snapshot.fields.iter().rev() {
        let restore = || -> Result<()> {
            let key = key(&change.key)?;
            if read(&key, &change.field)? == change.after {
                write(&key, &change.field, change.before.as_ref())?;
            }
            Ok(())
        };
        if let Err(error) = restore() {
            result = Err(error);
        }
    }
    notify();
    result
}
