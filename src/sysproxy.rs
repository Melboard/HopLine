use crate::store;
use anyhow::{Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[cfg(target_os = "windows")]
#[path = "sysproxy/windows.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "sysproxy/macos.rs"]
mod platform;
#[cfg(target_os = "linux")]
#[path = "sysproxy/linux.rs"]
mod platform;

pub struct SystemProxy {
    journal: PathBuf,
}

impl SystemProxy {
    pub fn apply(journal: &Path, port: u16) -> Result<Self> {
        recover(journal).context("无法恢复上一次的系统代理设置")?;
        let snapshot = platform::capture(port).context("无法读取系统代理设置")?;
        store::write(journal, &snapshot)?;
        let proxy = Self {
            journal: journal.into(),
        };
        platform::activate(&snapshot).context("无法开启系统代理")?;
        Ok(proxy)
    }

    pub fn restore(self) -> Result<()> {
        recover(&self.journal)
    }
}

impl Drop for SystemProxy {
    fn drop(&mut self) {
        let _ = recover(&self.journal);
    }
}

pub fn recover(journal: &Path) -> Result<()> {
    if let Some(snapshot) = store::read::<platform::Snapshot>(journal)? {
        platform::restore(&snapshot)?;
        fs::remove_file(journal)?;
    }
    Ok(())
}
