use crate::{
    config::{Capture, Kernel, Mode},
    links::Node,
};
use anyhow::{Context, Result};
use directories::ProjectDirs;
use fs2::FileExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub nodes: Vec<Node>,
    pub selected: Option<String>,
    pub mode: Mode,
    pub capture: Capture,
    pub kernel: Kernel,
    pub connect_on_open: bool,
    /// The node Claude mode always connects to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claude_node: Option<String>,
    /// Offer connections outside Claude mode.
    pub show_ordinary: bool,
}

impl Settings {
    pub fn node(&self) -> Option<&Node> {
        self.nodes
            .iter()
            .find(|node| Some(&node.id) == self.selected.as_ref())
    }

    pub fn claude_node(&self) -> Option<&Node> {
        self.nodes
            .iter()
            .find(|node| Some(&node.id) == self.claude_node.as_ref())
    }
}

pub fn data_dir() -> Result<PathBuf> {
    let dir = ProjectDirs::from("com", "Melboard", "HopLine")
        .context("找不到本地应用数据目录")?
        .data_local_dir()
        .to_owned();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
    }
    #[cfg(windows)]
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn try_lock(path: &Path) -> std::io::Result<Option<File>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(file)),
        Err(error)
            if error.kind() == ErrorKind::WouldBlock
                || error.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub fn write(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("缺少数据目录")?)?;
    serde_json::to_writer(file.as_file_mut(), value)?;
    file.flush()?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}
