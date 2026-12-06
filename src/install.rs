use crate::{
    store,
    update::{self, Update},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(100);
const PLAN: &str = "install.json";
const READY: &str = "ready";
const DONE: &str = "done";
const FAILURE: &str = "update-error.json";
const PORTABLE_EXE: &str = if cfg!(windows) {
    "HopLine.exe"
} else {
    "HopLine"
};
const CORE: &str = if cfg!(windows) {
    "mihomo.exe"
} else {
    "mihomo"
};

#[derive(Deserialize, Serialize)]
struct Plan {
    exe: PathBuf,
    target: PathBuf,
    stage: PathBuf,
    files: Vec<PathBuf>,
    parent: u32,
}

pub fn prepare(update: &Update, root: &Path, proxy: Option<u16>) -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let (target, stage_root) = install_location(&exe)?;
    let stage = tempfile::Builder::new()
        .prefix(".hopline-update-")
        .tempdir_in(&stage_root)
        .context("安装位置不可写，请将 HopLine 放到当前账户可写的目录")?;
    let updates = root.join("updates");
    fs::create_dir_all(&updates)?;
    let attempt = tempfile::Builder::new()
        .prefix("restart-")
        .tempdir_in(&updates)?;
    let package =
        update::download(update, attempt.path(), proxy).context("下载或校验更新包失败")?;
    let incoming = stage.path().join("incoming");
    let files = unpack(package.path(), &incoming, &exe)?;
    drop(package);
    let plan = Plan {
        exe,
        target,
        stage: stage.path().to_owned(),
        files,
        parent: std::process::id(),
    };
    let helper = attempt.path().join(PORTABLE_EXE);
    fs::copy(&plan.exe, &helper).context("无法准备更新进程")?;
    store::write(&attempt.path().join(PLAN), &plan)?;
    let log = File::create(attempt.path().join("install.log"))?;
    command(&helper)
        .arg("--install-update")
        .arg(attempt.path())
        .stderr(log)
        .spawn()
        .context("无法启动更新进程")?;
    stage.keep();
    attempt.keep();
    Ok(())
}

fn install_location(exe: &Path) -> Result<(PathBuf, PathBuf)> {
    let folder = exe.parent().context("找不到程序目录")?;
    if cfg!(target_os = "macos") {
        let bundle = folder
            .parent()
            .and_then(Path::parent)
            .context("请从已安装的 HopLine.app 打开应用")?;
        ensure!(
            bundle.extension() == Some(OsStr::new("app"))
                && exe == bundle.join("Contents/MacOS/HopLine"),
            "请从已安装的 HopLine.app 打开应用"
        );
        Ok((
            bundle.to_owned(),
            bundle.parent().context("找不到安装目录")?.to_owned(),
        ))
    } else {
        ensure!(
            folder.join(CORE).is_file(),
            "请从解压后的 HopLine 安装目录启动应用"
        );
        Ok((folder.to_owned(), folder.to_owned()))
    }
}

pub fn helper_main(attempt: PathBuf) -> Result<()> {
    let root = store::data_dir()?;
    ensure!(valid_attempt(&root, &attempt), "无效的更新目录");
    let plan: Plan = store::read(&attempt.join(PLAN))?.context("更新计划缺失")?;
    let mut replacement = Replacement {
        plan: &plan,
        moved: Vec::new(),
    };
    // Keep normal launches out until the replacement passes its startup check.
    let launch_lock = wait_for_lock(&root.join("update.lock"))?;
    let result = (|| {
        wait_for_parent(plan.parent)?;
        let lock = wait_for_lock(&root.join("app.lock"))?;
        replacement.apply()?;
        drop(lock);
        launch_updated(&plan, &attempt)
    })();

    if let Err(error) = result {
        let message = format!("更新失败。{error:#}");
        if !replacement.moved.is_empty() {
            let lock = wait_for_lock(&root.join("app.lock"))?;
            if let Err(rollback) = replacement.rollback() {
                let message = format!(
                    "{message}\n恢复失败。{rollback:#}\n旧版本备份位于 {}",
                    plan.stage.display()
                );
                store::write(&root.join(FAILURE), &message)?;
                bail!("{message}");
            }
            drop(lock);
        }
        store::write(&root.join(FAILURE), &message)?;
        let _ = fs::remove_dir_all(&plan.stage);
        File::create(attempt.join(DONE))?;
        drop(launch_lock);
        let _ = command(&plan.exe).spawn();
        return Err(error);
    }

    let _ = fs::remove_dir_all(&plan.stage);
    File::create(attempt.join(DONE))?;
    Ok(())
}

pub fn launch_guard(root: &Path, update_attempt: Option<&Path>) -> Result<Option<File>> {
    if let Some(attempt) = update_attempt {
        ensure!(valid_attempt(root, attempt), "无效的更新目录");
        return Ok(None);
    }
    wait_for_lock(&root.join("update.lock")).map(Some)
}

fn wait_for_lock(path: &Path) -> Result<File> {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(lock) = store::try_lock(path)? {
            return Ok(lock);
        }
        ensure!(Instant::now() < deadline, "HopLine 未退出");
        thread::sleep(POLL);
    }
}

#[cfg(windows)]
fn wait_for_parent(pid: u32) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };
    // The parent's image stays locked until its process terminates, even once
    // the app-level lock file has been released.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            return Ok(());
        }
        return Err(error).context("无法等待旧版本退出");
    }
    let status = unsafe { WaitForSingleObject(handle, WAIT.as_millis() as u32) };
    unsafe { CloseHandle(handle) };
    ensure!(status == WAIT_OBJECT_0, "HopLine 未退出");
    Ok(())
}

#[cfg(not(windows))]
fn wait_for_parent(_pid: u32) -> Result<()> {
    Ok(())
}

fn launch_updated(plan: &Plan, attempt: &Path) -> Result<()> {
    let mut child = command(&plan.exe)
        .arg("--update-ready")
        .arg(attempt)
        .spawn()
        .context("无法启动新版本")?;
    let deadline = Instant::now() + WAIT;
    loop {
        if child.try_wait()?.is_some() {
            bail!("新版本在打开窗口前退出");
        }
        if attempt.join(READY).is_file() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().context("无法关闭未响应的新版本")?;
            bail!("新版本未能打开窗口");
        }
        thread::sleep(POLL);
    }
}

fn valid_attempt(root: &Path, path: &Path) -> bool {
    path.parent() == Some(root.join("updates").as_path())
        && path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.starts_with("restart-"))
        && path.symlink_metadata().is_ok_and(|meta| meta.is_dir())
}

pub fn report_ready(root: &Path, attempt: &Path) -> Result<()> {
    ensure!(valid_attempt(root, attempt), "无效的更新目录");
    File::create(attempt.join(READY))?;
    Ok(())
}

pub fn previous_failure(root: &Path) -> Option<String> {
    let path = root.join(FAILURE);
    let failure = store::read(&path).ok().flatten()?;
    let _ = fs::remove_file(path);
    Some(failure)
}

pub fn clean_helpers(root: &Path, active: Option<PathBuf>) {
    let root = root.to_owned();
    thread::spawn(move || {
        if let Ok(entries) = fs::read_dir(root.join("updates")) {
            for entry in entries.flatten() {
                let path = entry.path();
                if valid_attempt(&root, &path) {
                    let _ = clean_helper(&path);
                }
            }
        }
        if let Some(attempt) = active {
            let deadline = Instant::now() + WAIT;
            while Instant::now() < deadline && !clean_helper(&attempt) {
                thread::sleep(POLL);
            }
        }
    });
}

fn clean_helper(attempt: &Path) -> bool {
    if !attempt.exists() {
        return true;
    }
    if !attempt.join(DONE).is_file() {
        return false;
    }
    match fs::remove_file(attempt.join(PORTABLE_EXE)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    fs::remove_dir_all(attempt).is_ok() || !attempt.exists()
}

fn command(exe: &Path) -> Command {
    let mut command = Command::new(exe);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    command
}

struct Replacement<'a> {
    plan: &'a Plan,
    moved: Vec<(PathBuf, Option<PathBuf>)>,
}

impl Replacement<'_> {
    fn apply(&mut self) -> Result<()> {
        let plan = self.plan;
        let incoming = plan.stage.join("incoming");
        let backups = plan.stage.join("backup");
        fs::create_dir(&backups)?;
        if cfg!(target_os = "macos") {
            #[cfg(target_os = "macos")]
            {
                swap_bundles(&incoming, &plan.target)?;
                self.moved.push((plan.target.clone(), Some(incoming)));
            }
            return Ok(());
        }

        for relative in &plan.files {
            let target = plan.target.join(relative);
            if relative.parent() == Some(Path::new("rules")) {
                let rules = plan.target.join("rules");
                match rules.symlink_metadata() {
                    Ok(meta) => ensure!(regular_directory(&meta), "规则目录不是普通文件夹"),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&rules)?
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            let backup = backups.join(self.moved.len().to_string());
            self.replace(&incoming.join(relative), &target, backup)?;
        }
        Ok(())
    }

    fn replace(&mut self, incoming: &Path, target: &Path, backup: PathBuf) -> Result<()> {
        let backup = match target.symlink_metadata() {
            Ok(meta) => {
                ensure!(meta.is_file(), "无法安全替换 {}", target.display());
                if fs::hard_link(target, &backup).is_err() {
                    fs::copy(target, &backup)?;
                }
                Some(backup)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        fs::rename(incoming, target).with_context(|| format!("无法安装 {}", target.display()))?;
        self.moved.push((target.to_owned(), backup));
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        for (target, backup) in self.moved.drain(..).rev() {
            #[cfg(target_os = "macos")]
            let result = swap_bundles(backup.as_deref().context("旧版应用备份缺失")?, &target);
            #[cfg(not(target_os = "macos"))]
            let result = match backup {
                Some(backup) => fs::rename(backup, &target),
                None => fs::remove_file(&target),
            }
            .map_err(anyhow::Error::from);
            if let Err(error) = result {
                errors.push(format!("{}: {error}", target.display()));
            }
        }
        ensure!(errors.is_empty(), "{}", errors.join("\n"));
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn swap_bundles(a: &Path, b: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    ensure!(
        [a, b]
            .into_iter()
            .all(|path| path.symlink_metadata().is_ok_and(|meta| meta.is_dir())),
        "无法交换应用，安装目录已移动"
    );
    let a = CString::new(a.as_os_str().as_bytes())?;
    let b = CString::new(b.as_os_str().as_bytes())?;
    if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } != 0 {
        return Err(io::Error::last_os_error()).context("无法交换新旧 HopLine.app");
    }
    Ok(())
}

fn regular_directory(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            // FILE_ATTRIBUTE_REPARSE_POINT
            return false;
        }
    }
    meta.is_dir()
}

#[cfg(target_os = "macos")]
fn unpack(package: &Path, incoming: &Path, _exe: &Path) -> Result<Vec<PathBuf>> {
    use std::process::Output;
    fn checked(output: Output, context: &str) -> Result<()> {
        ensure!(
            output.status.success(),
            "{context}。{}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }
    let mount = tempfile::tempdir_in(incoming.parent().context("找不到暂存目录")?)?;
    // hdiutil uses a separately managed mount directory. Do not let TempDir
    // attempt to remove contents while an image is still mounted.
    let mount = mount.keep();
    let attached = Command::new("/usr/bin/hdiutil")
        .args([
            "attach",
            "-nobrowse",
            "-readonly",
            "-noautoopen",
            "-mountpoint",
        ])
        .arg(&mount)
        .arg(package)
        .output()?;
    if let Err(error) = checked(attached, "无法挂载更新磁盘映像") {
        let _ = fs::remove_dir(&mount);
        return Err(error);
    }
    let copied = (|| {
        let bundle = mount.join("HopLine.app");
        ensure!(
            bundle.join("Contents/MacOS/HopLine").is_file(),
            "更新包中缺少 HopLine.app"
        );
        checked(
            Command::new("/usr/bin/ditto")
                .arg(bundle)
                .arg(incoming)
                .output()?,
            "无法复制新版应用",
        )
    })();
    let unmounted = Command::new("/usr/bin/hdiutil")
        .args(["detach"])
        .arg(&mount)
        .output()?;
    if !unmounted.status.success() {
        checked(
            Command::new("/usr/bin/hdiutil")
                .args(["detach", "-force"])
                .arg(&mount)
                .output()?,
            "无法卸载更新磁盘映像",
        )?;
    }
    let _ = fs::remove_dir(&mount);
    copied?;
    checked(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(incoming)
            .output()?,
        "新版应用签名校验失败",
    )?;
    Ok(Vec::new())
}

#[cfg(not(target_os = "macos"))]
fn unpack(package: &Path, incoming: &Path, exe: &Path) -> Result<Vec<PathBuf>> {
    use std::{collections::HashSet, io::Read};

    // Stream only the files shipped with HopLine. Archive paths and links
    // are never passed to a filesystem extractor.
    let mut listing = archive_command()?
        .arg("-tf")
        .arg(package)
        .stdout(Stdio::piped())
        .spawn()
        .context("无法读取更新包")?;
    let mut entries = String::new();
    listing
        .stdout
        .take()
        .context("无法读取更新包目录")?
        .take(32 * 1024)
        .read_to_string(&mut entries)?;
    if entries.len() == 32 * 1024 {
        let _ = listing.kill();
        let _ = listing.wait();
        bail!("更新包文件列表过大");
    }
    ensure!(listing.wait()?.success(), "更新包格式无效");
    let mut paths = HashSet::new();
    for name in entries.lines() {
        ensure!(paths.insert(name), "更新包含有重复文件");
    }

    let exe_name = exe.file_name().context("找不到程序文件名")?;
    ensure!(exe_name != CORE, "应用文件名与 Mihomo 冲突");
    let mut members = vec![
        (PORTABLE_EXE.to_owned(), PathBuf::from(exe_name), true),
        (CORE.to_owned(), PathBuf::from(CORE), true),
    ];
    for name in [
        "HopLine-LICENSE.txt",
        "Mihomo-LICENSE.txt",
        "MetaCubeX-Rules-LICENSE.txt",
        "JetBrainsMono-OFL.txt",
        "NotoSansSC-OFL.txt",
        "SOURCES.txt",
    ] {
        members.push((name.into(), name.into(), false));
    }
    for (rule, _) in crate::config::RULES {
        let name = format!("rules/{rule}.mrs");
        members.push((name.clone(), name.into(), false));
    }

    let mut files = Vec::new();
    let mut remaining = 512_u64 * 1024 * 1024;
    for (member, relative, executable) in members {
        let name = format!("HopLine/{member}");
        if !paths.contains(name.as_str()) {
            ensure!(!executable, "更新包中缺少 {member}");
            continue;
        }
        let output = incoming.join(&relative);
        fs::create_dir_all(output.parent().context("更新包路径无效")?)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?;
        let mut reader = archive_command()?
            .arg("-xOf")
            .arg(package)
            .arg(&name)
            .stdout(Stdio::piped())
            .spawn()
            .context("无法解压更新包")?;
        let stdout = reader.stdout.take().context("无法读取更新包文件")?;
        let copied = io::copy(&mut stdout.take(remaining + 1), &mut file);
        if copied.as_ref().is_err() || copied.as_ref().is_ok_and(|&size| size > remaining) {
            let _ = reader.kill();
        }
        ensure!(reader.wait()?.success(), "无法解压 {member}");
        let size = copied?;
        ensure!(size > 0 && size <= remaining, "更新包文件长度无效");
        remaining -= size;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(if executable {
                0o755
            } else {
                0o644
            }))?;
        }
        files.push(relative);
    }
    Ok(files)
}

#[cfg(not(target_os = "macos"))]
fn archive_command() -> Result<Command> {
    #[cfg(windows)]
    let program = PathBuf::from(std::env::var_os("SystemRoot").context("找不到 Windows 系统目录")?)
        .join("System32/tar.exe");
    #[cfg(target_os = "linux")]
    let program = PathBuf::from("/usr/bin/tar");
    ensure!(program.is_file(), "找不到系统自带的 tar 解压工具");
    let mut process = command(&program);
    process.env_remove("TAR_OPTIONS");
    Ok(process)
}

// Pass only the updater's private attempt directory between processes.
pub fn attempt_arg(mut args: impl Iterator<Item = OsString>) -> Result<PathBuf> {
    let path = PathBuf::from(args.next().context("更新目录缺失")?);
    ensure!(args.next().is_none(), "无效的更新参数");
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_the_packaged_app_and_restores_the_previous_copy() {
        let Some(package) = std::env::var_os("HOPLINE_TEST_UPDATE_PACKAGE") else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(if cfg!(target_os = "macos") {
            "HopLine.app"
        } else {
            "HopLine"
        });
        let exe = target.join(if cfg!(target_os = "macos") {
            "Contents/MacOS/HopLine"
        } else {
            PORTABLE_EXE
        });
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"previous binary").unwrap();
        let other = target.join("user-file");
        fs::write(&other, b"keep me").unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir(&stage).unwrap();
        let files = unpack(Path::new(&package), &stage.join("incoming"), &exe).unwrap();
        let plan = Plan {
            exe: exe.clone(),
            target,
            stage,
            files,
            parent: std::process::id(),
        };
        let mut transaction = Replacement {
            plan: &plan,
            moved: Vec::new(),
        };
        transaction.apply().unwrap();
        assert!(fs::metadata(&exe).unwrap().len() > 16);
        if !cfg!(target_os = "macos") {
            assert_eq!(fs::read(&other).unwrap(), b"keep me");
            assert!(plan.target.join(CORE).is_file());
        }

        transaction.rollback().unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"previous binary");
        assert_eq!(fs::read(&other).unwrap(), b"keep me");
        assert!(!plan.target.join(CORE).exists());
    }
}
