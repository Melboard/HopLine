use crate::store;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::ErrorKind,
    net::{Ipv4Addr, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const RETRY: Duration = Duration::from_millis(100);

#[derive(Deserialize, Serialize)]
struct Endpoint {
    port: u16,
    token: [u8; 16],
}

pub struct Instance {
    _lock: File,
    path: PathBuf,
    endpoint: Endpoint,
    socket: UdpSocket,
    stopping: Arc<AtomicBool>,
    listener: Option<JoinHandle<()>>,
}

impl Instance {
    pub fn claim(dir: &Path) -> Result<Option<Self>> {
        let lock_path = dir.join("app.lock");
        let path = dir.join("app.endpoint.json");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(lock) = store::try_lock(&lock_path).context("无法访问 HopLine 实例锁")?
            {
                let socket =
                    UdpSocket::bind((LOCAL, 0)).context("无法建立 HopLine 本地唤醒通道")?;
                let endpoint = Endpoint {
                    port: socket.local_addr()?.port(),
                    token: *uuid::Uuid::new_v4().as_bytes(),
                };
                return Ok(Some(Self {
                    _lock: lock,
                    path,
                    endpoint,
                    socket,
                    stopping: Arc::new(AtomicBool::new(false)),
                    listener: None,
                }));
            }
            if let Some(endpoint) = store::read::<Endpoint>(&path)?
                && notify(&endpoint)?
            {
                return Ok(None);
            }
            if Instant::now() >= deadline {
                bail!(
                    "另一个 HopLine 实例仍在后台运行。请在菜单栏或系统托盘选择「退出」，再打开此版本。"
                );
            }
            thread::sleep(RETRY);
        }
    }

    pub fn listen(&mut self, mut show: impl FnMut() + Send + 'static) -> Result<()> {
        let socket = self.socket.try_clone()?;
        socket.set_read_timeout(Some(Duration::from_secs(1)))?;
        let token = self.endpoint.token;
        let stopping = Arc::clone(&self.stopping);
        self.listener = Some(thread::Builder::new().name("hopline-reopen".into()).spawn(
            move || {
                let mut packet = [0; 17];
                while !stopping.load(Ordering::Acquire) {
                    match socket.recv_from(&mut packet) {
                        Ok((16, from)) if from.ip().is_loopback() && packet[..16] == token => {
                            if stopping.load(Ordering::Acquire) {
                                break;
                            }
                            show();
                            let _ = socket.send_to(&token, from);
                        }
                        Ok(_) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                ErrorKind::WouldBlock
                                    | ErrorKind::TimedOut
                                    | ErrorKind::Interrupted
                            ) => {}
                        Err(_) => break,
                    }
                }
            },
        )?);
        store::write(&self.path, &self.endpoint).context("无法保存 HopLine 本地唤醒地址")
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(listener) = self.listener.take() {
            let _ = self
                .socket
                .send_to(&self.endpoint.token, (LOCAL, self.endpoint.port));
            let _ = listener.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

fn notify(endpoint: &Endpoint) -> std::io::Result<bool> {
    let socket = UdpSocket::bind((LOCAL, 0))?;
    socket.connect((LOCAL, endpoint.port))?;
    socket.set_read_timeout(Some(RETRY))?;
    socket.send(&endpoint.token)?;
    let mut reply = [0; 17];
    match socket.recv(&mut reply) {
        Ok(size) => Ok(size == 16 && reply[..16] == endpoint.token),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::WouldBlock
                    | ErrorKind::TimedOut
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_launch_reopens_the_owner_and_a_stale_lock_file_is_reusable() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = Instance::claim(dir.path()).unwrap().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        first.listen(move || tx.send(()).unwrap()).unwrap();
        assert!(Instance::claim(dir.path()).unwrap().is_none());
        rx.recv_timeout(Duration::from_secs(1)).unwrap();
        drop(first);
        assert!(dir.path().join("app.lock").is_file());
        assert!(Instance::claim(dir.path()).unwrap().is_some());
    }
}
