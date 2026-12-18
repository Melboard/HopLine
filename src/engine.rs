use crate::{
    config::{self, Capture, Kernel, Mode},
    guard,
    links::{CORE_NODE, Node},
    store, sysproxy,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

const TICK: Duration = Duration::from_millis(300);
const START_TIMEOUT: Duration = Duration::from_secs(15);
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(90);
const LOOPBACK: &str = "127.0.0.1:0";

// Orders the app sends to its worker.
const STOP: u8 = b'q';
const LOCK: u8 = b'l';

#[derive(Serialize, Deserialize)]
struct Launch {
    #[serde(default)]
    kernel: Kernel,
    #[serde(default)]
    handoff: bool,
    capture: Capture,
    controller: SocketAddr,
    port: u16,
    secret: String,
    journal: PathBuf,
    /// Lock the firewall to this server for as long as the session runs.
    #[serde(default)]
    guard: Option<IpAddr>,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Ready,
    Locked,
    Stopped,
    Error(String),
}

pub struct Profile {
    pub kernel: Kernel,
    pub node: Node,
    pub mode: Mode,
    pub capture: Capture,
    /// Keep all other traffic off the network until the user disconnects.
    pub guarded: bool,
}

impl Profile {
    fn guard(&self) -> Result<Option<IpAddr>> {
        if !self.guarded {
            return Ok(None);
        }
        // Resolving a hostname would itself need DNS outside the tunnel.
        let server = self.node.server_ip();
        Ok(Some(
            server.context("Claude 模式的节点地址必须是 IP，不能是域名")?,
        ))
    }
}

pub enum Action {
    Connect(Box<Profile>),
    /// Stop the session and lift the firewall lock, if there is one.
    Disconnect,
    Test,
    Shutdown,
}

pub enum Event {
    Online {
        port: u16,
        guarded: bool,
        kernel: Kernel,
    },
    Offline,
    Error(String),
    Latency(Result<u64, String>),
}

pub struct Backend {
    pub send: mpsc::Sender<Action>,
    pub events: mpsc::Receiver<Event>,
    cancelled: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Backend {
    pub fn spawn(dir: PathBuf, ctx: eframe::egui::Context) -> Self {
        let (send, commands) = mpsc::channel();
        let (event_tx, events) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = cancelled.clone();
        let thread = thread::spawn(move || {
            let notify = |event| {
                let _ = event_tx.send(event);
                ctx.request_repaint();
            };
            let mut session: Option<Session> = None;
            let journal = dir.join("system-proxy.json");
            if let Err(error) = sysproxy::recover(&journal) {
                notify(Event::Error(format!("系统代理恢复失败。{error:#}")));
            }
            loop {
                let action = match commands.recv_timeout(if session.is_some() {
                    TICK
                } else {
                    Duration::from_secs(30)
                }) {
                    Ok(action) => action,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if let Some(running) = &session
                            && running.disconnected()
                        {
                            let mut stopped = session.take().expect("checked session");
                            let _ = stopped.stop();
                            notify(Event::Error(format!(
                                "{} 已退出，代理已停止",
                                stopped.launch.kernel.label()
                            )));
                        }
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                match action {
                    Action::Connect(mut profile) => {
                        profile.kernel = profile
                            .kernel
                            .resolve(&profile.node, profile.capture, profile.guarded)
                            .0;
                        if guard::locked() && !profile.guarded {
                            notify(Event::Error("请先关闭 Claude 模式并解锁".into()));
                            if let Some(running) = &session {
                                notify(running.online());
                            }
                            continue;
                        }
                        let guard = match profile.guard() {
                            Ok(guard) => guard,
                            Err(error) => {
                                notify(Event::Error(format!("{error:#}")));
                                if let Some(running) = &session {
                                    notify(running.online());
                                }
                                continue;
                            }
                        };
                        if let Some(running) = &mut session
                            && running.launch.kernel == Kernel::Mihomo
                            && profile.kernel == Kernel::Mihomo
                            && running.launch.capture == profile.capture
                            && (guard.is_some() || running.launch.guard.is_none())
                            && !running.disconnected()
                        {
                            let switched = guard
                                .map_or(Ok(()), |server| running.lock(server))
                                .and_then(|()| running.reload(&profile.node, profile.mode));
                            match switched {
                                Ok(()) => notify(running.online()),
                                Err(error) => {
                                    if let Some(mut running) = session.take() {
                                        let _ = running.stop();
                                    }
                                    notify(Event::Error(format!("切换配置失败。{error:#}")));
                                }
                            }
                            continue;
                        }
                        // A guarded session locks the firewall before the old
                        // proxy goes away, so nothing connects directly meanwhile.
                        let mut previous = session.take();
                        if guard.is_none()
                            && let Some(mut running) = previous.take()
                            && let Err(error) = running.stop()
                        {
                            notify(Event::Error(format!("{error:#}")));
                            continue;
                        }
                        let started = (|| {
                            if previous.is_none() {
                                sysproxy::recover(&journal)?;
                            }
                            Session::start(&dir, &profile, guard, &worker_cancelled, &mut previous)
                        })();
                        match started {
                            Ok(running) => {
                                if let Some(mut previous) = previous
                                    && let Err(error) = previous.stop()
                                {
                                    notify(Event::Error(format!("{error:#}")));
                                }
                                notify(running.online());
                                session = Some(running);
                            }
                            Err(error) => {
                                notify(Event::Error(format!("{error:#}")));
                                session = previous.filter(|running| !running.disconnected());
                                if let Some(running) = &session {
                                    notify(running.online());
                                }
                            }
                        }
                    }
                    Action::Disconnect => {
                        let unlocked = if guard::locked() {
                            release_guard(&worker_cancelled)
                        } else {
                            Ok(())
                        };
                        // Without the password the session carries on untouched.
                        let result = unlocked.and_then(|()| {
                            session.take().map_or(Ok(()), |mut running| running.stop())
                        });
                        match result {
                            Ok(()) => notify(Event::Offline),
                            Err(error) => {
                                notify(Event::Error(format!("{error:#}")));
                                if let Some(running) = &session {
                                    notify(running.online());
                                }
                            }
                        }
                    }
                    Action::Test => {
                        let result = session
                            .as_ref()
                            .context("请先连接节点")
                            .and_then(Session::delay);
                        notify(Event::Latency(result.map_err(|error| error.to_string())));
                    }
                    Action::Shutdown => break,
                }
            }
        });
        Self {
            send,
            events,
            cancelled,
            thread: Some(thread),
        }
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        let _ = self.send.send(Action::Shutdown);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

struct Session {
    stream: TcpStream,
    launch: Launch,
    approval: Approval,
    folder: tempfile::TempDir,
    cache: PathBuf,
    stopped: bool,
}

impl Session {
    fn start(
        dir: &Path,
        profile: &Profile,
        guard: Option<IpAddr>,
        cancelled: &AtomicBool,
        previous: &mut Option<Session>,
    ) -> Result<Self> {
        let capture = profile.capture;
        let folder = tempfile::Builder::new()
            .prefix("session-")
            .tempdir_in(dir)?;
        let assets = assets_dir()?;
        let cache = dir.join("rule-cache");
        if profile.kernel == Kernel::Mihomo {
            let session_rules = folder.path().join("rules");
            fs::create_dir_all(&session_rules)?;
            for (name, _) in config::RULES {
                let filename = format!("{name}.mrs");
                let cached = cache.join(&filename);
                let seed = assets.join("rules").join(&filename);
                let source = if cached.is_file() { cached } else { seed };
                if source.is_file() {
                    let target = session_rules.join(&filename);
                    fs::copy(&source, &target)?;
                    preserve_time(
                        &fs::File::open(source)?,
                        &fs::File::options().write(true).open(target)?,
                    )?;
                }
            }
        }
        let listener = TcpListener::bind(LOOPBACK)?;
        listener.set_nonblocking(true)?;
        let token = Uuid::new_v4().simple().to_string();
        let controller = TcpListener::bind(LOOPBACK)?;
        let mixed = TcpListener::bind(LOOPBACK)?;
        let launch = Launch {
            kernel: profile.kernel,
            handoff: guard.is_some() && previous.is_some(),
            capture,
            controller: controller.local_addr()?,
            port: mixed.local_addr()?.port(),
            secret: Uuid::new_v4().simple().to_string(),
            journal: dir.join("system-proxy.json"),
            guard,
        };
        let rendered = match profile.kernel {
            Kernel::Xray => crate::xray::render(
                &profile.node,
                profile.mode,
                launch.port,
                launch.controller.port(),
                &assets.join("rules"),
            )?,
            Kernel::Mihomo => config::render(
                &profile.node,
                profile.mode,
                capture,
                launch.controller,
                launch.port,
                &launch.secret,
            ),
        };
        store::write(&folder.path().join(launch.config_name()), &rendered)?;
        store::write(&folder.path().join("launch.json"), &launch)?;
        drop((controller, mixed));
        let address = listener.local_addr()?.to_string();
        let args = [
            OsStr::new("--engine-worker"),
            OsStr::new(&address),
            OsStr::new(&token),
            folder.path().as_os_str(),
        ];
        let mut approval = spawn_worker(&args, capture, guard.is_some())?;
        let deadline = Instant::now()
            + if capture == Capture::Tun {
                APPROVAL_TIMEOUT
            } else {
                START_TIMEOUT
            };
        let stream = (|| -> Result<TcpStream> {
            loop {
                ensure!(!cancelled.load(Ordering::Relaxed), "启动已取消");
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Some(stream) = authenticate_worker(stream, token.as_bytes())? {
                            return Ok(stream);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(error) => return Err(error).context("无法接收代理进程连接"),
                }
                if approval.exited()? {
                    bail!(if capture == Capture::Tun {
                        "TUN 未获得管理员授权"
                    } else {
                        "无法启动代理进程"
                    });
                }
                ensure!(Instant::now() < deadline, "等待代理进程启动超时");
                thread::sleep(Duration::from_millis(40));
            }
        })();
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                approval.kill();
                return Err(error);
            }
        };
        let mut session = Self {
            stream,
            launch,
            approval,
            folder,
            cache,
            stopped: false,
        };
        session
            .stream
            .set_read_timeout(Some(START_TIMEOUT + Duration::from_secs(3)))?;
        if session.launch.handoff {
            match read_reply(&mut session.stream)? {
                Reply::Locked => {
                    // Only retire the ordinary proxy once the new worker holds the lock.
                    if let Some(mut old) = previous.take() {
                        old.stop()?;
                    }
                    session.stream.write_all(b"y")?;
                }
                Reply::Error(error) => bail!("{error}"),
                _ => bail!("防火墙锁未确认"),
            }
        }
        match read_reply(&mut session.stream)? {
            Reply::Ready => {
                session.stream.set_nonblocking(true)?;
                Ok(session)
            }
            Reply::Error(error) => bail!("{error}"),
            Reply::Stopped | Reply::Locked => bail!("代理进程提前退出"),
        }
    }

    fn online(&self) -> Event {
        Event::Online {
            port: self.launch.port,
            kernel: self.launch.kernel,
            guarded: self.launch.guard.is_some(),
        }
    }

    fn disconnected(&self) -> bool {
        let mut byte = [0];
        !matches!(self.stream.peek(&mut byte), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    }

    /// Locks the firewall of a running TUN session without another prompt.
    fn lock(&mut self, server: IpAddr) -> Result<()> {
        if self.launch.guard == Some(server) {
            return Ok(());
        }
        store::write(&self.folder.path().join("guard.json"), &server)?;
        self.stream.set_nonblocking(false)?;
        self.stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        self.stream.write_all(&[LOCK])?;
        match read_reply(&mut self.stream)? {
            Reply::Locked => {}
            Reply::Error(error) => bail!("{error}"),
            Reply::Ready | Reply::Stopped => bail!("防火墙锁没有生效"),
        }
        self.stream.set_nonblocking(true)?;
        self.launch.guard = Some(server);
        Ok(())
    }

    /// A firewall lock outlives the session on purpose; see `release_guard`.
    fn stop(&mut self) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        if self.launch.guard.is_some() && guard::locked() {
            // The worker stays until the lock is lifted or a new one takes over.
            let _ = self.stream.shutdown(Shutdown::Both);
            return Ok(());
        }
        let result = (|| -> Result<()> {
            self.stream.set_nonblocking(false)?;
            self.stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let _ = self.stream.write_all(&[STOP]);
            match read_reply(&mut self.stream)? {
                Reply::Stopped => Ok(()),
                Reply::Error(error) => bail!("{error}"),
                Reply::Ready | Reply::Locked => bail!("等待代理进程退出失败"),
            }
        })();
        let _ = self.stream.shutdown(Shutdown::Both);
        for _ in 0..10 {
            if self.approval.exited().unwrap_or_default() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        if let Err(error) = persist_rules(self.folder.path(), &self.cache) {
            eprintln!("rule cache: {error}");
        }
        result
    }

    fn delay(&self) -> Result<u64> {
        if self.launch.kernel == Kernel::Xray {
            return crate::xray::delay(self.launch.controller).context("Xray 节点测试失败");
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("timeout", "4500")
            .append_pair("url", config::NODE_TEST_URL)
            .finish();
        let path = format!("/proxies/{CORE_NODE}/delay?{query}");
        let value = request(&self.launch, "GET", &path, "", Duration::from_secs(5))
            .context("节点测试超时")?;
        value["delay"]
            .as_u64()
            .context("节点不可达，请检查节点信息和网络")
    }

    fn reload(&self, node: &Node, mode: Mode) -> Result<()> {
        let config = config::render(
            node,
            mode,
            self.launch.capture,
            self.launch.controller,
            self.launch.port,
            &self.launch.secret,
        );
        let payload = serde_json::json!({"payload":config.to_string()}).to_string();
        request(
            &self.launch,
            "PUT",
            "/configs?force=true",
            &payload,
            START_TIMEOUT,
        )?;
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn persist_rules(session: &Path, cache: &Path) -> Result<()> {
    fs::create_dir_all(cache)?;
    for (name, _) in config::RULES {
        let filename = format!("{name}.mrs");
        let source = session.join("rules").join(&filename);
        if source.is_file() {
            let mut target = tempfile::NamedTempFile::new_in(cache)?;
            let mut source = fs::File::open(source)?;
            io::copy(&mut source, target.as_file_mut())?;
            preserve_time(&source, target.as_file())?;
            target
                .persist(cache.join(filename))
                .map_err(|error| error.error)?;
        }
    }
    Ok(())
}

fn preserve_time(source: &fs::File, target: &fs::File) -> Result<()> {
    let time = source.metadata()?.modified()?;
    target.set_times(fs::FileTimes::new().set_modified(time))?;
    Ok(())
}

fn authenticate_worker(mut stream: TcpStream, token: &[u8]) -> Result<Option<TcpStream>> {
    // Darwin inherits O_NONBLOCK from the listener. Read timeouts only apply
    // in blocking mode, including the subsequent wait for Mihomo readiness.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_millis(600)))?;
    stream.set_write_timeout(Some(Duration::from_millis(600)))?;
    let mut claimed = [0; 32];
    if stream.read_exact(&mut claimed).is_err() || claimed != token {
        return Ok(None);
    }
    stream.write_all(b"y")?;
    Ok(Some(stream))
}

fn read_reply(stream: &mut TcpStream) -> Result<Reply> {
    let mut line = String::new();
    BufReader::new(stream.take(16_384)).read_line(&mut line)?;
    ensure!(!line.is_empty(), "代理进程已退出");
    Ok(serde_json::from_str(&line)?)
}

fn send_reply(stream: &mut TcpStream, value: Reply) -> Result<()> {
    serde_json::to_writer(&mut *stream, &value)?;
    stream.write_all(b"\n")?;
    Ok(())
}

pub fn worker_main(mut args: impl Iterator<Item = OsString>) -> Result<()> {
    let address: SocketAddr = args
        .next()
        .context("missing address")?
        .to_string_lossy()
        .parse()?;
    let token = args.next().context("missing token")?;
    let folder = PathBuf::from(args.next().context("missing session path")?);
    ensure!(address.ip().is_loopback(), "invalid address");
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(token.to_string_lossy().as_bytes())?;
    let mut acknowledgment = [0];
    stream.read_exact(&mut acknowledgment)?;
    ensure!(acknowledgment == *b"y", "invalid acknowledgment");
    stream.set_read_timeout(Some(TICK))?;
    match run_worker(&mut stream, &folder) {
        Ok(()) => send_reply(&mut stream, Reply::Stopped),
        Err(error) => send_reply(&mut stream, Reply::Error(format!("{error:#}"))),
    }
}

impl Launch {
    fn config_name(&self) -> &'static str {
        match self.kernel {
            Kernel::Mihomo => "config.yaml",
            Kernel::Xray => "config.json",
        }
    }

    fn command(&self, assets: &Path, folder: &Path) -> Result<Command> {
        ensure!(
            self.kernel == Kernel::Mihomo
                || (self.guard.is_none() && self.capture == Capture::System),
            "TUN 和 Claude 模式需要 Mihomo"
        );
        let executable = assets.join(self.kernel.executable());
        ensure!(
            executable.is_file(),
            "安装包中缺少 {} 内核",
            self.kernel.label()
        );
        let mut command = Command::new(executable);
        match self.kernel {
            Kernel::Mihomo => command.args(["-d", ".", "-f", self.config_name()]),
            Kernel::Xray => command.args(["run", "-c", self.config_name()]),
        };
        command
            .current_dir(folder)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (name, _) in std::env::vars_os() {
            let key = name.to_string_lossy().to_ascii_uppercase();
            if ["CLASH_", "MIHOMO_", "XRAY_", "XRAY."]
                .iter()
                .any(|prefix| key.starts_with(prefix))
            {
                command.env_remove(name);
            }
        }
        hide_console(&mut command);
        Ok(command)
    }
    fn ready(&self) -> bool {
        match self.kernel {
            Kernel::Mihomo => request(self, "GET", "/version", "", TICK).is_ok(),
            Kernel::Xray => TcpStream::connect_timeout(&self.controller, TICK).is_ok(),
        }
    }
}

fn run_worker(stream: &mut TcpStream, folder: &Path) -> Result<()> {
    let launch: Launch = store::read(&folder.join("launch.json"))?.context("启动参数缺失")?;
    let mut command = launch.command(&assets_dir()?, folder)?;
    let name = launch.kernel.label();
    if let Some(server) = launch.guard {
        guard::engage(server)?;
    }
    if launch.handoff {
        ensure!(launch.guard.is_some(), "缺少防火墙锁");
        send_reply(stream, Reply::Locked)?;
        stream.set_read_timeout(Some(START_TIMEOUT))?;
        let mut ack = [0];
        stream.read_exact(&mut ack)?;
        ensure!(ack == *b"y", "旧内核尚未退出");
        stream.set_read_timeout(Some(TICK))?;
    }
    let mut core = Core {
        child: command
            .spawn()
            .with_context(|| format!("无法运行 {name} 内核"))?,
        launch: &launch,
    };
    let stdout = core.child.stdout.take().context("无法读取内核状态")?;
    let (tun_tx, tun_rx) = mpsc::sync_channel(1);
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("[TUN] Tun adapter listening") {
                let _ = tun_tx.try_send(true);
            } else if line.contains("Start TUN listening error") {
                let _ = tun_tx.try_send(false);
            }
        }
    });
    let deadline = Instant::now() + START_TIMEOUT;
    let mut tun_ready = launch.capture != Capture::Tun;
    let mixed = SocketAddr::from(([127, 0, 0, 1], launch.port));
    loop {
        if launch.guard.is_some() {
            follow_tunnel();
        }
        ensure!(!core.exited()?, "{name} 启动失败，请检查节点格式");
        if let Ok(status) = tun_rx.try_recv() {
            ensure!(status, "Mihomo 无法创建 TUN 网卡");
            tun_ready = true;
        }
        if tun_ready && launch.ready() && TcpStream::connect_timeout(&mixed, TICK).is_ok() {
            break;
        }
        ensure!(Instant::now() < deadline, "等待 {name} 就绪超时");
        match next_order(stream)? {
            None | Some(LOCK) => {}
            Some(_) => return Ok(()),
        }
    }
    let proxy = if launch.capture == Capture::System {
        Some(sysproxy::SystemProxy::apply(&launch.journal, launch.port)?)
    } else {
        None
    };
    // These name the core's control secret, which could switch the tunnel off.
    for name in ["launch.json", launch.config_name()] {
        let _ = fs::remove_file(folder.join(name));
    }
    let mut guarded = launch.guard.is_some();
    let ready = send_reply(stream, Reply::Ready);
    if !guarded {
        ready?;
    }
    let result = loop {
        if guarded {
            follow_tunnel();
        }
        match next_order(stream) {
            // A locked VPN outlives the app, so killing the app changes nothing.
            Ok(Some(STOP)) | Err(_) if guarded && guard::held() && !core.exited()? => {
                thread::sleep(TICK);
            }
            Ok(None) if guarded && !guard::held() => break Ok(()),
            Ok(None) if !core.exited()? => {}
            Ok(None) => break Err(anyhow::anyhow!("{name} 已退出，代理已停止")),
            Ok(Some(LOCK)) => {
                let locked = store::read(&folder.join("guard.json"))
                    .and_then(|server| server.context("防火墙锁参数缺失"))
                    .and_then(guard::engage);
                guarded |= locked.is_ok();
                let sent = send_reply(
                    stream,
                    match locked {
                        Ok(()) => Reply::Locked,
                        Err(error) => Reply::Error(format!("{error:#}")),
                    },
                );
                if !guarded {
                    sent?;
                }
            }
            Ok(Some(_)) => break Ok(()),
            Err(error) => break Err(error),
        }
    };
    if let Some(proxy) = proxy {
        proxy.restore().context("系统代理恢复失败")?;
    }
    drop(core);
    result
}

/// Keeps the lock open to the tunnel, whose interface Windows renames on every
/// start or reload of Mihomo.
fn follow_tunnel() {
    #[cfg(windows)]
    if guard::held()
        && let Err(error) = guard::follow_tunnel()
    {
        eprintln!("tunnel rule: {error:#}");
    }
}

/// Waits one tick for an order. A vanished app counts as a plain stop, which
/// leaves any firewall lock in place.
fn next_order(stream: &mut TcpStream) -> Result<Option<u8>> {
    let mut byte = [0];
    match stream.read(&mut byte) {
        Ok(0) => Ok(Some(STOP)),
        Ok(_) => Ok(Some(byte[0]).filter(|order| [STOP, LOCK].contains(order))),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// Lifts the lock once the system has asked for an administrator.
fn release_guard(cancelled: &AtomicBool) -> Result<()> {
    // On Windows only the installed copy, which users cannot change, runs
    // elevated while locked.
    #[cfg(windows)]
    let exe = guard::program().ok().filter(|program| program.is_file());
    #[cfg(not(windows))]
    let exe = None;
    let exe = match exe {
        Some(exe) => exe,
        None => std::env::current_exe()?,
    };
    let mut approval = elevated(&exe, &[OsStr::new("--release-guard")])
        .map_err(|error| anyhow::anyhow!("{error:#}，所以没有解锁"))?;
    while !approval.exited()? {
        if cancelled.load(Ordering::Relaxed) {
            approval.kill();
            bail!("解锁已取消");
        }
        thread::sleep(Duration::from_millis(40));
    }
    if guard::locked() {
        bail!(if guard::claude_running() {
            if cfg!(windows) {
                "Claude 还开着，所以没有解锁。请先退出 Claude，包括托盘里的 Claude 和命令行里的 claude"
            } else {
                "Claude 还开着，所以没有解锁。请先按 Command+Q 退出 Claude"
            }
        } else if cfg!(windows) {
            "没有解锁成功，锁还开着"
        } else {
            "没有输入正确的密码，所以没有解锁"
        });
    }
    Ok(())
}

/// The process behind an administrator prompt, or the worker itself.
enum Approval {
    Child(Child),
    #[cfg(windows)]
    Elevated(std::os::windows::io::OwnedHandle),
}

impl Approval {
    fn exited(&mut self) -> io::Result<bool> {
        match self {
            Self::Child(child) => Ok(child.try_wait()?.is_some()),
            #[cfg(windows)]
            Self::Elevated(process) => {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::{
                    Foundation::WAIT_OBJECT_0, System::Threading::WaitForSingleObject,
                };
                Ok(unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } == WAIT_OBJECT_0)
            }
        }
    }

    fn kill(&mut self) {
        match self {
            Self::Child(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            Self::Elevated(process) => {
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::System::Threading::{
                    TerminateProcess, WaitForSingleObject,
                };
                unsafe {
                    TerminateProcess(process.as_raw_handle(), 1);
                    WaitForSingleObject(process.as_raw_handle(), 1000);
                }
            }
        }
    }
}

struct Core<'a> {
    child: Child,
    launch: &'a Launch,
}

impl Core<'_> {
    fn exited(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_some())
    }
}

impl Drop for Core<'_> {
    fn drop(&mut self) {
        if self.exited().unwrap_or(false) {
            return;
        }
        if self.launch.capture == Capture::Tun {
            let _ = request(
                self.launch,
                "PATCH",
                "/configs",
                r#"{"tun":{"enable":false}}"#,
                Duration::from_secs(1),
            );
        }
        #[cfg(unix)]
        {
            unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
            for _ in 0..10 {
                if self.exited().unwrap_or(false) {
                    return;
                }
                thread::sleep(Duration::from_millis(40));
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn request(
    launch: &Launch,
    method: &str,
    path: &str,
    content: &str,
    timeout: Duration,
) -> Result<Value> {
    let mut stream = TcpStream::connect_timeout(&launch.controller, TICK)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(TICK))?;
    write!(
        stream,
        "{method} {path} HTTP/1.0\r\nHost: localhost\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        launch.secret,
        content.len(),
        content
    )?;
    let mut response = String::new();
    stream.take(16_384).read_to_string(&mut response)?;
    let (headers, body) = response
        .split_once("\r\n\r\n")
        .context("内核没有返回有效数据")?;
    ensure!(
        headers
            .split_whitespace()
            .nth(1)
            .is_some_and(|status| status.starts_with('2')),
        "内核请求失败"
    );
    Ok(if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(body)?
    })
}

fn assets_dir() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let adjacent = exe.parent().context("找不到程序目录")?;
    #[cfg(target_os = "macos")]
    if adjacent.ends_with("MacOS") {
        return Ok(adjacent.join("../Resources"));
    }
    Ok(adjacent.to_owned())
}

fn hide_console(_command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        _command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
}

fn spawn_worker(args: &[&OsStr], capture: Capture, guarded: bool) -> Result<Approval> {
    let exe = std::env::current_exe()?;
    #[cfg(windows)]
    if guarded {
        let (program, args) = guard::launcher(args)?;
        let args: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        return elevated(&program, &args);
    }
    #[cfg(not(windows))]
    let _ = guarded;
    if capture == Capture::Tun {
        return elevated(&exe, args);
    }
    let mut command = Command::new(exe);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    hide_console(&mut command);
    Ok(Approval::Child(command.spawn()?))
}

#[cfg(target_os = "windows")]
fn elevated(exe: &Path, args: &[&OsStr]) -> Result<Approval> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows_sys::Win32::{
        Foundation::ERROR_CANCELLED,
        UI::{
            Shell::{
                SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
            },
            WindowsAndMessaging::SW_HIDE,
        },
    };
    let wide = |value: &OsStr| value.encode_wide().chain([0]).collect::<Vec<_>>();
    // A Windows path cannot contain a literal quote. The session path ends in
    // a generated directory name, so quoting keeps its trailing argument intact.
    let mut parameters = Vec::new();
    for argument in args {
        if !parameters.is_empty() {
            parameters.push(b' ' as u16);
        }
        parameters.push(b'"' as u16);
        parameters.extend(argument.encode_wide());
        parameters.push(b'"' as u16);
    }
    parameters.push(0);
    let verb = wide(OsStr::new("runas"));
    let file = wide(exe.as_os_str());
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    // Keep the process handle so that its end can be awaited.
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = parameters.as_ptr();
    info.nShow = SW_HIDE;
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            bail!("没有获得管理员授权");
        }
        return Err(error).context("无法以管理员身份运行");
    }
    ensure!(!info.hProcess.is_null(), "无法跟踪管理员进程");
    Ok(Approval::Elevated(unsafe {
        std::os::windows::io::OwnedHandle::from_raw_handle(info.hProcess)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn runtime() -> Option<(PathBuf, PathBuf)> {
        let dir = PathBuf::from(std::env::var_os("HOPLINE_TEST_RUNTIME")?);
        let executable = dir.join(if cfg!(windows) {
            "mihomo.exe"
        } else {
            "mihomo"
        });
        assert!(executable.is_file());
        Some((dir, executable))
    }

    fn launch() -> Launch {
        let controller = TcpListener::bind(LOOPBACK).unwrap();
        let mixed = TcpListener::bind(LOOPBACK).unwrap();
        Launch {
            kernel: Kernel::Mihomo,
            handoff: false,
            capture: Capture::System,
            controller: controller.local_addr().unwrap(),
            port: mixed.local_addr().unwrap().port(),
            secret: Uuid::new_v4().to_string(),
            journal: PathBuf::new(),
            guard: None,
        }
    }

    #[test]
    fn waits_for_worker_handshake_and_delayed_ready_reply() {
        let listener = TcpListener::bind(LOOPBACK).unwrap();
        let address = listener.local_addr().unwrap();
        let token = *b"0123456789abcdef0123456789abcdef";
        let mut worker = TcpStream::connect(address).unwrap();
        worker
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (stream, _) = listener.accept().unwrap();
        // Reproduce the flags inherited from a nonblocking listener on macOS.
        stream.set_nonblocking(true).unwrap();
        let child = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            worker.write_all(&token).unwrap();
            let mut ack = [0];
            worker.read_exact(&mut ack).unwrap();
            assert_eq!(ack, *b"y");
            thread::sleep(Duration::from_millis(60));
            send_reply(&mut worker, Reply::Ready).unwrap();
        });
        let mut stream = authenticate_worker(stream, &token).unwrap().unwrap();
        assert!(matches!(read_reply(&mut stream).unwrap(), Reply::Ready));
        child.join().unwrap();
    }

    #[test]
    fn a_vanished_app_stops_the_worker_without_unlocking() {
        let listener = TcpListener::bind(LOOPBACK).unwrap();
        let mut app = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut worker, _) = listener.accept().unwrap();
        worker.set_read_timeout(Some(TICK)).unwrap();
        assert_eq!(next_order(&mut worker).unwrap(), None);
        app.write_all(b"?l").unwrap();
        assert_eq!(next_order(&mut worker).unwrap(), None);
        assert_eq!(next_order(&mut worker).unwrap(), Some(LOCK));
        drop(app);
        assert_eq!(next_order(&mut worker).unwrap(), Some(STOP));
    }

    #[test]
    fn guarded_profiles_need_an_ip_server() {
        let profile = |link: &str, guarded| Profile {
            kernel: Kernel::Mihomo,
            node: crate::links::parse(link).unwrap(),
            mode: Mode::Global,
            capture: Capture::Tun,
            guarded,
        };
        let by_ip = profile("hy2://test@203.0.113.7:443", true);
        assert_eq!(by_ip.guard().unwrap(), Some("203.0.113.7".parse().unwrap()));
        assert!(profile("hy2://test@example.org:443", true).guard().is_err());
        assert_eq!(
            profile("hy2://test@example.org:443", false)
                .guard()
                .unwrap(),
            None
        );
    }

    #[test]
    fn bundled_mihomo_accepts_all_modes() {
        let Some((runtime, engine)) = runtime() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules");
        fs::create_dir(&rules).unwrap();
        for (name, _) in config::RULES {
            let filename = format!("{name}.mrs");
            fs::copy(runtime.join("rules").join(&filename), rules.join(&filename)).unwrap();
        }
        let launch = launch();
        for capture in [Capture::System, Capture::Tun] {
            for mode in Mode::ALL {
                let link = if capture == Capture::Tun {
                    "hy2://test@localhost:443"
                } else {
                    "vless://c5515518-ced0-4489-a2e3-6e5ffd6dc372@localhost:443?security=tls&type=ws"
                };
                let node = crate::links::parse(link).unwrap();
                let cfg = config::render(
                    &node,
                    mode,
                    capture,
                    launch.controller,
                    launch.port,
                    &launch.secret,
                );
                store::write(&dir.path().join("config.yaml"), &cfg).unwrap();
                let output = Command::new(&engine)
                    .args(["-t", "-d", ".", "-f", "config.yaml"])
                    .current_dir(dir.path())
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{} / {}: {} {}",
                    mode.label(),
                    capture.label(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }

    #[test]
    fn switch_cores_in_both_directions_reuses_node_and_ports() {
        let Some((assets, _)) = runtime() else { return };
        let dir = tempfile::tempdir().unwrap();
        let mut client = launch();
        let node =
            crate::links::parse("vless://c5515518-ced0-4489-a2e3-6e5ffd6dc372@127.0.0.1:443")
                .unwrap();
        let original = node.outbound.clone();
        for kernel in [Kernel::Mihomo, Kernel::Xray, Kernel::Mihomo] {
            client.kernel = kernel;
            let cfg = match kernel {
                Kernel::Mihomo => config::render(
                    &node,
                    Mode::Global,
                    client.capture,
                    client.controller,
                    client.port,
                    &client.secret,
                ),
                Kernel::Xray => crate::xray::render(
                    &node,
                    Mode::Overseas,
                    client.port,
                    client.controller.port(),
                    &assets.join("rules"),
                )
                .unwrap(),
            };
            let core =
                start_test_core(&assets.join(kernel.executable()), dir.path(), &client, &cfg);
            let mut stream = TcpStream::connect(("127.0.0.1", client.port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).unwrap();
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(reply, [5, 0]);
            drop(stream);
            drop(core);
            assert_eq!(node.outbound, original);
            assert!(TcpStream::connect_timeout(&client.controller, TICK).is_err());
        }
    }

    #[test]
    fn sends_http_through_local_vless_and_reloads_in_place() {
        through_local_vless(Kernel::Mihomo);
    }

    #[test]
    fn xray_mixed_inbound_sends_http_through_same_vless_node() {
        through_local_vless(Kernel::Xray);
    }

    fn through_local_vless(kernel: Kernel) {
        let Some((assets, engine)) = runtime() else {
            return;
        };
        let server_dir = tempfile::tempdir().unwrap();
        let server = launch();
        let uuid = "c5515518-ced0-4489-a2e3-6e5ffd6dc372";
        let config = json!({
            "mode":"rule","rules":["MATCH,DIRECT"],"log-level":"info",
            "external-controller":server.controller.to_string(), "secret":server.secret,
            "listeners":[{"name":"test-vless","type":"vless","listen":"127.0.0.1","port":server.port.to_string(),"allow-insecure":true,
                "users":[{"username":"test","uuid":uuid}]}]
        });
        let mut remote = start_test_core(&engine, server_dir.path(), &server, &config);
        let client_dir = tempfile::tempdir().unwrap();
        let mut client = launch();
        client.kernel = kernel;
        let node =
            crate::links::parse(&format!("vless://{uuid}@127.0.0.1:{}", server.port)).unwrap();
        let config = config::render(
            &node,
            Mode::Global,
            Capture::System,
            client.controller,
            client.port,
            &client.secret,
        );
        let mut local = if kernel == Kernel::Xray {
            let rendered = crate::xray::render(
                &node,
                Mode::Global,
                client.port,
                client.controller.port(),
                &assets.join("rules"),
            )
            .unwrap();
            start_test_core(
                &assets.join(kernel.executable()),
                client_dir.path(),
                &client,
                &rendered,
            )
        } else {
            start_test_core(&engine, client_dir.path(), &client, &config)
        };
        let origin = TcpListener::bind(LOOPBACK).unwrap();
        let address = origin.local_addr().unwrap();
        let origin_thread = thread::spawn(move || {
            let (mut stream, _) = origin.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.0 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nverified",
                )
                .unwrap();
        });
        let mut proxy = TcpStream::connect(("127.0.0.1", client.port)).unwrap();
        proxy
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            proxy,
            "GET http://{address}/ HTTP/1.0\r\nHost: {address}\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        proxy.read_to_string(&mut response).unwrap();
        assert!(response.ends_with("verified"), "{response}");
        origin_thread.join().unwrap();
        if kernel == Kernel::Xray {
            return;
        }
        let payload = json!({"payload":config.to_string()}).to_string();
        request(
            &client,
            "PUT",
            "/configs?force=true",
            &payload,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(!local.exited().unwrap());
        assert!(!remote.exited().unwrap());
    }

    fn start_test_core<'a>(
        engine: &Path,
        dir: &Path,
        launch: &'a Launch,
        config: &Value,
    ) -> Core<'a> {
        store::write(&dir.join(launch.config_name()), config).unwrap();
        let child = launch
            .command(engine.parent().unwrap(), dir)
            .unwrap()
            .spawn()
            .unwrap();
        let mut core = Core { child, launch };
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let controller = launch.ready();
            let inbound =
                TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], launch.port)), TICK);
            if controller && inbound.is_ok() {
                break;
            }
            assert!(!core.exited().unwrap());
            assert!(
                Instant::now() < end,
                "Core failed to bind: {controller:?} {inbound:?}"
            );
            thread::sleep(Duration::from_millis(50));
        }
        core
    }
}

#[cfg(target_os = "macos")]
fn elevated(exe: &Path, args: &[&OsStr]) -> Result<Approval> {
    let mut shell = String::new();
    for word in std::iter::once(exe.as_os_str()).chain(args.iter().copied()) {
        let word = word.to_str().context("应用路径不是 UTF-8")?;
        shell.push_str(&format!("'{}' ", word.replace('\'', "'\\''")));
    }
    let script = format!(
        "do shell script \"{}\" with administrator privileges",
        shell.replace('\\', "\\\\").replace('"', "\\\"")
    );
    Ok(Approval::Child(
        Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    ))
}

#[cfg(target_os = "linux")]
fn elevated(exe: &Path, args: &[&OsStr]) -> Result<Approval> {
    let mut command = if unsafe { libc::geteuid() } == 0 {
        Command::new(exe)
    } else {
        let mut command = Command::new("pkexec");
        command.arg(exe);
        command
    };
    Ok(Approval::Child(
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("启动 TUN 需要可用的 Polkit 授权服务（pkexec）")?,
    ))
}
