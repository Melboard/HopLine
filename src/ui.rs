use crate::{
    config::{Capture, Kernel, Mode},
    engine::{Action, Backend, Event, Profile},
    guard,
    instance::Instance,
    links,
    store::{self, Settings},
    tray::{MainWindow, Tray},
};
use anyhow::{Context, Result, ensure};
use eframe::egui::{self, *};
use std::{collections::HashSet, path::PathBuf, sync::OnceLock, time::Duration};

#[derive(Clone, Copy)]
struct Palette {
    background: Color32,
    sidebar: Color32,
    panel: Color32,
    control: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    accent_fill: Color32,
    accent_ink: Color32,
    selected: Color32,
    success: Color32,
    error: Color32,
    error_fill: Color32,
}

impl Palette {
    fn for_theme(theme: Theme) -> Self {
        match theme {
            Theme::Light => Self {
                background: Color32::from_rgb(246, 246, 245),
                sidebar: Color32::from_rgb(235, 235, 233),
                panel: Color32::WHITE,
                control: Color32::from_rgb(225, 225, 222),
                text: Color32::from_rgb(31, 30, 28),
                muted: Color32::from_rgb(87, 85, 82),
                accent: Color32::from_rgb(142, 57, 33),
                accent_fill: Color32::from_rgb(161, 65, 37),
                accent_ink: Color32::WHITE,
                selected: Color32::from_rgb(247, 220, 208),
                success: Color32::from_rgb(17, 110, 69),
                error: Color32::from_rgb(153, 38, 31),
                error_fill: Color32::from_rgb(252, 226, 221),
            },
            Theme::Dark => Self {
                background: Color32::from_rgb(31, 31, 30),
                sidebar: Color32::from_rgb(25, 25, 24),
                panel: Color32::from_rgb(42, 42, 41),
                control: Color32::from_rgb(56, 55, 53),
                text: Color32::from_rgb(232, 232, 232),
                muted: Color32::from_rgb(171, 170, 167),
                accent: Color32::from_rgb(255, 171, 142),
                accent_fill: Color32::from_rgb(239, 142, 108),
                accent_ink: Color32::from_rgb(40, 23, 17),
                selected: Color32::from_rgb(79, 51, 43),
                success: Color32::from_rgb(125, 210, 167),
                error: Color32::from_rgb(250, 151, 140),
                error_fill: Color32::from_rgb(59, 36, 32),
            },
        }
    }

    fn for_ui(ui: &Ui) -> Self {
        Self::for_theme(if ui.visuals().dark_mode {
            Theme::Dark
        } else {
            Theme::Light
        })
    }
}

const RADIUS: u8 = 8;
const SEGMENT_INSET: i8 = 3;
const SEGMENT_HEIGHT: f32 = 27.0;
const SELECTION_STATE_RADIUS: f32 = 20.0;

pub fn run() -> Result<()> {
    let startup =
        match store::data_dir().and_then(|dir| Instance::claim(&dir).map(|owner| (dir, owner))) {
            Ok((dir, Some(owner))) => Ok((dir, owner)),
            Ok((_, None)) => return Ok(()),
            Err(error) => Err(error),
        };
    let window = ViewportBuilder::default()
        .with_inner_size([980.0, 650.0])
        .with_min_inner_size([800.0, 530.0])
        .with_title("HopLine")
        .with_app_id("com.melboard.hopline")
        .with_icon(IconData {
            rgba: crate::tray::APP_ICON.to_vec(),
            width: 64,
            height: 64,
        });
    let options = eframe::NativeOptions {
        viewport: window,
        ..Default::default()
    };
    eframe::run_native(
        "HopLine",
        options,
        Box::new(move |cc| {
            theme(&cc.egui_ctx);
            let app = startup.and_then(|(dir, owner)| App::open(cc, dir, owner));
            Ok(Box::new(WindowApp { app }))
        }),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))
}

struct WindowApp {
    app: Result<App>,
}

impl eframe::App for WindowApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let palette = Palette::for_theme(ctx.theme());
        match &mut self.app {
            Ok(app) => {
                app.show(ctx);
            }
            Err(error) => {
                CentralPanel::default().show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(110.0);
                        ui.label(heading("HopLine", 31.0));
                        ui.add_space(14.0);
                        ui.label(RichText::new(format!("{error:#}")).color(palette.error));
                    });
                });
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Connection,
    Nodes,
    Settings,
}

#[derive(Clone, Copy)]
enum State {
    Offline,
    Connecting,
    Disconnecting,
    Online(u16, Kernel),
}

impl State {
    fn busy(self) -> bool {
        matches!(self, Self::Connecting | Self::Disconnecting)
    }

    fn online(self) -> bool {
        matches!(self, Self::Online(..))
    }

    fn title(self) -> &'static str {
        match self {
            Self::Offline => "未连接",
            Self::Connecting => "正在连接",
            Self::Disconnecting => "正在断开",
            Self::Online(..) => "代理运行中",
        }
    }
}

struct App {
    backend: Backend,
    tray: Option<Tray>,
    window: MainWindow,
    _instance: Instance,
    settings_path: PathBuf,
    settings: Settings,
    page: Page,
    state: State,
    error: Option<String>,
    latency: Option<Result<u64, String>>,
    testing: bool,
    import: Option<Import>,
    confirming: Option<String>,
    /// The session is, or is becoming, a locked Claude session.
    claude: bool,
    /// The firewall lock is on, with or without a running session.
    locked: bool,
    /// The open closing dialog: when Claude was last looked for, and if it ran.
    leaving_claude: Option<(f64, bool)>,
    /// The node picked in the open dialog, and whether it is confirmed.
    repinning: Option<(Option<String>, bool)>,
    sharing: HashSet<String>,
    copied_at: Option<f64>,
}

#[derive(Default)]
struct Import {
    text: String,
    error: Option<String>,
    focused: bool,
}

impl App {
    fn open(
        cc: &eframe::CreationContext<'_>,
        dir: PathBuf,
        mut instance: Instance,
    ) -> Result<Self> {
        let ctx = &cc.egui_ctx;
        let settings_path = dir.join("settings.json");
        let settings: Settings = store::read(&settings_path)
            .context("无法读取本地节点与设置")?
            .unwrap_or_default();
        let window = MainWindow::new(cc);
        let tray = Tray::new(window.clone()).ok();
        let reopen = window.clone();
        instance.listen(move || reopen.show())?;
        let mut app = Self {
            backend: Backend::spawn(dir, ctx.clone()),
            tray,
            window,
            _instance: instance,
            settings_path,
            settings,
            page: Page::Connection,
            state: State::Offline,
            error: None,
            latency: None,
            testing: false,
            import: None,
            confirming: None,
            claude: false,
            locked: guard::locked(),
            leaving_claude: None,
            repinning: None,
            sharing: HashSet::new(),
            copied_at: None,
        };
        if app.settings.connect_on_open && !app.locked {
            app.claude = !app.ordinary() && app.settings.claude_node().is_some();
            if app.claude || app.ordinary() {
                app.connect();
            }
        }
        Ok(app)
    }

    fn show(&mut self, ctx: &egui::Context) {
        let palette = Palette::for_theme(ctx.theme());
        if let Some(tray) = &self.tray
            && ctx.input(|input| input.viewport().close_requested())
        {
            if !tray.exiting() {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                self.window.hide();
            } else if self.claude || self.locked {
                // Close Claude mode first; its VPN would run on without a window.
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                tray.stay();
                self.window.show();
                self.leave_claude();
            }
        }
        self.locked = guard::locked();
        for event in self.backend.events.try_iter() {
            match event {
                Event::Online {
                    port,
                    guarded,
                    kernel,
                } => {
                    self.state = State::Online(port, kernel);
                    self.claude = guarded;
                }
                Event::Offline => {
                    self.state = State::Offline;
                    self.claude = false;
                }
                Event::Error(error) => {
                    self.state = State::Offline;
                    self.claude = false;
                    self.error = Some(error);
                }
                Event::Latency(result) => {
                    self.testing = false;
                    self.latency = Some(result);
                }
            }
        }
        SidePanel::left("navigation")
            .resizable(false)
            .show_separator_line(false)
            .exact_width(212.0)
            .frame(
                Frame::new()
                    .fill(palette.sidebar)
                    .inner_margin(Margin::symmetric(10, 12)),
            )
            .show(ctx, |ui| self.sidebar(ui));
        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(palette.background)
                    .inner_margin(Margin::symmetric(32, 26)),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        match self.page {
                            Page::Connection => self.connection(ui),
                            Page::Nodes => self.nodes(ui),
                            Page::Settings => self.preferences(ui),
                        }
                        if let Some(error) = &self.error {
                            ui.add_space(13.0);
                            Frame::new()
                                .fill(palette.error_fill)
                                .inner_margin(12)
                                .corner_radius(RADIUS)
                                .show(ui, |ui| {
                                    ui.label(RichText::new(error).color(palette.error));
                                });
                        }
                    });
            });
        self.import_dialog(ctx);
        self.delete_dialog(ctx);
        self.leave_claude_dialog(ctx);
        self.claude_node_dialog(ctx);
    }

    /// Ordinary connection controls are off while busy or in Claude mode.
    fn frozen(&self) -> bool {
        self.state.busy() || self.claude || self.locked
    }

    /// Once a Claude node is chosen, Claude mode is the only way to connect
    /// unless the settings ask for the ordinary one as well.
    fn ordinary(&self) -> bool {
        !guard::SUPPORTED || self.settings.show_ordinary || self.settings.claude_node().is_none()
    }

    fn claude_card(&mut self, ui: &mut Ui) {
        let palette = Palette::for_ui(ui);
        let active = self.claude || self.locked;
        let online = self.claude && self.state.online();
        let busy = self.state.busy();
        let detached = active && !online && !busy && guard::running();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.set_height(32.0);
                ui.label(heading("Claude 模式", 14.0));
                let (status, color) = match (online, active) {
                    (true, _) => ("已开启，已锁定", palette.success),
                    (_, true) if busy => (self.state.title(), palette.muted),
                    (_, true) if detached => ("已开启，已锁定，在后台运行", palette.success),
                    (_, true) => ("VPN 已断开，锁还开着", palette.error),
                    _ => ("未开启", palette.muted),
                };
                ui.label(RichText::new(status).size(12.0).color(color));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let ready = !busy && !self.testing;
                    if active && !busy && button(ui, "关闭", false, ready).clicked() {
                        self.leave_claude();
                    }
                    if online {
                        self.test_button(ui);
                    } else {
                        let label = match (busy && active, active) {
                            (true, _) => "请稍候…",
                            (_, true) => "重新连接",
                            _ => "开启",
                        };
                        let usable = ready && self.settings.claude_node().is_some();
                        if button(ui, label, true, usable).clicked() {
                            self.claude = true;
                            self.connect();
                        }
                    }
                });
            });
            if online {
                self.latency_label(ui);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.set_height(32.0);
                ui.label(heading("固定节点", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(match self.settings.claude_node() {
                        Some(node) => RichText::new(clipped_name(&node.label)).size(13.0),
                        None => quiet("还没有，请到「设置」里选"),
                    });
                });
            });
            ui.label(quiet(if detached {
                "HopLine 的窗口被关过，但 VPN 和锁一直开着。不用管它；要换节点或测速才需要重新连接。"
            } else if active && !online && !busy {
                "现在没有网络，这样真实 IP 才不会漏出去。重新连接，或关闭 Claude 模式。"
            } else if active && matches!(self.state, State::Connecting) {
                "正在等待管理员授权。"
            } else {
                "自动打开 TUN 和防火墙锁，全部流量走固定节点。VPN 一断就断网。"
            }));
        });
        ui.add_space(12.0);
    }

    fn test_button(&mut self, ui: &mut Ui) {
        let label = if self.testing {
            "测试中…"
        } else {
            "测试节点"
        };
        if button(ui, label, false, !self.testing).clicked() {
            self.testing = true;
            self.latency = None;
            self.dispatch(Action::Test);
        }
    }

    fn latency_label(&self, ui: &mut Ui) {
        let palette = Palette::for_ui(ui);
        match &self.latency {
            Some(Ok(ms)) => {
                ui.label(
                    RichText::new(format!("节点可达 · {ms} ms"))
                        .color(palette.success)
                        .size(11.0),
                );
            }
            Some(Err(error)) => {
                ui.label(RichText::new(error).color(palette.error).size(11.0));
            }
            None => {}
        }
    }

    fn claude_node_dialog(&mut self, ctx: &egui::Context) {
        let Some((mut chosen, mut sure)) = self.repinning.take() else {
            return;
        };
        let response = Modal::new(Id::new("claude-node"))
            .frame(dialog_frame(ctx))
            .show(ctx, |ui| {
                ui.set_width(380.0);
                ui.label(heading("更换 Claude 节点", 22.0));
                ui.label(quiet("换了以后，Claude 看到的 IP 就不再是现在这个节点的。"));
                ui.add_space(8.0);
                for node in &self.settings.nodes {
                    let id = Some(node.id.clone());
                    if ui
                        .radio_value(&mut chosen, id, clipped_name(&node.label))
                        .changed()
                    {
                        sure = false;
                    }
                }
                ui.add_space(8.0);
                ui.checkbox(&mut sure, "我确定要换节点");
                ui.add_space(8.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let changed = chosen.is_some() && chosen != self.settings.claude_node;
                    if button(ui, "更换", true, sure && changed).clicked() {
                        let mut next = self.settings.clone();
                        next.claude_node = chosen.clone();
                        return self.commit(next, false);
                    }
                    button(ui, "取消", false, true).clicked()
                })
                .inner
            });
        if !response.inner && !response.should_close() {
            self.repinning = Some((chosen, sure));
        }
    }

    fn leave_claude_dialog(&mut self, ctx: &egui::Context) {
        let Some((checked, mut running)) = self.leaving_claude else {
            return;
        };
        let now = ctx.input(|input| input.time);
        if now - checked >= 1.0 {
            running = guard::claude_running();
            self.leaving_claude = Some((now, running));
        }
        ctx.request_repaint_after(Duration::from_secs(1));
        let response = Modal::new(Id::new("leave-claude"))
            .frame(dialog_frame(ctx))
            .show(ctx, |ui| {
                ui.set_width(380.0);
                ui.label(heading("关闭 Claude 模式", 22.0));
                ui.label(quiet(match (running, cfg!(windows)) {
                    (true, false) => "Claude 还开着，现在不能关。请切到 Claude 按 Command+Q 退出，退出后这里会自动变成可以关闭。",
                    (true, true) => "Claude 还开着，现在不能关。请退出 Claude（在托盘图标上右键选择退出），命令行里的 claude 也要退出。退出后这里会自动变成可以关闭。",
                    (false, false) => "Claude 已退出。关闭会断开 VPN 并解锁，需要输入 Mac 密码。",
                    (false, true) => "Claude 已退出。关闭会断开 VPN 并解锁，需要通过 Windows 的管理员验证。",
                }));
                ui.add_space(10.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, "关闭并解锁", true, !running).clicked() {
                        self.state = State::Disconnecting;
                        self.error = None;
                        self.dispatch(Action::Disconnect);
                        return true;
                    }
                    button(ui, "取消", false, true).clicked()
                })
                .inner
            });
        if response.inner || response.should_close() {
            self.leaving_claude = None;
        }
    }

    fn leave_claude(&mut self) {
        self.leaving_claude = Some((f64::NEG_INFINITY, true));
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        let palette = Palette::for_ui(ui);
        for (page, label) in [
            (Page::Connection, "连接"),
            (Page::Nodes, "节点"),
            (Page::Settings, "设置"),
        ] {
            let selected = self.page == page;
            let response = flat_button(
                ui,
                RichText::new(label).size(13.0).color(if selected {
                    palette.text
                } else {
                    palette.muted
                }),
                if selected {
                    palette.control
                } else {
                    palette.sidebar
                },
                vec2(ui.available_width(), 34.0),
                true,
            );
            if response.clicked() {
                self.page = page;
            }
        }
    }

    fn connection(&mut self, ui: &mut Ui) {
        ui.label(heading("连接", 21.0));
        ui.add_space(13.0);
        if guard::SUPPORTED {
            self.claude_card(ui);
        }
        // A running ordinary session keeps its controls so it can be stopped.
        let offered = self.ordinary() && !self.locked;
        if self.claude || !(offered || self.state.online() || self.state.busy()) {
            return;
        }
        let mut next = self.settings.clone();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.set_height(32.0);
                ui.label(heading("代理", 14.0));
                ui.label(quiet(self.state.title()));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    self.connection_actions(ui)
                });
            });
            if self.state.online() {
                if let State::Online(port, kernel) = self.state {
                    ui.label(quiet(format!("{}  ·  127.0.0.1:{port}", kernel.label())));
                }
                self.latency_label(ui);
            } else if matches!(self.state, State::Connecting)
                && self.settings.capture == Capture::Tun
            {
                ui.label(quiet("正在等待管理员授权。"));
            }
            if let Some(reason) = self.settings.node().and_then(|node| {
                self.settings
                    .kernel
                    .resolve(node, self.settings.capture, false)
                    .1
            }) {
                ui.label(quiet(reason));
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.set_height(32.0);
                ui.label(heading("当前节点", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(node) = self.settings.node() {
                        if button(ui, "+ 添加节点", false, !self.state.busy()).clicked() {
                            self.import = Some(Import::default());
                        }
                        ui.add_enabled_ui(!self.state.busy(), |ui| {
                            ui.spacing_mut().interact_size.y = 32.0;
                            let combo = ComboBox::from_id_salt("active-node")
                                .width(200.0)
                                .selected_text(clipped_name(&node.label))
                                .show_ui(ui, |ui| {
                                    for node in &self.settings.nodes {
                                        let choice = ui.selectable_value(
                                            &mut next.selected,
                                            Some(node.id.clone()),
                                            clipped_name(&node.label),
                                        );
                                        wave(ui, &choice);
                                    }
                                });
                            wave(ui, &combo.response);
                        });
                    } else {
                        ui.label(quiet("未添加节点"));
                    }
                });
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.set_height(SEGMENT_HEIGHT + 2.0 * f32::from(SEGMENT_INSET));
                ui.label(heading("接管方式", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    segment_group(ui, |ui| {
                        for capture in [Capture::Tun, Capture::System] {
                            if segment(
                                ui,
                                capture.label(),
                                next.capture == capture,
                                !self.state.busy(),
                            )
                            .on_hover_text(if capture == Capture::Tun {
                                "接管系统流量，需要管理员授权"
                            } else {
                                "接管遵循系统代理的应用"
                            })
                            .clicked()
                            {
                                next.capture = capture;
                            }
                        }
                    });
                });
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.set_height(SEGMENT_HEIGHT + 2.0 * f32::from(SEGMENT_INSET));
                ui.label(heading("分流模式", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    segment_group(ui, |ui| {
                        for mode in Mode::ALL.into_iter().rev() {
                            if segment(ui, mode.label(), next.mode == mode, !self.state.busy())
                                .clicked()
                            {
                                next.mode = mode;
                            }
                        }
                    });
                });
            });
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(quiet(next.mode.detail()));
                });
            });
        });
        if next.selected != self.settings.selected
            || next.mode != self.settings.mode
            || next.capture != self.settings.capture
        {
            self.commit(next, true);
        }
    }

    fn connection_actions(&mut self, ui: &mut Ui) {
        if self.state.online() {
            if button(ui, "断开", false, !self.testing).clicked() {
                self.state = State::Disconnecting;
                self.dispatch(Action::Disconnect);
            }
            self.test_button(ui);
        } else {
            let label = if self.state.busy() {
                "请稍候…"
            } else if self.settings.node().is_some() {
                "连接"
            } else {
                "添加节点"
            };
            if button(ui, label, true, !self.state.busy()).clicked() {
                if self.settings.node().is_some() {
                    self.connect();
                } else {
                    self.import = Some(Import::default());
                }
            }
        }
    }

    fn nodes(&mut self, ui: &mut Ui) {
        let now = ui.input(|input| input.time);
        ui.horizontal(|ui| {
            ui.set_height(32.0);
            ui.label(heading("节点", 21.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if button(ui, "添加节点", true, !self.state.busy()).clicked() {
                    self.import = Some(Import::default());
                }
                if !self.settings.nodes.is_empty() {
                    let count = self.sharing.len();
                    let copied = self.copied_at.is_some_and(|time| now - time < 2.0);
                    let label = match (copied, count) {
                        (true, _) => "已复制".into(),
                        (_, 0 | 1) => "复制链接".into(),
                        _ => format!("复制 {count} 个节点"),
                    };
                    if button(ui, &label, false, count > 0)
                        .on_hover_text("勾选要分享的节点。分享链接含节点凭证。")
                        .clicked()
                    {
                        self.copy_selected(ui.ctx(), now);
                    }
                }
            });
        });
        ui.add_space(12.0);
        if self.settings.nodes.is_empty() {
            card(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(36.0);
                    ui.label(heading("还没有节点", 19.0));
                    ui.label(quiet("粘贴分享链接或 Mihomo 节点配置。"));
                    ui.add_space(36.0);
                });
            });
            return;
        }
        let mut next = self.settings.clone();
        let editable = !self.frozen() && !self.testing;
        let ordinary = self.ordinary();
        for node in &self.settings.nodes {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.set_height(43.0);
                    let mut marked = self.sharing.contains(&node.id);
                    if share_checkbox(ui, &mut marked).changed() {
                        self.copied_at = None;
                        if marked {
                            self.sharing.insert(node.id.clone());
                        } else {
                            self.sharing.remove(&node.id);
                        }
                    }
                    ui.vertical(|ui| {
                        ui.add_sized(
                            [250.0, 20.0],
                            Label::new(heading(clipped_name(&node.label), 14.0))
                                .truncate()
                                .halign(Align::Min),
                        );
                        ui.add_sized(
                            [250.0, 18.0],
                            Label::new(quiet(format!(
                                "{}{}  ·  {}",
                                if next.claude_node.as_ref() == Some(&node.id) {
                                    "Claude 固定节点  ·  "
                                } else {
                                    ""
                                },
                                node.protocol,
                                node.endpoint
                            )))
                            .truncate()
                            .halign(Align::Min),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let pinned = next.claude_node.as_ref() == Some(&node.id);
                        if button(ui, "删除", false, editable && !pinned).clicked() {
                            self.confirming = Some(node.id.clone());
                        }
                        let current = next.selected.as_ref() == Some(&node.id);
                        if ordinary
                            && button(
                                ui,
                                if current { "当前节点" } else { "选用" },
                                false,
                                !current && editable,
                            )
                            .clicked()
                        {
                            next.selected = Some(node.id.clone());
                        }
                    });
                });
            });
            ui.add_space(8.0);
        }
        if next.selected != self.settings.selected {
            self.commit(next, true);
        }
    }

    fn copy_selected(&mut self, ctx: &egui::Context, now: f64) {
        let selected: Vec<_> = self
            .settings
            .nodes
            .iter()
            .filter(|node| self.sharing.contains(&node.id))
            .collect();
        let result = match selected.as_slice() {
            [node] => links::export(node),
            _ => links::export_batch(&selected),
        };
        match result {
            Ok(link) => {
                ctx.copy_text(link);
                self.copied_at = Some(now);
                ctx.request_repaint_after(Duration::from_secs(2));
            }
            Err(error) => self.error = Some(error.to_string()),
        }
    }

    fn preferences(&mut self, ui: &mut Ui) {
        ui.label(heading("设置", 21.0));
        ui.add_space(13.0);
        let mut next = self.settings.clone();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.set_height(SEGMENT_HEIGHT + 2.0 * f32::from(SEGMENT_INSET));
                ui.label(heading("首选内核", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    segment_group(ui, |ui| {
                        for choice in [Kernel::Xray, Kernel::Mihomo] {
                            if segment(
                                ui,
                                choice.label(),
                                next.kernel == choice,
                                !self.frozen() && !self.testing,
                            )
                            .clicked()
                            {
                                next.kernel = choice;
                            }
                        }
                    });
                });
            });
            let hint = if self.locked || self.claude {
                "Claude 模式使用 Mihomo，解锁后可切换内核。"
            } else if next.kernel == Kernel::Xray && next.capture == Capture::Tun {
                "TUN 使用 Mihomo。切回系统代理后优先使用 Xray-core。"
            } else if let Some(reason) = next
                .node()
                .and_then(|node| next.kernel.resolve(node, next.capture, false).1)
            {
                reason
            } else if self.state.online() {
                "切换内核会短暂断开并自动重连，保留当前节点和分流设置。"
            } else {
                "沿用已有节点和分流设置。TUN、Claude 模式和不兼容节点使用 Mihomo。"
            };
            ui.label(quiet(hint));
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            let on_open = if self.ordinary() {
                "打开时连接上次节点"
            } else {
                "打开时自动开启 Claude 模式"
            };
            settings_toggle(ui, on_open, &mut next.connect_on_open);
            if guard::SUPPORTED {
                ui.add_space(9.0);
                settings_toggle(
                    ui,
                    "显示普通模式（可选其他节点，不锁定）",
                    &mut next.show_ordinary,
                );
                ui.add_space(9.0);
                ui.horizontal(|ui| {
                    ui.set_height(48.0);
                    ui.label(heading("Claude 固定节点", 14.0));
                    ui.label(quiet(
                        self.settings
                            .claude_node()
                            .map_or("还没有选".into(), |node| clipped_name(&node.label)),
                    ));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if button(ui, "更换…", false, !self.frozen()).clicked() {
                            self.repinning = Some((self.settings.claude_node.clone(), false));
                        }
                    });
                });
            }
        });
        let changed = next.kernel != self.settings.kernel;
        if changed
            || next.connect_on_open != self.settings.connect_on_open
            || next.show_ordinary != self.settings.show_ordinary
        {
            let reconnect = changed
                && next.node().is_some_and(|node| {
                    next.kernel.resolve(node, next.capture, false).0
                        != self.settings.kernel.resolve(node, next.capture, false).0
                });
            self.commit(next, reconnect);
        }
        ui.add_space(12.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.set_height(32.0);
                ui.label(heading(
                    format!("版本  {}", env!("CARGO_PKG_VERSION")),
                    14.0,
                ));
            });
        });
        ui.add_space(11.0);
        ui.label(RichText::new(kernel_version()).size(11.0).weak());
    }

    fn import_dialog(&mut self, ctx: &egui::Context) {
        let palette = Palette::for_theme(ctx.theme());
        let Some(mut import) = self.import.take() else {
            return;
        };
        let response = Modal::new(Id::new("import"))
            .frame(dialog_frame(ctx))
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.label(heading("添加节点", 21.0));
                ui.add_space(10.0);
                let editor = Frame::new()
                    .fill(palette.background)
                    .corner_radius(RADIUS)
                    .show(ui, |ui| {
                        ScrollArea::vertical()
                            .max_height(128.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.add(
                                    TextEdit::multiline(&mut import.text)
                                        .desired_rows(4)
                                        .desired_width(ui.available_width())
                                        .margin(Margin::same(12))
                                        .frame(false)
                                        .char_limit(links::MAX_SHARE_BYTES)
                                        .hint_text(RichText::new("此处填写节点").weak())
                                        .hint_text_font(TextStyle::Body)
                                        .font(TextStyle::Monospace),
                                )
                            })
                            .inner
                    })
                    .inner;
                if !import.focused {
                    editor.request_focus();
                    import.focused = true;
                }
                if let Some(error) = &import.error {
                    ui.label(RichText::new(error).color(palette.error));
                }
                ui.add_space(8.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, "添加", true, !import.text.trim().is_empty()).clicked() {
                        return match import_nodes(&self.settings, &import.text) {
                            Ok(next) => {
                                let saved = self.commit(next, false);
                                import.error = self.error.clone();
                                saved
                            }
                            Err(error) => {
                                import.error = Some(error.to_string());
                                false
                            }
                        };
                    }
                    button(ui, "取消", false, true).clicked()
                })
                .inner
            });
        if !response.inner && !response.should_close() {
            self.import = Some(import);
        }
    }

    fn delete_dialog(&mut self, ctx: &egui::Context) {
        let Some(id) = self.confirming.clone() else {
            return;
        };
        let Some(node) = self.settings.nodes.iter().find(|node| node.id == id) else {
            self.confirming = None;
            return;
        };
        let label = clipped_name(&node.label);
        let response = Modal::new(Id::new("delete"))
            .frame(dialog_frame(ctx))
            .show(ctx, |ui| {
                ui.set_width(350.0);
                ui.label(heading("删除节点", 22.0));
                ui.label(quiet(format!("删除「{label}」？")));
                ui.add_space(10.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, "删除", true, true).clicked() {
                        let mut next = self.settings.clone();
                        next.nodes.retain(|node| node.id != id);
                        let current = next.selected.as_ref() == Some(&id);
                        if current {
                            next.selected = next.nodes.first().map(|node| node.id.clone());
                        }
                        let saved = self.commit(next, current);
                        if saved {
                            self.sharing.remove(&id);
                            self.copied_at = None;
                        }
                        return saved;
                    }
                    button(ui, "取消", false, true).clicked()
                })
                .inner
            });
        if response.inner || response.should_close() {
            self.confirming = None;
        }
    }

    fn dispatch(&mut self, action: Action) {
        if self.backend.send.send(action).is_err() {
            self.state = State::Offline;
            self.testing = false;
            self.error = Some("代理控制进程已退出，请重新打开应用。".into());
        }
    }

    fn connect(&mut self) {
        let profile = if self.claude {
            self.settings.claude_node().map(|node| Profile {
                kernel: self.settings.kernel,
                node: node.clone(),
                mode: Mode::Global,
                capture: Capture::Tun,
                guarded: true,
            })
        } else {
            self.settings.node().map(|node| Profile {
                kernel: self.settings.kernel,
                node: node.clone(),
                mode: self.settings.mode,
                capture: self.settings.capture,
                guarded: false,
            })
        };
        if let Some(profile) = profile {
            self.state = State::Connecting;
            self.latency = None;
            self.error = None;
            self.dispatch(Action::Connect(Box::new(profile)));
        }
    }

    fn commit(&mut self, settings: Settings, reconfigure: bool) -> bool {
        if let Err(error) = store::write(&self.settings_path, &settings) {
            self.error = Some(format!("无法保存节点或设置。{error}"));
            return false;
        }
        self.settings = settings;
        self.error = None;
        if reconfigure && self.state.online() {
            if self.claude || self.settings.node().is_some() {
                self.connect();
            } else {
                self.state = State::Disconnecting;
                self.dispatch(Action::Disconnect);
            }
        }
        true
    }
}

fn import_nodes(current: &Settings, text: &str) -> Result<Settings> {
    let mut next = current.clone();
    for node in links::import_text(text)? {
        if !next
            .nodes
            .iter()
            .any(|saved| saved.outbound == node.outbound)
        {
            if next.node().is_none() {
                next.selected = Some(node.id.clone());
            }
            next.nodes.push(node);
        }
    }
    ensure!(next.nodes.len() > current.nodes.len(), "这些节点已在列表中");
    Ok(next)
}

fn settings_toggle(ui: &mut Ui, label: &str, enabled: &mut bool) {
    let palette = Palette::for_ui(ui);
    ui.horizontal(|ui| {
        ui.set_height(48.0);
        ui.label(heading(label, 14.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (target, mut response) = ui.allocate_exact_size(vec2(52.0, 48.0), Sense::click());
            if response.clicked() {
                *enabled = !*enabled;
                response.mark_changed();
            }
            response
                .widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, *enabled, label));
            let fraction = ui.ctx().animate_bool(response.id, *enabled);
            let (track, thumb, radius) =
                switch_geometry(target, fraction, response.is_pointer_button_down_on());
            ui.painter().rect_filled(
                track,
                16,
                palette.control.lerp_to_gamma(palette.accent_fill, fraction),
            );
            selection_ripple(ui, &response, thumb);
            ui.painter().circle_filled(
                thumb,
                radius,
                palette.muted.lerp_to_gamma(palette.accent_ink, fraction),
            );
            response.on_hover_text(if *enabled { "开启" } else { "关闭" });
        });
    });
}

fn switch_geometry(target: Rect, fraction: f32, pressed: bool) -> (Rect, Pos2, f32) {
    let track = Rect::from_center_size(target.center(), vec2(52.0, 32.0));
    let thumb = pos2(
        egui::lerp((track.left() + 16.0)..=(track.right() - 16.0), fraction),
        track.center().y,
    );
    let radius = if pressed {
        14.0
    } else {
        egui::lerp(8.0..=12.0, fraction)
    };
    (track, thumb, radius)
}

fn share_checkbox(ui: &mut Ui, checked: &mut bool) -> Response {
    let palette = Palette::for_ui(ui);
    let (target, mut response) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::click());
    if response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }
    response
        .widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, *checked, "选中以分享"));
    let center = target.center();
    selection_ripple(ui, &response, center);
    ui.painter().rect_filled(
        Rect::from_center_size(center, Vec2::splat(18.0)),
        4,
        if *checked {
            palette.accent_fill
        } else {
            palette.control
        },
    );
    if *checked {
        ui.painter().add(Shape::line(
            vec![
                center + vec2(-4.0, 0.0),
                center + vec2(-1.0, 3.0),
                center + vec2(5.0, -3.0),
            ],
            Stroke::new(1.8_f32, palette.accent_ink),
        ));
    }
    response.on_hover_text("选中以分享")
}

fn clipped_name(label: &str) -> String {
    let mut chars = label.chars();
    let mut clipped: String = chars.by_ref().take(24).collect();
    if chars.next().is_some() {
        clipped.push('…');
    }
    clipped
}

fn theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert(
        "chinese".into(),
        FontData::from_static(include_bytes!("../assets/HopLineSansSC.ttf")).into(),
    );
    fonts.font_data.insert(
        "jetbrains".into(),
        FontData::from_static(include_bytes!("../assets/JetBrainsMono.ttf")).into(),
    );
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        let list = fonts.families.entry(family.clone()).or_default();
        if family == FontFamily::Monospace {
            list.insert(0, "jetbrains".into());
        }
        list.insert(1, "chinese".into());
    }
    ctx.set_fonts(fonts);
    for theme in [Theme::Light, Theme::Dark] {
        ctx.set_style_of(theme, theme_style(theme));
    }
    ctx.set_theme(egui::ThemePreference::System);
}

fn theme_style(theme: Theme) -> Style {
    let palette = Palette::for_theme(theme);
    let mut style = Style {
        visuals: match theme {
            Theme::Light => Visuals::light(),
            Theme::Dark => Visuals::dark(),
        },
        ..Default::default()
    };
    style.visuals.panel_fill = palette.background;
    style.visuals.window_fill = palette.panel;
    style.visuals.window_stroke = Stroke::NONE;
    style.visuals.window_corner_radius = CornerRadius::same(RADIUS);
    style.visuals.menu_corner_radius = CornerRadius::same(RADIUS);
    style.visuals.window_shadow = egui::epaint::Shadow::NONE;
    style.visuals.popup_shadow = egui::epaint::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 2,
        color: Color32::from_black_alpha(if theme == Theme::Dark { 148 } else { 45 }),
    };
    style.visuals.text_edit_bg_color = Some(palette.background);
    style.visuals.override_text_color = Some(palette.text);
    style.visuals.weak_text_color = Some(palette.muted);
    style.visuals.selection.bg_fill = palette.selected;
    style.visuals.selection.stroke = Stroke::new(1.0_f32, palette.accent);
    let widgets = &mut style.visuals.widgets;
    for (widget, fill) in [
        (&mut widgets.noninteractive, palette.panel),
        (&mut widgets.inactive, palette.control),
        (
            &mut widgets.hovered,
            palette.control.lerp_to_gamma(palette.text, 0.10),
        ),
        (
            &mut widgets.active,
            palette.control.lerp_to_gamma(palette.text, 0.16),
        ),
        (
            &mut widgets.open,
            palette.control.lerp_to_gamma(palette.text, 0.10),
        ),
    ] {
        widget.bg_stroke = Stroke::NONE;
        widget.corner_radius = CornerRadius::same(RADIUS);
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.expansion = 0.0;
    }
    style.spacing.button_padding = vec2(12.0, 6.0);
    style.spacing.item_spacing = vec2(8.0, 5.0);
    style
}

fn heading(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).size(size).strong()
}

fn quiet(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.0).weak()
}

fn kernel_version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../scripts/upstream.json"))
                .expect("valid bundled runtime manifest");
        format!(
            "Mihomo {}    ·    Xray-core {}",
            manifest["mihomo"]["version"]
                .as_str()
                .expect("Mihomo version"),
            manifest["xray"]["version"].as_str().expect("Xray version")
        )
    })
}

fn card(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    let palette = Palette::for_ui(ui);
    Frame::new()
        .fill(palette.panel)
        .corner_radius(RADIUS)
        .inner_margin(Margin::symmetric(15, 11))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            body(ui);
        });
}

fn dialog_frame(ctx: &egui::Context) -> Frame {
    let palette = Palette::for_theme(ctx.theme());
    Frame::new()
        .fill(palette.panel)
        .corner_radius(RADIUS)
        .inner_margin(22)
}

fn button(ui: &mut Ui, text: &str, primary: bool, enabled: bool) -> Response {
    let palette = Palette::for_ui(ui);
    let label = RichText::new(text).size(13.0).strong().color(if primary {
        palette.accent_ink
    } else {
        palette.text
    });
    flat_button(
        ui,
        label,
        if primary {
            palette.accent_fill
        } else {
            Color32::TRANSPARENT
        },
        vec2(70.0, 32.0),
        enabled,
    )
}

fn segment(ui: &mut Ui, text: &str, selected: bool, enabled: bool) -> Response {
    let palette = Palette::for_ui(ui);
    let label = RichText::new(text).size(12.0).color(if selected {
        palette.accent
    } else {
        palette.muted
    });
    flat_button(
        ui,
        label,
        if selected {
            palette.selected
        } else {
            Color32::TRANSPARENT
        },
        vec2(55.0, SEGMENT_HEIGHT),
        enabled,
    )
}

fn segment_group(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    let palette = Palette::for_ui(ui);
    Frame::new()
        .fill(palette.background)
        // The inner and outer corner arcs share a center.
        .corner_radius(RADIUS + SEGMENT_INSET as u8)
        .inner_margin(SEGMENT_INSET)
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            ui.horizontal(body);
        });
}

fn flat_button(ui: &mut Ui, label: RichText, fill: Color32, size: Vec2, enabled: bool) -> Response {
    let palette = Palette::for_ui(ui);
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = fill;
            let base = if fill == Color32::TRANSPARENT {
                palette.control
            } else {
                fill
            };
            widgets.hovered.weak_bg_fill = base.lerp_to_gamma(palette.text, 0.08);
            widgets.active.weak_bg_fill = base.lerp_to_gamma(palette.text, 0.14);
            ui.add_enabled(enabled, Button::new(label).min_size(size))
        })
        .inner;
    wave(ui, &response)
}

fn wave(ui: &Ui, response: &Response) -> Response {
    ripple(ui, response, |origin, progress, tint| {
        let rect = response.rect;
        let reach = [
            rect.left_top(),
            rect.right_top(),
            rect.right_bottom(),
            rect.left_bottom(),
        ]
        .into_iter()
        .map(|corner| origin.distance(corner))
        .fold(0.0, f32::max);
        let points = clipped_disk(rect, origin, reach * progress);
        if points.len() >= 3 {
            ui.painter_at(rect)
                .add(Shape::convex_polygon(points, tint, Stroke::NONE));
        }
    });
    response.clone()
}

fn selection_ripple(ui: &Ui, response: &Response, center: Pos2) {
    if response.hovered() || response.has_focus() {
        ui.painter()
            .circle_filled(center, SELECTION_STATE_RADIUS, interaction_tint(ui, 14));
    }
    ripple(ui, response, |_, progress, tint| {
        ui.painter()
            .circle_filled(center, SELECTION_STATE_RADIUS * progress, tint);
    });
}

fn ripple(ui: &Ui, response: &Response, paint: impl FnOnce(Pos2, f32, Color32)) {
    let id = response.id.with("ripple");
    let now = ui.input(|input| input.time);
    let pressed =
        response.is_pointer_button_down_on() && ui.input(|input| input.pointer.any_pressed());
    let keyboard_click = response.clicked() && response.interact_pointer_pos().is_none();
    if pressed || keyboard_click {
        let origin = ui
            .input(|input| input.pointer.interact_pos())
            .filter(|position| response.rect.contains(*position))
            .unwrap_or(response.rect.center());
        ui.data_mut(|data| data.insert_temp(id, (now, origin)));
    }
    if let Some((started, origin)) = ui.data(|data| data.get_temp::<(f64, Pos2)>(id)) {
        let t = ((now - started) / 0.42) as f32;
        if t < 1.0 {
            if t > 0.0 {
                let progress = 1.0 - (1.0 - t).powi(3);
                let tint = interaction_tint(ui, (40.0 * (1.0 - t)) as u8);
                paint(origin, progress, tint);
            }
            ui.ctx().request_repaint();
        } else {
            ui.data_mut(|data| data.remove::<(f64, Pos2)>(id));
        }
    }
}

fn interaction_tint(ui: &Ui, alpha: u8) -> Color32 {
    let [red, green, blue, _] = Palette::for_ui(ui).text.to_array();
    Color32::from_rgba_unmultiplied(red, green, blue, alpha)
}

fn clipped_disk(rect: Rect, origin: Pos2, radius: f32) -> Vec<Pos2> {
    use egui::epaint::{CornerRadiusF32, tessellator::path};
    let mut outline = Vec::new();
    path::rounded_rectangle(
        &mut outline,
        rect,
        CornerRadiusF32::from(CornerRadius::same(RADIUS)),
    );
    if outline
        .iter()
        .all(|&point| point.distance_sq(origin) <= radius * radius)
    {
        return outline;
    }
    let mut disk = Vec::with_capacity(128);
    for quadrant in 0..4 {
        path::add_circle_quadrant(&mut disk, origin, radius, quadrant as f32);
        disk.pop(); // The next quadrant supplies this endpoint.
    }
    let mut clipped = Vec::with_capacity(128);
    for (&from, &to) in outline.iter().zip(outline.iter().cycle().skip(1)) {
        let Some(&last) = disk.last() else { break };
        let edge = to - from;
        let distance = |point: Pos2| edge.x * (point.y - from.y) - edge.y * (point.x - from.x);
        let mut previous = last;
        let mut before = distance(last);
        clipped.clear();
        for &point in &disk {
            let after = distance(point);
            if (before < 0.0) != (after < 0.0) {
                clipped.push(previous + (point - previous) * (before / (before - after)));
            }
            if after >= 0.0 {
                clipped.push(point);
            }
            (previous, before) = (point, after);
        }
        std::mem::swap(&mut disk, &mut clipped);
    }
    disk.dedup_by(|left, right| left.distance_sq(*right) < 0.0001);
    if disk
        .first()
        .zip(disk.last())
        .is_some_and(|(first, last)| first.distance_sq(*last) < 0.0001)
    {
        disk.pop();
    }
    disk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_system_theme_and_rounds_controls_in_both_palettes() {
        let ctx = egui::Context::default();
        theme(&ctx);
        for theme in [Theme::Light, Theme::Dark, Theme::Light] {
            let _ = ctx.run(
                RawInput {
                    system_theme: Some(theme),
                    ..Default::default()
                },
                |ctx| {
                    assert_eq!(ctx.theme(), theme);
                    let visuals = &ctx.style().visuals;
                    let palette = Palette::for_theme(theme);
                    assert_eq!(visuals.panel_fill, palette.background);
                    assert_eq!(
                        visuals.widgets.inactive.corner_radius,
                        CornerRadius::same(RADIUS)
                    );
                    assert_eq!(
                        visuals.widgets.open.corner_radius,
                        CornerRadius::same(RADIUS)
                    );
                    assert_eq!(visuals.menu_corner_radius, CornerRadius::same(RADIUS));
                },
            );
        }
    }

    #[test]
    fn ripple_stays_inside_rounded_controls() {
        let rect = Rect::from_min_size(pos2(5.0, 5.0), vec2(70.0, 27.0));
        let rounding = f32::from(RADIUS);
        let inner = rect.shrink(rounding);
        for origin in [rect.center(), rect.left_top(), rect.right_bottom()] {
            for radius in [3.0, 12.0, 36.0, 200.0] {
                for point in clipped_disk(rect, origin, radius) {
                    assert!(point.distance_sq(inner.clamp(point)) <= rounding * rounding + 0.01);
                    assert!(point.distance_sq(origin) <= radius * radius + 0.01);
                }
            }
        }
    }

    #[test]
    fn ripple_retains_its_circular_radius_away_from_edges() {
        let rect = Rect::from_center_size(Pos2::ZERO, vec2(120.0, 32.0));
        let points = clipped_disk(rect, Pos2::ZERO, 10.0);
        assert!(points.len() >= 32);
        assert!(
            points
                .iter()
                .all(|point| (point.distance(Pos2::ZERO) - 10.0).abs() < 0.01)
        );
    }

    #[test]
    fn switch_handle_and_state_layer_share_the_same_center() {
        let target = Rect::from_min_size(Pos2::ZERO, vec2(52.0, 48.0));
        let (track, off, off_radius) = switch_geometry(target, 0.0, false);
        let (_, on, on_radius) = switch_geometry(target, 1.0, false);
        assert_eq!(track.size(), vec2(52.0, 32.0));
        assert_eq!(off, pos2(16.0, 24.0));
        assert_eq!(on, pos2(36.0, 24.0));
        assert_eq!((off_radius, on_radius), (8.0, 12.0));
    }
}
