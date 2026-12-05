use crate::{
    config::{Capture, Mode},
    engine::{Action, Backend, Event},
    links,
    store::{self, Settings},
};
use anyhow::{Context, Result, ensure};
use eframe::egui::{self, *};
use std::{collections::HashSet, fs::File, path::PathBuf, time::Duration};

const BG: Color32 = Color32::from_rgb(31, 30, 29);
const SIDE: Color32 = Color32::from_rgb(24, 23, 22);
const PANEL: Color32 = Color32::from_rgb(39, 37, 35);
const LINE: Color32 = Color32::from_rgb(61, 56, 52);
const TEXT: Color32 = Color32::from_rgb(243, 237, 232);
const MUTED: Color32 = Color32::from_rgb(177, 164, 155);
const DIM: Color32 = Color32::from_rgb(146, 132, 123);
const ACCENT: Color32 = Color32::from_rgb(243, 159, 126);
const ACCENT_INK: Color32 = Color32::from_rgb(40, 23, 17);
const GREEN: Color32 = Color32::from_rgb(125, 210, 167);
const ERROR: Color32 = Color32::from_rgb(250, 151, 140);

pub fn run() -> Result<()> {
    let window = ViewportBuilder::default()
        .with_inner_size([876.0, 580.0])
        .with_min_inner_size([746.0, 520.0])
        .with_title("HopLine")
        .with_app_id("com.melboard.hopline")
        .with_icon(icon_data());
    let options = eframe::NativeOptions {
        viewport: window,
        ..Default::default()
    };
    eframe::run_native(
        "HopLine",
        options,
        Box::new(|cc| {
            theme(&cc.egui_ctx);
            let app = App::open(&cc.egui_ctx);
            Ok(Box::new(WindowApp(app)))
        }),
    )
    .map_err(|error| anyhow::anyhow!("{error}"))
}

struct WindowApp(Result<App>);

impl eframe::App for WindowApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        match &mut self.0 {
            Ok(app) => app.show(ctx),
            Err(error) => {
                CentralPanel::default().show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(110.0);
                        ui.label(heading("HopLine", 31.0));
                        ui.add_space(14.0);
                        ui.label(RichText::new(format!("{error:#}")).color(ERROR));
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
}

#[derive(Clone, Copy)]
enum State {
    Offline,
    Connecting,
    Disconnecting,
    Online(u16),
}

impl State {
    fn busy(self) -> bool {
        matches!(self, Self::Connecting | Self::Disconnecting)
    }

    fn online(self) -> bool {
        matches!(self, Self::Online(_))
    }

    fn title(self) -> &'static str {
        match self {
            Self::Offline => "代理已断开",
            Self::Connecting => "正在连接",
            Self::Disconnecting => "正在断开",
            Self::Online(_) => "代理已开启",
        }
    }

    fn color(self) -> Color32 {
        match self {
            Self::Offline => DIM,
            Self::Connecting | Self::Disconnecting => ACCENT,
            Self::Online(_) => GREEN,
        }
    }
}

struct App {
    backend: Backend,
    _lock: File,
    settings_path: PathBuf,
    settings: Settings,
    page: Page,
    state: State,
    error: Option<String>,
    latency: Option<Result<u64, String>>,
    testing: bool,
    import: Option<Import>,
    confirming: Option<String>,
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
    fn open(ctx: &egui::Context) -> Result<Self> {
        let dir = store::data_dir()?;
        let lock =
            store::lock(&dir.join("app.lock")).context("HopLine 已在运行，请返回已打开的窗口")?;
        let settings_path = dir.join("settings.json");
        let settings = store::read(&settings_path)
            .context("无法读取本地节点与设置")?
            .unwrap_or_default();
        Ok(Self {
            backend: Backend::spawn(dir, ctx.clone()),
            _lock: lock,
            settings_path,
            settings,
            page: Page::Connection,
            state: State::Offline,
            error: None,
            latency: None,
            testing: false,
            import: None,
            confirming: None,
            sharing: HashSet::new(),
            copied_at: None,
        })
    }

    fn show(&mut self, ctx: &egui::Context) {
        for event in self.backend.events.try_iter() {
            match event {
                Event::Online(port) => self.state = State::Online(port),
                Event::Offline => self.state = State::Offline,
                Event::Error(error) => {
                    self.state = State::Offline;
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
            .exact_width(174.0)
            .frame(
                Frame::new()
                    .fill(SIDE)
                    .inner_margin(Margin::symmetric(16, 22)),
            )
            .show(ctx, |ui| self.sidebar(ui));
        CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(30, 23)),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        match self.page {
                            Page::Connection => self.connection(ui),
                            Page::Nodes => self.nodes(ui),
                        }
                        if let Some(error) = &self.error {
                            ui.add_space(13.0);
                            Frame::new()
                                .fill(Color32::from_rgb(59, 36, 32))
                                .inner_margin(12)
                                .corner_radius(8)
                                .show(ui, |ui| {
                                    ui.label(RichText::new(error).color(ERROR));
                                });
                        }
                    });
            });
        self.import_dialog(ctx);
        self.delete_dialog(ctx);
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(31.0, 31.0), Sense::hover());
            paint_logo(ui.painter(), rect);
            ui.add_space(4.0);
            ui.label(RichText::new("HopLine").monospace().size(17.0).strong());
        });
        ui.add_space(34.0);
        for (page, label) in [(Page::Connection, "连接"), (Page::Nodes, "节点")] {
            let selected = self.page == page;
            let response = ui.add_sized(
                [ui.available_width(), 40.0],
                Button::new(RichText::new(label).size(14.0).color(if selected {
                    TEXT
                } else {
                    MUTED
                }))
                .fill(if selected { PANEL } else { SIDE })
                .corner_radius(8),
            );
            if selected {
                let pos = response.rect.left_center();
                ui.painter().rect_filled(
                    Rect::from_center_size(pos + vec2(2.0, 0.0), vec2(3.0, 16.0)),
                    2,
                    ACCENT,
                );
            }
            nav_icon(
                ui.painter(),
                response.rect.left_center() + vec2(22.0, 0.0),
                page,
                if selected { ACCENT } else { DIM },
            );
            if wave(ui, &response).clicked() {
                self.page = page;
            }
        }
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.label(
                RichText::new(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .monospace()
                    .color(DIM)
                    .size(11.0),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                status_dot(ui, self.state.color());
                ui.label(RichText::new("Mihomo").color(MUTED).monospace().size(12.0));
            });
        });
    }

    fn connection(&mut self, ui: &mut Ui) {
        ui.label(heading("连接", 28.0));
        ui.add_space(12.0);
        self.hero(ui);
        ui.add_space(12.0);
        let mut next = self.settings.clone();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(heading("当前节点", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if button(ui, "+ 添加节点", false, !self.state.busy()).clicked() {
                        self.import = Some(Import::default());
                    }
                    if let Some(node) = self.settings.node() {
                        ui.add_enabled_ui(!self.state.busy(), |ui| {
                            ComboBox::from_id_salt("active-node")
                                .width(200.0)
                                .selected_text(clipped_name(&node.label))
                                .show_ui(ui, |ui| {
                                    for node in &self.settings.nodes {
                                        ui.selectable_value(
                                            &mut next.selected,
                                            Some(node.id.clone()),
                                            clipped_name(&node.label),
                                        );
                                    }
                                });
                        });
                    } else {
                        ui.label(quiet("未添加节点"));
                    }
                });
            });
        });
        ui.add_space(12.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(heading("接管方式", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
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
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(heading("分流模式", 14.0));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    for mode in Mode::ALL.into_iter().rev() {
                        if segment(ui, mode.label(), next.mode == mode, !self.state.busy())
                            .clicked()
                        {
                            next.mode = mode;
                        }
                    }
                });
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(quiet(next.mode.detail()));
            });
        });
        if next.selected != self.settings.selected
            || next.mode != self.settings.mode
            || next.capture != self.settings.capture
        {
            self.commit(next, true);
        }
    }

    fn hero(&mut self, ui: &mut Ui) {
        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 194.0), Sense::hover());
        ui.painter()
            .rect_filled(rect, 16, Color32::from_rgb(44, 37, 33));
        ui.painter().rect_stroke(
            rect,
            16,
            Stroke::new(1.0_f32, Color32::from_rgb(78, 56, 45)),
            StrokeKind::Inside,
        );
        let center = pos2(rect.right() - 110.0, rect.center().y);
        paint_signal(ui.painter_at(rect.shrink(2.0)), center, self.state);
        let left = Rect::from_min_max(
            rect.min + vec2(21.0, 15.0),
            pos2(rect.right() - 200.0, rect.bottom() - 12.0),
        );
        ui.scope_builder(UiBuilder::new().max_rect(left), |ui| {
            ui.horizontal(|ui| {
                status_dot(ui, self.state.color());
                ui.label(quiet(self.settings.capture.label()));
            });
            ui.add_space(5.0);
            ui.label(heading(self.state.title(), 30.0));
            let detail = match self.state {
                State::Connecting if self.settings.capture == Capture::Tun => {
                    "请在系统提示中授权开启 TUN。".into()
                }
                State::Online(port) => {
                    format!("127.0.0.1:{port}  ·  {}", self.settings.mode.label())
                }
                State::Connecting | State::Disconnecting => "正在应用代理设置。".into(),
                _ if self.settings.node().is_none() => "粘贴一个节点链接即可开始。".into(),
                _ => "连接后将使用当前节点。".into(),
            };
            ui.label(quiet(detail));
            ui.add_space(13.0);
            ui.horizontal(|ui| {
                if self.state.online() {
                    if button(ui, "断开", true, !self.testing).clicked() {
                        self.state = State::Disconnecting;
                        self.dispatch(Action::Disconnect);
                    }
                    if button(
                        ui,
                        if self.testing {
                            "测试中…"
                        } else {
                            "测试节点"
                        },
                        false,
                        !self.testing,
                    )
                    .clicked()
                    {
                        self.testing = true;
                        self.latency = None;
                        self.dispatch(Action::Test);
                    }
                } else {
                    let label = if self.state.busy() {
                        "请稍候…"
                    } else if self.settings.node().is_some() {
                        "连接"
                    } else {
                        "+ 添加节点"
                    };
                    if button(ui, label, true, !self.state.busy()).clicked() {
                        if self.settings.node().is_some() {
                            self.connect();
                        } else {
                            self.import = Some(Import::default());
                        }
                    }
                }
            });
            if self.state.online() {
                match &self.latency {
                    Some(Ok(ms)) => {
                        ui.label(
                            RichText::new(format!("节点可达 · {ms} ms"))
                                .color(GREEN)
                                .size(11.0),
                        );
                    }
                    Some(Err(error)) => {
                        ui.label(RichText::new(error).color(ERROR).size(11.0));
                    }
                    None => {}
                }
            }
        });
    }

    fn nodes(&mut self, ui: &mut Ui) {
        let now = ui.input(|input| input.time);
        ui.horizontal(|ui| {
            ui.label(heading("节点", 28.0));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if button(ui, "+ 添加节点", true, !self.state.busy()).clicked() {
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
                    ui.label(quiet("添加 VLESS 或 Hysteria 2 链接后即可连接。"));
                    ui.add_space(36.0);
                });
            });
            return;
        }
        let mut next = self.settings.clone();
        for node in &self.settings.nodes {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    let mut marked = self.sharing.contains(&node.id);
                    if ui
                        .checkbox(&mut marked, "")
                        .on_hover_text("选中以分享")
                        .changed()
                    {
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
                            Label::new(heading(clipped_name(&node.label), 14.0)).truncate(),
                        );
                        ui.add_sized(
                            [250.0, 18.0],
                            Label::new(quiet(format!("{}  ·  {}", node.protocol, node.endpoint)))
                                .truncate(),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if button(ui, "删除", false, !self.state.busy() && !self.testing).clicked()
                        {
                            self.confirming = Some(node.id.clone());
                        }
                        let current = next.selected.as_ref() == Some(&node.id);
                        if button(
                            ui,
                            if current { "当前节点" } else { "选用" },
                            false,
                            !current && !self.state.busy() && !self.testing,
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

    fn import_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut import) = self.import.take() else {
            return;
        };
        let response = Modal::new(Id::new("import"))
            .frame(dialog_frame())
            .show(ctx, |ui| {
                ui.set_width(440.0);
                ui.label(heading("添加节点", 22.0));
                ui.label(quiet(
                    "支持 VLESS、Hysteria 2 和 luibrdg 批量链接，每行一条。",
                ));
                ui.add_space(8.0);
                let editor = ui.add(
                    TextEdit::multiline(&mut import.text)
                        .desired_rows(5)
                        .desired_width(f32::INFINITY)
                        .char_limit(links::MAX_SHARE_BYTES)
                        .hint_text("vless://…\nhy2://…")
                        .font(TextStyle::Monospace),
                );
                if !import.focused {
                    editor.request_focus();
                    import.focused = true;
                }
                if let Some(error) = &import.error {
                    ui.label(RichText::new(error).color(ERROR));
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
            .frame(dialog_frame())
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
        if let Some(node) = self.settings.node() {
            let node = Box::new(node.clone());
            self.state = State::Connecting;
            self.latency = None;
            self.error = None;
            self.dispatch(Action::Connect(
                node,
                self.settings.mode,
                self.settings.capture,
            ));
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
            if self.settings.node().is_some() {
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
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let nodes = links::import(line)
            .map_err(|error| anyhow::anyhow!("第 {} 行 · {error:#}", index + 1))?;
        for node in nodes {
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
    }
    ensure!(next.nodes.len() > current.nodes.len(), "这些节点已在列表中");
    Ok(next)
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
    let mut style = Style {
        visuals: Visuals::dark(),
        ..Default::default()
    };
    style.visuals.panel_fill = BG;
    style.visuals.window_fill = PANEL;
    style.visuals.override_text_color = Some(TEXT);
    style.visuals.selection.bg_fill = ACCENT.gamma_multiply(0.30);
    style.visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, LINE);
    style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(49, 44, 41);
    style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(63, 50, 43);
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT.gamma_multiply(0.65));
    style.visuals.widgets.active.bg_fill = Color32::from_rgb(74, 55, 45);
    style.spacing.button_padding = vec2(12.0, 6.0);
    style.spacing.item_spacing = vec2(8.0, 5.0);
    ctx.set_style(style);
}

fn heading(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).size(size).strong().color(TEXT)
}

fn quiet(text: impl Into<String>) -> RichText {
    RichText::new(text).size(12.0).color(MUTED)
}

fn card(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, LINE))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(15, 11))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            body(ui);
        });
}

fn dialog_frame() -> Frame {
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, LINE))
        .corner_radius(15)
        .inner_margin(22)
}

fn button(ui: &mut Ui, text: &str, primary: bool, enabled: bool) -> Response {
    let label =
        RichText::new(text)
            .size(13.0)
            .strong()
            .color(if primary { ACCENT_INK } else { TEXT });
    let button = Button::new(label)
        .fill(if primary {
            ACCENT
        } else {
            Color32::from_rgb(56, 48, 43)
        })
        .stroke(Stroke::NONE)
        .corner_radius(16)
        .min_size(vec2(70.0, 32.0));
    let response = ui.add_enabled(enabled, button);
    wave(ui, &response)
}

fn segment(ui: &mut Ui, text: &str, selected: bool, enabled: bool) -> Response {
    let button =
        Button::new(
            RichText::new(text)
                .size(12.0)
                .color(if selected { ACCENT } else { MUTED }),
        )
        .fill(if selected {
            Color32::from_rgb(67, 48, 40)
        } else {
            Color32::TRANSPARENT
        })
        .stroke(if selected {
            Stroke::new(1.0_f32, Color32::from_rgb(108, 68, 51))
        } else {
            Stroke::NONE
        })
        .corner_radius(12)
        .min_size(vec2(57.0, 28.0));
    let response = ui.add_enabled(enabled, button);
    wave(ui, &response)
}

fn wave(ui: &Ui, response: &Response) -> Response {
    let id = response.id.with("ripple");
    let now = ui.input(|input| input.time);
    if response.clicked() {
        let origin = response
            .interact_pointer_pos()
            .unwrap_or(response.rect.center());
        ui.data_mut(|data| data.insert_temp(id, (now, origin)));
    }
    if let Some((started, origin)) = ui.data(|data| data.get_temp::<(f64, Pos2)>(id)) {
        let t = ((now - started) / 0.52) as f32;
        if t < 1.0 {
            let tint = Color32::from_white_alpha((42.0 * (1.0 - t)) as u8);
            ui.painter_at(response.rect.shrink(1.0)).circle_filled(
                origin,
                response.rect.size().length() * t.sqrt(),
                tint,
            );
            ui.ctx().request_repaint();
        } else {
            ui.data_mut(|data| data.remove::<(f64, Pos2)>(id));
        }
    }
    response.clone()
}

fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(10.0, 17.0), Sense::hover());
    ui.painter()
        .circle_filled(rect.center(), 6.0, color.gamma_multiply(0.14));
    ui.painter().circle_filled(rect.center(), 3.0, color);
}

fn nav_icon(painter: &Painter, center: Pos2, page: Page, color: Color32) {
    match page {
        Page::Connection => {
            painter.circle_stroke(center, 6.0, Stroke::new(1.3_f32, color));
            painter.circle_filled(center, 2.0, color);
        }
        Page::Nodes => {
            for offset in [-4.0, 0.0, 4.0] {
                painter.line_segment(
                    [center + vec2(-6.0, offset), center + vec2(6.0, offset)],
                    Stroke::new(1.3_f32, color),
                );
            }
        }
    }
}

fn paint_logo(painter: &Painter, rect: Rect) {
    painter.rect_filled(rect, 9, ACCENT);
    let center = rect.center();
    for i in 0..3 {
        let x = center.x + (i as f32 - 1.0) * 5.0;
        let height = 4.0 + i as f32 * 4.0;
        painter.line_segment(
            [pos2(x, center.y + 5.0), pos2(x, center.y + 5.0 - height)],
            Stroke::new(2.1_f32, ACCENT_INK),
        );
    }
}

fn paint_signal(painter: Painter, center: Pos2, state: State) {
    let ink = if state.online() { GREEN } else { ACCENT };
    let accent = Color32::from_rgb(176, 101, 75);
    for index in 0..9 {
        let radius = 24.0 + index as f32 * 7.7;
        painter.circle_filled(
            center,
            88.0 - index as f32 * 7.0,
            accent.gamma_multiply(0.025),
        );
        painter.circle_stroke(
            center,
            radius,
            Stroke::new(1.0_f32, accent.gamma_multiply(0.40 - index as f32 * 0.036)),
        );
    }
    painter.circle_filled(center, 26.0, Color32::from_rgb(57, 43, 37));
    painter.circle_stroke(center, 26.0, Stroke::new(1.0_f32, ink.gamma_multiply(0.56)));
    painter.circle_filled(center, 7.0, ink);
    for (offset, radius) in [
        (vec2(39.0, -34.0), 2.9),
        (vec2(-51.0, 33.0), 2.2),
        (vec2(70.0, 24.0), 1.8),
    ] {
        painter.circle_filled(center + offset, radius, ink.gamma_multiply(0.76));
    }
}

fn icon_data() -> IconData {
    let data = include_bytes!("../assets/icon.rgba");
    IconData {
        rgba: data.to_vec(),
        width: 64,
        height: 64,
    }
}
