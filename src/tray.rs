use anyhow::Result;
use eframe::egui::{Context, ViewportCommand};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

pub const APP_ICON: &[u8] = include_bytes!("../assets/icon.rgba");

#[derive(Clone)]
struct Actions {
    window: MainWindow,
    exiting: Arc<AtomicBool>,
}

impl Actions {
    fn show(&self) {
        self.window.show();
    }

    fn exit(&self) {
        self.exiting.store(true, Ordering::Relaxed);
        self.window.restore_native(false);
        self.window
            .ctx
            .send_viewport_cmd_to(eframe::egui::ViewportId::ROOT, ViewportCommand::Close);
    }
}

#[derive(Clone)]
pub struct MainWindow {
    ctx: Context,
    #[cfg(windows)]
    hwnd: Option<std::num::NonZeroIsize>,
}

impl MainWindow {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        #[cfg(windows)]
        let hwnd = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            cc.window_handle()
                .ok()
                .and_then(|handle| match handle.as_raw() {
                    RawWindowHandle::Win32(window) => Some(window.hwnd),
                    _ => None,
                })
        };
        Self {
            ctx: cc.egui_ctx.clone(),
            #[cfg(windows)]
            hwnd,
        }
    }

    pub fn show(&self) {
        self.restore_native(true);
        use eframe::egui::ViewportId;
        self.ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Visible(true));
        self.ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Minimized(false));
        self.ctx
            .send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Focus);
    }

    fn restore_native(&self, _focus: bool) {
        #[cfg(windows)]
        if let Some(hwnd) = self.hwnd {
            use windows_sys::Win32::UI::WindowsAndMessaging::{
                SW_RESTORE, SW_SHOWNOACTIVATE, SetForegroundWindow, ShowWindowAsync,
            };
            let hwnd = hwnd.get() as windows_sys::Win32::Foundation::HWND;
            // A hidden native window cannot process egui's repaint-driven commands.
            unsafe {
                ShowWindowAsync(
                    hwnd,
                    if _focus {
                        SW_RESTORE
                    } else {
                        SW_SHOWNOACTIVATE
                    },
                );
                if _focus {
                    SetForegroundWindow(hwnd);
                }
            }
        }
        #[cfg(target_os = "macos")]
        dispatch2::DispatchQueue::main().exec_async(move || {
            if let Some(main) = objc2::MainThreadMarker::new() {
                let app = objc2_app_kit::NSApplication::sharedApplication(main);
                if _focus {
                    app.unhide(None);
                    #[allow(deprecated)] // macOS 11–13 do not provide activate().
                    app.activateIgnoringOtherApps(true);
                } else {
                    app.unhideWithoutActivation();
                }
            }
        });
    }

    pub fn hide(&self) {
        #[cfg(target_os = "macos")]
        dispatch2::DispatchQueue::main().exec_async(|| {
            if let Some(main) = objc2::MainThreadMarker::new() {
                objc2_app_kit::NSApplication::sharedApplication(main).hide(None);
            }
        });
        #[cfg(not(target_os = "macos"))]
        self.ctx.send_viewport_cmd(ViewportCommand::Visible(false));
    }
}

pub struct Tray {
    actions: Actions,
    _native: platform::Native,
}

impl Tray {
    pub fn new(window: MainWindow) -> Result<Self> {
        let actions = Actions {
            window,
            exiting: Arc::new(AtomicBool::new(false)),
        };
        let native = platform::register(&actions)?;
        Ok(Self {
            actions,
            _native: native,
        })
    }

    /// Takes back a request to quit.
    pub fn stay(&self) {
        self.actions.exiting.store(false, Ordering::Relaxed);
    }

    pub fn exiting(&self) -> bool {
        self.actions.exiting.load(Ordering::Relaxed)
    }
}

#[cfg(any(windows, target_os = "macos"))]
mod platform {
    use super::*;
    use tray_icon::{
        Icon, TrayIcon, TrayIconBuilder,
        menu::{Menu, MenuEvent, MenuItem},
    };

    pub struct Native {
        _tray: TrayIcon,
        #[cfg(target_os = "macos")]
        _menu: Menu,
    }

    pub fn register(actions: &Actions) -> Result<Native> {
        let open = MenuItem::new("显示 HopLine", true, None);
        let exit = MenuItem::new("退出", true, None);
        let menu = Menu::new();
        menu.append_items(&[&open, &exit])?;
        let builder = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("HopLine");
        #[cfg(windows)]
        let builder = builder.with_icon(Icon::from_rgba(APP_ICON.to_vec(), 64, 64)?);
        #[cfg(target_os = "macos")]
        let builder = builder
            .with_icon_templated(Icon::from_rgba(
                include_bytes!("../assets/tray-mac.rgba").to_vec(),
                18,
                18,
            )?)
            .with_autosave_name("com.melboard.hopline.status");
        let tray = builder.build()?;
        let actions = actions.clone();
        let open_id = open.id().clone();
        let exit_id = exit.id().clone();
        // The stock Command+Q kills the process without asking the app.
        #[cfg(target_os = "macos")]
        let (main_menu, quit_id) = {
            use tray_icon::menu::{PredefinedMenuItem, Submenu};
            let quit = MenuItem::new("退出 HopLine", true, Some("Cmd+Q".parse()?));
            let hide = PredefinedMenuItem::hide(Some("隐藏 HopLine"));
            let app = Submenu::with_items(
                "HopLine",
                true,
                &[&hide, &PredefinedMenuItem::separator(), &quit],
            )?;
            let menu = Menu::with_items(&[&app])?;
            menu.init_for_nsapp();
            (menu, quit.id().clone())
        };
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if event.id == open_id {
                actions.show();
            } else if event.id == exit_id {
                actions.exit();
            }
            #[cfg(target_os = "macos")]
            if event.id == quit_id {
                actions.exit();
            }
        }));
        Ok(Native {
            _tray: tray,
            #[cfg(target_os = "macos")]
            _menu: main_menu,
        })
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use ksni::{
        Icon, MenuItem, Tray as LinuxTray,
        blocking::{Handle, TrayMethods},
        menu::StandardItem,
    };

    pub type Native = Handle<Actions>;

    impl LinuxTray for Actions {
        fn id(&self) -> String {
            "com.melboard.hopline".into()
        }

        fn title(&self) -> String {
            "HopLine".into()
        }

        fn icon_pixmap(&self) -> Vec<Icon> {
            let argb = APP_ICON
                .chunks_exact(4)
                .flat_map(|rgba| [rgba[3], rgba[0], rgba[1], rgba[2]])
                .collect();
            vec![Icon {
                width: 64,
                height: 64,
                data: argb,
            }]
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            self.show();
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            vec![
                StandardItem {
                    label: "显示 HopLine".into(),
                    activate: Box::new(|tray: &mut Actions| tray.show()),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: "退出".into(),
                    activate: Box::new(|tray: &mut Actions| tray.exit()),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub fn register(actions: &Actions) -> Result<Native> {
        Ok(actions.clone().spawn()?)
    }
}
