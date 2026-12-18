#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod config;
mod engine;
mod guard;
mod instance;
mod links;
mod store;
mod sysproxy;
mod tray;
mod ui;
mod xray;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let result = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--engine-worker") => engine::worker_main(args),
        Some("--release-guard") => guard::release_when_claude_quits(),
        #[cfg(windows)]
        Some("--install") => guard::install_and_run(args),
        _ => ui::run(),
    };
    if let Err(error) = result {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
