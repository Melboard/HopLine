#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod config;
mod engine;
mod install;
mod instance;
mod links;
mod store;
mod sysproxy;
mod tray;
mod ui;
mod update;

fn main() {
    let mut args = std::env::args_os().skip(1);
    let result = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("--engine-worker") => engine::worker_main(args),
        Some("--install-update") => install::attempt_arg(args).and_then(install::helper_main),
        Some("--update-ready") => {
            install::attempt_arg(args).and_then(|attempt| ui::run(Some(attempt)))
        }
        _ => ui::run(None),
    };
    if let Err(error) = result {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
