#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod config;
mod engine;
mod instance;
mod links;
mod store;
mod sysproxy;
mod tray;
mod ui;
mod update;

fn main() {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() == Some(std::ffi::OsStr::new("--engine-worker")) {
        std::process::exit(engine::worker_main(args).is_err() as i32);
    }
    if let Err(error) = ui::run() {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
