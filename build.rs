//! Gives the Windows executable its icon, which Explorer, the Start menu and
//! pinned taskbar buttons read from the file itself; the window sets its own.
fn main() {
    println!("cargo:rerun-if-changed=assets/HopLine.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/HopLine.ico")
            .set("FileDescription", "HopLine")
            .set("ProductName", "HopLine")
            .compile()
            .expect("无法给 Windows 版加上图标");
    }
}
