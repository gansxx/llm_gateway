use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_wintun)");
    println!("cargo::rerun-if-changed=assets/wintun/x86_64/wintun.dll");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    if target_os == "windows"
        && target_arch == "x86_64"
        && Path::new("assets/wintun/x86_64/wintun.dll").exists()
    {
        println!("cargo::rustc-cfg=has_embedded_wintun");
    }
}
