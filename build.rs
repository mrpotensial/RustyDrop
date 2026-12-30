//! Embeds `assets/rustydrop.ico` as PE resource ID 1 so Explorer, File Manager,
//! shortcuts, and the system tray all display the exact same RustyDrop icon.

use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(out) = Command::new("where").arg("rc.exe").output()
        && out.status.success()
        && let Some(line) = String::from_utf8_lossy(&out.stdout).lines().next()
    {
        let p = PathBuf::from(line.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let kits = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(kits) {
        let mut versions: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        versions.sort();
        versions.reverse();
        for ver in versions {
            let candidate = ver.join("x64").join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=assets/rustydrop.rc");
    println!("cargo:rerun-if-changed=assets/rustydrop.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let Some(rc) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; rustydrop.exe will use default icon");
        return;
    };
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let res_path = out_dir.join("rustydrop.res");
    let status = Command::new(rc)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg("assets/rustydrop.rc")
        .status();
    if let Ok(st) = status
        && st.success()
    {
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
    } else {
        println!("cargo:warning=failed to compile assets/rustydrop.rc");
    }
}
