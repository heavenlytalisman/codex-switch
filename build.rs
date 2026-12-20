use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let res_path = out_dir.join("app.res");
    let rc_exe = find_rc_exe();

    let status = Command::new(&rc_exe)
        .args([
            "/nologo",
            "/fo",
            res_path.to_str().expect("non-UTF8 OUT_DIR"),
            "assets/app.rc",
        ])
        .status();

    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        Ok(s) => {
            panic!("rc.exe failed with exit code {:?}", s.code());
        }
        Err(e) => {
            panic!(
                "Failed to invoke rc.exe ({}): {}. Install Windows SDK or add rc.exe to PATH.",
                rc_exe.display(),
                e
            );
        }
    }
}

fn find_rc_exe() -> PathBuf {
    if let Ok(path) = env::var("RC_EXE") {
        if !path.is_empty() && Path::new(&path).is_file() {
            return PathBuf::from(path);
        }
    }
    // Check PATH first via `rc.exe`
    if Command::new("rc.exe")
        .arg("/?")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
    {
        return PathBuf::from("rc.exe");
    }
    // Search standard Windows Kits locations
    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(kits_root) {
        let mut versions: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        for v in versions {
            let candidate = v.join("x64").join("rc.exe");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from("rc.exe")
}
