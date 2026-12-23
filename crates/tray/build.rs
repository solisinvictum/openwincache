use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../ui/assets/openwincache.ico");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_resources();
    }
}

fn find_windows_kit_rc() -> Option<PathBuf> {
    let base = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = fs::read_dir(base).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    // Numeric order: "10.0.22621.0" is newer than "10.0.9.0" although it sorts lower as text.
    // Purely numeric names rank above odd ones (e.g. "-insiders"); the full name breaks ties so
    // the choice does not depend on read_dir order.
    versions.sort_by_key(|dir| {
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        let parts: Vec<Option<u64>> = name.split('.').map(|c| c.parse::<u64>().ok()).collect();
        let numeric = parts.iter().all(Option::is_some);
        let nums: Vec<u64> = parts.into_iter().map(|c| c.unwrap_or(0)).collect();
        (numeric, nums, name)
    });
    for dir in versions.into_iter().rev() {
        let rc = dir.join("x64").join("rc.exe");
        if rc.is_file() {
            return Some(rc);
        }
    }
    None
}

fn embed_windows_resources() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = manifest_dir.join("..").join("ui").join("assets").join("openwincache.ico");
    if !ico.exists() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.7.2".into());
    // FileVersion takes up to four u16 parts from the numeric core (before any "-pre"/"+build").
    let core = ver.split(['-', '+']).next().unwrap_or_default();
    let mut nums = core
        .split('.')
        .map(|p| p.parse::<u16>().unwrap_or_else(|_| panic!("version part {p:?} of {ver:?} is not a u16")))
        .collect::<Vec<_>>();
    assert!(nums.len() <= 4, "version {ver:?} has more than four numeric parts");
    while nums.len() < 4 {
        nums.push(0);
    }
    let ico_escaped = ico.to_string_lossy().replace('\\', "\\\\");
    let rc_content = format!(
        r#"1 ICON "{ico_escaped}"

1 VERSIONINFO
FILEVERSION {v0},{v1},{v2},{v3}
PRODUCTVERSION {v0},{v1},{v2},{v3}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "OpenWinCache"
            VALUE "FileDescription", "OpenWinCache Tray Icon"
            VALUE "FileVersion", "{ver}"
            VALUE "InternalName", "openwincache-tray"
            VALUE "OriginalFilename", "openwincache-tray.exe"
            VALUE "ProductName", "OpenWinCache"
            VALUE "ProductVersion", "{ver}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#,
        v0 = nums[0],
        v1 = nums[1],
        v2 = nums[2],
        v3 = nums[3],
    );

    let rc_path = out_dir.join("openwincache-tray.rc");
    if fs::write(&rc_path, rc_content).is_err() {
        return;
    }

    let is_msvc = env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if is_msvc {
        let res_path = out_dir.join("openwincache-tray.res");
        let rc_exe = Command::new("rc.exe")
            .arg("/?")
            .output()
            .ok()
            .map(|_| PathBuf::from("rc.exe"))
            .or_else(find_windows_kit_rc);
        if let Some(rc) = rc_exe {
            let ok = Command::new(rc)
                .args(["/nologo", "/fo"])
                .arg(&res_path)
                .arg(&rc_path)
                .status()
                .is_ok_and(|s| s.success());
            if ok && res_path.exists() {
                println!("cargo:rustc-link-arg-bin=openwincache-tray={}", res_path.display());
            }
        }
    } else {
        let obj_path = out_dir.join("openwincache-tray.res.o");
        for tool in ["llvm-windres", "windres"] {
            let ok = Command::new(tool)
                .arg(&rc_path)
                .arg("-O")
                .arg("coff")
                .arg("-o")
                .arg(&obj_path)
                .status()
                .is_ok_and(|s| s.success());
            if ok && obj_path.exists() {
                println!("cargo:rustc-link-arg-bin=openwincache-tray={}", obj_path.display());
                break;
            }
        }
    }
}
