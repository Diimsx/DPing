use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(output) = Command::new("where").arg("rc.exe").output() {
        if output.status.success() {
            let first = String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .map(|s| PathBuf::from(s.trim()));
            if let Some(p) = first {
                if p.exists() {
                    return Some(p);
                }
            }
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for dir in versions.into_iter().rev() {
        let candidate = dir.join("x64").join("rc.exe");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn parse_version_quad(version: &str) -> (u16, u16, u16, u16) {
    let core = version.split('-').next().unwrap_or(version);
    let mut parts = core.split('.').filter_map(|p| p.parse::<u16>().ok());
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn main() {
    println!("cargo:rerun-if-changed=assets/dping.ico");
    println!("cargo:rerun-if-changed=assets/dping.manifest");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("assets").join("dping.ico");
    let win_manifest_path = manifest_dir.join("assets").join("dping.manifest");

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=rc.exe not found; dping.exe resources skipped");
        return;
    };

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    let (maj, min, pat, bld) = parse_version_quad(&version);

    let mut rc_content = String::new();
    if ico_path.exists() {
        let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
        rc_content.push_str(&format!("1 ICON \"{ico_escaped}\"\n"));
    }
    if win_manifest_path.exists() {
        let manifest_escaped = win_manifest_path.to_string_lossy().replace('\\', "\\\\");
        // Resource type 24 = RT_MANIFEST, ID 1 = CREATEPROCESS_MANIFEST_RESOURCE_ID
        rc_content.push_str(&format!("1 24 \"{manifest_escaped}\"\n"));
    }

    rc_content.push_str(&format!(
        r#"
1 VERSIONINFO
FILEVERSION {maj},{min},{pat},{bld}
PRODUCTVERSION {maj},{min},{pat},{bld}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "Diimsx"
            VALUE "FileDescription", "DPing - Windows Gaming Latency Companion"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "dping.exe"
            VALUE "LegalCopyright", "Copyright (c) 2026 Diimsx (MIT License)"
            VALUE "OriginalFilename", "dping.exe"
            VALUE "ProductName", "DPing"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    ));

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_file = out_dir.join("dping_resources.rc");
    let res_file = out_dir.join("dping_resources.res");

    fs::write(&rc_file, rc_content).expect("write dping_resources.rc");

    let status = Command::new(rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_file)
        .arg(&rc_file)
        .status()
        .expect("invoke rc.exe");

    if status.success() {
        println!("cargo:rustc-link-arg-bins={}", res_file.display());
    } else {
        println!("cargo:warning=rc.exe failed with status {status}; Windows resources skipped");
    }
}
