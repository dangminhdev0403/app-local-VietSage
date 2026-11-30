//! Embeds the VietSage Windows icon (`assets/vietsage-logo.ico`) and version metadata into `vietsage-station.exe`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_win_version_tuple(version: &str) -> (u16, u16, u16, u16) {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let mut parts = core.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    let major = parts.next().unwrap_or(1);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    (major, minor, patch, 0)
}

fn find_exe_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_windows_sdk_rc(arch_dir: &str) -> Option<PathBuf> {
    if let Some(rc) = find_exe_in_path("rc.exe") {
        return Some(rc);
    }
    let mut roots = Vec::new();
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(val) = env::var_os(var) {
            roots.push(PathBuf::from(val).join("Windows Kits").join("10").join("bin"));
        }
    }
    let mut candidates = Vec::new();
    for root in roots {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path().join(arch_dir).join("rc.exe");
            if p.is_file() {
                candidates.push(p);
            }
        }
    }
    candidates.sort();
    candidates.pop()
}

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/vietsage-logo.ico");
    println!("cargo:rerun-if-changed=Cargo.toml");

    let Ok(manifest_dir) = env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(out_dir) = env::var("OUT_DIR") else {
        return;
    };
    let ico_path = Path::new(&manifest_dir)
        .join("assets")
        .join("vietsage-logo.ico");
    if !ico_path.is_file() {
        println!(
            "cargo:warning=Khong tim thay tep icon {}",
            ico_path.display()
        );
        return;
    }

    let pkg_version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.0".to_string());
    let (v_maj, v_min, v_pat, v_bld) = parse_win_version_tuple(&pkg_version);
    let ico_rc_path = ico_path.to_string_lossy().replace('\\', "/");

    let rc_content = format!(
        "#pragma code_page(65001)\n\
         1 ICON \"{ico_rc_path}\"\n\n\
         1 VERSIONINFO\n\
         FILEVERSION {v_maj},{v_min},{v_pat},{v_bld}\n\
         PRODUCTVERSION {v_maj},{v_min},{v_pat},{v_bld}\n\
         FILEFLAGSMASK 0x3fL\n\
         FILEFLAGS 0x0L\n\
         FILEOS 0x40004L\n\
         FILETYPE 0x1L\n\
         FILESUBTYPE 0x0L\n\
         BEGIN\n\
           BLOCK \"StringFileInfo\"\n\
           BEGIN\n\
             BLOCK \"040904b0\"\n\
             BEGIN\n\
               VALUE \"CompanyName\", \"VietSage\\0\"\n\
               VALUE \"FileDescription\", \"VietSage Tram le tan\\0\"\n\
               VALUE \"FileVersion\", \"{pkg_version}\\0\"\n\
               VALUE \"InternalName\", \"vietsage-station.exe\\0\"\n\
               VALUE \"OriginalFilename\", \"vietsage-station.exe\\0\"\n\
               VALUE \"ProductName\", \"VietSage Tram le tan\\0\"\n\
               VALUE \"ProductVersion\", \"{pkg_version}\\0\"\n\
             END\n\
           END\n\
           BLOCK \"VarFileInfo\"\n\
           BEGIN\n\
             VALUE \"Translation\", 0x0409, 1200\n\
           END\n\
         END\n"
    );

    let out_path = PathBuf::from(&out_dir);
    let rc_path = out_path.join("vietsage.rc");
    if let Err(err) = fs::write(&rc_path, rc_content) {
        println!("cargo:warning=Khong ghi duoc vietsage.rc: {err}");
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let obj_path = out_path.join("vietsage_res.o");
        if let Some(windres) = find_exe_in_path("windres.exe")
            && Command::new(windres)
                .arg(&rc_path)
                .arg("-O")
                .arg("coff")
                .arg("-o")
                .arg(&obj_path)
                .status()
                .is_ok_and(|s| s.success())
        {
            println!("cargo:rustc-link-arg-bins={}", obj_path.display());
        } else {
            println!("cargo:warning=Khong tim thay windres.exe de nhung icon Windows.");
        }
        return;
    }

    let arch_dir = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        _ => "x64",
    };

    let Some(rc_exe) = find_windows_sdk_rc(arch_dir) else {
        println!("cargo:warning=Khong tim thay Windows SDK rc.exe de nhung icon vao .exe.");
        return;
    };

    let res_path = out_path.join("vietsage.res");
    match Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status()
    {
        Ok(status) if status.success() && res_path.is_file() => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
        }
        Ok(status) => {
            println!("cargo:warning=rc.exe that bai voi ma {status}");
        }
        Err(err) => {
            println!("cargo:warning=Khong chay duoc rc.exe: {err}");
        }
    }
}
