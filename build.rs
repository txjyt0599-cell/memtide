// 构建脚本：使用 Windows SDK rc.exe 编译嵌入原创 MemTide 图标与 DPI/UTF-8 清单。
// 用 Windows SDK 的 rc.exe 把 `resources/app.rc` 编译为 .res 并作为链接参数嵌入 exe：
// - 图标 IDI_MAIN = 100，`resources/memtide.ico`（纯代码生成多尺寸潮汐仪表盘图标）
// - 清单 `1 24 "app.manifest"`（RT_MANIFEST；asInvoker，不做 requireAdministrator——上游为运行时 ShellExecuteW "runas" 动态提权）
// - 语言包资源 `memreduct.lng` 不嵌入 PE（运行时读 exe 同目录 + include_bytes 内嵌兜底），见 locale.rs
// 找不到 rc.exe 或编译失败：`cargo:warning=` 提示并继续（不破坏 prepare/check）。
// rc.exe 探测：环境变量 RC_EXE → Windows Kits 10 bin\<版本>\<arch>\rc.exe（按版本倒序）→ PATH 中的 rc.exe。
// 资源语言：仅图标与清单（与 UI 语言无关，沿用上游 LANGUAGE LANG_ENGLISH）。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into()));
    let res_dir = manifest_dir.join("resources");
    let rc_file = res_dir.join("app.rc");
    let ico = res_dir.join("memtide.ico");
    let manifest = res_dir.join("app.manifest");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=resources/app.rc");
    println!("cargo:rerun-if-changed=resources/memtide.ico");
    println!("cargo:rerun-if-changed=resources/app.manifest");

    if !rc_file.is_file() {
        println!("cargo:warning=resources/app.rc 不存在，跳过资源编译（exe 将不带图标/清单）");
        return;
    }
    if !ico.is_file() || !manifest.is_file() {
        println!("cargo:warning=resources/memtide.ico 或 resources/app.manifest 缺失，跳过资源编译");
        return;
    }

    let Some(rc_exe) = find_rc() else {
        println!("cargo:warning=未找到 Windows SDK rc.exe，跳过资源编译（exe 将不带图标/清单副本，仍可运行）");
        return;
    };

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap_or_else(|_| "./target/out".into()));
    let res_file = out_dir.join("memreduct_res.res");
    let _ = std::fs::create_dir_all(&out_dir);

    // rc.exe 参数：/nologo /fo <res> <rc>；工作目录设为 resources/ 以便 .rc 内相对路径生效
    let output = Command::new(&rc_exe)
        .current_dir(&res_dir)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .output();
    match output {
        Ok(out) if out.status.success() && res_file.is_file() => {
            // 把 .res 作为链接参数交给 MSVC link（资源里的 RT_MANIFEST 会合并进最终 exe）
            println!("cargo:rustc-link-arg={}", res_file.display());
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            println!(
                "cargo:warning=rc.exe 编译资源失败（{}），跳过嵌入：{} {}",
                rc_exe.display(),
                stdout.trim(),
                stderr.trim()
            );
        }
        Err(e) => {
            println!("cargo:warning=调用 rc.exe 失败（{}）：{}，跳过资源嵌入", rc_exe.display(), e);
        }
    }
}

/// 当前 Cargo 目标架构 → rc 目录名
fn target_arch() -> &'static str {
    match std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default().as_str() {
        "x86_64" | "x86_64h" => "x64",
        "x86" | "i686" => "x86",
        "aarch64" => "arm64",
        _ => "x64",
    }
}

/// 在 Windows Kits 10 中按版本倒序找指定 arch 的 rc.exe；找不到则试 host arch（x64）
fn pick_rc_for(arch: &str) -> Option<PathBuf> {
    find_in_kits(arch).or_else(|| if arch != "x64" { find_in_kits("x64") } else { None })
}

fn find_in_kits(arch: &str) -> Option<PathBuf> {
    let root = kits_root()?;
    let bin = root.join("bin");
    let mut versions: Vec<(u64, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(&bin).ok()?.flatten() {
        let ver = entry.file_name().to_string_lossy().to_string();
        let key = parse_version(&ver);
        if key == 0 {
            continue;
        }
        let exe = entry.path().join(arch).join("rc.exe");
        if exe.is_file() {
            versions.push((key, exe));
        }
    }
    versions.sort_by_key(|v| std::cmp::Reverse(v.0));
    versions.into_iter().next().map(|(_, p)| p)
}

fn kits_root() -> Option<PathBuf> {
    // 1) 环境变量 WindowsSdkDir（若在 Developer 环境）
    if let Some(v) = std::env::var_os("WindowsSdkDir") {
        let p = PathBuf::from(v);
        if p.join("bin").is_dir() {
            return Some(p);
        }
    }
    // 2) 标准安装位置
    let pf86 = std::env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    let candidates = [pf86.join("Windows Kits").join("10"), PathBuf::from(r"C:\Windows Kits\10")];
    candidates.into_iter().find(|p| p.join("bin").is_dir())
}

/// "10.0.26100.0" → 可比较的整数键（主版本/次版本/构建号/修订号 各 16 位）
fn parse_version(v: &str) -> u64 {
    let parts: Vec<u64> = v.split('.').filter_map(|p| p.parse::<u64>().ok()).collect();
    if parts.len() < 3 {
        return 0;
    }
    let get = |i: usize| parts.get(i).copied().unwrap_or(0).min(0xFFFF);
    (get(0) << 48) | (get(1) << 32) | (get(2) << 16) | get(3)
}

/// 查找 rc.exe：RC_EXE 环境变量 → kits 按目标 arch（退回 x64）→ PATH
fn find_rc() -> Option<PathBuf> {
    if let Some(v) = std::env::var_os("RC_EXE") {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(p) = pick_rc_for(target_arch()) {
        return Some(p);
    }
    // PATH 中搜索 rc.exe
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let exe = dir.join("rc.exe");
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}
