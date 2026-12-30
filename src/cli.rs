//! 命令行解析
//!
//! 对齐上游语义（`_r_sys_getopt` 见 routine.c 9387 行；`_app_parseargs` 见 main.c 2532 行）：
//! - 选项格式：`-name` / `/name`（大写小写不敏感），`--name` 也接受；值可写 `:value` / `=value` / 空格分隔。
//! - `-help`（或 `/?`、`-h` 不额外支持，保持最小面：仅 `help` 一词）→ `Command::Help`
//! - `-clean` → `Command::Clean { full: false }`；`-clean:full`（或 `-clean=full`、`-clean full`）→ `full: true`；
//!   其他 `-clean:任意值` 按上游语义回退为默认掩码（`mask == 0 → REDUCT_MASK_DEFAULT`）。
//! - 未知参数忽略 → `Command::Gui`。
//! - `-portable` 是独立开关（不影响 Command，由 config 模块的便携判定直接读 argv），这里不产生分支。
//! - 优先级：上游 `_r_app_initialize` 中先判断 `help` 再判断 `clean`（rapp.c 360-370 行），故
//!   同一命令里同时出现时 `Help` 优先；重复出现时后者/前者同义（full 取任一出现）。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Gui,
    Clean { full: bool },
    Help,
    /// stdio MCP 服务（供外部 AI Agent 调用本机只读状态与受控清理接口）
    Mcp,
}

/// 把单个选项参数拆成（选项名小写, Option<值>）。非选项返回 None。
fn split_opt(arg: &str) -> Option<(String, Option<String>)> {
    let rest = arg.strip_prefix('-').or_else(|| arg.strip_prefix('/'))?;
    let rest = rest.strip_prefix('-').unwrap_or(rest);
    if rest.is_empty() {
        return None;
    }
    // 选项名到 ':' / '=' / 空格 为止；值在分隔符之后
    let mut name_end = rest.len();
    let mut val: Option<String> = None;
    for (i, c) in rest.char_indices() {
        if c == ':' || c == '=' {
            name_end = i;
            val = Some(rest[i + 1..].to_string());
            break;
        }
        if c == ' ' {
            name_end = i;
            val = Some(rest[i + 1..].to_string());
            break;
        }
    }
    if name_end == 0 {
        return None;
    }
    Some((rest[..name_end].to_ascii_lowercase(), val))
}

/// `-clean full` 形式：值在下一个 argv。
pub fn parse(args: &[String]) -> Command {
    let mut has_help = false;
    let mut has_clean = false;
    let mut has_mcp = false;
    let mut clean_full = false;
    let mut i = 1; // 跳过 argv[0]
    while i < args.len() {
        let arg = &args[i];
        let Some((name, inline_val)) = split_opt(arg) else {
            i += 1;
            continue;
        };
        match name.as_str() {
            "help" => has_help = true,
            "mcp" => has_mcp = true,
            "clean" => {
                has_clean = true;
                // 值：内联（:full / =full）优先，否则看下一个 argv（不以 - / 开头）
                let mut val = inline_val.clone();
                if val.is_none() && i + 1 < args.len() {
                    let next = &args[i + 1];
                    if !next.starts_with('-') && !next.starts_with('/') {
                        val = Some(next.clone());
                    }
                }
                if let Some(v) = val
                    && v.eq_ignore_ascii_case("full")
                {
                    clean_full = true;
                }
                // 其他值/空值：上游 `mask == 0 → REDUCT_MASK_DEFAULT`，即非 full 一律默认掩码
            }
            _ => {} // 未知参数忽略（含 portable，由 config 处理）
        }
        i += 1;
    }
    if has_help {
        Command::Help
    } else if has_clean {
        Command::Clean { full: clean_full }
    } else if has_mcp {
        Command::Mcp
    } else {
        Command::Gui
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn gui_by_default_and_unknown() {
        assert_eq!(parse(&a(&["memreduct-rs.exe"])), Command::Gui);
        assert_eq!(parse(&a(&["memreduct-rs.exe", "-foo", "bar"])), Command::Gui);
        assert_eq!(parse(&a(&["memreduct-rs.exe", "clean"])), Command::Gui); // 无前缀不算
        assert_eq!(parse(&a(&["memreduct-rs.exe", "-portable"])), Command::Gui);
        assert_eq!(parse(&a(&["-clean"])), Command::Gui); // argv[0] 被跳过
    }

    #[test]
    fn clean_forms() {
        let exe = "memreduct-rs.exe";
        assert_eq!(parse(&a(&[exe, "-clean"])), Command::Clean { full: false });
        assert_eq!(parse(&a(&[exe, "/clean"])), Command::Clean { full: false });
        assert_eq!(parse(&a(&[exe, "--clean"])), Command::Clean { full: false });
        assert_eq!(parse(&a(&[exe, "-CLEAN"])), Command::Clean { full: false });
        assert_eq!(parse(&a(&[exe, "-clean:full"])), Command::Clean { full: true });
        assert_eq!(parse(&a(&[exe, "/Clean:FULL"])), Command::Clean { full: true });
        assert_eq!(parse(&a(&[exe, "--clean=full"])), Command::Clean { full: true });
        assert_eq!(parse(&a(&[exe, "-clean", "full"])), Command::Clean { full: true });
        // 非 full 值 → 回退默认
        assert_eq!(parse(&a(&[exe, "-clean:default"])), Command::Clean { full: false });
        assert_eq!(parse(&a(&[exe, "-clean:"])), Command::Clean { full: false });
    }

    #[test]
    fn help_forms() {
        let exe = "memreduct-rs.exe";
        assert_eq!(parse(&a(&[exe, "-help"])), Command::Help);
        assert_eq!(parse(&a(&[exe, "/HELP"])), Command::Help);
        assert_eq!(parse(&a(&[exe, "--help"])), Command::Help);
    }

    #[test]
    fn help_beats_clean() {
        let exe = "memreduct-rs.exe";
        assert_eq!(parse(&a(&[exe, "-clean", "-help"])), Command::Help);
        assert_eq!(parse(&a(&[exe, "-help", "-clean:full"])), Command::Help);
    }

    #[test]
    fn mcp_flag_is_recognized() {
        let exe = "memreduct-rs.exe";
        assert_eq!(parse(&a(&[exe, "-mcp"])), Command::Mcp);
        assert_eq!(parse(&a(&[exe, "--MCP"])), Command::Mcp);
        assert_eq!(parse(&a(&[exe, "/mcp"])), Command::Mcp);
        // -clean 优先于 -mcp（不混用；此处只验证稳定优先级）
        assert_eq!(parse(&a(&[exe, "-clean", "-mcp"])), Command::Clean { full: false });
    }

    #[test]
    fn portable_coexists_with_clean() {
        let exe = "memreduct-rs.exe";
        assert_eq!(parse(&a(&[exe, "-portable", "-clean:full"])), Command::Clean { full: true });
        assert_eq!(parse(&a(&[exe, "-portable"])), Command::Gui);
    }
}
