//! Interactive wizard (`hwbox` on TTY and `hwbox menu`) and bounded stdin prompt helpers.
//!
//! Safety contracts:
//! - Non-TTY environments (pipes, CI, batch SSH, `HWBOX_NON_INTERACTIVE=1`) NEVER block on stdin.
//! - All reads are strictly bounded (`MAX_PROMPT_LINE_BYTES`) with capped draining on oversize
//!   lines so huge, binary, or invalid UTF-8 inputs never panic or OOM.
//! - `ErrorKind::Interrupted` aborts safely without writing any files (exit code `130`).
//! - EOF or exceeding `MAX_INVALID_ATTEMPTS` aborts cleanly with zero files written (exit code `0`).

use std::io::{self, BufRead, ErrorKind, IsTerminal, Write};
use std::path::Path;

use hwbox_proto::neutral::validate_neutral_root;

use crate::archive_writer::ArchiveFormat;
use crate::config::HwboxConfig;

/// Highest-precedence environment variable forcing non-interactive mode when set to `1` or `true`.
pub const ENV_NON_INTERACTIVE: &str = "HWBOX_NON_INTERACTIVE";
/// Environment variable forcing interactive mode (e.g. PTY-less integration tests) when set to `1` or `true`.
pub const ENV_FORCE_INTERACTIVE: &str = "HWBOX_FORCE_INTERACTIVE";

const MAX_PROMPT_LINE_BYTES: usize = 4096;
const MAX_DRAIN_BYTES: usize = 1024 * 1024;
const MAX_INVALID_ATTEMPTS: usize = 3;

const MENU_USAGE: &str = "\
Usage: hwbox menu [OPTIONS]

Open the interactive diagnostic wizard (TTY only; non-TTY prints compact help and exits 0).

OPTIONS:
    --config <PATH>        Forward config file path to grab / check
    --no-collect           Forward read-only --no-collect flag to grab
    --neutral-root <NAME>  Forward validated neutral archive root name to grab
    -o, --out, --output <PATH>
                           Forward output archive path to grab
    -h, --help             Print menu help and exit 0
";

/// Resolved terminal interactivity mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractiveMode {
    Interactive,
    NonInteractive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineRead {
    Eof,
    Line(LineContent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineContent {
    Valid,
    Invalid,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MenuOptions {
    config_path: Option<String>,
    no_collect: bool,
    neutral_root: Option<String>,
    out_path: Option<String>,
}

fn is_env_truthy(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true")
}

fn resolve_interactive_mode_from_env(
    non_interactive: Option<&str>,
    force_interactive: Option<&str>,
    stdin_is_tty: bool,
    stdout_is_tty: bool,
) -> InteractiveMode {
    if non_interactive.is_some_and(is_env_truthy) {
        return InteractiveMode::NonInteractive;
    }
    if force_interactive.is_some_and(is_env_truthy) {
        return InteractiveMode::Interactive;
    }
    if stdin_is_tty && stdout_is_tty {
        InteractiveMode::Interactive
    } else {
        InteractiveMode::NonInteractive
    }
}

/// Resolve whether `hwbox` should run interactively given TTY flags and env overrides.
///
/// Precedence:
/// 1. `HWBOX_NON_INTERACTIVE` (`1` / `true`, case-insensitive trimmed) -> `NonInteractive`
/// 2. `HWBOX_FORCE_INTERACTIVE` (`1` / `true`, case-insensitive trimmed) -> `Interactive`
/// 3. `stdin_is_tty && stdout_is_tty` -> `Interactive`, else `NonInteractive`
pub fn resolve_interactive_mode(stdin_is_tty: bool, stdout_is_tty: bool) -> InteractiveMode {
    let non_interactive = std::env::var(ENV_NON_INTERACTIVE).ok();
    let force_interactive = std::env::var(ENV_FORCE_INTERACTIVE).ok();
    resolve_interactive_mode_from_env(
        non_interactive.as_deref(),
        force_interactive.as_deref(),
        stdin_is_tty,
        stdout_is_tty,
    )
}

/// Return `true` when the current process is resolved to interactive mode.
pub fn is_interactive() -> bool {
    resolve_interactive_mode(io::stdin().is_terminal(), io::stdout().is_terminal())
        == InteractiveMode::Interactive
}

/// Read a single bounded line without using unbounded allocation or looping forever on EINTR.
///
/// Lines exceeding `MAX_PROMPT_LINE_BYTES` (payload bytes before optional `\r\n` / `\n`) or
/// containing invalid UTF-8 / NUL bytes return `Ok(LineRead::Line(LineContent::Invalid))`.
/// Excess bytes on an oversized line are drained up to `MAX_DRAIN_BYTES` so subsequent prompts
/// start cleanly at the next newline.
fn read_bounded_line<R: BufRead + ?Sized>(
    reader: &mut R,
    out: &mut String,
) -> Result<LineRead, String> {
    out.clear();
    let mut raw: Vec<u8> = Vec::new();
    let mut saw_any = false;
    let mut saw_newline = false;
    let mut oversized = false;

    loop {
        let chunk = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                return Err("interrupted".to_string());
            }
            Err(e) => return Err(format!("failed to read input: {e}")),
        };
        if chunk.is_empty() {
            break;
        }
        saw_any = true;

        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            let take_len = nl_pos; // exclude '\n'
            let consume_len = nl_pos + 1;
            if raw.len().saturating_add(take_len) <= MAX_PROMPT_LINE_BYTES + 1 {
                raw.extend_from_slice(&chunk[..take_len]);
            } else {
                oversized = true;
            }
            reader.consume(consume_len);
            saw_newline = true;
            break;
        }

        let chunk_len = chunk.len();
        if raw.len().saturating_add(chunk_len) <= MAX_PROMPT_LINE_BYTES + 1 {
            raw.extend_from_slice(chunk);
            reader.consume(chunk_len);
        } else {
            oversized = true;
            reader.consume(chunk_len);
            break;
        }
    }

    if !saw_any {
        return Ok(LineRead::Eof);
    }

    if oversized && !saw_newline {
        drain_to_newline_bounded(reader)?;
        return Ok(LineRead::Line(LineContent::Invalid));
    }
    if oversized {
        return Ok(LineRead::Line(LineContent::Invalid));
    }

    if raw.ends_with(b"\r") {
        raw.pop();
    }
    if raw.len() > MAX_PROMPT_LINE_BYTES || raw.contains(&b'\0') {
        return Ok(LineRead::Line(LineContent::Invalid));
    }

    match std::str::from_utf8(&raw) {
        Ok(s) => {
            out.push_str(s);
            Ok(LineRead::Line(LineContent::Valid))
        }
        Err(_) => Ok(LineRead::Line(LineContent::Invalid)),
    }
}

fn drain_to_newline_bounded<R: BufRead + ?Sized>(reader: &mut R) -> Result<(), String> {
    let mut drained = 0usize;
    while drained < MAX_DRAIN_BYTES {
        let chunk = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == ErrorKind::Interrupted => {
                return Err("interrupted".to_string());
            }
            Err(e) => return Err(format!("failed to read input: {e}")),
        };
        if chunk.is_empty() {
            break;
        }
        if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
            reader.consume(nl_pos + 1);
            break;
        }
        let step = chunk.len().min(MAX_DRAIN_BYTES - drained);
        reader.consume(step);
        drained = drained.saturating_add(step);
    }
    Ok(())
}

fn write_and_flush<W: Write + ?Sized>(writer: &mut W, text: &str) -> Result<bool, String> {
    if let Err(e) = writer.write_all(text.as_bytes()) {
        return match e.kind() {
            ErrorKind::BrokenPipe => Ok(false),
            ErrorKind::Interrupted => Err("interrupted".to_string()),
            _ => Err(format!("failed to write output: {e}")),
        };
    }
    if let Err(e) = writer.flush() {
        return match e.kind() {
            ErrorKind::BrokenPipe => Ok(false),
            ErrorKind::Interrupted => Err("interrupted".to_string()),
            _ => Err(format!("failed to flush output: {e}")),
        };
    }
    Ok(true)
}

/// Prompt interactively whether to redact sensitive host identifiers in the output archive.
///
/// - Empty Enter returns `Ok(Some(default_redact))`.
/// - `y` / `yes` (ASCII case-insensitive, trimmed) returns `Ok(Some(true))`.
/// - `n` / `no` (ASCII case-insensitive, trimmed) returns `Ok(Some(false))`.
/// - EOF or 3 invalid attempts (including non-UTF-8 or oversized input) returns `Ok(None)`.
/// - `ErrorKind::Interrupted` returns `Err("interrupted".to_string())`.
pub fn prompt_redact_choice<R: BufRead + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    default_redact: bool,
) -> Result<Option<bool>, String> {
    let prompt = if default_redact {
        "是否脱敏? (y=脱敏, n=不脱敏) [Y/n]: "
    } else {
        "是否脱敏? (y=脱敏, n=不脱敏) [y/N]: "
    };

    let mut line = String::new();
    let mut invalid_attempts = 0usize;

    loop {
        if !write_and_flush(writer, prompt)? {
            return Ok(None);
        }
        match read_bounded_line(reader, &mut line)? {
            LineRead::Eof => return Ok(None),
            LineRead::Line(LineContent::Valid) => {
                let normalized = line.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    return Ok(Some(default_redact));
                }
                match normalized.as_str() {
                    "y" | "yes" => return Ok(Some(true)),
                    "n" | "no" => return Ok(Some(false)),
                    _ => {}
                }
            }
            LineRead::Line(LineContent::Invalid) => {}
        }

        invalid_attempts += 1;
        if invalid_attempts >= MAX_INVALID_ATTEMPTS {
            let _ = write_and_flush(writer, "输入无效次数过多，已安全取消（未写入任何文件）。\n");
            return Ok(None);
        }
        if !write_and_flush(writer, "输入无效，请输入 y、n 或直接回车使用默认值。\n")?
        {
            return Ok(None);
        }
    }
}

/// Prompt interactively for the output archive format (defaulting to `.tar.gz`).
///
/// - Empty Enter returns `Ok(Some(ArchiveFormat::TarGz))`.
/// - `1`, `tar.gz`, `tgz` -> `Ok(Some(ArchiveFormat::TarGz))`.
/// - `2`, `zip` -> `Ok(Some(ArchiveFormat::Zip))`.
/// - EOF or 3 invalid attempts (including non-UTF-8 or oversized input) returns `Ok(None)`.
/// - `ErrorKind::Interrupted` returns `Err("interrupted".to_string())`.
#[allow(dead_code)]
pub fn prompt_archive_format<R: BufRead + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
) -> Result<Option<ArchiveFormat>, String> {
    prompt_archive_format_with_default(reader, writer, ArchiveFormat::TarGz)
}

/// Prompt interactively for the output archive format with a configurable Enter default.
pub fn prompt_archive_format_with_default<R: BufRead + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    default_format: ArchiveFormat,
) -> Result<Option<ArchiveFormat>, String> {
    let prompt = match default_format {
        ArchiveFormat::TarGz => "压缩格式 / Archive format: [1] .tar.gz (默认)  [2] .zip : ",
        ArchiveFormat::Zip => "压缩格式 / Archive format: [1] .tar.gz  [2] .zip (默认) : ",
    };

    let mut line = String::new();
    let mut invalid_attempts = 0usize;

    loop {
        if !write_and_flush(writer, prompt)? {
            return Ok(None);
        }
        match read_bounded_line(reader, &mut line)? {
            LineRead::Eof => return Ok(None),
            LineRead::Line(LineContent::Valid) => {
                let normalized = line.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    return Ok(Some(default_format));
                }
                match normalized.as_str() {
                    "1" | "tar.gz" | "tgz" => return Ok(Some(ArchiveFormat::TarGz)),
                    "2" | "zip" => return Ok(Some(ArchiveFormat::Zip)),
                    _ => {}
                }
            }
            LineRead::Line(LineContent::Invalid) => {}
        }

        invalid_attempts += 1;
        if invalid_attempts >= MAX_INVALID_ATTEMPTS {
            let _ = write_and_flush(writer, "输入无效次数过多，已安全取消（未写入任何文件）。\n");
            return Ok(None);
        }
        if !write_and_flush(
            writer,
            "输入无效，请输入 1（.tar.gz）、2（.zip）或直接回车使用默认格式。\n",
        )? {
            return Ok(None);
        }
    }
}

fn require_non_empty_value(flag: &str, val: &str) -> Result<String, String> {
    if val.trim().is_empty() || val.contains('\0') {
        return Err(format!(
            "{flag} requires a non-empty value without NUL bytes"
        ));
    }
    Ok(val.to_string())
}

fn parse_menu_args(args: &[String]) -> Result<Option<MenuOptions>, String> {
    let mut opts = MenuOptions::default();
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            return Ok(None);
        } else if arg == "--no-collect" {
            opts.no_collect = true;
        } else if let Some(val) = arg.strip_prefix("--config=") {
            opts.config_path = Some(require_non_empty_value("--config", val)?);
        } else if arg == "--config" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--config requires <PATH>".to_string())?;
            opts.config_path = Some(require_non_empty_value("--config", val)?);
        } else if let Some(val) = arg.strip_prefix("--neutral-root=") {
            opts.neutral_root = Some(validate_neutral_root(val)?);
        } else if arg == "--neutral-root" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| "--neutral-root requires <NAME>".to_string())?;
            opts.neutral_root = Some(validate_neutral_root(val)?);
        } else if let Some(val) = arg
            .strip_prefix("--out=")
            .or_else(|| arg.strip_prefix("--output="))
        {
            opts.out_path = Some(require_non_empty_value("--output", val)?);
        } else if arg == "-o" || arg == "--out" || arg == "--output" {
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| format!("{arg} requires <PATH>"))?;
            opts.out_path = Some(require_non_empty_value(arg, val)?);
        } else if arg.starts_with('-') {
            return Err(format!("unknown option '{arg}' for menu"));
        } else {
            return Err(format!("unexpected positional argument '{arg}' for menu"));
        }
        i += 1;
    }

    Ok(Some(opts))
}

fn resolve_default_redact(config_path: Option<&str>) -> bool {
    HwboxConfig::load(config_path.map(Path::new))
        .map(|cfg| cfg.bundle.default_redact)
        .unwrap_or(true)
}

fn resolve_default_format(config_path: Option<&str>) -> ArchiveFormat {
    HwboxConfig::load(config_path.map(Path::new))
        .ok()
        .and_then(|cfg| ArchiveFormat::parse(&cfg.bundle.default_format).ok())
        .unwrap_or(ArchiveFormat::TarGz)
}

fn resolve_default_lang(config_path: Option<&str>) -> String {
    HwboxConfig::load(config_path.map(Path::new))
        .map(|cfg| cfg.bundle.default_lang)
        .unwrap_or_else(|_| crate::config::DEFAULT_BUNDLE_LANG.to_string())
}

fn build_grab_args(
    mode_flag: &str,
    format: ArchiveFormat,
    redact: bool,
    lang: &str,
    opts: &MenuOptions,
) -> Vec<String> {
    let mut out = vec![
        mode_flag.to_string(),
        "--yes".to_string(),
        "--format".to_string(),
        format.as_str().to_string(),
        "--lang".to_string(),
        lang.to_string(),
        if redact { "--redact" } else { "--raw" }.to_string(),
    ];
    if opts.no_collect {
        out.push("--no-collect".to_string());
    }
    if let Some(ref cfg) = opts.config_path {
        out.push("--config".to_string());
        out.push(cfg.clone());
    }
    if let Some(ref nr) = opts.neutral_root {
        out.push("--neutral-root".to_string());
        out.push(nr.clone());
    }
    if let Some(ref path) = opts.out_path {
        out.push("--output".to_string());
        out.push(path.clone());
    }
    out
}

fn build_check_args(opts: &MenuOptions) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ref cfg) = opts.config_path {
        out.push("--config".to_string());
        out.push(cfg.clone());
    }
    out
}

fn handle_prompt_err<W: Write>(err: String, stderr: &mut W) -> i32 {
    if err == "interrupted" {
        let _ = writeln!(stderr, "操作已中断，未写入任何文件。");
        let _ = stderr.flush();
        130
    } else {
        let _ = writeln!(stderr, "error: {err}");
        let _ = stderr.flush();
        1
    }
}

/// CLI entry point for `hwbox menu` and bare interactive `hwbox`.
///
/// When non-interactive, prints `format_usage_compact()` to stdout and returns `0` without
/// ever touching stdin.
pub fn run_menu(args: &[String]) -> i32 {
    if !is_interactive() {
        let mut stdout = io::stdout().lock();
        if matches!(parse_menu_args(args), Ok(None)) {
            let _ = write_and_flush(&mut stdout, MENU_USAGE);
            return 0;
        }
        let usage = crate::commands::format_usage_compact();
        let _ = writeln!(stdout, "{}", usage.trim_end_matches('\n'));
        let _ = stdout.flush();
        return 0;
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut reader = stdin.lock();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    run_menu_with_io(args, &mut reader, &mut out, &mut err)
}

/// Testable interactive menu runner dispatching directly to `grab::run_with_io` and
/// `check::run_with_io`.
pub fn run_menu_with_io<R: BufRead, W1: Write, W2: Write>(
    args: &[String],
    reader: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> i32 {
    run_menu_with_dispatch(
        args,
        reader,
        stdout,
        stderr,
        |grab_args, out, err| crate::commands::grab::run_with_io(grab_args, out, err),
        |check_args, out, err| crate::commands::check::run_with_io(check_args, out, err),
    )
}

fn run_menu_with_dispatch<R, W1, W2, FG, FC>(
    args: &[String],
    reader: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
    mut run_grab: FG,
    mut run_check: FC,
) -> i32
where
    R: BufRead,
    W1: Write,
    W2: Write,
    FG: FnMut(&[String], &mut W1, &mut W2) -> i32,
    FC: FnMut(&[String], &mut W1, &mut W2) -> i32,
{
    let opts = match parse_menu_args(args) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            let _ = write_and_flush(stdout, MENU_USAGE);
            return 0;
        }
        Err(msg) => {
            let _ = writeln!(stderr, "error: {msg}");
            let _ = stderr.flush();
            return 1;
        }
    };

    const MENU_BANNER: &str = "\
hwbox 交互向导 / Interactive Wizard
  [1] 一键完整打包日志（18 路全量取证 + 实时态 + 最近事故 + 完整黑匣子环，默认上限 16M）
  [2] 秒级快速打包日志（跳过全盘 SMART 慢轮询，几秒出包）
  [3] 一键巡检当前节点状态（等价 hwbox check）
  [q] 退出
";
    const MENU_PROMPT: &str = "请选择操作 [1/2/3/q]: ";

    match write_and_flush(stdout, MENU_BANNER) {
        Ok(true) => {}
        Ok(false) => return 0,
        Err(e) => return handle_prompt_err(e, stderr),
    }

    let mut line = String::new();
    let mut invalid_attempts = 0usize;
    let choice = loop {
        match write_and_flush(stdout, MENU_PROMPT) {
            Ok(true) => {}
            Ok(false) => return 0,
            Err(e) => return handle_prompt_err(e, stderr),
        }
        match read_bounded_line(reader, &mut line) {
            Ok(LineRead::Eof) => {
                let _ = write_and_flush(stdout, "已退出（未写入任何文件）。\n");
                return 0;
            }
            Ok(LineRead::Line(LineContent::Valid)) => {
                let normalized = line.trim().to_ascii_lowercase();
                match normalized.as_str() {
                    "1" => break "1",
                    "2" => break "2",
                    "3" => break "3",
                    "q" => {
                        let _ = write_and_flush(stdout, "已退出（未写入任何文件）。\n");
                        return 0;
                    }
                    _ => {}
                }
            }
            Ok(LineRead::Line(LineContent::Invalid)) => {}
            Err(e) => return handle_prompt_err(e, stderr),
        }

        invalid_attempts += 1;
        if invalid_attempts >= MAX_INVALID_ATTEMPTS {
            let _ = write_and_flush(stdout, "输入无效次数过多，已安全退出（未写入任何文件）。\n");
            return 0;
        }
        match write_and_flush(stdout, "无效选项，请输入 1、2、3 或 q。\n") {
            Ok(true) => {}
            Ok(false) => return 0,
            Err(e) => return handle_prompt_err(e, stderr),
        }
    };

    match choice {
        "1" | "2" => {
            let default_format = resolve_default_format(opts.config_path.as_deref());
            let format = match prompt_archive_format_with_default(reader, stdout, default_format) {
                Ok(Some(fmt)) => fmt,
                Ok(None) => {
                    let _ = writeln!(stderr, "已取消打包（未写入任何文件）。");
                    let _ = stderr.flush();
                    return 0;
                }
                Err(e) => return handle_prompt_err(e, stderr),
            };

            let default_redact = resolve_default_redact(opts.config_path.as_deref());
            let redact = match prompt_redact_choice(reader, stdout, default_redact) {
                Ok(Some(val)) => val,
                Ok(None) => {
                    let _ = writeln!(stderr, "已取消打包（未写入任何文件）。");
                    let _ = stderr.flush();
                    return 0;
                }
                Err(e) => return handle_prompt_err(e, stderr),
            };

            let mode_flag = if choice == "1" { "--full" } else { "--fast" };
            let default_lang = resolve_default_lang(opts.config_path.as_deref());
            let grab_args = build_grab_args(mode_flag, format, redact, &default_lang, &opts);
            run_grab(&grab_args, stdout, stderr)
        }
        "3" => {
            let check_args = build_check_args(&opts);
            run_check(&check_args, stdout, stderr)
        }
        _ => unreachable!("menu loop only breaks on 1, 2, or 3"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct ScriptedReader {
        chunks: Vec<Result<Vec<u8>, ErrorKind>>,
        idx: usize,
        offset: usize,
        panicked_on_read: bool,
    }

    impl ScriptedReader {
        fn eintr() -> Self {
            Self {
                chunks: vec![Err(ErrorKind::Interrupted)],
                idx: 0,
                offset: 0,
                panicked_on_read: false,
            }
        }

        fn panic_if_read() -> Self {
            Self {
                chunks: Vec::new(),
                idx: 0,
                offset: 0,
                panicked_on_read: true,
            }
        }

        fn from_chunks(chunks: Vec<Result<Vec<u8>, ErrorKind>>) -> Self {
            Self {
                chunks,
                idx: 0,
                offset: 0,
                panicked_on_read: false,
            }
        }
    }

    impl io::Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let data = self.fill_buf()?;
            let n = buf.len().min(data.len());
            buf[..n].copy_from_slice(&data[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for ScriptedReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.panicked_on_read {
                panic!("reader must not be touched");
            }
            if self.idx >= self.chunks.len() {
                return Ok(&[]);
            }
            match &self.chunks[self.idx] {
                Ok(bytes) => Ok(&bytes[self.offset..]),
                Err(kind) => Err(io::Error::new(*kind, "injected io error")),
            }
        }

        fn consume(&mut self, amt: usize) {
            if self.idx >= self.chunks.len() {
                return;
            }
            if let Ok(bytes) = &self.chunks[self.idx] {
                self.offset += amt;
                if self.offset >= bytes.len() {
                    self.idx += 1;
                    self.offset = 0;
                }
            }
        }
    }

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn resolve_interactive_mode_precedence_and_constants() {
        assert_eq!(ENV_NON_INTERACTIVE, "HWBOX_NON_INTERACTIVE");
        assert_eq!(ENV_FORCE_INTERACTIVE, "HWBOX_FORCE_INTERACTIVE");

        // HWBOX_NON_INTERACTIVE always wins over FORCE and real TTYs.
        for val in ["1", "true", " TRUE ", "True"] {
            assert_eq!(
                resolve_interactive_mode_from_env(Some(val), Some("1"), true, true),
                InteractiveMode::NonInteractive
            );
        }

        // Non-truthy NON_INTERACTIVE falls through to FORCE_INTERACTIVE.
        for val in ["0", "false", "", "yes"] {
            assert_eq!(
                resolve_interactive_mode_from_env(Some(val), Some("1"), false, false),
                InteractiveMode::Interactive
            );
            assert_eq!(
                resolve_interactive_mode_from_env(Some(val), Some("true"), false, false),
                InteractiveMode::Interactive
            );
        }

        // Both env flags unset/falsy -> requires both stdin and stdout to be TTYs.
        assert_eq!(
            resolve_interactive_mode_from_env(None, None, true, true),
            InteractiveMode::Interactive
        );
        assert_eq!(
            resolve_interactive_mode_from_env(None, None, true, false),
            InteractiveMode::NonInteractive
        );
        assert_eq!(
            resolve_interactive_mode_from_env(None, None, false, true),
            InteractiveMode::NonInteractive
        );
        assert_eq!(
            resolve_interactive_mode_from_env(None, Some("false"), false, false),
            InteractiveMode::NonInteractive
        );
    }

    #[test]
    fn prompt_redact_choice_yes_no_enter_and_prompt_text() {
        for input in ["y\n", "Y\n", "yes\n", "  YeS  \r\n", "y"] {
            let mut reader = Cursor::new(input.as_bytes());
            let mut writer = Vec::new();
            assert_eq!(
                prompt_redact_choice(&mut reader, &mut writer, false),
                Ok(Some(true)),
                "input={input:?}"
            );
            let out = String::from_utf8(writer).unwrap();
            assert_eq!(out, "是否脱敏? (y=脱敏, n=不脱敏) [y/N]: ");
        }

        for input in ["n\n", "N\n", "no\n", "  No  \r\n", "n"] {
            let mut reader = Cursor::new(input.as_bytes());
            let mut writer = Vec::new();
            assert_eq!(
                prompt_redact_choice(&mut reader, &mut writer, true),
                Ok(Some(false)),
                "input={input:?}"
            );
            let out = String::from_utf8(writer).unwrap();
            assert_eq!(out, "是否脱敏? (y=脱敏, n=不脱敏) [Y/n]: ");
        }

        for empty in ["\n", "\r\n", "   \n"] {
            let mut r_true = Cursor::new(empty.as_bytes());
            let mut w_true = Vec::new();
            assert_eq!(
                prompt_redact_choice(&mut r_true, &mut w_true, true),
                Ok(Some(true))
            );
            let mut r_false = Cursor::new(empty.as_bytes());
            let mut w_false = Vec::new();
            assert_eq!(
                prompt_redact_choice(&mut r_false, &mut w_false, false),
                Ok(Some(false))
            );
        }
    }

    #[test]
    fn prompt_redact_choice_eof_invalid_non_utf8_oversize_and_eintr() {
        // EOF
        let mut reader = Cursor::new(b"");
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, true),
            Ok(None)
        );

        // 3 invalid attempts stop before consuming 4th valid line.
        let mut reader = Cursor::new(b"maybe\nfoo\nbar\ny\n");
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, true),
            Ok(None)
        );
        assert_eq!(reader.position(), b"maybe\nfoo\nbar\n".len() as u64);

        // 2 invalid attempts then valid answer.
        let mut reader = Cursor::new(b"maybe\n\xff\xfe\nn\n");
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, true),
            Ok(Some(false))
        );

        // Invalid UTF-8 x3 -> safe abort.
        let mut reader = Cursor::new(b"\xff\xfe\n\x80\x81\n\xc3\x28\n");
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, true),
            Ok(None)
        );

        // Oversized line drains cleanly so next valid line succeeds.
        let mut oversized = vec![b'x'; MAX_PROMPT_LINE_BYTES + 500];
        oversized.extend_from_slice(b"\ny\n");
        let mut reader = Cursor::new(oversized);
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, false),
            Ok(Some(true))
        );

        // Oversized line x3 -> safe abort.
        let mut oversized3 = Vec::new();
        for _ in 0..3 {
            oversized3.extend(std::iter::repeat_n(b'a', MAX_PROMPT_LINE_BYTES + 64));
            oversized3.push(b'\n');
        }
        let mut reader = Cursor::new(oversized3);
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, true),
            Ok(None)
        );

        // EINTR aborts immediately without looping forever.
        let mut reader = ScriptedReader::eintr();
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, true),
            Err("interrupted".to_string())
        );

        // Valid input followed by EINTR in next chunk still surfaces interrupted cleanly.
        let mut reader =
            ScriptedReader::from_chunks(vec![Ok(b"y".to_vec()), Err(ErrorKind::Interrupted)]);
        let mut writer = Vec::new();
        assert_eq!(
            prompt_redact_choice(&mut reader, &mut writer, true),
            Err("interrupted".to_string())
        );
    }

    #[test]
    fn prompt_archive_format_variants_eof_and_invalid() {
        for input in [
            "\n",
            "\r\n",
            "1\n",
            "tar.gz\n",
            " TAR.GZ \n",
            "tgz\n",
            "TGZ",
        ] {
            let mut reader = Cursor::new(input.as_bytes());
            let mut writer = Vec::new();
            assert_eq!(
                prompt_archive_format(&mut reader, &mut writer),
                Ok(Some(ArchiveFormat::TarGz)),
                "input={input:?}"
            );
            let out = String::from_utf8(writer).unwrap();
            assert_eq!(
                out,
                "压缩格式 / Archive format: [1] .tar.gz (默认)  [2] .zip : "
            );
        }

        for input in ["2\n", "zip\n", " ZIP \r\n", "zip"] {
            let mut reader = Cursor::new(input.as_bytes());
            let mut writer = Vec::new();
            assert_eq!(
                prompt_archive_format(&mut reader, &mut writer),
                Ok(Some(ArchiveFormat::Zip)),
                "input={input:?}"
            );
        }

        // Configurable default_format (Zip) handles empty Enter and shows Zip default marker.
        let mut reader = Cursor::new(b"\n");
        let mut writer = Vec::new();
        assert_eq!(
            prompt_archive_format_with_default(&mut reader, &mut writer, ArchiveFormat::Zip),
            Ok(Some(ArchiveFormat::Zip))
        );
        assert_eq!(
            String::from_utf8(writer).unwrap(),
            "压缩格式 / Archive format: [1] .tar.gz  [2] .zip (默认) : "
        );

        // EOF
        let mut reader = Cursor::new(b"");
        let mut writer = Vec::new();
        assert_eq!(prompt_archive_format(&mut reader, &mut writer), Ok(None));

        // 3 invalid attempts stop before 4th valid line.
        let mut reader = Cursor::new(b"tar\n7z\n.zip\n2\n");
        let mut writer = Vec::new();
        assert_eq!(prompt_archive_format(&mut reader, &mut writer), Ok(None));
        assert_eq!(reader.position(), b"tar\n7z\n.zip\n".len() as u64);

        // Non-UTF-8 + oversize then valid zip.
        let mut data = b"\xff\xfe\n".to_vec();
        data.extend(std::iter::repeat_n(b'z', MAX_PROMPT_LINE_BYTES + 200));
        data.extend_from_slice(b"\nzip\n");
        let mut reader = Cursor::new(data);
        let mut writer = Vec::new();
        assert_eq!(
            prompt_archive_format(&mut reader, &mut writer),
            Ok(Some(ArchiveFormat::Zip))
        );
    }

    #[test]
    fn menu_quit_eof_invalid_and_interrupted_abort_cleanly() {
        for input in [
            b"q\n".as_slice(),
            b"Q\n".as_slice(),
            b"".as_slice(),
            b"9\nx\n\n1\n".as_slice(),
        ] {
            let mut reader = Cursor::new(input);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut grab_calls = 0usize;
            let mut check_calls = 0usize;
            let code = run_menu_with_dispatch(
                &[],
                &mut reader,
                &mut stdout,
                &mut stderr,
                |_, _, _| {
                    grab_calls += 1;
                    99
                },
                |_, _, _| {
                    check_calls += 1;
                    99
                },
            );
            assert_eq!(code, 0);
            assert_eq!(grab_calls, 0);
            assert_eq!(check_calls, 0);
        }

        let mut reader = ScriptedReader::eintr();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run_menu_with_dispatch(
            &[],
            &mut reader,
            &mut stdout,
            &mut stderr,
            |_, _, _| 99,
            |_, _, _| 99,
        );
        assert_eq!(code, 130);
        assert!(!stderr.is_empty());
    }

    #[test]
    fn menu_rejects_unknown_flags_and_handles_help_without_reading_stdin() {
        for bad in [
            argv(&["--bogus"]),
            argv(&["positional"]),
            argv(&["--config"]),
            argv(&["--out", ""]),
            argv(&["--neutral-root", "../bad"]),
        ] {
            let mut reader = ScriptedReader::panic_if_read();
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_menu_with_dispatch(
                &bad,
                &mut reader,
                &mut stdout,
                &mut stderr,
                |_, _, _| 99,
                |_, _, _| 99,
            );
            assert_eq!(code, 1, "bad args={bad:?}");
            assert!(!stderr.is_empty());
        }

        for help_flag in [argv(&["--help"]), argv(&["-h"])] {
            let mut reader = ScriptedReader::panic_if_read();
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let code = run_menu_with_dispatch(
                &help_flag,
                &mut reader,
                &mut stdout,
                &mut stderr,
                |_, _, _| 99,
                |_, _, _| 99,
            );
            assert_eq!(code, 0);
            assert!(String::from_utf8(stdout)
                .unwrap()
                .contains("Usage: hwbox menu"));
            assert!(stderr.is_empty());
        }
    }

    #[test]
    fn menu_forwards_full_fast_check_and_aborts_on_prompt_cancel() {
        // Choice 1: Enter (tar.gz), Enter (default redact = true).
        let mut reader = Cursor::new(b"1\n\n\n");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut captured_grab = Vec::new();
        let code = run_menu_with_dispatch(
            &[],
            &mut reader,
            &mut stdout,
            &mut stderr,
            |args, _, _| {
                captured_grab = args.to_vec();
                0
            },
            |_, _, _| 99,
        );
        assert_eq!(code, 0);
        assert_eq!(
            captured_grab,
            argv(&["--full", "--yes", "--format", "tar.gz", "--lang", "zh", "--redact"])
        );

        // Choice 2: zip, n (raw), plus forwarded safe options (--out normalized to --output).
        let mut reader = Cursor::new(b"2\n2\nn\n");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut captured_grab = Vec::new();
        let code = run_menu_with_dispatch(
            &argv(&[
                "--no-collect",
                "--config",
                "/nonexistent/hwbox-test.toml",
                "--neutral-root",
                "acme-diag",
                "--out",
                "/tmp/out.zip",
            ]),
            &mut reader,
            &mut stdout,
            &mut stderr,
            |args, _, _| {
                captured_grab = args.to_vec();
                0
            },
            |_, _, _| 99,
        );
        assert_eq!(code, 0);
        assert_eq!(
            captured_grab,
            argv(&[
                "--fast",
                "--yes",
                "--format",
                "zip",
                "--lang",
                "zh",
                "--raw",
                "--no-collect",
                "--config",
                "/nonexistent/hwbox-test.toml",
                "--neutral-root",
                "acme-diag",
                "--output",
                "/tmp/out.zip",
            ])
        );

        // Choice 3: forwards only --config to check.
        let mut reader = Cursor::new(b"3\n");
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut captured_check = Vec::new();
        let code = run_menu_with_dispatch(
            &argv(&[
                "--config",
                "/tmp/c.toml",
                "--no-collect",
                "-o",
                "/tmp/x.zip",
            ]),
            &mut reader,
            &mut stdout,
            &mut stderr,
            |_, _, _| 99,
            |args, _, _| {
                captured_check = args.to_vec();
                0
            },
        );
        assert_eq!(code, 0);
        assert_eq!(captured_check, argv(&["--config", "/tmp/c.toml"]));

        // Prompt abort inside choice 1/2 returns 0, writes stderr, and never dispatches.
        for input in [b"1\n".as_slice(), b"2\n1\nbad1\nbad2\nbad3\n".as_slice()] {
            let mut reader = Cursor::new(input);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut called = false;
            let code = run_menu_with_dispatch(
                &[],
                &mut reader,
                &mut stdout,
                &mut stderr,
                |_, _, _| {
                    called = true;
                    99
                },
                |_, _, _| 99,
            );
            assert_eq!(code, 0);
            assert!(!called);
            assert!(!stderr.is_empty());
        }

        // Interrupted during redact prompt returns 130 with zero dispatch.
        let mut reader = ScriptedReader::from_chunks(vec![
            Ok(b"1\nzip\n".to_vec()),
            Err(ErrorKind::Interrupted),
        ]);
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut called = false;
        let code = run_menu_with_dispatch(
            &[],
            &mut reader,
            &mut stdout,
            &mut stderr,
            |_, _, _| {
                called = true;
                99
            },
            |_, _, _| 99,
        );
        assert_eq!(code, 130);
        assert!(!called);
        assert!(!stderr.is_empty());
    }
}
