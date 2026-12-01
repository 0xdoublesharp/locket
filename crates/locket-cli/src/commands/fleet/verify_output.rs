//! Where `fleet verify` puts child output: one redacted log file per run.
//!
//! Each batch gets a directory `<log root>/<YYYYMMDDTHHMMSSZ>[-N]`, mode
//! 0700, and each run a file `<project>-<policy>.log` in it, mode 0600. The
//! log root is `[verify] log_dir` from the user `config.toml`, else the
//! platform log directory of the instance (`~/Library/Logs/<app>/verify` on
//! macOS), or `logs/verify` beside `store.db` for a `LOCKET_HOME` or any
//! other store location. After a batch directory is created, the oldest
//! batch directories beyond `[verify] keep_runs` (default 20) are deleted:
//! only directories whose names match Locket's pattern, never symlinks.
//!
//! The child's output reaches the sink already redacted, so the log keeps
//! the same redaction as the terminal. The sink keeps the last lines as a
//! terminal would show them (text after the last carriage return), and
//! tracks whether the terminal is mid-line so a result line can start on a
//! fresh one.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use crate::commands::config::spec::{config_get_value, read_user_config};
use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, metadata_invalid_error};

/// Batch directories kept by default.
pub const DEFAULT_KEEP_RUNS: usize = 20;
/// Lines shown from a failed run's output.
pub const TAIL_LINES: usize = 20;
/// Longest tail line kept, in bytes.
const MAX_TAIL_LINE: usize = 4096;

/// `[verify]` settings from the user `config.toml`.
pub struct VerifyLogSettings {
    pub root: PathBuf,
    pub keep_runs: usize,
}

impl VerifyLogSettings {
    /// Reads `[verify] log_dir` and `keep_runs`, with the defaults.
    ///
    /// # Errors
    ///
    /// Fails when `config.toml` cannot be read or a value is invalid.
    pub fn load(context: &RuntimeContext) -> Result<Self, CliError> {
        let config = read_user_config(context)?;
        let home = directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf());
        let root = match config_get_value(&config, "verify.log_dir") {
            None => default_log_root(context),
            Some(value) => {
                let raw = value
                    .as_str()
                    .ok_or_else(|| metadata_invalid_error("verify.log_dir must be a string"))?;
                parse_log_dir(raw, home.as_deref())?
            }
        };
        let keep_runs = match config_get_value(&config, "verify.keep_runs") {
            None => DEFAULT_KEEP_RUNS,
            Some(value) => value
                .as_integer()
                .and_then(|count| usize::try_from(count).ok())
                .filter(|count| (1..=10_000).contains(count))
                .ok_or_else(|| {
                    metadata_invalid_error("verify.keep_runs must be an integer from 1 to 10000")
                })?,
        };
        Ok(Self { root, keep_runs })
    }
}

fn parse_log_dir(raw: &str, home: Option<&Path>) -> Result<PathBuf, CliError> {
    let invalid = |reason: &str| metadata_invalid_error(format!("verify.log_dir {reason}"));
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(invalid("must be a non-empty path without control characters"));
    }
    let path = if let Some(rest) = raw.strip_prefix("~/") {
        home.ok_or_else(|| invalid("starts with ~ but the home directory is unknown"))?.join(rest)
    } else {
        PathBuf::from(raw)
    };
    if !path.is_absolute() {
        return Err(invalid("must be an absolute path or start with ~/"));
    }
    Ok(path)
}

/// The instance's platform log directory for the default store; beside the
/// store for any other store (a `LOCKET_HOME`, or a test).
fn default_log_root(context: &RuntimeContext) -> PathBuf {
    let store_dir = context.store_path.parent().map(Path::to_path_buf).unwrap_or_default();
    let is_default_store = locket_platform::default_data_dir()
        .is_some_and(|default| locket_platform::same_directory(&default, &store_dir));
    if is_default_store && let Some(platform) = platform_log_root() {
        return platform;
    }
    store_dir.join("logs").join("verify")
}

fn platform_log_root() -> Option<PathBuf> {
    let instance = locket_platform::LocketInstance::current();
    if cfg!(target_os = "macos") {
        let base = directories::BaseDirs::new()?;
        return Some(
            base.home_dir()
                .join("Library")
                .join("Logs")
                .join(instance.application_name())
                .join("verify"),
        );
    }
    let dirs = instance.project_dirs()?;
    let base = dirs.state_dir().unwrap_or_else(|| dirs.data_local_dir());
    Some(base.join("logs").join("verify"))
}

/// One batch's log directory.
pub struct VerifyLogs {
    pub dir: PathBuf,
}

impl VerifyLogs {
    /// Creates this batch's directory under `settings.root` and prunes
    /// older batch directories beyond `keep_runs`.
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be created.
    pub fn create(
        settings: &VerifyLogSettings,
        now: time::OffsetDateTime,
    ) -> Result<Self, CliError> {
        fs::create_dir_all(&settings.root)?;
        let stamp = format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            now.year(),
            u8::from(now.month()),
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        let mut suffix = 1_u32;
        let dir = loop {
            let name = if suffix == 1 { stamp.clone() } else { format!("{stamp}-{suffix}") };
            let candidate = settings.root.join(name);
            match fs::create_dir(&candidate) {
                Ok(()) => break candidate,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && suffix < 9999 => {
                    suffix += 1;
                }
                Err(error) => return Err(error.into()),
            }
        };
        crate::set_user_only_dir_permissions(&dir)?;
        prune_batches(&settings.root, settings.keep_runs);
        Ok(Self { dir })
    }

    /// Opens the log file of one run, mode 0600.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be created.
    pub fn open_run(&self, project: &str, policy: &str) -> Result<(PathBuf, fs::File), CliError> {
        let base = format!("{}-{}", file_part(project), file_part(policy));
        let mut index = 1_u32;
        loop {
            let name =
                if index == 1 { format!("{base}.log") } else { format!("{base}-{index}.log") };
            let path = self.dir.join(name);
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && index < 9999 => {
                    index += 1;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// A file-name-safe form of a project or policy name.
fn file_part(name: &str) -> String {
    let part: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .take(64)
        .collect();
    let part = part.trim_start_matches('.');
    if part.is_empty() { "run".to_owned() } else { part.to_owned() }
}

/// Parses a batch directory name: `YYYYMMDDTHHMMSSZ` with an optional
/// `-N` suffix. Returns the sort key.
fn batch_key(name: &str) -> Option<(&str, u32)> {
    let (stamp, suffix) = match name.split_once('-') {
        Some((stamp, suffix)) => {
            if suffix.is_empty() || suffix.len() > 4 || !suffix.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            (stamp, suffix.parse().ok()?)
        }
        None => (name, 1),
    };
    let bytes = stamp.as_bytes();
    let shape = bytes.len() == 16
        && bytes[8] == b'T'
        && bytes[15] == b'Z'
        && bytes[..8].iter().chain(&bytes[9..15]).all(u8::is_ascii_digit);
    shape.then_some((stamp, suffix))
}

/// Deletes the oldest batch directories beyond `keep`. Only real
/// directories whose names match the batch pattern count; other entries are
/// never touched. Best effort.
pub fn prune_batches(root: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(root) else { return };
    let mut batches: Vec<(String, u32, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (stamp, suffix) = batch_key(&name)?;
            let path = entry.path();
            fs::symlink_metadata(&path)
                .is_ok_and(|meta| meta.is_dir())
                .then(|| (stamp.to_owned(), suffix, path))
        })
        .collect();
    batches.sort();
    let excess = batches.len().saturating_sub(keep);
    for (_, _, path) in batches.into_iter().take(excess) {
        let _ignored = fs::remove_dir_all(path);
    }
}

/// The last lines of a run's output, as a terminal would show them.
#[derive(Default)]
struct Tail {
    lines: VecDeque<String>,
    current: Vec<u8>,
}

impl Tail {
    fn push(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if byte == b'\n' {
                let line = visible(&self.current);
                self.current.clear();
                if self.lines.len() == TAIL_LINES {
                    self.lines.pop_front();
                }
                self.lines.push_back(line);
            } else if self.current.len() < MAX_TAIL_LINE * 4 {
                self.current.push(byte);
            }
        }
    }

    fn lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self.lines.iter().cloned().collect();
        let current = visible(&self.current);
        if !current.is_empty() {
            lines.push(current);
        }
        let skip = lines.len().saturating_sub(TAIL_LINES);
        lines.into_iter().skip(skip).collect()
    }
}

/// The text after the last carriage return that has text after it, with
/// control characters other than tab removed.
fn visible(line: &[u8]) -> String {
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    let segment = trimmed
        .rsplit(|byte| *byte == b'\r')
        .find(|segment| !segment.is_empty())
        .unwrap_or_default();
    let text = String::from_utf8_lossy(segment);
    let mut shown: String = text.chars().filter(|c| *c == '\t' || !c.is_control()).collect();
    if shown.len() > MAX_TAIL_LINE {
        let mut end = MAX_TAIL_LINE;
        while !shown.is_char_boundary(end) {
            end -= 1;
        }
        shown.truncate(end);
    }
    shown
}

struct SinkState {
    log: Option<fs::File>,
    log_error: bool,
    tail: Tail,
    terminal: Option<Box<dyn Write + Send>>,
    terminal_mid_line: bool,
}

/// Receives one run's redacted child output: writes it to the run's log,
/// keeps its tail, and with `--show-output` streams it to the terminal.
#[derive(Clone)]
pub struct VerifySink(Arc<Mutex<SinkState>>);

impl VerifySink {
    pub fn new(log: Option<fs::File>, terminal: Option<Box<dyn Write + Send>>) -> Self {
        Self(Arc::new(Mutex::new(SinkState {
            log,
            log_error: false,
            tail: Tail::default(),
            terminal,
            terminal_mid_line: false,
        })))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, SinkState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last [`TAIL_LINES`] lines, as a terminal would show them.
    pub fn tail(&self) -> Vec<String> {
        self.state().tail.lines()
    }

    /// Ends a streamed run's output with a newline when it stopped mid-line,
    /// so the next line starts on a fresh one.
    pub fn finish_line(&self) {
        let mut state = self.state();
        if state.terminal_mid_line {
            if let Some(terminal) = state.terminal.as_mut() {
                let _ignored = terminal.write_all(b"\n").and_then(|()| terminal.flush());
            }
            state.terminal_mid_line = false;
        }
    }

    /// Whether writing the log failed.
    pub fn log_failed(&self) -> bool {
        self.state().log_error
    }

    /// The writer handed to the redacted child streams.
    pub fn stream(&self) -> Arc<Mutex<dyn Write + Send>> {
        Arc::new(Mutex::new(self.clone()))
    }
}

impl Write for VerifySink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut state = self.state();
        if let Some(log) = state.log.as_mut()
            && log.write_all(buf).is_err()
        {
            state.log_error = true;
            state.log = None;
        }
        state.tail.push(buf);
        if let Some(terminal) = state.terminal.as_mut() {
            terminal.write_all(buf)?;
        }
        if let Some(last) = buf.last() {
            state.terminal_mid_line = *last != b'\n';
        }
        drop(state);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut state = self.state();
        if let Some(log) = state.log.as_mut() {
            let _ignored = log.flush();
        }
        let flushed = state.terminal.as_mut().map_or(Ok(()), Write::flush);
        drop(state);
        flushed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tail_shows_what_a_terminal_would_after_carriage_returns() {
        let mut tail = Tail::default();
        tail.push(b"step 1\nprogress 10%\rprogress 50%\rprogress 100%\r\n");
        tail.push(b"Error: boom\r\n\x1b[31mred\x1b[0m\n");
        tail.push(b"downloading 1/3\rdownloading 3/3");
        assert_eq!(
            tail.lines(),
            ["step 1", "progress 100%", "Error: boom", "[31mred[0m", "downloading 3/3"]
        );
        let mut long = Tail::default();
        for index in 0..30 {
            long.push(format!("line {index}\n").as_bytes());
        }
        let lines = long.lines();
        assert_eq!(lines.len(), TAIL_LINES);
        assert_eq!(lines.first().map(String::as_str), Some("line 10"));
    }

    #[test]
    fn finish_line_ends_a_run_that_stopped_mid_line() -> io::Result<()> {
        #[derive(Clone, Default)]
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let terminal = Shared::default();
        let mut sink = VerifySink::new(None, Some(Box::new(terminal.clone())));
        sink.write_all(b"pulling 40%\rpulling 90%")?;
        sink.finish_line();
        sink.finish_line();
        sink.write_all(b"done\n")?;
        sink.finish_line();
        let written = terminal.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
        assert_eq!(written, b"pulling 40%\rpulling 90%\ndone\n");
        Ok(())
    }

    #[test]
    fn batch_names_follow_the_pattern() {
        assert_eq!(batch_key("20261128T142233Z"), Some(("20261128T142233Z", 1)));
        assert_eq!(batch_key("20261128T142233Z-12"), Some(("20261128T142233Z", 12)));
        for name in [
            "notes",
            "20261128T142233",
            "20261128-142233Z",
            "20261128T142233Z-",
            "2026112xT142233Z",
        ] {
            assert_eq!(batch_key(name), None, "{name}");
        }
    }

    #[test]
    fn log_dir_must_be_absolute_or_home_relative() -> Result<(), CliError> {
        let directory = tempfile::tempdir()?;
        let home = directory.path();
        let absolute = home.join("absolute-logs");
        assert_eq!(parse_log_dir("~/logs", Some(home))?, home.join("logs"));
        assert_eq!(parse_log_dir(&absolute.to_string_lossy(), Some(home))?, absolute);
        assert!(parse_log_dir("relative/logs", Some(home)).is_err());
        assert!(parse_log_dir("~other/logs", Some(home)).is_err());
        assert!(parse_log_dir("", Some(home)).is_err());
        Ok(())
    }
}
