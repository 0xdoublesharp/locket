//! Cross-process advisory locks on sibling lock files, and a locked
//! read-modify-write handle for small text files such as `config.toml`.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};

use crate::error::PlatformError;
use crate::storage::fs_helpers::{open_lock_file, write_user_only_file};

/// Lock paths held by threads of this process, and a signal for waiters.
/// `flock` already excludes separate handles in one process, but some
/// filesystems (NFS) emulate it with per-process `fcntl` locks that do not.
static HELD_LOCKS: OnceLock<(Mutex<HashSet<PathBuf>>, Condvar)> = OnceLock::new();

fn held_locks() -> &'static (Mutex<HashSet<PathBuf>>, Condvar) {
    HELD_LOCKS.get_or_init(Default::default)
}

/// Returns the advisory lock path for `target`: its file name plus `.lock`,
/// in the same directory (`config.toml` → `config.toml.lock`).
#[must_use]
pub fn sibling_lock_path(target: &Path) -> PathBuf {
    let mut name = target.file_name().map_or_else(OsString::new, OsString::from);
    name.push(".lock");
    target.with_file_name(name)
}

/// Exclusive hold on a lock file, across processes (`File::lock`) and across
/// threads of this process (per lock path). Released on drop. Not
/// re-entrant: acquiring the same path twice on one thread deadlocks.
#[derive(Debug)]
pub struct ExclusiveFileLock {
    file: Option<fs::File>,
    path: PathBuf,
}

impl ExclusiveFileLock {
    /// Blocks until this thread holds `lock_path`, creating the lock file
    /// (mode `0600` on Unix) if it is absent. Its parent directory must exist.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Io`] if the lock file cannot be opened (for
    /// example, it is a symlink) or locked.
    pub fn acquire(lock_path: &Path) -> Result<Self, PlatformError> {
        let (held, released) = held_locks();
        // The set guards no invariant a panic could break mid-update.
        let mut paths = held.lock().unwrap_or_else(PoisonError::into_inner);
        while paths.contains(lock_path) {
            paths = released.wait(paths).unwrap_or_else(PoisonError::into_inner);
        }
        paths.insert(lock_path.to_path_buf());
        drop(paths);
        // From here, dropping `claim` (including on error) releases the path.
        let mut claim = Self { file: None, path: lock_path.to_path_buf() };
        let file = open_lock_file(lock_path)?;
        retry_interrupted(|| file.lock())?;
        claim.file = Some(file);
        Ok(claim)
    }
}

impl Drop for ExclusiveFileLock {
    fn drop(&mut self) {
        // Close (and unlock) the file before another thread may take the path.
        drop(self.file.take());
        let (held, released) = held_locks();
        held.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.path);
        released.notify_all();
    }
}

/// Runs `operation` until it returns anything other than
/// [`io::ErrorKind::Interrupted`]; a blocking lock wait can be cut short by a
/// signal.
pub fn retry_interrupted(mut operation: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// A small text file held under its sibling lock (`<name>.lock`) for one
/// read-modify-write. Every writer takes the same lock, so an edit made
/// between another writer's read and write is never lost; writes replace
/// the file atomically, so lockless readers always see one whole version.
#[derive(Debug)]
pub struct LockedTextFile {
    path: PathBuf,
    _lock: ExclusiveFileLock,
}

impl LockedTextFile {
    /// Resolves a final symlink to its target, creates the parent directory,
    /// and blocks until this thread holds the target's sibling lock.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Io`] when the symlink cannot be resolved, the
    /// directory cannot be created, or the lock cannot be taken.
    pub fn lock(path: &Path) -> Result<Self, PlatformError> {
        let path = match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_symlink() => fs::canonicalize(path)?,
            _ => path.to_path_buf(),
        };
        if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let lock = ExclusiveFileLock::acquire(&sibling_lock_path(&path))?;
        Ok(Self { path, _lock: lock })
    }

    /// The resolved path this handle reads and writes.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the file, or `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns any read error other than [`io::ErrorKind::NotFound`].
    pub fn read(&self) -> io::Result<Option<String>> {
        read_optional_text(&self.path)
    }

    /// Atomically replaces the file with `text`, owner-only where supported.
    ///
    /// # Errors
    ///
    /// Propagates [`write_user_only_file`] errors.
    pub fn write(&self, text: &str) -> Result<(), PlatformError> {
        write_user_only_file(&self.path, text.as_bytes())
    }

    /// Puts `previous` back (removing the file when it is `None`), but only
    /// while the file still holds `written`. Returns whether it restored.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::Io`] when the file cannot be read, replaced,
    /// or removed.
    pub fn restore_if_unchanged(
        &self,
        written: &str,
        previous: Option<&str>,
    ) -> Result<bool, PlatformError> {
        if self.read()?.as_deref() != Some(written) {
            return Ok(false);
        }
        match previous {
            Some(previous) => self.write(previous)?,
            None => fs::remove_file(&self.path)?,
        }
        Ok(true)
    }
}

/// Reads `path` as UTF-8, or `None` when it does not exist.
///
/// # Errors
///
/// Returns any read error other than [`io::ErrorKind::NotFound`].
pub fn read_optional_text(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sibling_lock_path_appends_lock_to_the_file_name() {
        assert_eq!(
            sibling_lock_path(Path::new("/a/config.toml")),
            Path::new("/a/config.toml.lock")
        );
        assert_eq!(sibling_lock_path(Path::new("agent.log")), Path::new("agent.log.lock"));
    }

    #[test]
    fn threads_editing_one_file_under_the_lock_keep_every_edit() -> Result<(), PlatformError> {
        const THREADS: usize = 4;
        const PER: usize = 10;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("nested").join("counter.txt");
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| -> Result<(), PlatformError> {
                        for _ in 0..PER {
                            let file = LockedTextFile::lock(&path)?;
                            let count: usize =
                                file.read()?.as_deref().unwrap_or("0").parse().unwrap_or(0);
                            std::thread::yield_now();
                            file.write(&(count + 1).to_string())?;
                        }
                        Ok(())
                    })
                })
                .collect();
            workers
                .into_iter()
                .try_for_each(|worker| worker.join().map_err(|_| PlatformError::MemoryPoisoned)?)
        })?;
        assert_eq!(fs::read_to_string(&path)?, (THREADS * PER).to_string());
        Ok(())
    }

    #[test]
    fn restore_if_unchanged_keeps_a_later_edit() -> Result<(), PlatformError> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("config.toml");
        let file = LockedTextFile::lock(&path)?;
        file.write("mine")?;
        fs::write(&path, "theirs")?;
        assert!(!file.restore_if_unchanged("mine", Some("before"))?);
        assert_eq!(fs::read_to_string(&path)?, "theirs");
        file.write("mine")?;
        assert!(file.restore_if_unchanged("mine", None)?);
        assert!(!path.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_file_is_locked_and_written_at_its_target() -> Result<(), PlatformError> {
        let directory = tempfile::tempdir()?;
        let target = directory.path().join("real.toml");
        fs::write(&target, "a = 1\n")?;
        let link = directory.path().join("config.toml");
        std::os::unix::fs::symlink(&target, &link)?;
        let file = LockedTextFile::lock(&link)?;
        assert_eq!(file.path(), fs::canonicalize(&target)?);
        file.write("a = 2\n")?;
        drop(file);
        assert!(fs::symlink_metadata(&link)?.is_symlink());
        assert_eq!(fs::read_to_string(&target)?, "a = 2\n");
        assert!(sibling_lock_path(&fs::canonicalize(&target)?).exists());
        Ok(())
    }
}
