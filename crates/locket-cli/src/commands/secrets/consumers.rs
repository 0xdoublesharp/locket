//! Static, metadata-only hints for files that may still consume a dotenv source.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Read as _;
use std::iter::Peekable;
use std::path::{Component, Path, PathBuf};
use std::str::Chars;

use serde_json::Value;

use super::env_files::{InputDirectory, SKIP_DIRECTORIES};
use super::git_worktree_root;

const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_SCRIPT_BYTES: u64 = 64 * 1024;
const MAX_SCRIPTS: usize = 16;
const MAX_ANCESTORS: usize = 8;
const MAX_SUBDIR_DEPTH: usize = 8;
const MAX_SUBDIRS: usize = 512;
const MAX_SUBDIR_FILES: usize = 512;
const MAX_INTERPOLATION_KEYS: usize = 12;
const MAX_STATIC_WORD_BYTES: usize = 4096;
const MAX_SUBST_DEPTH: usize = 4;

/// Whether a consumer warning keeps an archive from moving the dotenv source.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConsumerWarningKind {
    /// The consumer needs the file or would bring plaintext back: a Makefile
    /// include or recipe read, a script that reads, sources, rewrites or
    /// recreates it, a Compose `env_file` or interpolation, a loader that
    /// throws when it is missing or reads only the file (Python
    /// `dotenv_values`), a `locket.toml` policy whose `external_env_sources`
    /// names the file, or an incomplete scan. Blocks an archive unless
    /// ignored or overridden.
    Blocking,
    /// The consumer tolerates a missing file and takes the values `locket run`
    /// injects: a dependency-only note, or a loader such as `dotenv/config`,
    /// Python `load_dotenv` (not `dotenv_values`, which reads only the file),
    /// a framework's auto-load, or a `package.json` script that runs Vite
    /// with the file's mode. Reported, never blocks.
    Advisory,
}

/// One metadata-only consumer warning.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ConsumerWarning {
    pub kind: ConsumerWarningKind,
    pub message: String,
    /// How an advisory folds into one summary line with others like it.
    /// Ignored for blocking warnings, which are always listed one by one.
    pub group: Option<AdvisoryGroup>,
}

impl ConsumerWarning {
    pub const fn is_blocking(&self) -> bool {
        matches!(self.kind, ConsumerWarningKind::Blocking)
    }
}

/// The summary line an advisory shares with others of the same file and kind.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AdvisoryGroup {
    /// Stable category reported in JSON, such as `dotenv_dependency`.
    pub kind: &'static str,
    /// Summary text with `{count}` and `{example}` placeholders. Advisories
    /// with the same template share one line.
    pub template: String,
    /// The package, crate, script, or file this advisory names.
    pub example: String,
    /// How many consumers this advisory stands for: a grouped folder line
    /// stands for each of its scripts.
    pub count: usize,
}

/// One line of the aggregated advisory list: every advisory of one kind for
/// one file, with a count and one example.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct AdvisorySummary {
    pub kind: &'static str,
    pub count: usize,
    pub example: String,
    pub message: String,
}

/// Folds advisory warnings into one line per kind, in first-seen order.
/// A kind seen once keeps its own message; blocking warnings are skipped.
pub fn summarize_advisories(warnings: &[ConsumerWarning]) -> Vec<AdvisorySummary> {
    let mut summaries: Vec<(Option<&str>, AdvisorySummary)> = Vec::new();
    for warning in warnings.iter().filter(|warning| !warning.is_blocking()) {
        let Some(group) = &warning.group else {
            summaries.push((
                None,
                AdvisorySummary {
                    kind: "advisory",
                    count: 1,
                    example: String::new(),
                    message: warning.message.clone(),
                },
            ));
            continue;
        };
        let existing =
            summaries.iter_mut().find(|(template, _)| *template == Some(group.template.as_str()));
        match existing {
            Some((_, summary)) => summary.count += group.count,
            None => summaries.push((
                Some(group.template.as_str()),
                AdvisorySummary {
                    kind: group.kind,
                    count: group.count,
                    example: group.example.clone(),
                    message: warning.message.clone(),
                },
            )),
        }
    }
    summaries
        .into_iter()
        .map(|(template, mut summary)| {
            if let Some(template) = template.filter(|_| summary.count > 1) {
                summary.message = template
                    .replacen("{count}", &summary.count.to_string(), 1)
                    .replacen("{example}", &summary.example, 1);
            }
            summary
        })
        .collect()
}

/// The group of a `<path> loads <source>` advisory: one tool's config files
/// across packages, or scripts in one folder.
fn loader_group(path: &str, source_name: &str) -> AdvisoryGroup {
    let file = path.rsplit_once('/').map_or(path, |(_, file)| file);
    if TOOL_CONFIG_FILES.contains(&file)
        && let Some((tool, _)) = file.split_once(".config.")
    {
        return AdvisoryGroup {
            kind: "loader",
            template: format!("{{count}} {tool} configs load {source_name} (e.g. {{example}})"),
            example: manifest_folder(path),
            count: 1,
        };
    }
    let (template, example) = match path.rsplit_once('/') {
        Some((dir, file)) if !dir.is_empty() => {
            (format!("{{count}} scripts under {dir} load {source_name} (e.g. {{example}})"), file)
        }
        _ => (
            format!("{{count}} scripts in the project root load {source_name} (e.g. {{example}})"),
            path,
        ),
    };
    AdvisoryGroup { kind: "loader", template, example: example.to_owned(), count: 1 }
}

/// The folder of a manifest such as `apps/web/package.json`, for examples.
fn manifest_folder(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir.to_owned(),
        _ => "the project root".to_owned(),
    }
}

/// Directories that contain tests, static assets, docs, or deep UI component trees
/// rather than runtime dotenv consumers/loaders.
const CONSUMER_SKIP_DIRS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "fixtures",
    "__fixtures__",
    "e2e",
    "cypress",
    "storybook",
    "stories",
    "public",
    "static",
    "assets",
    "migrations",
    "docs",
    "components",
    "pages",
    "styles",
    "icons",
    "images",
    "fonts",
    "generated",
    "android",
    "ios",
    "out",
    "cache",
    "artifacts",
    "broadcast",
];

fn is_skipped_consumer_dir(name: &str) -> bool {
    name.starts_with('.') || SKIP_DIRECTORIES.contains(&name) || CONSUMER_SKIP_DIRS.contains(&name)
}

fn is_test_script_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains(".test.") || lower.contains(".spec.") || lower.contains("_test.")
}

const TOOL_CONFIG_FILES: &[&str] = &[
    "hardhat.config.ts",
    "hardhat.config.mts",
    "hardhat.config.js",
    "hardhat.config.mjs",
    "hardhat.config.cjs",
    "prisma.config.ts",
    "prisma.config.mts",
    "prisma.config.js",
    "prisma.config.mjs",
    "prisma.config.cjs",
    "drizzle.config.ts",
    "drizzle.config.mts",
    "drizzle.config.js",
    "drizzle.config.mjs",
    "drizzle.config.cjs",
    "vite.config.ts",
    "vite.config.mts",
    "vite.config.js",
    "vite.config.mjs",
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.js",
    "vitest.config.mjs",
    "jest.config.ts",
    "jest.config.js",
    "jest.config.mjs",
    "jest.config.cjs",
    "tsup.config.ts",
    "tsup.config.js",
    "tsup.config.mjs",
    "esbuild.config.ts",
    "esbuild.config.js",
    "esbuild.config.mjs",
    "next.config.ts",
    "next.config.mjs",
    "next.config.js",
    "playwright.config.ts",
    "playwright.config.js",
];

pub(super) fn detect_archive_consumers(
    source: &Path,
    root: Option<&Path>,
    env_names: &BTreeSet<String>,
) -> Vec<ConsumerWarning> {
    let (Some(parent), Some(name)) = (source.parent(), source.file_name()) else {
        return Vec::new();
    };
    let Ok(parent) = parent.canonicalize() else {
        return Vec::new();
    };
    let source = parent.join(name);
    let project_root = root.and_then(|root| root.canonicalize().ok());
    let in_project = project_root.as_deref().filter(|root| parent.starts_with(root));
    let git_root = in_project.and_then(|_| git_worktree_root(&parent).ok().flatten());
    let boundary = git_root.or(in_project).unwrap_or(&parent);
    let mut scan = ConsumerScan {
        source: &source,
        env_names,
        root: git_root.or(project_root.as_deref()).unwrap_or(&parent),
        git_root,
        warnings: Vec::new(),
        scripts: BTreeMap::new(),
        reported_recreating_scripts: BTreeSet::new(),
        truncated_depth: false,
        truncated_budget: false,
    };
    if let Some(project_root) = project_root.as_deref() {
        scan.policy_file_sources(project_root);
    }
    for dir in parent.ancestors().take(MAX_ANCESTORS + 1) {
        let Ok(directory) = InputDirectory::open(dir) else { break };
        scan.directory(&directory, dir);
        if dir == boundary {
            break;
        }
    }
    if in_project.is_some() {
        let mut visited = BTreeSet::new();
        let mut dirs_budget = MAX_SUBDIRS;
        let mut files_budget = MAX_SUBDIR_FILES;
        if let Ok(directory) = InputDirectory::open(&parent) {
            scan.scan_subdirectories(
                &directory,
                &parent,
                MAX_SUBDIR_DEPTH,
                true,
                &mut visited,
                &mut dirs_budget,
                &mut files_budget,
            );
        }
        if boundary != parent
            && let Ok(directory) = InputDirectory::open(boundary)
        {
            scan.scan_subdirectories(
                &directory,
                boundary,
                1,
                false,
                &mut visited,
                &mut dirs_budget,
                &mut files_budget,
            );
        }
    }
    if scan.truncated_depth || scan.truncated_budget {
        let reason = match (scan.truncated_depth, scan.truncated_budget) {
            (true, true) => format!(
                "depth limit ({MAX_SUBDIR_DEPTH}) and entry limit ({MAX_SUBDIRS} dirs / {MAX_SUBDIR_FILES} files)"
            ),
            (true, false) => format!("depth limit ({MAX_SUBDIR_DEPTH} subdirectories)"),
            (false, true) => {
                format!("entry limit ({MAX_SUBDIRS} dirs / {MAX_SUBDIR_FILES} files)")
            }
            (false, false) => String::new(),
        };
        // Uninspected directories may hold blocking consumers.
        scan.block(format!(
            "consumer scan reached its {reason}; deeper or remaining directories were not inspected — check them manually for .env loaders"
        ));
    }
    // One message keeps its strictest kind.
    scan.warnings.sort_unstable_by(|a, b| a.message.cmp(&b.message).then(a.kind.cmp(&b.kind)));
    scan.warnings.dedup_by(|later, first| later.message == first.message);
    group_folder_script_warnings(scan.warnings)
}

/// Filters consumer warnings against `[import] ignore_warnings = [...]` in `locket.toml`.
pub(super) fn filter_ignored_archive_warnings(
    root: Option<&Path>,
    warnings: Vec<ConsumerWarning>,
) -> Vec<ConsumerWarning> {
    let Some(root) = root else {
        return warnings;
    };
    let config_path = root.join(crate::LOCKET_TOML);
    let Ok(text) = std::fs::read_to_string(&config_path) else {
        return warnings;
    };
    let Ok(doc) = locket_core::PolicyDocument::from_toml_str(&text) else {
        return warnings;
    };
    if doc.ignore_import_warnings.is_empty() {
        return warnings;
    }
    warnings
        .into_iter()
        .filter(|warning| {
            !doc.ignore_import_warnings
                .iter()
                .any(|pattern| warning.message.contains(pattern.as_str()))
        })
        .collect()
}

/// Groups 3+ identical-category script warnings of one kind in the same directory into a
/// single summary line. Fewer stay as they are.
fn group_folder_script_warnings(warnings: Vec<ConsumerWarning>) -> Vec<ConsumerWarning> {
    const GROUP_THRESHOLD: usize = 3;
    const MAX_SHOWN: usize = 3;

    type Key = (ConsumerWarningKind, String, String, Option<String>);
    type Grouped = BTreeMap<Key, Vec<(String, ConsumerWarning)>>;
    let mut grouped: Grouped = BTreeMap::new();
    let mut ungrouped = Vec::new();

    for warning in warnings {
        let message = &warning.message;
        let split = message
            .find(" loads ")
            .or_else(|| message.find(" may still read "))
            .or_else(|| message.find(" may rewrite "));
        if let Some(idx) = split {
            let path_part = &message[..idx];
            let suffix = &message[idx..];
            if let Some((dir, file)) = path_part.rsplit_once('/')
                && !dir.is_empty()
                && !file.is_empty()
                && !path_part.contains(' ')
            {
                // Lines of different summary kinds, such as a tool config
                // and a script, are never folded into one folder line.
                let template = warning.group.as_ref().map(|group| group.template.clone());
                let key = (warning.kind, dir.to_owned(), suffix.to_owned(), template);
                let file = file.to_owned();
                grouped.entry(key).or_default().push((file, warning));
                continue;
            }
        }
        ungrouped.push(warning);
    }

    for ((kind, dir, suffix, _), mut files) in grouped {
        files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        files.dedup_by(|later, first| later.0 == first.0);
        if files.len() < GROUP_THRESHOLD {
            ungrouped.extend(files.into_iter().map(|(_, warning)| warning));
        } else {
            let count = files.len();
            let shown = files.iter().take(MAX_SHOWN).map(|(file, _)| file.as_str());
            let shown = shown.collect::<Vec<_>>().join(", ");
            let summary = if count > MAX_SHOWN {
                format!("{shown}, +{} more", count - MAX_SHOWN)
            } else {
                shown
            };
            let plural_suffix = suffix
                .strip_prefix(" loads ")
                .map_or_else(|| suffix.clone(), |rest| format!(" load {rest}"));
            let group = files.first().and_then(|(file, warning)| {
                let group = warning.group.clone()?;
                Some(AdvisoryGroup { example: file.clone(), count, ..group })
            });
            ungrouped.push(ConsumerWarning {
                kind,
                message: format!("{dir}/ ({count} scripts: {summary}){plural_suffix}"),
                group,
            });
        }
    }

    ungrouped.sort_unstable_by(|a, b| a.message.cmp(&b.message));
    ungrouped
}

struct ConsumerScan<'a> {
    source: &'a Path,
    env_names: &'a BTreeSet<String>,
    root: &'a Path,
    git_root: Option<&'a Path>,
    warnings: Vec<ConsumerWarning>,
    scripts: BTreeMap<PathBuf, LocalScript>,
    reported_recreating_scripts: BTreeSet<String>,
    truncated_depth: bool,
    truncated_budget: bool,
}

struct LocalScript {
    text: Option<String>,
    recreates_in: BTreeMap<PathBuf, bool>,
}

impl ConsumerScan<'_> {
    fn warn(&mut self, kind: ConsumerWarningKind, message: String, group: Option<AdvisoryGroup>) {
        self.warnings.push(ConsumerWarning { kind, message, group });
    }

    fn block(&mut self, message: String) {
        self.warn(ConsumerWarningKind::Blocking, message, None);
    }

    fn advise(&mut self, message: String, group: AdvisoryGroup) {
        self.warn(ConsumerWarningKind::Advisory, message, Some(group));
    }

    /// Blocks for every `locket.toml` policy whose `external_env_sources`
    /// lists the source as a `{ file = "..." }` entry: `locket run` reads
    /// that file at run time and fails once it is archived. Entries resolve
    /// against the project root, as the run resolves them; absolute entries,
    /// which the run refuses, are not consumers.
    fn policy_file_sources(&mut self, project_root: &Path) {
        let Ok(text) = std::fs::read_to_string(project_root.join(crate::LOCKET_TOML)) else {
            return;
        };
        let Ok(document) = locket_core::PolicyDocument::from_toml_str(&text) else { return };
        let source_name = self
            .source
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .escape_debug()
            .to_string();
        for (name, policy) in &document.commands {
            let reads_source = policy.external_env_sources.iter().any(|source| {
                let locket_core::ExternalEnvSource::File(declared) = source else {
                    return false;
                };
                if declared.is_absolute() {
                    return false;
                }
                let candidate = project_root.join(declared);
                normalized_path(&candidate) == self.source
                    || candidate.canonicalize().is_ok_and(|resolved| resolved == self.source)
            });
            if reads_source {
                self.block(format!(
                    "locket.toml policy {name} reads {source_name} through external_env_sources at run time; remove that file source (the vault serves the values once imported) before archiving"
                ));
            }
        }
    }

    fn directory(&mut self, directory: &InputDirectory, dir: &Path) {
        let source = self.source;
        let source_name =
            source.file_name().unwrap_or_default().to_string_lossy().escape_debug().to_string();
        let matches_source = |literal: &str| normalized_path(&dir.join(literal)) == source;
        let implicit =
            source.parent() == Some(dir) && source.file_name() == Some(OsStr::new(".env"));

        let names = directory.names().unwrap_or_default();
        let names_iter = names.iter().filter_map(|name| name.to_str());
        for name in names_iter.clone().filter(|name| is_compose_file(name)) {
            let Some(text) = read_config(directory, name, MAX_CONFIG_BYTES) else { continue };
            let path = relative_display(self.root, &dir.join(name));
            if compose_references(&text, matches_source) {
                self.block(format!(
                    "{path} references {source_name} in Docker Compose env_file; replace with environment: pass-through or mark required: false"
                ));
            } else if implicit
                && let Some(keys) = compose_interpolation_overlap(&text, self.env_names)
            {
                // Blocking although Compose tolerates a missing `.env`: a plain
                // `docker compose up` then substitutes blank strings and starts
                // the services with empty values instead of failing visibly.
                self.block(format!(
                    "{path} interpolates {keys} from {source_name} through Docker Compose; run via `locket compose run --policy <name> -- ...`"
                ));
            }
        }

        for name in
            names_iter.filter(|name| matches!(*name, "Makefile" | "makefile" | "GNUmakefile"))
        {
            let Some(text) = read_config(directory, name, MAX_CONFIG_BYTES) else { continue };
            let path = relative_display(self.root, &dir.join(name));
            let (includes, reads, recreates) = makefile_references(&text, matches_source);
            if includes {
                self.block(format!("{path} includes {source_name} in Makefile"));
            }
            if reads {
                self.block(format!("{path} recipe may still read {source_name}"));
            }
            if recreates {
                self.block(format!("{path} recipe may recreate {source_name}"));
            }
        }
        let found_concrete =
            self.tool_config_dotenv_loaders(directory, dir, &source_name, matches_source);
        self.package_scripts(directory, dir, &source_name, matches_source, found_concrete);
        let mut root_budget = MAX_SCRIPTS;
        self.standalone_dir_scripts(directory, dir, &names, &source_name, &mut root_budget);
        if source.parent() == Some(dir) && source.file_name().is_some_and(is_dotenv_file) {
            self.cargo_dotenv_dependencies(directory, dir, &source_name);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_subdirectories(
        &mut self,
        directory: &InputDirectory,
        dir: &Path,
        remaining_depth: usize,
        report_depth_limit: bool,
        visited: &mut BTreeSet<PathBuf>,
        dirs_budget: &mut usize,
        files_budget: &mut usize,
    ) {
        let mut names = directory.names().unwrap_or_default();
        names.sort_unstable();
        if remaining_depth == 0 {
            if report_depth_limit && has_scannable_subdir(directory, &names) {
                self.truncated_depth = true;
            }
            return;
        }
        if *dirs_budget == 0 || *files_budget == 0 {
            if has_scannable_subdir(directory, &names) {
                self.truncated_budget = true;
            }
            return;
        }
        let source_name = self
            .source
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .escape_debug()
            .to_string();
        for entry in names {
            let Some(name) = entry.to_str() else { continue };
            if is_skipped_consumer_dir(name) {
                continue;
            }
            if !directory.is_directory(&entry) {
                continue;
            }
            if *dirs_budget == 0 || *files_budget == 0 {
                self.truncated_budget = true;
                break;
            }
            let child_path = dir.join(name);
            if !visited.insert(child_path.clone()) {
                continue;
            }
            *dirs_budget -= 1;
            let Ok(child_dir) = directory.child_directory(&entry) else { continue };
            // Skip nested Locket projects: they own their own vault and warnings.
            if child_dir.is_regular(crate::LOCKET_TOML) {
                continue;
            }
            self.inspect_subdirectory(&child_dir, &child_path, name, &source_name, files_budget);
            self.scan_subdirectories(
                &child_dir,
                &child_path,
                remaining_depth - 1,
                report_depth_limit,
                visited,
                dirs_budget,
                files_budget,
            );
        }
    }

    fn inspect_subdirectory(
        &mut self,
        child_dir: &InputDirectory,
        child_path: &Path,
        name: &str,
        source_name: &str,
        files_budget: &mut usize,
    ) {
        let mut child_names = child_dir.names().unwrap_or_default();
        child_names.sort_unstable();
        let source = self.source;
        let matches_source = |literal: &str| normalized_path(&child_path.join(literal)) == source;
        for file in child_names.iter().filter_map(|file| file.to_str()) {
            if *files_budget == 0 {
                self.truncated_budget = true;
                break;
            }
            if is_compose_file(file) {
                *files_budget -= 1;
                let Some(text) = read_config(child_dir, file, MAX_CONFIG_BYTES) else { continue };
                if compose_references(&text, matches_source) {
                    let path = relative_display(self.root, &child_path.join(file));
                    self.block(format!(
                        "{path} references {source_name} in Docker Compose env_file; replace with environment: pass-through or mark required: false"
                    ));
                }
            } else if matches!(file, "Makefile" | "makefile" | "GNUmakefile") {
                *files_budget -= 1;
                let Some(text) = read_config(child_dir, file, MAX_CONFIG_BYTES) else { continue };
                let path = relative_display(self.root, &child_path.join(file));
                let (includes, reads, recreates) = makefile_references(&text, matches_source);
                if includes {
                    self.block(format!("{path} includes {source_name} in Makefile"));
                }
                if reads {
                    self.block(format!("{path} recipe may still read {source_name}"));
                }
                if recreates {
                    self.block(format!("{path} recipe may recreate {source_name}"));
                }
            }
        }
        let found_concrete = if *files_budget > 0 {
            self.tool_config_dotenv_loaders(child_dir, child_path, source_name, matches_source)
        } else {
            false
        };
        if *files_budget > 0 && child_dir.is_regular("package.json") {
            *files_budget -= 1;
            self.package_scripts(
                child_dir,
                child_path,
                source_name,
                matches_source,
                found_concrete,
            );
        }
        if *files_budget > 0 && matches!(name, "scripts" | "script" | "tools") {
            self.script_dir_dotenv_loaders(
                child_dir,
                child_path,
                &child_names,
                source_name,
                files_budget,
            );
        } else if *files_budget > 0 {
            self.standalone_dir_scripts(
                child_dir,
                child_path,
                &child_names,
                source_name,
                files_budget,
            );
        }
        if *files_budget > 0
            && self.source.file_name().is_some_and(is_dotenv_file)
            && self.source.parent().is_some_and(|root| child_path.starts_with(root))
            && self
                .source
                .file_name()
                .and_then(OsStr::to_str)
                .is_none_or(|fname| !child_dir.is_regular(fname))
            && child_dir.is_regular("Cargo.toml")
        {
            *files_budget -= 1;
            self.cargo_dotenv_dependencies(child_dir, child_path, source_name);
        }
    }

    fn standalone_dir_scripts(
        &mut self,
        directory: &InputDirectory,
        dir: &Path,
        names: &[std::ffi::OsString],
        source_name: &str,
        files_budget: &mut usize,
    ) {
        let source = self.source;
        let root = self.root;
        let implicit_dotenv = source.file_name() == Some(OsStr::new(".env"));
        let matches_source = |literal: &str| {
            normalized_path(&dir.join(literal)) == source
                || normalized_path(&root.join(literal)) == source
        };
        for file in names.iter().filter_map(|name| name.to_str()) {
            if TOOL_CONFIG_FILES.contains(&file) || is_test_script_file(file) {
                continue;
            }
            let Some((_, ext)) = file.rsplit_once('.') else { continue };
            let is_shell = matches!(ext, "sh" | "bash");
            let is_module_script = matches!(ext, "mjs" | "cjs");
            if !is_shell && !is_module_script {
                continue;
            }
            if !directory.is_regular(file) {
                continue;
            }
            if *files_budget == 0 {
                self.truncated_budget = true;
                break;
            }
            *files_budget -= 1;
            let Some(text) = read_config(directory, file, MAX_SCRIPT_BYTES) else { continue };
            let path = relative_display(self.root, &dir.join(file));
            if is_shell {
                self.check_shell_script_text(&text, dir, &path, source_name, &matches_source);
            } else {
                self.check_js_script_text(
                    &text,
                    &path,
                    source_name,
                    implicit_dotenv,
                    &matches_source,
                );
            }
        }
    }

    fn script_dir_dotenv_loaders(
        &mut self,
        directory: &InputDirectory,
        dir: &Path,
        names: &[std::ffi::OsString],
        source_name: &str,
        files_budget: &mut usize,
    ) {
        let source = self.source;
        let root = self.root;
        let implicit_dotenv = source.file_name() == Some(OsStr::new(".env"));
        let matches_source = |literal: &str| {
            normalized_path(&dir.join(literal)) == source
                || dir
                    .parent()
                    .is_some_and(|parent| normalized_path(&parent.join(literal)) == source)
                || normalized_path(&root.join(literal)) == source
        };
        for file in names.iter().filter_map(|name| name.to_str()) {
            if is_test_script_file(file) {
                continue;
            }
            let Some((_, ext)) = file.rsplit_once('.') else { continue };
            let is_code = matches!(ext, "ts" | "mts" | "cts" | "js" | "mjs" | "cjs" | "py");
            let is_shell = matches!(ext, "sh" | "bash");
            if !is_code && !is_shell {
                continue;
            }
            if !directory.is_regular(file) {
                continue;
            }
            if *files_budget == 0 {
                self.truncated_budget = true;
                break;
            }
            *files_budget -= 1;
            let Some(text) = read_config(directory, file, MAX_SCRIPT_BYTES) else { continue };
            let path = relative_display(self.root, &dir.join(file));
            if is_code {
                if ext == "py" {
                    // `load_dotenv()` fills `os.environ` and returns False when
                    // the file is missing, so values `locket run` injects still
                    // reach the code. `dotenv_values()` returns only what the
                    // file holds, never the process environment, so code that
                    // reads its mapping breaks once the file is archived.
                    if python_file_loads_env(&text, &matches_source, implicit_dotenv) {
                        if contains_ident_token(&text, "dotenv_values") {
                            self.block(format!(
                                "{path} reads {source_name} with dotenv_values(), which never falls back to the process environment; read os.environ instead before archiving"
                            ));
                        } else {
                            self.advise(
                                format!(
                                    "{path} loads {source_name}; run through `locket run <policy>` or `locket run -- <cmd>` once archived"
                                ),
                                loader_group(&path, source_name),
                            );
                        }
                    }
                } else {
                    self.check_js_script_text(
                        &text,
                        &path,
                        source_name,
                        implicit_dotenv,
                        &matches_source,
                    );
                }
            } else {
                self.check_shell_script_text(&text, dir, &path, source_name, &matches_source);
            }
        }
    }

    fn check_js_script_text(
        &mut self,
        text: &str,
        path: &str,
        source_name: &str,
        implicit_dotenv: bool,
        matches_source: &impl Fn(&str) -> bool,
    ) {
        if script_file_rewrites_env(text, matches_source) {
            self.block(format!("{path} may rewrite {source_name}"));
        } else if config_file_loads_env(text, matches_source, implicit_dotenv)
            && !js_file_guards_env_load(text)
        {
            self.warn(
                js_loader_kind(text, matches_source),
                format!(
                    "{path} loads {source_name}; run through `locket run <policy>` or `locket run -- <cmd>` once archived"
                ),
                Some(loader_group(path, source_name)),
            );
        }
    }

    fn check_shell_script_text(
        &mut self,
        text: &str,
        dir: &Path,
        path: &str,
        source_name: &str,
        matches_source: &impl Fn(&str) -> bool,
    ) {
        if self.reported_recreating_scripts.contains(path) {
            return;
        }
        let cwd = dir.parent().unwrap_or(dir);
        let path_ctx = StaticPathContext { cwd, script_dir: dir };
        if local_script_recreates(text, path_ctx, matches_source) {
            self.block(format!("{path} may recreate {source_name}"));
        } else {
            let guarded_read = shell_script_guards_env_read(text);
            let mut reads = false;
            for line in text.lines() {
                let line = line.trim_start();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                shell_commands(line, None, Some(path_ctx), |words| {
                    reads |= command_references(words, matches_source);
                    false
                });
                if reads {
                    break;
                }
            }
            if reads && !guarded_read {
                self.block(format!("{path} may still read {source_name}"));
            }
        }
    }

    fn tool_config_dotenv_loaders(
        &mut self,
        directory: &InputDirectory,
        dir: &Path,
        source_name: &str,
        matches_source: impl Fn(&str) -> bool,
    ) -> bool {
        let implicit_dotenv = self.source.file_name() == Some(OsStr::new(".env"));
        let mut found = false;
        for file in TOOL_CONFIG_FILES {
            if !directory.is_regular(file) {
                continue;
            }
            let Some(text) = read_config(directory, file, MAX_SCRIPT_BYTES) else { continue };
            if config_file_loads_env(&text, &matches_source, implicit_dotenv) {
                let path = relative_display(self.root, &dir.join(file));
                self.warn(
                    js_loader_kind(&text, &matches_source),
                    format!(
                        "{path} loads {source_name}; run through `locket run <policy>` or `locket run -- <cmd>` once archived"
                    ),
                    Some(loader_group(&path, source_name)),
                );
                found = true;
            }
        }
        found
    }

    fn cargo_dotenv_dependencies(
        &mut self,
        directory: &InputDirectory,
        dir: &Path,
        source_name: &str,
    ) {
        let Some(text) = read_config(directory, "Cargo.toml", MAX_CONFIG_BYTES) else { return };
        let Ok(manifest) = toml::from_str::<toml::Value>(&text) else { return };
        let path = relative_display(self.root, &dir.join("Cargo.toml"));
        for dep in ["dotenvy", "dotenv"] {
            let declared =
                ["dependencies", "dev-dependencies", "build-dependencies"].iter().any(|section| {
                    manifest
                        .get(*section)
                        .and_then(toml::Value::as_table)
                        .is_some_and(|table| table.contains_key(dep))
                });
            if declared {
                self.advise(
                    format!(
                        "{path} depends on {dep}; Rust code calling `{dep}::dotenv()` requires `locket run <policy>` or `locket run -- <cmd>` once {source_name} is archived"
                    ),
                    AdvisoryGroup {
                        kind: "dotenv_dependency",
                        template: format!("{{count}} crates depend on {dep} (e.g. {{example}})"),
                        example: manifest_folder(&path),
                        count: 1,
                    },
                );
            }
        }
    }

    fn package_scripts(
        &mut self,
        directory: &InputDirectory,
        dir: &Path,
        source_name: &str,
        matches_source: impl Fn(&str) -> bool,
        has_concrete_dotenv_loader: bool,
    ) {
        let Some(text) = read_config(directory, "package.json", MAX_CONFIG_BYTES) else { return };
        let Ok(manifest) = serde_json::from_str::<Value>(&text) else { return };
        let path = relative_display(self.root, &dir.join("package.json"));
        let may_load_root_dotenv = self.source.file_name().is_some_and(is_dotenv_file)
            && (self.source.parent() == Some(dir)
                || (self.source.parent().is_some_and(|root| dir.starts_with(root))
                    && self
                        .source
                        .file_name()
                        .and_then(OsStr::to_str)
                        .is_none_or(|fname| !directory.is_regular(fname))));
        if may_load_root_dotenv {
            let has_dep = |dep: &str| manifest_has_dependency(&manifest, dep);
            if !has_concrete_dotenv_loader {
                for dep in ["dotenv", "dotenvx", "@dotenvx/dotenvx"] {
                    if has_dep(dep) {
                        self.advise(
                            format!(
                                "{path} depends on {dep}; code loading {source_name} (such as `import 'dotenv/config'`) requires `locket run <policy>` or `locket run -- <cmd>` once archived"
                            ),
                            AdvisoryGroup {
                                kind: "dotenv_dependency",
                                template: format!(
                                    "{{count}} packages depend on {dep} (e.g. {{example}})"
                                ),
                                example: manifest_folder(&path),
                                count: 1,
                            },
                        );
                    }
                }
            }
            self.framework_auto_loads(&manifest, dir, &path, source_name);
        }
        let Some(scripts) = manifest.get("scripts").and_then(Value::as_object) else { return };
        let mut recreating_scripts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, script) in scripts {
            let Some(script) = script.as_str() else { continue };
            let mut reads = false;
            let mut recreates = false;
            shell_commands(script, None, None, |words| {
                reads |= command_references(words, &matches_source);
                recreates |= command_recreates(words, &matches_source);
                if let Some(script) = local_script_argument(words)
                    && let Some(script) = self.local_script_recreates(dir, script, &matches_source)
                {
                    let callers = recreating_scripts.entry(script).or_default();
                    if !callers.iter().any(|existing| existing == name) {
                        callers.push(name.clone());
                    }
                }
                false
            });
            if reads {
                self.block(format!("{path} script {name:?} may still read {source_name}"));
            }
            if recreates {
                self.block(format!("{path} script {name:?} may recreate {source_name}"));
            }
        }
        for (script, mut callers) in recreating_scripts {
            self.reported_recreating_scripts.insert(script.clone());
            callers.sort_unstable();
            match callers.as_slice() {
                [only] => {
                    self.block(format!(
                        "{script} (invoked by {path} script {only:?}) may recreate {source_name}"
                    ));
                }
                many => {
                    const MAX_CALLERS_DISPLAY: usize = 3;
                    let shown = many
                        .iter()
                        .take(MAX_CALLERS_DISPLAY)
                        .map(|caller| format!("{caller:?}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let summary = if many.len() > MAX_CALLERS_DISPLAY {
                        format!("{shown}, +{} more", many.len() - MAX_CALLERS_DISPLAY)
                    } else {
                        shown
                    };
                    self.block(format!(
                        "{script} (invoked by {} {path} scripts: {summary}) may recreate {source_name}",
                        many.len()
                    ));
                }
            }
        }
    }

    /// Framework auto-load notes for a `package.json` that may load the
    /// source: frameworks that read any mode file that exists, and Vite and
    /// Vitest, which read `.env` and `.env.local` always and a mode file only
    /// under its `--mode`.
    fn framework_auto_loads(
        &mut self,
        manifest: &Value,
        dir: &Path,
        path: &str,
        source_name: &str,
    ) {
        let has_dep = |dep: &str| manifest_has_dependency(manifest, dep);
        let path = path.to_owned();
        let is_mode_env = self.source.file_name().is_some_and(is_dotenv_mode_file);
        if is_mode_env {
            for framework in ["next", "nuxt", "astro", "@sveltejs/kit", "react-scripts"] {
                // These frameworks load a mode file only when it exists.
                if has_dep(framework) {
                    self.advise(
                        format!(
                            "{path} uses {framework}, which auto-loads {source_name}; run through `locket run <policy>` or `locket run -- <cmd>` once archived"
                        ),
                        AdvisoryGroup {
                            kind: "framework_auto_load",
                            template: format!(
                                "{{count}} packages use {framework} (e.g. {{example}}), which auto-loads {source_name}"
                            ),
                            example: manifest_folder(&path),
                            count: 1,
                        },
                    );
                }
            }
        }
        let file_name = self.source.file_name().and_then(OsStr::to_str).unwrap_or_default();
        match vite_env_file(file_name) {
            // Vite and Vitest load `.env` and `.env.local` in every mode.
            Some(ViteEnvFile::AutoLoad) => {
                let tool = ["vite", "vitest"].into_iter().find(|tool| has_dep(tool));
                if let Some(tool) = tool {
                    self.advise(
                        format!(
                            "{path} uses {tool}, which auto-loads {source_name}; run through `locket run <policy>` or `locket run -- <cmd>` once archived"
                        ),
                        AdvisoryGroup {
                            kind: "vite_auto_load",
                            template: "{count} packages use vite/vitest (e.g. {example}), which auto-load .env/.env.local".to_owned(),
                            example: manifest_folder(&path),
                            count: 1,
                        },
                    );
                }
            }
            // A mode file is read only by a run that passes its mode.
            Some(ViteEnvFile::Mode(mode)) => {
                let location = if self.source.parent() == Some(dir) {
                    String::new()
                } else {
                    format!(" in {}", manifest_folder(&path))
                };
                let scripts = manifest.get("scripts").and_then(Value::as_object);
                for (name, script) in scripts.into_iter().flatten() {
                    let Some(script) = script.as_str() else { continue };
                    let Some(run) = script_reads_vite_mode(script, mode) else { continue };
                    let script = format!("`{}`{location}", name.escape_debug());
                    let mode = mode.escape_debug();
                    let tail = "after archiving, run it through `locket run <policy>` or it builds without those values";
                    let plural_tail = "after archiving, run them through `locket run <policy>` or they build without those values";
                    let (message, template) = match run {
                        ViteModeRun::Explicit(tool) => (
                            format!(
                                "{script} runs {tool} with --mode {mode}, which read {source_name}; {tail}"
                            ),
                            format!(
                                "{{count}} scripts run {tool} with --mode {mode} (e.g. {{example}}), which read {source_name}; {plural_tail}"
                            ),
                        ),
                        ViteModeRun::Default(command) => (
                            format!(
                                "{script} runs {command} (default mode {mode}), which reads {source_name}; {tail}"
                            ),
                            format!(
                                "{{count}} scripts run {command} (default mode {mode}; e.g. {{example}}), which read {source_name}; {plural_tail}"
                            ),
                        ),
                    };
                    self.advise(
                        message,
                        AdvisoryGroup {
                            kind: "vite_mode_script",
                            template,
                            example: script,
                            count: 1,
                        },
                    );
                }
            }
            None => {}
        }
    }

    fn local_script_recreates(
        &mut self,
        cwd: &Path,
        literal: &str,
        matches_source: impl Fn(&str) -> bool,
    ) -> Option<String> {
        let root = self.git_root?;
        let path = cwd.join(literal);
        let parent = script_parent(path.parent()?, root)?;
        let name = path.file_name()?.to_str()?;
        let path = parent.join(name);
        // Cache both successes and failures so repeated references cannot multiply file reads.
        if self.scripts.len() == MAX_SCRIPTS && !self.scripts.contains_key(&path) {
            return None;
        }
        let script = self.scripts.entry(path.clone()).or_insert_with(|| LocalScript {
            text: InputDirectory::open(&parent)
                .ok()
                .and_then(|dir| read_config(&dir, name, MAX_SCRIPT_BYTES)),
            recreates_in: BTreeMap::new(),
        });
        let text = script.text.as_deref()?;
        let path_ctx = StaticPathContext { cwd, script_dir: &parent };
        if *script
            .recreates_in
            .entry(cwd.to_owned())
            .or_insert_with(|| local_script_recreates(text, path_ctx, matches_source))
        {
            Some(relative_display(root, &path))
        } else {
            None
        }
    }
}

fn is_dotenv_file(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else { return false };
    if name == ".env" {
        return true;
    }
    let Some(suffix) = name.strip_prefix(".env.") else { return false };
    !suffix.is_empty()
        && !matches!(
            suffix.to_ascii_lowercase().as_str(),
            "example" | "sample" | "template" | "schema" | "dist"
        )
}

/// Which Vite and Vitest runs read a dotenv file.
enum ViteEnvFile<'a> {
    /// `.env` and `.env.local`: every run.
    AutoLoad,
    /// `.env.<mode>` and `.env.<mode>.local`: only runs with `--mode <mode>`.
    /// A custom suffix such as `.env.local-admin` is mode `local-admin`.
    Mode(&'a str),
}

fn vite_env_file(name: &str) -> Option<ViteEnvFile<'_>> {
    if !is_dotenv_file(OsStr::new(name)) {
        return None;
    }
    if matches!(name, ".env" | ".env.local") {
        return Some(ViteEnvFile::AutoLoad);
    }
    let suffix = name.strip_prefix(".env.")?;
    let mode = suffix.strip_suffix(".local").unwrap_or(suffix);
    (!mode.is_empty()).then_some(ViteEnvFile::Mode(mode))
}

/// How a script's Vite or Vitest run comes to read a mode file.
enum ViteModeRun {
    /// `vite` or `vitest` with `--mode <mode>`, `--mode=<mode>` or `-m <mode>`.
    Explicit(&'static str),
    /// A command, such as `vite build`, whose default mode is the file's.
    Default(String),
}

/// How a command of `script` runs Vite or Vitest in `mode`, if one does. An
/// explicit `--mode`, `--mode=` or `-m` decides; without one, `vite build`
/// uses `production`, other `vite` runs `development` (`vite preview` and
/// `vite optimize` read no mode file), and `vitest` uses `test` (`vitest
/// bench`, `init` and `list` aside).
fn script_reads_vite_mode(script: &str, mode: &str) -> Option<ViteModeRun> {
    let mut found = None;
    shell_commands(script, None, None, |words| {
        let tool = words.iter().position(|word| {
            word.as_deref()
                .map(|word| word.rsplit('/').next().unwrap_or(word))
                .is_some_and(|word| matches!(word, "vite" | "vitest"))
        });
        let Some(index) = tool else { return false };
        let word = words[index].as_deref().unwrap_or_default();
        let tool = if word.ends_with("vitest") { "vitest" } else { "vite" };
        let args = &words[index + 1..];
        let explicit = args.iter().enumerate().find_map(|(at, word)| match word.as_deref() {
            Some("--mode" | "-m") => Some(args.get(at + 1).and_then(Option::as_deref)),
            Some(word) => word.strip_prefix("--mode=").map(Some),
            None => None,
        });
        let default_mode = || {
            let subcommand =
                args.iter().find_map(|word| word.as_deref().filter(|word| !word.starts_with('-')));
            vite_default_mode(tool, subcommand)
                .filter(|(_, default)| *default == mode)
                .map(|(command, _)| ViteModeRun::Default(command))
        };
        found = explicit.map_or_else(default_mode, |given| {
            (given == Some(mode)).then_some(ViteModeRun::Explicit(tool))
        });
        found.is_some()
    });
    found
}

/// The command as named in advisories and the mode it runs in without
/// `--mode`, or `None` when it reads no mode file.
fn vite_default_mode(tool: &str, subcommand: Option<&str>) -> Option<(String, &'static str)> {
    match (tool, subcommand) {
        ("vite", Some("build")) => Some(("vite build".to_owned(), "production")),
        ("vite", Some("preview" | "optimize")) | ("vitest", Some("bench" | "init" | "list")) => {
            None
        }
        ("vite", Some(subcommand @ ("dev" | "serve"))) => {
            Some((format!("vite {subcommand}"), "development"))
        }
        ("vite", _) => Some(("vite".to_owned(), "development")),
        ("vitest", Some(subcommand @ ("run" | "watch" | "dev"))) => {
            Some((format!("vitest {subcommand}"), "test"))
        }
        ("vitest", _) => Some(("vitest".to_owned(), "test")),
        _ => None,
    }
}

fn manifest_has_dependency(manifest: &Value, dep: &str) -> bool {
    ["dependencies", "devDependencies", "optionalDependencies"].iter().any(|section| {
        manifest
            .get(*section)
            .and_then(Value::as_object)
            .is_some_and(|table| table.contains_key(dep))
    })
}

fn is_dotenv_mode_file(name: &OsStr) -> bool {
    is_dotenv_file(name) && name != OsStr::new(".env")
}

fn has_scannable_subdir(directory: &InputDirectory, names: &[std::ffi::OsString]) -> bool {
    names.iter().any(|entry| {
        entry
            .to_str()
            .is_some_and(|name| !is_skipped_consumer_dir(name) && directory.is_directory(entry))
    })
}

/// The kind of a JS or TS loader `config_file_loads_env` found. Node's
/// `process.loadEnvFile` and a direct `readFileSync`-style read throw when the
/// file is missing, and `util.parseEnv` parses contents read that way, so they
/// block. `dotenv`'s `config()`, `dotenv/config`, dotenvx, and Vite's or
/// Next's `loadEnv` load nothing and carry on, so they are advisory.
fn js_loader_kind(text: &str, matches_source: &impl Fn(&str) -> bool) -> ConsumerWarningKind {
    if text.contains("loadEnvFile")
        || text.contains("parseEnv")
        || js_read_api_targets_env(text, matches_source)
    {
        ConsumerWarningKind::Blocking
    } else {
        ConsumerWarningKind::Advisory
    }
}

fn js_file_guards_env_load(text: &str) -> bool {
    text.contains("existsSync")
        || text.contains("statSync")
        || text.contains("accessSync")
        || text.contains(".access(")
        || text.contains("lstatSync")
        || text.contains(".lstat(")
        || (text.contains("try") && text.contains("catch") && text.contains("loadEnvFile"))
}

fn shell_script_guards_env_read(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        !trimmed.starts_with('#')
            && (trimmed.contains("[ -f ")
                || trimmed.contains("[[ -f ")
                || trimmed.contains("test -f ")
                || trimmed.contains("[ -r ")
                || trimmed.contains("[[ -r "))
            && trimmed.contains(".env")
    })
}

fn python_file_loads_env(
    text: &str,
    matches_source: &impl Fn(&str) -> bool,
    implicit_dotenv: bool,
) -> bool {
    let mentions_dotenv = text.contains("load_dotenv") || text.contains("dotenv_values");
    if !mentions_dotenv {
        return false;
    }
    (implicit_dotenv && (text.contains("load_dotenv()") || text.contains("dotenv_values()")))
        || config_file_loads_env(text, matches_source, implicit_dotenv)
}

fn script_file_rewrites_env(text: &str, matches_source: &impl Fn(&str) -> bool) -> bool {
    const WRITE_APIS: &[&str] = &[
        "writeFileSync(",
        "writeFile(",
        "copyFileSync(",
        "copyFile(",
        "appendFileSync(",
        "appendFile(",
        "renameSync(",
        "rename(",
    ];
    if !WRITE_APIS.iter().any(|api| text.contains(api)) {
        return false;
    }
    if !quoted_literals_match_source(text, matches_source) {
        return false;
    }

    // Collect identifiers bound to the target .env path (e.g. `const envPath = path.resolve('.env')`).
    let env_vars = collect_env_bound_vars(text, matches_source);

    // Verify a write API call actually targets the .env literal or a variable bound to it.
    let mut targets_env = false;
    let mut uses_copy = false;
    for api in WRITE_APIS {
        let mut rest = text;
        while let Some(idx) = rest.find(api) {
            let after = &rest[idx + api.len()..];
            let end = after.find(')').unwrap_or(after.len()).min(256);
            let args = &after[..end];
            let hits_literal = quoted_literals_match_source(args, matches_source);
            let hits_var = env_vars.iter().any(|var| contains_ident_token(args, var));
            if hits_literal || hits_var {
                targets_env = true;
                if api.starts_with("copyFile") {
                    uses_copy = true;
                }
                break;
            }
            rest = after;
        }
    }
    if !targets_env {
        return false;
    }

    // If the script only modifies an existing .env guarded by an existence check
    // (and does NOT copy from a template or recreate on `!existsSync`), it won't
    // recreate an archived .env file.
    let recreates_when_missing = uses_copy
        || text.contains("!existsSync")
        || text.contains("!fs.existsSync")
        || text.contains("!hasEnv");
    if !recreates_when_missing && js_file_guards_env_load(text) {
        return false;
    }
    true
}

fn contains_ident_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0_usize;
    while let Some(rel) = haystack[offset..].find(needle) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || {
            let b = bytes[start - 1];
            !(b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        };
        let right_ok = end == bytes.len() || {
            let b = bytes[end];
            !(b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        };
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn config_file_loads_env(
    text: &str,
    matches_source: &impl Fn(&str) -> bool,
    implicit_dotenv: bool,
) -> bool {
    if implicit_dotenv && text.contains("process.loadEnvFile()") {
        return true;
    }
    let has_env_loader_api = text.contains("dotenv")
        || text.contains("loadEnvFile")
        || text.contains("loadEnv")
        || text.contains("parseEnv");
    let has_direct_env_read = js_read_api_targets_env(text, matches_source);
    let mut chars = text.chars();
    let mut quoted_matches_source = false;
    while let Some(ch) = chars.next() {
        if matches!(ch, '"' | '\'' | '`') {
            let quote = ch;
            let mut literal = String::new();
            while let Some(inner) = chars.next() {
                if inner == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if inner == quote {
                    break;
                }
                if literal.len() < 256 {
                    literal.push(inner);
                }
            }
            if implicit_dotenv && literal == "dotenv/config" {
                return true;
            }
            if literal.contains(".env") && matches_source(&literal) {
                quoted_matches_source = true;
            }
        }
    }
    (has_env_loader_api && quoted_matches_source) || has_direct_env_read
}

fn js_read_api_targets_env(text: &str, matches_source: &impl Fn(&str) -> bool) -> bool {
    const READ_APIS: &[&str] = &["readFileSync(", "readFile(", "createReadStream("];
    if !READ_APIS.iter().any(|api| text.contains(api))
        || !quoted_literals_match_source(text, matches_source)
    {
        return false;
    }
    let env_vars = collect_env_bound_vars(text, matches_source);
    for api in READ_APIS {
        let mut rest = text;
        while let Some(idx) = rest.find(api) {
            let after = &rest[idx + api.len()..];
            let end = after.find(')').unwrap_or(after.len()).min(256);
            let args = &after[..end];
            if quoted_literals_match_source(args, matches_source)
                || env_vars.iter().any(|var| contains_ident_token(args, var))
            {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn collect_env_bound_vars(text: &str, matches_source: &impl Fn(&str) -> bool) -> BTreeSet<String> {
    let mut env_vars = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !quoted_literals_match_source(trimmed, matches_source) {
            continue;
        }
        for kw in ["const ", "let ", "var "] {
            if let Some(after_kw) = trimmed.strip_prefix(kw)
                && let Some((lhs, _)) = after_kw.split_once('=')
            {
                let ident = lhs.trim();
                if !ident.is_empty()
                    && ident.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                {
                    env_vars.insert(ident.to_owned());
                }
            }
        }
    }
    env_vars
}

fn quoted_literals_match_source(text: &str, matches_source: &impl Fn(&str) -> bool) -> bool {
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if matches!(ch, '"' | '\'' | '`') {
            let quote = ch;
            let mut literal = String::new();
            while let Some(inner) = chars.next() {
                if inner == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if inner == quote {
                    break;
                }
                if literal.len() < 256 {
                    literal.push(inner);
                }
            }
            if literal.contains(".env") && matches_source(&literal) {
                return true;
            }
        }
    }
    false
}

fn script_parent(parent: &Path, root: &Path) -> Option<PathBuf> {
    let relative = parent.strip_prefix(root).ok()?;
    let mut path = root.to_path_buf();
    for component in relative.components() {
        match component {
            Component::Normal(name) => path.push(name),
            Component::CurDir => {}
            Component::ParentDir if path != root => {
                // A symlink before `..` would change which file the script names.
                InputDirectory::open(&path).ok()?;
                path.pop();
            }
            _ => return None,
        }
    }
    Some(path)
}

fn makefile_references(text: &str, matches_source: impl Fn(&str) -> bool) -> (bool, bool, bool) {
    let (mut includes, mut reads, mut recreates) = (false, false, false);
    for line in text.lines() {
        if let Some(recipe) = line.strip_prefix('\t') {
            let recipe = recipe.trim_start().trim_start_matches(['@', '-', '+']);
            shell_commands(recipe, None, None, |words| {
                reads |= command_references(words, &matches_source);
                recreates |= command_recreates(words, &matches_source);
                false
            });
        } else if let Some((directive, files)) = line.trim_start().split_once(char::is_whitespace)
            && matches!(directive, "include" | "-include" | "sinclude")
        {
            includes |= shell_commands(files, None, None, |words| {
                words.iter().flatten().any(|name| matches_source(name))
            });
        }
    }
    (includes, reads, recreates)
}

fn is_compose_file(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, extension)| {
        (stem.starts_with("compose")
            || stem.starts_with("docker-compose")
            || stem.ends_with(".compose"))
            && (extension.eq_ignore_ascii_case("yml") || extension.eq_ignore_ascii_case("yaml"))
    })
}

fn read_config(directory: &InputDirectory, name: &str, limit: u64) -> Option<String> {
    if !directory.is_regular(name) {
        return None;
    }
    let mut file = directory.open_file(name.as_ref()).ok()?;
    if file.metadata().ok()?.len() > limit {
        return None;
    }
    let mut text = String::new();
    (&mut file).take(limit + 1).read_to_string(&mut text).ok()?;
    (text.len() <= usize::try_from(limit).ok()?).then_some(text)
}

fn normalized_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(component),
        }
    }
    normalized
}

fn relative_display(root: &Path, path: &Path) -> String {
    for (levels, ancestor) in root.ancestors().enumerate() {
        if let Ok(relative) = path.strip_prefix(ancestor) {
            let display = std::iter::repeat_n("..", levels).collect::<PathBuf>().join(relative);
            return display
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/")
                .escape_debug()
                .to_string();
        }
    }
    // Windows paths on different volumes have no common ancestor.
    path.file_name().unwrap_or_default().to_string_lossy().escape_debug().to_string()
}

fn compose_references(text: &str, matches_source: impl Fn(&str) -> bool) -> bool {
    // Handle literal scalars and lists without expanding aliases or interpolation.
    let matches_scalar =
        |value| yaml_literal(value).is_some_and(|literal| matches_source(&literal));
    let mut env_indent = None;
    let mut item_indent = None;
    let mut block_indent = None;
    for line in text.lines() {
        let line = strip_yaml_comment(line);
        let content = line.trim_start_matches(' ');
        if content.is_empty() {
            continue;
        }
        let indent = line.len() - content.len();
        if block_indent.is_some_and(|block| indent > block) {
            continue;
        }
        block_indent = None;
        let item = content.strip_prefix("- ").map(str::trim_start);
        let block =
            content.rsplit_once(": ").map_or_else(|| item.unwrap_or(content), |(_, value)| value);
        if block.starts_with(['|', '>']) {
            block_indent = Some(indent);
        }
        if let Some(env) = env_indent {
            if indent >= env
                && let Some(item) = item
            {
                item_indent = Some(indent);
                if matches_scalar(yaml_field(item, "path").unwrap_or(item)) {
                    return true;
                }
                continue;
            }
            if let Some(item) = item_indent
                && indent > item
                && let Some(path) = yaml_field(content, "path")
                && matches_scalar(path)
            {
                return true;
            }
            if indent <= env {
                env_indent = None;
                item_indent = None;
            }
        }
        if let Some(value) = yaml_field(content, "env_file") {
            if value.is_empty() {
                env_indent = Some(indent);
                item_indent = None;
            } else if let Some(list) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if yaml_flow_entries(list).any(matches_scalar) {
                    return true;
                }
            } else if matches_scalar(value) {
                return true;
            }
        }
    }
    false
}

fn compose_interpolation_overlap(text: &str, env_names: &BTreeSet<String>) -> Option<String> {
    if env_names.is_empty() {
        return None;
    }
    let mut overlap = BTreeSet::new();
    for mut line in text.lines().map(strip_yaml_comment) {
        let trailing_bytes = line.rsplit_once('}').map_or(line.len(), |(_, after)| after.len());
        while let Some((_, after_dollar)) = line.split_once('$') {
            line = after_dollar;
            if let Some(after_escape) = line.strip_prefix('$') {
                line = after_escape;
                continue;
            }
            let expression = line.strip_prefix('{');
            let variable = expression.unwrap_or(line);
            let suffix =
                variable.trim_start_matches(|ch: char| ch.is_ascii_alphanumeric() || ch == '_');
            let name = &variable[..variable.len() - suffix.len()];
            if is_shell_variable_name(name)
                && (expression.is_none()
                    || suffix.starts_with('}')
                    || (suffix.len() > trailing_bytes
                        && suffix.strip_prefix(':').unwrap_or(suffix).starts_with(['-', '?', '+'])))
                && env_names.contains(name)
            {
                overlap.insert(name);
            }
            line = suffix;
        }
    }
    if overlap.is_empty() {
        return None;
    }
    let mut keys =
        overlap.iter().copied().take(MAX_INTERPOLATION_KEYS).collect::<Vec<_>>().join(", ");
    let extra = overlap.len().saturating_sub(MAX_INTERPOLATION_KEYS);
    if extra > 0 {
        use std::fmt::Write as _;
        let _ = write!(keys, " (+{extra} more)");
    }
    Some(keys)
}

fn yaml_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)
        .or_else(|| line.strip_prefix('\'')?.strip_prefix(key)?.strip_prefix('\''))
        .or_else(|| line.strip_prefix('"')?.strip_prefix(key)?.strip_prefix('"'))?
        .trim_start()
        .strip_prefix(':')
        .filter(|value| value.is_empty() || value.starts_with(char::is_whitespace))
        .map(str::trim)
}

fn yaml_literal(value: &str) -> Option<Cow<'_, str>> {
    let value = value.trim();
    let literal = if let Some(value) = value.strip_prefix('\'') {
        Cow::Owned(value.strip_suffix('\'')?.replace("''", "'"))
    } else if value.starts_with('"') {
        Cow::Owned(serde_json::from_str::<String>(value).ok()?)
    } else if value.starts_with(['[', '{', '&', '*', '!', '|', '>', '#', '%', '@', '\x60'])
        || value.contains(": ")
        || matches!(value, "" | "null" | "~")
    {
        return None;
    } else {
        Cow::Borrowed(value)
    };
    (!literal.is_empty() && !literal.contains(['$', '\0'])).then_some(literal)
}

fn strip_yaml_comment(line: &str) -> &str {
    for (index, ch) in unquoted_yaml_chars(line) {
        if ch == '#' && (index == 0 || line.as_bytes()[index - 1].is_ascii_whitespace()) {
            return line[..index].trim_end();
        }
    }
    line.trim_end()
}

fn yaml_flow_entries(mut list: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if list.is_empty() {
            return None;
        }
        let mut depth = 0_usize;
        let comma = unquoted_yaml_chars(list).find_map(|(index, ch)| {
            match ch {
                '[' | '{' => depth += 1,
                ']' | '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => return Some(index),
                _ => {}
            }
            None
        });
        let Some(comma) = comma else { return Some(std::mem::take(&mut list)) };
        let (entry, remainder) = list.split_at(comma);
        list = &remainder[1..];
        Some(entry)
    })
}

fn unquoted_yaml_chars(line: &str) -> impl Iterator<Item = (usize, char)> {
    let mut quote = None;
    let mut escaped = false;
    line.char_indices().filter(move |&(_, ch)| {
        if escaped {
            escaped = false;
        } else if quote == Some(ch) {
            quote = None;
        } else if quote == Some('"') && ch == '\\' {
            escaped = true;
        } else if quote.is_none() {
            if matches!(ch, '\'' | '"') {
                quote = Some(ch);
            } else {
                return true;
            }
        }
        false
    })
}

#[derive(Clone, Copy)]
struct StaticPathContext<'a> {
    cwd: &'a Path,
    script_dir: &'a Path,
}

fn shell_commands(
    script: &str,
    variables: Option<&BTreeMap<String, String>>,
    path_ctx: Option<StaticPathContext<'_>>,
    mut visit: impl FnMut(&[Option<String>]) -> bool,
) -> bool {
    let mut chars = script.chars().peekable();
    let mut words = Vec::new();
    while let Some(&ch) = chars.peek() {
        match ch {
            '\n' | ';' | '|' | '&' => {
                if visit(&words) {
                    return true;
                }
                words.clear();
                chars.next();
            }
            '#' => {
                while chars.peek().is_some_and(|ch| *ch != '\n') {
                    chars.next();
                }
            }
            ch if ch.is_ascii_whitespace() => {
                chars.next();
            }
            // A file argument before a redirection still belongs to this command.
            // Stop here so heredoc bodies and compound commands are never read as arguments.
            '<' | '>' => return visit(&words),
            '(' | ')' => return false,
            _ => {
                let Ok(word) = shell_word(&mut chars, variables, path_ctx, false, 0) else {
                    return false;
                };
                words.push(word);
            }
        }
    }
    visit(&words)
}

fn shell_word(
    chars: &mut Peekable<Chars<'_>>,
    variables: Option<&BTreeMap<String, String>>,
    path_ctx: Option<StaticPathContext<'_>>,
    allow_static_subst: bool,
    depth: usize,
) -> Result<Option<String>, ()> {
    if depth > MAX_SUBST_DEPTH {
        return Err(());
    }
    let mut word = String::new();
    let mut quote = None;
    let mut literal = true;
    while let Some(&ch) = chars.peek() {
        if quote.is_none()
            && (ch.is_ascii_whitespace() || matches!(ch, ';' | '|' | '&' | '<' | '>' | '(' | ')'))
        {
            break;
        }
        chars.next();
        match ch {
            ch if quote == Some(ch) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            '\\' if quote != Some('\'') => {
                let next = *chars.peek().ok_or(())?;
                if quote.is_none() || matches!(next, '"' | '\\' | '$' | '\x60' | '\n') {
                    chars.next();
                    if next != '\n' {
                        word.push(next);
                    }
                } else {
                    word.push(ch);
                }
            }
            '\x60' if quote != Some('\'') => return Err(()),
            '$' if quote != Some('\'') => {
                if chars.peek() == Some(&'(') {
                    if !allow_static_subst {
                        return Err(());
                    }
                    let Some(ctx) = path_ctx else { return Err(()) };
                    let inner = take_balanced_parens(chars)?;
                    let Some(resolved) =
                        eval_static_command_subst(&inner, variables, ctx, depth + 1)
                    else {
                        return Err(());
                    };
                    if word.len() + resolved.len() > MAX_STATIC_WORD_BYTES {
                        return Err(());
                    }
                    word.push_str(&resolved);
                } else if let Some(variables) = variables {
                    let expanded = expand_shell_variable(
                        chars,
                        variables,
                        path_ctx,
                        allow_static_subst,
                        depth,
                    )?;
                    if let Some(value) = expanded {
                        if word.len() + value.len() > MAX_STATIC_WORD_BYTES {
                            return Err(());
                        }
                        if quote.is_none() && value.contains(char::is_whitespace) {
                            literal = false;
                        }
                        word.push_str(&value);
                    } else {
                        literal = false;
                    }
                } else {
                    literal = false;
                    word.push(ch);
                }
            }
            '*' | '?' | '[' | '{' | '~' if quote.is_none() => {
                literal = false;
                word.push(ch);
            }
            _ => word.push(ch),
        }
    }
    if quote.is_some() { Err(()) } else { Ok(literal.then_some(word)) }
}

fn take_balanced_parens(chars: &mut Peekable<Chars<'_>>) -> Result<String, ()> {
    if chars.next() != Some('(') {
        return Err(());
    }
    let mut inner = String::new();
    let mut paren_depth = 1_usize;
    let mut quote = None;
    let mut escaped = false;
    for ch in chars.by_ref() {
        if escaped {
            escaped = false;
            inner.push(ch);
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            inner.push(ch);
            continue;
        }
        if quote == Some(ch) {
            quote = None;
            inner.push(ch);
            continue;
        }
        if quote.is_none() {
            match ch {
                '\'' | '"' => quote = Some(ch),
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        return Ok(inner);
                    }
                }
                _ => {}
            }
        }
        if inner.len() >= MAX_STATIC_WORD_BYTES {
            return Err(());
        }
        inner.push(ch);
    }
    Err(())
}

fn expand_shell_variable(
    chars: &mut Peekable<Chars<'_>>,
    variables: &BTreeMap<String, String>,
    path_ctx: Option<StaticPathContext<'_>>,
    allow_static_subst: bool,
    depth: usize,
) -> Result<Option<String>, ()> {
    if chars.peek() == Some(&'{') {
        chars.next();
        let mut expr = String::new();
        let mut brace_depth = 1_usize;
        for ch in chars.by_ref() {
            match ch {
                '{' => brace_depth += 1,
                '}' => {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            if expr.len() >= MAX_STATIC_WORD_BYTES {
                return Err(());
            }
            expr.push(ch);
        }
        if brace_depth != 0 {
            return Err(());
        }
        if matches!(expr.as_str(), "BASH_SOURCE" | "BASH_SOURCE[0]" | "0") {
            return Ok(
                path_ctx.map(|ctx| ctx.script_dir.join("_script").to_string_lossy().into_owned())
            );
        }
        if let Some((name, default)) = expr.split_once(":-") {
            if let Some(value) = variables.get(name).filter(|value| !value.is_empty()) {
                return Ok(Some(value.clone()));
            }
            let mut default_chars = default.chars().peekable();
            let resolved = shell_word(
                &mut default_chars,
                Some(variables),
                path_ctx,
                allow_static_subst,
                depth + 1,
            )?;
            return Ok(default_chars.peek().is_none().then_some(resolved).flatten());
        }
        return Ok(variables.get(&expr).cloned());
    }
    if chars.peek() == Some(&'0') {
        chars.next();
        return Ok(
            path_ctx.map(|ctx| ctx.script_dir.join("_script").to_string_lossy().into_owned())
        );
    }
    let mut name = String::new();
    while let Some(ch) = chars.next_if(|ch| ch.is_ascii_alphanumeric() || *ch == '_') {
        name.push(ch);
    }
    if name == "BASH_SOURCE" {
        return Ok(
            path_ctx.map(|ctx| ctx.script_dir.join("_script").to_string_lossy().into_owned())
        );
    }
    Ok(variables.get(&name).cloned())
}

fn eval_static_command_subst(
    inner: &str,
    variables: Option<&BTreeMap<String, String>>,
    ctx: StaticPathContext<'_>,
    depth: usize,
) -> Option<String> {
    let trimmed = inner.trim();
    if trimmed == "pwd" {
        return Some(if ctx.cwd.as_os_str().is_empty() {
            ".".to_owned()
        } else {
            ctx.cwd.to_string_lossy().into_owned()
        });
    }
    if let Some(rest) =
        trimmed.strip_prefix("dirname").filter(|rest| rest.starts_with(char::is_whitespace))
    {
        let arg = eval_single_static_arg(rest.trim(), variables, ctx, depth)?;
        let path = normalized_path(Path::new(&arg));
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        return Some(parent.to_string_lossy().into_owned());
    }
    if let Some((before_and, after_and)) = trimmed.split_once("&&")
        && after_and.trim() == "pwd"
        && let Some(cd_rest) = before_and
            .trim()
            .strip_prefix("cd")
            .filter(|rest| rest.starts_with(char::is_whitespace))
    {
        let target_expr = strip_trailing_redirections(cd_rest.trim());
        let arg = eval_single_static_arg(target_expr, variables, ctx, depth)?;
        let resolved = if Path::new(&arg).is_absolute() || ctx.cwd.as_os_str().is_empty() {
            normalized_path(Path::new(&arg))
        } else {
            normalized_path(&ctx.cwd.join(&arg))
        };
        return Some(resolved.to_string_lossy().into_owned());
    }
    None
}

fn eval_single_static_arg(
    expr: &str,
    variables: Option<&BTreeMap<String, String>>,
    ctx: StaticPathContext<'_>,
    depth: usize,
) -> Option<String> {
    let expr = expr.strip_prefix("--").map_or(expr, str::trim_start);
    let mut chars = expr.chars().peekable();
    let value = shell_word(&mut chars, variables, Some(ctx), true, depth).ok().flatten()?;
    (chars.collect::<String>().trim().is_empty() && !value.is_empty()).then_some(value)
}

fn strip_trailing_redirections(expr: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (index, ch) in expr.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if quote == Some('"') && ch == '\\' {
            escaped = true;
            continue;
        }
        if quote == Some(ch) {
            quote = None;
            continue;
        }
        if quote.is_none() {
            if matches!(ch, '\'' | '"') {
                quote = Some(ch);
            } else if matches!(ch, '>' | '<') {
                let prefix = expr[..index].trim_end();
                return prefix
                    .strip_suffix('&')
                    .or_else(|| prefix.strip_suffix('2'))
                    .or_else(|| prefix.strip_suffix('1'))
                    .filter(|trimmed| {
                        trimmed.is_empty()
                            || trimmed.chars().last().is_some_and(char::is_whitespace)
                    })
                    .map_or(prefix, str::trim_end);
            }
        }
    }
    expr
}

fn local_script_argument(words: &[Option<String>]) -> Option<&str> {
    let (program, args) = words.split_first()?;
    let program = program.as_deref()?;
    if matches!(Path::new(program).file_name()?.to_str()?, "sh" | "bash") {
        let (first, rest) = args.split_first()?;
        let argument = first.as_deref()?;
        return match argument {
            "--" => rest.first()?.as_deref(),
            option if option.starts_with('-') => None,
            path => Some(path),
        };
    }
    (program.starts_with("./") || program.starts_with("../") || Path::new(program).is_absolute())
        .then_some(program)
}

fn local_script_recreates(
    script: &str,
    path_ctx: StaticPathContext<'_>,
    matches_source: impl Fn(&str) -> bool,
) -> bool {
    let mut variables = BTreeMap::new();
    for line in script.lines() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains("<<") {
            break;
        }
        let assignment = line.strip_prefix("export ").unwrap_or(line);
        if let Some((name, value)) = assignment.split_once('=')
            && is_shell_variable_name(name)
        {
            let mut chars = value.chars().peekable();
            let value =
                shell_word(&mut chars, Some(&variables), Some(path_ctx), true, 0).ok().flatten();
            let trailing = chars.collect::<String>();
            if let Some(value) =
                value.filter(|value| !value.is_empty() && value.len() <= MAX_STATIC_WORD_BYTES)
                && (trailing.trim().is_empty() || trailing.trim_start().starts_with('#'))
            {
                variables.insert(name.to_owned(), value);
            } else {
                variables.remove(name);
            }
            continue;
        }
        let mut changes_context = false;
        if shell_commands(line, Some(&variables), Some(path_ctx), |words| {
            // The initial working directory is the package directory. Stop at commands
            // that could change it or invalidate the static assignment state.
            let program = words.first().and_then(Option::as_deref);
            changes_context |=
                matches!(program, Some("cd" | "pushd" | "popd" | "." | "source" | "eval"));
            !changes_context && command_recreates(words, &matches_source)
        }) {
            return true;
        }
        if changes_context {
            break;
        }
        if line.starts_with("unset ") {
            variables.clear();
        }
    }
    false
}

fn is_shell_variable_name(name: &str) -> bool {
    let mut chars = name.bytes();
    chars.next().is_some_and(|ch| ch.is_ascii_alphabetic() || ch == b'_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
}

fn command_recreates(words: &[Option<String>], matches_source: impl Fn(&str) -> bool) -> bool {
    let Some((Some(program), args)) = words.split_first() else { return false };
    let program = Path::new(program).file_name().and_then(OsStr::to_str);
    if !matches!(program, Some("cp" | "mv" | "install")) {
        return false;
    }
    let Some((Some(destination), inputs)) = args.split_last() else { return false };
    let mut operands = false;
    let mut options = true;
    for input in inputs {
        match input.as_deref() {
            Some("--") if options => options = false,
            Some(flag) if options && flag.starts_with("--") => {
                if flag == "--directory"
                    || flag == "--target-directory"
                    || flag.starts_with("--target-directory=")
                {
                    return false;
                }
            }
            Some(flag) if options && flag.starts_with('-') && flag != "-" => {
                if flag.contains('t') || (program == Some("install") && flag.contains('d')) {
                    return false;
                }
            }
            _ => operands = true,
        }
    }
    operands && (!options || !destination.starts_with('-')) && matches_source(destination)
}

fn command_references(words: &[Option<String>], matches_source: impl Fn(&str) -> bool) -> bool {
    let Some((program, args)) = words.split_first() else { return false };
    if matches!(program.as_deref(), Some("." | "source"))
        && args.first().and_then(Option::as_deref).is_some_and(&matches_source)
    {
        return true;
    }
    let Some(program) = program.as_deref().and_then(|name| Path::new(name).file_name()) else {
        return false;
    };
    let short_option = match program.to_str() {
        Some("echo" | "printf") => return false,
        Some("env-cmd") => Some("-f"),
        Some("dotenv") => Some("-e"),
        _ => None,
    };
    for (index, arg) in args.iter().enumerate() {
        let Some(arg) = arg.as_deref() else { continue };
        if arg == "--" {
            break;
        }
        if arg.strip_prefix("--env-file=").is_some_and(&matches_source)
            || (arg == "--env-file" || Some(arg) == short_option)
                && args.get(index + 1).and_then(Option::as_deref).is_some_and(&matches_source)
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod monorepo_consumer_tests {
    use super::*;
    use std::fs;

    /// Messages only; kind tests call `super::detect_archive_consumers`.
    fn detect_archive_consumers(
        source: &Path,
        root: Option<&Path>,
        env_names: &BTreeSet<String>,
    ) -> Vec<String> {
        super::detect_archive_consumers(source, root, env_names)
            .into_iter()
            .map(|warning| warning.message)
            .collect()
    }

    #[test]
    fn root_env_archive_warns_for_workspace_subdirectory_dotenv_and_scripts()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().canonicalize()?;
        fs::create_dir_all(root.join("apps/bot"))?;
        fs::create_dir_all(root.join("apps/worker"))?;
        fs::create_dir_all(root.join("apps/web"))?;
        fs::write(root.join(".env"), "BOT_TOKEN=fixture\n")?;
        fs::write(
            root.join("apps/bot/package.json"),
            r#"{"dependencies":{"dotenv":"^16.0.0"},"scripts":{"start":"node --env-file=../../.env dist/index.js"}}"#,
        )?;
        fs::write(
            root.join("apps/bot/prisma.config.ts"),
            r#"import { config as loadDotenv } from "dotenv"; loadDotenv({ path: path.resolve(__dirname, "../../.env") });"#,
        )?;
        fs::write(
            root.join("apps/worker/package.json"),
            r#"{"dependencies":{"dotenv":"^16.0.0"}}"#,
        )?;
        // Subdirectory with its own .env should not trigger the root soft-loader advisory.
        fs::write(root.join("apps/web/.env"), "WEB_KEY=fixture\n")?;
        fs::write(root.join("apps/web/package.json"), r#"{"dependencies":{"dotenv":"^16.0.0"}}"#)?;

        let names = BTreeSet::from(["BOT_TOKEN".to_owned()]);
        let warnings = detect_archive_consumers(&root.join(".env"), Some(&root), &names);
        assert!(
            warnings.iter().any(|w| w.contains("apps/worker/package.json") && w.contains("dotenv")),
            "expected apps/worker dotenv fallback warning, got: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("apps/bot/package.json") && w.contains("start")),
            "expected apps/bot script warning, got: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("apps/bot/prisma.config.ts") && w.contains("loads .env")),
            "expected apps/bot prisma.config.ts warning, got: {warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("apps/web/package.json")),
            "unexpected apps/web warning when it has its own .env: {warnings:?}"
        );
        Ok(())
    }

    #[test]
    fn consumer_scan_groups_multiple_package_scripts_calling_same_recreating_script()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path().canonicalize()?;
        fs::create_dir_all(root.join(".git"))?;
        fs::create_dir_all(root.join("scripts"))?;
        fs::write(root.join(".env"), "KEY=fixture\n")?;
        fs::write(root.join("scripts/dev.sh"), "#!/usr/bin/env bash\ncp .env.example .env\n")?;
        fs::write(
            root.join("package.json"),
            serde_json::json!({
                "scripts": {
                    "dev:a": "./scripts/dev.sh a",
                    "dev:b": "./scripts/dev.sh b",
                    "dev:c": "./scripts/dev.sh c",
                    "dev:d": "./scripts/dev.sh d",
                    "dev:e": "./scripts/dev.sh e"
                }
            })
            .to_string(),
        )?;
        let warnings = detect_archive_consumers(&root.join(".env"), Some(&root), &BTreeSet::new());
        let dev_warnings: Vec<_> =
            warnings.iter().filter(|w| w.contains("scripts/dev.sh")).collect();
        assert_eq!(dev_warnings.len(), 1, "expected 1 grouped warning, got: {dev_warnings:?}");
        assert!(
            dev_warnings[0].contains("invoked by 5 package.json scripts:")
                && dev_warnings[0].contains("+2 more"),
            "{:?}",
            dev_warnings[0]
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;

    /// Messages only; kind tests call `super::detect_archive_consumers`.
    fn detect_archive_consumers(
        source: &Path,
        root: Option<&Path>,
        env_names: &BTreeSet<String>,
    ) -> Vec<String> {
        super::detect_archive_consumers(source, root, env_names)
            .into_iter()
            .map(|warning| warning.message)
            .collect()
    }

    use super::*;

    #[test]
    fn consumer_warnings_block_only_when_the_file_is_needed() -> io::Result<()> {
        use ConsumerWarningKind::{Advisory, Blocking};

        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "TOKEN=fixture\n")?;
        fs::write(root.join("Makefile"), "include .env\n")?;
        fs::write(root.join("compose.yaml"), "services:\n  app:\n    env_file: .env\n")?;
        fs::write(root.join("package.json"), r#"{"dependencies":{"dotenv":"^16.4.0"}}"#)?;
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"app\"\n[dependencies]\ndotenvy = \"0.15\"\n",
        )?;
        let scripts = root.join("scripts");
        fs::create_dir(&scripts)?;
        fs::write(scripts.join("seed.mjs"), "import 'dotenv/config';\n")?;
        fs::write(scripts.join("load.py"), "from dotenv import load_dotenv\nload_dotenv()\n")?;
        fs::write(
            scripts.join("values.py"),
            "from dotenv import dotenv_values\nconfig = dotenv_values()\n",
        )?;
        fs::write(
            scripts.join("both.py"),
            "from dotenv import load_dotenv, dotenv_values\nload_dotenv()\nconfig = dotenv_values('../.env')\n",
        )?;
        fs::write(scripts.join("strict.mjs"), "process.loadEnvFile('.env');\n")?;
        fs::write(scripts.join("source.sh"), "#!/usr/bin/env bash\nsource ../.env\n")?;

        let warnings =
            super::detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        let kind_of = |prefix: &str| {
            let matching = warnings
                .iter()
                .filter(|warning| warning.message.starts_with(prefix))
                .map(|warning| warning.kind)
                .collect::<Vec<_>>();
            assert_eq!(matching.len(), 1, "{prefix}: {warnings:?}");
            matching[0]
        };
        assert_eq!(kind_of("Makefile includes .env"), Blocking);
        assert_eq!(kind_of("compose.yaml references .env in Docker Compose env_file"), Blocking);
        assert_eq!(kind_of("scripts/strict.mjs loads .env"), Blocking);
        assert_eq!(kind_of("scripts/source.sh may still read .env"), Blocking);
        assert_eq!(kind_of("package.json depends on dotenv"), Advisory);
        assert_eq!(kind_of("Cargo.toml depends on dotenvy"), Advisory);
        assert_eq!(kind_of("scripts/seed.mjs loads .env"), Advisory);
        assert_eq!(kind_of("scripts/load.py loads .env"), Advisory);
        // `dotenv_values()` returns only the file's mapping, so it blocks, even
        // beside `load_dotenv()` in the same file.
        assert_eq!(kind_of("scripts/values.py reads .env with dotenv_values()"), Blocking);
        assert_eq!(kind_of("scripts/both.py reads .env with dotenv_values()"), Blocking);
        Ok(())
    }

    #[test]
    fn a_policy_file_source_naming_the_archive_source_blocks() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::create_dir(root.join("api"))?;
        fs::write(root.join(".env"), "TOKEN=fixture\n")?;
        fs::write(root.join("api/.env"), "TOKEN=fixture\n")?;
        fs::write(root.join(".env.other"), "TOKEN=fixture\n")?;
        fs::write(
            root.join("locket.toml"),
            "schema_version = 1\n\n[commands.dev]\nargv = [\"make\", \"dev\"]\nexternal_env_sources = [\"parent\", { file = \".env\" }]\n\n[commands.api]\nargv = [\"make\", \"api\"]\nexternal_env_sources = [{ file = \"./api/../api/.env\" }]\n",
        )?;
        let blocking = |source: &str| {
            super::detect_archive_consumers(&root.join(source), Some(root), &BTreeSet::new())
                .into_iter()
                .filter(|warning| warning.message.starts_with("locket.toml policy "))
                .map(|warning| (warning.kind, warning.message))
                .collect::<Vec<_>>()
        };
        let root_env = blocking(".env");
        assert_eq!(root_env.len(), 1, "{root_env:?}");
        assert_eq!(root_env[0].0, ConsumerWarningKind::Blocking);
        assert!(
            root_env[0].1.starts_with(
                "locket.toml policy dev reads .env through external_env_sources at run time;"
            ),
            "{root_env:?}"
        );
        let api_env = blocking("api/.env");
        assert_eq!(api_env.len(), 1, "{api_env:?}");
        assert!(api_env[0].1.starts_with("locket.toml policy api reads .env"), "{api_env:?}");
        assert_eq!(blocking(".env.other"), Vec::new());
        Ok(())
    }

    #[test]
    fn consumer_scan_ignores_compose_without_key_overlap() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::write(root.join("docker-compose.dev.yml"), "services: {app: {image: '${IMAGE}'}}\n")?;
        let names = BTreeSet::from(["TOKEN".to_owned()]);
        let warnings = detect_archive_consumers(&root.join(".env"), Some(root), &names);
        assert!(warnings.is_empty(), "{warnings:?}");
        Ok(())
    }

    #[test]
    fn consumer_scan_ignores_optional_node_env_file() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let manifest = root.join("package.json");
        let source = root.join(".env");
        fs::write(
            &manifest,
            r#"{"scripts":{"start":"node --env-file-if-exists=.env server.js"}}"#,
        )?;
        assert_eq!(
            detect_archive_consumers(&source, Some(root), &BTreeSet::new()),
            Vec::<String>::new()
        );
        fs::write(&manifest, r#"{"scripts":{"start":"node --env-file=.env server.js"}}"#)?;
        assert_eq!(
            detect_archive_consumers(&source, Some(root), &BTreeSet::new()),
            ["package.json script \"start\" may still read .env"],
        );
        Ok(())
    }

    #[test]
    fn consumer_scan_reports_only_sorted_compose_key_overlap() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let source = root.join(".env");
        fs::write(
            root.join("compose.production.yaml"),
            concat!(
                "services:\n  app:\n    environment:\n",
                "      REDIS: $REDIS_URL # ${COMMENTED}\n",
                "      POSTGRES: \"prefix # ${POSTGRES_PASSWORD:-dev}\"\n",
                "      ESCAPED: $$ESCAPED_VAR $${ESCAPED_VAR}\n",
                "      IMAGE: ${IMAGE}\n",
            ),
        )?;
        let names = ["REDIS_URL", "POSTGRES_PASSWORD", "ESCAPED_VAR", "COMMENTED"]
            .map(str::to_owned)
            .into_iter()
            .collect();
        assert_eq!(
            detect_archive_consumers(&source, Some(root), &names),
            [
                "compose.production.yaml interpolates POSTGRES_PASSWORD, REDIS_URL from .env through Docker Compose; run via `locket compose run --policy <name> -- ...`"
            ],
        );
        assert_eq!(
            detect_archive_consumers(&source, Some(root), &BTreeSet::new()),
            Vec::<String>::new()
        );
        Ok(())
    }

    #[test]
    fn compose_interpolation_overlap_supports_operators_and_limits_display() {
        let names = (0..14).map(|i| format!("KEY_{i:02}")).collect();
        let text = concat!(
            "${KEY_00} ${KEY_01:-dev} ${KEY_02-dev} ${KEY_03:?error} ${KEY_04?error}\n",
            "${KEY_05:+alt} ${KEY_06+alt} ${KEY_07:-${KEY_08}} $KEY_09 $KEY_10 $KEY_11 $KEY_12 $KEY_13\n",
        );
        assert_eq!(
            compose_interpolation_overlap(text, &names).as_deref(),
            Some(
                "KEY_00, KEY_01, KEY_02, KEY_03, KEY_04, KEY_05, KEY_06, KEY_07, KEY_08, KEY_09, KEY_10, KEY_11 (+2 more)"
            ),
        );
        assert!(
            compose_interpolation_overlap("${KEY_00/invalid} ${KEY_01:-unclosed", &names).is_none()
        );
    }

    #[test]
    fn templates_resolve_only_literal_or_statically_assigned_destinations() {
        let cwd = Path::new("/repo");
        let script_dir = Path::new("/repo/scripts");
        let ctx = StaticPathContext { cwd, script_dir };
        let matches = |path: &str| normalized_path(&cwd.join(path)) == Path::new("/repo/.env");
        for script in [
            r#"cp -n ".env.example" "./.env""#,
            "mv -- .env.example .env",
            "ENV_FILE=.env\ncp .env.example \"$ENV_FILE\"",
            "REPO_ROOT=\"$(pwd)\"\nENV_FILE=\"${REPO_ROOT}/.env\"\ninstall .env.example \"$ENV_FILE\"",
            concat!(
                "SCRIPT_DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n",
                "PROJECT_ROOT=\"$(dirname \"$SCRIPT_DIR\")\"\n",
                "ENV_FILE=\"${ENV_FILE:-$PROJECT_ROOT/.env}\"\n",
                "ensure_env() {\n",
                "  cp \"$PROJECT_ROOT/.env.example\" \"$ENV_FILE\"\n",
                "}\n",
            ),
            concat!(
                "ROOT=\"$(cd \"$(dirname \"$0\")/..\" >/dev/null 2>&1 && pwd)\"\n",
                "cp \"$ROOT/.env.example\" \"$ROOT/.env\"\n",
            ),
        ] {
            assert!(local_script_recreates(script, ctx, matches), "{script}");
        }
        for script in [
            "cp .env .env.example",
            "cp -t .env .env.example",
            "install -d .env",
            "echo 'cp .env.example .env'",
            "cp .env.example \"$ENV_FILE\"",
            "ENV_FILE=.env\ncp .env.example '$ENV_FILE'",
            "ENV_FILE=.env\nENV_FILE=\"$(custom)\"\ncp .env.example \"$ENV_FILE\"",
            "ENV_FILE=\"$ROOT_DIR/.env\"\ncp .env.example \"$ENV_FILE\"",
            "cat <<'EOF'\ncp .env.example .env\nEOF",
        ] {
            assert!(!local_script_recreates(script, ctx, matches), "{script}");
        }
    }

    #[test]
    fn consumer_scan_detects_subfolder_compose_manifest_loaders_and_script_dir_idiom()
    -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::create_dir(root.join("deploy"))?;
        fs::create_dir(root.join("scripts"))?;
        fs::create_dir(root.join("node_modules"))?;
        fs::write(root.join("deploy/compose.yaml"), "services:\n  app:\n    env_file: ../.env\n")?;
        fs::write(
            root.join("deploy/server.compose.yaml"),
            "services:\n  app:\n    env_file: ../.env\n",
        )?;
        // Skipped directory must never be scanned.
        fs::write(
            root.join("node_modules/compose.yaml"),
            "services:\n  app:\n    env_file: ../.env\n",
        )?;
        fs::write(
            root.join("scripts/dev.sh"),
            concat!(
                "#!/usr/bin/env bash\n",
                "SCRIPT_DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n",
                "PROJECT_ROOT=\"$(dirname \"$SCRIPT_DIR\")\"\n",
                "ENV_FILE=\"$PROJECT_ROOT/.env\"\n",
                "ensure_env() {\n",
                "  cp \"$PROJECT_ROOT/.env.example\" \"$ENV_FILE\"\n",
                "}\n",
            ),
        )?;
        fs::write(
            root.join("package.json"),
            serde_json::json!({
                "scripts": { "dev:docker": "./scripts/dev.sh start" },
                "dependencies": { "dotenv": "^17.4.2" }
            })
            .to_string(),
        )?;
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\n[dependencies]\ndotenvy = \"0.15\"\n",
        )?;

        let warnings = detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        assert!(
            warnings.iter().any(|w| w.starts_with("deploy/compose.yaml references .env")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.starts_with("deploy/server.compose.yaml references .env")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains(
                "scripts/dev.sh (invoked by package.json script \"dev:docker\") may recreate .env"
            )),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.starts_with("package.json depends on dotenv;")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.starts_with("Cargo.toml depends on dotenvy;")),
            "{warnings:?}"
        );
        assert!(!warnings.iter().any(|w| w.contains("node_modules")), "{warnings:?}");
        Ok(())
    }

    #[test]
    fn make_checks_literal_directives_and_recipe_commands() {
        let matches = |path: &str| normalized_path(Path::new(path)) == Path::new(".env");
        for directive in ["include", "-include", "sinclude"] {
            let makefile = format!("{directive} ./unrelated ./.env # comment");
            assert_eq!(makefile_references(&makefile, matches), (true, false, false));
        }
        assert_eq!(
            makefile_references(
                "start:\n\t@env-cmd -f .env node app.js\n\t+cp -n .env.example .env",
                matches
            ),
            (false, true, true)
        );
        assert_eq!(
            makefile_references(
                "# include .env\ninclude $(ENV_FILE)\nstart:\n\t@echo cp .env.example .env",
                matches
            ),
            (false, false, false)
        );
    }

    #[test]
    fn consumer_scan_stops_after_eight_ancestors() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        let deepest = "one/two/three/four/five/six/seven/eight/nine";
        fs::create_dir_all(root.join(deepest))?;
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join("compose.yml"), format!("env_file: {deepest}/.env\n"))?;
        fs::write(
            root.join("one/compose.yml"),
            format!("env_file: {}/.env\n", deepest.trim_start_matches("one/")),
        )?;
        let source = root.join(deepest).join(".env");
        let warnings = detect_archive_consumers(&source, Some(root), &BTreeSet::new());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].starts_with("one/compose.yml"));
        Ok(())
    }

    #[test]
    fn consumer_scan_checks_at_most_sixteen_local_scripts() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        let mut scripts = BTreeMap::new();
        for index in 0..=MAX_SCRIPTS {
            let name = format!("dev-{index:02}");
            fs::write(root.join(&name), "cp .env.example .env")?;
            scripts.insert(name.clone(), format!("sh ./{name}"));
        }
        fs::write(root.join("package.json"), serde_json::json!({"scripts": scripts}).to_string())?;
        let warnings = detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        assert_eq!(warnings.len(), MAX_SCRIPTS);
        assert!(warnings[0].starts_with("dev-00"));
        assert!(warnings[MAX_SCRIPTS - 1].starts_with("dev-15"));
        Ok(())
    }

    #[test]
    fn consumer_scan_finds_deep_loaders_and_scripts_and_reports_truncation() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "DATABASE_URL=postgres://localhost/app\n")?;

        // 5 folders down: now within MAX_SUBDIR_DEPTH (6).
        let deep = root.join("a/b/c/d/e");
        fs::create_dir_all(&deep)?;
        fs::write(
            deep.join("prisma.config.ts"),
            "import dotenv from 'dotenv'; dotenv.config({ path: '../../../../../.env' });\n",
        )?;

        // Non-config script under apps/bot/scripts loading ../../.env (package-relative).
        let scripts = root.join("apps/bot/scripts");
        fs::create_dir_all(&scripts)?;
        fs::write(
            scripts.join("seed.ts"),
            "import path from 'node:path'; dotenv.config({ path: path.resolve(__dirname, '../../.env') });\n",
        )?;

        // Beyond depth 8 -> must report truncation instead of missing silently.
        fs::create_dir_all(root.join("l1/l2/l3/l4/l5/l6/l7/l8/l9"))?;

        let warnings = detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        assert!(
            warnings.iter().any(|w| w.starts_with("a/b/c/d/e/prisma.config.ts loads .env;")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.starts_with("apps/bot/scripts/seed.ts loads .env;")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains("consumer scan reached its depth limit")),
            "{warnings:?}"
        );
        Ok(())
    }

    #[test]
    fn consumer_scan_detects_mjs_rewrites_load_env_file_unreferenced_sh_and_prod_env()
    -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "DATABASE_URL=postgres://localhost/app\n")?;
        fs::write(root.join(".env.production"), "DATABASE_URL=postgres://prod/app\n")?;
        fs::write(
            root.join("package.json"),
            r#"{"dependencies":{"next":"^15.0.0","dotenv":"^16.0.0"}}"#,
        )?;
        let scripts = root.join("scripts");
        fs::create_dir_all(&scripts)?;
        fs::write(
            scripts.join("prepare.mjs"),
            "import fs from 'node:fs'; fs.writeFileSync('.env', 'FOO=1');\n",
        )?;
        fs::write(scripts.join("build-cms.mjs"), "process.loadEnvFile();\n")?;
        fs::write(root.join("dev.sh"), "#!/bin/sh\ncp .env.example .env\n")?;

        let warnings = detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        assert!(
            warnings.iter().any(|w| w.starts_with("scripts/prepare.mjs may rewrite .env")),
            "{warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.starts_with("scripts/build-cms.mjs loads .env;")),
            "{warnings:?}"
        );
        assert!(warnings.iter().any(|w| w.starts_with("dev.sh may recreate .env")), "{warnings:?}");

        let prod_warnings =
            detect_archive_consumers(&root.join(".env.production"), Some(root), &BTreeSet::new());
        assert!(
            prod_warnings
                .iter()
                .any(|w| w.contains("package.json uses next, which auto-loads .env.production")),
            "{prod_warnings:?}"
        );
        assert!(
            prod_warnings.iter().any(|w| w.contains("package.json depends on dotenv;")),
            "{prod_warnings:?}"
        );
        Ok(())
    }

    #[test]
    fn consumer_scan_is_value_independent_and_covers_tools_python_shell_reads_and_templates()
    -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "SECRET_KEY=original-secret-123\n")?;
        fs::write(root.join(".env.staging"), "SECRET_KEY=staging-secret-456\n")?;
        fs::write(root.join(".env.example"), "SECRET_KEY=\n")?;
        fs::write(
            root.join("package.json"),
            r#"{"dependencies":{"vite":"^6.0.0","dotenv":"^16.0.0"}}"#,
        )?;
        let scripts = root.join("scripts");
        let tools = root.join("tools");
        fs::create_dir_all(&scripts)?;
        fs::create_dir_all(&tools)?;
        fs::write(scripts.join("setup.sh"), "#!/bin/sh\nsource .env\n")?;
        fs::write(scripts.join("load.py"), "from dotenv import load_dotenv\nload_dotenv()\n")?;
        fs::write(
            tools.join("sync.mjs"),
            "import fs from 'node:fs'; fs.copyFileSync('.env.staging.example', '.env.staging');\n",
        )?;

        let names = BTreeSet::from(["SECRET_KEY".to_owned()]);
        let before = detect_archive_consumers(&root.join(".env"), Some(root), &names);
        assert!(
            before.iter().any(|w| w.starts_with("scripts/setup.sh may still read .env")),
            "{before:?}"
        );
        assert!(before.iter().any(|w| w.starts_with("scripts/load.py loads .env;")), "{before:?}");

        // Replace secret value completely: consumer warnings must be byte-identical (non-interference).
        fs::write(root.join(".env"), "SECRET_KEY=completely-different-value-999\n")?;
        let after = detect_archive_consumers(&root.join(".env"), Some(root), &names);
        assert_eq!(before, after);

        // Staging file catches tools/sync.mjs rewrite AND Vite auto-load, NOT bare python load_dotenv().
        let staging = detect_archive_consumers(&root.join(".env.staging"), Some(root), &names);
        assert!(
            staging.iter().any(|w| w.starts_with("tools/sync.mjs may rewrite .env.staging")),
            "{staging:?}"
        );
        // Vite reads `.env.staging` only under `--mode staging`, and no script passes it.
        assert!(!staging.iter().any(|w| w.contains("vite")), "{staging:?}");
        assert!(!staging.iter().any(|w| w.contains("scripts/load.py")), "{staging:?}");

        // Template files (.env.example) must not trigger live framework auto-load warnings.
        let template = detect_archive_consumers(&root.join(".env.example"), Some(root), &names);
        assert!(!template.iter().any(|w| w.contains("auto-loads")), "{template:?}");
        assert!(!template.iter().any(|w| w.contains("depends on dotenv")), "{template:?}");
        Ok(())
    }

    #[test]
    fn consumer_scan_reaches_zero_warnings_for_guarded_loaders_tests_and_ui_dirs() -> io::Result<()>
    {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "DATABASE_URL=postgres://localhost/app\n")?;
        fs::write(root.join("package.json"), r#"{"scripts":{"build":"node scripts/build.mjs"}}"#)?;

        // Guarded JS loaders (both existsSync and try/catch around loadEnvFile) -> 0 warnings.
        let scripts = root.join("scripts");
        fs::create_dir_all(&scripts)?;
        fs::write(
            scripts.join("build.mjs"),
            "import fs from 'node:fs'; if (fs.existsSync('.env')) { process.loadEnvFile('.env'); }\n",
        )?;
        fs::write(
            scripts.join("optional-load.mjs"),
            "try { process.loadEnvFile('.env'); } catch {}\n",
        )?;
        // Guarded shell script -> 0 warnings.
        fs::write(scripts.join("dev.sh"), "#!/bin/sh\nif [ -f .env ]; then\n  source .env\nfi\n")?;
        // Test files loading .env -> skipped -> 0 warnings.
        fs::write(scripts.join("env.test.ts"), "import 'dotenv/config';\n")?;
        fs::create_dir_all(root.join("tests"))?;
        fs::write(root.join("tests/setup.mjs"), "process.loadEnvFile('.env');\n")?;
        // Deep UI component tree (> depth 6) inside skipped `components/` -> 0 depth warnings.
        let deep_ui = root.join("src/components/a/b/c/d/e/f/g");
        fs::create_dir_all(&deep_ui)?;
        fs::write(deep_ui.join("Button.tsx"), "export const Button = () => null;\n")?;

        let warnings = detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        assert!(warnings.is_empty(), "expected zero warnings, got: {warnings:?}");
        Ok(())
    }

    #[test]
    fn consumer_scan_avoids_rewrite_false_positives_groups_folders_and_honors_ignore_warnings()
    -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "DATABASE_URL=postgres://localhost/app\n")?;
        fs::write(
            root.join("compose.yaml"),
            "services:\n  app:\n    environment:\n      DATABASE_URL: ${DATABASE_URL}\n",
        )?;
        fs::write(
            root.join("locket.toml"),
            "schema_version = 1\nproject_id = \"lk_proj_test\"\nname = \"demo\"\ndefault_profile = \"dev\"\n\n[import]\nignore_warnings = [\"compose.yaml\"]\n",
        )?;

        let scripts = root.join("scripts");
        fs::create_dir_all(&scripts)?;
        // Guarded via fs.access -> won't recreate missing .env -> 0 warnings.
        fs::write(
            scripts.join("prepare.mjs"),
            "import fs from 'node:fs/promises';\nconst envPath = path.resolve('.env');\nconst hasEnvFile = await fs.access(envPath).then(() => true, () => false);\nif (hasEnvFile) { await fs.writeFile(envPath, 'X=1'); }\n",
        )?;
        // Unrelated writeFile + .env in copy filter -> 0 warnings.
        fs::write(
            scripts.join("prepare-site-runtime.mjs"),
            "import fs from 'node:fs/promises';\nawait fs.writeFile('.sha', 'abc');\nconst keep = (part) => !part.startsWith('.env');\n",
        )?;
        // Unrelated writeFileSync + .env path listed -> 0 warnings.
        fs::write(
            scripts.join("local-ci.mjs"),
            "import { writeFileSync } from 'node:fs';\nconst ignored = ['.env', '.env.local'];\nwriteFileSync('cache.json', '{}');\n",
        )?;

        // 4 Python scripts in one folder loading .env -> grouped into 1 line!
        let py_dir = root.join("backend/scripts");
        fs::create_dir_all(&py_dir)?;
        for name in ["a.py", "b.py", "c.py", "d.py"] {
            fs::write(py_dir.join(name), "from dotenv import load_dotenv\nload_dotenv()\n")?;
        }

        let names = BTreeSet::from(["DATABASE_URL".to_owned()]);
        let raw = detect_archive_consumers(&root.join(".env"), Some(root), &names);
        assert!(!raw.iter().any(|w| w.contains("prepare.mjs")), "{raw:?}");
        assert!(!raw.iter().any(|w| w.contains("prepare-site-runtime.mjs")), "{raw:?}");
        assert!(!raw.iter().any(|w| w.contains("local-ci.mjs")), "{raw:?}");
        let grouped_py: Vec<_> = raw.iter().filter(|w| w.starts_with("backend/scripts/")).collect();
        assert_eq!(grouped_py.len(), 1, "expected 1 grouped line, got: {grouped_py:?}");
        assert!(grouped_py[0].contains("4 scripts: a.py, b.py, c.py, +1 more"), "{grouped_py:?}");
        assert!(raw.iter().any(|w| w.contains("compose.yaml")), "{raw:?}");

        let filtered: Vec<String> = filter_ignored_archive_warnings(
            Some(root),
            super::detect_archive_consumers(&root.join(".env"), Some(root), &names),
        )
        .into_iter()
        .map(|warning| warning.message)
        .collect();
        assert!(!filtered.iter().any(|w| w.contains("compose.yaml")), "{filtered:?}");
        assert_eq!(filtered.len(), 1, "{filtered:?}");
        Ok(())
    }

    #[test]
    fn advisories_fold_per_kind_while_blocking_warnings_stay_individual() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "TOKEN=fixture\n")?;
        fs::write(root.join("Makefile"), "include .env\n")?;
        fs::write(root.join("compose.yaml"), "services:\n  app:\n    env_file: .env\n")?;
        for package in ["api", "bot", "web"] {
            let dir = root.join("packages").join(package);
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("package.json"), r#"{"dependencies":{"dotenv":"^16.4.0"}}"#)?;
        }
        let tools = root.join("packages/api/tools");
        fs::create_dir_all(&tools)?;
        fs::write(tools.join("seed.mjs"), "import 'dotenv/config';\n")?;

        let warnings =
            super::detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        let blocking = warnings.iter().filter(|w| w.is_blocking()).count();
        assert_eq!(blocking, 2, "{warnings:?}");
        let summary = summarize_advisories(&warnings);
        assert_eq!(
            summary,
            [
                AdvisorySummary {
                    kind: "dotenv_dependency",
                    count: 3,
                    example: "packages/api".to_owned(),
                    message: "3 packages depend on dotenv (e.g. packages/api)".to_owned(),
                },
                AdvisorySummary {
                    kind: "loader",
                    count: 1,
                    example: "seed.mjs".to_owned(),
                    message: "packages/api/tools/seed.mjs loads .env; run through `locket run <policy>` or `locket run -- <cmd>` once archived".to_owned(),
                },
            ]
        );
        Ok(())
    }

    fn vite_fixture(
        package_json: &str,
        env_file: &str,
    ) -> io::Result<(tempfile::TempDir, Vec<String>)> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(env_file), "TOKEN=fixture\n")?;
        fs::write(root.join("package.json"), package_json)?;
        let warnings = detect_archive_consumers(&root.join(env_file), Some(root), &BTreeSet::new());
        Ok((fixture, warnings))
    }

    #[test]
    fn vite_auto_loads_only_env_and_env_local() -> io::Result<()> {
        let package = r#"{"devDependencies":{"vite":"^6.0.0","vitest":"^3.0.0"}}"#;
        for file in [".env", ".env.local"] {
            let (_fixture, warnings) = vite_fixture(package, file)?;
            assert_eq!(
                warnings,
                [format!(
                    "package.json uses vite, which auto-loads {file}; run through `locket run <policy>` or `locket run -- <cmd>` once archived"
                )],
                "{file}"
            );
        }
        for file in [".env.staging", ".env.prod", ".env.local-admin", ".env.staging.local"] {
            let (_fixture, warnings) = vite_fixture(package, file)?;
            assert!(warnings.is_empty(), "{file}: {warnings:?}");
        }
        Ok(())
    }

    #[test]
    fn a_vite_mode_file_warns_only_for_a_script_passing_that_mode() -> io::Result<()> {
        let (_fixture, warnings) = vite_fixture(
            r#"{"scripts":{"build:staging":"vite build --mode staging","build":"vite build","test":"vitest run --mode production"}}"#,
            ".env.staging",
        )?;
        assert_eq!(
            warnings,
            [
                "`build:staging` runs vite with --mode staging, which read .env.staging; after archiving, run it through `locket run <policy>` or it builds without those values"
            ]
        );
        let (_fixture, warnings) = vite_fixture(
            r#"{"scripts":{"admin":"cross-env NODE_ENV=production vitest --mode=local-admin"}}"#,
            ".env.local-admin",
        )?;
        assert_eq!(
            warnings,
            [
                "`admin` runs vitest with --mode local-admin, which read .env.local-admin; after archiving, run it through `locket run <policy>` or it builds without those values"
            ]
        );
        let (_fixture, warnings) = vite_fixture(
            r#"{"scripts":{"build:staging":"vite build --mode staging"}}"#,
            ".env.staging.local",
        )?;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with(
            "`build:staging` runs vite with --mode staging, which read .env.staging.local;"
        ));
        // No script passes the mode: no Vite advisory at all.
        let (_fixture, warnings) = vite_fixture(
            r#"{"devDependencies":{"vite":"^6.0.0"},"scripts":{"build":"vite build","dev":"vite --mode development","echo":"echo --mode staging"}}"#,
            ".env.staging",
        )?;
        assert!(warnings.is_empty(), "{warnings:?}");
        Ok(())
    }

    #[test]
    fn a_vite_script_without_a_mode_reads_its_default_mode_file() -> io::Result<()> {
        let tail = "after archiving, run it through `locket run <policy>` or it builds without those values";
        let cases = [
            (
                r#"{"scripts":{"build":"vite build"}}"#,
                ".env.production",
                format!(
                    "`build` runs vite build (default mode production), which reads .env.production; {tail}"
                ),
            ),
            (
                r#"{"scripts":{"build":"vite build"}}"#,
                ".env.production.local",
                format!(
                    "`build` runs vite build (default mode production), which reads .env.production.local; {tail}"
                ),
            ),
            (
                r#"{"scripts":{"dev":"vite"}}"#,
                ".env.development",
                format!(
                    "`dev` runs vite (default mode development), which reads .env.development; {tail}"
                ),
            ),
            (
                r#"{"scripts":{"serve":"vite serve --port 3000"}}"#,
                ".env.development",
                format!(
                    "`serve` runs vite serve (default mode development), which reads .env.development; {tail}"
                ),
            ),
            (
                r#"{"scripts":{"test":"vitest run"}}"#,
                ".env.test",
                format!(
                    "`test` runs vitest run (default mode test), which reads .env.test; {tail}"
                ),
            ),
            (
                r#"{"scripts":{"test":"vitest"}}"#,
                ".env.test",
                format!("`test` runs vitest (default mode test), which reads .env.test; {tail}"),
            ),
        ];
        for (package, file, expected) in cases {
            let (_fixture, warnings) = vite_fixture(package, file)?;
            assert_eq!(warnings, [expected], "{package} {file}");
        }
        // An explicit mode overrides the default; other subcommands and modes read nothing.
        for (package, file) in [
            (r#"{"scripts":{"build":"vite build --mode staging"}}"#, ".env.production"),
            (r#"{"scripts":{"build":"vite build -m staging"}}"#, ".env.production"),
            (r#"{"scripts":{"dev":"vite --mode=local"}}"#, ".env.development"),
            (r#"{"scripts":{"build":"vite build"}}"#, ".env.development"),
            (r#"{"scripts":{"preview":"vite preview"}}"#, ".env.production"),
            (r#"{"scripts":{"test":"vitest run"}}"#, ".env.production"),
        ] {
            let (_fixture, warnings) = vite_fixture(package, file)?;
            assert!(warnings.is_empty(), "{package} {file}: {warnings:?}");
        }
        Ok(())
    }

    #[test]
    fn default_mode_vite_scripts_fold_across_workspaces() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env.production"), "TOKEN=fixture\n")?;
        fs::write(
            root.join("package.json"),
            r#"{"scripts":{"build":"vite build --mode staging"}}"#,
        )?;
        for app in ["admin", "site", "web"] {
            let dir = root.join("apps").join(app);
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("package.json"), r#"{"scripts":{"build":"vite build"}}"#)?;
        }
        let warnings = super::detect_archive_consumers(
            &root.join(".env.production"),
            Some(root),
            &BTreeSet::new(),
        );
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        let summary = summarize_advisories(&warnings);
        assert_eq!(summary.len(), 1, "{summary:?}");
        assert_eq!(summary[0].kind, "vite_mode_script");
        assert_eq!(
            summary[0].message,
            "3 scripts run vite build (default mode production; e.g. `build` in apps/admin), which read .env.production; after archiving, run them through `locket run <policy>` or they build without those values"
        );
        Ok(())
    }

    #[test]
    fn vite_advisories_fold_across_workspaces() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "TOKEN=fixture\n")?;
        fs::write(root.join(".env.staging"), "TOKEN=fixture\n")?;
        for app in ["admin", "site", "web"] {
            let dir = root.join("apps").join(app);
            fs::create_dir_all(&dir)?;
            fs::write(
                dir.join("package.json"),
                r#"{"devDependencies":{"vite":"^6.0.0","vitest":"^3.0.0"},"scripts":{"build:staging":"vite build --mode staging"}}"#,
            )?;
        }
        let names = BTreeSet::new();
        let warnings = super::detect_archive_consumers(&root.join(".env"), Some(root), &names);
        // One advisory per package, not one per framework.
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        let summary = summarize_advisories(&warnings);
        assert_eq!(summary.len(), 1, "{summary:?}");
        assert_eq!(summary[0].kind, "vite_auto_load");
        assert_eq!(
            summary[0].message,
            "3 packages use vite/vitest (e.g. apps/admin), which auto-load .env/.env.local"
        );

        let warnings =
            super::detect_archive_consumers(&root.join(".env.staging"), Some(root), &names);
        // The same script name in each workspace stays distinct.
        let messages = warnings.iter().map(|w| w.message.as_str()).collect::<Vec<_>>();
        assert_eq!(messages.len(), 3, "{messages:?}");
        assert!(
            messages[0].starts_with("`build:staging` in apps/admin runs vite with --mode staging")
        );
        let summary = summarize_advisories(&warnings);
        assert_eq!(summary.len(), 1, "{summary:?}");
        assert_eq!(summary[0].kind, "vite_mode_script");
        assert_eq!(summary[0].count, 3);
        assert_eq!(
            summary[0].message,
            "3 scripts run vite with --mode staging (e.g. `build:staging` in apps/admin), which read .env.staging; after archiving, run them through `locket run <policy>` or they build without those values"
        );
        Ok(())
    }

    #[test]
    fn tool_config_loaders_fold_across_packages() -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "TOKEN=fixture\n")?;
        for app in ["api", "bot", "cms", "jobs", "web"] {
            let dir = root.join("apps").join(app);
            fs::create_dir_all(&dir)?;
            fs::write(dir.join("package.json"), r#"{"dependencies":{"dotenv":"^16.4.0"}}"#)?;
            fs::write(
                dir.join("prisma.config.ts"),
                r#"import { config } from "dotenv"; config({ path: "../../.env" });"#,
            )?;
        }
        let warnings =
            super::detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        assert_eq!(warnings.len(), 5, "{warnings:?}");
        let summary = summarize_advisories(&warnings);
        assert_eq!(
            summary.iter().map(|s| s.message.as_str()).collect::<Vec<_>>(),
            ["5 prisma configs load .env (e.g. apps/api)"]
        );
        Ok(())
    }

    #[test]
    fn consumer_scan_skips_nested_locket_projects_and_prefers_concrete_hardhat_loader()
    -> io::Result<()> {
        let fixture = tempfile::tempdir()?;
        let root = fixture.path();
        fs::create_dir(root.join(".git"))?;
        fs::write(root.join(".env"), "RPC_URL=http://localhost:8545\n")?;
        fs::write(root.join("package.json"), r#"{"dependencies":{"dotenv":"^16.0.0"}}"#)?;
        fs::write(root.join("hardhat.config.ts"), "import 'dotenv/config';\nexport default {};\n")?;

        // Nested Locket project with its own locket.toml must be skipped by root scan.
        let nested = root.join("apps/api");
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("locket.toml"), "schema_version = 1\n")?;
        fs::write(nested.join("package.json"), r#"{"dependencies":{"dotenv":"^16.0.0"}}"#)?;

        let warnings = detect_archive_consumers(&root.join(".env"), Some(root), &BTreeSet::new());
        assert!(
            warnings.iter().any(|w| w.starts_with("hardhat.config.ts loads .env;")),
            "{warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.starts_with("package.json depends on dotenv")),
            "concrete hardhat.config.ts loader should suppress generic package.json warning: {warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.starts_with("apps/api/")),
            "nested Locket project should be skipped: {warnings:?}"
        );
        Ok(())
    }
}
