//! Detects project commands from local manifests without invoking their runners.

use std::fs;
use std::io;
use std::path::Path;

use serde::Serialize;

use crate::LOCKET_TOML;
use crate::runtime::error::{CliError, metadata_invalid_error};

const PACKAGE_TASKS: &[&str] =
    &["dev", "start", "build", "test", "lint", "typecheck", "migrate", "db:migrate"];
const MAKE_TARGETS: &[&str] = &["dev", "test", "build", "lint", "run"];
const PACKAGE_MANAGER_MARKERS: &[(&str, &[&str])] = &[
    ("pnpm", &["pnpm-lock.yaml", "pnpm-workspace.yaml"]),
    ("yarn", &["yarn.lock"]),
    ("bun", &["bun.lock", "bun.lockb"]),
    ("npm", &["package-lock.json"]),
];
const PACKAGE_MANAGER_SEARCH_DEPTH: usize = 8;

struct DetectedCommand {
    name: String,
    argv: Vec<&'static str>,
    source_file: &'static str,
}

#[derive(Serialize)]
pub struct PolicyDetection {
    pub name: String,
    pub argv: Vec<&'static str>,
    pub command_preview: String,
    pub suggested_command: String,
    pub source_file: &'static str,
    pub already_configured: bool,
}

impl PolicyDetection {
    pub(crate) fn new(
        name: String,
        argv: Vec<&'static str>,
        source_file: &'static str,
        already_configured: bool,
    ) -> Self {
        // Detection only supplies fixed names and argv tokens that are safe to paste.
        let command_preview = argv.join(" ");
        let suggested_command = format!("locket policy add {name} -- {command_preview}");
        Self { name, argv, command_preview, suggested_command, source_file, already_configured }
    }
}

pub fn finalize_policy_detections(
    commands: Vec<(String, Vec<&'static str>, &'static str)>,
    configured: Option<&toml::Table>,
) -> Vec<PolicyDetection> {
    let mut used = std::collections::BTreeSet::new();
    let mut resolved = Vec::with_capacity(commands.len());
    for (mut name, argv, source_file) in commands {
        if !used.insert(name.clone()) {
            let prefixed = match (source_file, name.as_str()) {
                ("Cargo.toml", bare) => format!("cargo-{bare}"),
                ("Makefile", bare) => format!("make-{bare}"),
                ("pyproject.toml", "test") => "pytest".to_owned(),
                ("pyproject.toml", bare) => format!("python-{bare}"),
                ("foundry.toml", bare) => format!("forge-{bare}"),
                (_, bare) => format!("{bare}-{}", resolved.len() + 1),
            };
            name = if used.insert(prefixed.clone()) {
                prefixed
            } else {
                let fallback = format!("{prefixed}-{}", resolved.len() + 1);
                used.insert(fallback.clone());
                fallback
            };
        }
        let already_configured = configured.is_some_and(|commands| {
            commands.get(&name).is_some_and(toml::Value::is_table)
                || commands.values().any(|entry| {
                    entry.get("argv").and_then(toml::Value::as_array).is_some_and(|saved| {
                        saved.iter().map(toml::Value::as_str).eq(argv.iter().copied().map(Some))
                    })
                })
        });
        resolved.push(PolicyDetection::new(name, argv, source_file, already_configured));
    }
    resolved
}

pub fn detect_policy_commands(
    root: &Path,
    follow_manifest_links: bool,
) -> Result<Vec<PolicyDetection>, CliError> {
    let config = root.join(LOCKET_TOML);
    let document = manifest_is_file(&config, follow_manifest_links)
        .then(|| locket_platform::PolicyFileDocument::read(&config))
        .transpose()
        .map_err(|error| metadata_invalid_error(error.to_string()))?;
    let configured = document
        .as_ref()
        .and_then(|document| document.get("commands"))
        .and_then(toml::Value::as_table);
    let commands = detect_commands(root, follow_manifest_links)?
        .into_iter()
        .map(|command| (command.name, command.argv, command.source_file))
        .collect();
    Ok(finalize_policy_detections(commands, configured))
}

fn detect_commands(root: &Path, follow_links: bool) -> Result<Vec<DetectedCommand>, CliError> {
    let mut commands = package_commands(root, PACKAGE_TASKS, follow_links)?;
    if let Some(manifest) = read_manifest(&root.join("Cargo.toml"), follow_links)? {
        let cargo: toml::Value = toml::from_str(&manifest)
            .map_err(|_| metadata_invalid_error("could not parse Cargo.toml"))?;
        commands.push(DetectedCommand {
            name: "test".to_owned(),
            argv: vec!["cargo", "test"],
            source_file: "Cargo.toml",
        });
        if cargo
            .get("bin")
            .and_then(toml::Value::as_array)
            .is_some_and(|bins| bins.iter().any(toml::Value::is_table))
            || (manifest_metadata(&root.join("src"), follow_links)
                .is_ok_and(|metadata| metadata.is_dir())
                && manifest_is_file(&root.join("src/main.rs"), follow_links))
        {
            commands.push(DetectedCommand {
                name: "run".to_owned(),
                argv: vec!["cargo", "run"],
                source_file: "Cargo.toml",
            });
        }
    }
    commands.extend(make_commands(root, MAKE_TARGETS, follow_links)?);
    if manifest_is_file(&root.join("pyproject.toml"), follow_links) {
        let argv = if manifest_is_file(&root.join("uv.lock"), follow_links) {
            vec!["uv", "run", "pytest"]
        } else {
            vec!["pytest"]
        };
        commands.push(DetectedCommand {
            name: "test".to_owned(),
            argv,
            source_file: "pyproject.toml",
        });
    }
    if manifest_is_file(&root.join("foundry.toml"), follow_links) {
        commands.extend(["build", "test"].map(|name| DetectedCommand {
            name: name.to_owned(),
            argv: vec!["forge", name],
            source_file: "foundry.toml",
        }));
    }
    Ok(commands)
}

pub fn detect_development_argv(root: &Path) -> Result<Option<Vec<String>>, CliError> {
    let mut command =
        package_commands(root, &["dev", "start", "develop", "serve"], true)?.into_iter().next();
    if command.is_none() {
        command = make_commands(root, &["dev"], true)?.into_iter().next();
    }
    Ok(command.map(|command| command.argv.into_iter().map(str::to_owned).collect()))
}

fn package_commands(
    root: &Path,
    names: &[&'static str],
    follow_links: bool,
) -> Result<Vec<DetectedCommand>, CliError> {
    let Some(manifest) = read_manifest(&root.join("package.json"), follow_links)? else {
        return Ok(Vec::new());
    };
    let document: serde_json::Value = serde_json::from_str(&manifest)
        .map_err(|_| metadata_invalid_error("could not parse package.json"))?;
    let Some(scripts) = document.get("scripts").and_then(serde_json::Value::as_object) else {
        return Ok(Vec::new());
    };
    let runner = package_manager(root, &document, follow_links);
    Ok(names
        .iter()
        .copied()
        .filter(|name| {
            scripts
                .get(*name)
                .and_then(serde_json::Value::as_str)
                .is_some_and(|script| !script.trim().is_empty())
        })
        .map(|name| DetectedCommand {
            name: name.to_owned(),
            argv: vec![runner, "run", name],
            source_file: "package.json",
        })
        .collect())
}

fn package_manager(root: &Path, document: &serde_json::Value, follow_links: bool) -> &'static str {
    if let Some(declared) = document.get("packageManager").and_then(serde_json::Value::as_str) {
        let name = declared.split_once('@').map_or(declared, |(name, _)| name);
        if let Some((runner, _)) =
            PACKAGE_MANAGER_MARKERS.iter().find(|(runner, _)| *runner == name)
        {
            return runner;
        }
    }
    let directory_count = root
        .ancestors()
        .position(|directory| {
            manifest_metadata(&directory.join(".git"), follow_links)
                .is_ok_and(|metadata| metadata.is_dir() || metadata.is_file())
        })
        .map_or(1, |depth| (depth + 1).min(PACKAGE_MANAGER_SEARCH_DEPTH));
    root.ancestors()
        .take(directory_count)
        .find_map(|directory| {
            PACKAGE_MANAGER_MARKERS.iter().find_map(|(runner, markers)| {
                markers
                    .iter()
                    .any(|marker| manifest_is_file(&directory.join(marker), follow_links))
                    .then_some(*runner)
            })
        })
        .unwrap_or("npm")
}

fn make_commands(
    root: &Path,
    names: &[&'static str],
    follow_links: bool,
) -> Result<Vec<DetectedCommand>, CliError> {
    let Some(makefile) = read_manifest(&root.join("Makefile"), follow_links)? else {
        return Ok(Vec::new());
    };
    let targets: std::collections::BTreeSet<_> = makefile
        .lines()
        .filter_map(|line| {
            let (name, remainder) = line.split_once(':')?;
            // A target starts in column one. Ignore immediate variable assignments.
            (!remainder.trim_start_matches(':').starts_with('=')).then_some(name)
        })
        .collect();
    Ok(names
        .iter()
        .copied()
        .filter(|name| targets.contains(name))
        .map(|name| DetectedCommand {
            name: name.to_owned(),
            argv: vec!["make", name],
            source_file: "Makefile",
        })
        .collect())
}

fn manifest_metadata(path: &Path, follow_links: bool) -> io::Result<fs::Metadata> {
    if follow_links { fs::metadata(path) } else { fs::symlink_metadata(path) }
}

fn manifest_is_file(path: &Path, follow_links: bool) -> bool {
    manifest_metadata(path, follow_links).is_ok_and(|metadata| metadata.is_file())
}

fn read_manifest(path: &Path, follow_links: bool) -> Result<Option<String>, CliError> {
    match manifest_metadata(path, follow_links) {
        Ok(metadata) if metadata.is_file() => Ok(Some(fs::read_to_string(path)?)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

const KEY_SCAN_MAX_DEPTH: usize = 6;
const KEY_SCAN_MAX_DIRS: usize = 256;
const KEY_SCAN_MAX_FILES: usize = 512;
const KEY_SCAN_MAX_FILE_BYTES: u64 = 128 * 1024;
const KEY_SCAN_MAX_LOCATIONS_PER_KEY: usize = 3;

const KEY_SCAN_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".output",
    ".venv",
    "venv",
    "__pycache__",
    ".turbo",
    ".cache",
    "vendor",
    "coverage",
    "test",
    "tests",
    "__tests__",
    "fixtures",
    "__fixtures__",
    "e2e",
    "cypress",
    "docs",
    "public",
    "static",
    "assets",
    "migrations",
    "generated",
    "storybook",
    "stories",
];

const KEY_SCAN_EXTENSIONS: &[&str] = &[
    "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "py", "rs", "go", "sol", "sh", "bash",
    "zsh", "toml", "yaml", "yml", "prisma", "vue", "svelte", "astro",
];

const ENV_FILES_FOR_KEY_NAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
    ".env.production",
    ".env.production.local",
    ".env.staging",
    ".env.staging.local",
    ".env.test",
    ".env.example",
];

const STANDARD_RUNTIME_ENV_KEYS: &[&str] = &[
    "CI",
    "COLORTERM",
    "DEBUG",
    "EDITOR",
    "HOME",
    "HOST",
    "HOSTNAME",
    "LANG",
    "LC_ALL",
    "LOG_LEVEL",
    "NEXT_RUNTIME",
    "NODE_ENV",
    "NO_COLOR",
    "PATH",
    "PORT",
    "PWD",
    "SHELL",
    "TERM",
    "TMPDIR",
    "TZ",
    "USER",
    "VERCEL",
    "VERCEL_ENV",
    "VISUAL",
];

/// Metadata-only static key suggestions derived from project source files and
/// known key names (vault metadata + local `.env*` key names). Never reads or
/// emits secret values.
#[derive(Debug, Clone, Serialize)]
pub struct KeySuggestions {
    pub referenced_keys: Vec<String>,
    pub unreferenced_keys: Vec<String>,
    pub code_only_keys: Vec<String>,
    pub key_locations: std::collections::BTreeMap<String, Vec<String>>,
    pub scanned_files: usize,
    pub scan_truncated: bool,
    pub suggested_require_commands: Vec<String>,
}

/// Scans project source files and intersects referenced environment variable
/// names with known project key names (from vault metadata and `.env*` key
/// names only; values are never inspected).
pub fn suggest_project_keys(
    root: &Path,
    vault_keys: &std::collections::BTreeSet<String>,
    detected: &[PolicyDetection],
) -> KeySuggestions {
    let mut known_keys = vault_keys.clone();
    collect_env_file_key_names(root, &mut known_keys);

    let mut found_in_code: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut scanned_files = 0_usize;
    let mut scan_truncated = false;
    scan_source_tree_for_env_keys(
        root,
        &known_keys,
        &mut found_in_code,
        &mut scanned_files,
        &mut scan_truncated,
    );

    let mut referenced_keys = Vec::new();
    let mut unreferenced_keys = Vec::new();
    let mut key_locations = std::collections::BTreeMap::new();
    for key in &known_keys {
        if let Some(paths) = found_in_code.get(key) {
            referenced_keys.push(key.clone());
            key_locations.insert(key.clone(), paths.clone());
        } else {
            unreferenced_keys.push(key.clone());
        }
    }

    let code_only_keys: Vec<String> = found_in_code
        .keys()
        .filter(|key| {
            !known_keys.contains(*key) && !STANDARD_RUNTIME_ENV_KEYS.contains(&key.as_str())
        })
        .cloned()
        .collect();

    let mut suggested_require_commands = Vec::new();
    if !referenced_keys.is_empty() {
        let joined = referenced_keys.join(" ");
        if let Some(first) = detected.first() {
            suggested_require_commands
                .push(format!("locket policy require {} {joined}", first.name));
        } else {
            suggested_require_commands.push(format!("locket policy require <policy> {joined}"));
        }
    }

    KeySuggestions {
        referenced_keys,
        unreferenced_keys,
        code_only_keys,
        key_locations,
        scanned_files,
        scan_truncated,
        suggested_require_commands,
    }
}

fn collect_env_file_key_names(root: &Path, into: &mut std::collections::BTreeSet<String>) {
    for name in ENV_FILES_FOR_KEY_NAMES {
        let path = root.join(name);
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if !meta.is_file() || meta.len() > KEY_SCAN_MAX_FILE_BYTES {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else { continue };
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").map_or(line, str::trim_start);
            let Some((raw_key, _)) = line.split_once('=') else { continue };
            let key = raw_key.trim();
            if locket_core::SecretName::new(key).is_ok() {
                into.insert(key.to_owned());
            }
        }
    }
}

fn scan_source_tree_for_env_keys(
    root: &Path,
    known_keys: &std::collections::BTreeSet<String>,
    found: &mut std::collections::BTreeMap<String, Vec<String>>,
    scanned_files: &mut usize,
    truncated: &mut bool,
) {
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    let mut visited_dirs = 0_usize;

    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        let mut children: Vec<std::path::PathBuf> =
            entries.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort_unstable();

        for path in children {
            let Ok(meta) = fs::symlink_metadata(&path) else { continue };
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if meta.is_dir() {
                if file_name.starts_with('.') || KEY_SCAN_SKIP_DIRS.contains(&file_name) {
                    continue;
                }
                if depth + 1 >= KEY_SCAN_MAX_DEPTH || visited_dirs >= KEY_SCAN_MAX_DIRS {
                    *truncated = true;
                    continue;
                }
                visited_dirs += 1;
                stack.push((path, depth + 1));
            } else if meta.is_file() {
                if file_name == LOCKET_TOML
                    || file_name.starts_with(".env")
                    || is_test_source_file(file_name)
                {
                    continue;
                }
                let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                if !KEY_SCAN_EXTENSIONS.contains(&ext) {
                    continue;
                }
                if meta.len() > KEY_SCAN_MAX_FILE_BYTES {
                    continue;
                }
                if *scanned_files >= KEY_SCAN_MAX_FILES {
                    *truncated = true;
                    return;
                }
                let Ok(text) = fs::read_to_string(&path) else { continue };
                *scanned_files += 1;
                let rel = path
                    .strip_prefix(root)
                    .map_or_else(|_| path.display().to_string(), |p| p.display().to_string());
                let keys_in_file = extract_env_references(&text, known_keys);
                for key in keys_in_file {
                    let locations = found.entry(key).or_default();
                    if locations.len() < KEY_SCAN_MAX_LOCATIONS_PER_KEY && !locations.contains(&rel)
                    {
                        locations.push(rel.clone());
                    }
                }
            }
        }
    }
}

fn is_test_source_file(file_name: &str) -> bool {
    file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.contains("_test.")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_test.go")
        || file_name.starts_with("test_")
}

const fn is_env_ident_byte(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

fn is_valid_env_ident(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_uppercase()
        && bytes.iter().all(|&b| is_env_ident_byte(b))
        && locket_core::SecretName::new(candidate).is_ok()
}

fn extract_quoted_arg(after_open: &str) -> Option<&str> {
    let trimmed = after_open.trim_start();
    let quote = trimmed.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(char::from(quote))?;
    let candidate = &rest[..end];
    is_valid_env_ident(candidate).then_some(candidate)
}

fn extract_env_references(
    text: &str,
    known_keys: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    let mut found = std::collections::BTreeSet::new();

    // 1. Direct property / bracket access: process.env.KEY, process.env?.KEY,
    //    process.env['KEY'], import.meta.env.KEY, Bun.env.KEY, os.environ['KEY']
    for prefix in ["process.env", "import.meta.env", "Bun.env", "os.environ"] {
        let mut rest = text;
        while let Some(idx) = rest.find(prefix) {
            let after = &rest[idx + prefix.len()..];
            if let Some(prop) = after.strip_prefix('.').or_else(|| after.strip_prefix("?.")) {
                let end = prop.bytes().take_while(|&b| is_env_ident_byte(b)).count();
                let candidate = &prop[..end];
                if is_valid_env_ident(candidate) {
                    found.insert(candidate.to_owned());
                }
            } else if let Some(bracket) = after.strip_prefix('[')
                && let Some(candidate) = extract_quoted_arg(bracket)
            {
                found.insert(candidate.to_owned());
            } else if let Some(get_call) = after.strip_prefix(".get(")
                && let Some(candidate) = extract_quoted_arg(get_call)
            {
                found.insert(candidate.to_owned());
            }
            rest = after;
        }
    }

    // 2. Call-style readers across TS/Deno/Python/Rust/Go/Foundry/Prisma.
    for call_prefix in [
        "Deno.env.get(",
        "os.getenv(",
        "os.Getenv(",
        "os.LookupEnv(",
        "env::var(",
        "env::var_os(",
        "env!(",
        "option_env!(",
        "vm.envString(",
        "vm.envUint(",
        "vm.envAddress(",
        "vm.envBytes32(",
        "vm.envBool(",
        "vm.envOr(",
        "env(",
    ] {
        let mut rest = text;
        while let Some(idx) = rest.find(call_prefix) {
            let boundary_ok = idx == 0 || {
                let prev = rest.as_bytes()[idx - 1];
                !(prev.is_ascii_alphanumeric() || prev == b'_')
            };
            let after = &rest[idx + call_prefix.len()..];
            if boundary_ok && let Some(candidate) = extract_quoted_arg(after) {
                found.insert(candidate.to_owned());
            }
            rest = after;
        }
    }

    extract_env_destructuring_and_interpolation(text, known_keys, &mut found);
    found
}

fn extract_env_destructuring_and_interpolation(
    text: &str,
    known_keys: &std::collections::BTreeSet<String>,
    found: &mut std::collections::BTreeSet<String>,
) {
    // 3. Destructuring: `const { FOO, BAR: bar } = process.env` / `import.meta.env` / `Bun.env`
    for rhs in ["= process.env", "= import.meta.env", "= Bun.env"] {
        let mut search_from = 0_usize;
        while let Some(rel) = text[search_from..].find(rhs) {
            let pos = search_from + rel;
            let before = &text[..pos];
            if let Some(close_brace) = before.rfind('}')
                && before[close_brace + 1..].trim().is_empty()
                && let Some(open_brace) = before[..close_brace].rfind('{')
            {
                for part in before[open_brace + 1..close_brace].split(',') {
                    let ident = part.trim().split([':', '=']).next().map_or("", str::trim);
                    if is_valid_env_ident(ident) {
                        found.insert(ident.to_owned());
                    }
                }
            }
            search_from = pos + rhs.len();
        }
    }

    // 4. Shell / YAML / compose `${KEY}` interpolation and `$KEY` for known keys.
    let mut rest = text;
    while let Some(idx) = rest.find("${") {
        let after = &rest[idx + 2..];
        let end = after.bytes().take_while(|&b| is_env_ident_byte(b)).count();
        let candidate = &after[..end];
        let next = after.as_bytes().get(end).copied();
        if is_valid_env_ident(candidate) && matches!(next, Some(b'}' | b':' | b'-' | b'?' | b'+')) {
            found.insert(candidate.to_owned());
        }
        rest = after;
    }

    // 5. Fallback for known project keys: check explicit `$KEY` in shell/compose
    //    or quoted `"KEY"` / `'KEY'` in files that read env dynamically (e.g. helper wrappers
    //    like `requireEnv("DATABASE_URL")`).
    if !known_keys.is_empty()
        && (text.contains("env") || text.contains("ENV") || text.contains('$'))
    {
        for key in known_keys {
            if found.contains(key) {
                continue;
            }
            if contains_whole_token(text, key)
                && (text.contains(&format!("${key}"))
                    || text.contains(&format!("\"{key}\""))
                    || text.contains(&format!("'{key}'")))
            {
                found.insert(key.clone());
            }
        }
    }
}

fn contains_whole_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut offset = 0_usize;
    while let Some(rel) = haystack[offset..].find(needle) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || {
            let b = bytes[start - 1];
            !(b.is_ascii_alphanumeric() || b == b'_')
        };
        let right_ok = end == bytes.len() || {
            let b = bytes[end];
            !(b.is_ascii_alphanumeric() || b == b'_')
        };
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}
