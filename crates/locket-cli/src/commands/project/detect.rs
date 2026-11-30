//! Detects project commands from local manifests without invoking their runners.

use std::fs;
use std::io::{self, Read};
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

#[derive(Debug, Eq, PartialEq)]
pub(super) struct DetectedCommand {
    pub name: String,
    pub argv: Vec<String>,
    pub source_file: &'static str,
    pub script: Option<String>,
}

#[derive(Serialize)]
pub struct PolicyDetection {
    pub name: String,
    pub argv: Vec<String>,
    pub command_preview: String,
    pub suggested_command: String,
    pub source_file: &'static str,
    pub already_configured: bool,
}

impl PolicyDetection {
    pub(crate) fn new(
        name: String,
        argv: Vec<String>,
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
    commands: Vec<(String, Vec<impl Into<String>>, &'static str)>,
    configured: Option<&toml::Table>,
) -> Vec<PolicyDetection> {
    let mut used = std::collections::BTreeSet::new();
    let mut resolved = Vec::with_capacity(commands.len());
    for (mut name, argv, source_file) in commands {
        let argv: Vec<String> = argv.into_iter().map(Into::into).collect();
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
                        saved
                            .iter()
                            .map(toml::Value::as_str)
                            .eq(argv.iter().map(String::as_str).map(Some))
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
    let commands = detect_commands(root, follow_manifest_links, false)?
        .into_iter()
        .map(|command| (command.name, command.argv, command.source_file))
        .collect();
    Ok(finalize_policy_detections(commands, configured))
}

pub(super) fn detect_setup_commands(root: &Path) -> Result<Vec<DetectedCommand>, CliError> {
    detect_commands(root, false, true)
}

fn detect_commands(
    root: &Path,
    follow_links: bool,
    setup: bool,
) -> Result<Vec<DetectedCommand>, CliError> {
    let mut commands = package_commands(root, PACKAGE_TASKS, follow_links, setup)?;
    if let Some(manifest) = read_manifest(&root.join("Cargo.toml"), follow_links)? {
        let cargo: toml::Value = toml::from_str(&manifest)
            .map_err(|_| metadata_invalid_error("could not parse Cargo.toml"))?;
        commands.push(DetectedCommand {
            name: "test".to_owned(),
            argv: ["cargo", "test"].map(str::to_owned).to_vec(),
            source_file: "Cargo.toml",
            script: None,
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
                argv: ["cargo", "run"].map(str::to_owned).to_vec(),
                source_file: "Cargo.toml",
                script: None,
            });
        }
    }
    commands.extend(make_commands(root, MAKE_TARGETS, follow_links, setup)?);
    if manifest_is_file(&root.join("pyproject.toml"), follow_links) {
        let argv = if manifest_is_file(&root.join("uv.lock"), follow_links) {
            vec!["uv", "run", "pytest"]
        } else {
            vec!["pytest"]
        };
        commands.push(DetectedCommand {
            name: "test".to_owned(),
            argv: argv.into_iter().map(str::to_owned).collect(),
            source_file: "pyproject.toml",
            script: None,
        });
    }
    if manifest_is_file(&root.join("foundry.toml"), follow_links) {
        commands.extend(["build", "test"].map(|name| DetectedCommand {
            name: name.to_owned(),
            argv: ["forge", name].map(str::to_owned).to_vec(),
            source_file: "foundry.toml",
            script: None,
        }));
    }
    Ok(commands)
}

pub fn detect_development_argv(root: &Path) -> Result<Option<Vec<String>>, CliError> {
    let mut command = package_commands(root, &["dev", "start", "develop", "serve"], true, false)?
        .into_iter()
        .next();
    if command.is_none() {
        command = make_commands(root, &["dev"], true, false)?.into_iter().next();
    }
    Ok(command.map(|command| command.argv))
}

fn package_commands(
    root: &Path,
    names: &[&'static str],
    follow_links: bool,
    setup: bool,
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
    let migration_tasks = scripts.keys().map(String::as_str).filter(|name| {
        setup
            && !names.contains(name)
            && (matches!(*name, "develop" | "serve") || is_migration_task(name))
            && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b":-._".contains(&byte))
    });
    Ok(names
        .iter()
        .copied()
        .chain(migration_tasks)
        .filter_map(|name| {
            let body = scripts.get(name)?.as_str().filter(|script| !script.trim().is_empty())?;
            let script = setup.then(|| {
                [format!("pre{name}"), name.to_owned(), format!("post{name}")]
                    .iter()
                    .filter_map(|task| {
                        let text = if task == name { body } else { scripts.get(task)?.as_str()? };
                        Some(format!("{task}: {text}"))
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Some(DetectedCommand {
                name: name.to_owned(),
                argv: [runner, "run", name].map(str::to_owned).to_vec(),
                source_file: "package.json",
                script,
            })
        })
        .collect())
}

pub(super) fn is_migration_task(name: &str) -> bool {
    name.split([':', '-', '_', '.']).any(|part| {
        ["migrate", "migration", "migrations"].iter().any(|word| part.eq_ignore_ascii_case(word))
    })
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
    setup: bool,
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
    let show_recipe = setup && !has_alternate_makefile(root)?;
    Ok(names
        .iter()
        .copied()
        .filter(|name| targets.contains(name))
        .map(|name| DetectedCommand {
            name: name.to_owned(),
            argv: ["make", name].map(str::to_owned).to_vec(),
            source_file: "Makefile",
            script: show_recipe.then(|| standalone_make_recipe(&makefile, name)).flatten(),
        })
        .collect())
}

fn has_alternate_makefile(root: &Path) -> io::Result<bool> {
    // On a case-insensitive volume, probing "makefile" directly also finds
    // "Makefile". Compare directory entries to distinguish actual alternatives
    // and GNU Make implicit remake sources (e.g., Makefile.sh, Makefile.c, RCS, SCCS).
    for entry in fs::read_dir(root)? {
        let name = entry?.file_name();
        if name.to_str().is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower == "gnumakefile"
                || (name != "Makefile" && lower == "makefile")
                || lower.starts_with("makefile.")
                || lower.starts_with("makefile,")
                || lower.starts_with("gnumakefile.")
                || lower.starts_with("gnumakefile,")
                || matches!(name, "RCS" | "SCCS")
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

// Make can run included files, prerequisites, directives, and Makefile remake
// rules (GNU Make §3.5) before the recipe. Only offer the shortcut when the
// complete recipe can be identified statically.
fn standalone_make_recipe(makefile: &str, target: &str) -> Option<String> {
    let mut collecting = false;
    let mut seen = false;
    let mut recipe = Vec::new();
    for line in makefile.lines() {
        if line.ends_with('\\') {
            return None;
        }
        if let Some(command) = line.strip_prefix('\t') {
            if collecting {
                recipe.push(command);
            }
        } else if !line.trim().is_empty() && !line.trim_start().starts_with('#') {
            let (name, dependencies) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("makefile") || name.eq_ignore_ascii_case("gnumakefile") {
                return None;
            }
            if name == ".PHONY"
                && dependencies.split_whitespace().any(|dep| {
                    dep.eq_ignore_ascii_case("makefile") || dep.eq_ignore_ascii_case("gnumakefile")
                })
            {
                return None;
            }
            if name != ".PHONY"
                && (name.is_empty()
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)))
            {
                return None;
            }
            if !dependencies
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b" _-\t".contains(&byte))
            {
                return None;
            }
            collecting = name == target;
            if collecting {
                if seen || !dependencies.trim().is_empty() {
                    return None;
                }
                seen = true;
            }
        }
    }
    (!recipe.is_empty()).then(|| recipe.join("\n"))
}

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

fn manifest_metadata(path: &Path, follow_links: bool) -> io::Result<fs::Metadata> {
    if follow_links { fs::metadata(path) } else { fs::symlink_metadata(path) }
}

fn manifest_is_file(path: &Path, follow_links: bool) -> bool {
    manifest_metadata(path, follow_links).is_ok_and(|metadata| metadata.is_file())
}

fn read_manifest(path: &Path, follow_links: bool) -> Result<Option<String>, CliError> {
    match manifest_metadata(path, follow_links) {
        Ok(metadata) if metadata.is_file() => {
            let file = if follow_links {
                fs::File::open(path)?
            } else {
                locket_platform::open_regular_file(path)?
            };
            let mut bytes = Vec::new();
            file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
                return Ok(None);
            }
            let text = String::from_utf8(bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            Ok(Some(text))
        }
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

const KEY_SCAN_MAX_DEPTH: usize = 8;
const KEY_SCAN_MAX_DIRS: usize = 1024;
const KEY_SCAN_MAX_FILES: usize = 2048;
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
];

const DEFAULT_COMPOSE_FILES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
    "docker-compose.dev.yml",
    "docker-compose.dev.yaml",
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

/// Input command target for per-policy static key suggestion.
#[derive(Debug, Clone)]
pub struct PolicyCommandTarget {
    pub name: String,
    pub argv: Vec<String>,
    pub shell: Option<String>,
}

/// Scoped key suggestions for a single policy command.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyKeySuggestion {
    pub policy: String,
    pub scope: String,
    pub scope_is_fallback: bool,
    pub referenced_keys: Vec<String>,
    pub could_also_read_keys: Vec<String>,
    pub excluded_sensitive_keys: Vec<String>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub keys_missing_from_default_profile: std::collections::BTreeMap<String, Vec<String>>,
    pub key_locations: std::collections::BTreeMap<String, Vec<String>>,
    pub suggested_allow_command: Option<String>,
    pub scanned_files: usize,
    pub scan_truncated: bool,
}

/// Metadata-only static key suggestions derived per policy from project source
/// files and known key names (vault metadata + local `.env*` key names).
/// Never reads or emits secret values.
#[derive(Debug, Clone, Serialize)]
pub struct KeySuggestions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_profile: Option<String>,
    pub policies: Vec<PolicyKeySuggestion>,
    pub referenced_keys: Vec<String>,
    pub unreferenced_keys: Vec<String>,
    pub code_only_keys: Vec<String>,
    pub key_locations: std::collections::BTreeMap<String, Vec<String>>,
    pub scanned_files: usize,
    pub scan_truncated: bool,
    pub suggested_allow_commands: Vec<String>,
}

enum CommandScanScope {
    EnvFile(std::path::PathBuf),
    Compose {
        files: Vec<std::path::PathBuf>,
        wrapper_script: Option<std::path::PathBuf>,
        wrapper_sources_env: bool,
    },
    Files(Vec<std::path::PathBuf>),
    Directory(std::path::PathBuf),
    ProjectRoot,
}

/// Scans only the files each policy command actually runs (e.g. CLI `--env-file`,
/// Compose files for `docker compose` / wrapper scripts, targeted package subdirs,
/// or the project root excluding nested Locket/dotenv projects) and intersects
/// referenced keys with known project key names (metadata-only).
#[allow(clippy::too_many_lines)]
pub fn suggest_project_keys(
    root: &Path,
    vault_keys: &std::collections::BTreeSet<String>,
    key_profiles: &std::collections::BTreeMap<String, Vec<String>>,
    default_profile: Option<&str>,
    targets: &[PolicyCommandTarget],
) -> KeySuggestions {
    let mut known_keys = vault_keys.clone();
    collect_env_file_key_names(root, &mut known_keys);
    // Only fall back to `.env.example` when neither vault metadata nor real `.env*` files have keys.
    if known_keys.is_empty() {
        collect_single_env_file_key_names(&root.join(".env.example"), &mut known_keys);
    }

    let effective_targets: Vec<PolicyCommandTarget> = if targets.is_empty() {
        vec![PolicyCommandTarget { name: "<policy>".to_owned(), argv: Vec::new(), shell: None }]
    } else {
        targets.to_vec()
    };

    let mut policy_suggestions = Vec::with_capacity(effective_targets.len());
    let mut all_referenced = std::collections::BTreeSet::new();
    let mut all_code_only = std::collections::BTreeSet::new();
    let mut all_locations: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut total_scanned_files = 0_usize;
    let mut any_truncated = false;
    let mut suggested_allow_commands = Vec::new();

    for target in &effective_targets {
        let (scope, scope_label) = resolve_command_scope(root, target);
        let scope_is_fallback = matches!(scope, CommandScanScope::ProjectRoot);
        let mut found = std::collections::BTreeMap::new();
        let mut secondary_found = std::collections::BTreeMap::new();
        let mut scanned = 0_usize;
        let mut truncated = false;
        scan_scope_for_env_keys(
            root,
            &scope,
            &known_keys,
            &mut found,
            &mut secondary_found,
            &mut scanned,
            &mut truncated,
        );
        total_scanned_files += scanned;
        any_truncated |= truncated;

        let caution = is_non_runtime_policy(&target.name);
        let mut referenced_keys = Vec::new();
        let mut could_also_read_keys = Vec::new();
        let mut excluded_sensitive_keys = Vec::new();
        let mut keys_missing_from_default_profile = std::collections::BTreeMap::new();
        let mut key_locations = std::collections::BTreeMap::new();
        for key in &known_keys {
            if let Some(paths) = found.get(key) {
                key_locations.insert(key.clone(), paths.clone());
                merge_locations(&mut all_locations, key, paths);
                all_referenced.insert(key.clone());
                if caution && locket_core::is_high_risk_secret_name(key) {
                    excluded_sensitive_keys.push(key.clone());
                } else {
                    referenced_keys.push(key.clone());
                    if let Some(default_name) = default_profile
                        && let Some(profiles) = key_profiles.get(key)
                        && !profiles.is_empty()
                        && !profiles.iter().any(|p| p == default_name)
                    {
                        keys_missing_from_default_profile.insert(key.clone(), profiles.clone());
                    }
                }
            } else if secondary_found.contains_key(key) {
                could_also_read_keys.push(key.clone());
            }
        }
        for key in found.keys() {
            if !known_keys.contains(key) && !STANDARD_RUNTIME_ENV_KEYS.contains(&key.as_str()) {
                all_code_only.insert(key.clone());
            }
        }
        let suggested_allow_command = (!referenced_keys.is_empty())
            .then(|| format!("locket policy allow {} {}", target.name, referenced_keys.join(" ")));
        if let Some(cmd) = &suggested_allow_command {
            suggested_allow_commands.push(cmd.clone());
        }
        policy_suggestions.push(PolicyKeySuggestion {
            policy: target.name.clone(),
            scope: scope_label,
            scope_is_fallback,
            referenced_keys,
            could_also_read_keys,
            excluded_sensitive_keys,
            keys_missing_from_default_profile,
            key_locations,
            suggested_allow_command,
            scanned_files: scanned,
            scan_truncated: truncated,
        });
    }

    let referenced_keys: Vec<String> = all_referenced.iter().cloned().collect();
    let unreferenced_keys: Vec<String> =
        known_keys.iter().filter(|k| !all_referenced.contains(*k)).cloned().collect();
    let code_only_keys: Vec<String> = all_code_only.into_iter().collect();

    KeySuggestions {
        default_profile: default_profile.map(str::to_owned),
        policies: policy_suggestions,
        referenced_keys,
        unreferenced_keys,
        code_only_keys,
        key_locations: all_locations,
        scanned_files: total_scanned_files,
        scan_truncated: any_truncated,
        suggested_allow_commands,
    }
}

fn merge_locations(
    target: &mut std::collections::BTreeMap<String, Vec<String>>,
    key: &str,
    paths: &[String],
) {
    let entry = target.entry(key.to_owned()).or_default();
    for path in paths {
        if entry.len() < KEY_SCAN_MAX_LOCATIONS_PER_KEY && !entry.contains(path) {
            entry.push(path.clone());
        }
    }
}

pub(super) fn is_static_check_policy(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "lint" | "typecheck" | "type-check" | "format" | "check")
        || lower.starts_with("lint:")
        || lower.starts_with("format:")
        || lower.starts_with("typecheck:")
        || lower.starts_with("type-check:")
}

fn is_non_runtime_policy(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    is_static_check_policy(name)
        || matches!(lower.as_str(), "test" | "tests" | "build")
        || lower.starts_with("test:")
        || lower.starts_with("forge-test")
        || lower.starts_with("forge-build")
        || lower.starts_with("cargo-test")
}

fn resolve_command_scope(root: &Path, target: &PolicyCommandTarget) -> (CommandScanScope, String) {
    let Some(resolved_line) = resolve_underlying_command_line(root, target) else {
        if is_static_check_policy(&target.name) {
            return (
                CommandScanScope::Files(Vec::new()),
                "static check (no runtime secrets expected)".into(),
            );
        }
        return (
            CommandScanScope::ProjectRoot,
            "project source fallback (broad — review before granting)".into(),
        );
    };
    if let Some(env_file) = extract_cli_env_file_flag(root, &resolved_line) {
        let rel = display_rel(root, &env_file);
        return (CommandScanScope::EnvFile(env_file), format!("cli --env-file ({rel})"));
    }
    if let Some(scope) = try_resolve_compose_scope(root, &resolved_line) {
        return scope;
    }
    if let Some(script_path) = extract_local_script_target(root, &resolved_line) {
        let rel = display_rel(root, &script_path);
        if let Ok(text) = fs::read_to_string(&script_path)
            && (text.contains("docker compose") || text.contains("docker-compose"))
        {
            let files = find_compose_files_in_text(root, &text);
            let sources_env = shell_script_sources_env(&text);
            let names = files.iter().map(|p| display_rel(root, p)).collect::<Vec<_>>().join(", ");
            let label = if sources_env {
                format!("compose ({names}) + {rel} (sources .env)")
            } else {
                format!("compose ({names})")
            };
            return (
                CommandScanScope::Compose {
                    files,
                    wrapper_script: Some(script_path),
                    wrapper_sources_env: sources_env,
                },
                label,
            );
        }
        return (CommandScanScope::Files(vec![script_path]), format!("script ({rel})"));
    }
    if let Some(dir) = extract_targeted_directory(root, &resolved_line) {
        let rel = display_rel(root, &dir);
        return (CommandScanScope::Directory(dir), format!("package ({rel})"));
    }
    if is_static_check_policy(&target.name) {
        return (
            CommandScanScope::Files(Vec::new()),
            "static check (no runtime secrets expected)".into(),
        );
    }
    (
        CommandScanScope::ProjectRoot,
        "project source fallback (broad — review before granting)".into(),
    )
}

fn extract_cli_env_file_flag(root: &Path, cmd_line: &str) -> Option<std::path::PathBuf> {
    let tokens: Vec<&str> = cmd_line.split_whitespace().collect();
    for (idx, token) in tokens.iter().enumerate() {
        for flag in ["--env-file-if-exists=", "--env-file="] {
            if let Some(raw_path) = token.strip_prefix(flag) {
                let cleaned = raw_path.trim_matches(['"', '\'']);
                if !cleaned.is_empty() {
                    return Some(root.join(cleaned));
                }
            }
        }
        if matches!(*token, "--env-file-if-exists" | "--env-file")
            && let Some(next) = tokens.get(idx + 1)
        {
            let cleaned = next.trim_matches(['"', '\'']);
            if !cleaned.is_empty() {
                return Some(root.join(cleaned));
            }
        }
    }
    None
}

fn shell_script_sources_env(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return false;
        }
        (trimmed.starts_with("source ") || trimmed.starts_with(". ")) && trimmed.contains(".env")
    })
}

/// The command line a policy ultimately runs, resolving package scripts and
/// Makefile recipes when possible.
pub fn resolve_underlying_command_line(
    root: &Path,
    target: &PolicyCommandTarget,
) -> Option<String> {
    if let Some(shell) = &target.shell {
        return Some(shell.clone());
    }
    let first = target.argv.first().map(String::as_str)?;
    if matches!(first, "npm" | "pnpm" | "yarn" | "bun") {
        let script_name = match target.argv.get(1).map(String::as_str) {
            Some("run") => target.argv.get(2).map(String::as_str),
            other => other,
        };
        if let Some(script_name) = script_name
            && let Some(script) = lookup_package_json_script(root, script_name)
        {
            return Some(script);
        }
    }
    if first == "make"
        && let Some(make_target) = target.argv.get(1).map(String::as_str)
        && let Some(recipe) = lookup_makefile_recipe(root, make_target)
    {
        return Some(recipe);
    }
    Some(target.argv.join(" "))
}

fn lookup_package_json_script(root: &Path, script_name: &str) -> Option<String> {
    let text = fs::read_to_string(root.join("package.json")).ok()?;
    let doc: serde_json::Value = serde_json::from_str(&text).ok()?;
    doc.get("scripts")?.get(script_name)?.as_str().map(str::to_owned)
}

fn lookup_makefile_recipe(root: &Path, target_name: &str) -> Option<String> {
    let text = fs::read_to_string(root.join("Makefile")).ok()?;
    let mut vars: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut in_target = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        if let Some(recipe) = line.strip_prefix('\t') {
            if in_target {
                lines.push(recipe.trim().to_owned());
            }
            continue;
        }
        in_target = false;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && !lhs.contains(':')
        {
            let key = lhs.trim_end_matches([':', '?', '+']).trim();
            if !key.is_empty() {
                vars.insert(key.to_owned(), rhs.trim().to_owned());
            }
            continue;
        }
        if let Some((lhs, _)) = line.split_once(':')
            && lhs.split_whitespace().any(|name| name == target_name)
        {
            in_target = true;
        }
    }
    if lines.is_empty() {
        return None;
    }
    let mut joined = lines.join(" && ");
    for (k, v) in &vars {
        joined = joined.replace(&format!("$({k})"), v);
        joined = joined.replace(&format!("${{{k}}}"), v);
    }
    Some(joined)
}

fn try_resolve_compose_scope(root: &Path, cmd_line: &str) -> Option<(CommandScanScope, String)> {
    if !cmd_line.contains("docker compose") && !cmd_line.contains("docker-compose") {
        return None;
    }
    let mut explicit = Vec::new();
    let tokens: Vec<&str> = cmd_line.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if matches!(pair[0], "-f" | "--file") {
            let candidate = root.join(pair[1].trim_matches(['"', '\'']));
            if candidate.is_file() && !explicit.contains(&candidate) {
                explicit.push(candidate);
            }
        }
    }
    let files = if explicit.is_empty() { default_existing_compose_files(root) } else { explicit };
    if files.is_empty() {
        return None;
    }
    let names = files.iter().map(|p| display_rel(root, p)).collect::<Vec<_>>().join(", ");
    Some((
        CommandScanScope::Compose { files, wrapper_script: None, wrapper_sources_env: false },
        format!("compose ({names})"),
    ))
}

fn default_existing_compose_files(root: &Path) -> Vec<std::path::PathBuf> {
    DEFAULT_COMPOSE_FILES.iter().map(|name| root.join(name)).filter(|path| path.is_file()).collect()
}

fn find_compose_files_in_text(root: &Path, text: &str) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for name in DEFAULT_COMPOSE_FILES {
        if text.contains(name) {
            let candidate = root.join(name);
            if candidate.is_file() && !files.contains(&candidate) {
                files.push(candidate);
            }
        }
    }
    if files.is_empty() { default_existing_compose_files(root) } else { files }
}

fn extract_local_script_target(root: &Path, cmd_line: &str) -> Option<std::path::PathBuf> {
    if cmd_line.contains("&&") || cmd_line.contains(';') {
        return None;
    }
    for token in cmd_line.split_whitespace() {
        let cleaned = token.trim_matches(['"', '\'']).trim_start_matches("./");
        if matches!(cleaned, "bash" | "sh" | "node" | "tsx" | "python" | "python3" | "bun")
            || cleaned.starts_with('-')
        {
            continue;
        }
        let candidate = root.join(cleaned);
        if candidate.is_file()
            && matches!(
                candidate.extension().and_then(|e| e.to_str()),
                Some("sh" | "bash" | "mjs" | "cjs" | "js" | "ts" | "mts" | "py")
            )
        {
            return Some(candidate);
        }
        break;
    }
    None
}

fn extract_targeted_directory(root: &Path, cmd_line: &str) -> Option<std::path::PathBuf> {
    let tokens: Vec<&str> = cmd_line.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if matches!(pair[0], "--dir" | "-C" | "cd") {
            let candidate = root.join(pair[1].trim_matches(['"', '\'']));
            if candidate.is_dir() && candidate != root {
                return Some(candidate);
            }
        }
    }
    None
}

fn display_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).map_or_else(|_| path.display().to_string(), |p| p.display().to_string())
}

fn scan_scope_for_env_keys(
    root: &Path,
    scope: &CommandScanScope,
    known_keys: &std::collections::BTreeSet<String>,
    found: &mut std::collections::BTreeMap<String, Vec<String>>,
    secondary_found: &mut std::collections::BTreeMap<String, Vec<String>>,
    scanned_files: &mut usize,
    truncated: &mut bool,
) {
    match scope {
        CommandScanScope::EnvFile(env_path) => {
            *scanned_files += 1;
            let rel = display_rel(root, env_path);
            let mut env_keys = std::collections::BTreeSet::new();
            collect_single_env_file_key_names(env_path, &mut env_keys);
            // If the `.env` file was already archived, all known vault keys were previously delivered by it.
            let delivered = if env_keys.is_empty() { known_keys } else { &env_keys };
            for key in delivered {
                found.entry(key.clone()).or_default().push(rel.clone());
            }
        }
        CommandScanScope::Compose { files, wrapper_script, wrapper_sources_env } => {
            for path in files {
                scan_single_file(root, path, known_keys, found, scanned_files, true);
            }
            if let Some(script) = wrapper_script {
                let target = if *wrapper_sources_env { found } else { secondary_found };
                scan_single_file(root, script, known_keys, target, scanned_files, false);
            }
        }
        CommandScanScope::Files(files) => {
            for path in files {
                scan_single_file(root, path, known_keys, found, scanned_files, false);
            }
        }
        CommandScanScope::Directory(dir) => {
            scan_source_tree_for_env_keys(root, dir, known_keys, found, scanned_files, truncated);
        }
        CommandScanScope::ProjectRoot => {
            scan_source_tree_for_env_keys(root, root, known_keys, found, scanned_files, truncated);
        }
    }
}

fn scan_single_file(
    root: &Path,
    path: &Path,
    known_keys: &std::collections::BTreeSet<String>,
    found: &mut std::collections::BTreeMap<String, Vec<String>>,
    scanned_files: &mut usize,
    is_compose: bool,
) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if !meta.is_file() || meta.len() > KEY_SCAN_MAX_FILE_BYTES {
        return;
    }
    let Ok(text) = fs::read_to_string(path) else { return };
    *scanned_files += 1;
    let rel = display_rel(root, path);
    let keys_in_file = if is_compose || is_compose_filename(path) {
        extract_compose_env_keys(&text)
    } else {
        extract_env_references(&text, known_keys, path.extension().and_then(|e| e.to_str()))
    };
    for key in keys_in_file {
        let locations = found.entry(key).or_default();
        if locations.len() < KEY_SCAN_MAX_LOCATIONS_PER_KEY && !locations.contains(&rel) {
            locations.push(rel.clone());
        }
    }
}

fn is_compose_filename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else { return false };
    (name.starts_with("docker-compose") || name.starts_with("compose"))
        && path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

/// Extracts host-supplied env keys from Docker Compose YAML:
/// - `${KEY}` / `${KEY:-default}` / `${KEY:?err}` interpolations anywhere
/// - Bare pass-through list entries `- KEY` under `environment:` blocks
///
/// Hardcoded values (`KEY: literal` or `- KEY=literal` without `${...}`) are ignored.
fn extract_compose_env_keys(text: &str) -> std::collections::BTreeSet<String> {
    let mut found = std::collections::BTreeSet::new();
    let mut env_indent: Option<usize> = None;

    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("");
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        // 1. Capture `${KEY}` interpolations on any line.
        let mut rest = line;
        while let Some(idx) = rest.find("${") {
            let after = &rest[idx + 2..];
            let end = after.bytes().take_while(|&b| is_env_ident_byte(b)).count();
            let candidate = &after[..end];
            let next = after.as_bytes().get(end).copied();
            if is_valid_env_ident(candidate)
                && matches!(next, Some(b'}' | b':' | b'-' | b'?' | b'+'))
            {
                found.insert(candidate.to_owned());
            }
            rest = after;
        }

        // 2. Track `environment:` block for bare `- KEY` pass-through entries.
        if let Some(block_indent) = env_indent {
            if indent <= block_indent {
                env_indent = None;
            } else if let Some(item) = trimmed.strip_prefix("- ") {
                let candidate = item.trim().trim_matches(['"', '\'']);
                if !candidate.contains('=') && is_valid_env_ident(candidate) {
                    found.insert(candidate.to_owned());
                }
            }
        }
        if trimmed == "environment:" {
            env_indent = Some(indent);
        }
    }
    found
}

fn collect_env_file_key_names(root: &Path, into: &mut std::collections::BTreeSet<String>) {
    for name in ENV_FILES_FOR_KEY_NAMES {
        collect_single_env_file_key_names(&root.join(name), into);
    }
}

fn collect_single_env_file_key_names(path: &Path, into: &mut std::collections::BTreeSet<String>) {
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if !meta.is_file() || meta.len() > KEY_SCAN_MAX_FILE_BYTES {
        return;
    }
    let Ok(text) = fs::read_to_string(path) else { return };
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

fn scan_source_tree_for_env_keys(
    root: &Path,
    start_dir: &Path,
    known_keys: &std::collections::BTreeSet<String>,
    found: &mut std::collections::BTreeMap<String, Vec<String>>,
    scanned_files: &mut usize,
    truncated: &mut bool,
) {
    let mut stack = vec![(start_dir.to_path_buf(), 0_usize)];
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
                // Never bleed into nested projects that manage their own vault or `.env`.
                if path != start_dir
                    && (path.join(LOCKET_TOML).is_file() || path.join(".env").is_file())
                {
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
                if !KEY_SCAN_EXTENSIONS.contains(&ext) || meta.len() > KEY_SCAN_MAX_FILE_BYTES {
                    continue;
                }
                if *scanned_files >= KEY_SCAN_MAX_FILES {
                    *truncated = true;
                    return;
                }
                scan_single_file(root, &path, known_keys, found, scanned_files, false);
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
    ext: Option<&str>,
) -> std::collections::BTreeSet<String> {
    let mut found = std::collections::BTreeSet::new();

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

    extract_env_destructuring_and_interpolation(text, known_keys, ext, &mut found);
    found
}

fn extract_env_destructuring_and_interpolation(
    text: &str,
    known_keys: &std::collections::BTreeSet<String>,
    ext: Option<&str>,
    found: &mut std::collections::BTreeSet<String>,
) {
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

    // Python Pydantic `BaseSettings` fields (e.g. `resend_api_key: str`).
    if ext == Some("py") && text.contains("BaseSettings") && !known_keys.is_empty() {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some((lhs, _)) = trimmed.split_once(':') {
                let upper = lhs.trim().to_ascii_uppercase();
                if known_keys.contains(&upper) {
                    found.insert(upper);
                }
            }
        }
    }

    // Dynamic prefix reads such as `process.env['ETH_NODE_URI_' + network]` or
    // `process.env[`ETH_NODE_URI_${network}`]` or `os.getenv(f"PREFIX_{...}")`.
    if !known_keys.is_empty() {
        extract_dynamic_env_prefixes(text, known_keys, found);
    }

    let is_shell = matches!(ext, Some("sh" | "bash" | "zsh"));
    if !known_keys.is_empty()
        && (text.contains("env") || text.contains("ENV") || text.contains('$'))
    {
        for key in known_keys {
            if found.contains(key) {
                continue;
            }
            let matched = if is_shell {
                contains_shell_var_read(text, key)
            } else {
                contains_whole_token(text, key)
                    && (text.contains(&format!("${key}"))
                        || text.contains(&format!("\"{key}\""))
                        || text.contains(&format!("'{key}'")))
            };
            if matched {
                found.insert(key.clone());
            }
        }
    }
}

fn contains_shell_var_read(text: &str, key: &str) -> bool {
    let dollar = format!("${key}");
    let bytes = text.as_bytes();
    let mut offset = 0_usize;
    while let Some(rel) = text[offset..].find(&dollar) {
        let end = offset + rel + dollar.len();
        let right_ok = end == bytes.len() || {
            let b = bytes[end];
            !(b.is_ascii_alphanumeric() || b == b'_')
        };
        if right_ok {
            return true;
        }
        offset += rel + 1;
    }
    false
}

fn extract_dynamic_env_prefixes(
    text: &str,
    known_keys: &std::collections::BTreeSet<String>,
    found: &mut std::collections::BTreeSet<String>,
) {
    for opener in [
        "process.env[",
        "import.meta.env[",
        "Bun.env[",
        "os.environ[",
        "os.getenv(",
        "Deno.env.get(",
    ] {
        let mut rest = text;
        while let Some(idx) = rest.find(opener) {
            let after = &rest[idx + opener.len()..];
            let trimmed = after.trim_start();
            let trimmed = trimmed.strip_prefix('f').unwrap_or(trimmed);
            if let Some(&quote) = trimmed.as_bytes().first()
                && matches!(quote, b'\'' | b'"' | b'`')
            {
                let body = &trimmed[1..];
                let end = body.bytes().take_while(|&b| is_env_ident_byte(b)).count();
                let prefix = &body[..end];
                let trailing = &body[end..];
                let is_dynamic = (quote == b'`' && trailing.starts_with("${"))
                    || (quote != b'`' && trailing.starts_with('{'))
                    || trailing
                        .strip_prefix(char::from(quote))
                        .is_some_and(|after_q| after_q.trim_start().starts_with('+'));
                if is_dynamic
                    && prefix.len() >= 4
                    && prefix.ends_with('_')
                    && prefix.as_bytes()[0].is_ascii_uppercase()
                {
                    for key in known_keys {
                        if key.starts_with(prefix) {
                            found.insert(key.clone());
                        }
                    }
                }
            }
            rest = after;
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
