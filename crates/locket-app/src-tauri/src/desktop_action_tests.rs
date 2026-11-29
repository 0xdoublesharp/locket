use super::*;
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::time::Duration;
use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
};

#[test]
fn picker_passes_untrusted_text_as_arguments_for_all_modes() {
    let title = "-e \"do shell script\"\nnext line";
    let name = "literal \"quotes\".env";
    let args = picker_arguments(PickerMode::Save, Some(title), Some(name));
    assert_eq!(&args[..5], ["-s", "he", "-e", PICK_PATH_SCRIPT, "--"]);
    assert_eq!(&args[5..], ["save", title, name]);
    assert!(!PICK_PATH_SCRIPT.contains(title));
    assert!(!PICK_PATH_SCRIPT.contains(name));
    assert_eq!(
        &picker_arguments(PickerMode::Directory, None, Some(name))[5..],
        ["directory", "Choose a folder", ""],
    );
    assert_eq!(&picker_arguments(PickerMode::File, None, None)[5..], ["file", "Choose a file", ""]);
}

#[test]
fn picker_preserves_path_and_recognizes_only_the_cancel_error() -> Result<(), String> {
    assert_eq!(
        parse_picker_output(true, b"/Users/example/ a\n b \n", b"")?.as_deref(),
        Some("/Users/example/ a\n b "),
    );
    assert_eq!(parse_picker_output(false, b"", b"0:17: user canceled. (-128)\n")?, None);
    assert!(parse_picker_output(false, b"", b"(-1728)\n").is_err());
    assert!(parse_picker_output(true, b"relative/path\n", b"").is_err());
    assert!(parse_picker_output(true, b"/invalid\xff\n", b"").is_err());
    Ok(())
}

#[test]
fn mcp_snippet_preserves_command_and_arguments() -> Result<(), Box<dyn Error>> {
    let snippet = mcp_config_snippet("/Applications/Locket \"Dev\".app/locket".into())?;
    let parsed: serde_json::Value = serde_json::from_str(&snippet.json)?;
    assert_eq!(
        parsed,
        serde_json::json!({
            "mcpServers": {"locket": {"command": snippet.command, "args": snippet.args}}
        })
    );
    assert_eq!(snippet.args, ["ai", "mcp"]);
    Ok(())
}

#[tokio::test]
async fn plain_copy_rejects_empty_and_over_limit_text_before_opening_the_clipboard() {
    for text in [String::new(), "é".repeat(PLAIN_CLIPBOARD_MAX_BYTES / 2 + 1)] {
        assert_eq!(
            copy_plain_text_with(text, |_| Ok(())).await.err().as_deref(),
            Some("Clipboard text must be between 1 byte and 16 KiB."),
        );
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    root: PathBuf,
    store: PathBuf,
    id: String,
}
impl Fixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("project ' $(nope)");
        fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let id = locket_core::ProjectId::generate()?.to_string();
        fs::write(
            root.join("locket.toml"),
            format!(
                "schema_version = 1\nproject_id = '{id}'\nname = 'Fixture'\ndefault_profile = 'dev'\n[commands.test]\nargv = ['echo', 'test']\n"
            ),
        )?;
        let store = directory.path().join("store.db");
        let mut db = locket_store::Store::open(&store)?;
        db.initialize_schema()?;
        db.insert_project_if_absent(&id, "Stored Fixture", 1)?;
        db.insert_profile_if_absent("lk_prof_fixture", &id, "dev", false, 1)?;
        db.trust_project_root(
            &id,
            &Sha256::digest(root.to_string_lossy().as_bytes()).into(),
            root.to_str(),
            1,
        )?;
        Ok(Self { directory, root, store, id })
    }
}

#[test]
fn trusted_context_reads_actual_profile_and_lists_registered_roots() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let opened = open_project_at(&f.store, &f.root.join("locket.toml"))?;
    assert_eq!(opened.project_id, f.id);
    assert_eq!(opened.project_name, "Stored Fixture");
    assert_eq!(opened.profile_id, "lk_prof_fixture");
    assert_eq!(opened.profile_name, "dev");
    assert_eq!(list_projects_at(&f.store)?, vec![opened]);
    Ok(())
}

#[test]
fn copied_or_changed_project_config_cannot_claim_trusted_root() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let copy = f.directory.path().join("copy");
    fs::create_dir(&copy)?;
    fs::copy(f.root.join("locket.toml"), copy.join("locket.toml"))?;
    assert!(open_project_at(&f.store, &copy).is_err());
    fs::write(
        f.root.join("locket.toml"),
        "schema_version = 1\nproject_id='bad'\nSECRET='do-not-display'\n",
    )?;
    let error = open_project_at(&f.store, &f.root).err().ok_or("expected invalid config")?;
    assert!(!error.contains("do-not-display"));
    Ok(())
}

#[test]
fn init_and_start_have_only_scoped_fixed_arguments() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    assert_eq!(initialize_plan(&f.root)?.args, ["init", "--no-passkey"]);
    let start = start_plan(&f.store, Some(&f.id))?;
    assert_eq!(start.cwd, f.root);
    assert_eq!(start.args, ["agent", "start"]);
    Ok(())
}

#[test]
fn unknown_policy_and_unknown_project_are_rejected() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    assert!(policy_context(&f.store, &f.id, "missing").is_err());
    assert!(policy_context(&f.store, "unknown", "test").is_err());
    assert!(policy_context(&f.store, &f.id, "test").is_ok());
    Ok(())
}

#[test]
fn scan_launch_uses_registered_root_fixed_argv_and_returns_only_launch_metadata()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let cli = f.directory.path().join("trusted-locket");
    let called = std::cell::Cell::new(false);
    let response = scan_project_with(
        &f.store,
        &f.id,
        || Ok(cli.clone()),
        |executable, root, args| {
            called.set(true);
            assert_eq!(executable, cli);
            assert_eq!(root, f.root);
            assert_eq!(args, ["check", "scan", "--require-known"]);
            Ok(())
        },
    )?;
    assert!(called.get());
    assert_eq!(
        serde_json::to_value(response)?,
        serde_json::json!({"launched": true, "command": "locket check scan --require-known"})
    );
    Ok(())
}

#[test]
fn scan_launch_rejects_unknown_untrusted_or_changed_projects_before_resolving_cli()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let resolved = std::cell::Cell::new(false);
    let launched = std::cell::Cell::new(false);
    for state in ["unknown", "untrusted", "changed"] {
        if state == "untrusted" {
            Store::open(&f.store)?.untrust_project_root(&f.id, &root_hash(&f.root))?;
        } else if state == "changed" {
            Store::open(&f.store)?.trust_project_root(
                &f.id,
                &root_hash(&f.root),
                f.root.to_str(),
                2,
            )?;
            fs::write(f.root.join("locket.toml"), "schema_version = 1\nproject_id = 'changed'\n")?;
        }
        let result = scan_project_with(
            &f.store,
            if state == "unknown" { "unknown" } else { &f.id },
            || {
                resolved.set(true);
                Ok(f.root.join("unused-cli"))
            },
            |_, _, _| {
                launched.set(true);
                Ok(())
            },
        );
        assert!(result.is_err());
        assert!(!resolved.get());
        assert!(!launched.get());
    }
    Ok(())
}

#[test]
fn scan_launch_failures_never_return_success() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let launched = std::cell::Cell::new(false);
    let missing_cli = scan_project_with(
        &f.store,
        &f.id,
        || Err("CLI unavailable".into()),
        |_, _, _| {
            launched.set(true);
            Ok(())
        },
    );
    assert_eq!(missing_cli.err().as_deref(), Some("CLI unavailable"));
    assert!(!launched.get());
    let failed_terminal = scan_project_with(
        &f.store,
        &f.id,
        || Ok(f.root.join("unused-cli")),
        |_, _, _| Err("Terminal refused to open".into()),
    );
    assert_eq!(failed_terminal.err().as_deref(), Some("Terminal refused to open"));
    Ok(())
}

#[cfg(unix)]
fn executable(directory: &Path, body: &str) -> Result<PathBuf, Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let file = directory.join("fake-locket");
    fs::write(&file, format!("#!/bin/sh\n{body}\n"))?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o700))?;
    Ok(file)
}

#[test]
#[cfg(unix)]
fn fake_cli_receives_argv_cwd_and_json_stdin_without_returning_secret_output()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let cli = executable(
        &f.root,
        "pwd > cwd; printf '%s\\n' \"$@\" > args; cat > input; echo 'SECRET=private'; echo 'SECRET=private' >&2",
    )?;
    let plan = CliPlan {
        cwd: f.root.clone(),
        args: vec!["policy".into(), "apply".into()],
        input: Some(b"{\"safe\":true}".to_vec()),
    };
    execute_cli(&cli, &plan, Duration::from_secs(2))?;
    assert_eq!(fs::read_to_string(f.root.join("args"))?, "policy\napply\n");
    assert_eq!(fs::read_to_string(f.root.join("input"))?, "{\"safe\":true}");
    assert_eq!(fs::read_to_string(f.root.join("cwd"))?.trim(), f.root.to_str().ok_or("utf8")?);
    Ok(())
}

#[test]
#[cfg(unix)]
fn runner_rejects_exit_failure_and_kills_timed_out_child() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let plan = CliPlan { cwd: f.root.clone(), args: vec!["import".into()], input: None };
    let cli = executable(&f.root, "echo 'private-value' >&2; exit 7")?;
    let error = execute_cli(&cli, &plan, Duration::from_secs(2)).err().ok_or("expected failure")?;
    assert!(error.contains("7"));
    assert!(!error.contains("private-value"));
    assert!(error.contains("matching CLI release"));
    let cli = executable(&f.root, "exec sleep 5")?;
    let started = std::time::Instant::now();
    assert!(execute_cli(&cli, &plan, Duration::from_millis(50)).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
    Ok(())
}

#[test]
fn cli_lookup_requires_executable_and_prefers_bundled_candidate() -> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let invalid = f.root.join("invalid");
    fs::write(&invalid, "invalid")?;
    assert!(find_cli_from(std::slice::from_ref(&invalid), None).is_err());
    #[cfg(unix)]
    {
        let valid = executable(&f.root, "exit 0")?;
        assert_eq!(find_cli_from(&[invalid, valid.clone()], None)?, valid);
    }
    Ok(())
}

#[test]
fn absent_store_listing_does_not_create_store() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("missing.db");
    assert!(list_projects_at(&path)?.is_empty());
    assert!(!path.exists());
    Ok(())
}
#[test]
fn terminal_script_quotes_adversarial_paths_and_policy() {
    let script = terminal_script(
        Path::new("/bin/locket '$(touch nope)'"),
        Path::new("/project/a'b\n$(oops)"),
        &["run", "test' ; touch nope"],
    );
    assert!(script.contains("'/project/a'\\''b\n$(oops)'"));
    assert!(script.contains("'test'\\'' ; touch nope'"));
    assert!(script.contains("rm -- \"$0\""));
}

#[test]
fn terminal_commands_pin_only_the_dev_instance() {
    let (cli, root) = (Path::new("/bin/locket"), Path::new("/project"));
    for args in [&["run", "dev"][..], &["check", "scan", "--require-known"][..]] {
        let dev = terminal_command_script_for(LocketInstance::Dev, cli, root, args);
        assert!(dev.starts_with("export LOCKET_INSTANCE='dev'\n"));
        let installed = terminal_command_script_for(LocketInstance::Installed, cli, root, args);
        assert!(!installed.contains("LOCKET_INSTANCE"));
    }
    let dev = posix_terminal_command_for(LocketInstance::Dev, cli, root, &["run", "dev"]);
    assert_eq!(dev[..2], ["/usr/bin/env".into(), std::ffi::OsString::from("LOCKET_INSTANCE=dev")]);
    let installed =
        posix_terminal_command_for(LocketInstance::Installed, cli, root, &["run", "dev"]);
    assert_eq!(installed, ["/bin/locket", "run", "dev"].map(std::ffi::OsString::from));
}

#[test]
#[cfg(unix)]
fn dev_terminal_launcher_reaches_cli_with_dev_instance_without_inherited_env()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let cli = executable(&f.root, "printf '%s' \"$LOCKET_INSTANCE\" > terminal-instance")?;
    let launcher = write_terminal_launcher(&cli, &f.root, &["run", "dev"])?;
    let result = Command::new("/bin/sh").arg(launcher.path()).env_clear().status()?;
    assert!(result.success());
    assert_eq!(fs::read_to_string(f.root.join("terminal-instance"))?, "dev");
    Ok(())
}

#[test]
fn scoped_status_preserves_agent_lock_state_and_only_enriches_verified_context()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let context = open_project_at(&f.store, &f.root)?;
    let mut status = locket_agent::StatusPayload::locked("test");
    status.project_id = Some(f.id.clone());
    let status = scoped_status(status, &context)?;
    assert_eq!(status.profile_name.as_deref(), Some("dev"));
    assert_eq!(status.lock_state, locket_agent::LockState::Locked);
    assert!(status.unlock_ttl_seconds.is_none());
    let other = locket_agent::StatusPayload::locked("test");
    assert!(scoped_status(other, &context).is_err());
    Ok(())
}

#[test]
fn windows_terminal_receives_only_encoded_untrusted_content() -> Result<(), Box<dyn Error>> {
    let args = windows_terminal_args(
        Path::new("C:\\cli'; write-host nope\\locket.exe"),
        Path::new("C:\\root; ' $(oops)"),
        &["run", "task'; write-host nope"],
    );
    assert!(args.iter().any(|arg| arg == "-EncodedCommand"));
    assert!(!args.iter().any(|arg| arg.contains("write-host") || arg.contains("oops")));
    let encoded = args.last().ok_or("encoded command")?;
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD.decode(encoded)?;
    let units: Vec<_> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let command = String::from_utf16(&units)?;
    assert!(command.contains("Set-Location -LiteralPath 'C:\\root; '' $(oops)'"));
    assert!(command.contains("'task''; write-host nope'"));
    assert!(command.starts_with("$env:LOCKET_INSTANCE = 'dev'; Set-Location"));
    Ok(())
}

#[test]
#[cfg(unix)]
fn terminal_script_reaches_only_fake_cli_with_literal_arguments() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    let cli = executable(&f.root, "printf '%s\\n' \"$@\" > terminal-args; pwd > terminal-cwd")?;
    let policy = "test' ; $(touch unintended)";
    let launcher = write_terminal_launcher(&cli, &f.root, &["run", policy])?;
    assert_eq!(fs::metadata(launcher.path())?.permissions().mode() & 0o777, 0o700);
    let result = Command::new("/bin/sh").arg(launcher.path()).status()?;
    assert!(result.success());
    assert!(!launcher.path().exists());
    assert_eq!(fs::read_to_string(f.root.join("terminal-args"))?, format!("run\n{policy}\n"));
    assert!(!f.root.join("unintended").exists());
    Ok(())
}

#[test]
fn scan_terminal_script_quotes_hostile_paths_and_keeps_fixed_arguments() {
    let script = terminal_script(
        Path::new("/bin/locket '$(touch nope)'"),
        Path::new("/project/a'b\n$(oops); `oops`"),
        &["check", "scan", "--require-known"],
    );
    assert!(script.starts_with(
        "#!/bin/sh\n/bin/rm -- \"$0\"\nexport LOCKET_INSTANCE='dev'\ncd -- '/project/a'\\''b\n$(oops); `oops`' && '/bin/locket '\\''$(touch nope)'\\''' 'check' 'scan' '--require-known'\n"
    ));
}

#[test]
#[cfg(unix)]
fn scan_terminal_launcher_passes_only_fixed_argv_in_hostile_cwd() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new()?;
    let root = f.root.join("scan' $(touch unintended); `touch injected`\n");
    fs::create_dir(&root)?;
    let cli = executable(&root, "printf '%s\\n' \"$@\" > scan-args; pwd -P > scan-cwd")?;
    let launcher = write_terminal_launcher(&cli, &root, &["check", "scan", "--require-known"])?;
    assert_eq!(fs::metadata(launcher.path())?.permissions().mode() & 0o777, 0o700);
    let result = Command::new("/bin/sh")
        .arg(launcher.path())
        .current_dir(&f.root)
        .stdin(Stdio::null())
        .status()?;
    assert!(result.success());
    assert!(!launcher.path().exists());
    assert_eq!(fs::read_to_string(root.join("scan-args"))?, "check\nscan\n--require-known\n");
    assert_eq!(fs::read_to_string(root.join("scan-cwd"))?, format!("{}\n", root.display()));
    for directory in [&f.root, &root] {
        assert!(!directory.join("unintended").exists());
        assert!(!directory.join("injected").exists());
    }
    Ok(())
}

#[test]
#[cfg(unix)]
fn scan_terminal_keeps_results_until_dismissed_and_preserves_exit_status()
-> Result<(), Box<dyn Error>> {
    use std::io::{BufRead, BufReader};
    for (exit_code, linux) in [(0, false), (69, false), (0, true), (69, true)] {
        let f = Fixture::new()?;
        let cli =
            executable(&f.root, &format!("printf 'scan fixture result\\n'; exit {exit_code}"))?;
        let launcher =
            write_terminal_launcher(&cli, &f.root, &["check", "scan", "--require-known"])?;
        let argv = if linux {
            posix_terminal_command(&cli, &f.root, &["check", "scan", "--require-known"])
        } else {
            vec!["/bin/sh".into(), launcher.path().as_os_str().to_owned()]
        };
        let mut child = Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = BufReader::new(child.stdout.take().ok_or("child output")?);
        let mut line = String::new();
        output.read_line(&mut line)?;
        assert_eq!(line, "scan fixture result\n");
        line.clear();
        output.read_line(&mut line)?;
        if line == "\n" {
            line.clear();
            output.read_line(&mut line)?;
        }
        assert!(line.contains("Press Enter to close"), "scan exited without a dismissal prompt");
        assert!(child.try_wait()?.is_none(), "results window must remain open");
        child.stdin.take().ok_or("child input")?.write_all(b"\n")?;
        assert_eq!(child.wait()?.code(), Some(exit_code));
    }
    Ok(())
}

#[test]
fn scan_windows_terminal_encodes_paths_and_fixed_argv() -> Result<(), Box<dyn Error>> {
    use base64::Engine as _;
    let args = windows_terminal_args(
        Path::new("C:\\cli'; write-host nope\\locket.exe"),
        Path::new("C:\\root; ' $(oops)\n`oops`"),
        &["check", "scan", "--require-known"],
    );
    assert_eq!(
        &args[..args.len() - 1],
        ["-w", "new", "new-tab", "powershell.exe", "-NoProfile", "-NoExit", "-EncodedCommand"]
    );
    let bytes =
        base64::engine::general_purpose::STANDARD.decode(args.last().ok_or("encoded command")?)?;
    let units: Vec<_> =
        bytes.as_chunks::<2>().0.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    assert_eq!(
        String::from_utf16(&units)?,
        "$env:LOCKET_INSTANCE = 'dev'; Set-Location -LiteralPath 'C:\\root; '' $(oops)\n`oops`' -ErrorAction Stop; & 'C:\\cli''; write-host nope\\locket.exe' 'check' 'scan' '--require-known'; $scanExit = $LASTEXITCODE; Read-Host \"Scan finished (exit $scanExit). Press Enter to close\" | Out-Null; exit $scanExit"
    );
    Ok(())
}

#[test]
fn duplicate_trusted_roots_require_selection_and_respect_selected_clone()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let other = f.directory.path().join("another clone");
    fs::create_dir(&other)?;
    let other = other.canonicalize()?;
    fs::copy(f.root.join("locket.toml"), other.join("locket.toml"))?;
    let store = Store::open(&f.store)?;
    store.trust_project_root(&f.id, &root_hash(&other), other.to_str(), 2)?;
    assert!(project_context_with_selection(&f.store, &f.id, None).is_err());
    let selected = open_project_at(&f.store, &f.root)?;
    assert_eq!(
        project_context_with_selection(&f.store, &f.id, Some(&selected))?.root,
        selected.root
    );
    Ok(())
}

#[tokio::test]
#[cfg(unix)]
async fn status_bridge_sends_selected_project_to_fake_agent_and_preserves_real_ttl()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let f = Fixture::new()?;
    let context = open_project_at(&f.store, &f.root)?;
    let socket = f.directory.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let id = f.id.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let length = stream.read_u32_le().await?;
        let mut bytes = vec![0; length as usize];
        stream.read_exact(&mut bytes).await?;
        let request: locket_agent::RequestEnvelope = serde_json::from_slice(&bytes)?;
        assert_eq!(request.payload["project_id"], id);
        let mut status = locket_agent::StatusPayload::locked("fake");
        status.project_id = Some(id);
        status.lock_state = locket_agent::LockState::Unlocked;
        status.unlock_ttl_seconds = Some(37);
        let response = locket_agent::ResponseEnvelope::Success(locket_agent::SuccessEnvelope::new(
            request.id.clone(),
            serde_json::to_value(status)?,
        ));
        let frame = locket_agent::encode_frame(&response, locket_agent::DEFAULT_MAX_MESSAGE_SIZE)?;
        stream.write_all(&frame).await?;
        Ok::<_, Box<dyn Error + Send + Sync>>(())
    });
    let result = fetch_context_status(&socket, &context).await;
    server.await?.map_err(|error| error.to_string())?;
    let status = result?;
    assert_eq!(status.profile_name.as_deref(), Some("dev"));
    assert_eq!(status.project_id.as_deref(), Some(f.id.as_str()));
    assert_eq!(status.unlock_ttl_seconds, Some(37));
    assert_eq!(status.lock_state, locket_agent::LockState::Unlocked);
    Ok(())
}

#[test]
fn selected_context_refresh_reads_actual_default_profile_after_switch() -> Result<(), Box<dyn Error>>
{
    let f = Fixture::new()?;
    let selected = open_project_at(&f.store, &f.root)?;
    let store = Store::open(&f.store)?;
    store.insert_profile_if_absent("lk_prof_other", &f.id, "prod", true, 2)?;
    let config = f.root.join("locket.toml");
    let source =
        fs::read_to_string(&config)?.replace("default_profile = 'dev'", "default_profile = 'prod'");
    fs::write(config, source)?;
    let refreshed = project_context_with_selection(&f.store, &f.id, Some(&selected))?;
    assert_eq!(refreshed.profile_name, "prod");
    assert_eq!(refreshed.profile_id, "lk_prof_other");
    Ok(())
}

#[test]
fn init_rejects_child_of_existing_or_partial_project_before_cli_invocation()
-> Result<(), Box<dyn Error>> {
    let f = Fixture::new()?;
    let child = f.root.join("child");
    fs::create_dir(&child)?;
    let error = initialize_plan(&child).err().ok_or("expected ancestor rejection")?;
    assert!(error.contains("parent"));
    fs::write(f.root.join("locket.toml"), "partial malformed config")?;
    assert!(initialize_plan(&child).is_err());
    Ok(())
}

#[test]
fn cli_failures_do_not_redirect_agent_mutations_to_a_terminal() {
    let error = cli_failure_guidance("init", "exit status: 7");
    assert!(error.contains("matching CLI release"));
    assert!(!error.contains("locket import"));
    assert!(!error.contains("policy apply"));
    assert!(!error.contains("passphrase"));
}

#[cfg(unix)]
#[test]
fn bundled_cli_version_is_checked_and_bounded() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new()?;
    let cli = fixture.root.join("version-cli");
    for (output, valid) in [
        (format!("locket {}", env!("CARGO_PKG_VERSION")), true),
        ("locket 99.0.0".into(), false),
        ("untrusted output".into(), false),
    ] {
        fs::write(&cli, format!("#!/bin/sh\nprintf '%s\\n' '{}'\n", output))?;
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o700))?;
        assert_eq!(verify_cli_version(&cli, Duration::from_secs(1)).is_ok(), valid);
    }
    fs::write(&cli, "#!/bin/sh\nexec sleep 10\n")?;
    assert!(verify_cli_version(&cli, Duration::from_millis(20)).is_err());
    Ok(())
}

#[test]
fn readiness_uses_only_contract_and_inventory_metadata() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let path = fixture.root.join("locket.toml");
    let text = fs::read_to_string(&path)?.replace(
        "argv = ['echo', 'test']",
        "argv = ['echo', 'test']\nrequired_secrets=['TOKEN','PUBLIC_URL']",
    );
    fs::write(
        &path,
        format!(
            "{text}\n[variables.TOKEN]\ndescription='service token'\nsetup_hint='Get a development token'\n[variables.PUBLIC_URL]\nclassification='public'\ndefault='https://canary-do-not-return.invalid'\n"
        ),
    )?;
    let request = DesktopReadinessRequest {
        project_id: fixture.id.clone(),
        policy_name: Some("test".into()),
    };
    let result = variable_readiness_at(&fixture.store, &request)?;
    let serialized = serde_json::to_value(result)?;
    assert_eq!(serialized["profile_id"], "lk_prof_fixture");
    let rows = serialized["policies"][0]["rows"].as_array().ok_or("rows")?;
    assert_eq!(rows.iter().find(|row| row["name"] == "TOKEN").ok_or("TOKEN")?["state"], "missing");
    assert!(!serialized.to_string().contains("canary-do-not-return"));
    assert!(!serialized.to_string().contains("https://"));
    assert!(serialized.to_string().contains("public-default"));
    Ok(())
}

#[tokio::test]
async fn native_grant_rejects_profile_name_before_connecting() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let result: Result<serde_json::Value, _> = invoke_granted(
        locket_agent::AgentMethod::SetSecret,
        locket_agent::GrantAction::SetSecret,
        serde_json::json!({}),
        &fixture.store,
        &fixture.id,
        "dev",
    )
    .await;
    assert!(matches!(result, Err(super::super::AgentClientError::Protocol { .. })));
    Ok(())
}

#[tokio::test]
#[cfg(unix)]
async fn native_action_grants_use_actual_process_and_are_revoked() -> Result<(), Box<dyn Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let socket = fixture.directory.path().join("grant.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let expected = native_binding()?;
    let id = fixture.id.clone();
    let server = tokio::spawn(async move {
        for kind in ["RequestGrant", "SetSecret", "RevokeGrant"] {
            let (mut stream, _) = listener.accept().await?;
            let length = stream.read_u32_le().await?;
            let mut bytes = vec![0; length as usize];
            stream.read_exact(&mut bytes).await?;
            let request: locket_agent::RequestEnvelope = serde_json::from_slice(&bytes)?;
            assert_eq!(request.kind, kind);
            if kind != "RevokeGrant" {
                assert_eq!(request.payload["project_id"], id);
                assert_eq!(request.payload["profile_id"], "lk_prof_fixture");
                assert_eq!(request.payload["binding"], serde_json::to_value(&expected)?);
            }
            if kind == "RequestGrant" {
                assert_eq!(request.payload["action"], "SetSecret");
            } else {
                assert_eq!(request.payload["grant_id"], "native-grant");
            }
            let value = if kind == "RequestGrant" {
                serde_json::json!({"grant_id":"native-grant"})
            } else {
                serde_json::json!({"metadata_only":true})
            };
            let response = locket_agent::ResponseEnvelope::Success(
                locket_agent::SuccessEnvelope::new(request.id.clone(), value),
            );
            stream
                .write_all(&locket_agent::encode_frame(
                    &response,
                    locket_agent::DEFAULT_MAX_MESSAGE_SIZE,
                )?)
                .await?;
        }
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });
    let result:serde_json::Value=invoke_granted_at(&socket,locket_agent::AgentMethod::SetSecret,locket_agent::GrantAction::SetSecret,serde_json::json!({"project_id":fixture.id,"profile_id":"lk_prof_fixture","binding":{"pid":0},"grant_id":"forged"}),&fixture.store,&context).await?;
    assert_eq!(result["metadata_only"], true);
    server.await?.map_err(|error| error.to_string())?;
    Ok(())
}

#[test]
fn denied_policy_readiness_does_not_hide_an_available_policy() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    fs::write(
        fixture.root.join("locket.toml"),
        format!(
            "schema_version=1\nproject_id='{}'\nname='fixture'\ndefault_profile='dev'\n[commands.allowed]\nargv=['echo']\nrequired_secrets=['CONFIG']\n[commands.denied]\nargv=['echo']\nrequired_secrets=['CONFIG']\n[variables.CONFIG]\nclassification='public'\ndefault='canary-public-default'\n[secrets.CONFIG]\nallow_commands=['allowed']\nallow_paths=['.']\n",
            fixture.id
        ),
    )?;
    let request = DesktopReadinessRequest { project_id: fixture.id.clone(), policy_name: None };
    let result = serde_json::to_value(variable_readiness_at(&fixture.store, &request)?)?;
    let policies = result["policies"].as_array().ok_or("policies")?;
    let denied =
        policies.iter().find(|policy| policy["policy_name"] == "denied").ok_or("denied")?;
    assert_eq!(denied["rows"], serde_json::json!([]));
    assert!(denied["error"].is_string());
    let allowed =
        policies.iter().find(|policy| policy["policy_name"] == "allowed").ok_or("allowed")?;
    assert!(allowed.get("error").is_none_or(serde_json::Value::is_null));
    assert_eq!(allowed["rows"][0]["state"], "ready");
    assert!(!result.to_string().contains("canary-public-default"));
    Ok(())
}

#[tokio::test]
#[cfg(unix)]
async fn desktop_backup_mints_required_grants_and_forwards_dangerous_confirmation()
-> Result<(), Box<dyn Error>> {
    use locket_agent::{AgentMethod, ResponseEnvelope};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let export: locket_agent::ExportBundleRequest = serde_json::from_value(serde_json::json!({
        "project_id": fixture.id, "profile_id": context.profile_id,
        "recipient_descriptor": "test", "scope": "all-profiles",
        "include_audit": false, "confirm_dangerous": true,
    }))?;
    let import: locket_agent::ImportBundleRequest = serde_json::from_value(serde_json::json!({
        "project_id": fixture.id, "bundle_path": "fixture.locket", "include_audit": false,
        "conflict_mode": "accept-incoming", "confirm_dangerous": true,
    }))?;
    let state = locket_agent::AgentSocketState::locked("desktop-test");
    for (method, payload) in [
        (AgentMethod::ExportBundle, serde_json::to_value(&export)?),
        (AgentMethod::ImportBundle, serde_json::to_value(&import)?),
    ] {
        let request = locket_agent::RequestEnvelope::new("without-grant", method, payload);
        assert!(matches!(locket_agent::dispatch(&request, &state).await,
            ResponseEnvelope::Error(error) if error.error == "GrantRequired"));
    }

    let socket = fixture.directory.path().join("backup.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let binding = serde_json::to_value(native_binding()?)?;
    let server = tokio::spawn(async move {
        for (kind, action) in [("ExportBundle", "Export"), ("ImportBundle", "ImportDotenv")] {
            for expected in ["RequestGrant", kind, "RevokeGrant"] {
                let (mut stream, _) = listener.accept().await?;
                let length = stream.read_u32_le().await?;
                let mut bytes = vec![0; length as usize];
                stream.read_exact(&mut bytes).await?;
                let request: locket_agent::RequestEnvelope = serde_json::from_slice(&bytes)?;
                assert_eq!(request.kind, expected);
                let payload = if expected == "RequestGrant" {
                    assert_eq!(request.payload["action"], action);
                    assert_eq!(request.payload["confirm_dangerous"], true);
                    assert_eq!(
                        request.payload["profile_id"],
                        locket_agent::BUNDLE_PROJECT_GRANT_SCOPE
                    );
                    assert_eq!(request.payload["ttl_seconds"], 30);
                    assert_eq!(request.payload["binding"], binding);
                    serde_json::json!({"grant_id": "native-backup-grant"})
                } else {
                    assert_eq!(request.payload["grant_id"], "native-backup-grant");
                    if expected == kind {
                        assert_eq!(request.payload["binding"], binding);
                        assert_eq!(request.payload["confirm_dangerous"], true);
                    }
                    serde_json::json!({"status": "completed"})
                };
                let response = ResponseEnvelope::Success(locket_agent::SuccessEnvelope::new(
                    request.id.clone(),
                    payload,
                ));
                stream
                    .write_all(&locket_agent::encode_frame(
                        &response,
                        locket_agent::DEFAULT_MAX_MESSAGE_SIZE,
                    )?)
                    .await?;
            }
        }
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });
    let exported: serde_json::Value = invoke_granted_at(
        &socket,
        AgentMethod::ExportBundle,
        locket_agent::GrantAction::Export,
        export,
        &fixture.store,
        &context,
    )
    .await?;
    let imported: serde_json::Value = invoke_granted_at(
        &socket,
        AgentMethod::ImportBundle,
        locket_agent::GrantAction::ImportDotenv,
        import,
        &fixture.store,
        &context,
    )
    .await?;
    assert_eq!(exported["status"], "completed");
    assert_eq!(imported["status"], "completed");
    server.await?.map_err(|error| error.to_string())?;
    Ok(())
}

#[test]
fn readiness_scope_and_acl_use_verified_command_directory() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let cwd = fixture.root.join("services/api");
    fs::create_dir_all(&cwd)?;
    Store::open(&fixture.store)?.insert_profile_if_absent(
        "lk_prof_scoped",
        &fixture.id,
        "scoped",
        false,
        1,
    )?;
    let path = fixture.root.join("locket.toml");
    let text = fs::read_to_string(&path)?;
    fs::write(
        &path,
        format!(
            "{text}\n[paths.services]\nprofile='scoped'\nrequired_secrets=['NESTED']\noptional_secrets=['OPTIONAL']\n[secrets.NESTED]\nallow_commands=['test']\nallow_paths=['services/**']\n"
        ),
    )?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let request = DesktopReadinessRequest {
        project_id: fixture.id.clone(),
        policy_name: Some("test".into()),
    };
    let nested = serde_json::to_value(variable_readiness_for_context(
        &fixture.store,
        &request,
        &context,
        &cwd,
    )?)?;
    assert_eq!(nested["policies"][0]["profile_id"], "lk_prof_scoped");
    assert_eq!(nested["policies"][0]["rows"][0]["name"], "NESTED");
    assert_eq!(nested["policies"][0]["rows"][1]["name"], "OPTIONAL");
    assert_eq!(nested["policies"][0]["rows"][1]["required"], false);
    assert!(nested["policies"][0].get("error").is_none());
    let root = serde_json::to_value(variable_readiness_at(&fixture.store, &request)?)?;
    assert_eq!(root["policies"][0]["profile_id"], "lk_prof_fixture");
    assert_eq!(root["policies"][0]["rows"], serde_json::json!([]));
    let outside = fixture.directory.path().join("outside");
    fs::create_dir(&outside)?;
    assert!(variable_readiness_for_context(&fixture.store, &request, &context, &outside).is_err());
    Ok(())
}

#[test]
fn team_sync_request_debug_redacts_transport_credentials() -> Result<(), Box<dyn Error>> {
    use serde_json::json;
    for transport in [
        json!({
            "kind":"s3","bucket":"fixture","region":"auto","credential_mode":"vault",
            "access_key_id":"fixture-access-id","secret_access_key":"fixture-secret-key",
            "session_token":"fixture-session-token",
        }),
        json!({
            "kind":"webdav","url":"https://webdav.example.test/team","credential_mode":"vault",
            "auth_kind":"bearer","secret":"fixture-bearer-token",
        }),
    ] {
        let request = json!({"project_id":"fixture-project","transport":transport});
        let configure: DesktopTeamSyncConfigureRequest = serde_json::from_value(request.clone())?;
        let test_remote: DesktopTeamSyncTestRemoteRequest = serde_json::from_value(request)?;
        for debug in [format!("{configure:?}"), format!("{test_remote:?}")] {
            for credential in [
                "fixture-access-id",
                "fixture-secret-key",
                "fixture-session-token",
                "fixture-bearer-token",
            ] {
                assert!(!debug.contains(credential));
            }
            assert!(debug.contains("[redacted]"));
        }
    }
    Ok(())
}

#[test]
fn pending_profile_payload_pins_native_scope_and_rejects_webview_authority_fields()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let payload = pending_reconcile_payload(
        &context,
        &fixture.store,
        "incoming-profile".into(),
        locket_agent::TeamSyncAction::RenameProfile {
            local_profile_id: "local-profile".into(),
            new_name: "preserved-local".into(),
        },
    )?;
    assert_eq!(payload["project_id"], fixture.id);
    assert_eq!(payload["profile_id"], "lk_prof_fixture");
    assert_eq!(payload["store_path"], serde_json::to_value(&fixture.store)?);
    assert_eq!(payload["incoming_profile_id"], "incoming-profile");
    assert_eq!(
        payload["action"],
        serde_json::json!({"kind":"rename_profile","local_profile_id":"local-profile","new_name":"preserved-local"})
    );
    assert!(payload["grant_id"].is_null());
    assert!(payload["binding"].is_null());
    assert!(serde_json::from_value::<DesktopRenameProfileRequest>(serde_json::json!({"project_id":fixture.id,"incoming_profile_id":"incoming","local_profile_id":"local","new_name":"name","store_path":"forged"})).is_err());
    assert!(serde_json::from_value::<DesktopPreserveOverrideRequest>(serde_json::json!({"project_id":fixture.id,"incoming_profile_id":"incoming","local_secret_id":"local","value":"not-accepted"})).is_err());
    Ok(())
}

#[tokio::test]
#[cfg(unix)]
async fn reconcile_and_clear_use_team_sync_grants_and_return_status_metadata()
-> Result<(), Box<dyn Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let socket = fixture.directory.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let expected = native_binding()?;
    let id = fixture.id.clone();
    let server = tokio::spawn(async move {
        for (kind, confirmed) in [
            ("RequestGrant", false),
            ("TeamSyncReconcile", false),
            ("RevokeGrant", false),
            ("RequestGrant", true),
            ("team_sync.clear", true),
            ("RevokeGrant", true),
        ] {
            let (mut stream, _) = listener.accept().await?;
            let length = stream.read_u32_le().await?;
            let mut bytes = vec![0; length as usize];
            stream.read_exact(&mut bytes).await?;
            let request: locket_agent::RequestEnvelope = serde_json::from_slice(&bytes)?;
            assert_eq!(request.kind, kind);
            if kind != "RevokeGrant" {
                assert_eq!(request.payload["project_id"], id);
                assert_eq!(request.payload["profile_id"], "lk_prof_fixture");
                assert_eq!(request.payload["binding"], serde_json::to_value(&expected)?);
            }
            let value = if kind == "RequestGrant" {
                assert_eq!(request.payload["action"], "TeamSync");
                assert_eq!(request.payload["confirm_dangerous"], confirmed);
                serde_json::json!({"grant_id":"team-grant"})
            } else {
                assert_eq!(request.payload["grant_id"], "team-grant");
                if kind == "TeamSyncReconcile" {
                    assert_eq!(request.payload["incoming_profile_id"], "incoming-profile");
                    assert_eq!(
                        request.payload["action"],
                        serde_json::json!({"kind":"preserve_override","local_secret_id":"local-secret"})
                    );
                    assert!(request.payload.get("value").is_none());
                }
                if kind == "team_sync.clear" {
                    assert_eq!(request.payload.as_object().map(serde_json::Map::len), Some(5));
                }
                serde_json::to_value(locket_agent::team_sync::SyncStatus {
                    epoch: 3,
                    owner_fingerprint: Some("fixture-owner".into()),
                    ..Default::default()
                })?
            };
            let response = locket_agent::ResponseEnvelope::Success(
                locket_agent::SuccessEnvelope::new(request.id.clone(), value),
            );
            stream
                .write_all(&locket_agent::encode_frame(
                    &response,
                    locket_agent::DEFAULT_MAX_MESSAGE_SIZE,
                )?)
                .await?;
        }
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });
    let payload = pending_reconcile_payload(
        &context,
        &fixture.store,
        "incoming-profile".into(),
        locket_agent::TeamSyncAction::PreserveOverride { local_secret_id: "local-secret".into() },
    )?;
    let result: locket_agent::team_sync::SyncStatus = invoke_granted_at(
        &socket,
        locket_agent::AgentMethod::TeamSyncReconcile,
        locket_agent::GrantAction::TeamSync,
        payload,
        &fixture.store,
        &context,
    )
    .await?;
    assert_eq!(result.applied, 0);
    assert!(serde_json::to_value(result)?.get("value").is_none());

    assert!(Store::open(&fixture.store)?.set_profile_dangerous(&fixture.id, "dev", true)?);
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let mut payload = serde_json::to_value(team_sync_scope(&context, &fixture.store))?;
    let rejected = invoke_granted_at::<serde_json::Value>(
        &socket,
        locket_agent::AgentMethod::TeamSyncClear,
        locket_agent::GrantAction::TeamSync,
        payload.clone(),
        &fixture.store,
        &context,
    )
    .await;
    assert!(
        matches!(rejected, Err(AgentClientError::Rejected { code, .. }) if code == "ConfirmationFailed")
    );
    payload["confirm_dangerous_profile"] = serde_json::json!("dev");
    let result: locket_agent::team_sync::SyncStatus = invoke_granted_at(
        &socket,
        locket_agent::AgentMethod::TeamSyncClear,
        locket_agent::GrantAction::TeamSync,
        payload,
        &fixture.store,
        &context,
    )
    .await?;
    assert_eq!(result.epoch, 3);
    assert_eq!(result.owner_fingerprint.as_deref(), Some("fixture-owner"));
    assert!(result.remote_target.is_none());
    server.await?.map_err(|error| error.to_string())?;
    Ok(())
}

#[test]
fn shared_vault_lists_first_refreshes_without_folder_and_guards_folder_actions()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let shared_id = "lk_proj_shared_test0000000000000000";
    {
        let db = locket_store::Store::open(&fixture.store)?;
        db.insert_project_if_absent(shared_id, "@shared", 2)?;
        db.insert_profile_if_absent("lk_prof_shared_default", shared_id, "default", false, 2)?;
    }

    let opened = open_shared_vault_at(&fixture.store, None, || Err("Unexpected init".into()))?;
    assert_eq!(opened.project_id, shared_id);
    assert_eq!(opened.project_name, "@shared");
    assert_eq!(opened.profile_id, "lk_prof_shared_default");
    assert_eq!(opened.profile_name, "default");
    assert!(opened.is_shared);
    assert!(opened.root.is_empty());

    let listed = list_projects_at(&fixture.store)?;
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0], opened);
    assert_eq!(listed[1].project_id, fixture.id);
    assert!(!listed[1].is_shared);

    assert_eq!(refresh_context_at(&fixture.store, &opened)?, opened);
    assert_eq!(project_context_with_selection(&fixture.store, shared_id, Some(&opened))?, opened);

    let readiness = variable_readiness_at(
        &fixture.store,
        &DesktopReadinessRequest { project_id: shared_id.into(), policy_name: None },
    )?;
    assert!(readiness.policies.is_empty());
    assert_eq!(readiness.project_id, shared_id);
    assert_eq!(readiness.profile_id, opened.profile_id);

    let start = start_plan(&fixture.store, Some(shared_id))?;
    assert_eq!(start.cwd, application_directory()?);
    assert_eq!(start.args, ["agent", "start"]);
    assert!(start.input.is_none());
    assert_eq!(
        project_config_path(&fixture.store, shared_id).err().as_deref(),
        Some("Environments require a connected project folder with locket.toml.")
    );
    assert_eq!(
        policy_context(&fixture.store, shared_id, "test").err().as_deref(),
        Some("Commands require a connected project folder with locket.toml.")
    );
    assert_eq!(
        save_policy_payload(&fixture.store, &opened, serde_json::json!({"project_id": shared_id}))
            .err()
            .as_deref(),
        Some("Saving commands requires a connected project folder with locket.toml.")
    );
    assert_eq!(
        scan_project_with(
            &fixture.store,
            shared_id,
            || Err("Unexpected CLI resolution".into()),
            |_, _, _| Err("Unexpected launch".into()),
        )
        .err()
        .as_deref(),
        Some("Scanning requires a connected project folder with locket.toml.")
    );

    let db = Store::open(&fixture.store)?;
    db.trust_project_root(shared_id, &root_hash(&fixture.root), fixture.root.to_str(), 2)?;
    fs::write(
        fixture.root.join("locket.toml"),
        format!(
            "schema_version = 1\nproject_id = '{shared_id}'\nname = '@shared'\ndefault_profile = 'default'\n"
        ),
    )?;
    assert_eq!(
        open_project_at(&fixture.store, &fixture.root).err().as_deref(),
        Some("Open the Global Vault from the vault list.")
    );
    assert_eq!(list_projects_at(&fixture.store)?, [opened]);
    Ok(())
}

#[test]
fn opening_shared_vault_initializes_only_on_implicit_absence() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let shared_id = "lk_proj_shared_open_test";
    let unexpected_init = || Err("Unexpected init".to_string());
    assert_eq!(
        open_shared_vault_at(&fixture.store, Some(&fixture.id), unexpected_init).err().as_deref(),
        Some("Requested vault ID must identify a Global Vault.")
    );
    assert_eq!(
        open_shared_vault_at(&fixture.store, Some(shared_id), unexpected_init).err().as_deref(),
        Some("Global Vault is not registered in this store.")
    );
    let corrupt = fixture.directory.path().join("corrupt.db");
    fs::write(&corrupt, "invalid vault contents")?;
    assert_eq!(
        open_shared_vault_at(&corrupt, None, unexpected_init).err().as_deref(),
        Some("Cannot read Global Vault metadata. Check the local vault with `locket doctor`.")
    );

    let db = Store::open(&fixture.store)?;
    let opened = open_shared_vault_at(&fixture.store, None, || {
        db.insert_project_if_absent(shared_id, "@shared", 2).map_err(|error| error.to_string())?;
        db.insert_profile_if_absent("shared-default", shared_id, "default", false, 2)
            .map_err(|error| error.to_string())?;
        Ok(())
    })?;
    assert_eq!(opened.project_id, shared_id);
    assert_eq!(open_shared_vault_at(&fixture.store, Some(shared_id), unexpected_init)?, opened);
    db.connection().execute("DELETE FROM profiles WHERE id = 'shared-default'", [])?;
    assert_eq!(
        open_shared_vault_at(&fixture.store, None, unexpected_init).err().as_deref(),
        Some("Global Vault has no profile. Check the local vault with `locket doctor`.")
    );
    Ok(())
}

#[tokio::test]
#[cfg(unix)]
async fn shared_vault_status_and_import_grants_use_the_selected_profile_and_revoke_on_change()
-> Result<(), Box<dyn Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fixture = Fixture::new()?;
    let shared_id = "lk_proj_shared_grant_test";
    let db = Store::open(&fixture.store)?;
    db.insert_project_if_absent(shared_id, "@shared", 2)?;
    db.insert_profile_if_absent("shared-default", shared_id, "default", false, 2)?;
    db.insert_profile_if_absent("shared-other", shared_id, "other", false, 2)?;
    let context = project_context_with_selection(&fixture.store, shared_id, None)?;
    let import_request = |path| DesktopImportEnvRequest {
        project_id: shared_id.into(),
        path,
        overwrite: false,
        literal: false,
        confirmation: None,
        target_confirmation: None,
        dry_run: false,
        link_to_shared: std::collections::BTreeMap::new(),
        promote_to_shared: std::collections::BTreeMap::new(),
    };
    assert_eq!(
        import_env_payload(&fixture.store, &context, import_request(".env".into()))
            .err()
            .as_deref(),
        Some("Choose an absolute env file path when importing into the Global Vault.")
    );
    let env_path = fixture.root.join(".env");
    let payload = import_env_payload(&fixture.store, &context, import_request(env_path.clone()))?;
    let socket = fixture.directory.path().join("shared.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let store_path = fixture.store.clone();
    let expected_binding = serde_json::to_value(native_binding()?)?;
    let server = tokio::spawn(async move {
        for (index, kind) in
            ["Status", "RequestGrant", "ImportDotenv", "RevokeGrant", "RequestGrant", "RevokeGrant"]
                .into_iter()
                .enumerate()
        {
            let (mut stream, _) = listener.accept().await?;
            let length = stream.read_u32_le().await?;
            let mut bytes = vec![0; length as usize];
            stream.read_exact(&mut bytes).await?;
            let request: locket_agent::RequestEnvelope = serde_json::from_slice(&bytes)?;
            assert_eq!(request.kind, kind);
            let value = match kind {
                "Status" => {
                    assert_eq!(request.payload["project_id"], shared_id);
                    let mut status = locket_agent::StatusPayload::locked("fake");
                    status.project_id = Some(shared_id.into());
                    serde_json::to_value(status)?
                }
                "RequestGrant" => {
                    assert_eq!(request.payload["project_id"], shared_id);
                    assert_eq!(request.payload["profile_id"], "shared-default");
                    assert_eq!(request.payload["action"], "ImportDotenv");
                    assert_eq!(request.payload["binding"], expected_binding);
                    if index == 4 {
                        Store::open(&store_path)?
                            .connection()
                            .execute("DELETE FROM profiles WHERE id = 'shared-default'", [])?;
                    }
                    serde_json::json!({"grant_id": "shared-grant"})
                }
                "ImportDotenv" => {
                    let import: locket_agent::ImportDotenvRequest =
                        serde_json::from_value(request.payload.clone())?;
                    assert_eq!(import.scope.project_id, shared_id);
                    assert_eq!(import.scope.profile_id, "shared-default");
                    assert_eq!(import.scope.store_path, store_path);
                    assert!(import.scope.project_root.as_os_str().is_empty());
                    assert_eq!(import.scope.grant_id.as_deref(), Some("shared-grant"));
                    assert_eq!(serde_json::to_value(import.scope.binding)?, expected_binding);
                    assert_eq!(import.env_path, env_path);
                    serde_json::json!({"imported": 1})
                }
                _ => {
                    assert_eq!(request.payload["grant_id"], "shared-grant");
                    serde_json::json!({})
                }
            };
            let response = locket_agent::ResponseEnvelope::Success(
                locket_agent::SuccessEnvelope::new(request.id.clone(), value),
            );
            stream
                .write_all(&locket_agent::encode_frame(
                    &response,
                    locket_agent::DEFAULT_MAX_MESSAGE_SIZE,
                )?)
                .await?;
        }
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });
    let status = fetch_context_status(&socket, &context).await?;
    assert_eq!(status.project_id.as_deref(), Some(shared_id));
    assert_eq!(status.profile_name.as_deref(), Some("default"));
    assert_eq!(status.lock_state, locket_agent::LockState::Locked);
    let imported: serde_json::Value = invoke_granted_at(
        &socket,
        locket_agent::AgentMethod::ImportDotenv,
        locket_agent::GrantAction::ImportDotenv,
        payload.clone(),
        &fixture.store,
        &context,
    )
    .await?;
    assert_eq!(imported["imported"], 1);
    let stale: Result<serde_json::Value, _> = invoke_granted_at(
        &socket,
        locket_agent::AgentMethod::ImportDotenv,
        locket_agent::GrantAction::ImportDotenv,
        payload,
        &fixture.store,
        &context,
    )
    .await;
    assert!(
        matches!(stale, Err(super::super::AgentClientError::Protocol { reason }) if reason.contains("selected Global Vault profile changed"))
    );
    server.await?.map_err(|error| error.to_string())?;
    Ok(())
}

#[test]
fn inspect_project_folder_detects_existing_and_missing_locket_toml() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let configured = inspect_project_folder_at(&fixture.root)?;
    assert!(configured.has_config);
    assert_eq!(configured.path, fixture.root.to_string_lossy());
    assert_eq!(inspect_project_folder_at(&fixture.root.join("locket.toml"))?, configured);

    let empty_dir = fixture.directory.path().join("fresh-repo");
    fs::create_dir(&empty_dir)?;
    let empty_canonical = empty_dir.canonicalize()?;
    let unconfigured = inspect_project_folder_at(&empty_dir)?;
    assert!(!unconfigured.has_config);
    assert_eq!(unconfigured.folder_name, "fresh-repo");
    assert_eq!(unconfigured.path, empty_canonical.to_string_lossy());
    assert!(inspect_project_folder_at(Path::new(".")).is_err());
    assert!(inspect_project_folder_at(&empty_dir.join("missing")).is_err());
    fs::create_dir(empty_dir.join("locket.toml"))?;
    assert_eq!(
        inspect_project_folder_at(&empty_dir).err().as_deref(),
        Some("Cannot inspect locket.toml in the selected folder.")
    );
    Ok(())
}

#[test]
fn command_detection_reads_manifests_and_identifies_saved_commands_without_running_them()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let config_path = fixture.root.join("locket.toml");
    let config =
        fs::read_to_string(&config_path)? + "\n[commands.rust-check]\nargv=['cargo','check']\n";
    fs::write(&config_path, &config)?;
    fs::write(
        fixture.root.join("package.json"),
        r#"{
        "packageManager":"pnpm@10.0.0",
        "scripts":{"dev":"touch canary-executed","test":"private-command-body-canary",
        "build:web":"vite build","-bad":"bad","empty":"","invalid":false}
    }"#,
    )?;
    fs::write(
        fixture.root.join("Makefile"),
        "VALUE := no-target\n.PHONY: check fmt\ncheck fmt: # comment\n\ttouch canary-executed\n%.out: %.in\n",
    )?;
    fs::write(fixture.root.join("Cargo.toml"), "[package]\nname='fixture'\nversion='0.1.0'\n")?;
    fs::create_dir(fixture.root.join("src"))?;
    fs::write(fixture.root.join("src/main.rs"), "fn main() {}")?;
    fs::write(
        fixture.root.join("pyproject.toml"),
        "[project.scripts]\nserve='fixture:serve'\n[tool.poetry.scripts]\nworker='fixture:worker'\n",
    )?;
    fs::write(fixture.root.join("foundry.toml"), "")?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let candidates = serde_json::to_value(detect_commands_for_context(&context)?)?;
    let rows = candidates.as_array().ok_or("candidate rows")?;
    let expected = [
        ("package.json", "build:web", "pnpm run build:web", false),
        ("package.json", "dev", "pnpm run dev", false),
        ("package.json", "test", "pnpm run test", true),
        ("Makefile", "check", "make check", false),
        ("Makefile", "fmt", "make fmt", false),
        ("Cargo.toml", "cargo-build", "cargo build", false),
        ("Cargo.toml", "cargo-check", "cargo check", true),
        ("Cargo.toml", "cargo-test", "cargo test", false),
        ("Cargo.toml", "cargo-run", "cargo run", false),
        ("pyproject.toml", "serve", "uv run serve", false),
        ("pyproject.toml", "worker", "poetry run worker", false),
        ("foundry.toml", "forge-build", "forge build", false),
        ("foundry.toml", "forge-test", "forge test", false),
    ];
    assert_eq!(rows.len(), expected.len());
    for (source, name, preview, configured) in expected {
        let row = rows
            .iter()
            .find(|row| row["name"] == name && row["source_file"] == source)
            .ok_or(name)?;
        assert_eq!(
            row,
            &serde_json::json!({
                "name": name, "source_file": source, "command_preview": preview,
                "argv": preview.split_ascii_whitespace().collect::<Vec<_>>(), "already_configured": configured,
            })
        );
    }
    assert!(!candidates.to_string().contains("private-command-body-canary"));
    assert!(!fixture.root.join("canary-executed").exists());
    assert_eq!(fs::read_to_string(config_path)?, config);
    Ok(())
}

#[test]
fn command_detection_inherits_package_managers_only_within_the_worktree()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let worktree = fixture.directory.path();
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let manifest = fixture.root.join("package.json");
    let assert_runner = |declared: Option<&str>, runner: &str| -> Result<(), Box<dyn Error>> {
        fs::write(
            &manifest,
            serde_json::json!({"packageManager": declared, "scripts": {"dev": "local-dev"}})
                .to_string(),
        )?;
        let rows = serde_json::to_value(detect_commands_for_context(&context)?)?;
        assert_eq!(rows[0]["argv"], serde_json::json!([runner, "run", "dev"]));
        Ok(())
    };

    fs::write(worktree.join("pnpm-lock.yaml"), "")?;
    assert_runner(None, "npm")?;
    fs::create_dir(worktree.join(".git"))?;
    assert_runner(None, "pnpm")?;
    fs::remove_dir(worktree.join(".git"))?;
    fs::write(worktree.join(".git"), "gitdir: ../linked-worktree")?;
    fs::remove_file(worktree.join("pnpm-lock.yaml"))?;
    fs::write(worktree.join("pnpm-workspace.yaml"), "")?;
    assert_runner(None, "pnpm")?;
    fs::write(fixture.root.join("yarn.lock"), "")?;
    assert_runner(None, "yarn")?;
    assert_runner(Some("bun@1.3.0"), "bun")?;
    assert_runner(Some("pnpm"), "pnpm")?;
    Ok(())
}

#[test]
fn detection_refuses_global_vault_and_ignores_malformed_and_large_manifests()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let mut shared = context.clone();
    shared.is_shared = true;
    assert!(detect_commands_for_context(&shared).is_err());
    fs::write(fixture.root.join("package.json"), "{invalid")?;
    fs::write(fixture.root.join("Cargo.toml"), "[package")?;
    fs::write(fixture.root.join("Makefile"), format!("too-large:\n{}", "#".repeat(1024 * 1024)))?;
    assert!(detect_commands_for_context(&context)?.is_empty());
    Ok(())
}

#[test]
fn command_detection_suggests_explicit_cargo_bins_and_poetry_entry_points()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    fs::write(
        fixture.root.join("Cargo.toml"),
        "[package]\nname = 'example'\nautobins = false\n[[bin]]\nname = 'example'\n",
    )?;
    fs::write(
        fixture.root.join("pyproject.toml"),
        "[project.scripts]\ncheck = 'example:check'\n[tool.poetry.scripts]\ncheck = 'example:old'\n",
    )?;
    fs::write(fixture.root.join("poetry.lock"), "")?;
    let rows = serde_json::to_value(detect_commands_for_context(&context)?)?;
    let rows = rows.as_array().ok_or("expected command suggestions")?;
    let command = |name| rows.iter().find(|row| row["name"] == name);
    assert_eq!(
        command("cargo-run").ok_or("cargo run suggestion")?["argv"],
        serde_json::json!(["cargo", "run"])
    );
    assert_eq!(
        command("check").ok_or("Poetry suggestion")?["argv"],
        serde_json::json!(["poetry", "run", "check"])
    );
    assert_eq!(rows.iter().filter(|row| row["name"] == "check").count(), 1);
    Ok(())
}

#[test]
#[cfg(unix)]
fn detection_refuses_symlinked_manifests() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let outside = fixture.directory.path().join("outside.json");
    fs::write(&outside, r#"{"scripts":{"canary-outside":"anything"}}"#)?;
    std::os::unix::fs::symlink(outside, fixture.root.join("package.json"))?;
    assert!(detect_commands_for_context(&context)?.is_empty());
    Ok(())
}

#[test]
fn desktop_crud_request_rejects_values_and_caller_auth_fields() {
    for field in ["value", "store_path", "project_root", "grant_id", "binding"] {
        let mut deletion = serde_json::json!({
            "project_id": "folder", "profile_id": "profile", "secret_name": "TOKEN", "source": "user-local",
        });
        deletion[field] = serde_json::json!("canary");
        assert!(serde_json::from_value::<DesktopDeleteSecretRequest>(deletion).is_err());
        let mut copy = serde_json::json!({
            "from_project_id": "folder", "from_profile_id": "profile", "secret_name": "TOKEN",
        });
        copy[field] = serde_json::json!("canary");
        assert!(serde_json::from_value::<DesktopCopySecretToSharedRequest>(copy).is_err());
    }
}

#[tokio::test]
#[cfg(unix)]
async fn desktop_crud_sends_metadata_and_revokes_native_grants_after_success_and_failure()
-> Result<(), Box<dyn Error>> {
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new()?;
    let project_id = "lk_proj_shared_desktop_crud";
    let profile_id = "lk_prof_shared_desktop_crud";
    let store = Store::open(&fixture.store)?;
    store.insert_project_if_absent(project_id, "@shared", 1)?;
    store.insert_profile_if_absent(profile_id, project_id, "default", true, 1)?;
    let shared = find_shared_vault_at(&fixture.store, Some(project_id), Some(profile_id))?
        .ok_or("shared context")?;
    let folder = open_project_at(&fixture.store, &fixture.root)?;
    let socket = fixture.directory.path().join("crud.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let expected = native_binding()?;
    let folder_id = fixture.id.clone();
    let server = tokio::spawn(async move {
        for (method, scoped_project, scoped_profile, confirm, payload) in [
            (
                "DeleteSecret",
                project_id,
                profile_id,
                true,
                json!({
                    "secret_name": "TOKEN", "source": "user-local", "version": 1, "deleted": true,
                }),
            ),
            ("CopySecretToShared", folder_id.as_str(), "lk_prof_fixture", false, Value::Null),
        ] {
            for kind in ["RequestGrant", method, "RevokeGrant"] {
                let (mut stream, _) = listener.accept().await?;
                let length = stream.read_u32_le().await?;
                let mut bytes = vec![0; length as usize];
                stream.read_exact(&mut bytes).await?;
                let request: locket_agent::RequestEnvelope = serde_json::from_slice(&bytes)?;
                assert_eq!(request.kind, kind);
                if kind != "RevokeGrant" {
                    assert_eq!(request.payload["project_id"], scoped_project);
                    assert_eq!(request.payload["profile_id"], scoped_profile);
                    assert_eq!(request.payload["binding"], serde_json::to_value(&expected)?);
                    assert!(request.payload.get("value").is_none());
                }
                if kind == "RequestGrant" {
                    assert_eq!(request.payload["action"], method);
                    assert_eq!(request.payload["ttl_seconds"], 30);
                    assert_eq!(request.payload["confirm_dangerous"], confirm);
                } else {
                    assert_eq!(request.payload["grant_id"], "native-crud");
                }
                if kind == "DeleteSecret" {
                    assert_eq!(request.payload["project_root"], "");
                    assert_eq!(request.payload["confirmation"], "default");
                    assert_eq!(request.payload["source"], "user-local");
                }
                if kind == "CopySecretToShared" {
                    assert_eq!(request.payload["secret_name"], "TOKEN");
                    assert_eq!(request.payload["overwrite"], false);
                    assert!(request.payload["source"].is_null());
                    assert!(request.payload.get("target_project_id").is_none());
                }
                let response = match kind {
                    "CopySecretToShared" => {
                        locket_agent::ResponseEnvelope::Error(locket_agent::ErrorEnvelope::new(
                            request.id.clone(),
                            "UnlockRequired",
                            "unlock the Global Vault before copying the secret",
                            false,
                        ))
                    }
                    _ => {
                        locket_agent::ResponseEnvelope::Success(locket_agent::SuccessEnvelope::new(
                            request.id.clone(),
                            if kind == "RequestGrant" {
                                json!({"grant_id": "native-crud"})
                            } else if kind == method {
                                payload.clone()
                            } else {
                                Value::Null
                            },
                        ))
                    }
                };
                stream
                    .write_all(&locket_agent::encode_frame(
                        &response,
                        locket_agent::DEFAULT_MAX_MESSAGE_SIZE,
                    )?)
                    .await?;
            }
        }
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });

    let delete = delete_secret_payload(
        &fixture.store,
        &shared,
        serde_json::from_value(json!({
            "project_id": project_id, "profile_id": profile_id, "secret_name":"TOKEN",
            "source": "user-local", "confirmation": "default",
        }))?,
    );
    let deleted: DeleteSecretResponse = invoke_granted_at(
        &socket,
        AgentMethod::DeleteSecret,
        GrantAction::DeleteSecret,
        delete,
        &fixture.store,
        &shared,
    )
    .await?;
    assert_eq!(
        serde_json::to_value(deleted)?,
        json!({
            "secret_name": "TOKEN", "source": "user-local", "version": 1, "deleted": true,
        })
    );

    let copy = copy_to_shared_payload(
        &fixture.store,
        &folder,
        serde_json::from_value(json!({
            "from_project_id": fixture.id, "from_profile_id": folder.profile_id, "secret_name":"TOKEN",
        }))?,
    );
    let result: Result<CopySecretToSharedResponse, _> = invoke_granted_at(
        &socket,
        AgentMethod::CopySecretToShared,
        GrantAction::CopySecretToShared,
        copy,
        &fixture.store,
        &folder,
    )
    .await;
    let error = result.err().ok_or("expected locked error")?;
    let error = serde_json::to_value(error)?;
    assert_eq!(error["code"], "UnlockRequired");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|message| message.contains("unlock the Global Vault"))
    );
    assert!(error.get("value").is_none());
    server.await?.map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn cli_spawn_failures_and_incomplete_input_return_safe_operation_errors()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let plan = CliPlan {
        cwd: fixture.root,
        args: vec!["command".into()],
        input: Some(vec![b'x'; 1024 * 1024]),
    };
    let timeout = Duration::from_secs(5);
    assert_eq!(
        execute_cli(&plan.cwd.join("absent"), &plan, timeout),
        Err("The Locket executable is missing or is not executable. Reinstall Locket CLI.".into()),
    );
    let bad_interpreter = executable(fixture.directory.path(), "")?;
    fs::write(&bad_interpreter, "#!/no/such/fixture-interpreter\n")?;
    assert_eq!(
        execute_cli(&bad_interpreter, &plan, timeout),
        Err("Cannot launch Locket CLI. Check its installation and permissions.".into()),
    );
    let refusing_version = executable(fixture.directory.path(), "exit 1")?;
    assert_eq!(
        verify_cli_version(&refusing_version, timeout),
        Err("The CLI version check failed. Reinstall Locket.".into()),
    );
    let skips_input = executable(fixture.directory.path(), "exit 0")?;
    assert_eq!(
        execute_cli(&skips_input, &plan, timeout),
        Err("Locket CLI did not accept the complete policy request.".into()),
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn macos_terminal_handoff_cleans_up_refused_launch_and_only_expires_accepted_launcher()
-> Result<(), Box<dyn Error>> {
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::new()?;
    let recorded = RefCell::new(None::<PathBuf>);
    let cli = fixture.directory.path().join("locket CLI");
    for accepted in [false, true] {
        let result = launch_macos_terminal(
            &cli,
            &fixture.root,
            &["run", "policy ' ; exit"],
            |plan| {
                assert_eq!(plan.cwd, fixture.root);
                assert_eq!(&plan.args[..2], ["-a", "Terminal"]);
                assert!(plan.input.is_none());
                let script = PathBuf::from(&plan.args[2]);
                assert_eq!(
                    fs::metadata(&script).map_err(metadata_error)?.permissions().mode() & 0o777,
                    0o700
                );
                let contents = fs::read_to_string(&script).map_err(metadata_error)?;
                assert_eq!(
                    contents,
                    terminal_script(&cli, &fixture.root, &["run", "policy ' ; exit"])
                );
                recorded.replace(Some(script));
                if accepted { Ok(()) } else { Err("private helper stderr".into()) }
            },
            |script| {
                assert!(accepted);
                assert_eq!(recorded.borrow().as_ref(), Some(&script));
            },
        );
        let path = recorded.take().ok_or("launcher path")?;
        if accepted {
            result?;
            assert!(path.is_file());
            fs::remove_file(path)?;
        } else {
            assert_eq!(
                result,
                Err("Cannot open Terminal. Check that Terminal is installed and try again.".into())
            );
            assert!(!path.exists());
        }
    }
    Ok(())
}

#[test]
fn project_open_rejects_invalid_folder_store_schema_and_profile_without_creating_data()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let missing_store = fixture.directory.path().join("absent.db");
    let lookup = |path| open_project_at(&fixture.store, path).err().unwrap_or_default();
    assert_eq!(
        open_project_at(&missing_store, &fixture.root).err().as_deref(),
        Some("No local vault exists. Initialize this project with Locket first."),
    );
    assert_eq!(find_shared_vault_at(&missing_store, None, None)?, None);
    assert!(!missing_store.exists());

    let unrelated = fixture.root.join("other.toml");
    fs::write(&unrelated, "not a project config")?;
    assert_eq!(lookup(&unrelated), "Select a project folder or its locket.toml file.");
    assert_eq!(
        initialize_plan(&unrelated).err().as_deref(),
        Some("Initialize requires an existing folder.")
    );
    assert_eq!(
        lookup(fixture.directory.path()),
        "No readable locket.toml exists in the selected folder. Initialize it first.",
    );

    let config = fixture.root.join("locket.toml");
    let original = fs::read_to_string(&config)?;
    fs::write(&config, original.replace("schema_version = 1", "schema_version = 999"))?;
    assert_eq!(lookup(&fixture.root), "Unsupported locket.toml schema. Update Locket.");
    fs::write(&config, original.replace("default_profile = 'dev'", "default_profile = 'missing'"))?;
    assert_eq!(
        lookup(&fixture.root),
        "The configured profile is missing from this vault. Run `locket doctor`.",
    );
    Ok(())
}

#[tokio::test]
#[cfg(unix)]
async fn dotenv_promotion_acquires_and_revokes_both_profile_grants() -> Result<(), Box<dyn Error>> {
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fixture = Fixture::new()?;
    let shared_id = "lk_proj_shared_import_test";
    let db = Store::open(&fixture.store)?;
    db.insert_project_if_absent(shared_id, "@shared", 2)?;
    db.insert_profile_if_absent("shared-default", shared_id, "default", true, 2)?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let source_id = context.project_id.clone();
    let source_profile = context.profile_id.clone();
    let socket = fixture.directory.path().join("import.sock");
    let listener = tokio::net::UnixListener::bind(&socket)?;
    let server = tokio::spawn(async move {
        for (index, method) in
            ["RequestGrant", "RequestGrant", "ImportDotenv", "RevokeGrant", "RevokeGrant"]
                .into_iter()
                .enumerate()
        {
            let (mut stream, _) = listener.accept().await?;
            let length = stream.read_u32_le().await?;
            let mut bytes = vec![0; length as usize];
            stream.read_exact(&mut bytes).await?;
            let request: locket_agent::RequestEnvelope = serde_json::from_slice(&bytes)?;
            assert_eq!(request.kind, method);
            let value = match index {
                0 => {
                    assert_eq!(request.payload["project_id"], shared_id);
                    assert_eq!(request.payload["profile_id"], "shared-default");
                    assert_eq!(request.payload["action"], "CopySecretToShared");
                    assert_eq!(request.payload["confirm_dangerous"], true);
                    json!({"grant_id": "target-grant"})
                }
                1 => {
                    assert_eq!(request.payload["project_id"], source_id);
                    assert_eq!(request.payload["profile_id"], source_profile);
                    assert_eq!(request.payload["action"], "ImportDotenv");
                    json!({"grant_id": "source-grant"})
                }
                2 => {
                    assert_eq!(request.payload["grant_id"], "source-grant");
                    assert_eq!(request.payload["target_grant_id"], "target-grant");
                    assert_eq!(request.payload["confirmation"], "dev");
                    assert_eq!(request.payload["target_confirmation"], "default");
                    json!({"imported": 0, "overwritten": 0, "skipped": 0, "promoted": 1,
                           "diagnostics": [], "original_preserved": true})
                }
                3 => {
                    assert_eq!(request.payload["grant_id"], "source-grant");
                    json!({})
                }
                _ => {
                    assert_eq!(request.payload["grant_id"], "target-grant");
                    json!({})
                }
            };
            let response = locket_agent::ResponseEnvelope::Success(
                locket_agent::SuccessEnvelope::new(request.id.as_str(), value),
            );
            stream
                .write_all(&locket_agent::encode_frame(
                    &response,
                    locket_agent::DEFAULT_MAX_MESSAGE_SIZE,
                )?)
                .await?;
        }
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    });
    let request = DesktopImportEnvRequest {
        project_id: context.project_id.clone(),
        path: ".env".into(),
        overwrite: false,
        literal: false,
        confirmation: Some("dev".into()),
        target_confirmation: Some("default".into()),
        dry_run: false,
        link_to_shared: std::collections::BTreeMap::new(),
        promote_to_shared: [("TOKEN".into(), "GLOBAL_TOKEN".into())].into(),
    };
    let result = invoke_import_env_at(&socket, &fixture.store, &context, request).await?;
    assert_eq!(result.promoted, 1);
    server.await?.map_err(|error| error.to_string())?;
    Ok(())
}

#[tokio::test]
async fn dotenv_promotion_requires_a_registered_vault_and_its_exact_confirmation()
-> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let context = open_project_at(&fixture.store, &fixture.root)?;
    let socket = fixture.directory.path().join("unused.sock");
    let request = || DesktopImportEnvRequest {
        project_id: context.project_id.clone(),
        path: ".env".into(),
        overwrite: false,
        literal: false,
        confirmation: None,
        target_confirmation: Some("Default".into()),
        dry_run: false,
        link_to_shared: Default::default(),
        promote_to_shared: [("TOKEN".into(), "TOKEN".into())].into(),
    };
    let result = invoke_import_env_at(&socket, &fixture.store, &context, request()).await;
    assert!(
        matches!(result, Err(AgentClientError::Protocol { reason }) if reason.contains("Set up the Global Vault"))
    );

    let db = Store::open(&fixture.store)?;
    let shared_id = "lk_proj_shared_unconfirmed";
    db.insert_project_if_absent(shared_id, "@shared", 2)?;
    db.insert_profile_if_absent("shared-default", shared_id, "default", true, 2)?;
    let result = invoke_import_env_at(&socket, &fixture.store, &context, request()).await;
    assert!(matches!(
        result,
        Err(AgentClientError::Rejected { code, retryable: false, .. }) if code == "ConfirmationFailed"
    ));
    Ok(())
}

/// Re-runs the desktop action tests with `HOME` and the XDG directories in an
/// empty sandbox and fails if any fixture created Locket state there, which
/// would mean it writes the host's real dev-instance app data.
#[test]
#[cfg(unix)]
fn desktop_action_fixtures_leave_host_locket_state_untouched() -> Result<(), Box<dyn Error>> {
    if locket_platform::test_isolation::in_host_sandbox() {
        return Ok(());
    }
    let sandbox = tempfile::tempdir()?;
    locket_platform::test_isolation::run_tests_in_host_sandbox(
        sandbox.path(),
        "desktop_action_fixtures_leave_host_locket_state_untouched",
        &["desktop_actions::action_tests::"],
    )?;
    Ok(())
}
