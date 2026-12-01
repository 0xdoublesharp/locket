//! Exercise runtime validation and typed failures through the CLI process.
#![allow(unused_crate_dependencies, clippy::multiple_crate_versions)]

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_mutation_killers {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::path::Path;
    use std::process::{Child, Command, Output, Stdio};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use locket_agent::{
        AgentMethod, DEFAULT_MAX_MESSAGE_SIZE, ErrorEnvelope, RequestEnvelope, ResponseEnvelope,
        SuccessEnvelope, encode_frame,
    };
    use locket_platform::LocketInstance;
    use locket_store::Store;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    const PROJECT: &str = "lk_proj_mutation";
    const PROFILE: &str = "lk_prof_dev";
    const SHARED_PROJECT: &str = "lk_proj_shared_fixture";
    const GRANT_ID: &str = "lk_grant_0123456789abcdef0123456789abcdef";
    const AGENT_FIXTURE_MODE: &str = "LOCKET_MUTATION_FIXTURE_AGENT";

    #[test]
    fn last_external_source_is_validated_before_the_child_can_start()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let project_path = project.path();
        let mut store = initialize_project_store(project_path)?;
        cache_policy(&mut store, project_path, POLICY)?;
        fs::write(project_path.join(".settings"), "PORT=synthetic-invalid-port\n")?;
        let _agent = start_agent(project_path)?;
        let output = command(project_path).args(["run", "serve"]).env("PORT", "9000").output()?;
        let stderr = String::from_utf8(output.stderr)?;
        let stdout = String::from_utf8(output.stdout)?;
        assert_eq!(output.status.code(), Some(65), "stdout={stdout:?}, stderr={stderr:?}");
        assert!(stderr.contains("PORT"), "{stderr}");
        assert!(stderr.contains("expected a signed 64-bit integer"), "{stderr}");
        assert!(!stderr.contains("synthetic-invalid-port"));
        assert!(!stdout.contains("synthetic-invalid-port"));
        assert!(!stdout.contains("child-started"), "{stdout}");
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[test]
    fn egress_bindings_require_injected_names_and_exclusive_delivery()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let _agent = start_agent(root)?;
        let duplicate = "egress-fixture-value";
        for (value, sibling_value, argument) in [
            ("/bin/echo", "separate", "child-started"),
            (duplicate, "separate", duplicate),
            (duplicate, duplicate, "child-started"),
        ] {
            let policy = format!(
                r#"
schema_version = 1
project_id = "lk_proj_mutation"
name = "mutation"
default_profile = "dev"

[commands.serve]
argv = ["/bin/echo", "{argument}"]
required_secrets = ["SERVICE_TOKEN"]
optional_secrets = ["SIBLING_TOKEN"]
external_env_sources = [{{ file = ".settings" }}]
env_mode = "strict"
"#,
            );
            cache_policy(&mut store, root, &policy)?;
            fs::write(
                root.join(".settings"),
                format!("SERVICE_TOKEN={value}\nSIBLING_TOKEN={sibling_value}\n"),
            )?;
            let stderr = denied_egress(root, "SERVICE_TOKEN=example.test")?;
            assert!(
                stderr.contains("egress-bound secret would also be delivered outside its binding"),
                "{stderr}"
            );
            assert!(!stderr.contains(value), "{stderr}");
        }

        for invalid in
            ["SERVICE_TOKEN=example.test=other", "SERVICE_TOKEN=", "bad-name=example.test"]
        {
            let stderr = denied_egress(root, invalid)?;
            assert!(stderr.contains("--egress-host requires SECRET_NAME=HOST_PATTERN"), "{stderr}");
        }
        cache_policy(&mut store, root, POLICY)?;
        fs::write(root.join(".settings"), "")?;
        let stderr = denied_egress(root, "PORT=example.test")?;
        assert!(stderr.contains("--egress-host must name a secret injected by the run policy"));
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[test]
    fn egress_tls_option_controls_child_trust_environment() -> Result<(), Box<dyn std::error::Error>>
    {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let policy = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"

[commands.serve]
shell = '''if [ -n "$SSL_CERT_FILE" ]; then printf 'tls=on\n'; else printf 'tls=off\n'; fi'''
required_secrets = ["SERVICE_TOKEN"]
external_env_sources = [{{file = ".settings"}}]
env_mode = "strict"
require_agent = true
"#,
        );
        cache_policy(&mut store, root, &policy)?;
        fs::write(root.join(".settings"), "SERVICE_TOKEN=egress-tls-fixture\n")?;
        let _fixture = start_fixture_agent(root)?;
        for (flags, expected) in
            [(&[][..], "tls=on\n"), (&["--no-egress-tls-mitm"][..], "tls=off\n")]
        {
            let output = command(root)
                .args([
                    "run",
                    "--egress-host",
                    "SERVICE_TOKEN=example.test",
                    "--allow-uncontained-egress",
                ])
                .args(flags)
                .arg("serve")
                .output()?;
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert!(stdout.contains(expected), "stdout={stdout:?}, stderr={stderr:?}");
            assert!(!stderr.contains("Locket blocked 0 egress request"), "{stderr}");
        }
        assert_eq!(
            fs::read_to_string(root.join(".fixture-grant-actions"))?,
            "RunPolicy\nRunPolicy\n"
        );
        Ok(())
    }

    #[test]
    fn egress_connect_allowlist_is_required_by_default() -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let executable = std::env::current_exe()?;
        let program =
            serde_json::to_string(executable.to_str().ok_or("fixture path is not UTF-8")?)?;
        let policy = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"

[commands.serve]
argv = [{program}, "--exact", "unix_mutation_killers::egress_connect_probe", "--nocapture"]
required_secrets = ["SERVICE_TOKEN"]
external_env_sources = [{{file = ".settings"}}]
env_mode = "strict"
require_agent = true
"#,
        );
        cache_policy(&mut store, root, &policy)?;
        fs::write(root.join(".settings"), "SERVICE_TOKEN=egress-connect-fixture\n")?;
        fs::write(root.join(".fixture-egress-connect"), "")?;
        let _agent = start_fixture_agent(root)?;
        for (flags, expected) in [
            (&[][..], "403 Forbidden"),
            (&["--egress-allow-unlisted-connect"][..], "502 Bad Gateway"),
        ] {
            let output = command(root)
                .args([
                    "run",
                    "--egress-host",
                    "SERVICE_TOKEN=example.test",
                    "--allow-uncontained-egress",
                ])
                .args(flags)
                .arg("serve")
                .output()?;
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                stdout.contains(&format!("broker status: HTTP/1.1 {expected}")),
                "{stdout} {stderr}"
            );
            assert!(stderr.contains("Locket blocked 1 egress request"), "{stderr}");
        }
        Ok(())
    }

    #[test]
    fn egress_connect_probe() -> Result<(), Box<dyn std::error::Error>> {
        if !Path::new(".fixture-egress-connect").exists() {
            return Ok(());
        }
        let proxy = std::env::var("HTTPS_PROXY")?;
        let (credentials, address) = proxy
            .strip_prefix("http://")
            .and_then(|url| url.split_once('@'))
            .ok_or("missing loopback broker configuration")?;
        let address: std::net::SocketAddr = address.parse()?;
        assert!(address.ip().is_loopback());
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(8)))?;
        let auth = data_encoding::BASE64.encode(credentials.as_bytes());
        // This uses a reserved name and only reads the broker status. No TLS or
        // application data is exchanged beyond the loopback proxy.
        write!(
            stream,
            "CONNECT locket-mutation.invalid:443 HTTP/1.1\r\nHost: locket-mutation.invalid:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        )?;
        let mut status = String::new();
        BufReader::new(stream).read_line(&mut status)?;
        writeln!(std::io::stdout().lock(), "broker status: {}", status.trim_end())?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn egress_requires_kernel_containment_unless_explicitly_disabled()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let probe = SocketProbe::bind(&root.join("fixture.sock"))?;
        let policy = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"

[commands.serve]
shell = '''
if /usr/bin/nc -w 1 -U fixture.sock </dev/null 2>/dev/null; then
  printf 'socket available\n'
else
  printf 'socket denied\n'
fi
'''
required_secrets = ["SERVICE_TOKEN"]
external_env_sources = [{{file = ".settings"}}]
env_mode = "strict"
require_agent = true
"#,
        );
        cache_policy(&mut store, root, &policy)?;
        fs::write(root.join(".settings"), "SERVICE_TOKEN=egress-containment-fixture\n")?;
        let _agent = start_fixture_agent(root)?;
        for (flags, expected, connections) in [
            (&[][..], "socket denied", 0),
            (&["--allow-uncontained-egress"][..], "socket available", 1),
        ] {
            let mut run = command(root);
            // Containment does not depend on TLS interception. Without it the
            // broker never loads the native root store, which enumerates
            // trust settings through securityd and the OS Keychain.
            run.args([
                "run",
                "--egress-host",
                "SERVICE_TOKEN=example.test",
                "--no-egress-tls-mitm",
            ])
            .args(flags)
            .arg("serve");
            let output = output_with_deadline(&mut run)?;
            let stdout = String::from_utf8(output.stdout)?;
            assert!(stdout.lines().any(|line| line == expected), "{stdout}");
            assert_eq!(probe.connections(), connections, "{stdout}");
        }
        let completed: u32 = store.connection().query_row(
            "SELECT COUNT(*) FROM runtime_sessions WHERE ended_at IS NOT NULL AND exit_status = 0",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(completed, 2);
        // The agent recorded each RUN_POLICY row, so no run fell back to the
        // local audit key, whose master key lives in the OS Keychain.
        assert!(root.join(".fixture-run-policy-record").is_file());
        Ok(())
    }

    /// A Unix socket that accepts and immediately closes each connection, so
    /// a probe client sees end of stream at once instead of idling until its
    /// own timeout. Counts the connections it accepted.
    #[cfg(target_os = "macos")]
    struct SocketProbe {
        accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    #[cfg(target_os = "macos")]
    impl SocketProbe {
        fn bind(path: &Path) -> std::io::Result<Self> {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

            let listener = UnixListener::bind(path)?;
            listener.set_nonblocking(true)?;
            let accepted = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let worker = {
                let (accepted, stop) = (Arc::clone(&accepted), Arc::clone(&stop));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        match listener.accept() {
                            // Count before closing: the client can exit, and
                            // the test read the count, as soon as it closes.
                            Ok((connection, _)) => {
                                accepted.fetch_add(1, Ordering::SeqCst);
                                drop(connection);
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(_) => return,
                        }
                    }
                })
            };
            Ok(Self { accepted, stop, worker: Some(worker) })
        }

        fn connections(&self) -> usize {
            self.accepted.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for SocketProbe {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(worker) = self.worker.take() {
                let _ignored = worker.join();
            }
        }
    }

    #[test]
    fn invalid_policy_grant_responses_fail_before_launch() -> Result<(), Box<dyn std::error::Error>>
    {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        cache_policy(&mut store, root, POLICY)?;
        fs::write(root.join(".settings"), "PORT=9000\n")?;
        let _fixture = start_fixture_agent(root)?;
        for fault in ["binding", "project", "profile", "action", "id", "stale", "expiry", "ttl"] {
            fs::write(root.join(".fixture-grant-fault"), fault)?;
            let output = command(root).args(["run", "serve"]).output()?;
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert_eq!(output.status.code(), Some(73), "{fault}: {stdout:?} {stderr:?}");
            assert!(stderr.contains("agent returned an invalid policy grant"), "{fault}: {stderr}");
            assert!(!stdout.contains("child-started"), "{fault}: {stdout}");
            assert_no_runtime_sessions(&store)?;
            let revoked = fs::read_to_string(root.join(".fixture-last-revoke"))?;
            assert_eq!(revoked, if fault == "id" { "invalid-fixture-id" } else { GRANT_ID });
            fs::remove_file(root.join(".fixture-last-revoke"))?;
        }
        Ok(())
    }

    #[test]
    fn run_revokes_the_grant_if_the_policy_changes_before_launch()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        cache_policy(&mut store, root, POLICY)?;
        fs::write(root.join(".settings"), "PORT=9000\n")?;
        fs::write(root.join(".fixture-grant-fault"), "source-changed")?;
        let approved = store.get_command_policy_index(PROJECT, "serve")?;
        let _fixture = start_fixture_agent(root)?;

        let output = command(root).args(["run", "serve"]).output()?;
        let stderr = String::from_utf8(output.stderr)?;
        assert_eq!(
            output.status.code(),
            Some(i32::from(locket_core::LocketError::AccessDenied.exit_code())),
            "{stderr}"
        );
        assert!(stderr.contains("locket policy refresh serve"), "{stderr}");
        assert!(!String::from_utf8(output.stdout)?.contains("child-started"));
        assert_eq!(fs::read_to_string(root.join(".fixture-last-revoke"))?, GRANT_ID);
        assert_eq!(store.get_command_policy_index(PROJECT, "serve")?, approved);
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[test]
    fn run_redacts_captured_output_with_config_env_and_flag_overrides()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let canary = "synthetic-run-etherscan-value";
        fs::write(root.join(".settings"), format!("ETHERSCAN_API_KEY={canary}\nREGION=eu-west\n"))?;
        let policy = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"

[commands.serve]
shell = '''printf '[env: ETHERSCAN_API_KEY=%s]\nREGION=%s\n' "$ETHERSCAN_API_KEY" "$REGION"; printf %s "$ETHERSCAN_API_KEY" >&2'''
required_secrets = ["ETHERSCAN_API_KEY", "REGION"]
external_env_sources = [{{file = ".settings"}}]
require_agent = true
"#,
        );
        cache_policy(&mut store, root, &policy)?;
        let _fixture = start_fixture_agent(root)?;
        let session_store = Store::open(vault_dir(root)?.join("store.db"))?;
        let check = |flags: &[&str],
                     env: Option<&str>,
                     redact: bool,
                     strict: bool|
         -> Result<(), Box<dyn std::error::Error>> {
            let mut child = command(root);
            child.args(["run"]).args(flags).arg("serve").env_remove("LOCKET_REDACT_OUTPUT");
            if let Some(env) = env {
                child.env("LOCKET_REDACT_OUTPUT", env);
            }
            let output = child.output()?;
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            // The runtime session records the actual child status independently.
            let child_status: i32 = session_store.connection().query_row(
                "SELECT exit_status FROM runtime_sessions ORDER BY started_at DESC LIMIT 1",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(child_status, 0, "{stdout} {stderr}");
            let shown = if redact { "[REDACTED:locket]" } else { canary };
            assert!(stdout.contains(&format!("[env: ETHERSCAN_API_KEY={shown}]")), "{stdout}");
            assert!(stderr.contains(shown), "{stderr}");
            // A short value is matched only by strict redaction. (A trivial
            // one such as `3000` is never matched for a non-sensitive name.)
            assert_eq!(stdout.contains("REGION=eu-west"), !strict, "{stdout}");
            assert_eq!(stdout.contains(canary), !redact);
            assert_eq!(stderr.contains(canary), !redact);
            Ok(())
        };
        check(&[], None, true, false)?;
        check(&["--no-redact-output"], None, false, false)?;
        cache_policy(&mut store, root, &format!("{policy}\n[run]\nredact_output = 'never'\n"))?;
        check(&[], None, false, false)?;
        check(&[], Some("auto"), true, false)?;
        check(&[], Some("always"), true, true)?;
        check(&["--redact-output"], Some("0"), true, true)?;
        check(
            &[
                "--no-redact-output",
                "--egress-host",
                "ETHERSCAN_API_KEY=example.test",
                "--allow-uncontained-egress",
            ],
            None,
            true,
            true,
        )?;
        Ok(())
    }

    #[test]
    fn redaction_covers_a_preserved_short_value_and_provider_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let short_value = "g8v";
        let provider_token = "ghp_abcdef1234567890ABCDEF1234567890abcd";
        let config_dir = if cfg!(target_os = "macos") {
            vault_dir(root)?
        } else {
            let dirs = LocketInstance::Dev.project_dirs().ok_or("missing application directory")?;
            root.join("config").join(dirs.project_path())
        };
        fs::create_dir_all(&config_dir)?;
        fs::write(
            config_dir.join("config.toml"),
            "[runtime]\nsession_secret_name_retention = 'off'\n",
        )?;
        let script = format!(
            r#"printf 'selected=%s\n' "$SERVICE_TOKEN"; printf 'provider=%s\n' '{provider_token}'"#
        );
        let argv = serde_json::to_string(&["/bin/sh", "-c", &script])?;
        let policy = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"

[commands.serve]
argv = {argv}
required_secrets = ["SERVICE_TOKEN"]
require_agent = true
inherit_env = ["SERVICE_TOKEN"]
override = "preserve"

[commands.dev]
argv = ["/bin/echo", "unrelated-command"]
"#,
        );
        cache_policy(&mut store, root, &policy)?;
        store.connection().execute(
            "INSERT INTO secrets(
            id, project_id, profile_id, name, source, origin, required, current_version,
            state, created_at, updated_at
         ) VALUES ('fixture-secret', ?1, ?2, 'SERVICE_TOKEN', 'user-local',
                   'manual', 0, 1, 'active', 1, 1)",
            [PROJECT, PROFILE],
        )?;
        let _fixture = start_fixture_agent(root)?;
        let output = command(root)
            .args(["run", "--redact-output", "serve"])
            .env("SERVICE_TOKEN", short_value)
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(
            stdout.contains("selected=[REDACTED:locket]"),
            "stdout={stdout:?}, stderr={stderr:?}"
        );
        assert!(stdout.contains("provider="), "{stdout}");
        assert!(!stdout.contains(short_value), "{stdout}");
        assert!(!stdout.contains(provider_token), "{stdout}");
        assert!(!stderr.contains(short_value));
        let session = store.connection().query_row(
            "SELECT policy_name, exit_status, secret_names_json FROM runtime_sessions",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<u8>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )?;
        assert_eq!(session, ("serve".to_owned(), Some(0), "[]".to_owned()));
        assert_eq!(fs::read_to_string(root.join(".fixture-last-revoke"))?, GRANT_ID);
        Ok(())
    }

    #[test]
    fn new_command_names_are_unique_and_subtree_optional_names_still_require_permission()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        // `run` may auto-start a daemon under this home; stop it on any exit.
        let _stop_daemon = StopAgent(root);
        let store = initialize_project_store(root)?;
        let work_dir = root.join("apps");
        fs::create_dir(&work_dir)?;
        for (allowed_command, expected_status) in [("dev_3", 68), ("other", 65)] {
            let policy = format!(
                r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"

[commands.dev]
argv = ["/bin/echo", "first"]
[commands.dev_2]
argv = ["/bin/echo", "second"]
[paths.apps]
optional_secrets = ["SCOPED_VALUE"]
[secrets.SCOPED_VALUE]
allow_commands = ["{allowed_command}"]
"#,
            );
            fs::write(root.join("locket.toml"), &policy)?;
            let mut run = command(root);
            run.current_dir(&work_dir).env("HOME", root).args(["run", "make", "child-started"]);
            let output = output_with_deadline(&mut run)?;
            let stdout = String::from_utf8(output.stdout)?;
            let stderr = String::from_utf8(output.stderr)?;
            assert_eq!(output.status.code(), Some(expected_status), "{stdout:?} {stderr:?}");
            if allowed_command == "dev_3" {
                assert!(stdout.contains("proposed_command: dev_3"), "{stdout}");
            } else {
                assert!(stderr.contains("secret ACL denied command dev_3"), "{stderr}");
                assert!(!stdout.contains("proposed_command"));
            }
            assert!(!stdout.contains("child-started\n"));
            assert_eq!(fs::read_to_string(root.join("locket.toml"))?, policy);
        }
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[test]
    fn setup_distinguishes_missing_optional_defaulted_and_deferred_configuration()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let header = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"
[commands.serve]
argv = ["/bin/echo", "child-started"]
env_mode = "strict"
"#,
        );
        for (fields, next_action) in [
            (
                "required_secrets=['NEEDED']\n[variables.NEEDED]\ndescription='Get a local value'",
                "locket set NEEDED",
            ),
            (
                "required_secrets=['NEEDED']\n[variables.NEEDED]\nclassification='public'\ndefault='hint'",
                "locket run serve",
            ),
            ("optional_secrets=['OPTIONAL_SETTING']", "locket run serve"),
            (
                "required_secrets=['NEEDED']\nexternal_env_sources=['ide']",
                "locket env inspect --policy serve",
            ),
            ("shared_secrets=['SHARED_SETTING']", "locket set SHARED_SETTING --project @shared"),
        ] {
            cache_policy(&mut store, root, &format!("{header}{fields}\n"))?;
            let output = command(root).args(["setup", "status"]).output()?;
            let stdout = String::from_utf8(output.stdout)?;
            assert!(output.status.success(), "{stdout:?} {:?}", output.stderr);
            assert!(
                stdout.lines().any(|line| line.strip_prefix("next_action: ") == Some(next_action)),
                "{stdout}"
            );
        }
        let _agent = StopAgent(root);
        let output = command(root).args(["run", "serve"]).output()?;
        assert_eq!(output.status.code(), Some(65), "{output:?}");
        assert!(String::from_utf8(output.stderr)?.contains("missing from @shared: SHARED_SETTING"));
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[test]
    fn shared_policy_requires_live_unlock_status_from_both_vaults()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        store.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
        store.insert_profile_if_absent("lk_prof_shared", SHARED_PROJECT, "default", false, 1)?;
        store.connection().execute(
            "INSERT INTO secrets(
            id, project_id, profile_id, name, source, origin, required, current_version,
            state, created_at, updated_at
         ) VALUES ('shared-fixture', ?1, 'lk_prof_shared', 'SHARED_SETTING', 'user-local',
                   'manual', 0, 1, 'active', 1, 1)",
            [SHARED_PROJECT],
        )?;
        let policy = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"
[commands.serve]
argv = ["/bin/echo", "child-started"]
shared_secrets = ["SHARED_SETTING"]
"#,
        );
        cache_policy(&mut store, root, &policy)?;
        let _fixture = start_fixture_agent(root)?;
        let project_unlock = "locket unlock --project mutation";
        for (fault, denied_vault, unlock) in [
            ("shared-locked", "the Global Vault", "locket unlock --shared"),
            ("project-locked", "the policy's project vault", project_unlock),
            ("shared-wrong-project", "the Global Vault", "locket unlock --shared"),
        ] {
            fs::write(root.join(".fixture-status-fault"), fault)?;
            let output = command(root).args(["run", "serve"]).output()?;
            let stderr = String::from_utf8(output.stderr)?;
            assert_eq!(output.status.code(), Some(72), "{fault}: {stderr}");
            assert!(
                stderr.contains(&format!("unlock {denied_vault} with `{unlock}` before executing")),
                "{fault}: {stderr}"
            );
            assert!(!String::from_utf8(output.stdout)?.contains("child-started"));
        }
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[test]
    fn unlock_with_redirected_stdin_reports_waiting_and_no_prompt_skips_rpc()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let store = initialize_project_store(root)?;
        store.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
        store.insert_profile_if_absent("lk_prof_shared", SHARED_PROJECT, "default", false, 1)?;
        let _agent = start_fixture_agent(root)?;
        let output = command(root)
            .env_remove("LOCKET_NO_PROMPT")
            .args(["unlock", "--project", PROJECT, "--verify-user"])
            .output()?;
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8(output.stderr)?
                .contains("locket: waiting for vault unlock (Touch ID or password)...")
        );
        let observed = root.join(".fixture-unlock-request");
        assert!(observed.is_file());
        fs::remove_file(&observed)?;

        for (selector, expected_selector) in [(PROJECT, "mutation"), ("@shared", "@shared")] {
            let output = command(root)
                .env("LOCKET_NO_PROMPT", "1")
                .args(["unlock", "--project", selector, "--verify-user"])
                .output()?;
            assert_eq!(output.status.code(), Some(72), "{output:?}");
            let stderr = String::from_utf8(output.stderr)?;
            assert!(
                stderr.contains(&format!(
                    "`locket unlock --project {expected_selector} --verify-user`"
                )),
                "{stderr}"
            );
            assert!(stderr.contains("Locket Desktop"), "{stderr}");
            assert!(!observed.exists());
        }
        Ok(())
    }

    #[test]
    fn batches_validate_all_selectors_and_profiles_before_any_rpc()
    -> Result<(), Box<dyn std::error::Error>> {
        use locket_core::LocketError;

        let project = tempfile::tempdir()?;
        let root = project.path();
        let store = initialize_project_store(root)?;
        for index in 0..8 {
            let id = format!("lk_proj_batch_{index}");
            store.insert_project_if_absent(&id, "ambiguous", 1)?;
            store.insert_profile_if_absent(
                &format!("lk_prof_batch_{index}"),
                &id,
                "dev",
                false,
                1,
            )?;
        }
        store.insert_project_if_absent("lk_proj_without_profile", "no-profile", 1)?;
        let _agent = start_fixture_agent(root)?;

        for verb in ["unlock", "lock"] {
            let fixed = [verb, "--project", PROJECT];
            for (selector, kind) in [
                ("unknown-project", LocketError::ProjectNotFound),
                ("ambiguous", LocketError::InvalidReference),
                ("no-profile", LocketError::ProfileNotFound),
                ("@shared", LocketError::ProjectNotFound),
            ] {
                let output = command(root).args(fixed).args(["--project", selector]).output()?;
                assert_eq!(output.status.code(), Some(i32::from(kind.exit_code())), "{output:?}");
                assert_eq!(output.stdout, [] as [u8; 0], "{output:?}");
            }
            let output = command(root).args(fixed).arg("--shared").output()?;
            assert_eq!(
                output.status.code(),
                Some(i32::from(LocketError::ProjectNotFound.exit_code()))
            );
            let mut oversized = command(root);
            oversized.args(fixed);
            for index in 0..8 {
                oversized.arg("--project").arg(format!("lk_proj_batch_{index}"));
            }
            let output = oversized.output()?;
            let stderr = String::from_utf8(output.stderr)?;
            assert_eq!(
                output.status.code(),
                Some(i32::from(LocketError::MetadataInvalid.exit_code()))
            );
            assert!(stderr.contains("8-vault batch limit"), "{stderr}");
        }
        assert!(!root.join(".fixture-status-request").exists());
        assert!(!root.join(".fixture-unlock-requests").exists());
        assert!(!root.join(".fixture-lock-requests").exists());

        let mut within_limit = command(root);
        within_limit.args(["lock", "--project", PROJECT, "--project", PROJECT]);
        for index in 0..7 {
            within_limit.arg("--project").arg(format!("lk_proj_batch_{index}"));
        }
        let output = within_limit.output()?;
        assert!(output.status.success(), "{output:?}");
        assert_eq!(fs::read_to_string(root.join(".fixture-lock-requests"))?.lines().count(), 8);
        Ok(())
    }

    #[test]
    fn unlock_batch_deduplicates_aliases_and_hands_off_one_command()
    -> Result<(), Box<dyn std::error::Error>> {
        const WEB: &str = "lk_proj_web_fixture";
        let project = tempfile::tempdir()?;
        let root = project.path();
        let store = initialize_project_store(root)?;
        store.insert_project_if_absent(WEB, "web", 1)?;
        store.insert_profile_if_absent("lk_prof_web", WEB, "dev", false, 1)?;
        store.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
        store.insert_profile_if_absent("lk_prof_shared", SHARED_PROJECT, "default", false, 1)?;
        let _agent = start_fixture_agent(root)?;
        let args = [
            "unlock",
            "--project",
            "mutation",
            "--project",
            "mutation",
            "--project",
            "web",
            "--project",
            "@shared",
            "--shared",
            "--ttl",
            "3600",
        ];
        let output = command(root).env("LOCKET_NO_PROMPT", "1").args(args).output()?;
        assert_eq!(output.status.code(), Some(72), "{output:?}");
        let stderr = String::from_utf8(output.stderr)?;
        let interactive =
            "locket unlock --project mutation --project web --project @shared --shared --ttl 3600";
        assert!(stderr.contains(&format!("`{interactive}`")), "{stderr}");
        let observed = root.join(".fixture-unlock-requests");
        assert!(!observed.exists());
        assert!(!root.join(".fixture-status-request").exists());

        fs::write(root.join("locket.toml"), POLICY)?;
        let output = command(root)
            .env("LOCKET_NO_PROMPT", "1")
            .args(["unlock", "--shared", "--ttl", "3600"])
            .output()?;
        assert_eq!(output.status.code(), Some(72), "{output:?}");
        let stderr = String::from_utf8(output.stderr)?;
        assert!(
            stderr.contains("`locket unlock --project mutation --shared --ttl 3600`"),
            "{stderr}"
        );
        assert!(!observed.exists());
        assert!(!root.join(".fixture-status-request").exists());

        let observed_batch = root.join(".fixture-unlock-batch-request");
        assert!(!observed_batch.exists());
        let output = command(root).env_remove("LOCKET_NO_PROMPT").args(args).output()?;
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8(output.stderr)?.contains(
                "locket: waiting for vault unlock (mutation, web, Global Vault (@shared)) (Touch ID or password)..."
            )
        );
        assert!(!observed.exists());
        let batch: Value = serde_json::from_slice(&fs::read(observed_batch)?)?;
        let projects = batch["projects"].as_array().ok_or("batch projects missing")?;
        let expected =
            [(PROJECT, PROFILE), (WEB, "lk_prof_web"), (SHARED_PROJECT, "lk_prof_shared")];
        assert_eq!(projects.len(), expected.len());
        assert_eq!(batch["verify_user"], false);
        for (item, (project, profile)) in projects.iter().zip(expected) {
            assert_eq!(item["project_id"], project);
            assert_eq!(item["audit"]["profile_id"], profile);
            assert_eq!(item["ttl_seconds"], 3600);
        }

        for fault in ["UnsupportedMethod", "ProtocolError"] {
            fs::write(root.join(".fixture-unlock-batch-fault"), fault)?;
            let output = command(root).env_remove("LOCKET_NO_PROMPT").args(args).output()?;
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout)?;
            let requests = fs::read_to_string(&observed)?
                .lines()
                .map(serde_json::from_str::<Value>)
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(requests.len(), expected.len());
            for ((request, (project, profile)), name) in
                requests.iter().zip(expected).zip(["mutation", "web", "@shared"])
            {
                assert_eq!(request["project_id"], project);
                assert_eq!(request["profile_id"], profile);
                assert_eq!(request["ttl_seconds"], 3600);
                assert!(stdout.contains(&format!("vault {name}: unlocked")), "{stdout}");
            }
            fs::remove_file(&observed)?;
        }
        Ok(())
    }

    #[test]
    fn lock_selectors_route_each_vault_to_the_agent() -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let store = initialize_project_store(root)?;
        store.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
        store.insert_profile_if_absent("lk_prof_shared", SHARED_PROJECT, "default", false, 1)?;
        let _agent = start_fixture_agent(root)?;
        let observed = root.join(".fixture-lock-requests");
        let lock = |args: &[&str], expected: &[Value]| -> Result<(), Box<dyn std::error::Error>> {
            let output = command(root).arg("lock").args(args).output()?;
            assert!(output.status.success(), "{output:?}");
            assert!(
                String::from_utf8(output.stdout)?.contains("agent: locked\ncached_keys: cleared")
            );
            let requests = fs::read_to_string(&observed)?
                .lines()
                .map(serde_json::from_str)
                .collect::<Result<Vec<Value>, _>>()?;
            assert_eq!(requests, expected);
            fs::remove_file(&observed)?;
            Ok(())
        };

        lock(&[], &[Value::Null])?;
        lock(&["--project", PROJECT], &[json!(PROJECT)])?;
        lock(&["--project", "@shared"], &[json!(SHARED_PROJECT)])?;
        lock(&["--shared"], &[json!(SHARED_PROJECT)])?;
        fs::write(root.join("locket.toml"), POLICY)?;
        lock(&["--shared"], &[json!(PROJECT), json!(SHARED_PROJECT)])?;
        lock(&["--project", "@shared", "--shared"], &[json!(SHARED_PROJECT)])?;
        lock(
            &["--project", "@shared", "--project", "mutation", "--project", PROJECT, "--shared"],
            &[json!(SHARED_PROJECT), json!(PROJECT)],
        )?;
        Ok(())
    }

    #[test]
    fn ide_session_delivers_only_names_authorized_by_the_run_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let mut store = initialize_project_store(root)?;
        let policy = format!(
            r#"
schema_version = 1
project_id = "{PROJECT}"
name = "mutation"
default_profile = "dev"
[commands.serve]
shell = '''test "$SERVICE_TOKEN" = 'stored-fixture-value' && test -z "$OTHER_TOKEN" && printf 'ide-ready\n' '''
required_secrets = ["SERVICE_TOKEN"]
external_env_sources = ["ide"]
env_mode = "strict"
"#,
        );
        cache_policy(&mut store, root, &policy)?;
        let _fixture = start_fixture_agent(root)?;
        let empty =
            command(root).args(["run", "serve"]).env("LOCKET_IDE_ENV_SESSION", "").output()?;
        assert_eq!(empty.status.code(), Some(80), "{empty:?}");
        assert!(String::from_utf8(empty.stderr)?.contains("LOCKET_IDE_ENV_SESSION not set"));
        assert_no_runtime_sessions(&store)?;

        let output = command(root)
            .args(["run", "serve"])
            .env("LOCKET_IDE_ENV_SESSION", "fixture-session")
            .env("OTHER_TOKEN", "unexpected-parent-value")
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        assert!(
            stdout.contains("ide-ready\n"),
            "stdout={stdout:?}, stderr={:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!stdout.contains("stored-fixture-value"));
        assert!(!stdout.contains("unexpected-parent-value"));
        assert_eq!(
            fs::read_to_string(root.join(".fixture-resolutions"))?,
            "lk://dev/SERVICE_TOKEN\n"
        );
        Ok(())
    }

    fn output_with_deadline(command: &mut Command) -> Result<Output, Box<dyn std::error::Error>> {
        let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        // Drain both pipes while waiting, so a chatty child cannot block on a
        // full pipe, and a timed-out run still reports what it printed.
        let stdout = drain_pipe(child.stdout.take());
        let stderr = drain_pipe(child.stderr.take());
        let start = Instant::now();
        while child.try_wait()?.is_none() {
            if start.elapsed() >= Duration::from_secs(10) {
                child.kill()?;
                child.wait()?;
                // A descendant may still hold a pipe open; never wait on it.
                let printed = |pipe: &std::sync::mpsc::Receiver<Vec<u8>>| {
                    let bytes = pipe.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
                    String::from_utf8_lossy(&bytes).into_owned()
                };
                return Err(format!(
                    "CLI did not finish before its test deadline\nstdout: {}\nstderr: {}",
                    printed(&stdout),
                    printed(&stderr)
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(Output { status: child.wait()?, stdout: stdout.recv()?, stderr: stderr.recv()? })
    }

    fn drain_pipe(pipe: Option<impl Read + Send + 'static>) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ignored = pipe.read_to_end(&mut bytes);
            }
            let _ignored = sender.send(bytes);
        });
        receiver
    }

    #[cfg(target_os = "macos")]
    const FIXTURE_PASSPHRASE: &str = "fixture-only-passphrase";

    #[cfg(target_os = "macos")]
    #[test]
    fn interactive_setup_saves_the_explicitly_approved_command_without_running_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let _stop_daemon = StopAgent(root);
        let store = initialize_project_store(root)?;
        seed_fixture_initialized_keys(&store, root)?;
        fs::write(
            root.join("locket.toml"),
            format!(
                "schema_version=1\nproject_id='{PROJECT}'\nname='mutation'\ndefault_profile='dev'\n"
            ),
        )?;
        fs::write(root.join("package.json"), r#"{"scripts":{"dev":"touch should-not-run"}}"#)?;
        fs::write(root.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n")?;
        let transcript = run_in_fixture_terminal(
            root,
            Path::new("."),
            &["setup"],
            &[("type 'approve dev'", "approve dev"), ("locket passphrase:", FIXTURE_PASSPHRASE)],
        )?;
        let saved = locket_core::PolicyDocument::from_toml_str(&fs::read_to_string(
            root.join("locket.toml"),
        )?)?;
        let command = saved.commands.get("dev").ok_or(transcript)?;
        let locket_core::CommandSpec::Argv(argv) = &command.command else {
            return Err("detected command was saved as a shell script".into());
        };
        assert_eq!(argv, &["pnpm", "run", "dev"]);
        assert!(!root.join("should-not-run").exists());
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn approved_subtree_optional_names_stay_out_of_the_saved_root_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let _stop_daemon = StopAgent(root);
        let store = initialize_project_store(root)?;
        seed_fixture_audit_key(&store, root)?;
        fs::create_dir(root.join("apps"))?;
        fs::write(root.join("apps/Makefile"), "child-started:\n\t@echo child-started\n")?;
        fs::write(
            root.join("locket.toml"),
            format!(
                "schema_version=1\nproject_id='{PROJECT}'\nname='mutation'\ndefault_profile='dev'\n[paths.apps]\noptional_secrets=['SUBTREE_OPTIONAL']\n"
            ),
        )?;
        let _fixture = start_fixture_agent(root)?;
        // The agent holds the vault, so it writes the approval: no passphrase.
        let transcript = run_in_fixture_terminal(
            root,
            Path::new("apps"),
            &["run", "make", "child-started"],
            &[("type 'approve dev'", "approve dev")],
        )?;
        let approval: Value =
            serde_json::from_slice(&fs::read(root.join(".fixture-policy-approval"))?)?;
        assert_eq!(approval["operation"], "approve", "{transcript}");
        assert_eq!(approval["policies"][0]["name"], "dev");
        assert!(!transcript.contains("locket passphrase:"), "{transcript}");
        assert!(transcript.contains("child-started"), "{transcript}");
        let saved = locket_core::PolicyDocument::from_toml_str(&fs::read_to_string(
            root.join("locket.toml"),
        )?)?;
        let command = saved.commands.get("dev").ok_or(transcript)?;
        assert_eq!(command.optional_secrets, [] as [locket_core::SecretName; 0]);
        assert_eq!(saved.path_scopes["apps"].optional_secrets[0].as_str(), "SUBTREE_OPTIONAL");
        let audit_count: u32 = store.connection().query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'POLICY_UPDATE' AND status = 'SUCCESS'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(audit_count, 1);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn runtime_denials_keep_distinct_metadata_only_audit_reasons()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempfile::tempdir()?;
        let root = project.path();
        let _stop_daemon = StopAgent(root);
        let mut store = initialize_project_store(root)?;
        seed_fixture_audit_key(&store, root)?;
        let _fixture = start_fixture_agent(root)?;
        let fixture_dialog = &[("locket passphrase:", FIXTURE_PASSPHRASE)];
        let file_policy = POLICY.replace("PORT", "SERVICE_TOKEN").replace(
        "[variables.SERVICE_TOKEN]\nclassification = \"public\"\ntype = \"integer\"\ndefault = \"8000\"",
        "",
    );
        cache_policy(&mut store, root, &file_policy)?;
        fs::write(root.join(".settings"), "SERVICE_TOKEN=\"unterminated\n")?;
        run_in_fixture_terminal(root, Path::new("."), &["run", "serve"], fixture_dialog)?;

        let docker = root.join("docker");
        fs::write(&docker, "#!/bin/sh\nexit 7\n")?;
        fs::set_permissions(&docker, fs::Permissions::from_mode(0o700))?;
        let compose_policy =
            file_policy.replace("[\"parent\", { file = \".settings\" }]", "[\"compose\"]");
        cache_policy(&mut store, root, &compose_policy)?;
        run_in_fixture_terminal(root, Path::new("."), &["run", "serve"], fixture_dialog)?;

        let ide_policy = file_policy.replace("[\"parent\", { file = \".settings\" }]", "[\"ide\"]");
        cache_policy(&mut store, root, &ide_policy)?;
        for error in ["AgentUnavailable", "GrantRequired"] {
            fs::write(root.join(".fixture-reference-fault"), error)?;
            run_in_fixture_terminal(root, Path::new("."), &["run", "serve"], fixture_dialog)?;
        }
        store.connection().execute(
            "INSERT INTO secrets(
            id, project_id, profile_id, name, source, origin, required, current_version,
            state, created_at, updated_at, expires_at
         ) VALUES ('expired-fixture', ?1, ?2, 'SERVICE_TOKEN', 'user-local',
                   'manual', 0, 1, 'active', 1, 1, 2)",
            [PROJECT, PROFILE],
        )?;
        cache_policy(&mut store, root, &file_policy)?;
        run_in_fixture_terminal(root, Path::new("."), &["run", "serve"], fixture_dialog)?;

        let reasons = store
            .connection()
            .prepare(
                "SELECT json_extract(metadata_json, '$.failure_reason') FROM audit_log
              WHERE action = 'RUN_POLICY' AND status = 'DENIED' ORDER BY sequence",
            )?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            reasons,
            [
                "external_source_metadata_invalid",
                "external_source_unavailable",
                "agent_unavailable",
                "grant_required",
                "secret_expired"
            ]
        );
        assert_no_runtime_sessions(&store)?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn seed_fixture_audit_key(
        store: &Store,
        root: &Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use locket_crypto::KeyPurpose;
        use locket_platform::PassphraseFallbackMasterKeyStore;

        let master = [7; 32];
        let fallback =
            PassphraseFallbackMasterKeyStore::new(vault_dir(root)?.join("passphrase-fallback"));
        fallback.store_master_key(PROJECT, &master, FIXTURE_PASSPHRASE.as_bytes(), 1)?;
        seed_fixture_key(store, &master, "lk_key_mutation_audit", None, KeyPurpose::Audit)?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn seed_fixture_initialized_keys(
        store: &Store,
        root: &Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use locket_crypto::KeyPurpose;

        seed_fixture_audit_key(store, root)?;
        let master = [7; 32];
        for (id, profile_id, purpose) in [
            ("lk_key_mutation_metadata", None, KeyPurpose::ProjectMetadata),
            ("lk_key_mutation_secret", Some(PROFILE), KeyPurpose::ProfileSecret),
            ("lk_key_mutation_fingerprint", Some(PROFILE), KeyPurpose::ProfileFingerprint),
        ] {
            seed_fixture_key(store, &master, id, profile_id, purpose)?;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn seed_fixture_key(
        store: &Store,
        master: &[u8; 32],
        id: &str,
        profile_id: Option<&str>,
        purpose: locket_crypto::KeyPurpose,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use locket_crypto::{
            HkdfWrapInfo, KeyWrapAad, derive_wrapping_key_v1, key_wrap_aad_v1, wrap_key_material_v1,
        };

        let wrapping =
            derive_wrapping_key_v1(master, &HkdfWrapInfo::new(PROJECT, profile_id, purpose))?;
        let aad = key_wrap_aad_v1(&KeyWrapAad::new(PROJECT, id, profile_id, 0, purpose.into()))?;
        let wrapped = wrap_key_material_v1(&wrapping, &[11; 32], &aad)?;
        store.insert_key(&locket_store::KeyRecord {
            id: id.to_owned(),
            project_id: PROJECT.to_owned(),
            profile_id: profile_id.map(str::to_owned),
            purpose: purpose.as_str().to_owned(),
            wrapped_material: wrapped.ciphertext,
            nonce: wrapped.nonce,
            created_at: 1,
        })?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn run_in_fixture_terminal(
        root: &Path,
        relative_cwd: &Path,
        args: &[&str],
        dialog: &[(&str, &str)],
    ) -> Result<String, Box<dyn std::error::Error>> {
        let home = if relative_cwd == Path::new(".") { "." } else { ".." };
        let mut paths = vec![root.to_path_buf()];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        let child = Command::new("/usr/bin/script")
            .current_dir(root.join(relative_cwd))
            .args(["-q", "/dev/null", env!("CARGO_BIN_EXE_locket")])
            .args(args)
            .env("HOME", home)
            .env("PATH", std::env::join_paths(paths)?)
            .env("LOCKET_INSTANCE", "dev")
            .env("LOCKET_IDE_ENV_SESSION", "fixture-session")
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut child = FixtureAgent(child);
        let mut input = child.0.stdin.take().ok_or("missing terminal input")?;
        let mut output = child.0.stdout.take().ok_or("missing terminal output")?;
        let (sender, receiver) = std::sync::mpsc::channel();
        let _reader = std::thread::spawn(move || {
            let mut buffer = [0; 2048];
            while let Ok(count @ 1..) = output.read(&mut buffer) {
                if sender.send(buffer[..count].to_vec()).is_err() {
                    break;
                }
            }
        });
        let mut transcript = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(25);
        for (prompt, response) in dialog {
            while !String::from_utf8_lossy(&transcript).contains(prompt) {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let chunk = receiver.recv_timeout(remaining).map_err(|error| {
                    format!(
                        "fixture terminal did not show {prompt:?}: {error}: {}",
                        String::from_utf8_lossy(&transcript)
                    )
                })?;
                transcript.extend(chunk);
            }
            writeln!(input, "{response}")?;
            input.flush()?;
        }
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match receiver.recv_timeout(remaining) {
                Ok(chunk) => transcript.extend(chunk),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                Err(error) => return Err(error.into()),
            }
        }
        child.0.wait()?;
        Ok(String::from_utf8_lossy(&transcript).into_owned())
    }

    fn cache_policy(
        store: &mut Store,
        root: &Path,
        policy: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let source_path = root.canonicalize()?.join("locket.toml");
        fs::write(&source_path, policy)?;
        let raw: toml::Value = toml::from_str(policy)?;
        let digest = locket_core::policy::policy_source_digest(&raw, "serve")?;
        store.upsert_command_policy_index(
            PROJECT,
            "serve",
            &serde_json::to_value(&raw["commands"]["serve"])?,
            &json!({"source_path": source_path, "source_digest": digest}),
            1,
            None,
        )?;
        Ok(())
    }

    fn start_fixture_agent(root: &Path) -> Result<FixtureAgent, Box<dyn std::error::Error>> {
        let child = Command::new(std::env::current_exe()?)
            .current_dir(root)
            .args(["--exact", "unix_mutation_killers::fixture_agent_process"])
            .env(AGENT_FIXTURE_MODE, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()?;
        let mut fixture = FixtureAgent(child);
        let start = Instant::now();
        while !root.join(".fixture-agent-ready").is_file() {
            if fixture.0.try_wait()?.is_some() || start.elapsed() >= Duration::from_secs(10) {
                return Err("fixture agent did not open its socket".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(fixture)
    }

    struct FixtureAgent(Child);

    impl Drop for FixtureAgent {
        fn drop(&mut self) {
            let _ignored = self.0.kill();
            let _ignored = self.0.wait();
        }
    }

    #[test]
    fn fixture_agent_process() -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os(AGENT_FIXTURE_MODE).is_none() {
            return Ok(());
        }
        let local = Path::new(".");
        let dir = LocketInstance::Dev.agent_data_dir(
            std::env::consts::OS,
            local,
            Some(local.as_os_str()),
        );
        let socket = dir.join("agent.sock");
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
        fs::write(".fixture-agent-ready", [])?;
        for stream in listener.incoming() {
            let mut stream = stream?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut length = [0; 4];
            stream.read_exact(&mut length)?;
            let length = u32::from_le_bytes(length) as usize;
            if length > DEFAULT_MAX_MESSAGE_SIZE {
                return Err("fixture received an oversized agent frame".into());
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body)?;
            let request: RequestEnvelope = serde_json::from_slice(&body)?;
            let response = fixture_agent_response(&request)?;
            stream.write_all(&encode_frame(&response, DEFAULT_MAX_MESSAGE_SIZE)?)?;
        }
        Ok(())
    }

    fn fixture_agent_response(
        request: &RequestEnvelope,
    ) -> Result<ResponseEnvelope, Box<dyn std::error::Error>> {
        let payload = match request.method()? {
            AgentMethod::Status => {
                fs::write(".fixture-status-request", [])?;
                Ok(fixture_status(&request.payload))
            }
            AgentMethod::Unlock => {
                let mut observed = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(".fixture-unlock-requests")?;
                let metadata = json!({
                    "project_id": request.payload["project_id"],
                    "profile_id": request.payload["audit"]["profile_id"],
                    "ttl_seconds": request.payload["ttl_seconds"],
                });
                writeln!(observed, "{metadata}")?;
                if request.payload["verify_user"] == true {
                    fs::write(".fixture-unlock-request", [])?;
                }
                Ok(Value::Null)
            }
            AgentMethod::UnlockBatch => {
                fs::write(".fixture-unlock-batch-request", serde_json::to_vec(&request.payload)?)?;
                if let Ok(error) = fs::read_to_string(".fixture-unlock-batch-fault") {
                    return Ok(ResponseEnvelope::Error(ErrorEnvelope::new(
                        request.id.clone(),
                        error,
                        "unknown agent method",
                        false,
                    )));
                }
                let projects =
                    request.payload["projects"].as_array().ok_or("missing batch projects")?;
                let unlocked = projects
                    .iter()
                    .map(|item| {
                        json!({
                            "project_id": item["project_id"],
                            "ttl_seconds": item["ttl_seconds"],
                            "expires_at": 1_000_000_000_i64,
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(json!({ "unlocked": unlocked, "batch_size": projects.len() }))
            }
            AgentMethod::Lock => {
                let mut observed = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(".fixture-lock-requests")?;
                writeln!(observed, "{}", request.payload["project_id"])?;
                Ok(Value::Null)
            }
            AgentMethod::IdeEnvSession
                if request.payload["session_id"] == "fixture-session"
                    && request.payload["project_id"] == PROJECT =>
            {
                Ok(json!({"env_names":["OTHER_TOKEN","SERVICE_TOKEN"],"ttl_seconds_remaining":60}))
            }
            AgentMethod::ResolveReference
                if request.payload["reference"] == "lk://dev/SERVICE_TOKEN" =>
            {
                if let Ok(error) = fs::read_to_string(".fixture-reference-fault") {
                    return Ok(ResponseEnvelope::Error(ErrorEnvelope::new(
                        request.id.clone(),
                        error,
                        "fixture reference failure",
                        false,
                    )));
                }
                let mut observations = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(".fixture-resolutions")?;
                writeln!(observations, "lk://dev/SERVICE_TOKEN")?;
                Ok(json!({"value": "stored-fixture-value", "version": 1, "profile_id": PROFILE}))
            }
            AgentMethod::RequestGrant => fixture_grant_response(&request.payload),
            AgentMethod::ApproveCommandPolicies => fixture_policy_approval(&request.payload),
            // The CLI publishes approved policies after every approval.
            AgentMethod::RegisterCommandPolicies => Ok(Value::Null),
            // The fixture has no OS keychain entry for a local audit key, and
            // `locket run` refuses to spawn a child whose RUN_POLICY row it
            // could not write, so the fixture reserves and records the row.
            AgentMethod::ReserveRunAudit => Ok(json!({
                "reservation_id": "fixture-run-audit",
                "expires_at_unix_nanos": "4000000000000000000",
                "policy_digest": "fixture-policy-digest",
            })),
            AgentMethod::ObserveRunChild => Ok(json!({ "observed": true })),
            AgentMethod::RecordRunPolicy => {
                fs::write(".fixture-run-policy-record", serde_json::to_vec(&request.payload)?)?;
                Ok(json!({ "recorded": true }))
            }
            AgentMethod::RevokeGrant => {
                let id =
                    request.payload["grant_id"].as_str().ok_or("revocation needs a grant id")?;
                fs::write(".fixture-last-revoke", id)?;
                Ok(Value::Null)
            }
            other => return Err(format!("unexpected fixture request {other:?}").into()),
        }?;
        Ok(ResponseEnvelope::Success(SuccessEnvelope::new(request.id.clone(), payload)))
    }

    /// Writes the approved index rows and `POLICY_UPDATE` rows the agent
    /// would, with the fixture's audit key, and records the request.
    fn fixture_policy_approval(payload: &Value) -> Result<Value, Box<dyn std::error::Error>> {
        fs::write(".fixture-policy-approval", serde_json::to_vec(payload)?)?;
        let root = Path::new(payload["project_root"].as_str().ok_or("approval needs a root")?);
        let source_path = root.join("locket.toml");
        let document: toml::Value = toml::from_str(&fs::read_to_string(&source_path)?)?;
        // The CLI's store path is relative to its own working directory.
        let mut store = Store::open(vault_dir(root)?.join("store.db"))?;
        let operation = payload["operation"].as_str().ok_or("approval needs an operation")?;
        let mut approved = Vec::new();
        for policy in payload["policies"].as_array().ok_or("approval needs policies")? {
            let name = policy["name"].as_str().ok_or("approval needs a name")?;
            let digest = locket_core::policy::policy_source_digest(&document, name)?;
            if policy["source_digest"] != digest.as_str() {
                return Err("fixture approval of a changed source".into());
            }
            let metadata = json!({"schema_version":1,"action":"POLICY_UPDATE","status":"SUCCESS","command":"policy","operation":operation,"policy":name,"policy_name":name,"change_kind":operation,"metadata_only":true});
            let audit = locket_store::AuditWrite {
                project_id: PROJECT,
                profile_id: None,
                action: "POLICY_UPDATE",
                status: "SUCCESS",
                secret_name: None,
                command: Some("policy"),
                metadata_json: &metadata,
                timestamp: 2,
            };
            store.upsert_command_policy_index(
                PROJECT,
                name,
                &serde_json::to_value(&document["commands"][name])?,
                &json!({"source_path": source_path, "source_digest": digest}),
                2,
                Some(locket_store::AuditContext { key: &[11; 32], write: &audit }),
            )?;
            approved.push(name.to_owned());
        }
        Ok(json!({ "approved": approved }))
    }

    fn fixture_status(payload: &Value) -> Value {
        let requested = payload["project_id"].as_str();
        let fault = fs::read_to_string(".fixture-status-fault").unwrap_or_default();
        let (project, lock_state) = match (fault.as_str(), requested) {
            ("shared-locked", Some(SHARED_PROJECT)) => (SHARED_PROJECT, "locked"),
            ("project-locked", Some(PROJECT)) => (PROJECT, "locked"),
            ("shared-wrong-project", Some(SHARED_PROJECT)) => (PROJECT, "unlocked"),
            (_, project) => (project.unwrap_or(PROJECT), "unlocked"),
        };
        // The fixture stands in for an agent of this CLI's own version.
        json!({
            "agent_version": env!("CARGO_PKG_VERSION"),
            "project_id": project,
            "lock_state": lock_state,
        })
    }

    fn fixture_grant_response(payload: &Value) -> Result<Value, Box<dyn std::error::Error>> {
        let action = payload["action"].as_str().ok_or("grant request must include an action")?;
        let mut observations =
            fs::OpenOptions::new().create(true).append(true).open(".fixture-grant-actions")?;
        writeln!(observations, "{action}")?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let mut reply = json!({
            "grant_id": GRANT_ID,
            "project_id": payload["project_id"],
            "profile_id": payload["profile_id"],
            "action": payload["action"],
            "binding": payload["binding"],
            "ttl_seconds": payload["ttl_seconds"],
            "expires_at_unix_nanos": (now + 60_000_000_000).to_string(),
        });
        let fault = fs::read_to_string(".fixture-grant-fault").unwrap_or_default();
        match fault.as_str() {
            "binding" => reply["binding"]["process_start_time"] = json!("different-start"),
            "project" => reply["project_id"] = json!("separate-project"),
            "profile" => reply["profile_id"] = json!("separate-profile"),
            "action" => reply["action"] = json!("ResolveReference"),
            "id" => reply["grant_id"] = json!("invalid-fixture-id"),
            "stale" => reply["expires_at_unix_nanos"] = json!(now.to_string()),
            "expiry" => reply["expires_at_unix_nanos"] = json!("invalid-timestamp"),
            "ttl" => reply["ttl_seconds"] = json!(3601),
            "source-changed" => {
                let path = Path::new("locket.toml");
                let source = fs::read_to_string(path)?;
                fs::write(path, source.replace("child-started", "different-fixture-command"))?;
            }
            "" => {}
            _ => return Err("unknown fixture grant fault".into()),
        }
        Ok(reply)
    }

    fn denied_egress(root: &Path, binding: &str) -> Result<String, Box<dyn std::error::Error>> {
        let output = command(root)
            .args(["run", "--egress-host", binding, "--no-egress-tls-mitm", "serve"])
            .env_remove("PORT")
            .output()?;
        let stderr = String::from_utf8(output.stderr)?;
        assert_eq!(output.status.code(), Some(64), "{stderr}");
        assert!(!String::from_utf8(output.stdout)?.contains("child-started"));
        Ok(stderr)
    }

    fn vault_dir(root: &Path) -> Result<std::path::PathBuf, &'static str> {
        let data = LocketInstance::Dev.project_dirs().ok_or("missing application directory")?;
        Ok(if cfg!(target_os = "macos") {
            root.join("Library/Application Support").join(data.project_path())
        } else {
            root.join("data").join(data.project_path())
        })
    }

    fn initialize_project_store(root: &Path) -> Result<Store, Box<dyn std::error::Error>> {
        let vault_dir = vault_dir(root)?;
        fs::create_dir_all(&vault_dir)?;
        let mut store = Store::open(vault_dir.join("store.db"))?;
        store.initialize_schema()?;
        store.insert_project_if_absent(PROJECT, "mutation", 1)?;
        store.insert_profile_if_absent(PROFILE, PROJECT, "dev", false, 1)?;
        let root_hash = Sha256::digest(root.canonicalize()?.to_string_lossy().as_bytes()).into();
        store.trust_project_root(PROJECT, &root_hash, None, 1)?;
        Ok(store)
    }

    #[test]
    fn noninteractive_cli_policy_add_and_require_stay_unapproved_for_verify_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let workspace = tempfile::tempdir()?;
        let project = workspace.path().join("repo");
        let backup = workspace.path().join("backups");
        fs::create_dir(&project)?;
        let _store = initialize_project_store(&project)?;
        fs::write(
            project.join("locket.toml"),
            format!(
                "schema_version = 1\nproject_id = \"{PROJECT}\"\nname = \"mutation\"\ndefault_profile = \"dev\"\n"
            ),
        )?;

        let add = command(&project)
            .env("LOCKET_NO_PROMPT", "1")
            .args(["policy", "add", "check", "--", "/bin/sh", "-c", "exit 0"])
            .output()?;
        assert!(add.status.success(), "{}", String::from_utf8_lossy(&add.stderr));
        let add_stdout = String::from_utf8_lossy(&add.stdout);
        assert!(add_stdout.contains("approval: pending"), "{add_stdout}");

        let require = command(&project)
            .env("LOCKET_NO_PROMPT", "1")
            .args(["policy", "require", "check", "API_KEY"])
            .output()?;
        assert!(require.status.success(), "{}", String::from_utf8_lossy(&require.stderr));
        let require_stdout = String::from_utf8_lossy(&require.stdout);
        assert!(require_stdout.contains("approval: pending"), "{require_stdout}");

        fs::write(project.join(".env"), "API_KEY=fixture-value\n")?;
        let preview = command(&project)
            .env("LOCKET_NO_PROMPT", "1")
            .args([
                "import",
                ".env",
                "--archive",
                backup.to_str().ok_or("non-utf8 backup")?,
                "--verify-policy",
                "check",
                "--dry-run",
                "--json",
            ])
            .output()?;
        assert!(preview.status.success(), "{}", String::from_utf8_lossy(&preview.stderr));
        let report: Value = serde_json::from_slice(&preview.stdout)?;
        assert_eq!(report["verify_policy"], "check");
        assert_eq!(report["verify_policy_status"], "blocked");
        assert_eq!(report["verify_policy_blocked_reason"], "needs approval");
        assert_eq!(report["delete_env"], "kept");
        Ok(())
    }

    fn assert_no_runtime_sessions(store: &Store) -> Result<(), rusqlite::Error> {
        let count =
            store.connection().query_row("SELECT COUNT(*) FROM runtime_sessions", [], |row| {
                row.get::<_, u32>(0)
            })?;
        assert_eq!(count, 0);
        Ok(())
    }

    fn start_agent(project: &Path) -> Result<StopAgent<'_>, std::io::Error> {
        let cleanup = StopAgent(project);
        let started = command(project).args(["agent", "start"]).output()?;
        assert!(started.status.success(), "{}", String::from_utf8_lossy(&started.stderr));
        Ok(cleanup)
    }

    /// Stops a daemon started under `root`. The daemon runs in its own
    /// process group, so if `agent stop` fails it would outlive the test and
    /// its deleted temp dir; kill the PID it recorded instead.
    struct StopAgent<'a>(&'a Path);

    impl Drop for StopAgent<'_> {
        fn drop(&mut self) {
            let stopped = command(self.0)
                .args(["agent", "stop"])
                .output()
                .is_ok_and(|output| output.status.success());
            if !stopped {
                kill_recorded_daemon(self.0);
            }
        }
    }

    /// Sends SIGKILL to the PID in the daemon's pid file under `root`. With
    /// `HOME` and `XDG_RUNTIME_DIR` set to `.`, the agent directory is
    /// `Library/Application Support/locket-dev` on macOS and `locket-dev` on
    /// Linux.
    fn kill_recorded_daemon(root: &Path) {
        for pid_file in [
            root.join("Library/Application Support/locket-dev/agent.pid"),
            root.join("locket-dev/agent.pid"),
        ] {
            let Ok(raw) = fs::read_to_string(&pid_file) else { continue };
            let Ok(pid) = raw.trim().parse::<u32>() else { continue };
            if pid != std::process::id() {
                let _ignored = Command::new("kill").args(["-KILL", &pid.to_string()]).status();
            }
        }
    }

    fn command(project: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_locket"));
        // Relative socket paths stay within sockaddr_un's limit under long TMPDIRs.
        command
            .current_dir(project)
            .env("HOME", ".")
            .env("XDG_CONFIG_HOME", project.join("config"))
            .env("XDG_DATA_HOME", project.join("data"))
            .env("XDG_RUNTIME_DIR", ".")
            .env("LOCKET_INSTANCE", "dev")
            .stdin(Stdio::null());
        command
    }

    const POLICY: &str = r#"
schema_version = 1
project_id = "lk_proj_mutation"
name = "mutation"
default_profile = "dev"

[commands.serve]
argv = ["/bin/echo", "child-started"]
required_secrets = ["PORT"]
external_env_sources = ["parent", { file = ".settings" }]

[variables.PORT]
classification = "public"
type = "integer"
default = "8000"
"#;
}
