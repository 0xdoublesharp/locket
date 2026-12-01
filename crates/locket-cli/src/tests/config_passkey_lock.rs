#[allow(unused_imports)]
use super::*;

use locket_platform::{
    LocalUserVerification, LocalUserVerificationRequest, LocalUserVerifier,
    MemoryPlatformPasskeyRegistrar, PasskeyAssertionContext, PasskeyCeremonyContext,
    PasskeyCeremonyPurpose, PasskeyRegistration, PlatformError, PlatformPasskeyRegistrar,
};

#[test]
fn unlock_reason_requires_verification_and_conflicts_with_all()
-> Result<(), Box<dyn std::error::Error>> {
    use clap::error::ErrorKind;

    assert!(
        Cli::try_parse_from(["locket", "unlock", "--verify-user", "--reason", "Run lint"]).is_ok()
    );
    for (args, expected) in [
        (&["--reason", "Run lint"][..], ErrorKind::MissingRequiredArgument),
        (&["--all", "--verify-user", "--reason", "Run lint"][..], ErrorKind::ArgumentConflict),
    ] {
        let error =
            Cli::try_parse_from(["locket", "unlock"].into_iter().chain(args.iter().copied()))
                .err()
                .ok_or("expected argument parsing to fail")?;
        assert_eq!(error.kind(), expected);
    }
    Ok(())
}

#[test]
fn unlock_reason_rejects_blank_before_opening_the_store() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    let result = run_with_context(
        Cli::try_parse_from(["locket", "unlock", "--verify-user", "--reason", " \t "])?,
        &context,
        &mut Vec::new(),
    );
    assert_error_contains(result, "--reason must not be blank");
    assert!(!context.store_path.exists());
    Ok(())
}

#[test]
fn unlock_max_alias_round_trips_and_explicit_max_takes_precedence()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let context = test_context(&directory);
    let config = |args: &[&str]| -> Result<String, Box<dyn std::error::Error>> {
        let mut output = Vec::new();
        run_with_context(
            Cli::try_parse_from(["locket", "config"].into_iter().chain(args.iter().copied()))?,
            &context,
            &mut output,
        )?;
        Ok(String::from_utf8(output)?)
    };
    config(&["set", "agent.unlock_ttl", "8h"])?;
    assert_eq!(config(&["get", "agent.unlock_max"])?.trim(), "8h");
    fs::write(&context.config_path, "[agent]\nunlock_ttl='8h'\nunlock_max='4h'\n")?;
    let mut list_out = Vec::new();
    let mut list_err = Vec::new();
    crate::commands::config::config_list_to(&context, &mut list_out, &mut list_err)?;
    let list = String::from_utf8(list_out)?;
    let warnings = String::from_utf8(list_err)?;
    assert_eq!(list.matches("warning:").count(), 0, "warnings must go to stderr: {list}");
    assert_eq!(
        warnings.matches("warning:").count(),
        1,
        "expected conflict warning on stderr: {warnings}"
    );
    assert!(list.contains("agent.unlock_max=4h"));
    assert_eq!(config(&["get", "agent.unlock_ttl"])?.trim(), "4h");
    config(&["set", "agent.unlock_ttl", "6h"])?;
    assert_eq!(config(&["get", "agent.unlock_max"])?.trim(), "6h");
    let mut clean_out = Vec::new();
    let mut clean_err = Vec::new();
    crate::commands::config::config_list_to(&context, &mut clean_out, &mut clean_err)?;
    assert!(!String::from_utf8(clean_err)?.contains("warning:"));
    config(&["set", "agent.unlock_idle", "off"])?;
    assert_eq!(config(&["get", "agent.unlock_idle"])?.trim(), "off");
    assert!(config(&["set", "agent.unlock_max", "25h"]).is_err());
    assert!(config(&["set", "agent.unlock_idle", "25h"]).is_err());
    config(&["unset", "agent.unlock_max"])?;
    assert!(config(&["get", "agent.unlock_ttl"]).is_err());
    Ok(())
}

#[test]
fn config_commands_manage_allowlisted_non_secret_preferences()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    let mut empty_list = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "list"])?,
        &context,
        &mut empty_list,
    )?;
    assert_eq!(String::from_utf8(empty_list)?, "no config values\n");

    let mut set_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "privacy.redact_names", "true"])?,
        &context,
        &mut set_output,
    )?;
    assert_eq!(String::from_utf8(set_output)?, "set privacy.redact_names\n");

    let config_file = std::fs::read_to_string(directory.path().join("config.toml"))?;
    assert!(config_file.contains("[privacy]"));
    assert!(config_file.contains("redact_names = true"));

    let mut get_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "get", "privacy.redact_names"])?,
        &context,
        &mut get_output,
    )?;
    assert_eq!(String::from_utf8(get_output)?, "true\n");

    let mut duration_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "reveal.ttl", "5m"])?,
        &context,
        &mut duration_output,
    )?;
    assert_eq!(String::from_utf8(duration_output)?, "set reveal.ttl\n");

    let mut list_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "list"])?,
        &context,
        &mut list_output,
    )?;
    let list_output = String::from_utf8(list_output)?;
    assert!(list_output.contains("privacy.redact_names=true"));
    assert!(list_output.contains("reveal.ttl=5m"));

    let mut agent_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "agent.autostart", "false"])?,
        &context,
        &mut agent_output,
    )?;
    assert_eq!(String::from_utf8(agent_output)?, "set agent.autostart\n");

    let mut refresh_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "example.auto_refresh", "false"])?,
        &context,
        &mut refresh_output,
    )?;
    assert_eq!(String::from_utf8(refresh_output)?, "set example.auto_refresh\n");

    let mut retention_output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "config",
            "set",
            "runtime.session_secret_name_retention",
            "off",
        ])?,
        &context,
        &mut retention_output,
    )?;
    assert_eq!(String::from_utf8(retention_output)?, "set runtime.session_secret_name_retention\n");

    let mut unset_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "unset", "privacy.redact_names"])?,
        &context,
        &mut unset_output,
    )?;
    assert_eq!(String::from_utf8(unset_output)?, "unset privacy.redact_names\n");

    let mut get_unset_output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "config", "get", "privacy.redact_names"])?,
        &context,
        &mut get_unset_output,
    );
    assert_error_contains(result, "config key is not set");
    Ok(())
}

#[test]
fn config_commands_manage_documented_non_secret_preferences()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    for (key, value) in [
        ("ui.theme", "dark"),
        ("ui.density", "compact"),
        ("editor.default", "vim"),
        ("agent.unlock_ttl", "15m"),
        ("rotation.max_grace_ttl", "30d"),
        ("updates.channel", "stable"),
        ("updates.manifest_url", "https://updates.example.test/manifest.json"),
        ("user_verification_required_for.unlock", "true"),
        ("user_verification_required_for.dangerous_profile_switch", "true"),
    ] {
        let mut output = Vec::new();
        run_with_context(
            Cli::try_parse_from(["locket", "config", "set", key, value])?,
            &context,
            &mut output,
        )?;
        assert_eq!(String::from_utf8(output)?, format!("set {key}\n"));
    }

    let mut list_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "list"])?,
        &context,
        &mut list_output,
    )?;
    let list_output = String::from_utf8(list_output)?;
    assert!(list_output.contains("ui.theme=dark"));
    assert!(list_output.contains("editor.default=vim"));
    assert!(
        list_output.contains("updates.manifest_url=https://updates.example.test/manifest.json")
    );
    assert!(list_output.contains("user_verification_required_for.unlock=true"));
    Ok(())
}

#[test]
fn config_set_rejects_unknown_keys_invalid_values_and_secret_like_values()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    let mut output = Vec::new();
    let unknown = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "provider.token", "false"])?,
        &context,
        &mut output,
    );
    assert_error_contains(unknown, "unsupported config key");

    let mut output = Vec::new();
    let invalid_bool = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "agent.autostart", "yes"])?,
        &context,
        &mut output,
    );
    assert_error_contains(invalid_bool, "true or false");

    let mut output = Vec::new();
    let oversized_ttl = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "reveal.ttl", "6m"])?,
        &context,
        &mut output,
    );
    assert_error_contains(oversized_ttl, "5m or less");

    let mut output = Vec::new();
    let invalid_retention = run_with_context(
        Cli::try_parse_from([
            "locket",
            "config",
            "set",
            "runtime.session_secret_name_retention",
            "forever",
        ])?,
        &context,
        &mut output,
    );
    assert_error_contains(invalid_retention, "duration or off");

    let mut output = Vec::new();
    let invalid_theme = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "ui.theme", "purple"])?,
        &context,
        &mut output,
    );
    assert_error_contains(invalid_theme, "system, light, or dark");

    let mut output = Vec::new();
    let invalid_editor = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "editor.default", "~/bin/editor"])?,
        &context,
        &mut output,
    );
    assert_error_contains(invalid_editor, "shell expansion");

    let mut output = Vec::new();
    let invalid_rotation = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "rotation.max_grace_ttl", "31d"])?,
        &context,
        &mut output,
    );
    assert_error_contains(invalid_rotation, "30d or less");

    let mut output = Vec::new();
    let invalid_shell = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "shell.integration", "always"])?,
        &context,
        &mut output,
    );
    assert_error_contains(invalid_shell, "shell.integration was removed in 0.4");

    let mut output = Vec::new();
    let invalid_manifest = run_with_context(
        Cli::try_parse_from([
            "locket",
            "config",
            "set",
            "updates.manifest_url",
            "http://updates.example.test/manifest.json",
        ])?,
        &context,
        &mut output,
    );
    assert_error_contains(invalid_manifest, "HTTPS URL");

    let mut output = Vec::new();
    let token = run_with_context(
        Cli::try_parse_from([
            "locket",
            "config",
            "set",
            "reveal.ttl",
            "sk_test_sampleTokenValue123",
        ])?,
        &context,
        &mut output,
    );
    assert_error_contains(token, "looks like a secret");
    assert!(!directory.path().join("config.toml").exists());
    Ok(())
}

#[test]
fn config_value_validation_errors_are_typed_metadata_failures()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    assert_typed_config_error(
        run_with_context(
            Cli::try_parse_from(["locket", "config", "set", "agent.autostart", "yes"])?,
            &context,
            &mut Vec::new(),
        ),
        locket_core::LocketError::MetadataInvalid,
        "true or false",
    )?;
    assert_typed_config_error(
        run_with_context(
            Cli::try_parse_from(["locket", "config", "set", "reveal.ttl", "not-a-duration"])?,
            &context,
            &mut Vec::new(),
        ),
        locket_core::LocketError::MetadataInvalid,
        "invalid config duration",
    )?;
    for value in ["0s", "1h30m", "1.5h", "1H", " 1h", "1h "] {
        assert_typed_config_error(
            run_with_context(
                Cli::try_parse_from(["locket", "config", "set", "agent.unlock_ttl", value])?,
                &context,
                &mut Vec::new(),
            ),
            locket_core::LocketError::MetadataInvalid,
            "invalid config duration",
        )?;
    }
    assert_typed_config_error(
        run_with_context(
            Cli::try_parse_from([
                "locket",
                "config",
                "set",
                "updates.manifest_url",
                "http://updates.example.test/manifest.json",
            ])?,
            &context,
            &mut Vec::new(),
        ),
        locket_core::LocketError::MetadataInvalid,
        "HTTPS URL",
    )?;
    assert_typed_config_error(
        run_with_context(
            Cli::try_parse_from([
                "locket",
                "config",
                "set",
                "reveal.ttl",
                "sk_test_sampleTokenValue123",
            ])?,
            &context,
            &mut Vec::new(),
        ),
        locket_core::LocketError::MetadataLooksLikeSecret,
        "looks like a secret",
    )?;

    fs::write(directory.path().join("config.toml"), "[privacy]\nredact_names = \"yes\"\n")?;
    assert_typed_config_error(
        run_with_context(
            Cli::try_parse_from(["locket", "config", "get", "privacy.redact_names"])?,
            &context,
            &mut Vec::new(),
        ),
        locket_core::LocketError::MetadataInvalid,
        "invalid stored config value",
    )?;

    fs::write(directory.path().join("config.toml"), "agent = \"not-a-table\"\n")?;
    assert_typed_config_error(
        run_with_context(
            Cli::try_parse_from(["locket", "config", "set", "agent.autostart", "true"])?,
            &context,
            &mut Vec::new(),
        ),
        locket_core::LocketError::MetadataInvalid,
        "config section is not a table",
    )?;
    Ok(())
}

#[test]
fn config_get_and_list_reject_malformed_stored_values() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    fs::write(directory.path().join("config.toml"), "[privacy]\nredact_names = \"yes\"\n")?;

    let mut get_output = Vec::new();
    let get = run_with_context(
        Cli::try_parse_from(["locket", "config", "get", "privacy.redact_names"])?,
        &context,
        &mut get_output,
    );
    assert_error_contains(get, "invalid stored config value for privacy.redact_names");

    let mut list_output = Vec::new();
    let list = run_with_context(
        Cli::try_parse_from(["locket", "config", "list"])?,
        &context,
        &mut list_output,
    );
    assert_error_contains(list, "invalid stored config value for privacy.redact_names");
    Ok(())
}

#[test]
fn config_security_relevant_updates_write_metadata_only_audit_when_project_exists()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut init_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut init_output,
    )?;

    let mut set_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "agent.autostart", "true"])?,
        &context,
        &mut set_output,
    )?;

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'CONFIG_UPDATE'",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"key\":\"agent.autostart\""));
    assert!(metadata.contains("\"operation\":\"set\""));
    assert!(!metadata.contains("true"));
    Ok(())
}

fn initialize_project_and_device(
    context: &RuntimeContext,
) -> Result<(), Box<dyn std::error::Error>> {
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        context,
        &mut Vec::new(),
    )?;
    run_with_context(Cli::try_parse_from(["locket", "device", "init"])?, context, &mut Vec::new())?;
    Ok(())
}

#[test]
fn passkey_register_is_unavailable_without_writing_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    initialize_project_and_device(&context)?;
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let project_id = resolved.config.project_id.to_string();

    let mut register_output = Vec::new();
    let register = run_with_context(
        Cli::try_parse_from(["locket", "passkey", "register", "--label", "work-laptop"])?,
        &context,
        &mut register_output,
    );
    let Err(error) = register else {
        return Err("registration must fail without a platform passkey integration".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::PolicyValidationIncomplete.exit_code(),);
    assert_eq!(register_output.len(), 0);

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let credentials = store.list_passkey_credentials(&project_id, true)?;
    assert_eq!(credentials.len(), 0);
    let denied: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PASSKEY_REGISTER' AND status = 'DENIED'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(denied, 1);

    // Lock in the failure-path audit shape required by docs/specs/crypto.md:
    // PASSKEY_REGISTER DENIED rows must carry `passkey_id` (null when no
    // credential could be minted), `credential_id_prefix` (null), an
    // `auth_result` mapped from the platform error, and a
    // `failure_reason` derived from that error's display impl.
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PASSKEY_REGISTER' AND status = 'DENIED'",
        [],
        |row| row.get(0),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["action"], "PASSKEY_REGISTER");
    assert_eq!(metadata["status"], "DENIED");
    assert_eq!(metadata["command"], "passkey register");
    assert!(metadata["passkey_id"].is_null(), "passkey_id null when no credential minted");
    assert!(metadata["credential_id_prefix"].is_null());
    assert_eq!(metadata["auth_result"], "unsupported");
    assert_eq!(metadata["failure_reason"], "platform passkey unsupported");
    Ok(())
}

#[test]
fn passkey_unavailable_is_reported_before_requesting_user_verification()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    initialize_project_and_device(&context)?;
    let context =
        context_with_user_verifier(&context, Arc::new(MemoryLocalUserVerifier::denying()));
    let result = run_with_context(
        Cli::try_parse_from(["locket", "passkey", "register", "--label", "laptop"])?,
        &context,
        &mut Vec::new(),
    );
    assert_error_contains(result, "libfido2 1.17+");
    Ok(())
}

#[test]
fn passkey_register_via_memory_registrar_writes_credential_and_audit()
-> Result<(), Box<dyn std::error::Error>> {
    use locket_platform::{MemoryPlatformPasskeyRegistrar, PasskeyRegistration};
    let directory = tempdir()?;
    let context = test_context(&directory);
    initialize_project_and_device(&context)?;
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let project_id = resolved.config.project_id.to_string();
    let registration = PasskeyRegistration {
        credential_id: vec![0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78, 0x9a],
        public_key: vec![0x01, 0x02, 0x03, 0x04],
        user_handle: vec![0x55; 32],
        transports: vec!["internal".to_owned(), "hybrid".to_owned()],
        prf_capable: true,
        backup_eligible: Some(true),
        backup_state: Some(false),
    };
    let registrar = Arc::new(MemoryPlatformPasskeyRegistrar::allowing(registration, [7_u8; 32]));
    let registered_context = super::context_with_passkey_registrar(&context, registrar);

    let mut register_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "passkey", "register", "--label", "work-laptop"])?,
        &registered_context,
        &mut register_output,
    )?;
    let register_output = String::from_utf8(register_output)?;
    assert!(register_output.contains("passkey: registered"));
    assert!(register_output.contains("credential_id_prefix: abcdef123456"));
    assert!(register_output.contains("rp_id: locket.localhost"));
    assert!(register_output.contains("prf_capable: yes"));
    assert!(register_output.contains("prf_wrapped: yes"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let credentials = store.list_passkey_credentials(&project_id, false)?;
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].label, "work-laptop");
    assert!(!register_output.contains("555555555555"));
    assert_eq!(credentials[0].public_key, vec![0x01, 0x02, 0x03, 0x04]);
    assert_eq!(credentials[0].user_handle, vec![0x55; 32]);
    assert_eq!(credentials[0].transports, vec!["internal".to_owned(), "hybrid".to_owned()]);
    assert!(credentials[0].prf_capable);
    assert!(store.get_passkey_prf_wrap(&project_id, &credentials[0].id)?.is_some());
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PASSKEY_REGISTER' AND status = 'SUCCESS'",
        [],
        |row| row.get(0),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["action"], "PASSKEY_REGISTER");
    assert_eq!(metadata["status"], "SUCCESS");
    assert_eq!(metadata["command"], "passkey register");
    assert_eq!(metadata["auth_result"], "success");
    assert_eq!(metadata["credential_id_prefix"], "abcdef123456");
    assert_eq!(metadata["prf_capable"], true);
    // PASSKEY_REGISTER schema (docs/specs/crypto.md) requires
    // `passkey_id`, `credential_id_prefix`, and `auth_result` on the
    // success row. The validator pins these as required fields; pin
    // them at the test level too so a regression that drops a field
    // trips this contract before it reaches the validator.
    assert!(
        metadata["passkey_id"].as_str().is_some_and(|id| id.starts_with("lk_passkey_")),
        "passkey_id must be a `lk_passkey_*` identifier, got {:?}",
        metadata["passkey_id"],
    );
    Ok(())
}

#[test]
fn passkey_enrollment_failure_never_leaves_partial_credentials()
-> Result<(), Box<dyn std::error::Error>> {
    struct Registrar {
        reject_prf: bool,
    }
    impl PlatformPasskeyRegistrar for Registrar {
        fn supports_registration(&self) -> bool {
            true
        }
        fn register_passkey(
            &self,
            _: &str,
            _: &str,
        ) -> Result<locket_platform::PasskeyRegistration, PlatformError> {
            Ok(locket_platform::PasskeyRegistration {
                credential_id: vec![3; 32],
                public_key: vec![4; 65],
                user_handle: vec![5; 32],
                transports: vec!["usb".to_owned()],
                prf_capable: true,
                backup_eligible: None,
                backup_state: None,
            })
        }
        fn evaluate_prf(
            &self,
            _: locket_platform::PasskeyAssertionContext<'_>,
            _: &[u8],
        ) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> {
            if self.reject_prf {
                Err(PlatformError::PasskeyAuthFailed)
            } else {
                Ok(zeroize::Zeroizing::new([6; 32]))
            }
        }
    }
    for failure in ["prf", "wrap", "audit"] {
        let directory = tempdir()?;
        let context = test_context(&directory);
        initialize_project_and_device(&context)?;
        let context = super::context_with_passkey_registrar(
            &context,
            Arc::new(Registrar { reject_prf: failure == "prf" }),
        );
        let resolved = crate::resolve_project(&context.cwd)?.ok_or("missing project")?;
        let store = locket_store::Store::open(directory.path().join("store.db"))?;
        match failure {
            "wrap" => store.connection().execute_batch(
                "CREATE TRIGGER reject_wrap BEFORE INSERT ON passkey_prf_wraps BEGIN SELECT RAISE(ABORT,'fixture wrap failure'); END;",
            )?,
            "audit" => store.connection().execute_batch(
                "CREATE TRIGGER reject_passkey_audit BEFORE INSERT ON audit_log WHEN NEW.action='PASSKEY_REGISTER' AND NEW.status='SUCCESS' BEGIN SELECT RAISE(ABORT,'fixture audit failure'); END;",
            )?,
            _ => {}
        }
        let mut output = Vec::new();
        let result = run_with_context(
            Cli::try_parse_from(["locket", "passkey", "register", "--label", "external-key"])?,
            &context,
            &mut output,
        );
        assert!(result.is_err(), "{failure} must fail enrollment");
        assert_eq!(output, [] as [u8; 0]);
        if failure == "prf" {
            assert_eq!(
                store.connection().query_row(
                    "SELECT COUNT(*) FROM audit_log WHERE action='PASSKEY_REGISTER' AND status='DENIED'",
                    [], |row| row.get::<_, i64>(0),
                )?,
                1,
                "failed second authenticator ceremony must be audited",
            );
        }
        assert_eq!(
            store.list_passkey_credentials(resolved.config.project_id.as_str(), true)?,
            vec![]
        );
        for table in
            ["passkey_prf_wraps", "audit_log WHERE action='PASSKEY_REGISTER' AND status='SUCCESS'"]
        {
            assert_eq!(
                store.connection().query_row(
                    &format!("SELECT COUNT(*) FROM {table}"),
                    [],
                    |row| row.get::<_, i64>(0)
                )?,
                0,
                "{failure}: {table}"
            );
        }
    }
    Ok(())
}

struct RecordingPasskey(MemoryPlatformPasskeyRegistrar, std::sync::mpsc::Sender<String>);

impl RecordingPasskey {
    fn record(&self, ceremony: PasskeyCeremonyContext<'_>) -> Result<(), PlatformError> {
        self.1
            .send(format!(
                "{:?} {} {} {:?}",
                ceremony.purpose, ceremony.vault_label, ceremony.credential_label, ceremony.step
            ))
            .map_err(|_| PlatformError::PasskeyAuthFailed)
    }
}

impl PlatformPasskeyRegistrar for RecordingPasskey {
    fn supports_registration(&self) -> bool {
        true
    }

    fn register_passkey(
        &self,
        label: &str,
        relying_party_id: &str,
    ) -> Result<PasskeyRegistration, PlatformError> {
        self.0.register_passkey(label, relying_party_id)
    }

    fn register_passkey_with_context(
        &self,
        ceremony: PasskeyCeremonyContext<'_>,
        relying_party_id: &str,
    ) -> Result<PasskeyRegistration, PlatformError> {
        self.record(ceremony)?;
        self.0.register_passkey(ceremony.credential_label, relying_party_id)
    }

    fn evaluate_prf(
        &self,
        credential: PasskeyAssertionContext<'_>,
        salt: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> {
        self.0.evaluate_prf(credential, salt)
    }

    fn evaluate_prf_with_context(
        &self,
        credential: PasskeyAssertionContext<'_>,
        ceremony: PasskeyCeremonyContext<'_>,
        salt: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> {
        self.record(ceremony)?;
        self.0.evaluate_prf(credential, salt)
    }
}

struct RecordingVerifier(std::sync::mpsc::Sender<String>);

impl LocalUserVerifier for RecordingVerifier {
    fn verify_user(
        &self,
        request: &LocalUserVerificationRequest,
    ) -> Result<LocalUserVerification, PlatformError> {
        self.0
            .send(request.reason.clone())
            .map_err(|_| PlatformError::LocalUserVerificationUnavailable)?;
        MemoryLocalUserVerifier::allowing().verify_user(request)
    }
}

#[test]
fn passkey_unlock_round_trips_master_key_through_prf() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    initialize_project_and_device(&context)?;
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let project_id = resolved.config.project_id.to_string();

    let registration = PasskeyRegistration {
        credential_id: vec![0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0],
        public_key: vec![0x01, 0x02],
        user_handle: vec![0x66; 32],
        transports: vec!["internal".to_owned()],
        prf_capable: true,
        backup_eligible: Some(false),
        backup_state: Some(false),
    };
    let (record_prompt, prompts) = std::sync::mpsc::channel();
    let registrar = Arc::new(RecordingPasskey(
        MemoryPlatformPasskeyRegistrar::allowing(registration, [13_u8; 32]),
        record_prompt.clone(),
    ));
    let registered_context = super::context_with_passkey_registrar(&context, registrar);
    let registered_context =
        context_with_user_verifier(&registered_context, Arc::new(RecordingVerifier(record_prompt)));
    run_with_context(
        Cli::try_parse_from(["locket", "passkey", "register", "--label", "work-laptop"])?,
        &registered_context,
        &mut Vec::new(),
    )?;

    let stored_master =
        registered_context.key_store.load_master_key(&project_id).map(|key| *key)?;
    registered_context.key_store.delete_master_key(&project_id)?;
    assert!(registered_context.key_store.load_master_key(&project_id).is_err());

    // Possession of the PRF wrap must not bypass fresh local verification.
    let denied_context = context_with_user_verifier(
        &registered_context,
        Arc::new(MemoryLocalUserVerifier::denying()),
    );
    let denied = run_with_context(
        Cli::try_parse_from(["locket", "passkey", "unlock"])?,
        &denied_context,
        &mut Vec::new(),
    );
    assert_error_contains(denied, "local user verification failed");
    assert!(registered_context.key_store.load_master_key(&project_id).is_err());

    let mut unlock_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "passkey", "unlock"])?,
        &registered_context,
        &mut unlock_output,
    )?;
    let unlock_output = String::from_utf8(unlock_output)?;
    assert!(unlock_output.contains("passkey: unlocked"));
    assert!(unlock_output.contains("vault: app"));
    assert!(unlock_output.contains(
        "vault_key_status: recovered to local key store (run `locket unlock` to unlock the running agent)"
    ));
    assert!(unlock_output.contains("master_key_source:"));
    assert_eq!(
        prompts.try_iter().collect::<Vec<_>>(),
        [
            "register security key \"work-laptop\" for Locket vault app".to_owned(),
            format!("{:?} app work-laptop Some((1, 2))", PasskeyCeremonyPurpose::Register),
            format!("{:?} app work-laptop Some((2, 2))", PasskeyCeremonyPurpose::WrapVaultKey),
            "recover vault key for Locket vault app using security key \"work-laptop\"".to_owned(),
            format!("{:?} app work-laptop None", PasskeyCeremonyPurpose::UnlockVault),
        ]
    );

    let recovered = registered_context.key_store.load_master_key(&project_id)?;
    assert_eq!(*recovered, stored_master);

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PASSKEY_AUTH' AND status = 'SUCCESS'",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"auth_result\":\"success\""));
    assert!(metadata.contains("\"credential_id_prefix\":\"123456789abc\""));
    Ok(())
}

#[test]
fn passkey_unlock_with_wrong_prf_output_fails_integrity() -> Result<(), Box<dyn std::error::Error>>
{
    use locket_platform::{MemoryPlatformPasskeyRegistrar, PasskeyRegistration};

    let directory = tempdir()?;
    let context = test_context(&directory);
    initialize_project_and_device(&context)?;

    let credential_id = vec![0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
    let registration = PasskeyRegistration {
        credential_id: credential_id.clone(),
        public_key: vec![0x01, 0x02],
        user_handle: vec![0x77; 32],
        transports: vec!["internal".to_owned()],
        prf_capable: true,
        backup_eligible: Some(false),
        backup_state: Some(false),
    };
    let registered_context = super::context_with_passkey_registrar(
        &context,
        Arc::new(MemoryPlatformPasskeyRegistrar::allowing(registration, [7_u8; 32])),
    );
    run_with_context(
        Cli::try_parse_from(["locket", "passkey", "register", "--label", "work-laptop"])?,
        &registered_context,
        &mut Vec::new(),
    )?;

    let wrong_context = super::context_with_passkey_registrar(
        &registered_context,
        Arc::new(MemoryPlatformPasskeyRegistrar::with_known_credential([99_u8; 32], credential_id)),
    );
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "passkey", "unlock"])?,
        &wrong_context,
        &mut output,
    );
    let Err(error) = result else {
        return Err("wrong PRF output must fail unlock".into());
    };
    assert!(matches!(error, crate::CliError::Crypto(locket_crypto::CryptoError::DecryptionFailed)));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let denied: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PASSKEY_AUTH' AND status = 'DENIED'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(denied, 1);
    Ok(())
}

#[test]
fn passkey_unlock_without_registered_passkey_fails() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "passkey", "unlock"])?,
        &context,
        &mut output,
    );
    let Err(error) = result else {
        return Err("unlock without registered passkeys must fail".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::InvalidReference.exit_code(),);
    assert!(error.to_string().to_lowercase().contains("passkey"));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn passkey_list_and_remove_use_project_store_and_audit() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context_with_confirmation(&directory, "work-laptop\n");
    initialize_project_and_device(&context)?;
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let project_id = resolved.config.project_id.to_string();
    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let credential = locket_store::PasskeyCredentialRecord {
        id: "lk_passkey_test".to_owned(),
        project_id: project_id.clone(),
        device_id: store
            .get_active_local_device(&project_id)?
            .ok_or("local device should exist")?
            .id,
        member_id: None,
        label: "work-laptop".to_owned(),
        credential_id: vec![0xab, 0xcd, 0xef, 0x12, 0x34, 0x56],
        public_key: vec![0x01, 0x02, 0x03, 0x04],
        user_handle: vec![0x88; 32],
        transports: vec!["internal".to_owned(), "usb".to_owned()],
        prf_capable: true,
        webauthn_relying_party_id: locket_store::DEFAULT_WEBAUTHN_RELYING_PARTY_ID.to_owned(),
        backup_eligible: Some(true),
        backup_state: Some(false),
        created_at: 100,
        last_used_at: Some(200),
        revoked_at: None,
    };
    store.insert_passkey_credential(&credential)?;

    let mut list_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "passkey", "list"])?,
        &context,
        &mut list_output,
    )?;
    let list_output = String::from_utf8(list_output)?;
    assert!(list_output.contains("work-laptop"));
    assert!(list_output.contains("credential_id_prefix=abcdef123456"));
    assert!(list_output.contains("rp_id=locket.localhost"));
    assert!(list_output.contains("transports=internal,usb"));
    assert!(list_output.contains("prf=yes"));
    assert!(list_output.contains("backup_eligible=yes"));
    assert!(list_output.contains("backup_state=no"));
    assert!(list_output.contains("private_key_material: never displayed"));

    let second = locket_store::PasskeyCredentialRecord {
        id: "lk_passkey_other".to_owned(),
        credential_id: vec![0xab, 0x11, 0x22, 0x33, 0x44],
        label: "second-key".to_owned(),
        ..credential
    };
    store.insert_passkey_credential(&second)?;
    for action in ["remove", "unlock"] {
        let mut output = Vec::new();
        let result = run_with_context(
            Cli::try_parse_from(["locket", "passkey", action, "ab"])?,
            &context,
            &mut output,
        );
        assert!(matches!(result, Err(crate::CliError::Typed {
            kind: locket_core::LocketError::MetadataInvalid, ref message,
        }) if message.contains("identifier is ambiguous")));
        assert_eq!(output, b"");
    }
    assert_eq!(store.list_passkey_credentials(&project_id, false)?.len(), 2);
    store.revoke_passkey_credential(&project_id, &second.id, 300)?;
    let wrong_confirmation = context_with_confirmation(&context, "different key");
    let result = run_with_context(
        Cli::try_parse_from(["locket", "passkey", "remove", "work-laptop"])?,
        &wrong_confirmation,
        &mut Vec::new(),
    );
    assert!(matches!(
        result,
        Err(crate::CliError::Typed { kind: locket_core::LocketError::ConfirmationFailed, .. })
    ));
    assert_eq!(store.list_passkey_credentials(&project_id, false)?.len(), 1);

    let mut remove_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "passkey", "remove", "work-laptop"])?,
        &context,
        &mut remove_output,
    )?;
    let remove_output = String::from_utf8(remove_output)?;
    assert!(remove_output.contains("passkey: revoked"));
    assert!(remove_output.contains("passkey_id: lk_passkey_test"));
    assert!(remove_output.contains("rp_id: locket.localhost"));
    assert!(!remove_output.contains("abcdef123456abcdef"));

    let active = store.list_passkey_credentials(&project_id, false)?;
    assert_eq!(active.len(), 0);
    let all = store.list_passkey_credentials(&project_id, true)?;
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|key| key.revoked_at.is_some()));
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PASSKEY_REMOVE'",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"credential_id_prefix\":\"abcdef123456\""));
    assert!(metadata.contains("\"webauthn_relying_party_id\":\"locket.localhost\""));
    assert!(metadata.contains("\"backup_eligible\":true"));
    assert!(metadata.contains("\"backup_state\":false"));
    assert!(!metadata.contains("abcdef123456abcdef"));
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["user_verification"]["required"], true);
    assert_eq!(metadata["user_verification"]["satisfied"], true);
    assert_eq!(metadata["user_verification"]["method"], "test");
    Ok(())
}

#[test]
fn passkey_remove_requires_fresh_user_verification_before_revocation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context_with_confirmation(&directory, "work-laptop\n");
    initialize_project_and_device(&context)?;
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let project_id = resolved.config.project_id.to_string();
    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let credential = locket_store::PasskeyCredentialRecord {
        id: "lk_passkey_test".to_owned(),
        project_id: project_id.clone(),
        device_id: store
            .get_active_local_device(&project_id)?
            .ok_or("local device should exist")?
            .id,
        member_id: None,
        label: "work-laptop".to_owned(),
        credential_id: vec![0xab, 0xcd, 0xef, 0x12, 0x34, 0x56],
        public_key: vec![0x01, 0x02, 0x03, 0x04],
        user_handle: vec![0x99; 32],
        transports: vec!["internal".to_owned()],
        prf_capable: true,
        webauthn_relying_party_id: locket_store::DEFAULT_WEBAUTHN_RELYING_PARTY_ID.to_owned(),
        backup_eligible: Some(true),
        backup_state: Some(false),
        created_at: 100,
        last_used_at: None,
        revoked_at: None,
    };
    store.insert_passkey_credential(&credential)?;

    let denied_context =
        context_with_user_verifier(&context, Arc::new(MemoryLocalUserVerifier::denying()));
    let mut remove_output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "passkey", "remove", "work-laptop"])?,
        &denied_context,
        &mut remove_output,
    );
    let Err(error) = result else {
        return Err("passkey removal must require local user verification".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::UserVerificationFailed.exit_code());
    assert!(error.to_string().contains("local user verification"));
    assert_eq!(String::from_utf8(remove_output)?, "");

    let active = store.list_passkey_credentials(&project_id, false)?;
    assert_eq!(active.len(), 1);
    assert!(active[0].revoked_at.is_none());
    let remove_count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PASSKEY_REMOVE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(remove_count, 0);
    Ok(())
}

#[test]
fn run_redaction_config_accepts_only_the_three_modes() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    for mode in ["auto", "always", "never"] {
        run_with_context(
            Cli::try_parse_from(["locket", "config", "set", "run.redact_output", mode])?,
            &context,
            &mut Vec::new(),
        )?;
        let mut get = Vec::new();
        run_with_context(
            Cli::try_parse_from(["locket", "config", "get", "run.redact_output"])?,
            &context,
            &mut get,
        )?;
        assert_eq!(String::from_utf8(get)?.trim(), mode);
        let document = locket_core::PolicyDocument::from_toml_str(&format!(
            "schema_version = 1\n[run]\nredact_output = '{mode}'\n"
        ))?;
        assert_eq!(document.output_redaction, Some(mode.parse()?));
    }
    assert!(
        locket_core::PolicyDocument::from_toml_str(
            "schema_version = 1\n[run]\nredact_output = 'sometimes'\n"
        )
        .is_err()
    );
    let bad = run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "run.redact_output", "sometimes"])?,
        &context,
        &mut Vec::new(),
    );
    assert!(matches!(
        bad,
        Err(crate::CliError::Typed { kind: locket_core::LocketError::MetadataInvalid, .. })
    ));
    for command in ["run", "exec"] {
        assert!(
            Cli::try_parse_from([
                "locket",
                command,
                "--redact-output",
                "--no-redact-output",
                "--",
                "true"
            ])
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn lock_and_unlock_use_direct_metadata_only_mode() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    let mut lock_output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "lock"])?, &context, &mut lock_output)?;
    let lock_output = String::from_utf8(lock_output)?;
    assert!(lock_output.contains("no agent-held keys"));
    assert!(lock_output.contains("metadata_only: yes"));

    let mut init_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut init_output,
    )?;

    let mut unlock_output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "unlock"])?, &context, &mut unlock_output)?;
    let unlock_output = String::from_utf8(unlock_output)?;
    assert!(unlock_output.contains("metadata-only direct CLI unlock succeeded"));
    assert!(unlock_output.contains("unlock_method: OsKeychain"));
    assert!(unlock_output.contains("cached_keys: no"));
    assert!(unlock_output.contains("verify_user: not requested"));
    let mut fallback = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "unlock", "--shared"])?,
        &context,
        &mut fallback,
    );
    assert!(matches!(
        result,
        Err(crate::CliError::Typed { kind: locket_core::LocketError::ProjectNotFound, .. })
    ));
    assert_eq!(fallback, [] as [u8; 0]);
    Ok(())
}

fn init_batch_project(
    context: &RuntimeContext,
    name: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let cwd = context.cwd.join(name);
    fs::create_dir(&cwd)?;
    let project = RuntimeContext { cwd, ..context.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", name, "--no-device", "--no-passkey"])?,
        &project,
        &mut Vec::new(),
    )?;
    Ok(crate::require_project(&project)?.config.project_id.into_string())
}

#[test]
fn direct_unlock_batch_is_metadata_only_and_requires_an_agent_for_shared()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let keys = Arc::new(super::cross_project::ProjectKeys::default());
    let context = test_context_with_key_store(&directory, keys);
    let api = init_batch_project(&context, "api")?;
    let web = init_batch_project(&context, "web")?;
    run_with_context(
        Cli::try_parse_from(["locket", "shared", "init"])?,
        &context,
        &mut Vec::new(),
    )?;

    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from([
            "locket",
            "unlock",
            "--project",
            "api",
            "--project",
            "web",
            "--shared",
        ])?,
        &context,
        &mut output,
    );
    assert!(matches!(
        result,
        Err(crate::CliError::Typed { kind: locket_core::LocketError::AgentUnavailable, .. })
    ));
    assert_eq!(output, [] as [u8; 0]);

    run_with_context(
        Cli::try_parse_from(["locket", "unlock", "--project", "api", "--project", "web"])?,
        &context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    for (id, name) in [(api, "api"), (web, "web")] {
        assert!(output.contains(&format!("vault {name}: unlocked (metadata only)")), "{output}");
        assert!(!output.contains(&format!("vault {id}:")), "names, not ids: {output}");
    }
    let store = crate::open_store(&context)?;
    let count: u32 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'UNLOCK'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 2);
    Ok(())
}

#[cfg(unix)]
const BATCH_FALLBACK_PASSPHRASE: &str = "test batch fallback passphrase";

#[cfg(unix)]
#[test]
fn live_agent_vault_batches_verify_once_and_cancel_together()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    let directory = tempdir()?;
    let keys = Arc::new(super::cross_project::ProjectKeys::default());
    let context = test_context_with_key_store(&directory, keys);
    let ids = [
        init_batch_project(&context, "api")?,
        init_batch_project(&context, "web")?,
        init_batch_project(&context, "worker")?,
    ];
    let context = RuntimeContext {
        agent_data_dir: Some(directory.path().into()),
        passphrase_reader: Arc::new(StaticPassphraseReader::new(BATCH_FALLBACK_PASSPHRASE)),
        ..context
    };
    let endpoint = crate::agent_socket_path(&context);
    let listener = UnixListener::bind(&endpoint)?;
    listener.set_nonblocking(true)?;
    let (record_prompt, prompts) = std::sync::mpsc::channel();
    let cancel_batch = Arc::new(AtomicBool::new(false));
    let state = locket_agent::AgentSocketState::with_stores(
        "test",
        locket_agent::current_process_uid(),
        Arc::clone(&context.key_store),
        Arc::new(context.passphrase_store.clone()),
    )
    .with_canonical_store_path(context.store_path.clone())
    .with_user_verifier(Arc::new(BatchUserVerifier {
        record_prompt,
        cancel_batch: Arc::clone(&cancel_batch),
    }));
    let (stop, mut shutdown) = tokio::sync::oneshot::channel::<()>();
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async {
            let listener = tokio::net::UnixListener::from_std(listener)?;
            loop {
                tokio::select! {
                    _ = &mut shutdown => return Ok(()),
                    accepted = listener.accept() => {
                        let (stream, _) = accepted?;
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            locket_agent::handle_connection(stream, state.clone()),
                        ).await?;
                    }
                }
            }
        })
    });
    let result = check_live_vault_batches(&context, &ids, &prompts, &cancel_batch)
        .and_then(|()| check_live_batch_passphrase_fallback(&context, &ids[1]));
    let _ = stop.send(());
    server.join().map_err(|_| "vault batch server panicked")??;
    result
}

#[cfg(unix)]
struct BatchUserVerifier {
    record_prompt: std::sync::mpsc::Sender<String>,
    cancel_batch: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(unix)]
impl locket_platform::LocalUserVerifier for BatchUserVerifier {
    fn verify_user(
        &self,
        request: &locket_platform::LocalUserVerificationRequest,
    ) -> Result<locket_platform::LocalUserVerification, locket_platform::PlatformError> {
        use locket_platform::PlatformError;
        self.record_prompt
            .send(request.reason.clone())
            .map_err(|_| PlatformError::LocalUserVerificationUnavailable)?;
        if request.action == "unlock_batch"
            && self.cancel_batch.load(std::sync::atomic::Ordering::SeqCst)
        {
            return MemoryLocalUserVerifier::cancelled().verify_user(request);
        }
        MemoryLocalUserVerifier::allowing().verify_user(request)
    }
}

#[cfg(unix)]
fn check_live_vault_batches(
    context: &RuntimeContext,
    [api, web, worker]: &[String; 3],
    prompts: &std::sync::mpsc::Receiver<String>,
    cancel_batch: &std::sync::atomic::AtomicBool,
) -> Result<(), Box<dyn std::error::Error>> {
    use locket_core::LocketError;
    use std::sync::atomic::Ordering;

    let run = |args: &[&str]| -> Result<_, Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?;
        let mut output = Vec::new();
        let result = run_with_context(cli, context, &mut output);
        Ok((result, String::from_utf8(output)?))
    };
    let endpoint = crate::agent_socket_path(context);
    let status = |id: &str| crate::commands::agent::request_project_status_snapshot(&endpoint, id);
    let store = crate::open_store(context)?;
    let audits = |action: &str, id: &str| -> Result<u32, rusqlite::Error> {
        store.connection().query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = ?1 AND project_id = ?2",
            [action, id],
            |row| row.get(0),
        )
    };
    let (result, text) = run(&[
        "unlock",
        "--project",
        "api",
        "--project",
        api,
        "--project",
        "web",
        "--verify-user",
        "--ttl",
        "3600",
    ])?;
    result?;
    assert_eq!(
        prompts.try_iter().collect::<Vec<_>>(),
        ["unlock 2 Locket vaults (api (dev), web (dev))"]
    );
    for (id, name) in [(api, "api"), (web, "web")] {
        assert!(text.contains(&format!("vault {name}: unlocked")), "{text}");
        assert_eq!(status(id)?["lock_state"], "unlocked");
        assert_eq!(audits("UNLOCK", id)?, 1);
        let row = store
            .list_exportable_audit_rows(id)?
            .into_iter()
            .find(|row| row.action == "UNLOCK")
            .ok_or("missing unlock audit row")?;
        let metadata: serde_json::Value = serde_json::from_str(&row.metadata_json)?;
        assert_eq!(metadata["ttl_seconds"], 3600);
        assert_eq!(metadata["batch_size"], 2);
        assert_eq!(metadata["user_verification"]["satisfied"], true);
    }

    let (result, text) = run(&["lock", "--project", "api", "--project", "web"])?;
    result?;
    for (id, name) in [(api, "api"), (web, "web")] {
        assert!(text.contains(&format!("vault {name}: locked")), "{text}");
        assert_eq!(status(id)?["lock_state"], "locked");
        assert_eq!(audits("LOCK", id)?, 1);
    }

    let selectors = ["--project", "api", "--project", "web", "--project", "worker"];
    let unlock = [vec!["unlock", "--verify-user"], selectors.to_vec()].concat();
    cancel_batch.store(true, Ordering::SeqCst);
    let (result, text) = run(&unlock)?;
    assert!(matches!(
        result,
        Err(crate::CliError::Typed { kind: LocketError::UnlockRequired, .. })
    ));
    assert_eq!(
        prompts.try_iter().collect::<Vec<_>>(),
        ["unlock 3 Locket vaults (api (dev), web (dev), worker (dev))"]
    );
    assert!(text.is_empty(), "{text}");
    for id in [api, web, worker] {
        assert_eq!(status(id)?["lock_state"], "locked");
    }
    assert_eq!(audits("UNLOCK", api)?, 1);
    assert_eq!(audits("UNLOCK", web)?, 1);
    assert_eq!(audits("UNLOCK", worker)?, 0);

    cancel_batch.store(false, Ordering::SeqCst);
    run(&unlock)?.0?;
    assert_eq!(
        prompts.try_iter().collect::<Vec<_>>(),
        ["unlock 3 Locket vaults (api (dev), web (dev), worker (dev))"],
    );
    check_explicit_unlock_reasons(context, prompts)?;
    store.connection().execute_batch(&format!(
        "CREATE TRIGGER reject_web_lock BEFORE INSERT ON audit_log
         WHEN NEW.action = 'LOCK' AND NEW.project_id = '{web}'
         BEGIN SELECT RAISE(ABORT, 'fixture lock audit failure'); END;"
    ))?;
    let (result, text) = run(&[vec!["lock"], selectors.to_vec()].concat())?;
    assert!(matches!(result, Err(crate::CliError::Typed { kind: LocketError::CorruptDb, .. })));
    for expected in [
        "vault api: locked".to_owned(),
        "vault web: lock failed".to_owned(),
        "vault worker: lock skipped".to_owned(),
    ] {
        assert!(text.contains(&expected), "{text}");
    }
    assert_eq!(status(api)?["lock_state"], "locked");
    assert_eq!(status(worker)?["lock_state"], "unlocked");
    assert_eq!(audits("LOCK", worker)?, 0);
    Ok(())
}

#[cfg(unix)]
fn check_explicit_unlock_reasons(
    context: &RuntimeContext,
    prompts: &std::sync::mpsc::Receiver<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let run = |args: &[&str]| -> Result<(), Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?;
        run_with_context(cli, context, &mut Vec::new())?;
        Ok(())
    };
    run(&["unlock", "--project", "api", "--verify-user", "--reason", "Run lint"])?;
    assert_eq!(
        prompts.try_iter().collect::<Vec<_>>(),
        ["unlock the Locket vault api (dev) — Run lint"],
    );
    run(&[
        "unlock",
        "--project",
        "api",
        "--project",
        "web",
        "--verify-user",
        "--reason",
        "Run lint",
    ])?;
    assert_eq!(
        prompts.try_iter().collect::<Vec<_>>(),
        ["unlock 2 Locket vaults (api (dev), web (dev)) — Run lint"],
    );
    Ok(())
}

#[cfg(unix)]
fn check_live_batch_passphrase_fallback(
    context: &RuntimeContext,
    web: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = context.key_store.load_master_key(web)?;
    context.passphrase_store.store_master_key(
        web,
        &key,
        BATCH_FALLBACK_PASSPHRASE.as_bytes(),
        crate::now_unix_nanos()?,
    )?;
    context.key_store.delete_master_key(web)?;
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "unlock", "--project", "api", "--project", "web"])?,
        context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    assert!(output.contains("vault web: unlocked"), "{output}");
    let row = crate::open_store(context)?
        .list_exportable_audit_rows(web)?
        .into_iter()
        .rfind(|row| row.action == "UNLOCK")
        .ok_or("missing passphrase unlock audit row")?;
    let metadata: serde_json::Value = serde_json::from_str(&row.metadata_json)?;
    assert_eq!(metadata["method"], "Passphrase");
    assert!(metadata.get("batch_size").is_none());
    Ok(())
}

#[test]
fn no_prompt_unlock_rejects_direct_verification() -> Result<(), Box<dyn std::error::Error>> {
    const TEST: &str = "tests::config_passkey_lock::no_prompt_unlock_rejects_direct_verification";
    if std::env::var_os("LOCKET_TEST_NO_PROMPT_UNLOCK").is_none() {
        for value in ["1", "TrUe", "YES"] {
            let child = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", TEST])
                .env("LOCKET_TEST_NO_PROMPT_UNLOCK", "1")
                .env("LOCKET_NO_PROMPT", value)
                .stdin(std::process::Stdio::null())
                .output()?;
            assert!(child.status.success(), "{}", String::from_utf8_lossy(&child.stdout));
        }
        return Ok(());
    }

    assert!(crate::runtime::prompts::prompts_disabled());
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let context =
        context_with_user_verifier(&context, Arc::new(MemoryLocalUserVerifier::denying()));
    let _ = test_project_id_and_master_key(&context)?;
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "unlock", "--verify-user"])?,
        &context,
        &mut output,
    );
    assert!(matches!(
        result,
        Err(crate::CliError::Typed { kind: locket_core::LocketError::UnlockRequired, message })
        if message.contains("vault app")
            && message.contains("`locket unlock --verify-user`")
            && message.contains("Locket Desktop")
    ));
    assert_eq!(output, [] as [u8; 0]);
    Ok(())
}

#[test]
fn unlock_with_verify_user_records_satisfied_verification_audit()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let allowing_context =
        context_with_user_verifier(&context, Arc::new(MemoryLocalUserVerifier::allowing()));
    let mut unlock_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "unlock", "--verify-user"])?,
        &allowing_context,
        &mut unlock_output,
    )?;
    let unlock_output = String::from_utf8(unlock_output)?;
    assert!(unlock_output.contains("metadata-only direct CLI unlock succeeded"));
    assert!(unlock_output.contains("verify_user: satisfied"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'UNLOCK' ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["status"], "SUCCESS");
    assert_eq!(metadata["user_verification"]["required"], true);
    assert_eq!(metadata["user_verification"]["satisfied"], true);
    assert_eq!(metadata["user_verification"]["method"], "test");
    Ok(())
}

#[test]
fn unlock_with_verify_user_denial_returns_typed_error_and_writes_no_unlock_audit()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let denying_context =
        context_with_user_verifier(&context, Arc::new(MemoryLocalUserVerifier::denying()));
    for args in [vec!["locket", "unlock", "--verify-user"], vec!["locket", "unlock"]] {
        if args.len() == 2 {
            run_with_context(
                Cli::try_parse_from([
                    "locket",
                    "config",
                    "set",
                    "user_verification_required_for.unlock",
                    "true",
                ])?,
                &context,
                &mut Vec::new(),
            )?;
        }
        let mut unlock_output = Vec::new();
        let result =
            run_with_context(Cli::try_parse_from(args)?, &denying_context, &mut unlock_output);
        let Err(error) = result else {
            return Err("denied user verification must fail unlock".into());
        };
        assert_eq!(error.exit_code(), locket_core::LocketError::UserVerificationFailed.exit_code());
        assert_eq!(unlock_output, [] as [u8; 0]);
    }

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let unlock_count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'UNLOCK'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(unlock_count, 0, "denied verification must not write an UNLOCK audit row");
    Ok(())
}

#[test]
fn lock_writes_metadata_only_lock_audit_row_when_project_resolves()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    run_with_context(Cli::try_parse_from(["locket", "lock"])?, &context, &mut Vec::new())?;

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'LOCK' ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"action\":\"LOCK\""));
    assert!(metadata.contains("\"status\":\"SUCCESS\""));
    assert!(metadata.contains("\"command\":\"lock\""));
    assert!(metadata.contains("\"client_kind\":\"direct-cli\""));
    assert!(metadata.contains("\"agent_available\":false"));
    assert!(metadata.contains("\"cached_keys_cleared\":0"));
    assert!(metadata.contains("\"live_grants_revoked\":0"));
    assert!(metadata.contains("\"schema_version\":1"));

    let command_column: String = store.connection().query_row(
        "SELECT command FROM audit_log WHERE action = 'LOCK' ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(command_column, "lock");
    Ok(())
}

#[test]
fn unlock_writes_unlock_audit_row_with_method_for_os_keychain()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    run_with_context(Cli::try_parse_from(["locket", "unlock"])?, &context, &mut Vec::new())?;

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'UNLOCK' ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"action\":\"UNLOCK\""));
    assert!(metadata.contains("\"status\":\"SUCCESS\""));
    assert!(metadata.contains("\"command\":\"unlock\""));
    assert!(metadata.contains("\"client_kind\":\"direct-cli\""));
    assert!(metadata.contains("\"method\":\"OsKeychain\""));
    assert!(metadata.contains("\"agent_available\":false"));
    assert!(metadata.contains("\"cached_keys\":false"));
    assert!(metadata.contains("\"required\":false"));
    assert!(metadata.contains("\"schema_version\":1"));

    let command_column: String = store.connection().query_row(
        "SELECT command FROM audit_log WHERE action = 'UNLOCK' ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(command_column, "unlock");
    Ok(())
}

#[test]
fn unlock_records_passphrase_method_when_keychain_is_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;

    let directory = tempdir()?;
    // Force the OS keystore to fail for the entire project lifecycle so init
    // falls back to the passphrase store and unlock loads through it.
    let key_store = MockMasterKeyStore::default();
    key_store.set_store_failure(Some(MockMasterKeyStoreFailure::MasterKeyNotFound))?;
    key_store.set_load_failure(Some(MockMasterKeyStoreFailure::MasterKeyNotFound))?;
    let context = crate::tests::test_context_with_key_store(&directory, Arc::new(key_store));
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let mut unlock_output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "unlock"])?, &context, &mut unlock_output)?;
    let unlock_output = String::from_utf8(unlock_output)?;
    assert!(unlock_output.contains("unlock_method: Passphrase"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'UNLOCK' ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"method\":\"Passphrase\""));
    Ok(())
}

#[test]
fn unlock_returns_unlock_required_when_master_key_is_missing()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    context.key_store.delete_master_key(resolved.config.project_id.as_str())?;

    let mut unlock_output = Vec::new();
    let unlock_result =
        run_with_context(Cli::try_parse_from(["locket", "unlock"])?, &context, &mut unlock_output);
    let Err(unlock_error) = unlock_result else {
        return Err("locked-vault unlock must fail".into());
    };
    assert_eq!(unlock_error.exit_code(), locket_core::LocketError::UnlockRequired.exit_code(),);
    assert_eq!(unlock_output.len(), 0);
    Ok(())
}

#[test]
fn lock_stays_metadata_only_when_vault_is_locked() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    context.key_store.delete_master_key(resolved.config.project_id.as_str())?;

    let mut lock_output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "lock"])?, &context, &mut lock_output)?;
    let lock_output = String::from_utf8(lock_output)?;
    assert!(lock_output.contains("metadata_only: yes"));
    assert!(lock_output.contains("project_id:"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'LOCK'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0, "locked-vault lock must not append a LOCK audit row");
    Ok(())
}

fn assert_typed_config_error<T>(
    result: Result<T, crate::CliError>,
    expected_kind: locket_core::LocketError,
    expected_message: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let Err(error) = result else {
        return Err(format!("expected typed config error containing {expected_message:?}").into());
    };
    assert_eq!(error.exit_code(), expected_kind.exit_code());
    let crate::CliError::Typed { kind, message } = error else {
        return Err(format!("expected typed config error, got {error:?}").into());
    };
    assert_eq!(kind, expected_kind);
    assert!(message.contains(expected_message), "{message}");
    Ok(())
}

/// A CLI `config set` in another process and the agent's `WriteConfig` edit
/// one `config.toml`; each side checks before every write that its own last
/// edit survived, so any lost update (or a torn read) fails the test.
#[cfg(unix)]
#[test]
fn cli_config_set_and_agent_settings_writes_in_separate_processes_keep_both_edits()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    use super::agent_fixture::FixtureAgent;

    const CHILD: &str = "LOCKET_CONFIG_RACE_CHILD";
    const ROUNDS: usize = 60;
    fn table_value(config: &toml::Table, section: &str, key: &str) -> Option<String> {
        config.get(section)?.get(key)?.as_str().map(str::to_owned)
    }
    if let Some(config_path) = std::env::var_os(CHILD) {
        let directory = tempdir()?;
        let context =
            RuntimeContext { config_path: config_path.into(), ..test_context(&directory) };
        for round in 0..ROUNDS {
            let current = crate::commands::config::spec::read_user_config(&context)?;
            if round > 0 {
                let expected = format!("ed{}", round - 1);
                let actual = table_value(&current, "editor", "default");
                assert_eq!(actual.as_deref(), Some(expected.as_str()), "CLI edit was lost");
            }
            let value = format!("ed{round}");
            run_with_context(
                Cli::try_parse_from(["locket", "config", "set", "editor.default", &value])?,
                &context,
                &mut Vec::new(),
            )?;
        }
        return Ok(());
    }

    let directory = tempdir()?;
    let project = init_project_in(&test_context(&directory), "app")?;
    // Short socket path: macOS limits Unix socket paths to about 104 bytes.
    let agent_dir = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let project = RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..project };
    let project_id = crate::require_project(&project)?.config.project_id.to_string();
    let agent = FixtureAgent::start_with(&project, |state| {
        state.with_user_config_path(project.config_path.clone())
    })?;
    FixtureAgent::unlock(&project)?;

    let mut child = std::process::Command::new(std::env::current_exe()?)
        .args(["cli_config_set_and_agent_settings_writes_in_separate_processes", "--nocapture"])
        .env(CHILD, &project.config_path)
        .spawn()?;
    let mut agent_result = Ok(());
    for round in 0..ROUNDS {
        if round > 0 {
            let current = crate::commands::config::spec::read_user_config(&project)?;
            let expected = format!("{round}m");
            if table_value(&current, "agent", "unlock_ttl").as_deref() != Some(expected.as_str()) {
                agent_result = Err(format!("agent edit was lost before round {round}"));
                break;
            }
        }
        let payload = json!({
            "config_path": project.config_path,
            "store_path": project.store_path,
            "project_id": project_id,
            "changes": {"agent_unlock_ttl": format!("{}m", round + 1)},
        });
        let _: serde_json::Value = crate::commands::exec::run::agent_invoke(
            &project,
            locket_agent::AgentMethod::WriteConfig,
            &payload,
            "write settings",
        )?;
    }
    let child_status = child.wait()?;
    agent.stop()?;
    agent_result?;
    assert!(child_status.success(), "the CLI child lost an edit or failed");
    let config = crate::commands::config::spec::read_user_config(&project)?;
    let last_cli = format!("ed{}", ROUNDS - 1);
    let last_agent = format!("{ROUNDS}m");
    assert_eq!(table_value(&config, "editor", "default").as_deref(), Some(last_cli.as_str()));
    assert_eq!(table_value(&config, "agent", "unlock_ttl").as_deref(), Some(last_agent.as_str()));
    Ok(())
}

/// On a machine with no usable keychain, `locket init` keeps the vault key in
/// the passphrase envelope; `locket unlock` through the agent then asks for
/// that passphrase instead of failing with `KeychainUnavailable`.
#[cfg(unix)]
#[test]
fn unlock_through_the_agent_uses_the_passphrase_envelope_without_a_keychain()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    use locket_platform::{MockMasterKeyStore, MockMasterKeyStoreFailure};

    use super::agent_fixture::FixtureAgent;

    let directory = tempdir()?;
    let keychain = MockMasterKeyStore::default();
    keychain.set_store_failure(Some(MockMasterKeyStoreFailure::KeychainUnavailable))?;
    keychain.set_load_failure(Some(MockMasterKeyStoreFailure::KeychainUnavailable))?;
    let context = test_context_with_key_store(&directory, Arc::new(keychain));
    let project = init_project_in(&context, "app")?;
    let project_id = crate::require_project(&project)?.config.project_id.to_string();
    assert!(project.passphrase_store.contains_project(&project_id)?);
    // Short socket path: macOS limits Unix socket paths to about 104 bytes.
    let agent_dir = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let project = RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..project };
    let agent = FixtureAgent::start(&project)?;

    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "unlock", "--project", &project_id])?,
        &project,
        &mut output,
    );
    let unlocked = agent.is_unlocked(&project_id);
    agent.stop()?;
    let output = String::from_utf8(output)?;
    result?;
    assert!(unlocked?, "{output}");
    let row = crate::open_store(&project)?
        .list_exportable_audit_rows(&project_id)?
        .into_iter()
        .rfind(|row| row.action == "UNLOCK")
        .ok_or("missing unlock audit row")?;
    let metadata: serde_json::Value = serde_json::from_str(&row.metadata_json)?;
    assert_eq!(metadata["method"], "Passphrase");
    Ok(())
}
