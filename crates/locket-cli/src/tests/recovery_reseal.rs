//! A recovery envelope left behind by an earlier vault key: the `init`
//! warning, `recovery rotate --reseal`, plain `rotate` refusing it, and the
//! doctor freshness check.

#[allow(unused_imports)]
use super::*;

use std::collections::VecDeque;
use std::sync::Mutex;

const INIT: [&str; 8] = [
    "locket",
    "init",
    "--recovery-code",
    "--no-device",
    "--no-passkey",
    "--name",
    "app",
    "--profile",
];

fn run(
    context: &RuntimeContext,
    args: &[&str],
) -> Result<(u8, String), Box<dyn std::error::Error>> {
    let mut output = Vec::new();
    let code = run_with_context(Cli::try_parse_from(args)?, context, &mut output)?;
    Ok((code, String::from_utf8(output)?))
}

fn recovery_dir(context: &RuntimeContext) -> std::path::PathBuf {
    context.cwd.join(".locket").join("recovery")
}

fn dir_names(dir: &std::path::Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut names = fs::read_dir(dir)?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>, std::io::Error>>()?;
    names.sort();
    Ok(names)
}

fn rotate_rows(context: &RuntimeContext) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let store = locket_store::Store::open(&context.store_path)?;
    let mut statement = store.connection().prepare(
        "SELECT metadata_json FROM audit_log WHERE action = 'RECOVERY_ROTATE' ORDER BY rowid",
    )?;
    let rows = statement.query_map([], |row| row.get(0))?.collect::<Result<Vec<String>, _>>()?;
    Ok(rows)
}

/// Answers confirmation prompts in order, then repeats the last answer.
struct SequencedConfirmations {
    answers: Mutex<VecDeque<String>>,
    interactive: bool,
}

impl SequencedConfirmations {
    fn context(context: &RuntimeContext, answers: &[&str], interactive: bool) -> RuntimeContext {
        let reader = Self {
            answers: Mutex::new(answers.iter().map(|answer| (*answer).to_owned()).collect()),
            interactive,
        };
        RuntimeContext { confirmation_reader: Arc::new(reader), ..context.clone() }
    }
}

impl crate::runtime::prompts::ConfirmationReader for SequencedConfirmations {
    fn read_confirmation(&self, _prompt: &str) -> Result<String, crate::CliError> {
        let mut answers = self.answers.lock().map_err(|_| crate::corrupt_db_error("poisoned"))?;
        let answer = if answers.len() > 1 { answers.pop_front() } else { answers.front().cloned() };
        Ok(answer.unwrap_or_default())
    }

    fn is_interactive(&self) -> bool {
        self.interactive
    }
}

/// Inits with a recovery code, then loses the store (the project stays in
/// `locket.toml`) and inits again, which generates a new master key while the
/// first envelope stays. Returns the first code, the resumed init output and
/// the stale envelope bytes.
fn stale_envelope(
    context: &RuntimeContext,
) -> Result<(String, String, Vec<u8>), Box<dyn std::error::Error>> {
    let init: Vec<&str> = INIT.iter().copied().chain(["dev"]).collect();
    let (_, first) = run(context, &init)?;
    let old_code = recovery_code_from_output(&first)?.to_owned();
    let envelope = fs::read(recovery_dir(context).join("envelope.bin"))?;
    for suffix in ["", "-wal", "-shm"] {
        let path = context.store_path.with_file_name(format!("store.db{suffix}"));
        if path.exists() {
            fs::remove_file(path)?;
        }
    }
    let (_, resumed) = run(context, &init)?;
    assert!(resumed.contains("resumed locket project"), "{resumed}");
    assert_eq!(fs::read(recovery_dir(context).join("envelope.bin"))?, envelope);
    Ok((old_code, resumed, envelope))
}

fn doctor_check(context: &RuntimeContext) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let (_, output) = run(context, &["locket", "doctor", "--json"])?;
    let report: serde_json::Value = serde_json::from_str(&output)?;
    report["checks"]
        .as_array()
        .and_then(|checks| {
            checks.iter().find(|check| check["name"] == "recovery_envelope_freshness")
        })
        .cloned()
        .ok_or_else(|| format!("no recovery_envelope_freshness check: {output}").into())
}

#[test]
fn resumed_init_warns_that_the_existing_envelope_holds_a_previous_key()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let (_, resumed, _) = stale_envelope(&context)?;
    assert!(
        resumed.contains("warning: the existing recovery envelope (.locket/recovery/envelope.bin) belongs to a previous vault key and will not recover this vault; run `locket recovery rotate --reseal`"),
        "{resumed}"
    );

    // An init that loads the existing key does not warn.
    let other = tempdir()?;
    let context = test_context(&other);
    let init: Vec<&str> = INIT.iter().copied().chain(["dev"]).collect();
    let (_, output) = run(&context, &init)?;
    assert!(!output.contains("previous vault key"), "{output}");
    Ok(())
}

#[test]
fn plain_rotate_refuses_an_envelope_that_holds_a_previous_vault_key()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let (old_code, _, envelope) = stale_envelope(&context)?;
    let before = dir_names(&recovery_dir(&context))?;

    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "recovery", "rotate"])?,
        &context_with_recovery_code(&context, &old_code),
        &mut output,
    );
    assert_error_contains(
        result,
        "this envelope holds a previous vault key and cannot recover this vault; use `locket recovery rotate --reseal`",
    );
    let output = String::from_utf8(output)?;
    assert!(recovery_code_from_output(&output).is_err(), "no new code may be shown: {output}");
    assert_eq!(fs::read(recovery_dir(&context).join("envelope.bin"))?, envelope);
    assert_eq!(dir_names(&recovery_dir(&context))?, before, "no staging or replaced files");
    assert_eq!(rotate_rows(&context)?.len(), 0);
    Ok(())
}

#[test]
fn reseal_seals_the_current_key_keeps_the_old_envelope_and_audits_it()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let (old_code, _, old_envelope) = stale_envelope(&context)?;
    let (project_id, current_key) = test_project_id_and_master_key(&context)?;
    assert_eq!(doctor_check(&context)?["status"], "warn");

    let reseal = SequencedConfirmations::context(&context, &["reseal app", "app"], true);
    let (_, output) = run(&reseal, &["locket", "recovery", "rotate", "--reseal"])?;
    assert!(output.contains("recovery_code_rotate: success (resealed)"), "{output}");
    assert!(!output.contains(&old_code));
    let new_code = recovery_code_from_output(&output)?.to_owned();

    // The previous envelope is kept byte for byte, owner-only.
    let dir = recovery_dir(&context);
    let replaced: Vec<String> = dir_names(&dir)?
        .into_iter()
        .filter(|name| name.starts_with("envelope.bin.replaced-"))
        .collect();
    assert_eq!(replaced.len(), 1, "{replaced:?}");
    let stamp = replaced[0].trim_start_matches("envelope.bin.replaced-");
    assert_eq!(stamp.len(), 15, "{stamp}");
    assert_eq!(stamp.as_bytes()[8], b'T', "{stamp}");
    assert!(output.contains(&format!("previous_envelope: .locket/recovery/{}", replaced[0])));
    assert_eq!(fs::read(dir.join(&replaced[0]))?, old_envelope);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(&replaced[0]))?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(!dir_names(&dir)?.iter().any(|name| name.starts_with(".rotate-")));

    let rows = rotate_rows(&context)?;
    assert_eq!(rows.len(), 1);
    let metadata: serde_json::Value = serde_json::from_str(&rows[0])?;
    assert_eq!(metadata["reseal"], true);
    assert_eq!(metadata["command"], "recovery rotate");
    assert!(!rows[0].contains(&new_code));
    assert_eq!(doctor_check(&context)?["status"], "pass");

    // The new code recovers the current vault key.
    context.key_store.delete_master_key(&project_id)?;
    let (_, restored) =
        run(&context_with_recovery_code(&context, &new_code), &["locket", "recover"])?;
    assert!(restored.contains("recovered: master_key"), "{restored}");
    assert_eq!(*context.key_store.load_master_key(&project_id)?, current_key);

    // A plain rotate of the resealed envelope works as before.
    let (_, rotated) =
        run(&context_with_recovery_code(&context, &new_code), &["locket", "recovery", "rotate"])?;
    assert!(rotated.contains("recovery_code_rotate: success"), "{rotated}");
    let rows = rotate_rows(&context)?;
    assert_eq!(serde_json::from_str::<serde_json::Value>(&rows[1])?["reseal"], false);
    Ok(())
}

#[test]
fn reseal_refuses_without_a_terminal_or_a_matching_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let (_, _, envelope) = stale_envelope(&context)?;
    let before = dir_names(&recovery_dir(&context))?;

    for (answers, interactive, expected) in [
        (
            &["reseal app"][..],
            false,
            "needs the typed confirmation `reseal app` in an interactive terminal",
        ),
        (&["app"][..], true, "confirmation did not match `reseal app`; nothing was changed"),
    ] {
        let reseal = SequencedConfirmations::context(&context, answers, interactive);
        let mut output = Vec::new();
        let result = run_with_context(
            Cli::try_parse_from(["locket", "recovery", "rotate", "--reseal"])?,
            &reseal,
            &mut output,
        );
        if !interactive {
            assert!(matches!(
                &result,
                Err(crate::CliError::Typed { kind: locket_core::LocketError::TtyRequired, .. })
            ));
        }
        assert_error_contains(result, expected);
        assert!(recovery_code_from_output(&String::from_utf8(output)?).is_err());
        assert_eq!(fs::read(recovery_dir(&context).join("envelope.bin"))?, envelope);
        assert_eq!(dir_names(&recovery_dir(&context))?, before);
        assert_eq!(rotate_rows(&context)?.len(), 0);
    }
    Ok(())
}

#[test]
fn doctor_reports_a_current_envelope_as_pass_and_a_missing_one_as_info()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let init: Vec<&str> = INIT.iter().copied().chain(["dev"]).collect();
    run(&context, &init)?;
    let check = doctor_check(&context)?;
    assert_eq!(check["status"], "pass", "{check}");

    let other = tempdir()?;
    let context = test_context(&other);
    run(&context, &["locket", "init", "--no-device", "--no-passkey", "--name", "app"])?;
    let check = doctor_check(&context)?;
    assert_eq!(check["status"], "info", "{check}");
    assert!(check["detail"].as_str().unwrap_or_default().contains("no recovery envelope"));
    let (_, output) = run(&context, &["locket", "doctor", "--json"])?;
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["counts"]["info"], 1, "{output}");
    let (_, text) = run(&context, &["locket", "doctor"])?;
    assert!(text.contains("info recovery_envelope_freshness: no recovery envelope"), "{text}");
    Ok(())
}

#[test]
fn reseal_that_fails_after_staging_keeps_the_previous_envelope_and_no_copy()
-> Result<(), Box<dyn std::error::Error>> {
    for failure in ["code confirmation", "audit insert"] {
        let directory = tempdir()?;
        let context = test_context(&directory);
        let (_, _, envelope) = stale_envelope(&context)?;
        let before = dir_names(&recovery_dir(&context))?;
        if failure == "audit insert" {
            crate::open_store(&context)?.connection().execute_batch(
                "CREATE TRIGGER deny_rotation BEFORE INSERT ON audit_log WHEN NEW.action='RECOVERY_ROTATE' BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END;",
            )?;
        }
        let second = if failure == "code confirmation" { "not acknowledged" } else { "app" };
        let reseal = SequencedConfirmations::context(&context, &["reseal app", second], true);
        let result = run_with_context(
            Cli::try_parse_from(["locket", "recovery", "rotate", "--reseal"])?,
            &reseal,
            &mut Vec::new(),
        );
        assert!(result.is_err(), "reseal succeeded despite {failure}");
        assert_eq!(fs::read(recovery_dir(&context).join("envelope.bin"))?, envelope, "{failure}");
        assert_eq!(dir_names(&recovery_dir(&context))?, before, "{failure}");
        assert_eq!(rotate_rows(&context)?.len(), 0, "{failure}");
    }
    Ok(())
}
