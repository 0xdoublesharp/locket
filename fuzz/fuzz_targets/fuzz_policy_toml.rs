#![no_main]

use libfuzzer_sys::fuzz_target;
use locket_core::policy::{command_policy_value, policy_source_digest, render_policy_document};
use locket_core::{CommandSpec, MAX_COMMAND_POLICY_TTL_SECONDS, PolicyDocument, SecretName};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };

    let Ok(document) = PolicyDocument::from_toml_str(input) else {
        return;
    };
    let parsed_toml = toml::from_str::<toml::Value>(input).ok();
    for (name, policy) in &document.commands {
        assert_eq!(name, &policy.name);
        assert!(!policy.name.is_empty());
        assert!(policy.ttl.as_secs() <= MAX_COMMAND_POLICY_TTL_SECONDS);
        match &policy.command {
            CommandSpec::Argv(argv) => {
                assert!(!argv.is_empty());
                assert!(policy.matches_argv(argv));
                let mut extended = argv.clone();
                extended.push("--extra".to_owned());
                assert_eq!(policy.matches_argv(&extended), policy.allow_extra_args);
            }
            CommandSpec::Shell(shell) => {
                assert!(!shell.trim().is_empty());
                // Shell policies must never permit allow_extra_args.
                assert!(!policy.allow_extra_args);
                assert!(!policy.matches_argv(&["sh".to_owned()]));
            }
        }
        for secret in policy.required_secrets.iter().chain(policy.optional_secrets.iter()) {
            assert!(SecretName::new(secret.as_str().to_owned()).is_ok());
            assert!(policy.allowed_secrets.contains(secret));
        }
        if let Some(raw) = &parsed_toml
            && let (Ok(d1), Ok(d2)) =
                (policy_source_digest(raw, name), policy_source_digest(raw, name))
        {
            assert_eq!(d1, d2);
        }
        if let Some(mut desired) = parsed_toml.clone()
            && let Some(commands) = desired.get_mut("commands").and_then(toml::Value::as_table_mut)
        {
            commands.insert(name.clone(), command_policy_value(policy));
            if let Ok(rendered) = render_policy_document(input, &desired) {
                let reparsed = PolicyDocument::from_toml_str(&rendered)
                    .expect("rendered policy document must remain valid");
                let reparsed_policy =
                    reparsed.commands.get(name).expect("rendered policy must remain present");
                assert_eq!(reparsed_policy.command, policy.command);
                assert_eq!(reparsed_policy.allow_extra_args, policy.allow_extra_args);
                assert_eq!(reparsed_policy.allowed_secrets, policy.allowed_secrets);
                assert_eq!(reparsed_policy.ttl.as_secs(), policy.ttl.as_secs());
            }
        }
    }
});
