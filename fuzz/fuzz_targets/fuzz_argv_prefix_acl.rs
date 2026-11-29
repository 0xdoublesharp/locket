#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;
use locket_core::{
    CommandPolicy, CommandSpec, Duration, EnvMode, EnvOverrideMode, PolicyFieldSource,
    SecretAccessPolicy, SecretName,
};

fn take_tokens<'a>(iter: &mut impl Iterator<Item = &'a str>, limit: usize) -> Vec<String> {
    iter.take(limit).filter(|s| !s.is_empty()).map(str::to_owned).collect()
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 4096 {
        return;
    }
    let allow_extra_args = (data[0] & 1) != 0;
    let Ok(text) = std::str::from_utf8(&data[1..]) else {
        return;
    };
    let mut sections = text.split('\0');
    let prefix = take_tokens(&mut sections.next().unwrap_or_default().split_whitespace(), 8);
    let extra = take_tokens(&mut sections.next().unwrap_or_default().split_whitespace(), 8);
    let pat1 = take_tokens(&mut sections.next().unwrap_or_default().split_whitespace(), 8);
    let pat2 = take_tokens(&mut sections.next().unwrap_or_default().split_whitespace(), 8);
    let cwd_str = sections.next().unwrap_or(".");
    if prefix.is_empty() {
        return;
    }

    let policy = CommandPolicy {
        name: "fuzz".to_owned(),
        command: CommandSpec::Argv(prefix.clone()),
        allowed_secrets: Vec::new(),
        required_secrets: Vec::new(),
        optional_secrets: Vec::new(),
        shared_secrets: Vec::new(),
        inherit_env: Vec::new(),
        env_mode: EnvMode::Minimal,
        override_behavior: EnvOverrideMode::Locket,
        override_source: PolicyFieldSource::Defaulted,
        external_env_sources: Vec::new(),
        allow_remote_docker: false,
        confirm: false,
        require_user_verification: false,
        require_agent: false,
        allow_extra_args,
        ttl: Duration::from_secs(60),
        ready_when: None,
    };

    let mut full_argv = prefix.clone();
    full_argv.extend(extra.iter().cloned());

    // Exact vs prefix matching invariant.
    assert!(policy.matches_argv(&prefix));
    assert_eq!(policy.matches_argv(&full_argv), extra.is_empty() || allow_extra_args);
    if prefix.len() > 1 {
        assert!(!policy.matches_argv(&prefix[..prefix.len() - 1]));
    }

    // SecretAccessPolicy invariants: panic-free, denies missing argv, rejects parent/root
    // traversal, and satisfies least-privilege monotonicity.
    let Ok(secret_name) = SecretName::new("FUZZ_KEY") else {
        return;
    };
    if !pat1.is_empty() {
        let narrow = SecretAccessPolicy {
            name: secret_name.clone(),
            allow_commands: vec!["fuzz".to_owned()],
            allow_argv: vec![pat1.clone()],
            allow_paths: vec![".".to_owned()],
        };
        let mut broad_patterns = vec![pat1];
        if !pat2.is_empty() {
            broad_patterns.push(pat2);
        }
        let broad = SecretAccessPolicy {
            name: secret_name,
            allow_commands: vec!["*".to_owned()],
            allow_argv: broad_patterns,
            allow_paths: Vec::new(),
        };

        assert!(!narrow.allows("fuzz", None, Path::new(".")));
        assert!(!narrow.allows("fuzz", Some(&full_argv), Path::new("../escape")));
        assert!(!narrow.allows("fuzz", Some(&full_argv), Path::new("/etc/passwd")));

        let cwd = Path::new(cwd_str);
        if narrow.allows("fuzz", Some(&full_argv), cwd) {
            assert!(broad.allows("fuzz", Some(&full_argv), cwd));
        }
    }
});
