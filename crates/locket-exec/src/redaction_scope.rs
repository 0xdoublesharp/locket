//! Which delivered values child-output redaction matches.
//!
//! Redacting every delivered value turns ordinary configuration into noise:
//! a `HOST=localhost` entry would print `http://[REDACTED:locket]:3000/`.
//! [`redaction_candidates`] drops values that are trivial (local hosts and
//! URLs, booleans, short numbers, environment names, log levels, anything
//! under four characters) unless their name classifies as sensitive, and
//! values that `[variables.NAME]` declares public. A URL with userinfo is
//! never trivial, and its userinfo and password are always matched on their
//! own as well, even for a local host or a public name.

use std::collections::BTreeSet;

use zeroize::Zeroizing;

/// Values under this many characters are never matched for a non-sensitive name.
const MIN_NON_TRIVIAL_CHARS: usize = 4;

/// Hosts a trivial local URL may name.
const LOCAL_HOSTS: &[&str] = &["localhost", "127.0.0.1", "0.0.0.0", "[::1]"];

/// Exact values (compared case-insensitively) that carry no secret.
const TRIVIAL_WORDS: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
    "0",
    "1",
    "development",
    "production",
    "test",
    "staging",
    "debug",
    "info",
    "warn",
    "error",
    "trace",
];

/// Filters labelled known secrets before redaction patterns are compiled.
///
/// `public_names` are names a `[variables.NAME]` contract classifies
/// `public`. A name that classifies as sensitive
/// ([`locket_core::is_sensitive_secret_name`], which includes the empty label
/// of argv references and broker credentials) keeps every value.
#[must_use]
pub fn redaction_candidates(
    known_secrets: Vec<(String, Zeroizing<String>)>,
    public_names: &BTreeSet<String>,
) -> Vec<(String, Zeroizing<String>)> {
    let mut kept = Vec::with_capacity(known_secrets.len());
    for (label, value) in known_secrets {
        if let Some(userinfo) = url_userinfo(&value) {
            if let Some((_, password)) = userinfo.split_once(':')
                && !password.is_empty()
            {
                kept.push((label.clone(), Zeroizing::new(password.to_owned())));
            }
            if !userinfo.is_empty() {
                kept.push((label.clone(), Zeroizing::new(userinfo.to_owned())));
            }
        }
        let public = !label.is_empty() && public_names.contains(&label);
        if public || (!locket_core::is_sensitive_secret_name(&label) && is_trivial_value(&value)) {
            continue;
        }
        kept.push((label, value));
    }
    kept
}

/// Whether `value` is one of the trivial shapes redaction skips for a
/// non-sensitive name.
#[must_use]
pub fn is_trivial_value(value: &str) -> bool {
    value.chars().count() < MIN_NON_TRIVIAL_CHARS
        || TRIVIAL_WORDS.iter().any(|word| value.eq_ignore_ascii_case(word))
        || (value.len() <= 6 && value.bytes().all(|byte| byte.is_ascii_digit()))
        || is_local_url(value)
}

/// `scheme://host[:port][/path]` with a local host, no userinfo, no query
/// and no fragment.
fn is_local_url(value: &str) -> bool {
    let Some((authority, rest)) = split_url(value) else { return false };
    if authority.contains('@') || rest.contains(['?', '#']) {
        return false;
    }
    let (host, port) = split_host_port(authority);
    LOCAL_HOSTS.iter().any(|local| host.eq_ignore_ascii_case(local))
        && port.is_none_or(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

/// The `user[:password]` part of a URL value, when it has one.
fn url_userinfo(value: &str) -> Option<&str> {
    let (authority, _) = split_url(value)?;
    authority.rsplit_once('@').map(|(userinfo, _)| userinfo)
}

/// Splits `scheme://authority/rest` into the authority and the rest
/// (path, query, fragment). `None` unless the value starts with a valid
/// scheme and `://`.
fn split_url(value: &str) -> Option<(&str, &str)> {
    let (scheme, after) = value.split_once("://")?;
    let mut chars = scheme.chars();
    if !chars.next().is_some_and(|first| first.is_ascii_alphabetic())
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    Some(after.split_at(end))
}

/// Splits `host[:port]`, keeping an IPv6 literal's brackets on the host.
fn split_host_port(authority: &str) -> (&str, Option<&str>) {
    if authority.starts_with('[') {
        return match authority.find(']') {
            Some(close) => {
                let (host, rest) = authority.split_at(close + 1);
                (host, rest.strip_prefix(':'))
            }
            None => (authority, None),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidates(entries: &[(&str, &str)], public: &[&str]) -> Vec<(String, String)> {
        let known = entries
            .iter()
            .map(|(name, value)| ((*name).to_owned(), Zeroizing::new((*value).to_owned())))
            .collect();
        let public = public.iter().map(|name| (*name).to_owned()).collect();
        redaction_candidates(known, &public)
            .into_iter()
            .map(|(label, value)| (label, value.as_str().to_owned()))
            .collect()
    }

    #[test]
    fn trivial_values_are_recognized() {
        for value in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "http://localhost:3000",
            "http://localhost:3000/",
            "https://127.0.0.1/api/v1",
            "ws://[::1]:8080",
            "postgres://0.0.0.0:5432/app",
            "true",
            "False",
            "yes",
            "no",
            "on",
            "off",
            "0",
            "1",
            "8080",
            "123456",
            "development",
            "Production",
            "test",
            "staging",
            "debug",
            "info",
            "warn",
            "error",
            "trace",
            "abc",
            "",
        ] {
            assert!(is_trivial_value(value), "{value}");
        }
        for value in [
            "1234567",
            "http://user:pass@localhost:3000",
            "http://localhost:3000/?token=abcdef",
            "http://localhost:3000/#frag",
            "http://example.com",
            "http://localhost.example.com",
            "http://localhost:abc",
            "localhost-but-longer",
            "sk_live_abcdef",
            "abcd",
        ] {
            assert!(!is_trivial_value(value), "{value}");
        }
    }

    #[test]
    fn trivial_values_are_kept_only_for_sensitive_names() {
        let kept = candidates(
            &[
                ("HOST", "localhost"),
                ("PORT", "14323"),
                ("APP_URL", "http://localhost:14323"),
                ("NODE_ENV", "development"),
                ("DB_PASSWORD", "localhost"),
                ("API_KEY", "123"),
                ("", "true"),
                ("DATABASE_HOST", "db.internal.example"),
            ],
            &[],
        );
        let labels: Vec<&str> = kept.iter().map(|(label, _)| label.as_str()).collect();
        assert_eq!(labels, ["DB_PASSWORD", "API_KEY", "", "DATABASE_HOST"]);
    }

    #[test]
    fn userinfo_is_always_matched_even_for_a_local_host_or_public_name() {
        let kept = candidates(
            &[
                ("DATABASE_URL", "postgres://app:hunter2pw@localhost:5432/db"),
                ("PUBLIC_URL", "https://viewer:pw12345@127.0.0.1/"),
            ],
            &["PUBLIC_URL"],
        );
        let values: Vec<&str> = kept.iter().map(|(_, value)| value.as_str()).collect();
        assert!(values.contains(&"hunter2pw"), "{values:?}");
        assert!(values.contains(&"app:hunter2pw"), "{values:?}");
        assert!(values.contains(&"postgres://app:hunter2pw@localhost:5432/db"), "{values:?}");
        assert!(values.contains(&"pw12345"), "{values:?}");
        assert!(values.contains(&"viewer:pw12345"), "{values:?}");
        assert!(!values.contains(&"https://viewer:pw12345@127.0.0.1/"), "public URL itself");
    }

    #[test]
    fn public_contract_names_are_never_matched() {
        let kept = candidates(
            &[("NEXT_PUBLIC_SITE", "https://example.com/very-public"), ("API_KEY", "keep-me")],
            &["NEXT_PUBLIC_SITE"],
        );
        assert_eq!(kept, [("API_KEY".to_owned(), "keep-me".to_owned())]);
    }
}
