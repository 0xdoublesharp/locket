//! Secret-name validation.

use std::fmt::{self, Display};
use std::str::FromStr;

use thiserror::Error;

/// A portable environment-variable-compatible secret name.
///
/// Names must match `^[A-Z_][A-Z0-9_]*$`.
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SecretName(String);

impl SecretName {
    /// Creates a validated secret name.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidSecretName`] when `value` does not match
    /// `^[A-Z_][A-Z0-9_]*$`.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidSecretName> {
        let value = value.into();
        validate_secret_name(&value)?;
        Ok(Self(value))
    }

    /// Returns the validated string value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the name and returns the underlying string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl Display for SecretName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for SecretName {
    type Err = InvalidSecretName;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// Error returned when a secret name is invalid.
#[derive(Debug, Clone, Eq, Error, PartialEq)]
pub enum InvalidSecretName {
    /// The name was empty.
    #[error("invalid secret name: empty")]
    Empty,
    /// The first character did not match `[A-Z_]`.
    #[error("invalid secret name: must start with A-Z or '_', got {0:?}")]
    InvalidStartChar(char),
    /// A character after the first did not match `[A-Z0-9_]`.
    #[error("invalid secret name: contains invalid character {0:?} (only A-Z, 0-9, '_' allowed)")]
    InvalidChar(char),
}

fn validate_secret_name(value: &str) -> Result<(), InvalidSecretName> {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err(InvalidSecretName::Empty);
    };

    if !is_secret_name_start(first) {
        return Err(InvalidSecretName::InvalidStartChar(first));
    }

    if let Some(bad) = chars.find(|c| !is_secret_name_rest(*c)) {
        return Err(InvalidSecretName::InvalidChar(bad));
    }
    Ok(())
}

const fn is_secret_name_start(value: char) -> bool {
    matches!(value, 'A'..='Z' | '_')
}

const fn is_secret_name_rest(value: char) -> bool {
    matches!(value, 'A'..='Z' | '0'..='9' | '_')
}

/// Whether `name` names high-risk material, compared case-insensitively.
///
/// Private keys, seed phrases, signing, master or encryption keys, and
/// app-wide secrets such as JWT or session secrets.
/// `policy detect --suggest-keys` marks these for caution.
#[must_use]
pub fn is_high_risk_secret_name(name: &str) -> bool {
    let key = name.to_ascii_uppercase();
    key.contains("PRIVATE_KEY")
        || key == "MNEMONIC"
        || key.ends_with("_MNEMONIC")
        || key == "SEED_PHRASE"
        || key.ends_with("_SEED_PHRASE")
        || key.contains("DEPLOYER")
        || key.contains("SIGN_KEY")
        || key.contains("SIGNING_KEY")
        || key.contains("PEPPER")
        || key.contains("MASTER_KEY")
        || key.contains("ENCRYPTION_KEY")
        || key.contains("JWT_SECRET")
        || key.contains("SESSION_SECRET")
        || key.contains("COOKIE_SECRET")
        || key.contains("ADMIN_PASSWORD")
        || key.contains("ROOT_PASSWORD")
        || key == "SIGNER_KEY"
}

/// Name segments that mark a value as sensitive whatever it holds.
const SENSITIVE_NAME_SEGMENTS: &[&str] = &[
    "KEY",
    "KEYS",
    "APIKEY",
    "SECRET",
    "SECRETS",
    "TOKEN",
    "TOKENS",
    "PASSWORD",
    "PASSWD",
    "PWD",
    "PASS",
    "PASSPHRASE",
    "CREDENTIAL",
    "CREDENTIALS",
    "CREDS",
    "AUTH",
    "PRIVATE",
    "SALT",
    "PEPPER",
    "DSN",
    "COOKIE",
    "CERT",
    "SIGNATURE",
];

/// Whether `name` classifies as sensitive, compared case-insensitively.
///
/// A sensitive name's value is treated as secret even when it looks trivial
/// (`localhost`, `true`, a short number).
/// Every [`is_high_risk_secret_name`] name, `*_SECRET`, `*_KEY`, `*TOKEN*`,
/// `*PASSWORD*`, `*PEPPER*`, and names with a segment such as `PASS`,
/// `CREDENTIALS`, `AUTH`, `PRIVATE`, `SALT` or `DSN`. An empty name (a value
/// with no environment name, such as an argv reference) is sensitive.
#[must_use]
pub fn is_sensitive_secret_name(name: &str) -> bool {
    let key = name.to_ascii_uppercase();
    key.is_empty()
        || is_high_risk_secret_name(&key)
        || key.contains("SECRET")
        || key.contains("TOKEN")
        || key.contains("PASSWORD")
        || key.contains("PASSPHRASE")
        || key.ends_with("KEY")
        || key.split(['_', '-', '.']).any(|segment| SENSITIVE_NAME_SEGMENTS.contains(&segment))
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use std::str::FromStr;

    use super::SecretName;

    #[test]
    fn sensitive_names_cover_generic_and_high_risk_patterns() {
        use super::{is_high_risk_secret_name, is_sensitive_secret_name};
        for name in [
            "API_KEY",
            "STRIPE_SECRET",
            "GITHUB_TOKEN",
            "ACCESSTOKEN",
            "DB_PASSWORD",
            "PASSWORD",
            "AUTH_PEPPER",
            "PRIVATE_KEY",
            "DEPLOYER_PRIVATE_KEY",
            "SMTP_PASS",
            "AWS_CREDENTIALS",
            "SENTRY_DSN",
            "PASSWORD_SALT",
            "openai_api_key",
            "",
        ] {
            assert!(is_sensitive_secret_name(name), "{name}");
        }
        for name in ["HOST", "DATABASE_HOST", "PORT", "NODE_ENV", "LOG_LEVEL", "APP_URL", "DEBUG"] {
            assert!(!is_sensitive_secret_name(name), "{name}");
        }
        assert!(is_high_risk_secret_name("JWT_SECRET"));
        assert!(!is_high_risk_secret_name("API_KEY"), "detect's caution list stays narrow");
    }

    #[test]
    fn accepts_portable_secret_names() {
        for value in ["A", "_", "DATABASE_URL", "_SERVICE_2", "OPENAI_API_KEY"] {
            assert!(SecretName::new(value).is_ok(), "{value} should be valid");
        }
    }

    #[test]
    fn rejects_empty_secret_names() {
        assert!(SecretName::new("").is_err());
    }

    #[test]
    fn rejects_names_starting_with_digits() {
        assert!(SecretName::new("1PASSWORD_TOKEN").is_err());
    }

    #[test]
    fn rejects_lowercase_and_punctuation() {
        for value in ["database_url", "DATABASE-URL", "DATABASE.URL", "DATABASE URL", "É_KEY"] {
            assert!(SecretName::new(value).is_err(), "{value} should be invalid");
        }
    }

    #[test]
    fn empty_name_reports_empty_reason() {
        let Err(err) = SecretName::new("") else {
            panic!("empty must error");
        };
        assert!(matches!(err, super::InvalidSecretName::Empty));
        assert_eq!(err.to_string(), "invalid secret name: empty");
    }

    #[test]
    fn lowercase_start_reports_invalid_start_char() {
        let Err(err) = SecretName::new("foo") else {
            panic!("lowercase start must error");
        };
        assert!(matches!(err, super::InvalidSecretName::InvalidStartChar('f')));
        assert!(err.to_string().contains("must start with A-Z or '_'"));
        assert!(err.to_string().contains("'f'"));
    }

    #[test]
    fn digit_start_reports_invalid_start_char() {
        let Err(err) = SecretName::new("1FOO") else {
            panic!("digit start must error");
        };
        assert!(matches!(err, super::InvalidSecretName::InvalidStartChar('1')));
    }

    #[test]
    fn invalid_mid_char_reports_invalid_char() {
        let Err(err) = SecretName::new("FOO-BAR") else {
            panic!("hyphen must error");
        };
        assert!(matches!(err, super::InvalidSecretName::InvalidChar('-')));
        assert!(err.to_string().contains("contains invalid character"));
        assert!(err.to_string().contains("'-'"));
    }

    #[test]
    fn exposes_validated_string() {
        let name = SecretName::new("DATABASE_URL");
        assert!(matches!(name.as_ref().map(SecretName::as_str), Ok("DATABASE_URL")));
    }

    #[test]
    fn display_from_str_and_into_string_preserve_value() -> Result<(), super::InvalidSecretName> {
        let name = SecretName::from_str("_SERVICE_2")?;

        assert_eq!(name.to_string(), "_SERVICE_2");
        assert_eq!(name.into_string(), "_SERVICE_2");
        Ok(())
    }
}
