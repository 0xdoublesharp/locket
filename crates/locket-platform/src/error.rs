//! Error type returned by `locket-platform`.

use locket_crypto::CryptoError;
use thiserror::Error;

/// Error returned by platform integration.
#[derive(Debug, Error)]
pub enum PlatformError {
    /// OS keyring returned an error.
    #[error(transparent)]
    Keyring(#[from] keyring_core::Error),
    /// OS keychain requires interactive user approval (e.g., `LOCKET_NO_PROMPT` is set or keychain ACL dialog was blocked).
    #[error(
        "OS keychain requires interactive approval; run `locket unlock` from an interactive terminal or unlock in Locket Desktop"
    )]
    KeyringInteractionRequired,
    /// No master key exists for the requested project.
    #[error("master key not found")]
    MasterKeyNotFound,
    /// The `root:local-v1` wrapping key is missing while `master-keys.v1.json`
    /// still holds wrapped project keys. A new root would orphan every one of
    /// them, so none is created.
    #[error(
        "the OS Keychain item root:local-v1 is missing, but master-keys.v1.json still holds wrapped vault keys that only it can unwrap; restore the original root:local-v1 item (for example from a Keychain or Time Machine backup), or move master-keys.v1.json aside and then re-create each vault with `locket recover` (its recovery code) or `locket init` and a fresh import of its .env files"
    )]
    RootWrappingKeyMissing,
    /// This platform cannot list OS Keychain items without reading them
    /// (only macOS can), or the native Keychain store is not installed.
    #[error(
        "listing legacy Keychain items is supported only on macOS, with the OS Keychain store installed"
    )]
    KeychainEnumerationUnsupported,
    /// A side-by-side `LOCKET_HOME` refuses to delete legacy
    /// `master:<project_id>` items: the default home may still need them.
    #[error(
        "legacy Keychain items are never deleted from a side-by-side LOCKET_HOME, because the default home may still need them; clean them up only from the default home, after the swap, with `locket doctor --prune-legacy-keychain --include-unrelated --old-store <old dir>`"
    )]
    SideBySideLegacyDeleteRefused,
    /// Stored key material was malformed.
    #[error("invalid stored master key")]
    InvalidMasterKey,
    /// Passphrase authentication failed.
    #[error("invalid passphrase")]
    InvalidPassphrase,
    /// Passphrase fallback metadata was malformed or unsupported.
    #[error("invalid passphrase fallback metadata")]
    InvalidPassphraseFallback,
    /// Project id cannot be used as a local fallback-envelope filename.
    #[error("invalid project id for local path")]
    InvalidProjectId,
    /// Local user verification is not available in this build or platform.
    #[error("local user verification unavailable")]
    LocalUserVerificationUnavailable,
    /// Local user verification was rejected or failed.
    #[error("local user verification failed")]
    LocalUserVerificationFailed,
    /// The macOS pasteboard could not be opened or written.
    #[error("macOS pasteboard operation failed")]
    PasteboardUnavailable,
    /// Platform passkey/WebAuthn integration is not available in this build or platform.
    #[error("platform passkey unsupported")]
    PasskeyUnsupported,
    /// No platform passkey was registered for the requested credential id.
    #[error("platform passkey not found")]
    PasskeyNotFound,
    /// Platform passkey ceremony was rejected or failed without leaking detail.
    #[error("platform passkey authentication failed")]
    PasskeyAuthFailed,
    /// Platform passkey registration was rejected, cancelled, or failed.
    #[error("passkey registration failed")]
    PasskeyRegistrationFailed,
    /// Local filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Process start metadata could not be read for grant binding.
    #[error("process start metadata unavailable")]
    ProcessStartTimeUnavailable,
    /// Windows current-user SID could not be resolved.
    #[error("windows current-user SID unavailable (os error {0})")]
    WindowsSidUnavailable(u32),
    /// Windows SID text is not valid for a local agent pipe name.
    #[error("invalid windows SID")]
    InvalidWindowsSid,
    /// Passphrase fallback TOML decoding failed.
    #[error(transparent)]
    TomlDe(#[from] toml::de::Error),
    /// Passphrase fallback TOML encoding failed.
    #[error(transparent)]
    TomlSer(#[from] toml::ser::Error),
    /// Crypto operation failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// In-memory test store mutex was poisoned.
    #[error("memory key store poisoned")]
    MemoryPoisoned,
    /// Recovery envelope binary data is corrupt or uses an unsupported format.
    #[error("invalid recovery envelope: {0}")]
    InvalidRecoveryEnvelope(String),
    /// Recovery envelope uses a schema version newer than this binary supports.
    #[error("recovery envelope schema version {0} is not supported; upgrade locket")]
    RecoveryEnvelopeSchemaUnsupported(u16),
    /// No device private-key envelope exists for the requested device id.
    #[error("device private key not found")]
    DevicePrivateKeyNotFound,
    /// Device private-key envelope failed integrity checks (corrupt, wrong master key, or schema mismatch).
    #[error("device private key envelope integrity check failed: {0}")]
    DevicePrivateKeyIntegrityFailure(String),
    /// Device private-key envelope on-disk permissions are wider than 0600.
    #[error("device private key envelope permissions are too wide: {0:#o} (must be 0600)")]
    DevicePrivateKeyPermissionsTooWide(u32),
    /// Degraded-audit log JSON serialization failed.
    #[error("degraded audit log encoding failed: {0}")]
    DegradedAuditEncoding(serde_json::Error),
}

impl PlatformError {
    /// Returns `true` when the OS keychain itself is unusable: no default
    /// keychain or store, or the platform refused storage access for a reason
    /// other than a needed user approval. A refused interaction is
    /// [`Self::KeyringInteractionRequired`] instead, and is not unavailable.
    #[must_use]
    pub const fn is_keychain_unavailable(&self) -> bool {
        matches!(
            self,
            Self::Keyring(
                keyring_core::Error::NoStorageAccess(_)
                    | keyring_core::Error::PlatformFailure(_)
                    | keyring_core::Error::NoDefaultStore
            )
        )
    }
}
