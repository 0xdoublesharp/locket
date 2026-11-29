//! Secret value encryption, decryption, and keyed fingerprinting.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::aad::AAD_SCHEMA_V1;
use crate::aead::{aead_decrypt, aead_encrypt, validate_secret_value};
use crate::error::{CryptoError, CryptoResult};
use crate::key_wrap::{unwrap_dek_v1, wrap_dek_v1};
use crate::random::{generate_key, random_bytes};
use crate::{FingerprintBytes, KeyBytes, NONCE_LEN, NonceBytes};

/// Encrypted secret value material for a `SecretBlob` row.
#[derive(Clone, Eq, PartialEq)]
pub struct EncryptedSecretValue {
    /// Wrapped DEK bytes in `wrap_nonce || wrap_ciphertext` layout.
    pub encrypted_dek: Vec<u8>,
    /// Secret value ciphertext encrypted with the per-version DEK.
    pub ciphertext: Vec<u8>,
    /// Nonce used only for secret value encryption.
    pub value_nonce: NonceBytes,
    /// AAD schema version used to derive the value AAD.
    pub aad_schema_version: u16,
}

/// Computes a profile-scoped keyed fingerprint for known-value scan matching.
///
/// # Errors
///
/// Returns an error if `value` is not valid secret value text.
pub fn secret_fingerprint_v1(
    profile_fingerprint_key: &KeyBytes,
    value: &str,
) -> CryptoResult<FingerprintBytes> {
    validate_secret_value(value)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(profile_fingerprint_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(b"locket-secret-fingerprint-v1");
    mac.update(value.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

/// Computes a local-only keyed deduplication tag using the Global Vault fingerprint key.
///
/// Domain-separated from [`secret_fingerprint_v1`] and never exported or synced.
///
/// # Errors
///
/// Returns an error if `value` is not valid secret value text.
pub fn local_dedup_tag_v1(
    shared_fingerprint_key: &KeyBytes,
    value: &str,
) -> CryptoResult<FingerprintBytes> {
    validate_secret_value(value)?;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(shared_fingerprint_key)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(b"locket-local-dedup-v1");
    mac.update(value.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

const LEGACY_MASTER_KEY_FINGERPRINT_LABEL: &[u8] = b"locket-legacy-master-key-fingerprint-v1";

fn legacy_master_key_mac(
    root_kek: &KeyBytes,
    project_id: &str,
    master_key: &KeyBytes,
) -> CryptoResult<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(root_kek)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    mac.update(LEGACY_MASTER_KEY_FINGERPRINT_LABEL);
    mac.update(&(project_id.len() as u64).to_le_bytes());
    mac.update(project_id.as_bytes());
    mac.update(master_key);
    Ok(mac)
}

/// Computes the keyed fingerprint of a project master key wrapped from a
/// legacy per-project Keychain item.
///
/// `master-keys.v1.json` stores it beside the wrapped record so a later
/// prune can confirm, without reading the legacy item, that the wrapped key
/// is the legacy key. Keyed by the root wrapping key and domain-separated,
/// so it reveals nothing about the master key without that root.
///
/// # Errors
///
/// Returns an error if the HMAC cannot be keyed.
pub fn legacy_master_key_fingerprint_v1(
    root_kek: &KeyBytes,
    project_id: &str,
    master_key: &KeyBytes,
) -> CryptoResult<FingerprintBytes> {
    Ok(legacy_master_key_mac(root_kek, project_id, master_key)?.finalize().into_bytes().into())
}

/// Checks `fingerprint` against [`legacy_master_key_fingerprint_v1`] in
/// constant time.
#[must_use]
pub fn verify_legacy_master_key_fingerprint_v1(
    root_kek: &KeyBytes,
    project_id: &str,
    master_key: &KeyBytes,
    fingerprint: &[u8],
) -> bool {
    legacy_master_key_mac(root_kek, project_id, master_key)
        .is_ok_and(|mac| mac.verify_slice(fingerprint).is_ok())
}

/// Encrypts a UTF-8 secret value and wraps its generated DEK.
///
/// The returned `encrypted_dek` embeds its own wrap nonce. The returned
/// `value_nonce` is used only for the value ciphertext.
///
/// # Errors
///
/// Returns an error if the value contains a NUL byte, random generation fails,
/// or encryption fails.
pub fn encrypt_secret_value_v1(
    profile_secret_key: &KeyBytes,
    value: &str,
    value_aad: &[u8],
    dek_wrap_aad: &[u8],
) -> CryptoResult<EncryptedSecretValue> {
    validate_secret_value(value)?;

    let dek = generate_key()?;
    let value_nonce = random_bytes::<NONCE_LEN>()?;
    let ciphertext = aead_encrypt(&dek, &value_nonce, value.as_bytes(), value_aad)?;
    let encrypted_dek = wrap_dek_v1(profile_secret_key, &dek, dek_wrap_aad)?;

    Ok(EncryptedSecretValue {
        encrypted_dek,
        ciphertext,
        value_nonce,
        aad_schema_version: AAD_SCHEMA_V1,
    })
}

/// Decrypts a secret value after unwrapping its embedded DEK.
///
/// # Errors
///
/// Returns an error if the AAD schema version is unsupported, the wrapped DEK
/// layout is invalid, authentication fails, or decrypted bytes are not a valid secret value.
pub fn decrypt_secret_value_v1(
    profile_secret_key: &KeyBytes,
    encrypted: &EncryptedSecretValue,
    value_aad: &[u8],
    dek_wrap_aad: &[u8],
) -> CryptoResult<Zeroizing<String>> {
    if encrypted.aad_schema_version != AAD_SCHEMA_V1 {
        return Err(CryptoError::DecryptionFailed);
    }
    let dek = unwrap_dek_v1(profile_secret_key, &encrypted.encrypted_dek, dek_wrap_aad)?;
    let mut plaintext =
        aead_decrypt(&dek, &encrypted.value_nonce, &encrypted.ciphertext, value_aad)?;

    let value = match String::from_utf8(std::mem::take(&mut *plaintext)) {
        Ok(value) => Zeroizing::new(value),
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            return Err(CryptoError::DecryptionFailed);
        }
    };

    validate_secret_value(&value)?;
    Ok(value)
}
