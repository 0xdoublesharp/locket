//! Read-only comparison of a dotenv file with a profile's effective vault
//! values. Results carry key names only.

use std::path::PathBuf;

use locket_store::Store;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{
    ImportDiagnostic, MutationError, MutationScope, SHARED_LINK_UNLOCK_REQUIRED_MESSAGE, authorize,
    constant_time_equal, context, failure, metadata, read_dotenv, response, storage,
};
use crate::envelope::{RequestEnvelope, ResponseEnvelope};
use crate::grant::GrantAction;
use crate::keys::master_key_array;
use locket_crypto::KeyBytes;

/// Request to compare a dotenv file's values with what runtime would serve
/// for the scoped profile, without writing anything.
///
/// Authorized by a live `ImportDotenv` grant for the target profile, which
/// the comparison consumes.
#[derive(Clone, Deserialize, Serialize)]
pub struct CompareDotenvRequest {
    /// Authorized scope.
    #[serde(flatten)]
    pub scope: MutationScope,
    /// Env file path. Relative paths require a trusted project folder.
    pub env_path: PathBuf,
    /// Treat expansion expressions as literal data.
    #[serde(default)]
    pub literal: bool,
}

/// Metadata-only comparison result. Each name in the file appears in exactly
/// one list; values never leave the agent.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct CompareDotenvResponse {
    /// Names whose effective vault value equals the file's value.
    pub matching: Vec<String>,
    /// Names whose effective vault value differs from the file's value.
    pub differs: Vec<String>,
    /// Names the profile does not serve at all.
    pub missing: Vec<String>,
    /// Names whose effective vault value has expired, so runtime refuses it.
    pub expired: Vec<String>,
    /// Parser warnings, such as duplicate names (last value wins).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ImportDiagnostic>,
}

/// Compares a dotenv file with the profile using a live `ImportDotenv` grant
/// and the project unlock cache. Reads no key from the OS keychain.
pub async fn handle_compare_dotenv(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let typed: CompareDotenvRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        let (cache_guard, master) =
            authorize(&typed.scope, GrantAction::ImportDotenv, state, now).await?;
        let pin = cache_guard
            .lookup(&typed.scope.project_id, now)
            .and_then(|entry| entry.store_identity.as_ref());
        let opened = state
            .open_store(&typed.scope.store_path, pin, false)
            .map_err(|_| failure("AccessDenied", "could not verify mutation store"));
        let compared = opened.and_then(|(store, identity)| {
            let comparison = Comparison {
                master: &master,
                shared: Some((&cache_guard, &identity)),
                timestamp: now,
            };
            comparison.compare(&store, &typed)
        });
        // The grant authorizes one comparison. Take the grants lock while the
        // unlock cache is still held, in the order every handler uses.
        if let Some(grant) = typed.scope.grant_id.as_deref() {
            state.grants.lock().await.revoke(grant);
        }
        drop(cache_guard);
        compared
    }
    .await;
    response(request, result)
}

struct Comparison<'a> {
    master: &'a KeyBytes,
    shared: Option<(&'a crate::UnlockCache, &'a crate::keys::StoreFileIdentity)>,
    timestamp: i128,
}

impl Comparison<'_> {
    fn compare(
        &self,
        store: &Store,
        request: &CompareDotenvRequest,
    ) -> Result<CompareDotenvResponse, MutationError> {
        let verified = context(store, &request.scope)?;
        let path = if request.env_path.is_absolute() {
            request.env_path.clone()
        } else if let Some(root) = verified.root.as_deref() {
            root.join(&request.env_path)
        } else {
            return Err(failure(
                "MetadataInvalid",
                "choose an absolute env file path when comparing with a shared vault",
            ));
        };
        let mut document = read_dotenv(&path, request.literal)?;
        let mut result = CompareDotenvResponse {
            diagnostics: document
                .warnings
                .iter()
                .map(|warning| ImportDiagnostic {
                    line: warning.line,
                    message: warning.message.into(),
                })
                .collect(),
            ..CompareDotenvResponse::default()
        };
        let compared = (|| {
            for entry in &document.entries {
                let bucket = match self.classify(store, &request.scope, &entry.key, &entry.value)? {
                    Verdict::Matching => &mut result.matching,
                    Verdict::Differs => &mut result.differs,
                    Verdict::Missing => &mut result.missing,
                    Verdict::Expired => &mut result.expired,
                };
                bucket.push(entry.key.clone());
            }
            Ok::<_, MutationError>(())
        })();
        for entry in &mut document.entries {
            zeroize::Zeroize::zeroize(&mut entry.value);
        }
        compared?;
        Ok(result)
    }

    /// Compares one name with the value runtime serves, never a lower
    /// source's row a higher-precedence source shadows.
    fn classify(
        &self,
        store: &Store,
        scope: &MutationScope,
        name: &str,
        candidate: &str,
    ) -> Result<Verdict, MutationError> {
        let Some(effective) =
            store.resolve_effective_secret(&scope.project_id, &scope.profile_id, name)?
        else {
            return Ok(Verdict::Missing);
        };
        if super::super::secrets::secret_has_expired(store, &effective.secret.id, self.timestamp)? {
            return Ok(Verdict::Expired);
        }
        let decrypted = if effective.linked {
            self.decrypt_linked(store, &effective.secret)?
        } else {
            self.decrypt_local(store, scope, &effective.secret)?
        };
        Ok(if constant_time_equal(candidate.as_bytes(), decrypted.as_bytes()) {
            Verdict::Matching
        } else {
            Verdict::Differs
        })
    }

    fn decrypt_local(
        &self,
        store: &Store,
        scope: &MutationScope,
        secret: &locket_store::SecretRecord,
    ) -> Result<Zeroizing<String>, MutationError> {
        crate::reveal::decrypt_secret(
            store,
            &scope.project_id,
            &scope.profile_id,
            secret,
            secret.current_version,
            self.master,
        )
        .map_err(|_| storage())
    }

    /// Decrypts a linked `@shared` value with the Global Vault key from the
    /// unlock cache, failing closed when the agent does not hold it.
    fn decrypt_linked(
        &self,
        store: &Store,
        target: &locket_store::SecretRecord,
    ) -> Result<Zeroizing<String>, MutationError> {
        let locked = || failure("UnlockRequired", SHARED_LINK_UNLOCK_REQUIRED_MESSAGE);
        let (cache, identity) = self.shared.ok_or_else(locked)?;
        let entry = cache
            .lookup(&target.project_id, self.timestamp)
            .filter(|entry| entry.store_identity.as_ref().is_none_or(|pin| pin == identity))
            .ok_or_else(locked)?;
        let shared_master = master_key_array(entry.key_bytes()).map_err(|_| storage())?;
        crate::reveal::decrypt_secret(
            store,
            &target.project_id,
            &target.profile_id,
            target,
            target.current_version,
            &shared_master,
        )
        .map_err(|_| storage())
    }
}

enum Verdict {
    Matching,
    Differs,
    Missing,
    Expired,
}
