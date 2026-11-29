//! Agent-owned dotenv imports and durable policy edits. Results contain metadata only.

#[path = "compare_dotenv.rs"]
mod compare_dotenv;
pub use compare_dotenv::{CompareDotenvRequest, CompareDotenvResponse, handle_compare_dotenv};
#[path = "desktop_crud.rs"]
mod desktop_crud;
pub use desktop_crud::handle_desktop_crud;
#[path = "run_audit.rs"]
mod run_audit;
pub use desktop_crud::{
    CopySecretToSharedResponse, CreateProfileResponse, DeleteSecretResponse, LinkSecretResponse,
    UnlinkSecretResponse,
};
pub use run_audit::{
    ObserveRunChildRequest, ObserveRunChildResponse, RUN_AUDIT_RESERVATION_MAX_SECONDS,
    RecordRunPolicyRequest, RecordRunPolicyResponse, ReserveRunAuditRequest,
    ReserveRunAuditResponse, RunAuditReservations, RunCommandType, RunEndAuditFields, RunEndedBy,
    RunEnvProbeAudit, RunGrantAudit, RunPolicyAudit, RunPolicyAuditStatus, RunPolicySecretAudit,
    RunReadyWhenOutcome, RunUserVerificationAudit, RunVerificationKind, handle_observe_run_child,
    handle_record_run_policy, handle_reserve_run_audit,
};

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use locket_core::{CommandSpec, PolicyDocument, ProjectConfig, SecretId, SecretName};
use locket_crypto::{KeyBytes, local_dedup_tag_v1};
use locket_platform::PolicyFileDocument;
use locket_store::{AuditContext, AuditWrite, SecretLinkRecord, Store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::envelope::{ErrorEnvelope, RequestEnvelope, ResponseEnvelope, SuccessEnvelope};
use crate::grant::{GrantAction, GrantBinding, GrantValidation};
use crate::keys::{master_key_array, unwrap_audit_key_with_master};
use crate::policies::CommandPolicySnapshot;
use crate::set_secret::{SetSecretOperation, set_secret_in_store};

const MAX_ENV_BYTES: u64 = 1024 * 1024;
const MAX_POLICY_BYTES: usize = 65_536;
static MUTATION_LOCK: Mutex<()> = Mutex::new(());

/// Fail-closed message when verifying a skipped name requires the linked
/// Global Vault value and the agent does not hold `@shared` unlocked.
///
/// Matches the local CLI import path so both routes report the same text.
pub const SHARED_LINK_UNLOCK_REQUIRED_MESSAGE: &str =
    "unlock the Global Vault with `locket unlock --shared` before accessing shared secrets";

/// Exact vault, trusted folder, profile and process-bound grant for a mutation.
#[derive(Clone, Deserialize, Serialize)]
pub struct MutationScope {
    /// User-scoped store selected by the native shell.
    pub store_path: PathBuf,
    /// Selected trusted project folder, empty for a shared vault.
    pub project_root: PathBuf,
    /// Registered project id.
    pub project_id: String,
    /// Actual target profile id, never its display name.
    pub profile_id: String,
    /// Live grant for this operation.
    pub grant_id: Option<String>,
    /// Native caller process binding.
    pub binding: Option<GrantBinding>,
    /// When `true`, allows targeting any valid profile of `project_id` rather
    /// than requiring `profile_id` to equal `locket.toml`'s `default_profile`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_explicit_profile: bool,
}

/// Request to import a selected env file without exporting its contents.
#[derive(Clone, Deserialize, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ImportDotenvRequest {
    /// Authorized scope.
    #[serde(flatten)]
    pub scope: MutationScope,
    /// Env file path. Relative paths require a trusted project folder.
    pub env_path: PathBuf,
    /// Rotate existing active values instead of skipping.
    pub overwrite: bool,
    /// Treat expansion expressions as literal data.
    pub literal: bool,
    /// Actual profile name typed for dangerous overwrite.
    pub confirmation: Option<String>,
    /// Exact Global Vault profile name for dangerous promotions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_confirmation: Option<String>,
    /// Live `CopySecretToShared` grant scoped to the Global Vault default profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_grant_id: Option<String>,
    /// Inspect keys and detect duplicate values without writing to the store.
    #[serde(default)]
    pub dry_run: bool,
    /// Map of `local_env_name -> shared_secret_name` to link instead of duplicating.
    #[serde(default)]
    pub link_to_shared: BTreeMap<String, String>,
    /// Map of `local_env_name -> target_shared_name` to store once in `@shared` and link.
    #[serde(default)]
    pub promote_to_shared: BTreeMap<String, String>,
    /// Optional allow-list of secret names to import.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only: Vec<String>,
    /// Optional deny-list of secret names to skip.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Optional runtime source override (`user-local` or `machine-local`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// When `true`, compare skipped keys in constant time inside the agent and
    /// return metadata-only matching/mismatched key names.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verify_skipped: bool,
    /// When `true` (an archiving import), check before each write that runtime
    /// will serve the written value: a higher-precedence source holding
    /// another value, or an expiry the rotation keeps, lists the name in
    /// `unserved_names`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verify_written: bool,
}

/// Request to record that the CLI archived an imported dotenv source.
///
/// Carries metadata only. The agent builds the `ENV_ARCHIVE` audit row itself
/// and accepts no client-supplied action, status, or metadata blob.
#[derive(Clone, Deserialize, Serialize)]
pub struct RecordEnvArchiveRequest {
    /// Authorized scope with a live `ImportDotenv` grant for the target profile.
    #[serde(flatten)]
    pub scope: MutationScope,
    /// Bare file name of the archived dotenv source, such as `.env.production`.
    pub source_file: String,
    /// Verification policy that passed before the archive, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_policy: Option<String>,
    /// Whether the user archived without running a verification policy.
    #[serde(default)]
    pub archive_without_verify: bool,
    /// Whether the user archived knowingly despite unignored consumer
    /// warnings (`--archive-despite-consumers`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archive_despite_consumers: bool,
    /// Which step of the archive this row records.
    #[serde(default)]
    pub outcome: EnvArchiveOutcome,
    /// Archive operation id (`lk_archive_…`) shared by the operation's
    /// `PENDING` row and its terminal row.
    pub operation_id: String,
    /// Absolute path the source is copied to (metadata only, never its
    /// contents). The `PENDING` row records it, so a source moved before
    /// Locket stopped can be found and put back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_path: Option<String>,
}

/// What an `ENV_ARCHIVE` row records.
///
/// An archive writes two rows sharing one operation id. The CLI appends the
/// `Pending` row before it copies or removes anything, and the `Archived`
/// (`SUCCESS`) row only once the dotenv source is gone. If the copy fails, or
/// the source changed or could not be removed, the CLI keeps the source,
/// deletes any archive copy, and appends a `FAILED` row with
/// `rolled_back: true` instead. A `PENDING` row with no later row (the
/// process stopped between the steps) records no archive.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvArchiveOutcome {
    /// The archive is starting; nothing has moved yet.
    #[default]
    Pending,
    /// The source is in the archive and the original is removed.
    Archived,
    /// Rolled back: the source could not be copied into the archive.
    RolledBackCopyFailed,
    /// Rolled back: the source changed after it was copied.
    RolledBackSourceChanged,
    /// Rolled back: the source could not be removed after it was copied.
    RolledBackUnlinkFailed,
}

impl EnvArchiveOutcome {
    /// Audit status of the row.
    #[must_use]
    pub const fn status(self) -> &'static str {
        match self {
            Self::Pending => locket_store::AUDIT_STATUS_PENDING,
            Self::Archived => "SUCCESS",
            Self::RolledBackCopyFailed
            | Self::RolledBackSourceChanged
            | Self::RolledBackUnlinkFailed => "FAILED",
        }
    }

    /// Metadata-only reason for a rolled-back archive.
    #[must_use]
    pub const fn failure_reason(self) -> Option<&'static str> {
        match self {
            Self::Pending | Self::Archived => None,
            Self::RolledBackCopyFailed => Some("copy_failed"),
            Self::RolledBackSourceChanged => Some("source_changed"),
            Self::RolledBackUnlinkFailed => Some("unlink_failed"),
        }
    }
}

/// Whether `value` is a well-formed archive operation id.
#[must_use]
pub fn valid_archive_operation_id(value: &str) -> bool {
    value.strip_prefix(locket_core::id::ArchiveOperationId::PREFIX).is_some_and(|suffix| {
        (1..=64).contains(&suffix.len())
            && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// Fields of one `ENV_ARCHIVE` row, rendered identically by the CLI's local
/// writer and by the agent.
pub struct EnvArchiveFields<'a> {
    /// Target profile id.
    pub profile_id: &'a str,
    /// Target profile name.
    pub profile_name: &'a str,
    /// Bare file name of the dotenv source.
    pub source_file: &'a str,
    /// Verification policy that passed before the archive, if any.
    pub verified_policy: Option<&'a str>,
    /// Whether the archive ran without a verification policy.
    pub archive_without_verify: bool,
    /// Whether the archive went ahead despite unignored consumer warnings.
    pub archive_despite_consumers: bool,
    /// Which step of the archive the row records.
    pub outcome: EnvArchiveOutcome,
    /// Archive operation id shared by the operation's rows.
    pub operation_id: &'a str,
    /// Absolute path the source is copied to, if known.
    pub archive_path: Option<&'a str>,
}

impl EnvArchiveFields<'_> {
    /// Renders the row's metadata JSON.
    #[must_use]
    pub fn metadata_json(&self) -> Value {
        let mut metadata = json!({
            "schema_version": 1,
            "action": "ENV_ARCHIVE",
            "status": self.outcome.status(),
            "command": "import",
            "profile_id": self.profile_id,
            "profile_name": self.profile_name,
            "source_file": self.source_file,
            "verified_policy": self.verified_policy,
            "archive_without_verify": self.archive_without_verify,
            "operation_id": self.operation_id,
        });
        if let Some(path) = self.archive_path {
            metadata["archive_path"] = json!(path);
        }
        if self.archive_despite_consumers {
            metadata["archive_despite_consumers"] = json!(true);
        }
        if let Some(reason) = self.outcome.failure_reason() {
            metadata["rolled_back"] = json!(true);
            metadata["failure_reason"] = json!(reason);
        }
        metadata
    }
}

/// Metadata-only result of [`RecordEnvArchiveRequest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecordEnvArchiveResponse {
    /// `true` once the audit row is committed.
    pub recorded: bool,
    /// The terminal row was already committed by an earlier request of the
    /// same operation (its reply was lost); nothing new was written.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub already_recorded: bool,
}

/// Safe parser diagnostic.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ImportDiagnostic {
    /// One-based input line.
    pub line: usize,
    /// Fixed text that never includes input values.
    pub message: String,
}

/// Metadata-only duplicate match found while inspecting an env file for import.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ImportDuplicateMatch {
    /// Variable name in the env file being imported.
    pub local_name: String,
    /// `"shared"` when the exact value already exists in `@shared`, otherwise `"project"`.
    pub match_kind: String,
    /// Matching project identifier.
    pub matched_project_id: String,
    /// Matching project display name.
    pub matched_project_name: String,
    /// Matching profile name.
    pub matched_profile_name: String,
    /// Matching secret identifier.
    pub matched_secret_id: String,
    /// Matching secret name in the matched project.
    pub matched_secret_name: String,
    /// Whether the matched secret is in the Global Vault (`@shared`).
    pub is_shared: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// Metadata-only import outcome.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ImportDotenvResponse {
    /// Number of new names imported.
    pub imported: u32,
    /// Number of current values rotated.
    pub overwritten: u32,
    /// Number of existing values retained.
    pub skipped: u32,
    /// Number of keys linked directly to an existing Global Vault secret.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub linked: u32,
    /// Number of keys stored once in the Global Vault and linked back to the project.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub promoted: u32,
    /// Metadata-only list of newly imported secret names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported_names: Vec<String>,
    /// Metadata-only list of rotated secret names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overwritten_names: Vec<String>,
    /// Metadata-only list of skipped secret names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_names: Vec<String>,
    /// Subset of `skipped_names` that resolve through a Global Vault link.
    /// They keep the link and never get a shadowing local copy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_linked_names: Vec<String>,
    /// Metadata-only list of skipped secret names verified equal to vault values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_matching_names: Vec<String>,
    /// Metadata-only list of skipped secret names that differ from vault values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mismatched_names: Vec<String>,
    /// Metadata-only list of written names runtime would not serve as written
    /// (`verify_written`): shadowed by another value, or expired.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unserved_names: Vec<String>,
    /// Metadata-only list of secret names filtered out by `only`/`exclude`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filtered_out_names: Vec<String>,
    /// Duplicate value matches detected across `@shared` and other local projects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicate_matches: Vec<ImportDuplicateMatch>,
    /// Fixed parser warnings such as duplicate names.
    pub diagnostics: Vec<ImportDiagnostic>,
    /// The source file is always retained by desktop import.
    pub original_preserved: bool,
    /// Safe warning for metadata maintenance after the encrypted transaction committed.
    pub maintenance_warning: Option<String>,
}

/// One durable editor mutation. Existing UI request shape is preserved.
#[derive(Clone, Deserialize, Serialize)]
pub struct ApplyPolicyRequest {
    /// Authorized scope.
    #[serde(flatten)]
    pub scope: MutationScope,
    /// One of create, edit, delete.
    pub mode: String,
    /// Previous command name, empty when creating.
    pub original_name: String,
    /// Editor fields. Unrepresented current fields are preserved.
    pub policy: CommandPolicySnapshot,
    /// Actual dangerous profile name typed by the user.
    pub confirmation: Option<String>,
}

/// Metadata-only durable policy result.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApplyPolicyResponse {
    /// Command affected.
    pub policy_name: String,
    /// Applied editor operation.
    pub operation: String,
}

/// Most policies one [`ApproveCommandPoliciesRequest`] may approve.
pub const MAX_POLICY_APPROVALS: usize = 256;

/// Approves command policies of a trusted project's current `locket.toml`
/// after the user reviewed them in the CLI. Writes nothing to the file.
#[derive(Clone, Deserialize, Serialize)]
pub struct ApproveCommandPoliciesRequest {
    /// Authorized scope: the project's default profile and a live
    /// `ApplyPolicy` grant the CLI requested after the typed confirmation.
    #[serde(flatten)]
    pub scope: MutationScope,
    /// The CLI command the approval came from, recorded in the audit row.
    pub operation: PolicyApprovalOperation,
    /// Each reviewed policy and the source revision the user confirmed.
    pub policies: Vec<PolicyApproval>,
}

/// The CLI command that approved a policy.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyApprovalOperation {
    /// `policy add` or `policy setup --fleet`.
    Add,
    /// `policy allow`.
    Allow,
    /// `policy require`.
    Require,
    /// `policy remove`.
    Remove,
    /// `policy edit`.
    Edit,
    /// `policy refresh`, including `--all`.
    Refresh,
    /// A detected command approved by `locket run`.
    Approve,
    /// A command reviewed by the CLI setup prompt.
    SetupSimple,
}

impl PolicyApprovalOperation {
    /// The `operation` value of the `POLICY_UPDATE` audit row.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Allow => "allow",
            Self::Require => "require",
            Self::Remove => "remove",
            Self::Edit => "edit",
            Self::Refresh => "refresh",
            Self::Approve => "approve",
            Self::SetupSimple => "setup_simple",
        }
    }
    /// Adds setup provenance to an otherwise standard policy update audit row.
    pub fn add_setup_audit_fields(self, metadata: &mut Value, script_sha256: Option<&str>) {
        if self == Self::SetupSimple
            && let Some(script_sha256) = script_sha256
        {
            metadata["approval"] = json!("setup_simple");
            metadata["script_sha256"] = json!(script_sha256);
        }
    }
}

/// One reviewed policy.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PolicyApproval {
    /// Command policy name.
    pub name: String,
    /// `source_digest` of the policy the user reviewed. The agent approves
    /// only while the file still has this revision.
    pub source_digest: String,
    /// SHA-256 of the exact script text shown by the CLI for setup approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_sha256: Option<String>,
}

/// Metadata-only result of [`ApproveCommandPoliciesRequest`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApproveCommandPoliciesResponse {
    /// Policies approved, in request order.
    pub approved: Vec<String>,
}

/// Typed mutation failure with a metadata-only message.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct MutationError {
    /// Protocol error code.
    pub code: &'static str,
    /// Safe message for user display.
    pub message: std::borrow::Cow<'static, str>,
}

const fn failure(code: &'static str, message: &'static str) -> MutationError {
    MutationError { code, message: std::borrow::Cow::Borrowed(message) }
}
const fn metadata() -> MutationError {
    failure("MetadataInvalid", "project metadata is invalid or changed; refresh and retry")
}
const fn storage() -> MutationError {
    failure("CorruptDb", "mutation could not be committed")
}
impl From<locket_store::StoreError> for MutationError {
    fn from(error: locket_store::StoreError) -> Self {
        match error {
            locket_store::StoreError::LinkSetChanged => failure(
                "LinkSetChanged",
                "Linked projects changed while you were reviewing them. Refresh and confirm again.",
            ),
            _ => storage(),
        }
    }
}

#[derive(PartialEq, Eq)]
struct Context {
    root: Option<PathBuf>,
    profile: locket_store::ProfileRecord,
}
pub(super) fn is_shared_project_id(project_id: &str) -> bool {
    project_id.starts_with("lk_proj_shared_")
}
fn context(store: &Store, scope: &MutationScope) -> Result<Context, MutationError> {
    if is_shared_project_id(&scope.project_id) {
        if store.get_project(&scope.project_id)?.is_none() {
            return Err(metadata());
        }
        let profile = store
            .list_profiles(&scope.project_id)?
            .into_iter()
            .find(|profile| profile.id == scope.profile_id)
            .ok_or_else(|| {
                failure("ProfileNotFound", "active profile changed; refresh before retrying")
            })?;
        return Ok(Context { root: None, profile });
    }
    let root = scope.project_root.canonicalize().map_err(|_| metadata())?;
    if !root.is_dir() {
        return Err(metadata());
    }
    let path = root.join("locket.toml");
    if !std::fs::symlink_metadata(&path).map_err(|_| metadata())?.file_type().is_file() {
        return Err(metadata());
    }
    let config: ProjectConfig =
        toml::from_str(&std::fs::read_to_string(path).map_err(|_| metadata())?)
            .map_err(|_| metadata())?;
    if config.schema_version != locket_core::PROJECT_CONFIG_SCHEMA_VERSION
        || config.project_id.as_str() != scope.project_id
    {
        return Err(metadata());
    }
    let hash: [u8; 32] = Sha256::digest(root.to_string_lossy().as_bytes()).into();
    if !store.project_root_is_trusted(&scope.project_id, &hash)? {
        return Err(failure("ProjectNotTrusted", "selected project folder is not trusted"));
    }
    let profile = if scope.allow_explicit_profile {
        store
            .list_profiles(&scope.project_id)?
            .into_iter()
            .find(|profile| profile.id == scope.profile_id)
            .ok_or_else(|| {
                failure("ProfileNotFound", "target profile not found; refresh before retrying")
            })?
    } else {
        let profile = store
            .get_profile_by_name(&scope.project_id, config.default_profile.as_str())?
            .ok_or_else(metadata)?;
        if profile.id != scope.profile_id {
            return Err(failure(
                "ProfileNotFound",
                "active profile changed; refresh before retrying",
            ));
        }
        profile
    };
    Ok(Context { root: Some(root), profile })
}

fn confirm_dangerous_profile(
    profile: &locket_store::ProfileRecord,
    confirmation: Option<&str>,
    message: &'static str,
) -> Result<(), MutationError> {
    if profile.dangerous && confirmation != Some(profile.name.as_str()) {
        return Err(failure("ConfirmationFailed", message));
    }
    Ok(())
}

fn require_unexpired_secret(
    store: &Store,
    secret_id: &str,
    timestamp: i64,
) -> Result<(), MutationError> {
    if super::secrets::secret_has_expired(store, secret_id, i128::from(timestamp))? {
        return Err(failure("MetadataInvalid", super::secrets::SECRET_EXPIRED_MESSAGE));
    }
    Ok(())
}

async fn authorize(
    scope: &MutationScope,
    action: GrantAction,
    state: &crate::AgentSocketState,
    now: i128,
) -> Result<(tokio::sync::OwnedMutexGuard<crate::UnlockCache>, Zeroizing<KeyBytes>), MutationError>
{
    let grant = scope
        .grant_id
        .as_deref()
        .ok_or_else(|| failure("GrantRequired", "a live grant is required"))?;
    // Serialize grant validation and the mutation with vault locking.
    let cache = state.unlock_cache.clone().lock_owned().await;
    if state.grants.lock().await.validate(
        grant,
        &scope.project_id,
        &scope.profile_id,
        action,
        now,
        scope.binding.as_ref(),
    ) != GrantValidation::Valid
    {
        return Err(failure("GrantRequired", "a matching live grant is required"));
    }
    let entry = cache
        .lookup(&scope.project_id, now)
        .ok_or_else(|| failure("UnlockRequired", "unlock the selected project before retrying"))?;
    let master = master_key_array(entry.key_bytes()).map_err(|_| storage())?;
    Ok((cache, master))
}

fn response<T: Serialize>(
    request: &RequestEnvelope,
    result: Result<T, MutationError>,
) -> ResponseEnvelope {
    match result {
        Ok(value) => ResponseEnvelope::Success(SuccessEnvelope::new(
            request.id.clone(),
            serde_json::to_value(value).unwrap_or(Value::Null),
        )),
        Err(error) => ResponseEnvelope::Error(ErrorEnvelope::new(
            request.id.clone(),
            error.code,
            error.message,
            false,
        )),
    }
}

struct ImportPromotionTarget {
    profile: locket_store::ProfileRecord,
    master: Zeroizing<KeyBytes>,
}

fn import_promotion_profile(store: &Store) -> Result<locket_store::ProfileRecord, MutationError> {
    let project = store
        .list_projects()?
        .into_iter()
        .filter(|project| is_shared_project_id(&project.id))
        .min_by_key(|project| project.name != "@shared")
        .ok_or_else(|| {
            failure("SharedVaultNotInitialized", "set up the Global Vault before promoting secrets")
        })?;
    store
        .get_profile_by_name(&project.id, "default")?
        .ok_or_else(|| failure("ProfileNotFound", "the Global Vault default profile is missing"))
}

async fn authorize_import_promotion(
    state: &crate::AgentSocketState,
    request: &ImportDotenvRequest,
    profile: locket_store::ProfileRecord,
    identity: &crate::keys::StoreFileIdentity,
    cache: &crate::UnlockCache,
    now: i128,
) -> Result<ImportPromotionTarget, MutationError> {
    let required =
        || failure("GrantRequired", "a matching Global Vault promotion grant is required");
    let grant_id = request.target_grant_id.as_deref().ok_or_else(required)?;
    {
        let mut grants = state.grants.lock().await;
        if grants.validate(
            grant_id,
            &profile.project_id,
            &profile.id,
            GrantAction::CopySecretToShared,
            now,
            request.scope.binding.as_ref(),
        ) != GrantValidation::Valid
        {
            return Err(required());
        }
        grants.revoke(grant_id);
    }
    if !cache
        .lookup(&request.scope.project_id, now)
        .is_some_and(|entry| entry.store_identity.as_ref() == Some(identity))
    {
        return Err(failure("UnlockRequired", "unlock the source vault before promoting secrets"));
    }
    let target_entry = cache
        .lookup(&profile.project_id, now)
        .filter(|entry| entry.store_identity.as_ref() == Some(identity))
        .ok_or_else(|| {
            failure("UnlockRequired", "unlock the Global Vault before promoting secrets")
        })?;
    let master = master_key_array(target_entry.key_bytes()).map_err(|_| storage())?;
    Ok(ImportPromotionTarget { profile, master })
}

/// Handle an import using only a matching live grant and project unlock cache.
pub async fn handle_import_dotenv(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let typed: ImportDotenvRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        let (cache_guard, master) =
            authorize(&typed.scope, GrantAction::ImportDotenv, state, now).await?;
        let pin = cache_guard
            .lookup(&typed.scope.project_id, now)
            .and_then(|entry| entry.store_identity.as_ref());
        let (store, store_identity) = state
            .open_store(&typed.scope.store_path, pin, false)
            .map_err(|_| failure("AccessDenied", "could not verify mutation store"))?;
        let promotion = if !typed.dry_run && !typed.promote_to_shared.is_empty() {
            if is_shared_project_id(&typed.scope.project_id) {
                return Err(failure("InvalidReference", "promote secrets from a project vault"));
            }
            let profile = import_promotion_profile(&store)?;
            Some(
                authorize_import_promotion(
                    state,
                    &typed,
                    profile,
                    &store_identity,
                    &cache_guard,
                    now,
                )
                .await?,
            )
        } else {
            None
        };
        import_dotenv_in_store(
            store,
            &typed,
            &master,
            Some((&cache_guard, &store_identity)),
            promotion.as_ref(),
            i64::try_from(now).map_err(|_| storage())?,
        )
    }
    .await;
    response(request, result)
}

/// Record an `ENV_ARCHIVE` audit row using a live import grant and the unlock cache.
pub async fn handle_record_env_archive(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let mut typed: RecordEnvArchiveRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        // The grant that writes an archive's PENDING row is then held for
        // exactly one terminal row (SUCCESS or a rollback) of that archive,
        // rebuilt from the fields the PENDING row recorded.
        let (cache_guard, master) = if typed.outcome == EnvArchiveOutcome::Pending {
            authorize(&typed.scope, GrantAction::ImportDotenv, state, now).await?
        } else {
            let (cache_guard, master, row) =
                match authorize_archive_rollback(&typed.scope, state, now).await {
                    Ok(authorized) => authorized,
                    // A repeat after a lost reply finds its grant spent and
                    // returns the outcome the first request committed.
                    Err(error) => {
                        return already_recorded_terminal(&typed, state, now).await.ok_or(error);
                    }
                };
            typed.source_file = row.source_file;
            typed.verified_policy = row.verified_policy;
            typed.archive_without_verify = row.archive_without_verify;
            typed.archive_despite_consumers = row.archive_despite_consumers;
            typed.operation_id = row.operation_id;
            typed.archive_path = row.archive_path;
            (cache_guard, master)
        };
        let pin = cache_guard
            .lookup(&typed.scope.project_id, now)
            .and_then(|entry| entry.store_identity.as_ref());
        let (mut store, _) = state
            .open_store(&typed.scope.store_path, pin, false)
            .map_err(|_| failure("AccessDenied", "could not verify mutation store"))?;
        let recorded = record_env_archive_in_store(
            &mut store,
            &typed,
            &master,
            i64::try_from(now).map_err(|_| storage())?,
        )?;
        #[cfg(test)]
        archive_seam::pause_after_row(&typed.operation_id).await;
        // Keep the unlock cache locked through the grant update, in the
        // cache -> grants order every other handler takes, so a lock or a
        // second archive request cannot interleave between the row and the
        // grant it holds.
        if let Some(grant) = typed.scope.grant_id.as_deref() {
            let mut grants = state.grants.lock().await;
            let held = typed.outcome == EnvArchiveOutcome::Pending
                && grants.hold_for_archive_rollback(
                    grant,
                    crate::grant::ArchiveRowFields {
                        source_file: typed.source_file.clone(),
                        verified_policy: typed.verified_policy.clone(),
                        archive_without_verify: typed.archive_without_verify,
                        archive_despite_consumers: typed.archive_despite_consumers,
                        operation_id: typed.operation_id.clone(),
                        archive_path: typed.archive_path.clone(),
                    },
                );
            if !held {
                grants.revoke(grant);
            }
        }
        drop(cache_guard);
        Ok(recorded)
    }
    .await;
    response(request, result)
}

/// Test seam: parks an archive request between its row and its grant update.
#[cfg(test)]
pub(super) mod archive_seam {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use tokio::sync::Notify;

    /// `reached` fires when the request has written its row; the request
    /// waits for `release` before it holds or revokes its grant.
    #[derive(Default)]
    pub struct Pause {
        pub reached: Notify,
        pub release: Notify,
    }

    static PAUSES: Mutex<BTreeMap<String, Arc<Pause>>> = Mutex::new(BTreeMap::new());

    /// Parks the next request for `operation_id` after its row is written.
    pub fn pause(operation_id: &str) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        PAUSES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(operation_id.to_owned(), Arc::clone(&pause));
        pause
    }

    pub(in crate::handlers) async fn pause_after_row(operation_id: &str) {
        let pause =
            PAUSES.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(operation_id);
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }
}

/// The reply to a terminal row request whose operation already ended with
/// the requested status, or `None`. Reads metadata only: the operation's row
/// statuses, keyed by its unguessable id, in the requested project.
async fn already_recorded_terminal(
    request: &RecordEnvArchiveRequest,
    state: &crate::AgentSocketState,
    now: i128,
) -> Option<RecordEnvArchiveResponse> {
    if !valid_archive_operation_id(&request.operation_id) {
        return None;
    }
    let cache = state.unlock_cache.clone().lock_owned().await;
    let pin = cache.lookup(&request.scope.project_id, now)?.store_identity.as_ref();
    let (store, _) = state.open_store(&request.scope.store_path, pin, false).ok()?;
    let ended = store
        .audit_operation_state(&request.scope.project_id, "ENV_ARCHIVE", &request.operation_id)
        .ok()?;
    drop(cache);
    let repeated = match ended {
        locket_store::AuditOperationState::Succeeded => {
            request.outcome == EnvArchiveOutcome::Archived
        }
        locket_store::AuditOperationState::Failed => request.outcome.failure_reason().is_some(),
        locket_store::AuditOperationState::Unknown
        | locket_store::AuditOperationState::Incomplete => false,
    };
    repeated.then_some(RecordEnvArchiveResponse { recorded: true, already_recorded: true })
}

/// Consumes the grant held for an archive's terminal row and returns the
/// fields of the archive's `PENDING` row.
async fn authorize_archive_rollback(
    scope: &MutationScope,
    state: &crate::AgentSocketState,
    now: i128,
) -> Result<
    (
        tokio::sync::OwnedMutexGuard<crate::UnlockCache>,
        Zeroizing<KeyBytes>,
        crate::grant::ArchiveRowFields,
    ),
    MutationError,
> {
    let required =
        || failure("GrantRequired", "a terminal archive row needs the grant of its PENDING row");
    let grant = scope.grant_id.as_deref().ok_or_else(required)?;
    let cache = state.unlock_cache.clone().lock_owned().await;
    let row = state
        .grants
        .lock()
        .await
        .take_archive_rollback(
            grant,
            &scope.project_id,
            &scope.profile_id,
            now,
            scope.binding.as_ref(),
        )
        .map_err(|_| required())?;
    let entry = cache
        .lookup(&scope.project_id, now)
        .ok_or_else(|| failure("UnlockRequired", "unlock the selected project before retrying"))?;
    let master = master_key_array(entry.key_bytes()).map_err(|_| storage())?;
    Ok((cache, master, row))
}

fn archive_source_file_name(value: &str) -> Result<&str, MutationError> {
    let invalid = || failure("MetadataInvalid", "archive source must be a bare file name");
    if value.is_empty()
        || value.len() > 255
        || value == "."
        || value == ".."
        || value.chars().any(|ch| ch == '/' || ch == '\\' || ch.is_control())
    {
        return Err(invalid());
    }
    Ok(value)
}

fn archive_path_value(value: &str) -> Result<&str, MutationError> {
    // A path is metadata the user chose; bound it and keep it printable.
    if value.is_empty()
        || value.len() > 4096
        || !Path::new(value).is_absolute()
        || value.chars().any(char::is_control)
    {
        return Err(failure("MetadataInvalid", "archive path must be an absolute path"));
    }
    Ok(value)
}

fn archive_policy_name(value: &str) -> Result<&str, MutationError> {
    // Policy names are free-form TOML keys; only bound the size and reject control characters.
    if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
        return Err(failure("MetadataInvalid", "verification policy name is invalid"));
    }
    Ok(value)
}

fn record_env_archive_in_store(
    store: &mut Store,
    request: &RecordEnvArchiveRequest,
    master: &KeyBytes,
    timestamp: i64,
) -> Result<RecordEnvArchiveResponse, MutationError> {
    let _guard = MUTATION_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let verified = context(store, &request.scope)?;
    let source_file = archive_source_file_name(&request.source_file)?;
    let verified_policy =
        request.verified_policy.as_deref().map(archive_policy_name).transpose()?;
    if !valid_archive_operation_id(&request.operation_id) {
        return Err(failure("MetadataInvalid", "archive operation id is invalid"));
    }
    let archive_path = request.archive_path.as_deref().map(archive_path_value).transpose()?;
    let audit_key = unwrap_audit_key_with_master(store, &request.scope.project_id, master)
        .map_err(|_| storage())?;
    let metadata_json = EnvArchiveFields {
        profile_id: &verified.profile.id,
        profile_name: &verified.profile.name,
        source_file,
        verified_policy,
        archive_without_verify: request.archive_without_verify,
        archive_despite_consumers: request.archive_despite_consumers,
        outcome: request.outcome,
        operation_id: &request.operation_id,
        archive_path,
    }
    .metadata_json();
    let audit = AuditWrite {
        project_id: &request.scope.project_id,
        profile_id: Some(&verified.profile.id),
        action: "ENV_ARCHIVE",
        status: request.outcome.status(),
        secret_name: None,
        command: Some("import"),
        metadata_json: &metadata_json,
        timestamp,
    };
    // A terminal row needs this operation's PENDING row, and nothing after it.
    store.append_audit_phase(audit_key.as_ref(), &audit, &request.operation_id)?;
    Ok(RecordEnvArchiveResponse { recorded: true, already_recorded: false })
}

/// Handle a durable editor mutation and publish its committed policy metadata.
pub async fn handle_apply_policy(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let typed: ApplyPolicyRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        let (cache_guard, master) =
            authorize(&typed.scope, GrantAction::ApplyPolicy, state, now).await?;
        let pin = cache_guard
            .lookup(&typed.scope.project_id, now)
            .and_then(|entry| entry.store_identity.as_ref());
        let (store, _) = state
            .open_store(&typed.scope.store_path, pin, false)
            .map_err(|_| failure("AccessDenied", "could not verify mutation store"))?;
        // Serialize snapshot publication with other policy publishers. Never publish before the durable commit.
        let mut snapshots = state.command_policies.lock().await;
        let (result, fresh) = apply_policy_in_store(
            store,
            &typed,
            &master,
            i64::try_from(now).map_err(|_| storage())?,
        )?;
        snapshots.retain(|policy| policy.project_id != typed.scope.project_id);
        snapshots.extend(fresh);
        drop(snapshots);
        Ok(result)
    }
    .await;
    response(request, result)
}

/// Approve reviewed policies with the agent-held audit key and publish the
/// project's committed policy metadata.
pub async fn handle_approve_command_policies(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let typed: ApproveCommandPoliciesRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        // The `ApplyPolicy` grant already authorizes writing and approving any
        // policy; approving the file's current revision needs no more.
        let (cache_guard, master) =
            authorize(&typed.scope, GrantAction::ApplyPolicy, state, now).await?;
        let pin = cache_guard
            .lookup(&typed.scope.project_id, now)
            .and_then(|entry| entry.store_identity.as_ref());
        let (store, _) = state
            .open_store(&typed.scope.store_path, pin, false)
            .map_err(|_| failure("AccessDenied", "could not verify mutation store"))?;
        let mut snapshots = state.command_policies.lock().await;
        let (result, fresh) = approve_policies_in_store(
            store,
            &typed,
            &master,
            i64::try_from(now).map_err(|_| storage())?,
        )?;
        snapshots.retain(|policy| policy.project_id != typed.scope.project_id);
        snapshots.extend(fresh);
        drop(snapshots);
        Ok(result)
    }
    .await;
    response(request, result)
}

fn approve_policies_in_store(
    mut store: Store,
    request: &ApproveCommandPoliciesRequest,
    master: &KeyBytes,
    timestamp: i64,
) -> Result<(ApproveCommandPoliciesResponse, Vec<CommandPolicySnapshot>), MutationError> {
    let _guard = MUTATION_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if request.policies.is_empty() || request.policies.len() > MAX_POLICY_APPROVALS {
        return Err(failure("MetadataInvalid", "approve between 1 and 256 policies at a time"));
    }
    let verified = context(&store, &request.scope)?;
    let root = verified.root.as_deref().ok_or_else(|| {
        failure("MetadataInvalid", "approving commands requires a project folder with locket.toml")
    })?;
    let path = root.join("locket.toml");
    let document = PolicyFileDocument::read(&path).map_err(|_| metadata())?;
    let parsed = PolicyDocument::from_toml_value(&document).map_err(|_| metadata())?;
    let changed = || {
        failure(
            "MetadataInvalid",
            "command configuration changed during approval; review it again and retry",
        )
    };
    let mut rows = Vec::with_capacity(request.policies.len());
    for approval in &request.policies {
        match (request.operation, approval.script_sha256.as_deref()) {
            (PolicyApprovalOperation::SetupSimple, Some(hash))
                if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) => {}
            (PolicyApprovalOperation::SetupSimple, _) | (_, Some(_)) => return Err(metadata()),
            (_, None) => {}
        }
        let policy = parsed
            .commands
            .get(&approval.name)
            .ok_or_else(|| failure("PolicyNotFound", "command policy not found"))?;
        let digest = locket_core::policy::policy_source_digest(&document, &approval.name)
            .map_err(|_| metadata())?;
        if digest != approval.source_digest {
            return Err(changed());
        }
        let mut normalized = normalized_policy_json(policy);
        normalized["source_path"] = json!(path);
        normalized["source_digest"] = json!(digest);
        let raw =
            serde_json::to_value(&document["commands"][&approval.name]).map_err(|_| metadata())?;
        rows.push((approval, raw, normalized));
    }
    let audit_key = unwrap_audit_key_with_master(&store, &request.scope.project_id, master)
        .map_err(|_| storage())?;
    let operation = request.operation.as_str();
    store.with_atomic_write(|store| {
        if context(store, &request.scope)? != verified {
            return Err(metadata());
        }
        for (approval, raw, normalized) in &rows {
            let name = &approval.name;
            let mut metadata_json = json!({"schema_version":1,"action":"POLICY_UPDATE","status":"SUCCESS","command":"policy","operation":operation,"policy":name,"policy_name":name,"change_kind":operation,"metadata_only":true});
            request.operation.add_setup_audit_fields(
                &mut metadata_json,
                approval.script_sha256.as_deref(),
            );
            let audit = AuditWrite {
                project_id: &request.scope.project_id,
                profile_id: None,
                action: "POLICY_UPDATE",
                status: "SUCCESS",
                secret_name: None,
                command: Some("policy"),
                metadata_json: &metadata_json,
                timestamp,
            };
            store.upsert_command_policy_index(
                &request.scope.project_id,
                name,
                raw,
                normalized,
                timestamp,
                Some(AuditContext { key: audit_key.as_ref(), write: &audit }),
            )?;
        }
        Ok::<(), MutationError>(())
    })?;
    // A file edited after the check above is caught by every later use,
    // which re-reads the source and compares its digest to the index.
    let snapshots = parsed
        .commands
        .values()
        .map(|policy| {
            CommandPolicySnapshot::from_policy(&request.scope.project_id, policy, timestamp)
        })
        .collect();
    let approved = rows.into_iter().map(|(approval, _, _)| approval.name.clone()).collect();
    Ok((ApproveCommandPoliciesResponse { approved }, snapshots))
}

/// Import a parsed batch with an already-authorized master key. The caller owns consent and key access.
///
/// # Errors
/// Rejects invalid input, scope, dangerous overwrite, encryption and audit failures without partial DB writes.
pub fn import_dotenv_with_master(
    request: &ImportDotenvRequest,
    master: &KeyBytes,
    timestamp: i64,
) -> Result<ImportDotenvResponse, MutationError> {
    let (store, _) = crate::keys::open_verified_store(&request.scope.store_path, None)
        .map_err(locket_store::StoreError::from)?;
    import_dotenv_in_store(store, request, master, None, None, timestamp)
}

#[allow(clippy::too_many_lines)]
fn import_dotenv_in_store(
    mut store: Store,
    request: &ImportDotenvRequest,
    master: &KeyBytes,
    shared_ctx: Option<(&crate::UnlockCache, &crate::keys::StoreFileIdentity)>,
    promotion: Option<&ImportPromotionTarget>,
    timestamp: i64,
) -> Result<ImportDotenvResponse, MutationError> {
    let _guard = MUTATION_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let verified = context(&store, &request.scope)?;
    if !request.dry_run
        && (request.overwrite
            || !request.link_to_shared.is_empty()
            || !request.promote_to_shared.is_empty())
    {
        confirm_dangerous_profile(
            &verified.profile,
            request.confirmation.as_deref(),
            "type the dangerous profile name to confirm overwrite",
        )?;
    }
    let path = if request.env_path.is_absolute() {
        request.env_path.clone()
    } else if let Some(root) = verified.root.as_deref() {
        root.join(&request.env_path)
    } else {
        return Err(failure(
            "MetadataInvalid",
            "choose an absolute env file path when importing into a shared vault",
        ));
    };
    let mut document = read_dotenv(&path, request.literal)?;
    let source_name = match request.source.as_deref() {
        None | Some("user-local") => "user-local",
        Some("machine-local") => "machine-local",
        Some(_) => {
            return Err(failure("InvalidSource", "invalid secret source for import"));
        }
    };
    let only_set: std::collections::BTreeSet<&str> =
        request.only.iter().map(String::as_str).collect();
    let exclude_set: std::collections::BTreeSet<&str> =
        request.exclude.iter().map(String::as_str).collect();
    let mut filtered_out_names = Vec::new();
    let mut active_entries = Vec::with_capacity(document.entries.len());
    for mut entry in std::mem::take(&mut document.entries) {
        if (!only_set.is_empty() && !only_set.contains(entry.key.as_str()))
            || exclude_set.contains(entry.key.as_str())
        {
            zeroize::Zeroize::zeroize(&mut entry.value);
            filtered_out_names.push(entry.key);
        } else {
            active_entries.push(entry);
        }
    }
    document.entries = active_entries;
    // Like the local path, verify skipped values only when the whole file is in scope.
    let verify_skipped = request.verify_skipped && filtered_out_names.is_empty();
    let verify_written = request.verify_written && filtered_out_names.is_empty();
    let verify = SkipVerification { request, master, shared_ctx, timestamp };
    let shared_fp = shared_ctx.and_then(|(cache, identity)| {
        crate::shared_links::shared_fingerprint_key_from_cache(
            &store,
            cache,
            i128::from(timestamp),
            identity,
        )
    });
    let mut result = ImportDotenvResponse {
        imported: 0,
        overwritten: 0,
        skipped: 0,
        linked: 0,
        promoted: 0,
        imported_names: Vec::new(),
        overwritten_names: Vec::new(),
        skipped_names: Vec::new(),
        skipped_linked_names: Vec::new(),
        verified_matching_names: Vec::new(),
        mismatched_names: Vec::new(),
        unserved_names: Vec::new(),
        filtered_out_names,
        duplicate_matches: Vec::new(),
        diagnostics: document
            .warnings
            .iter()
            .map(|warning| ImportDiagnostic { line: warning.line, message: warning.message.into() })
            .collect(),
        original_preserved: true,
        maintenance_warning: None,
    };

    if let Some((_, _, fp_key)) = shared_fp.as_ref() {
        for entry in &document.entries {
            if let Ok(tag) = local_dedup_tag_v1(fp_key, &entry.value)
                && let Ok(matches) = store.find_active_secrets_by_dedup_tag(&tag)
            {
                for matched in matches {
                    if matched.project_id == request.scope.project_id
                        && matched.profile_id == request.scope.profile_id
                        && matched.name == entry.key
                    {
                        continue;
                    }
                    result.duplicate_matches.push(ImportDuplicateMatch {
                        local_name: entry.key.clone(),
                        match_kind: if matched.is_shared {
                            "shared".into()
                        } else {
                            "project".into()
                        },
                        matched_project_id: matched.project_id,
                        matched_project_name: matched.project_name,
                        matched_profile_name: matched.profile_name,
                        matched_secret_id: matched.secret_id,
                        matched_secret_name: matched.name,
                        is_shared: matched.is_shared,
                    });
                }
            }
        }
    }

    if request.dry_run {
        let planned = (|| {
            for entry in &document.entries {
                match plan_import_entry(&store, request, source_name, &entry.key, timestamp)? {
                    ImportEntryAction::Link { target_secret } => {
                        if verify_written
                            && !verify.link_served(&store, &target_secret, &entry.value)?
                        {
                            result.unserved_names.push(entry.key.clone());
                        }
                        result.linked += 1;
                    }
                    ImportEntryAction::Promote(_) => result.promoted += 1,
                    action @ (ImportEntryAction::Skip | ImportEntryAction::SkipLinked) => {
                        record_skip(&mut result, &entry.key, &action);
                        if verify_skipped {
                            verify.check(&store, &entry.key, &entry.value, &mut result)?;
                        }
                    }
                    ImportEntryAction::Write { rotate } => {
                        if verify_written
                            && !verify.served(
                                &store,
                                source_name,
                                &entry.key,
                                &entry.value,
                                rotate,
                            )?
                        {
                            result.unserved_names.push(entry.key.clone());
                        }
                        if rotate {
                            result.overwritten += 1;
                            result.overwritten_names.push(entry.key.clone());
                        } else {
                            result.imported += 1;
                            result.imported_names.push(entry.key.clone());
                        }
                    }
                }
            }
            Ok::<_, MutationError>(result)
        })();
        for entry in &mut document.entries {
            zeroize::Zeroize::zeroize(&mut entry.value);
        }
        return planned;
    }

    let write_result = store.with_atomic_write(|store| {
        if context(store, &request.scope)? != verified {
            return Err(metadata());
        }
        if !request.promote_to_shared.is_empty() {
            let promotion = promotion.ok_or_else(|| {
                failure("GrantRequired", "a matching Global Vault promotion grant is required")
            })?;
            let target_profile = import_promotion_profile(store)?;
            if target_profile != promotion.profile {
                return Err(metadata());
            }
            confirm_dangerous_profile(
                &target_profile,
                request.target_confirmation.as_deref().or(request.confirmation.as_deref()),
                "Type default to confirm promotion into the Global Vault.",
            )?;
        }
        for entry in &document.entries {
            let action = plan_import_entry(store, request, source_name, &entry.key, timestamp)?;
            let value = Zeroizing::new(entry.value.clone());

            if let ImportEntryAction::Link { target_secret } = action {
                // Judge the link against the pre-write rows, as the dry run does.
                if verify_written && !verify.link_served(store, &target_secret, &value)? {
                    result.unserved_names.push(entry.key.clone());
                }
                let link_id = format!(
                    "lk_link_{}",
                    SecretId::generate().map_err(|_| storage())?.into_string()
                );
                let link = SecretLinkRecord {
                    id: link_id,
                    project_id: request.scope.project_id.clone(),
                    profile_id: request.scope.profile_id.clone(),
                    local_name: entry.key.clone(),
                    target_project_id: target_secret.project_id.clone(),
                    target_profile_id: target_secret.profile_id.clone(),
                    target_secret_id: target_secret.id.clone(),
                    created_at: timestamp,
                    updated_at: timestamp,
                };
                let source_key =
                    unwrap_audit_key_with_master(store, &request.scope.project_id, master)
                        .map_err(|_| storage())?;
                let link_metadata = json!({
                    "schema_version": 1,
                    "action": "SECRET_LINK",
                    "status": "SUCCESS",
                    "secret_name": entry.key,
                    "profile_id": request.scope.profile_id,
                    "target_project_id": target_secret.project_id,
                    "target_profile_id": target_secret.profile_id,
                    "target_secret_id": target_secret.id,
                    "target_secret_name": target_secret.name,
                });
                let link_audit = AuditWrite {
                    project_id: &request.scope.project_id,
                    profile_id: Some(&request.scope.profile_id),
                    action: "SECRET_LINK",
                    status: "SUCCESS",
                    secret_name: Some(&entry.key),
                    command: None,
                    metadata_json: &link_metadata,
                    timestamp,
                };
                store.upsert_secret_link_with_audit(
                    &link,
                    Some(AuditContext { key: source_key.as_ref(), write: &link_audit }),
                )?;
                tombstone_import_shadows(
                    store,
                    request,
                    &entry.key,
                    source_key.as_ref(),
                    timestamp,
                )?;
                result.linked += 1;
                continue;
            }

            if let ImportEntryAction::Promote(target_shared_name) = action {
                let promotion = promotion.ok_or_else(|| {
                    failure("GrantRequired", "a matching Global Vault promotion grant is required")
                })?;
                let target_profile = &promotion.profile;
                let target_project_id = &target_profile.project_id;
                let target_master = &promotion.master;
                let target_name = SecretName::new(target_shared_name).map_err(|_| {
                    failure("InvalidSecretName", "invalid Global Vault secret name")
                })?;
                let existing_shared = store.get_secret_by_source(
                    target_project_id,
                    &target_profile.id,
                    target_name.as_str(),
                    "user-local",
                )?;
                if existing_shared.as_ref().is_some_and(|secret| secret.state == "deleted") {
                    return Err(failure(
                        "SecretDeleted",
                        "the Global Vault secret source is deleted",
                    ));
                }
                let prior_target_version =
                    existing_shared.as_ref().map(|secret| secret.current_version);
                let same_value = if let Some(existing) = &existing_shared {
                    crate::reveal::decrypt_secret(
                        store,
                        target_project_id,
                        &target_profile.id,
                        existing,
                        existing.current_version,
                        target_master,
                    )
                    .map_err(|_| storage())?
                    .as_str()
                        == value.as_str()
                } else {
                    false
                };
                let (target_secret_id, target_version, operation) = if let Some(existing) =
                    existing_shared.filter(|_| same_value)
                {
                    (existing.id, existing.current_version, "reuse")
                } else {
                    let rotate = prior_target_version.is_some();
                    if rotate && !request.overwrite {
                        return Err(failure(
                            "SecretAlreadyExists",
                            "a different value with this name already exists in the Global Vault",
                        ));
                    }
                    let op = SetSecretOperation {
                        project_id: target_project_id,
                        profile_id: &target_profile.id,
                        name: target_name.as_str(),
                        source: "user-local",
                        source_was_omitted: false,
                        value: &value,
                        rotate,
                        grace_until: None,
                        master_key: target_master.as_slice(),
                        timestamp: i128::from(timestamp),
                        imported: true,
                    };
                    let written = set_secret_in_store(store, &op, target_master, timestamp)
                        .map_err(|error| failure(error.error, error.message))?;
                    (written.secret_id, written.version, if rotate { "rotate" } else { "create" })
                };
                if let Some((_, _, fp_key)) = shared_fp.as_ref()
                    && let Ok(tag) = local_dedup_tag_v1(fp_key, &value)
                {
                    let _ = store.upsert_local_value_fingerprint(
                        &target_secret_id,
                        target_version,
                        &tag,
                        timestamp,
                    );
                }
                let link_id = format!(
                    "lk_link_{}",
                    SecretId::generate().map_err(|_| storage())?.into_string()
                );
                let link = SecretLinkRecord {
                    id: link_id,
                    project_id: request.scope.project_id.clone(),
                    profile_id: request.scope.profile_id.clone(),
                    local_name: entry.key.clone(),
                    target_project_id: target_project_id.clone(),
                    target_profile_id: target_profile.id.clone(),
                    target_secret_id: target_secret_id.clone(),
                    created_at: timestamp,
                    updated_at: timestamp,
                };
                let source_key =
                    unwrap_audit_key_with_master(store, &request.scope.project_id, master)
                        .map_err(|_| storage())?;
                let target_key =
                    unwrap_audit_key_with_master(store, target_project_id, target_master)
                        .map_err(|_| storage())?;
                locket_store::SecretTransferAudit {
                    action: "SECRET_PROMOTE",
                    operation,
                    from_project_id: &request.scope.project_id,
                    from_profile_id: &request.scope.profile_id,
                    from_secret: None,
                    target_profile,
                    target_name: target_name.as_str(),
                    prior_target_version,
                    target_version,
                    timestamp,
                }
                .append(store, source_key.as_ref(), target_key.as_ref())?;
                let link_metadata = json!({
                    "schema_version": 1,
                    "action": "SECRET_LINK",
                    "status": "SUCCESS",
                    "secret_name": entry.key,
                    "profile_id": request.scope.profile_id,
                    "target_project_id": target_project_id,
                    "target_profile_id": target_profile.id,
                    "target_secret_id": target_secret_id,
                    "target_secret_name": target_name.as_str(),
                });
                let link_audit = AuditWrite {
                    project_id: &request.scope.project_id,
                    profile_id: Some(&request.scope.profile_id),
                    action: "SECRET_LINK",
                    status: "SUCCESS",
                    secret_name: Some(&entry.key),
                    command: None,
                    metadata_json: &link_metadata,
                    timestamp,
                };
                store.upsert_secret_link_with_audit(
                    &link,
                    Some(AuditContext { key: source_key.as_ref(), write: &link_audit }),
                )?;
                tombstone_import_shadows(
                    store,
                    request,
                    &entry.key,
                    source_key.as_ref(),
                    timestamp,
                )?;
                result.promoted += 1;
                continue;
            }

            let ImportEntryAction::Write { rotate } = action else {
                record_skip(&mut result, &entry.key, &action);
                if verify_skipped {
                    verify.check(store, &entry.key, &value, &mut result)?;
                }
                continue;
            };
            // Judge the write against the pre-write rows, as the dry run does.
            if verify_written && !verify.served(store, source_name, &entry.key, &value, rotate)? {
                result.unserved_names.push(entry.key.clone());
            }
            let operation = SetSecretOperation {
                project_id: &request.scope.project_id,
                profile_id: &request.scope.profile_id,
                name: &entry.key,
                source: source_name,
                source_was_omitted: request.source.is_none(),
                value: &value,
                rotate,
                grace_until: None,
                master_key: master,
                timestamp: i128::from(timestamp),
                imported: true,
            };
            let written = set_secret_in_store(store, &operation, master, timestamp)
                .map_err(|error| failure(error.error, error.message))?;
            if let Some((_, _, fp_key)) = shared_fp.as_ref()
                && let Ok(tag) = local_dedup_tag_v1(fp_key, &value)
            {
                let _ = store.upsert_local_value_fingerprint(
                    &written.secret_id,
                    written.version,
                    &tag,
                    timestamp,
                );
            }
            if rotate {
                result.overwritten += 1;
                result.overwritten_names.push(entry.key.clone());
            } else {
                result.imported += 1;
                result.imported_names.push(entry.key.clone());
            }
        }
        Ok::<(), MutationError>(())
    });
    for entry in &mut document.entries {
        zeroize::Zeroize::zeroize(&mut entry.value);
    }
    write_result?;
    if let Some(root) = verified.root.as_deref()
        && locket_platform::ensure_secret_file_ignores(root).is_err()
    {
        result.maintenance_warning = Some("Import committed, but .gitignore could not be updated. Review plaintext env-file exclusions.".into());
    }
    Ok(result)
}

enum ImportEntryAction<'a> {
    Write {
        rotate: bool,
    },
    Skip,
    /// The name has no row for the import source and resolves through an
    /// active Global Vault link. Importing would shadow the link.
    SkipLinked,
    Link {
        target_secret: Box<locket_store::SecretRecord>,
    },
    Promote(&'a str),
}

fn record_skip(result: &mut ImportDotenvResponse, name: &str, action: &ImportEntryAction<'_>) {
    result.skipped += 1;
    result.skipped_names.push(name.to_owned());
    if matches!(action, ImportEntryAction::SkipLinked) {
        result.skipped_linked_names.push(name.to_owned());
    }
}

/// Compares skipped values with the vault inside the agent and records only names.
struct SkipVerification<'a> {
    request: &'a ImportDotenvRequest,
    master: &'a KeyBytes,
    shared_ctx: Option<(&'a crate::UnlockCache, &'a crate::keys::StoreFileIdentity)>,
    timestamp: i64,
}

impl SkipVerification<'_> {
    fn check(
        &self,
        store: &Store,
        name: &str,
        candidate: &str,
        result: &mut ImportDotenvResponse,
    ) -> Result<(), MutationError> {
        let project_id = &self.request.scope.project_id;
        let profile_id = &self.request.scope.profile_id;
        // Compare with the value runtime serves, never the import source's row:
        // a higher-precedence source may shadow it.
        let Some(effective) = store.resolve_effective_secret(project_id, profile_id, name)? else {
            return Ok(());
        };
        if self.matches(store, &effective, candidate)? {
            result.verified_matching_names.push(name.to_owned());
        } else {
            result.mismatched_names.push(name.to_owned());
        }
        Ok(())
    }

    /// Whether runtime will serve `candidate` once it is written to `source`:
    /// a higher-precedence source or link must hold the same unexpired value,
    /// and otherwise a rotated row must not carry a past expiry. The CLI's
    /// local import applies the same rule.
    fn served(
        &self,
        store: &Store,
        source: &str,
        name: &str,
        candidate: &str,
        rotate: bool,
    ) -> Result<bool, MutationError> {
        let project_id = &self.request.scope.project_id;
        let profile_id = &self.request.scope.profile_id;
        if let Some(shadow) = store.shadowing_secret(project_id, profile_id, name, source)? {
            return self.matches(store, &shadow, candidate);
        }
        if rotate
            && let Some(existing) =
                store.get_secret_by_source(project_id, profile_id, name, source)?
        {
            return Ok(!super::secrets::secret_has_expired(
                store,
                &existing.id,
                i128::from(self.timestamp),
            )?);
        }
        Ok(true)
    }

    /// Whether runtime will serve `candidate` through a new link to `target`:
    /// every local row that outranks the link is tombstoned with it, so the
    /// target must hold exactly `candidate`, unexpired. A promotion writes the
    /// file's value itself, so it needs no check.
    fn link_served(
        &self,
        store: &Store,
        target: &locket_store::SecretRecord,
        candidate: &str,
    ) -> Result<bool, MutationError> {
        let effective = locket_store::EffectiveSecret { secret: target.clone(), linked: true };
        self.matches(store, &effective, candidate)
    }

    /// Whether `effective` holds exactly `candidate`. An expired secret never
    /// matches: runtime refuses it.
    fn matches(
        &self,
        store: &Store,
        effective: &locket_store::EffectiveSecret,
        candidate: &str,
    ) -> Result<bool, MutationError> {
        let decrypted = if effective.linked {
            self.decrypt_linked(store, &effective.secret)?
        } else {
            self.decrypt_local(store, &effective.secret)?
        };
        if super::secrets::secret_has_expired(
            store,
            &effective.secret.id,
            i128::from(self.timestamp),
        )? {
            return Ok(false);
        }
        Ok(constant_time_equal(candidate.as_bytes(), decrypted.as_bytes()))
    }

    fn decrypt_local(
        &self,
        store: &Store,
        secret: &locket_store::SecretRecord,
    ) -> Result<Zeroizing<String>, MutationError> {
        crate::reveal::decrypt_secret(
            store,
            &self.request.scope.project_id,
            &self.request.scope.profile_id,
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
        let (cache, identity) = self.shared_ctx.ok_or_else(locked)?;
        let entry = cache
            .lookup(&target.project_id, i128::from(self.timestamp))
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

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && {
        let mut diff = 0_u8;
        for (&lhs, &rhs) in left.iter().zip(right) {
            diff |= std::hint::black_box(lhs ^ rhs);
        }
        diff == 0
    }
}

fn plan_import_entry<'a>(
    store: &Store,
    request: &'a ImportDotenvRequest,
    source_name: &str,
    name: &str,
    timestamp: i64,
) -> Result<ImportEntryAction<'a>, MutationError> {
    let project_id = &request.scope.project_id;
    let profile_id = &request.scope.profile_id;
    let existing = store.get_secret_by_source(project_id, profile_id, name, source_name)?;
    if !is_shared_project_id(project_id) {
        let target_name = request.link_to_shared.get(name);
        let promote_name = request.promote_to_shared.get(name);
        if let Some(shared_name) = target_name.or(promote_name) {
            let profile = import_promotion_profile(store)?;
            let shared_name = SecretName::new(shared_name.as_str())
                .map_err(|_| failure("InvalidSecretName", "invalid Global Vault secret name"))?;
            let target = store.get_active_secret(
                &profile.project_id,
                &profile.id,
                shared_name.as_str(),
                "user-local",
            )?;
            let link = store.get_secret_link(project_id, profile_id, name)?;
            // Any active local value stands in the way: machine-local and
            // user-local rows would shadow the link, and the link would
            // override a team-managed row. The CLI's local import skips the same.
            if !request.overwrite
                && (link.as_ref().is_some_and(|link| {
                    target.as_ref().is_none_or(|target| link.target_secret_id != target.id)
                }) || store
                    .list_secrets_by_name(project_id, profile_id, name)?
                    .iter()
                    .any(|secret| secret.state == "active"))
            {
                return Ok(ImportEntryAction::Skip);
            }
            if let Some(target) = target.as_ref() {
                require_unexpired_secret(store, &target.id, timestamp)?;
            }
            if target_name.is_some() {
                let target = target.ok_or_else(|| {
                    failure("SecretNotFound", "target Global Vault secret not found")
                })?;
                return Ok(ImportEntryAction::Link { target_secret: Box::new(target) });
            }
            if let Some(name) = promote_name {
                return Ok(ImportEntryAction::Promote(name));
            }
        }
    }
    match existing {
        Some(secret) if secret.state == "deleted" => {
            Err(failure("SecretDeleted", "an imported name has a deleted source"))
        }
        Some(_) if !request.overwrite => Ok(ImportEntryAction::Skip),
        // A request that omits its source never writes beside another
        // source's row (the write would refuse it), so it skips the name.
        None if !request.overwrite
            && request.source.is_none()
            && !store.list_secrets_by_name(project_id, profile_id, name)?.is_empty() =>
        {
            Ok(ImportEntryAction::Skip)
        }
        // A name an `@shared` link serves, or that a higher-precedence source
        // holds, is skipped; layering over a lower source writes. The CLI's
        // local import decides with the same store rule.
        None if !request.overwrite => {
            match store.import_layer_skip(project_id, profile_id, name, source_name)? {
                Some(locket_store::ImportLayerSkip::Linked) => Ok(ImportEntryAction::SkipLinked),
                Some(locket_store::ImportLayerSkip::Shadowed) => Ok(ImportEntryAction::Skip),
                None => Ok(ImportEntryAction::Write { rotate: false }),
            }
        }
        _ => Ok(ImportEntryAction::Write { rotate: existing.is_some() }),
    }
}

fn import_shadows(
    store: &Store,
    request: &ImportDotenvRequest,
    name: &str,
) -> Result<Vec<locket_store::SecretRecord>, MutationError> {
    Ok(store
        .list_secrets_by_name(&request.scope.project_id, &request.scope.profile_id, name)?
        .into_iter()
        .filter(|secret| {
            secret.state == "active"
                && matches!(secret.source.as_str(), "machine-local" | "user-local")
        })
        .collect())
}

fn tombstone_import_shadows(
    store: &mut Store,
    request: &ImportDotenvRequest,
    name: &str,
    audit_key: &[u8],
    timestamp: i64,
) -> Result<(), MutationError> {
    for secret in import_shadows(store, request, name)? {
        let metadata = json!({
            "schema_version": 1,
            "action": "DELETE",
            "status": "SUCCESS",
            "secret_name": name,
            "profile_id": secret.profile_id,
            "source": secret.source,
            "version": secret.current_version,
        });
        let audit = AuditWrite {
            project_id: &secret.project_id,
            profile_id: Some(&secret.profile_id),
            action: "DELETE",
            status: "SUCCESS",
            secret_name: Some(name),
            command: None,
            metadata_json: &metadata,
            timestamp,
        };
        store.tombstone_current_secret_with_audit(
            &secret,
            timestamp,
            AuditContext { key: audit_key, write: &audit },
        )?;
    }
    Ok(())
}

fn read_dotenv(
    path: &Path,
    literal: bool,
) -> Result<locket_core::dotenv::DotenvDocument, MutationError> {
    if !std::fs::symlink_metadata(path).map_err(|_| metadata())?.file_type().is_file() {
        return Err(metadata());
    }
    #[cfg(unix)]
    let file = std::fs::File::from(
        rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| metadata())?,
    );
    #[cfg(target_os = "windows")]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;

        // Open a reparse point itself if the path was replaced after inspection.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        std::fs::File::options()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| metadata())?
    };
    #[cfg(not(any(unix, target_os = "windows")))]
    let file = std::fs::File::open(path).map_err(|_| metadata())?;
    if !file.metadata().map_err(|_| metadata())?.is_file() {
        return Err(metadata());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_ENV_BYTES + 1).read_to_end(&mut bytes).map_err(|_| metadata())?;
    if bytes.len() > usize::try_from(MAX_ENV_BYTES).map_err(|_| metadata())? {
        return Err(failure("MetadataInvalid", "env file exceeds 1 MiB"));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| failure("MetadataInvalid", "env file is not UTF-8"))?;
    let mut document =
        locket_core::dotenv::parse_dotenv(text, locket_core::dotenv::DotenvOptions { literal });
    if !document.errors.is_empty() {
        for entry in &mut document.entries {
            zeroize::Zeroize::zeroize(&mut entry.value);
        }
        return Err(failure(
            "MetadataInvalid",
            "env file has invalid syntax or expansion; no values were imported",
        ));
    }
    Ok(document)
}

fn strings(values: &[String]) -> toml::Value {
    toml::Value::Array(values.iter().cloned().map(toml::Value::String).collect())
}
fn names(values: &[String]) -> Result<(), MutationError> {
    for name in values {
        SecretName::new(name.clone()).map_err(|_| metadata())?;
    }
    Ok(())
}
fn edit_document(
    document: &mut toml::Value,
    request: &ApplyPolicyRequest,
) -> Result<(), MutationError> {
    if request.policy.project_id != request.scope.project_id
        || !matches!(request.mode.as_str(), "create" | "edit" | "delete")
        || request.policy.name.is_empty()
        || request.policy.name.starts_with('-')
        || request.policy.name.contains('\0')
    {
        return Err(metadata());
    }
    let previous =
        PolicyDocument::from_toml_str(&toml::to_string(document).map_err(|_| metadata())?)
            .map_err(|_| metadata())?;
    let original = if request.original_name.is_empty() {
        &request.policy.name
    } else {
        &request.original_name
    };
    let table = document.as_table_mut().ok_or_else(metadata)?;
    let commands = table
        .entry("commands")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()))
        .as_table_mut()
        .ok_or_else(metadata)?;
    if request.mode == "create" && commands.contains_key(&request.policy.name) {
        return Err(failure("SecretAlreadyExists", "a command already uses this name"));
    }
    if request.mode != "create" && !commands.contains_key(original) {
        return Err(failure("PolicyNotFound", "command no longer exists; refresh before editing"));
    }
    if request.mode == "edit"
        && original != &request.policy.name
        && commands.contains_key(&request.policy.name)
    {
        return Err(failure("SecretAlreadyExists", "another command already uses the new name"));
    }
    if request.mode == "delete" {
        commands.remove(original);
        return Ok(());
    }
    let mut policy =
        commands.get(original).and_then(toml::Value::as_table).cloned().unwrap_or_default();
    let preview = request.policy.command_preview.trim();
    match request.policy.command_kind.as_str() {
        "argv" => {
            let argv = previous
                .commands
                .get(original)
                .and_then(|policy| match &policy.command {
                    CommandSpec::Argv(argv) if argv.join(" ") == preview => Some(argv.clone()),
                    _ => None,
                })
                .or_else(|| shlex::split(preview))
                .filter(|argv| !argv.is_empty())
                .ok_or_else(metadata)?;
            policy.remove("shell");
            policy.insert("argv".into(), strings(&argv));
        }
        "shell" if !preview.is_empty() => {
            policy.remove("argv");
            policy.insert("shell".into(), toml::Value::String(preview.into()));
        }
        _ => return Err(metadata()),
    }
    names(&request.policy.required_secrets)?;
    names(&request.policy.optional_secrets)?;
    names(&request.policy.allowed_secrets)?;
    if request
        .policy
        .required_secrets
        .iter()
        .any(|name| request.policy.optional_secrets.contains(name))
    {
        return Err(metadata());
    }
    let mut optional = request.policy.optional_secrets.clone();
    for name in &request.policy.allowed_secrets {
        if !request.policy.required_secrets.contains(name) && !optional.contains(name) {
            optional.push(name.clone());
        }
    }
    policy.insert("required_secrets".into(), strings(&request.policy.required_secrets));
    policy.insert("optional_secrets".into(), strings(&optional));
    for (name, value) in [
        ("confirm", request.policy.confirm),
        ("require_user_verification", request.policy.require_user_verification),
        ("require_agent", request.policy.require_agent),
        ("allow_remote_docker", request.policy.allow_remote_docker),
    ] {
        policy.insert(name.into(), toml::Value::Boolean(value));
    }
    policy.insert("env_mode".into(), toml::Value::String(request.policy.env_mode.clone()));
    policy.insert("override".into(), toml::Value::String(request.policy.override_mode.clone()));
    policy.insert("ttl".into(), toml::Value::String(format!("{}s", request.policy.ttl_seconds)));
    if request.mode == "edit" && original != &request.policy.name {
        commands.remove(original);
    }
    commands.insert(request.policy.name.clone(), toml::Value::Table(policy));
    Ok(())
}

/// Apply a durable, comment-preserving policy edit with an authorized master key.
///
/// # Errors
/// Rejects invalid/stale scope, failed confirmation and concurrent file edits. A handled
/// DB failure restores the original file only if no later editor changed our candidate.
/// SQLite and file replacement are not a crash-atomic transaction.
pub fn apply_policy_with_master(
    request: &ApplyPolicyRequest,
    master: &KeyBytes,
    timestamp: i64,
) -> Result<(ApplyPolicyResponse, Vec<CommandPolicySnapshot>), MutationError> {
    let (store, _) = crate::keys::open_verified_store(&request.scope.store_path, None)
        .map_err(locket_store::StoreError::from)?;
    apply_policy_in_store(store, request, master, timestamp)
}

fn apply_policy_in_store(
    mut store: Store,
    request: &ApplyPolicyRequest,
    master: &KeyBytes,
    timestamp: i64,
) -> Result<(ApplyPolicyResponse, Vec<CommandPolicySnapshot>), MutationError> {
    let _guard = MUTATION_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if serde_json::to_vec(request).map_err(|_| metadata())?.len() > MAX_POLICY_BYTES {
        return Err(failure("MetadataInvalid", "policy request exceeds 64 KiB"));
    }
    let verified = context(&store, &request.scope)?;
    let root = verified.root.as_deref().ok_or_else(|| {
        failure("MetadataInvalid", "saving commands requires a project folder with locket.toml")
    })?;
    confirm_dangerous_profile(
        &verified.profile,
        request.confirmation.as_deref(),
        "type the dangerous profile name to confirm policy changes",
    )?;
    let audit_key = unwrap_audit_key_with_master(&store, &request.scope.project_id, master)
        .map_err(|_| storage())?;
    let path = root.join("locket.toml");
    let mut document = PolicyFileDocument::read(&path).map_err(|_| metadata())?;
    edit_document(&mut document, request)?;
    let candidate = document.rendered_source().map_err(|_| metadata())?;
    let parsed = PolicyDocument::from_toml_str(&candidate).map_err(|_| metadata())?;
    let original = if request.original_name.is_empty() {
        &request.policy.name
    } else {
        &request.original_name
    };
    let metadata_json = json!({"schema_version":1,"action":"POLICY_UPDATE","status":"SUCCESS","command":"policy","operation":request.mode,"policy":request.policy.name,"policy_name":request.policy.name,"change_kind":request.mode,"metadata_only":true});
    let audit = AuditWrite {
        project_id: &request.scope.project_id,
        profile_id: Some(&request.scope.profile_id),
        action: "POLICY_UPDATE",
        status: "SUCCESS",
        secret_name: None,
        command: Some("policy"),
        metadata_json: &metadata_json,
        timestamp,
    };
    let mut file_saved = false;
    let committed = store.with_atomic_write(|store| {
        if context(store, &request.scope)? != verified {
            return Err(metadata());
        }
        if request.mode == "delete" || (request.mode == "edit" && original != &request.policy.name)
        {
            let audit_context = (request.mode == "delete")
                .then_some(AuditContext { key: audit_key.as_ref(), write: &audit });
            store.delete_command_policy_index(
                &request.scope.project_id,
                original,
                audit_context,
            )?;
        }
        if request.mode != "delete" {
            let policy = parsed.commands.get(&request.policy.name).ok_or_else(metadata)?;
            let mut normalized = normalized_policy_json(policy);
            normalized["source_path"] = json!(path);
            normalized["source_digest"] = json!(
                locket_core::policy::policy_source_digest(&document, &request.policy.name)
                    .map_err(|_| metadata())?
            );
            let raw = serde_json::to_value(&document["commands"][&request.policy.name])
                .map_err(|_| metadata())?;
            store.upsert_command_policy_index(
                &request.scope.project_id,
                &request.policy.name,
                &raw,
                &normalized,
                timestamp,
                Some(AuditContext { key: audit_key.as_ref(), write: &audit }),
            )?;
        }
        if document.save().is_err() {
            file_saved = std::fs::read_to_string(&path).is_ok_and(|current| current == candidate);
            return Err(metadata());
        }
        file_saved = true;
        Ok::<(), MutationError>(())
    });
    if let Err(error) = committed {
        if file_saved && document.restore_if_current(&candidate).is_err() {
            return Err(failure(
                "MetadataInvalid",
                "policy save has a partial outcome; reload the project before retrying",
            ));
        }
        return Err(error);
    }
    let snapshots = parsed
        .commands
        .values()
        .map(|policy| {
            CommandPolicySnapshot::from_policy(&request.scope.project_id, policy, timestamp)
        })
        .collect();
    Ok((
        ApplyPolicyResponse {
            policy_name: request.policy.name.clone(),
            operation: request.mode.clone(),
        },
        snapshots,
    ))
}

/// The `normalized_json` of an approved policy index row, before its
/// `source_path` and `source_digest`.
#[must_use]
pub fn normalized_policy_json(policy: &locket_core::CommandPolicy) -> Value {
    let command = match &policy.command {
        CommandSpec::Argv(argv) => json!({"type":"argv","argv":argv}),
        CommandSpec::Shell(shell) => json!({"type":"shell","shell":shell}),
    };
    let external = policy
        .external_env_sources
        .iter()
        .map(|source| match source {
            locket_core::ExternalEnvSource::Parent => json!({"type":"parent"}),
            locket_core::ExternalEnvSource::File(path) => json!({"type":"file","path":path}),
            locket_core::ExternalEnvSource::Compose => json!({"type":"compose"}),
            locket_core::ExternalEnvSource::Ide => json!({"type":"ide"}),
        })
        .collect::<Vec<_>>();
    json!({"schema_version":1,"name":policy.name,"command":command,"allowed_secrets":policy.allowed_secrets.iter().map(SecretName::as_str).collect::<Vec<_>>(),"required_secrets":policy.required_secrets.iter().map(SecretName::as_str).collect::<Vec<_>>(),"optional_secrets":policy.optional_secrets.iter().map(SecretName::as_str).collect::<Vec<_>>(),"shared_secrets":policy.shared_secrets.iter().map(SecretName::as_str).collect::<Vec<_>>(),"inherit_env":policy.inherit_env,"env_mode":policy.env_mode.as_str(),"override":policy.override_behavior.as_str(),"override_explicit":policy.override_explicit(),"external_env_sources":external,"allow_remote_docker":policy.allow_remote_docker,"confirm":policy.confirm,"require_user_verification":policy.require_user_verification,"require_agent":policy.require_agent,"ttl_seconds":policy.ttl.as_secs()})
}

#[cfg(test)]
#[path = "mutations_tests.rs"]
mod tests;
