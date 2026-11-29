//! The default home, seen from a side-by-side `LOCKET_HOME`.
//!
//! A side-by-side home rebuilds vaults under the same project ids while the
//! default home still holds the live store, whose keys may be legacy
//! `master:<project_id>` items. `doctor` there reads the default home's
//! `store.db` (read-only) and `master-keys.v1.json` so it never reports the
//! live store's items as orphans, refuses every legacy delete, and compares
//! per-project device identities. Nothing in the default home is changed,
//! and no key material is read.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use locket_core::LocketError;

use crate::commands::legacy_items::{OldStoreView, read_store_view};
use crate::runtime::error::typed_cli_error;
use crate::runtime::locket_home::LocketHomeReport;
use crate::{CliError, RuntimeContext};

/// Whether this context serves a side-by-side home, by either signal: its
/// key store has the legacy fallback off, or `LOCKET_HOME` names a
/// directory other than the default data directory.
pub fn is_side_by_side(context: &RuntimeContext) -> bool {
    context.key_store.side_by_side_home().is_some()
        || LocketHomeReport::for_context(context).is_some_and(|report| report.side_by_side)
}

/// The default data directory, when `LOCKET_HOME` selects a side-by-side
/// home for this context's store. `None` otherwise, so a context whose
/// store lives elsewhere never reads the default home.
pub fn default_home_dir(context: &RuntimeContext) -> Option<PathBuf> {
    let report = LocketHomeReport::for_context(context)?;
    if !report.side_by_side {
        return None;
    }
    let default = locket_platform::default_data_dir()?;
    (!locket_platform::same_directory(&default, &report.home)).then_some(default)
}

/// What the default home knows about its vaults.
#[derive(Clone, Debug)]
pub struct DefaultHomeView {
    /// The default data directory.
    pub dir: PathBuf,
    /// Whether it has a `store.db`.
    pub store_present: bool,
    /// Its projects and wrapped keys; empty without a `store.db`.
    pub view: OldStoreView,
}

/// Reads the default home of a side-by-side context, read-only. `None` when
/// this context is not a side-by-side home (see [`default_home_dir`]).
///
/// # Errors
///
/// Returns an error when the default home's `store.db` or wrapped key file
/// exists but cannot be read.
pub fn default_home_view(context: &RuntimeContext) -> Option<Result<DefaultHomeView, CliError>> {
    let dir = default_home_dir(context)?;
    Some(read_store_view(&dir, false).map(|view| DefaultHomeView {
        store_present: dir.join("store.db").is_file(),
        dir,
        view,
    }))
}

/// Refuses a legacy Keychain delete in a side-by-side home.
///
/// # Errors
///
/// Returns an access-denied error naming the home when this context is a
/// side-by-side home.
pub fn refuse_legacy_delete(context: &RuntimeContext) -> Result<(), CliError> {
    if !is_side_by_side(context) {
        return Ok(());
    }
    let home = context
        .key_store
        .side_by_side_home()
        .map(Path::to_path_buf)
        .or_else(|| LocketHomeReport::for_context(context).map(|report| report.home))
        .unwrap_or_default();
    Err(typed_cli_error(
        LocketError::AccessDenied,
        format!(
            "{} (side-by-side LOCKET_HOME: {}); nothing was deleted. Preview the items here with --dry-run",
            locket_platform::PlatformError::SideBySideLegacyDeleteRefused,
            home.display()
        ),
    ))
}

/// A project's active local device, by metadata only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub fingerprint: String,
}

/// How a project's device identity compares across the two homes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceIdentityDifference {
    /// Both homes have an active local device, with different ids or
    /// fingerprints.
    Differs { here: DeviceIdentity, default_home: DeviceIdentity },
    /// Only this side-by-side home has one.
    OnlyHere(DeviceIdentity),
    /// Only the default home has one.
    OnlyInDefaultHome(DeviceIdentity),
}

/// The device comparison `doctor` reports in a side-by-side home.
#[derive(Clone, Debug, Default)]
pub struct DeviceIdentityComparison {
    /// Projects with an active local device in either home.
    pub compared: usize,
    /// Projects whose identity is not the same in both, by project id.
    pub differences: BTreeMap<String, DeviceIdentityDifference>,
    /// Either home has a Team Sync folder or credential, so a changed device
    /// identity matters to other members.
    pub team_sync_configured: bool,
}

/// Whether `store` holds any Team Sync folder or credential. A store that
/// cannot answer counts as configured, so the caller stays cautious.
fn team_sync_configured(store: &locket_store::Store) -> bool {
    store
        .connection()
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM team_sync_folders) \
             OR EXISTS(SELECT 1 FROM team_sync_credentials)",
            [],
            |row| row.get::<_, bool>(0),
        )
        .unwrap_or(true)
}

fn local_devices(
    store: &locket_store::Store,
) -> Result<BTreeMap<String, DeviceIdentity>, CliError> {
    let mut devices = BTreeMap::new();
    for project in store.list_projects()? {
        if let Some(device) = store.get_active_local_device(&project.id)? {
            devices.insert(
                project.id,
                DeviceIdentity { device_id: device.id, fingerprint: device.fingerprint },
            );
        }
    }
    Ok(devices)
}

/// Compares the active local device of every project across this home's
/// `devices` table and the default home's, both opened read-only. Reads
/// ids and fingerprints only, never a private key or vault key. `None`
/// when this context is not a side-by-side home.
///
/// # Errors
///
/// Returns an error when either `store.db` exists but cannot be read.
pub fn compare_device_identities(
    context: &RuntimeContext,
) -> Option<Result<DeviceIdentityComparison, CliError>> {
    let dir = default_home_dir(context)?;
    Some((|| {
        let mut team_sync = false;
        let here = match crate::commands::discovery::read_metadata_store(context)? {
            Some(store) => {
                team_sync |= team_sync_configured(&store);
                local_devices(&store)?
            }
            None => BTreeMap::new(),
        };
        let default_store = dir.join("store.db");
        let default_home = if default_store.is_file() {
            let store = locket_store::Store::open_read_only(&default_store)?;
            team_sync |= team_sync_configured(&store);
            local_devices(&store)?
        } else {
            BTreeMap::new()
        };
        let projects: BTreeSet<&String> = here.keys().chain(default_home.keys()).collect();
        let mut comparison = DeviceIdentityComparison {
            compared: projects.len(),
            team_sync_configured: team_sync,
            ..Default::default()
        };
        for project_id in projects {
            let difference = match (here.get(project_id), default_home.get(project_id)) {
                (Some(here), Some(default_home)) if here == default_home => continue,
                (Some(here), Some(default_home)) => DeviceIdentityDifference::Differs {
                    here: here.clone(),
                    default_home: default_home.clone(),
                },
                (Some(here), None) => DeviceIdentityDifference::OnlyHere(here.clone()),
                (None, Some(default_home)) => {
                    DeviceIdentityDifference::OnlyInDefaultHome(default_home.clone())
                }
                (None, None) => continue,
            };
            comparison.differences.insert(project_id.clone(), difference);
        }
        Ok(comparison)
    })())
}

/// The per-project warning text for `difference`.
pub fn device_difference_detail(project_id: &str, difference: &DeviceIdentityDifference) -> String {
    let identity = |identity: &DeviceIdentity| {
        format!("device_id={} fingerprint={}", identity.device_id, identity.fingerprint)
    };
    let what = match difference {
        DeviceIdentityDifference::Differs { here, default_home } => format!(
            "device identity differs from the default home (this home: {}; default home: {})",
            identity(here),
            identity(default_home)
        ),
        DeviceIdentityDifference::OnlyHere(here) => {
            format!("device only in this home ({}), none in the default home", identity(here))
        }
        DeviceIdentityDifference::OnlyInDefaultHome(default_home) => format!(
            "device only in the default home ({}), none in this home",
            identity(default_home)
        ),
    };
    format!(
        "project {project_id}: {what}; device identity is per project, and Locket copies none between homes (see docs/specs/storage.md)"
    )
}
