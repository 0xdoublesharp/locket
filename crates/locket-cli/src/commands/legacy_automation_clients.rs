use std::{fs, io, path::Path};

use locket_store::{LegacyAutomationClientKeyRef, Store};

use crate::CliError;

#[derive(Default)]
pub(super) struct PurgeCounts {
    pub(super) records: usize,
    pub(super) keys: usize,
}

pub(super) fn purge(
    store_path: &Path,
    mut delete_key: impl FnMut(&Path, &LegacyAutomationClientKeyRef) -> Result<bool, CliError>,
) -> Result<PurgeCounts, CliError> {
    match fs::symlink_metadata(store_path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(PurgeCounts::default()),
        Err(error) => return Err(error.into()),
    }
    let mut store = Store::open(store_path)?;
    store.initialize_schema()?;
    let mut keys = 0;
    let (records, _) = store.purge_legacy_automation_clients_with(|reference| {
        keys += usize::from(delete_key(store_path, reference)?);
        Ok::<_, CliError>(())
    })?;
    Ok(PurgeCounts { records, keys })
}

pub(super) fn delete_key(
    store_path: &Path,
    reference: &LegacyAutomationClientKeyRef,
    allow_keychain_delete: bool,
) -> Result<bool, CliError> {
    match reference.storage.as_str() {
        "os-keychain" => {
            if !allow_keychain_delete {
                return Ok(false);
            }
            Ok(locket_platform::delete_legacy_automation_client_key(
                &reference.client_id,
                reference.keychain_service.as_deref(),
                reference.keychain_account.as_deref(),
            )?)
        }
        "wrapped-local-file" => delete_wrapped_file(store_path, &reference.client_id),
        _ => Err(crate::corrupt_db_error("invalid legacy automation client key storage")),
    }
}

pub(super) fn store_allows_keychain_delete(store_path: &Path) -> bool {
    let cwd = std::env::current_dir().unwrap_or_default();
    if locket_platform::side_by_side_locket_home(&cwd).is_some() {
        return false;
    }
    let Some(default_dir) = locket_platform::default_data_dir() else {
        return true;
    };
    let Some(store_dir) = store_path.parent() else {
        return true;
    };
    locket_platform::same_directory(store_dir, &default_dir)
}

fn delete_wrapped_file(store_path: &Path, client_id: &str) -> Result<bool, CliError> {
    if locket_core::ClientId::new(client_id).is_err()
        || !client_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(crate::corrupt_db_error("invalid legacy automation client id"));
    }
    let directory = store_path
        .parent()
        .ok_or_else(|| {
            crate::corrupt_db_error("could not resolve automation client key directory")
        })?
        .join("automation-clients");
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err(crate::corrupt_db_error("invalid automation client key directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    match fs::remove_file(directory.join(format!("{client_id}.key"))) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_automation_purge_retries_failed_key_deletions_and_is_idempotent()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let store_path = directory.path().join("store.db");
        let mut store = Store::open(&store_path)?;
        store.initialize_schema()?;
        store.insert_project_if_absent("legacy", "legacy", 1)?;
        store.connection().execute_batch(
            "INSERT INTO automation_clients(
                id, project_id, name, public_key, fingerprint, storage, allowed_actions_json,
                allowed_policies_json, created_at
             ) VALUES
                ('lk_client_a', 'legacy', 'a', zeroblob(32), 'a', 'os-keychain', '[]', '[]', 1),
                ('lk_client_b', 'legacy', 'b', zeroblob(32), 'b', 'wrapped-local-file', '[]', '[]', 1);
             INSERT INTO automation_client_private_key_refs(
                client_id, storage, keychain_service, keychain_account, local_path_hash,
                created_at, updated_at
             ) VALUES
                ('lk_client_a', 'os-keychain', 'fake', 'automation-client:lk_client_a', NULL, 1, 1),
                ('lk_client_b', 'wrapped-local-file', NULL, NULL, 'fixture', 1, 1);
             INSERT INTO automation_client_nonces(
                client_id, nonce, request_timestamp, seen_at, expires_at
             ) VALUES ('lk_client_a', zeroblob(24), 1, 1, 2);",
        )?;
        let mut keys =
            std::collections::BTreeSet::from(["lk_client_a".to_owned(), "lk_client_b".to_owned()]);
        assert!(
            purge(&store_path, |_, reference| {
                if reference.client_id == "lk_client_b" {
                    return Err(io::Error::other("test key backend unavailable").into());
                }
                Ok(keys.remove(&reference.client_id))
            })
            .is_err()
        );
        assert_eq!(store.count_legacy_automation_clients()?, 2);
        let mut seen = Vec::new();
        let counts = purge(&store_path, |_, reference| {
            seen.push(reference.client_id.clone());
            Ok(keys.remove(&reference.client_id))
        })?;
        assert_eq!(seen, ["lk_client_a", "lk_client_b"]);
        assert!(keys.is_empty());
        assert_eq!((counts.records, counts.keys), (2, 1));
        for table in
            ["automation_clients", "automation_client_private_key_refs", "automation_client_nonces"]
        {
            let count: i64 = store.connection().query_row(
                &format!("SELECT COUNT(*) FROM {table}"),
                [],
                |row| row.get(0),
            )?;
            assert_eq!(count, 0, "{table}");
        }
        let counts =
            purge(&store_path, |_, _| Err(io::Error::other("unexpected key deletion").into()))?;
        assert_eq!((counts.records, counts.keys), (0, 0));
        assert_eq!(store.purge_legacy_automation_clients()?, (0, Vec::new()));
        Ok(())
    }
}
