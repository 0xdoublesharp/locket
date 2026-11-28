//! In-process agent and refusing keyring shared by agent-routed CLI tests.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Keyring double that counts reads and can refuse them like a locked macOS
/// keychain under `LOCKET_NO_PROMPT=1`.
#[derive(Default)]
pub(super) struct RefusingKeyStore {
    keys: super::policy_profile_project::MultiProjectTestKeyStore,
    refuse: AtomicBool,
    loads: AtomicUsize,
}

impl RefusingKeyStore {
    pub(super) fn start_refusing(&self) {
        self.refuse.store(true, Ordering::SeqCst);
        self.loads.store(0, Ordering::SeqCst);
    }

    pub(super) fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }
}

impl MasterKeyStore for RefusingKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        key: &locket_crypto::KeyBytes,
    ) -> Result<(), PlatformError> {
        self.keys.store_master_key(project_id, key)
    }

    fn load_master_key(
        &self,
        project_id: &str,
    ) -> Result<zeroize::Zeroizing<locket_crypto::KeyBytes>, PlatformError> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        if self.refuse.load(Ordering::SeqCst) {
            return Err(PlatformError::KeyringInteractionRequired);
        }
        self.keys.load_master_key(project_id)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        self.keys.delete_master_key(project_id)
    }
}

/// In-process agent bound to the test context's socket.
pub(super) struct FixtureAgent {
    shutdown: Arc<tokio::sync::Notify>,
    state: locket_agent::AgentSocketState,
    handle: std::thread::JoinHandle<Result<(), String>>,
}

impl FixtureAgent {
    pub(super) fn start(context: &RuntimeContext) -> Result<Self, Box<dyn std::error::Error>> {
        let config = locket_agent::AgentSocketConfig::new(
            crate::agent_socket_path(context),
            "test-agent".to_owned(),
        );
        let state = locket_agent::AgentSocketState::with_stores(
            "test-agent",
            locket_agent::current_process_uid(),
            context.key_store.clone(),
            Arc::new(context.passphrase_store.clone()),
        )
        .with_canonical_store_path(context.store_path.clone());
        let handle_state = state.clone();
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let shutdown_signal = shutdown.clone();
        let (ready_sender, ready_receiver) =
            std::sync::mpsc::channel::<Result<(), locket_agent::SocketServerError>>();
        let handle = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let listener = match locket_agent::bind_socket_listener(&config) {
                    Ok(listener) => {
                        let _ignored = ready_sender.send(Ok(()));
                        listener
                    }
                    Err(error) => {
                        let _ignored = ready_sender.send(Err(error));
                        return Ok(());
                    }
                };
                loop {
                    tokio::select! {
                        () = shutdown_signal.notified() => return Ok(()),
                        accepted = listener.accept() => {
                            let (stream, _addr) = accepted.map_err(|error| error.to_string())?;
                            let connection_state = state.clone();
                            tokio::spawn(async move {
                                let _outcome =
                                    locket_agent::handle_connection(stream, connection_state).await;
                            });
                        }
                    }
                }
            })
        });
        ready_receiver.recv()??;
        Ok(Self { shutdown, state: handle_state, handle })
    }

    pub(super) fn unlock(context: &RuntimeContext) -> Result<(), Box<dyn std::error::Error>> {
        let resolved = crate::require_project(context)?;
        Self::unlock_vault(context, resolved.config.project_id.as_str())
    }

    /// Unlocks one vault by ID in the fixture agent, including `@shared`.
    pub(super) fn unlock_vault(
        context: &RuntimeContext,
        project_id: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let payload = serde_json::json!({
            "project_id": project_id,
            "passphrase": serde_json::Value::Null,
            "ttl_seconds": 120_u64,
            "method": locket_agent::UnlockMethod::OsKeychain,
        });
        let _: serde_json::Value = crate::commands::exec::run::agent_invoke(
            context,
            locket_agent::AgentMethod::Unlock,
            &payload,
            "unlock for agent-first test",
        )?;
        Ok(())
    }

    /// Evicts every cached unlock as if its TTL had elapsed, writing the
    /// idle-timeout `LOCK` rows the daemon would.
    pub(super) fn expire_all_unlocks(&self) -> Result<usize, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let far_future = i128::from(i64::MAX);
        Ok(runtime.block_on(self.state.expire_unlocks(far_future))?)
    }

    /// Whether the agent still holds `project_id` unlocked.
    pub(super) fn is_unlocked(&self, project_id: &str) -> Result<bool, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        Ok(runtime.block_on(async {
            self.state.unlock_cache.lock().await.lookup(project_id, current_nanos()).is_some()
        }))
    }

    pub(super) fn stop(self) -> Result<(), Box<dyn std::error::Error>> {
        self.shutdown.notify_waiters();
        self.handle.join().map_err(|_| "agent thread panicked")??;
        Ok(())
    }
}

fn current_nanos() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| i128::try_from(elapsed.as_nanos()).unwrap_or(i128::MAX))
}
