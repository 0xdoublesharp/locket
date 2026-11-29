//! In-process agent and refusing keyring shared by agent-routed CLI tests.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Keyring double that counts reads. It serves every read, like a root item
/// whose ACL trusts the CLI, until told to refuse them like a locked macOS
/// keychain under `LOCKET_NO_PROMPT=1`, or to require interaction.
#[derive(Default)]
pub(super) struct RefusingKeyStore {
    keys: super::policy_profile_project::MultiProjectTestKeyStore,
    refuse: AtomicBool,
    interaction_required: AtomicBool,
    loads: AtomicUsize,
    prompted: AtomicUsize,
}

impl RefusingKeyStore {
    /// Refuses every read from now on and starts counting from zero.
    pub(super) fn start_refusing(&self) {
        self.refuse.store(true, Ordering::SeqCst);
        self.reset_counts();
    }

    pub(super) fn stop_refusing(&self) {
        self.refuse.store(false, Ordering::SeqCst);
    }

    /// From now on a read with keychain prompts disabled fails with
    /// `KeyringInteractionRequired`, and any other read succeeds as if the
    /// user answered a Keychain dialog. Starts counting from zero.
    pub(super) fn start_requiring_interaction(&self) {
        self.interaction_required.store(true, Ordering::SeqCst);
        self.reset_counts();
    }

    /// Serves every read again, silent or not.
    pub(super) fn stop_requiring_interaction(&self) {
        self.interaction_required.store(false, Ordering::SeqCst);
    }

    /// Starts counting from zero, without changing how reads are served.
    pub(super) fn reset_counts(&self) {
        self.loads.store(0, Ordering::SeqCst);
        self.prompted.store(0, Ordering::SeqCst);
    }

    /// Every read attempt, silent or not.
    pub(super) fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }

    /// Reads made with keychain prompts allowed: each could show a dialog.
    pub(super) fn prompted_loads(&self) -> usize {
        self.prompted.load(Ordering::SeqCst)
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
        let silent = locket_platform::keyring_prompts_disabled();
        if !silent {
            self.prompted.fetch_add(1, Ordering::SeqCst);
        }
        if self.refuse.load(Ordering::SeqCst)
            || (silent && self.interaction_required.load(Ordering::SeqCst))
        {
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
        Self::start_with(context, |state| state)
    }

    /// Starts the agent after `configure` adjusts its state, such as to
    /// require daemon user verification through a test verifier.
    pub(super) fn start_with(
        context: &RuntimeContext,
        configure: impl FnOnce(locket_agent::AgentSocketState) -> locket_agent::AgentSocketState,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let config = locket_agent::AgentSocketConfig::new(
            crate::agent_socket_path(context),
            env!("CARGO_PKG_VERSION").to_owned(),
        );
        let state = configure(
            locket_agent::AgentSocketState::with_stores(
                env!("CARGO_PKG_VERSION"),
                locket_agent::current_process_uid(),
                context.key_store.clone(),
                Arc::new(context.passphrase_store.clone()),
            )
            .with_canonical_store_path(context.store_path.clone()),
        );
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

    /// Seed the policy metadata a non-daemon fixture uses for launch grants.
    pub(super) fn seed_policy_metadata(
        &self,
        context: &RuntimeContext,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let project = crate::require_project(context)?;
        let document = crate::read_policy_document(&project.root.join(crate::LOCKET_TOML))?;
        self.state.command_policies.try_lock()?.extend(document.commands.values().map(|policy| {
            locket_agent::CommandPolicySnapshot::from_policy(
                project.config.project_id.as_str(),
                policy,
                0,
            )
        }));
        Ok(())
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
    /// `ttl_expired` `LOCK` rows the daemon would.
    pub(super) fn expire_all_unlocks(&self) -> Result<usize, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let far_future = i128::from(i64::MAX);
        Ok(runtime.block_on(self.state.expire_unlocks(far_future))?)
    }

    /// Live `RUN_POLICY` audit reservations the agent holds.
    pub(super) fn live_run_audits(&self) -> Result<usize, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        Ok(runtime.block_on(async { self.state.run_audits.lock().await.len() }))
    }

    /// Makes the agent's next `count` `RUN_POLICY` appends fail as a
    /// transient store error would.
    pub(super) fn fail_next_run_audit_appends(
        &self,
        count: usize,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        runtime.block_on(async { self.state.run_audits.lock().await.fail_next_appends(count) });
        Ok(())
    }

    /// Whether the agent still holds `project_id` unlocked.
    pub(super) fn is_unlocked(&self, project_id: &str) -> Result<bool, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        Ok(runtime.block_on(async {
            self.state.unlock_cache.lock().await.lookup(project_id, current_nanos()).is_some()
        }))
    }

    /// How many grants the agent still holds.
    pub(super) fn live_grant_count(&self) -> Result<usize, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        Ok(runtime.block_on(async { self.state.grants.lock().await.len() }))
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

/// Answers one request per connection with a canned response, like an agent
/// from another Locket version, and records the method names it received.
pub(super) struct ScriptedAgent {
    socket: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    methods: Arc<std::sync::Mutex<Vec<String>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// Builds the response a [`ScriptedAgent`] sends for one request kind and
/// payload.
pub(super) type AgentScript =
    dyn Fn(&str, &serde_json::Value) -> locket_agent::ResponseEnvelope + Send + Sync;

impl ScriptedAgent {
    /// Starts listening on the context's agent socket before returning.
    pub(super) fn start(
        context: &RuntimeContext,
        script: Box<AgentScript>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let socket = crate::agent_socket_path(context);
        let listener = std::os::unix::net::UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let methods = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (thread_stop, thread_methods) = (stop.clone(), methods.clone());
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ignored = answer_one(stream, script.as_ref(), &thread_methods);
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
        });
        Ok(Self { socket, stop, methods, handle: Some(handle) })
    }

    /// Answers `Status` with `status`, and every other request with `other`.
    pub(super) fn status_then(
        context: &RuntimeContext,
        status: serde_json::Value,
        other: locket_agent::ResponseEnvelope,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::start(
            context,
            Box::new(move |kind, _payload| {
                if kind == locket_agent::AgentMethod::Status.as_str() {
                    locket_agent::ResponseEnvelope::Success(locket_agent::SuccessEnvelope::new(
                        "status",
                        status.clone(),
                    ))
                } else {
                    other.clone()
                }
            }),
        )
    }

    /// Method names received so far, in order.
    pub(super) fn methods(&self) -> Vec<String> {
        self.methods.lock().map(|methods| methods.clone()).unwrap_or_default()
    }

    /// Whether every request so far was a `Status` probe.
    pub(super) fn only_status_requests(&self) -> bool {
        self.methods().iter().all(|method| method == locket_agent::AgentMethod::Status.as_str())
    }
}

impl Drop for ScriptedAgent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ignored = handle.join();
        }
        let _ignored = fs::remove_file(&self.socket);
    }
}

fn answer_one(
    mut stream: std::os::unix::net::UnixStream,
    script: &AgentScript,
    methods: &std::sync::Mutex<Vec<String>>,
) -> std::io::Result<()> {
    use locket_agent::{DEFAULT_MAX_MESSAGE_SIZE, decode_request_frame, encode_frame};
    use std::io::{Read as _, Write as _};

    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let request = loop {
        if let Ok((request, _)) = decode_request_frame(&buffer, DEFAULT_MAX_MESSAGE_SIZE) {
            break request;
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    if let Ok(mut methods) = methods.lock() {
        methods.push(request.kind.clone());
    }
    let mut response = script(&request.kind, &request.payload);
    match &mut response {
        locket_agent::ResponseEnvelope::Success(success) => success.id.clone_from(&request.id),
        locket_agent::ResponseEnvelope::Error(error) => error.id.clone_from(&request.id),
    }
    let frame = encode_frame(&response, DEFAULT_MAX_MESSAGE_SIZE)
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    stream.write_all(&frame)?;
    stream.flush()
}

/// An endpoint at the agent socket path that accepts connections and closes
/// them without answering, like a wedged or half-started agent.
pub(super) struct SilentAgent {
    socket: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SilentAgent {
    pub(super) fn start(context: &RuntimeContext) -> Result<Self, Box<dyn std::error::Error>> {
        let socket = crate::agent_socket_path(context);
        let listener = std::os::unix::net::UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => drop(stream),
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
        });
        Ok(Self { socket, stop, handle: Some(handle) })
    }
}

impl Drop for SilentAgent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ignored = handle.join();
        }
        let _ignored = fs::remove_file(&self.socket);
    }
}

/// An agent version that can never equal the CLI's.
pub(super) const OLD_AGENT_VERSION: &str = "0.0.0-older-agent";

/// The restart hint every command gives when it refuses an older agent.
pub(super) const RESTART_HINT: &str = "restart the agent first: locket agent restart";
