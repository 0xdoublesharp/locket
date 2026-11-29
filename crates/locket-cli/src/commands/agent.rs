//! Agent command implementation (start/restart/status/stop/logs).

use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::time::{Duration as StdDuration, Instant};

use clap::ValueEnum;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::commands::team::{device, members};
use crate::runtime::error::typed_cli_error;
#[cfg(target_os = "windows")]
use crate::set_user_only_file_permissions;
use crate::support::handoff::{heredoc_command, shell_words_command};
use crate::{
    AGENT_LOG_FOLLOW_SLEEP_MS, AgentCommand, AgentInviteCommand, AgentInviteCreateArgs,
    AgentInviteRequestArgs, AgentLogsArgs, CliError, InternalAgentServeArgs, NANOS_PER_SECOND,
    RuntimeContext, TeamAcceptArgs, TeamCommand, TeamInviteArgs, agent_log_path,
    agent_log_paths_oldest_first, agent_pid_path, agent_socket_path, append_agent_log,
    metadata_invalid_error, now_unix_nanos, prepare_agent_log_dir, require_project,
    resolve_project, sanitize_agent_log_line, unix_nanos_to_rfc3339, write_agent_paths,
};

pub fn agent_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    command: AgentCommand,
) -> Result<(), CliError> {
    match command {
        AgentCommand::Start(args) => agent_start_command(context, output, &args),
        AgentCommand::Restart(args) => {
            agent_stop_command(context, &mut io::sink())?;
            agent_start_command(context, output, &args)
        }
        AgentCommand::Status => agent_status_command(context, output),
        AgentCommand::Stop => agent_stop_command(context, output),
        AgentCommand::Logs(args) => agent_logs_command(context, output, &args),
        AgentCommand::Invite { command } => agent_invite_command(context, output, command),
    }
}

/// Maximum time `agent start` waits for the spawned daemon to bind its socket.
const AGENT_START_SOCKET_WAIT: StdDuration = StdDuration::from_secs(2);
/// Polling interval while `agent start` waits for the spawned daemon's socket.
const AGENT_START_POLL_INTERVAL: StdDuration = StdDuration::from_millis(25);
/// Maximum time `agent stop` waits for the daemon to exit after SIGTERM.
const AGENT_STOP_WAIT: StdDuration = StdDuration::from_secs(5);
/// Polling interval while `agent stop` waits for the daemon to exit.
const AGENT_STOP_POLL_INTERVAL: StdDuration = StdDuration::from_millis(50);
const AGENT_INVITE_HEREDOC: &str = "LOCKET_INVITE";

fn agent_invite_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    command: AgentInviteCommand,
) -> Result<(), CliError> {
    match command {
        AgentInviteCommand::Request(args) => agent_invite_request_command(context, output, &args),
        AgentInviteCommand::Create(args) => agent_invite_create_command(context, output, &args),
        AgentInviteCommand::Accept(args) => agent_invite_accept_command(context, output, &args),
    }
}

fn agent_invite_request_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &AgentInviteRequestArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let request_device = resolve_agent_invite_request_device(context, args.device.as_deref())?;
    let label = args.label.as_deref().unwrap_or(request_device.label.as_str()).trim();
    let label = if label.is_empty() { "agent" } else { label };
    let profiles = if args.profiles.is_empty() {
        vec![resolved.config.default_profile.to_string()]
    } else {
        args.profiles.clone()
    };
    let command =
        build_agent_invite_create_command(label, &request_device.descriptor, &profiles, args);

    writeln!(output, "agent_invite_request: ready")?;
    writeln!(output, "recipient_label: {label}")?;
    writeln!(output, "device_id: {}", request_device.device_id)?;
    writeln!(output, "fingerprint: {}", request_device.fingerprint)?;
    writeln!(output, "safety_words: {}", request_device.safety_words.join(" "))?;
    writeln!(output, "descriptor: {}", request_device.descriptor)?;
    writeln!(output, "paste_for_inviter:")?;
    writeln!(output, "{command}")?;
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

struct AgentInviteRequestDevice {
    device_id: String,
    label: String,
    fingerprint: String,
    safety_words: Vec<String>,
    descriptor: String,
}

fn resolve_agent_invite_request_device(
    context: &RuntimeContext,
    descriptor: Option<&str>,
) -> Result<AgentInviteRequestDevice, CliError> {
    if let Some(descriptor) = descriptor {
        let verified = device::decode_verified_device_descriptor(descriptor, "device descriptor")?;
        return Ok(AgentInviteRequestDevice {
            device_id: verified.descriptor.device_id,
            label: verified.descriptor.label,
            fingerprint: verified.fingerprint,
            safety_words: verified.descriptor.safety_words,
            descriptor: descriptor.trim().to_owned(),
        });
    }

    let (device, descriptor, _) = device::active_local_device_descriptor(context)?;
    Ok(AgentInviteRequestDevice {
        device_id: device.id,
        label: device.name,
        fingerprint: device.fingerprint,
        safety_words: device.safety_words,
        descriptor,
    })
}

fn agent_invite_create_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &AgentInviteCreateArgs,
) -> Result<(), CliError> {
    let output_path = match args.output.clone() {
        Some(path) => path,
        None => default_agent_invite_output_path(context)?,
    };
    let team_args = TeamInviteArgs {
        name: args.name.clone(),
        device: args.device.clone(),
        profiles: args.profiles.clone(),
        role: args.role,
        expires_in: args.expires_in.clone(),
        output: Some(output_path.clone()),
    };

    members::team_command(context, output, TeamCommand::Invite(team_args))?;
    let invite_text = fs::read_to_string(&output_path)?;
    write_agent_invite_accept_handoff(output, invite_text.trim())?;
    Ok(())
}

fn agent_invite_accept_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &TeamAcceptArgs,
) -> Result<(), CliError> {
    members::team_command(context, output, TeamCommand::Accept(args.clone()))
}

fn default_agent_invite_output_path(
    context: &RuntimeContext,
) -> Result<std::path::PathBuf, CliError> {
    let timestamp = now_unix_nanos()?;
    let rendered = unix_nanos_to_rfc3339(timestamp)
        .map_or_else(|| timestamp.to_string(), |value| value.replace(':', "-"));
    Ok(context.cwd.join(format!("locket-agent-invite-{rendered}.locket-invite")))
}

fn write_agent_invite_accept_handoff(
    output: &mut impl Write,
    invite_text: &str,
) -> Result<(), CliError> {
    writeln!(output, "agent_invite_handoff: paste_to_recipient")?;
    writeln!(output, "paste_for_recipient:")?;
    writeln!(
        output,
        "{}",
        heredoc_command("locket agent invite accept -", invite_text, AGENT_INVITE_HEREDOC,)
    )?;
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

fn build_agent_invite_create_command(
    label: &str,
    descriptor: &str,
    profiles: &[String],
    args: &AgentInviteRequestArgs,
) -> String {
    let mut parts = vec![
        "locket".to_owned(),
        "agent".to_owned(),
        "invite".to_owned(),
        "create".to_owned(),
        label.to_owned(),
        "--device".to_owned(),
        descriptor.to_owned(),
    ];
    for profile in profiles {
        parts.push("--profile".to_owned());
        parts.push(profile.clone());
    }
    parts.push("--role".to_owned());
    parts.push(
        args.role
            .to_possible_value()
            .map_or_else(|| "developer".to_owned(), |value| value.get_name().to_owned()),
    );
    if let Some(expires_in) = args.expires_in.as_deref() {
        parts.push("--expires-in".to_owned());
        parts.push(expires_in.to_owned());
    }
    shell_words_command(parts)
}

fn agent_start_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &crate::AgentStartArgs,
) -> Result<(), CliError> {
    let launcher =
        ProcessAgentDaemonLauncher { require_session_monitoring: args.require_session_monitoring };
    let report = ensure_agent_running_with_launcher(context, &launcher)?;
    if args.require_session_monitoring {
        require_active_session_monitoring(&report)?;
    }
    if report.started {
        append_agent_log(context, "start", "running", "daemon started")?;
        writeln!(output, "agent: running")?;
    } else {
        writeln!(output, "agent: already running")?;
    }
    writeln!(output, "running: yes")?;
    match report.pid {
        Some(pid) => writeln!(output, "pid: {pid}")?,
        None => writeln!(output, "pid: -")?,
    }
    write_agent_paths(context, output)?;
    write_session_monitoring_status(output, report.session_monitoring.as_deref())?;
    Ok(())
}

#[cfg(not(test))]
pub fn ensure_agent_running_for_execution(context: &RuntimeContext) -> Result<(), CliError> {
    let report =
        ensure_agent_running_with_launcher(context, &ProcessAgentDaemonLauncher::default())?;
    if report.started
        && !report.session_monitoring.as_deref().is_some_and(|status| status.starts_with("active:"))
    {
        write_session_monitoring_status(&mut io::stderr(), report.session_monitoring.as_deref())?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)]
pub fn ensure_agent_running_for_execution(_context: &RuntimeContext) -> Result<(), CliError> {
    // `cargo test` runs the libtest harness as `current_exe()`, so the
    // production spawn path cannot exec `internal-agent-serve`. The startup
    // state machine itself is covered below with an injectable launcher.
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AgentStartupReport {
    started: bool,
    pid: Option<u32>,
    session_monitoring: Option<String>,
}

trait AgentDaemonLauncher {
    fn spawn(&self, socket: &Path, pid_file: &Path) -> Result<(), CliError>;
    fn status_snapshot(&self, socket: &Path) -> Result<Value, io::Error>;
}

#[derive(Default)]
struct ProcessAgentDaemonLauncher {
    require_session_monitoring: bool,
}

impl AgentDaemonLauncher for ProcessAgentDaemonLauncher {
    fn spawn(&self, socket: &Path, pid_file: &Path) -> Result<(), CliError> {
        spawn_agent_daemon(socket, pid_file, self.require_session_monitoring)
    }

    fn status_snapshot(&self, socket: &Path) -> Result<Value, io::Error> {
        request_status_snapshot(socket)
    }
}

fn ensure_agent_running_with_launcher(
    context: &RuntimeContext,
    launcher: &dyn AgentDaemonLauncher,
) -> Result<AgentStartupReport, CliError> {
    prepare_agent_log_dir(context)?;

    #[cfg(not(unix))]
    let pid_path = agent_pid_path(context);
    let socket_path = agent_socket_path(context);

    // Idempotency: if a live PID owns the pid file and responds on the
    // socket, execution can proceed without spawning a second daemon.
    if let Some(pid) = read_running_pid(context)? {
        if let Ok(snapshot) = launcher.status_snapshot(&socket_path) {
            return Ok(AgentStartupReport {
                started: false,
                pid: Some(pid),
                session_monitoring: session_monitoring_from_snapshot(&snapshot),
            });
        }
        #[cfg(unix)]
        return Err(typed_cli_error(
            locket_core::LocketError::AgentUnavailable,
            format!("agent (pid {pid}) did not answer its status probe"),
        ));
        #[cfg(not(unix))]
        {
            let _ignored = fs::remove_file(&pid_path);
            let _ignored = fs::remove_file(&socket_path);
        }
    }

    // If the pid file is missing or stale but the socket owner still
    // answers trusted status requests, preserve the live daemon and
    // keep start idempotent instead of unlinking its socket.
    #[cfg(unix)]
    if socket_path.exists()
        && let Ok(snapshot) = launcher.status_snapshot(&socket_path)
    {
        return Ok(AgentStartupReport {
            started: false,
            pid: None,
            session_monitoring: session_monitoring_from_snapshot(&snapshot),
        });
    }
    #[cfg(target_os = "windows")]
    if let Ok(snapshot) = launcher.status_snapshot(&socket_path) {
        return Ok(AgentStartupReport {
            started: false,
            pid: None,
            session_monitoring: session_monitoring_from_snapshot(&snapshot),
        });
    }

    // Only the Unix worker holding the endpoint lease can reap stale files.
    #[cfg(not(unix))]
    {
        let _ignored = fs::remove_file(&pid_path);
        let _ignored = fs::remove_file(&socket_path);
    }
    launcher.spawn(&socket_path, &agent_pid_path(context))?;

    let snapshot = wait_for_agent_endpoint(launcher, &socket_path).map_err(|error| {
        typed_cli_error(
            locket_core::LocketError::AgentUnavailable,
            format!("agent did not become reachable after on-demand startup: {error}"),
        )
    })?;
    // The daemon binds before publishing its PID, and serves requests afterward.
    let pid = read_running_pid(context)?;
    Ok(AgentStartupReport {
        started: true,
        pid,
        session_monitoring: session_monitoring_from_snapshot(&snapshot),
    })
}

fn require_active_session_monitoring(report: &AgentStartupReport) -> Result<(), CliError> {
    if report.session_monitoring.as_deref().is_some_and(|value| value.starts_with("active:")) {
        Ok(())
    } else {
        Err(typed_cli_error(
            locket_core::LocketError::AgentUnavailable,
            "native session monitoring is required; stop the existing agent and start it with --require-session-monitoring on a supported desktop session",
        ))
    }
}

fn session_monitoring_from_snapshot(snapshot: &Value) -> Option<String> {
    snapshot.get("session_monitoring").and_then(Value::as_str).map(str::to_owned)
}

fn agent_status_command(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    let pid_path = agent_pid_path(context);
    let socket_path = agent_socket_path(context);
    let recorded_pid = read_recorded_pid(context)?;
    let live_pid = recorded_pid.filter(|pid| process_is_live(*pid));

    let snapshot = if live_pid.is_some() || socket_path.exists() || cfg!(target_os = "windows") {
        request_status_snapshot(&socket_path).ok()
    } else {
        None
    };
    if let Some(snapshot) = snapshot {
        writeln!(output, "agent: running")?;
        writeln!(output, "running: yes")?;
        let pid = live_pid.map_or_else(|| "-".to_owned(), |pid| pid.to_string());
        writeln!(output, "pid: {pid}")?;
        write_agent_paths(context, output)?;
        write_agent_status_snapshot(output, &snapshot)?;
    } else {
        // A failed RPC alone does not justify removing a live listener's PID.
        #[cfg(unix)]
        if let Some(pid) = live_pid
            && let Ok(Some(_lease)) = try_acquire_endpoint_lease(&socket_path)
            && fs::symlink_metadata(&socket_path)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            && owned_agent_pid(&pid_path)
                .is_ok_and(|raw| raw.as_deref().and_then(parse_pid) == Some(pid))
        {
            let _ignored = fs::remove_file(&pid_path);
        }
        #[cfg(not(unix))]
        if live_pid.is_some() {
            let _ignored = fs::remove_file(&pid_path);
        }
        writeln!(output, "agent: stopped")?;
        writeln!(output, "running: no")?;
        let last_known = recorded_pid.map_or_else(|| "-".to_owned(), |pid| pid.to_string());
        writeln!(output, "last_known_pid: {last_known}")?;
        write_agent_paths(context, output)?;
        if live_pid.is_some() {
            writeln!(output, "lock_state: unknown")?;
            writeln!(output, "live_grants: 0")?;
        }
    }
    if let Some(project) = resolve_project(&context.cwd)? {
        writeln!(output, "active_project_id: {}", project.config.project_id)?;
        writeln!(output, "active_profile: {}", project.config.default_profile)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn agent_stop_command(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    let pid_path = agent_pid_path(context);
    let socket_path = agent_socket_path(context);

    let last_known = crate::read_agent_pid(context)?;
    let Some(raw_pid) = last_known else {
        append_agent_log(context, "stop", "stopped", "no daemon was running")?;
        writeln!(output, "agent: stopped")?;
        writeln!(output, "running: no")?;
        writeln!(output, "removed_stale_pid: no")?;
        write_agent_paths(context, output)?;
        return Ok(());
    };

    let Some(pid) = parse_pid(&raw_pid) else {
        let _ignored = fs::remove_file(&pid_path);
        append_agent_log(context, "stop", "stopped", "removed unparseable pid file")?;
        writeln!(output, "agent: stopped")?;
        writeln!(output, "running: no")?;
        writeln!(output, "removed_stale_pid: yes")?;
        write_agent_paths(context, output)?;
        return Ok(());
    };

    if !process_is_live(pid) {
        let _ignored = fs::remove_file(&pid_path);
        let _ignored = fs::remove_file(&socket_path);
        append_agent_log(context, "stop", "stopped", "removed stale pid file")?;
        writeln!(output, "agent: stopped")?;
        writeln!(output, "running: no")?;
        writeln!(output, "removed_stale_pid: yes")?;
        write_agent_paths(context, output)?;
        return Ok(());
    }

    request_agent_shutdown_or_signal(&socket_path, pid)?;

    let deadline = Instant::now() + AGENT_STOP_WAIT;
    while Instant::now() < deadline {
        #[cfg(target_os = "windows")]
        if !process_is_live(pid) {
            break;
        }
        if !process_is_live(pid) && !pid_path.exists() {
            break;
        }
        std::thread::sleep(AGENT_STOP_POLL_INTERVAL);
    }

    if process_is_live(pid) {
        return Err(typed_cli_error(
            locket_core::LocketError::AgentUnavailable,
            format!("agent (pid {pid}) did not exit within {} seconds", AGENT_STOP_WAIT.as_secs()),
        ));
    }

    let _ignored = fs::remove_file(&pid_path);
    let _ignored = fs::remove_file(&socket_path);
    append_agent_log(context, "stop", "stopped", "daemon stopped")?;
    writeln!(output, "agent: stopped")?;
    writeln!(output, "running: no")?;
    write_agent_paths(context, output)?;
    Ok(())
}

#[cfg(unix)]
fn agent_stop_command(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    let socket = agent_socket_path(context);
    let pid_file = agent_pid_path(context);
    prepare_agent_log_dir(context)?;
    let lease = try_acquire_endpoint_lease(&socket)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let peer = runtime.block_on(inspect_unix_endpoint(&socket))?;
    let mut removed_stale_pid = false;
    let message = if let Some(peer) = peer {
        let pid = owned_agent_pid(&pid_file)?.and_then(|value| parse_pid(&value));
        let Some(pid) = pid.filter(|pid| Some(*pid) == peer.pid) else {
            return Err(
                io::Error::other("daemon PID file does not match its Unix socket peer").into()
            );
        };
        send_sigterm(pid)?;
        let deadline = Instant::now() + AGENT_STOP_WAIT;
        while process_is_live(pid) && Instant::now() < deadline {
            std::thread::sleep(AGENT_STOP_POLL_INTERVAL);
        }
        if process_is_live(pid) {
            return Err(typed_cli_error(
                locket_core::LocketError::AgentUnavailable,
                format!(
                    "agent (pid {pid}) did not exit within {} seconds",
                    AGENT_STOP_WAIT.as_secs()
                ),
            ));
        }
        // The worker removes its own files. Another worker may already own
        // the paths by the time this command observes the old process exit.
        "daemon stopped"
    } else {
        let lease = match lease {
            Some(lease) => Some(lease),
            None => acquire_endpoint_lease_briefly(&socket)?,
        };
        let Some(_lease) = lease else {
            return Err(io::Error::other("the daemon endpoint is changing").into());
        };
        removed_stale_pid = remove_stale_unix_endpoint(&socket, &pid_file)?;
        if removed_stale_pid { "removed stale pid file" } else { "no daemon was running" }
    };
    append_agent_log(context, "stop", "stopped", message)?;
    writeln!(output, "agent: stopped")?;
    writeln!(output, "running: no")?;
    writeln!(output, "removed_stale_pid: {}", if removed_stale_pid { "yes" } else { "no" })?;
    write_agent_paths(context, output)?;
    Ok(())
}

/// Spawns the daemon child via `current_exe internal-agent-serve`.
#[cfg(unix)]
fn spawn_agent_daemon(
    socket: &Path,
    pid_file: &Path,
    require_session_monitoring: bool,
) -> Result<(), CliError> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command as StdCommand, Stdio};

    let exe = std::env::current_exe()?;
    let mut command = StdCommand::new(&exe);
    command
        .arg("internal-agent-serve")
        .arg("--socket")
        .arg(socket)
        .arg("--pid-file")
        .arg(pid_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Place the child in a fresh process group so terminal signals
        // delivered to the parent (SIGINT/SIGHUP from a foreground
        // shell) are not forwarded to the daemon. This is the
        // unsafe-free counterpart of the `setsid` call recommended by
        // the agent-daemon plan; combined with the null stdio streams
        // it is sufficient to detach the daemon from a controlling
        // terminal for both interactive and CI invocations.
        .process_group(0);
    if require_session_monitoring {
        command.arg("--require-session-monitoring");
    }
    let _child = command.spawn()?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn spawn_agent_daemon(
    socket: &Path,
    pid_file: &Path,
    require_session_monitoring: bool,
) -> Result<(), CliError> {
    use std::process::{Command as StdCommand, Stdio};

    let exe = std::env::current_exe()?;
    let mut command = StdCommand::new(&exe);
    command
        .arg("internal-agent-serve")
        .arg("--socket")
        .arg(socket)
        .arg("--pid-file")
        .arg(pid_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if require_session_monitoring {
        command.arg("--require-session-monitoring");
    }
    let _child = command.spawn()?;
    Ok(())
}

#[cfg(not(any(unix, target_os = "windows")))]
fn spawn_agent_daemon(
    _socket: &Path,
    _pid_file: &Path,
    _require_session_monitoring: bool,
) -> Result<(), CliError> {
    Err(typed_cli_error(
        locket_core::LocketError::AgentUnavailable,
        "agent daemon is only supported on Unix targets",
    ))
}

fn wait_for_agent_endpoint(
    launcher: &dyn AgentDaemonLauncher,
    endpoint: &Path,
) -> Result<Value, io::Error> {
    let deadline = Instant::now() + AGENT_START_SOCKET_WAIT;
    loop {
        match launcher.status_snapshot(endpoint) {
            Err(_) if Instant::now() < deadline => std::thread::sleep(AGENT_START_POLL_INTERVAL),
            result => return result,
        }
    }
}

/// Returns the live PID owning the pid file, if any. A pid file with a
/// dead PID is treated as stale and ignored (but is not deleted here —
/// the caller decides when to remove it).
fn read_running_pid(context: &RuntimeContext) -> Result<Option<u32>, CliError> {
    Ok(read_recorded_pid(context)?.filter(|pid| process_is_live(*pid)))
}

fn read_recorded_pid(context: &RuntimeContext) -> Result<Option<u32>, CliError> {
    #[cfg(unix)]
    let raw = owned_agent_pid(&agent_pid_path(context))?;
    #[cfg(not(unix))]
    let raw = crate::read_agent_pid(context)?;
    Ok(raw.as_deref().and_then(parse_pid))
}

pub(super) fn agent_snapshot_version(snapshot: &Value) -> &str {
    snapshot.get("agent_version").and_then(Value::as_str).unwrap_or("unknown")
}

pub(super) fn agent_version_mismatch_warning(agent_version: &str) -> Option<String> {
    let cli_version = env!("CARGO_PKG_VERSION");
    (!agent_version.is_empty() && agent_version != "unknown" && agent_version != cli_version).then(
        || format!(
            "running agent ({agent_version}) differs from CLI ({cli_version}); run `locket agent restart` to update the running daemon"
        ),
    )
}

/// Local wall-clock label for a Unix-seconds timestamp, such as
/// `2026-11-28 22:07:33 PST`.
pub fn local_time_label(unix_seconds: i64) -> String {
    #[cfg(any(unix, target_os = "windows"))]
    {
        locket_agent::local_time_label(unix_seconds)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        format!("unix {unix_seconds}")
    }
}

/// `ttl_expired at 22:07:33 (unlocked at 21:07:33 with --ttl 3600)`-style
/// text for a status `last_lock` object.
fn describe_last_lock(last_lock: &Value) -> Option<String> {
    let source = last_lock.get("source")?.as_str()?;
    let locked_at = last_lock.get("locked_at_unix")?.as_i64()?;
    Some(format!("{source} at {}{}", local_time_label(locked_at), ended_unlock(last_lock)))
}

/// ` (unlocked at 21:07:33 with --ttl 3600)` for a status `last_lock` object
/// that names the unlock it ended, or nothing.
pub fn ended_unlock(last_lock: &Value) -> String {
    match (
        last_lock.get("unlocked_at_unix").and_then(Value::as_i64),
        last_lock.get("ttl_seconds").and_then(Value::as_u64),
    ) {
        (Some(unlocked_at), Some(ttl)) => {
            format!(" (unlocked at {} with --ttl {ttl})", local_time_label(unlocked_at))
        }
        _ => String::new(),
    }
}

fn write_agent_status_snapshot(output: &mut impl Write, snapshot: &Value) -> Result<(), io::Error> {
    let lock_state = snapshot.get("lock_state").and_then(Value::as_str).unwrap_or("unknown");
    writeln!(output, "lock_state: {lock_state}")?;
    for key in ["unlock_ttl_seconds", "unlock_idle_seconds", "unlock_max_seconds"] {
        if let Some(seconds) = snapshot.get(key).and_then(Value::as_u64) {
            writeln!(output, "{key}: {seconds}")?;
        }
    }
    if let Some(until) = snapshot.get("unlocked_until_unix").and_then(Value::as_i64) {
        writeln!(output, "unlocked_until: {}", local_time_label(until))?;
    }
    if let Some(last_lock) = snapshot.get("last_lock").and_then(describe_last_lock) {
        writeln!(output, "last_lock: {last_lock}")?;
    }
    let live_grants = snapshot.get("live_grant_count").and_then(Value::as_u64).unwrap_or(0);
    writeln!(output, "live_grants: {live_grants}")?;
    let version = agent_snapshot_version(snapshot);
    writeln!(output, "agent_version: {version}")?;
    write_session_monitoring_status(
        output,
        snapshot.get("session_monitoring").and_then(Value::as_str),
    )?;
    writeln!(output, "cli_version: {}", env!("CARGO_PKG_VERSION"))?;
    if let Some(warning) = agent_version_mismatch_warning(version) {
        writeln!(output, "agent_version_mismatch: yes")?;
        writeln!(output, "warning: {warning}")?;
    }
    Ok(())
}

fn write_session_monitoring_status(
    output: &mut impl Write,
    status: Option<&str>,
) -> io::Result<()> {
    let status =
        status.unwrap_or("unavailable: this agent does not report native session monitoring");
    writeln!(output, "session_monitoring: {status}")?;
    if !status.starts_with("active:") {
        writeln!(
            output,
            "warning: automatic locking on sleep or screen lock is unavailable; use locket lock or short unlock TTLs"
        )?;
    }
    Ok(())
}

fn parse_pid(value: &str) -> Option<u32> {
    value.trim().parse::<u32>().ok()
}

#[cfg(unix)]
fn process_is_live(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    let Some(rust_pid) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    // EPERM also means a process exists. A foreign live PID is never stale.
    !matches!(rustix::process::test_kill_process(rust_pid), Err(rustix::io::Errno::SRCH))
}

#[cfg(not(any(unix, target_os = "windows")))]
const fn process_is_live(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "windows")]
fn process_is_live(pid: u32) -> bool {
    locket_platform::windows_process_is_live(pid)
}

#[cfg(unix)]
fn send_sigterm(pid: u32) -> Result<(), CliError> {
    let raw = i32::try_from(pid)
        .map_err(|_| typed_cli_error(locket_core::LocketError::AgentUnavailable, "invalid pid"))?;
    let rust_pid = rustix::process::Pid::from_raw(raw).ok_or_else(|| {
        typed_cli_error(locket_core::LocketError::AgentUnavailable, "invalid pid")
    })?;
    rustix::process::kill_process(rust_pid, rustix::process::Signal::TERM)
        .map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn request_agent_shutdown_or_signal(socket_path: &Path, pid: u32) -> Result<(), CliError> {
    request_agent_endpoint(
        socket_path,
        locket_agent::AgentMethod::Shutdown,
        serde_json::json!({ "source": "process_exit" }),
    )
    .map(|_| ())
    .or_else(|_| terminate_windows_agent(pid))
}

#[cfg(target_os = "windows")]
fn terminate_windows_agent(pid: u32) -> Result<(), CliError> {
    // Fallback for a daemon that does not answer the Shutdown RPC.
    locket_platform::terminate_windows_process(pid).map_err(CliError::from)
}

#[cfg(not(any(unix, target_os = "windows")))]
fn send_sigterm(_pid: u32) -> Result<(), CliError> {
    Err(typed_cli_error(
        locket_core::LocketError::AgentUnavailable,
        "agent daemon is only supported on Unix targets",
    ))
}

#[cfg(not(any(unix, target_os = "windows")))]
fn request_agent_shutdown_or_signal(_socket_path: &Path, pid: u32) -> Result<(), CliError> {
    send_sigterm(pid)
}

/// Connects to the local endpoint, sends a `Status` request, and parses the
/// response payload.
#[cfg(any(unix, target_os = "windows"))]
pub fn request_status_snapshot(endpoint: &Path) -> Result<Value, io::Error> {
    request_agent_endpoint(endpoint, locket_agent::AgentMethod::Status, serde_json::Value::Null)
}

/// Probes only the selected project's unlock state without starting the daemon.
/// Lock state of one vault as reported by the running agent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentVaultState {
    /// The agent holds the vault unlocked; route key work through agent RPCs.
    Unlocked,
    /// The agent is running and reports the vault locked.
    Locked,
    /// No agent is listening.
    Absent,
    /// The agent socket exists but the status request failed.
    Unavailable,
}

/// Asks the running agent, once, whether `project_id` is unlocked.
///
/// Reads metadata only; never touches the OS keychain.
pub fn probe_agent_vault(context: &RuntimeContext, project_id: &str) -> AgentVaultState {
    probe_agent_vault_and_version(context, project_id).0
}

/// [`probe_agent_vault`] for commands that would route writes through the
/// agent: refuses while an agent from another Locket version answers, since
/// an older agent lacks this CLI's write rules (for example the link-aware
/// import skip) and would apply its own. An endpoint that exists but does
/// not answer is refused too, rather than taken for an absent agent: the
/// write must not fall back to the local path beside an agent it cannot
/// identify.
pub fn probe_current_agent_vault(
    context: &RuntimeContext,
    project_id: &str,
    action: &str,
) -> Result<AgentVaultState, CliError> {
    let (state, version) = probe_agent_vault_and_version(context, project_id);
    match state {
        AgentVaultState::Unlocked | AgentVaultState::Locked => {
            require_agent_version(version.as_deref(), action)?;
        }
        AgentVaultState::Unavailable => return Err(unidentified_agent_error(action, None)),
        AgentVaultState::Absent => {}
    }
    Ok(state)
}

/// [`probe_agent_vault`] that refuses `action` when the agent answers with a
/// version other than this CLI's. An absent or unanswering agent passes:
/// the caller has its own fallback for those and must not be blocked by a
/// hung endpoint.
pub fn probe_matching_agent_vault(
    context: &RuntimeContext,
    project_id: &str,
    action: &str,
) -> Result<AgentVaultState, CliError> {
    let (state, version) = probe_agent_vault_and_version(context, project_id);
    if matches!(state, AgentVaultState::Unlocked | AgentVaultState::Locked) {
        require_agent_version(version.as_deref(), action)?;
    }
    Ok(state)
}

/// The refusal for an agent endpoint that exists but did not identify itself.
fn unidentified_agent_error(action: &str, error: Option<&io::Error>) -> CliError {
    let detail = error.map_or_else(String::new, |error| format!(" ({error})"));
    typed_cli_error(
        locket_core::LocketError::AgentUnavailable,
        format!(
            "cannot {action}: the running agent did not report its version{detail}; restart the agent first: locket agent restart"
        ),
    )
}

/// The vault state and, when the agent answered, the version it reported.
fn probe_agent_vault_and_version(
    context: &RuntimeContext,
    project_id: &str,
) -> (AgentVaultState, Option<String>) {
    // Unit tests without an explicit agent directory never probe a socket.
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return (AgentVaultState::Absent, None);
    }
    match request_project_status_snapshot(&crate::agent_socket_path(context), project_id) {
        Ok(snapshot) => {
            let version = snapshot["agent_version"].as_str().map(str::to_owned);
            let unlocked = snapshot["project_id"].as_str() == Some(project_id)
                && snapshot["lock_state"].as_str() == Some("unlocked");
            let state = if unlocked { AgentVaultState::Unlocked } else { AgentVaultState::Locked };
            (state, version)
        }
        Err(error) if agent_is_absent(&error) => (AgentVaultState::Absent, None),
        Err(_) => (AgentVaultState::Unavailable, None),
    }
}

/// Errors a status request returns when no agent is listening.
fn agent_is_absent(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused | io::ErrorKind::Unsupported
    )
}

/// Refuses `action` unless no agent is running or the running agent reports
/// this CLI's version.
///
/// Commands that rewrite `master-keys.v1.json` or OS Keychain items call this
/// first: an agent from another version may not honor the lock that
/// serializes those writes, so it could overwrite them mid-migration.
pub fn require_no_outdated_agent(context: &RuntimeContext, action: &str) -> Result<(), CliError> {
    // Unit tests without an explicit agent directory never probe a socket.
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return Ok(());
    }
    match request_status_snapshot(&crate::agent_socket_path(context)) {
        Ok(snapshot) => {
            require_agent_version(snapshot.get("agent_version").and_then(Value::as_str), action)
        }
        Err(error) if agent_is_absent(&error) => Ok(()),
        Err(error) => Err(unidentified_agent_error(action, Some(&error))),
    }
}

/// Holds the agent endpoint lease while a command rewrites Keychain items,
/// so no agent can start mid-write. Every agent since 0.3.20 takes this
/// lease for its lifetime before it binds the socket; an older agent does
/// not, which is why [`exclude_agent_startup`] also asks the running agent
/// for its version.
#[must_use = "dropping the exclusion lets an agent start"]
pub struct AgentStartupExclusion {
    #[cfg(unix)]
    _lease: Option<fs::File>,
}

/// [`require_no_outdated_agent`] that also keeps any agent from starting
/// until the returned exclusion drops. When an agent is already running it
/// holds the lease itself; the version check then decides.
pub fn exclude_agent_startup(
    context: &RuntimeContext,
    action: &str,
) -> Result<AgentStartupExclusion, CliError> {
    // Take the lease before the status check, so no agent can start between them.
    #[cfg(unix)]
    let lease = if cfg!(test) && context.agent_data_dir.is_none() {
        None
    } else {
        try_acquire_endpoint_lease(&crate::agent_socket_path(context)).ok().flatten()
    };
    require_no_outdated_agent(context, action)?;
    Ok(AgentStartupExclusion {
        #[cfg(unix)]
        _lease: lease,
    })
}

/// The CLI error for an agent's error reply. A protected write the agent
/// refused as bound to another version (`AgentVersionMismatch`) gets the
/// restart hint: an agent of another version started after this command
/// checked the running one.
pub fn agent_error_envelope_to_cli(error: &locket_agent::ErrorEnvelope) -> CliError {
    if error.error == locket_agent::AGENT_VERSION_MISMATCH {
        let cli_version = env!("CARGO_PKG_VERSION");
        return typed_cli_error(
            locket_core::LocketError::AgentUnavailable,
            format!(
                "the running agent is not this CLI's version ({cli_version}) and refused the write; restart the agent first: locket agent restart"
            ),
        );
    }
    let kind = locket_core::LocketError::from_code_name(&error.error)
        .unwrap_or(locket_core::LocketError::AgentUnavailable);
    typed_cli_error(kind, format!("{}: {}", error.error, error.message))
}

/// Refuses `action` unless `agent_version` is this CLI's version. A missing
/// version means an agent too old to report one.
fn require_agent_version(agent_version: Option<&str>, action: &str) -> Result<(), CliError> {
    let cli_version = env!("CARGO_PKG_VERSION");
    if agent_version == Some(cli_version) {
        return Ok(());
    }
    let running = agent_version.unwrap_or("an unknown version");
    Err(typed_cli_error(
        locket_core::LocketError::AgentUnavailable,
        format!(
            "cannot {action}: the running agent ({running}) differs from this CLI ({cli_version}); restart the agent first: locket agent restart"
        ),
    ))
}

pub fn request_project_status_snapshot(
    endpoint: &Path,
    project_id: &str,
) -> Result<Value, io::Error> {
    #[cfg(any(unix, target_os = "windows"))]
    {
        request_agent_endpoint(
            endpoint,
            locket_agent::AgentMethod::Status,
            serde_json::json!({"project_id": project_id}),
        )
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = (endpoint, project_id);
        Err(io::Error::new(io::ErrorKind::Unsupported, "agent transport is unavailable"))
    }
}

// Reads one bounded agent response and scrubs the wire bytes before returning.
#[cfg(any(unix, windows))]
async fn read_agent_response(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    chunk: &mut [u8],
) -> Result<locket_agent::ResponseEnvelope, io::Error> {
    use locket_agent::{DEFAULT_MAX_MESSAGE_SIZE, decode_response_frame};
    use tokio::io::AsyncReadExt;
    use zeroize::Zeroizing;

    let mut prefix = [0_u8; 4];
    stream.read_exact(&mut prefix).await?;
    let length = u32::from_le_bytes(prefix) as usize;
    if length > DEFAULT_MAX_MESSAGE_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid agent response frame"));
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(prefix.len() + length));
    frame.extend_from_slice(&prefix);
    let mut remaining = length;
    while remaining != 0 {
        let size = remaining.min(chunk.len());
        let read = stream.read(&mut chunk[..size]).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "agent closed connection without a response",
            ));
        }
        frame.extend_from_slice(&chunk[..read]);
        remaining -= read;
    }
    // Parser diagnostics can contain peer-supplied plaintext.
    decode_response_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE)
        .map(|(response, _)| response)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid agent response frame"))
}

/// Exchanges one request over the local socket or named pipe.
#[cfg(any(unix, windows))]
pub fn exchange_agent_request(
    endpoint: &Path,
    request: locket_agent::RequestEnvelope,
    timeout: Option<std::time::Duration>,
) -> Result<locket_agent::ResponseEnvelope, io::Error> {
    use locket_agent::{DEFAULT_MAX_MESSAGE_SIZE, encode_frame};
    use tokio::io::AsyncWriteExt;
    use zeroize::Zeroizing;

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let mut chunk = Zeroizing::new([0_u8; 16 * 1024]);
    let chunk = &mut chunk[..];
    let exchange = async move {
        #[cfg(unix)]
        let mut stream = tokio::net::UnixStream::connect(endpoint).await?;
        #[cfg(unix)]
        locket_agent::validate_peer_stream(&stream, locket_agent::current_process_uid(), 0)
            .map_err(io::Error::other)?;
        #[cfg(windows)]
        let mut stream = locket_agent::connect_named_pipe_client(endpoint).await?;
        let frame =
            Zeroizing::new(encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid agent request frame")
            })?);
        stream.write_all(&frame).await?;
        stream.flush().await?;
        drop(frame);
        read_agent_response(&mut stream, chunk).await
    };
    runtime.block_on(async move {
        if let Some(timeout) = timeout {
            tokio::time::timeout(timeout, exchange)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "agent response timed out"))?
        } else {
            exchange.await
        }
    })
}

#[cfg(any(unix, windows))]
fn request_agent_endpoint(
    endpoint: &Path,
    method: locket_agent::AgentMethod,
    payload: Value,
) -> Result<Value, io::Error> {
    use locket_agent::{RequestEnvelope, ResponseEnvelope};

    let request = RequestEnvelope::new("cli-request-1", method, payload);
    match exchange_agent_request(endpoint, request, Some(std::time::Duration::from_secs(5)))? {
        ResponseEnvelope::Success(success) => Ok(success.payload),
        ResponseEnvelope::Error(error) => {
            Err(io::Error::other(format!("agent error: {} ({})", error.error, error.message)))
        }
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn request_status_snapshot(_socket_path: &Path) -> Result<Value, io::Error> {
    Err(io::Error::other("agent daemon is only supported on Unix targets"))
}

#[cfg(unix)]
fn acquire_endpoint_lease_briefly(socket: &Path) -> io::Result<Option<fs::File>> {
    let deadline = Instant::now() + StdDuration::from_millis(250);
    loop {
        if let Some(lease) = try_acquire_endpoint_lease(socket)? {
            return Ok(Some(lease));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(StdDuration::from_millis(10));
    }
}

#[cfg(unix)]
fn try_acquire_endpoint_lease(socket: &Path) -> io::Result<Option<fs::File>> {
    use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
    use std::os::unix::fs::MetadataExt as _;

    // Keep the lock inode in place. Unlinking it would let a contender lock
    // a new inode while a worker still holds the original one.
    let mut path = socket.as_os_str().to_os_string();
    path.push(".lock");
    let file = fs::File::from(open(
        Path::new(&path),
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::RUSR | Mode::WUSR,
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != locket_agent::current_process_uid() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "untrusted agent lease file"));
    }
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
fn owned_agent_path(path: &Path) -> io::Result<Option<fs::Metadata>> {
    use std::os::unix::fs::MetadataExt as _;

    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.uid() == locket_agent::current_process_uid() => Ok(Some(metadata)),
        Ok(_) => {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "agent path has a foreign owner"))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn owned_agent_pid(path: &Path) -> io::Result<Option<String>> {
    match owned_agent_path(path)? {
        Some(metadata) if metadata.is_file() => match fs::read_to_string(path) {
            Ok(pid) => Ok(Some(pid)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        },
        Some(_) => {
            Err(io::Error::new(io::ErrorKind::InvalidData, "agent PID path is not a regular file"))
        }
        None => Ok(None),
    }
}

#[cfg(unix)]
async fn inspect_unix_endpoint(
    socket: &Path,
) -> Result<Option<locket_agent::PeerIdentity>, CliError> {
    use std::os::unix::fs::FileTypeExt as _;

    let Some(metadata) = owned_agent_path(socket)? else { return Ok(None) };
    if !metadata.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "agent endpoint is not a Unix socket",
        )
        .into());
    }
    let connect = tokio::net::UnixStream::connect(socket);
    match tokio::time::timeout(AGENT_START_SOCKET_WAIT, connect).await {
        Ok(Ok(stream)) => {
            locket_agent::validate_peer_stream(&stream, locket_agent::current_process_uid(), 0)
                .map(Some)
                .map_err(socket_error_to_cli)
        }
        Ok(Err(error))
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
            ) =>
        {
            Ok(None)
        }
        Ok(Err(error)) => Err(error.into()),
        Err(error) => Err(io::Error::new(io::ErrorKind::TimedOut, error).into()),
    }
}

// Callers hold the endpoint lease and have established that no listener is live.
#[cfg(unix)]
fn remove_stale_unix_endpoint(socket: &Path, pid_file: &Path) -> Result<bool, CliError> {
    let pid = owned_agent_pid(pid_file)?;
    if pid.as_deref().and_then(parse_pid).is_some_and(process_is_live) {
        return Err(
            io::Error::other("cannot clear agent files while the recorded PID is live").into()
        );
    }
    if owned_agent_path(socket)?.is_some() {
        fs::remove_file(socket)?;
    }
    if pid.is_some() {
        fs::remove_file(pid_file)?;
    }
    Ok(pid.is_some())
}

/// Daemon entry point spawned by `agent_start_command`.
///
/// Owns the Unix socket and `agent.pid` file for the duration of its
/// lifetime, accepts connections on a current-thread Tokio runtime, and
/// shuts down on `SIGTERM`/`SIGINT`. On exit it removes both the pid
/// file and the socket so the next `agent start` is unblocked.
#[cfg(unix)]
pub fn run_internal_agent_serve(
    args: &InternalAgentServeArgs,
    store_path: &Path,
    config_path: &Path,
    log_path: &Path,
) -> Result<(), CliError> {
    let args = InternalAgentServeArgs {
        socket: args.socket.clone(),
        pid_file: args.pid_file.clone(),
        require_session_monitoring: args.require_session_monitoring,
    };
    let store_path = store_path.to_path_buf();
    let config_path = config_path.to_path_buf();
    let log_path = log_path.to_path_buf();
    locket_platform::run_with_native_session_loop(move || {
        run_internal_agent_worker(&args, &store_path, &config_path, &log_path)
    })?
}

/// The daemon's `agent.log` writer for lock events: one metadata-only line
/// per event, with the lock reason and counts but no project ids or names.
/// A failed write is ignored; the `LOCK` audit row still records the lock.
#[cfg(any(unix, target_os = "windows"))]
pub fn agent_log_lock_observer(log_path: std::path::PathBuf) -> locket_agent::LockObserver {
    std::sync::Arc::new(move |event: &locket_agent::LockEvent| {
        let _ignored = crate::append_agent_log_entry(&log_path, lock_log_fields(event));
    })
}

#[cfg(any(unix, target_os = "windows"))]
fn lock_log_fields(event: &locket_agent::LockEvent) -> Value {
    let reason = event.source.as_str();
    let vaults = if event.vaults_cleared == 1 {
        "1 vault".to_owned()
    } else {
        format!("{} vaults", event.vaults_cleared)
    };
    serde_json::json!({
        "timestamp": i64::try_from(event.timestamp_unix_nanos).unwrap_or(i64::MAX),
        "action": "lock",
        "status": "locked",
        "reason": reason,
        "vaults_cleared": event.vaults_cleared,
        "grants_revoked": event.live_grants_revoked,
        "message": format!("agent locked {vaults} ({reason})"),
    })
}

#[cfg(any(unix, target_os = "windows"))]
fn purge_legacy_automation_clients_at_startup(store_path: &Path, log_path: &Path) {
    use super::legacy_automation_clients::{delete_key, purge};

    let row = match purge(store_path, delete_key) {
        Ok(counts) if counts.records == 0 && counts.keys == 0 => return,
        Ok(counts) => serde_json::json!({
            "action": "LEGACY_AUTOMATION_CLIENTS_PURGED",
            "status": "success",
            "records_removed": counts.records,
            "stored_keys_removed": counts.keys,
        }),
        Err(_) => serde_json::json!({
            "action": "LEGACY_AUTOMATION_CLIENTS_PURGE_FAILED",
            "severity": "warn",
            "status": "failed",
            "message": "retry with locket doctor --fix",
        }),
    };
    let _ignored = crate::append_agent_log_entry(log_path, row);
}

#[cfg(unix)]
fn run_internal_agent_worker(
    args: &InternalAgentServeArgs,
    store_path: &Path,
    config_path: &Path,
    log_path: &Path,
) -> Result<(), CliError> {
    // Daemon-startup ordering invariant:
    //
    // `agent_lifecycle::run_internal_agent_serve_listens_and_cleans_up_on_sigterm`
    // signals the test process with SIGTERM after observing the pid file on
    // disk. Tokio's `signal::unix::signal(SignalKind::terminate())` only
    // masks the default-terminate disposition once it has been registered,
    // so the pid file MUST NOT be written until both `term` and `intr`
    // signal handlers are installed below. Reordering the write to run
    // before the handler registration would re-introduce a race against
    // any parallel test that emits SIGTERM, allowing the test process to
    // exit instead of the daemon.
    if let Some(parent) = args.socket.parent().filter(|path| !path.as_os_str().is_empty())
        && !parent.exists()
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    let in_use = || {
        socket_error_to_cli(locket_agent::SocketServerError::AgentSocketInUse {
            path: args.socket.clone(),
        })
    };
    let _lease = try_acquire_endpoint_lease(&args.socket)?.ok_or_else(in_use)?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        if inspect_unix_endpoint(&args.socket).await?.is_some() {
            return Err(in_use());
        }
        remove_stale_unix_endpoint(&args.socket, &args.pid_file)?;
        let (listener, state) = bind_and_record(args, store_path, config_path, log_path)?;
        purge_legacy_automation_clients_at_startup(store_path, log_path);
        let sync_task = locket_agent::team_sync::spawn_team_sync_poll(state.clone());
        let expiry_task = state.spawn_unlock_expiry();
        let mut owns_pid_file = false;
        let result = serve_until_signal(
            &listener,
            state,
            &args.pid_file,
            args.require_session_monitoring,
            &mut owns_pid_file,
        )
        .await
        .map_err(CliError::Io);
        sync_task.abort();
        expiry_task.abort();
        if owns_pid_file {
            let _ignored = fs::remove_file(&args.pid_file);
        }
        let _ignored = fs::remove_file(&args.socket);
        result
    })
}

#[cfg(unix)]
fn bind_and_record(
    args: &InternalAgentServeArgs,
    store_path: &Path,
    config_path: &Path,
    log_path: &Path,
) -> Result<(tokio::net::UnixListener, locket_agent::AgentSocketState), CliError> {
    use locket_agent::{AgentSocketConfig, AgentSocketState, bind_socket_listener};

    // bind_socket_listener creates a tokio UnixListener and so must run
    // inside a runtime; the caller invokes us from within `block_on` so
    // a runtime is already on the current thread.
    let listener = bind_socket_listener(&AgentSocketConfig::new(
        args.socket.clone(),
        env!("CARGO_PKG_VERSION"),
    ))
    .map_err(socket_error_to_cli)?;
    let state = AgentSocketState::for_canonical_store(env!("CARGO_PKG_VERSION"), store_path)
        .with_user_verifier(locket_platform::default_local_user_verifier())
        .with_daemon_user_verification(true)
        .with_unlock_config_path(config_path.to_path_buf())
        .with_lock_observer(agent_log_lock_observer(log_path.to_path_buf()));
    Ok((listener, state))
}

#[cfg(unix)]
async fn serve_until_signal(
    listener: &tokio::net::UnixListener,
    state: locket_agent::AgentSocketState,
    pid_file: &Path,
    require_session_monitoring: bool,
    owns_pid_file: &mut bool,
) -> io::Result<()> {
    use locket_agent::{SessionLockSource, handle_connection};
    use tokio::signal::unix::{SignalKind, signal};

    let mut term = signal(SignalKind::terminate())?;
    let mut intr = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut observer = start_session_observer(&state, require_session_monitoring).await?;
    if let Some(parent) = pid_file.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    publish_pid_file(pid_file)?;
    *owns_pid_file = true;
    let result: io::Result<()> = async {
    loop {
        tokio::select! {
            biased;
            event = next_native_session_event(&mut observer) => {
                let result = handle_native_session_event(&state, event.map(|event| event.event)).await;
                if let (Some(observer), Some(event)) = (&observer, event) { observer.acknowledge_event(event); }
                result?;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let connection_state = state.clone();
                tokio::spawn(async move {
                    let _outcome = handle_connection(stream, connection_state).await;
                });
            }
            _ = hup.recv() => {
                state.lock_for_session_event(
                    SessionLockSource::UserSessionSwitch,
                    agent_signal_unix_nanos(),
                ).await.map_err(|error| {
                    io::Error::other(format!("failed to append LOCK audit row: {error}"))
                })?;
            }
            _ = term.recv() => {
                state.lock_for_session_event(
                    SessionLockSource::ProcessExit,
                    agent_signal_unix_nanos(),
                ).await.map_err(|error| {
                    io::Error::other(format!("failed to append LOCK audit row: {error}"))
                })?;
                break;
            }
            _ = intr.recv() => {
                state.lock_for_session_event(
                    SessionLockSource::ProcessExit,
                    agent_signal_unix_nanos(),
                ).await.map_err(|error| {
                    io::Error::other(format!("failed to append LOCK audit row: {error}"))
                })?;
                break;
            }
        }
    }
    Ok(())
    }.await;
    // Clear keys and prevent in-flight requests from unlocking again before
    // the observer drops and releases any outstanding suspend acknowledgement.
    let cleanup = lock_before_observer_shutdown(&state).await;
    drop(observer);
    result.and(cleanup)
}

/// Writes this process's PID to `pid_file` so that readers never see the
/// file empty: the PID goes into a private temporary file first, which is
/// then hard-linked into place. Like `create_new`, the link fails when
/// `pid_file` already exists.
#[cfg(unix)]
fn publish_pid_file(pid_file: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut staged = pid_file.as_os_str().to_os_string();
    staged.push(format!(".{}.tmp", std::process::id()));
    let staged = Path::new(&staged);
    if let Err(error) = fs::remove_file(staged)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error);
    }
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(staged)
        .and_then(|mut file| writeln!(file, "{}", std::process::id()))
        .and_then(|()| fs::hard_link(staged, pid_file));
    let _ignored = fs::remove_file(staged);
    written
}

#[cfg(any(unix, target_os = "windows"))]
async fn lock_before_observer_shutdown(state: &locket_agent::AgentSocketState) -> io::Result<()> {
    state
        .lock_for_native_session_event(
            locket_agent::SessionLockSource::ProcessExit,
            true,
            agent_signal_unix_nanos(),
        )
        .await
        .map(|_| ())
        .map_err(|error| io::Error::other(error.to_string()))
}

#[cfg(any(unix, target_os = "windows"))]
fn agent_signal_unix_nanos() -> i128 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |duration| {
        let max = u128::from(u64::try_from(i64::MAX).unwrap_or(0));
        let clamped = duration.as_nanos().min(max);
        i128::from(i64::try_from(clamped).unwrap_or(0))
    })
}

#[cfg(any(unix, target_os = "windows"))]
async fn handle_native_session_event(
    state: &locket_agent::AgentSocketState,
    event: Option<locket_platform::NativeSessionEvent>,
) -> io::Result<()> {
    use locket_agent::SessionLockSource;
    use locket_platform::NativeSessionEvent;
    let (source, blocked) = match event {
        Some(NativeSessionEvent::SystemSleep) => (SessionLockSource::SystemSleep, true),
        Some(NativeSessionEvent::SystemWake) => (SessionLockSource::SystemSleep, false),
        Some(NativeSessionEvent::ScreenLock) => (SessionLockSource::ScreenLock, true),
        Some(NativeSessionEvent::ScreenUnlock) => (SessionLockSource::ScreenLock, false),
        None => (SessionLockSource::UserSessionSwitch, true),
    };
    state
        .lock_for_native_session_event(source, blocked, agent_signal_unix_nanos())
        .await
        .map_err(|error| io::Error::other(format!("failed to append LOCK audit row: {error}")))?;
    if event.is_none() {
        return Err(io::Error::other("native session observer stopped; agent locked and stopped"));
    }
    Ok(())
}

#[cfg(any(unix, target_os = "windows"))]
async fn start_session_observer(
    state: &locket_agent::AgentSocketState,
    required: bool,
) -> io::Result<Option<locket_platform::SessionObserver>> {
    match locket_platform::SessionObserver::start(|| std::process::exit(1)).await {
        Ok(mut observer) => {
            // Apply the current lock/sleep state before accepting any client.
            while let Some(event) = observer.try_next_event()? {
                handle_native_session_event(state, Some(event.event)).await?;
                observer.acknowledge_event(event);
            }
            state
                .set_session_monitoring_status(format!("active: {}", observer.backend_name()))
                .await;
            Ok(Some(observer))
        }
        Err(error) => {
            state.set_session_monitoring_status(format!("unavailable: {error}")).await;
            if required { Err(error) } else { Ok(None) }
        }
    }
}

#[cfg(any(unix, target_os = "windows"))]
async fn next_native_session_event(
    observer: &mut Option<locket_platform::SessionObserver>,
) -> Option<locket_platform::NativeSessionNotification> {
    match observer {
        Some(observer) => observer.next_event().await,
        None => std::future::pending().await,
    }
}

#[cfg(target_os = "windows")]
pub fn run_internal_agent_serve(
    args: &InternalAgentServeArgs,
    store_path: &Path,
    config_path: &Path,
    log_path: &Path,
) -> Result<(), CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let result = runtime.block_on(async {
        let config = locket_agent::AgentPipeConfig::current_user(args.socket.clone())
            .map_err(|error| io::Error::other(error.to_string()))?;
        let mut listener = locket_agent::bind_named_pipe_listener(&config)?;
        purge_legacy_automation_clients_at_startup(store_path, log_path);
        let state = locket_agent::AgentSocketState::for_canonical_store(
            env!("CARGO_PKG_VERSION"),
            store_path,
        )
        .with_user_verifier(locket_platform::default_local_user_verifier())
        .with_daemon_user_verification(true)
        .with_unlock_config_path(config_path.to_path_buf())
        .with_lock_observer(agent_log_lock_observer(log_path.to_path_buf()));
        let mut observer = start_session_observer(&state, args.require_session_monitoring).await?;
        write_pid_file(&args.pid_file).map_err(|error| io::Error::other(error.to_string()))?;
        let sync_task = locket_agent::team_sync::spawn_team_sync_poll(state.clone());
        let expiry_task = state.spawn_unlock_expiry();
        let serving: io::Result<()> = async {
        loop {
            tokio::select! {
                biased;
                event = next_native_session_event(&mut observer) => {
                    let result = handle_native_session_event(&state, event.map(|event| event.event)).await;
                    if let (Some(observer), Some(event)) = (&observer, event) { observer.acknowledge_event(event); }
                    result?;
                }
                connected = listener.connect() => {
                    connected?;
                    let stream = listener;
                    listener = locket_agent::bind_named_pipe_instance(&config)?;
                    let connection_state = state.clone();
                    tokio::spawn(async move {
                        let _ignored =
                            locket_agent::handle_named_pipe_connection(stream, connection_state)
                                .await;
                    });
                }
                () = state.shutdown.notified() => break,
            }
        }
        Ok(())
        }.await;
        sync_task.abort();
        expiry_task.abort();
        let cleanup = lock_before_observer_shutdown(&state).await;
        drop(observer);
        serving.and(cleanup)
    });
    let _ignored = fs::remove_file(&args.pid_file);
    result.map_err(CliError::Io)
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn run_internal_agent_serve(
    _args: &InternalAgentServeArgs,
    _store_path: &Path,
    _config_path: &Path,
    _log_path: &Path,
) -> Result<(), CliError> {
    Err(typed_cli_error(
        locket_core::LocketError::AgentUnavailable,
        "agent daemon is only supported on Unix targets",
    ))
}

#[cfg(target_os = "windows")]
fn write_pid_file(path: &Path) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, format!("{}\n", std::process::id()))?;
    set_user_only_file_permissions(path)?;
    Ok(())
}

#[cfg(unix)]
fn socket_error_to_cli(error: locket_agent::SocketServerError) -> CliError {
    use locket_agent::SocketServerError;
    use locket_core::LocketError;

    match error {
        SocketServerError::AgentSocketInUse { path } => typed_cli_error(
            LocketError::AgentSocketInUse,
            format!("agent socket already bound: {}", path.display()),
        ),
        SocketServerError::PeerCredentialDenied { peer_uid, daemon_uid } => typed_cli_error(
            LocketError::AccessDenied,
            format!(
                "peer uid {peer_uid} does not match daemon uid {daemon_uid}; refusing cross-user connection"
            ),
        ),
        // This is a permissions failure rather than a bound-socket
        // conflict. Reuse the closest existing typed error while keeping
        // the formatted message specific enough to identify the path and
        // mode that need repair.
        SocketServerError::SocketPathTooWide { path, mode, expected } => typed_cli_error(
            LocketError::AgentSocketInUse,
            format!(
                "agent socket path {} has mode {mode:#o}; expected at most {expected:#o}",
                path.display()
            ),
        ),
        SocketServerError::Io(error) => CliError::Io(error),
    }
}

fn agent_logs_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &AgentLogsArgs,
) -> Result<(), CliError> {
    if args.lines > 10_000 {
        return Err(metadata_invalid_error("agent logs --lines is capped at 10000"));
    }
    let since = args.since.as_deref().map(parse_agent_log_since).transpose()?;
    let (lines, mut follower) = read_agent_log_lines(context, since, args.follow)?;
    if lines.is_empty() {
        if !args.follow {
            writeln!(output, "no agent logs")?;
        }
    } else {
        for line in lines.iter().skip(lines.len().saturating_sub(args.lines)) {
            writeln!(output, "{}", sanitize_agent_log_line(line))?;
        }
    }
    if args.follow {
        let path = agent_log_path(context);
        output.flush()?;
        loop {
            follower.poll(&path, output, since)?;
            std::thread::sleep(StdDuration::from_millis(AGENT_LOG_FOLLOW_SLEEP_MS));
        }
    }
    Ok(())
}

fn parse_agent_log_since(value: &str) -> Result<i64, CliError> {
    if let Ok(timestamp) = value.parse::<i64>() {
        return Ok(normalize_log_since(timestamp));
    }
    let timestamp = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| {
        metadata_invalid_error("agent logs --since must be RFC3339 UTC or Unix seconds")
    })?;
    timestamp.unix_timestamp_nanos().try_into().map_err(|_| CliError::Time)
}

const fn normalize_log_since(value: i64) -> i64 {
    if value.unsigned_abs() < 10_000_000_000 {
        value.saturating_mul(NANOS_PER_SECOND)
    } else {
        value
    }
}

fn read_agent_log_lines(
    context: &RuntimeContext,
    since: Option<i64>,
    follow: bool,
) -> Result<(Vec<String>, AgentLogFollower), CliError> {
    let mut lines = Vec::new();
    let mut follower = AgentLogFollower::default();
    let active_path = agent_log_path(context);
    for path in agent_log_paths_oldest_first(context) {
        let Some(mut file) = open_agent_log(&path)? else { continue };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if follow && path == active_path {
            let complete = bytes.iter().rposition(|&byte| byte == b'\n').map_or(0, |last| last + 1);
            follower.pending = bytes.split_off(complete);
            follower.file = Some(file);
        }
        let log_text = String::from_utf8(bytes).map_err(io::Error::other)?;
        lines.extend(
            log_text.lines().filter(|line| agent_log_line_is_since(line, since)).map(str::to_owned),
        );
    }
    Ok((lines, follower))
}

fn agent_log_line_is_since(line: &str, since: Option<i64>) -> bool {
    let Some(since) = since else {
        return true;
    };
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|value| agent_log_timestamp_nanos(value.get("timestamp")?))
        .is_some_and(|timestamp| timestamp >= since)
}

fn agent_log_timestamp_nanos(value: &Value) -> Option<i64> {
    if let Some(timestamp) = value.as_i64() {
        return Some(normalize_log_since(timestamp));
    }
    let timestamp = OffsetDateTime::parse(value.as_str()?, &Rfc3339).ok()?;
    timestamp.unix_timestamp_nanos().try_into().ok()
}

fn open_agent_log(path: &Path) -> io::Result<Option<fs::File>> {
    match fs::File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Default)]
struct AgentLogFollower {
    file: Option<fs::File>,
    pending: Vec<u8>,
}

impl AgentLogFollower {
    fn poll(&mut self, path: &Path, output: &mut impl Write, since: Option<i64>) -> io::Result<()> {
        let open_metadata = if let Some(file) = &mut self.file {
            let metadata = file.metadata()?;
            if metadata.len() < file.stream_position()? {
                file.rewind()?;
                self.pending.clear();
            }
            // Drain the open file even if the writer has already renamed it.
            write_followed_log_lines(file, &mut self.pending, output, since)?;
            Some(metadata)
        } else {
            None
        };

        let current = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if open_metadata.is_some_and(|open| same_agent_log_file(&open, &current)) {
            return Ok(());
        }
        if let Some(mut file) = open_agent_log(path)? {
            self.pending.clear();
            write_followed_log_lines(&mut file, &mut self.pending, output, since)?;
            self.file = Some(file);
        }
        Ok(())
    }
}

fn same_agent_log_file(open: &fs::Metadata, current: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        (open.dev(), open.ino()) == (current.dev(), current.ino())
    }
    #[cfg(not(unix))]
    {
        open.created().ok() == current.created().ok()
    }
}

fn write_followed_log_lines(
    file: &mut fs::File,
    pending: &mut Vec<u8>,
    output: &mut impl Write,
    since: Option<i64>,
) -> io::Result<()> {
    file.read_to_end(pending)?;
    let Some(end) = pending.iter().rposition(|&byte| byte == b'\n') else { return Ok(()) };
    for line in String::from_utf8_lossy(&pending[..=end]).lines() {
        if agent_log_line_is_since(line, since) {
            writeln!(output, "{}", sanitize_agent_log_line(line))?;
        }
    }
    pending.drain(..=end);
    output.flush()
}

#[cfg(all(test, unix))]
#[path = "agent_framing_tests.rs"]
pub(crate) mod framing_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn required_session_monitoring_rejects_unavailable_or_legacy_daemons() {
        for status in [None, Some("unavailable: no desktop"), Some("inactive")] {
            let report = super::AgentStartupReport {
                started: false,
                pid: None,
                session_monitoring: status.map(str::to_owned),
            };
            assert!(super::require_active_session_monitoring(&report).is_err());
        }
        let report = super::AgentStartupReport {
            started: false,
            pid: None,
            session_monitoring: Some("active: native session notifications".to_owned()),
        };
        assert!(super::require_active_session_monitoring(&report).is_ok());
    }

    use std::cell::Cell;
    use std::sync::Arc;

    use locket_platform::{
        KeyringMasterKeyStore, PassphraseFallbackMasterKeyStore, UnavailableLocalUserVerifier,
        UnavailablePlatformPasskeyRegistrar,
    };
    use serde_json::json;
    use tempfile::{TempDir, tempdir};

    use super::*;
    use crate::runtime::prompts::{
        EnvOrPromptPassphraseReader, StdinConfirmationReader, StdinOrPromptSecretValueReader,
        TtyRecoveryCodeReader,
    };

    #[cfg(unix)]
    #[test]
    fn agent_log_follower_drains_rotated_file_and_reads_replacement_from_start() -> io::Result<()> {
        let directory = tempdir()?;
        let path = directory.path().join("agent.log");
        let mut follower = AgentLogFollower::default();
        let mut output = Vec::new();
        follower.poll(&path, &mut output, None)?;

        fs::write(&path, b"first\n")?;
        follower.poll(&path, &mut output, None)?;
        let mut writer = fs::OpenOptions::new().append(true).open(&path)?;
        writer.write_all(b"last on old file\nabandoned fragment")?;
        fs::rename(&path, directory.path().join("agent.log.1"))?;
        follower.poll(&path, &mut output, None)?;
        assert_eq!(output, b"first\nlast on old file\n");

        fs::write(&path, b"first on replacement file, longer than the old offset\npartial ")?;
        follower.poll(&path, &mut output, None)?;
        let mut writer = fs::OpenOptions::new().append(true).open(&path)?;
        writer.write_all(b"line\n")?;
        follower.poll(&path, &mut output, None)?;
        fs::write(&path, b"truncated\n")?;
        follower.poll(&path, &mut output, None)?;
        follower.poll(&path, &mut output, None)?;
        assert_eq!(output, b"first\nlast on old file\nfirst on replacement file, longer than the old offset\npartial line\ntruncated\n");
        Ok(())
    }

    #[cfg(any(unix, target_os = "windows"))]
    #[tokio::test]
    async fn native_session_events_clear_keys_and_revoke_grants() -> io::Result<()> {
        use locket_agent::{
            AgentSocketState, GrantAction, GrantBinding, GrantRecord, UnlockEntry, UnlockMethod,
        };
        use locket_platform::NativeSessionEvent;

        for event in [
            Some(NativeSessionEvent::SystemSleep),
            Some(NativeSessionEvent::ScreenLock),
            Some(NativeSessionEvent::SystemWake),
            Some(NativeSessionEvent::ScreenUnlock),
            None,
        ] {
            let state = AgentSocketState::locked("test");
            state.unlock_cache.lock().await.insert(
                "project".to_owned(),
                UnlockEntry::new(
                    vec![7; 32],
                    0,
                    StdDuration::from_secs(30),
                    UnlockMethod::OsKeychain,
                ),
            );
            state.grants.lock().await.insert(GrantRecord {
                grant_id: "before-sleep".to_owned(),
                project_id: "project".to_owned(),
                profile_id: "profile".to_owned(),
                action: GrantAction::RunPolicy,
                confirm_dangerous: false,
                policy_name: None,
                binding: GrantBinding::new(std::process::id(), "test"),
                observed_peer_pid: None,
                observed_connection_id: None,
                issued_at_unix_nanos: 0,
                ttl_seconds: 30,
                expires_at_unix_nanos: i128::MAX,
            });
            let result = handle_native_session_event(&state, event).await;
            assert!(state.unlock_cache.lock().await.is_empty(), "{event:?} retained keys");
            assert!(state.grants.lock().await.is_empty(), "{event:?} retained a pre-event grant");
            assert_eq!(result.is_err(), event.is_none(), "observer failure must stop serving");
        }
        Ok(())
    }

    struct FakeLauncher {
        spawn_calls: Cell<usize>,
        status_ok: Cell<bool>,
        spawn_ok: bool,
    }

    impl FakeLauncher {
        const fn succeeding() -> Self {
            Self { spawn_calls: Cell::new(0), status_ok: Cell::new(true), spawn_ok: true }
        }

        const fn status_failing() -> Self {
            Self { spawn_calls: Cell::new(0), status_ok: Cell::new(false), spawn_ok: true }
        }

        fn spawn_calls(&self) -> usize {
            self.spawn_calls.get()
        }
    }

    impl AgentDaemonLauncher for FakeLauncher {
        fn spawn(&self, socket: &Path, pid_file: &Path) -> Result<(), CliError> {
            self.spawn_calls.set(self.spawn_calls.get() + 1);
            if !self.spawn_ok {
                return Err(typed_cli_error(locket_core::LocketError::AgentUnavailable, "spawn"));
            }
            if let Some(parent) = pid_file.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(pid_file, format!("{}\n", std::process::id()))?;
            #[cfg(unix)]
            fs::write(socket, b"")?;
            #[cfg(not(unix))]
            let _ = socket;
            Ok(())
        }

        fn status_snapshot(&self, _socket: &Path) -> Result<Value, io::Error> {
            if self.spawn_calls.get() > 0 && self.status_ok.get() {
                Ok(json!({ "lock_state": "locked", "agent_version": "test" }))
            } else {
                Err(io::Error::other("unreachable"))
            }
        }
    }

    fn temp_context(directory: &TempDir) -> RuntimeContext {
        RuntimeContext {
            cwd: directory.path().to_path_buf(),
            store_path: directory.path().join("store.db"),
            config_path: directory.path().join("config.toml"),
            template_dir: directory.path().join(".locket").join("templates"),
            agent_data_dir: None,
            key_store: Arc::new(KeyringMasterKeyStore::beside_store(
                &directory.path().join("store.db"),
            )),
            passphrase_store: PassphraseFallbackMasterKeyStore::new(
                directory.path().join("passphrase-fallback"),
            ),
            passphrase_reader: Arc::new(EnvOrPromptPassphraseReader),
            recovery_code_reader: Arc::new(TtyRecoveryCodeReader),
            confirmation_reader: Arc::new(StdinConfirmationReader),
            secret_value_reader: Arc::new(StdinOrPromptSecretValueReader),
            user_verifier: Arc::new(UnavailableLocalUserVerifier),
            passkey_registrar: Arc::new(UnavailablePlatformPasskeyRegistrar),
            master_key_cache: crate::runtime::context::MasterKeyCache::new(),
            preissued_grants: crate::runtime::grant_pool::PreissuedGrants::default(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn keychain_rewrites_hold_off_agent_startup() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::Builder::new().prefix("x").rand_bytes(4).tempdir()?;
        let context = RuntimeContext {
            agent_data_dir: Some(directory.path().into()),
            ..temp_context(&directory)
        };
        let socket = crate::agent_socket_path(&context);
        let exclusion = exclude_agent_startup(&context, "migrate legacy Keychain items")?;
        // `internal-agent-serve` takes this lease before it binds the socket.
        assert!(try_acquire_endpoint_lease(&socket)?.is_none(), "an agent could start mid-write");
        drop(exclusion);
        assert!(try_acquire_endpoint_lease(&socket)?.is_some());
        Ok(())
    }

    #[test]
    fn on_demand_startup_spawns_once_then_reuses_running_agent()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let context = temp_context(&directory);
        let launcher = FakeLauncher::succeeding();

        let first = ensure_agent_running_with_launcher(&context, &launcher)?;
        assert_eq!(
            first,
            AgentStartupReport {
                started: true,
                pid: Some(std::process::id()),
                session_monitoring: None
            }
        );
        assert_eq!(launcher.spawn_calls(), 1);

        let second = ensure_agent_running_with_launcher(&context, &launcher)?;
        assert_eq!(
            second,
            AgentStartupReport {
                started: false,
                pid: Some(std::process::id()),
                session_monitoring: None
            }
        );
        assert_eq!(launcher.spawn_calls(), 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn failed_status_probe_does_not_unlink_live_daemon_files()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::net::{UnixListener, UnixStream};

        let directory = tempdir()?;
        let context = temp_context(&directory);
        let socket = agent_socket_path(&context);
        let pid_file = agent_pid_path(&context);
        let _listener = UnixListener::bind(&socket)?;
        let owner = format!("{}\n", std::process::id());
        fs::write(&pid_file, &owner)?;
        let launcher = FakeLauncher::status_failing();

        assert!(ensure_agent_running_with_launcher(&context, &launcher).is_err());
        assert_eq!(launcher.spawn_calls(), 0);
        assert_eq!(fs::read_to_string(&pid_file)?, owner);
        let _connection = UnixStream::connect(&socket)?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn stop_preserves_a_live_socket_when_its_pid_file_is_stale()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::net::{UnixListener, UnixStream};

        let directory = tempdir()?;
        let context = temp_context(&directory);
        let socket = agent_socket_path(&context);
        let pid_file = agent_pid_path(&context);
        let listener = UnixListener::bind(&socket)?;
        let stale_pid = "999999999\n";
        fs::write(&pid_file, stale_pid)?;

        assert!(agent_stop_command(&context, &mut Vec::new()).is_err());
        assert_eq!(fs::read_to_string(&pid_file)?, stale_pid);
        let _connection = UnixStream::connect(&socket)?;

        // `drop` alone can leave the endpoint connectable: a process another
        // test spawns at this moment holds a copy of the listening socket
        // until its exec closes close-on-exec descriptors. A socket that was
        // bound but never listened refuses every connect, whoever holds it.
        drop(listener);
        fs::remove_file(&socket)?;
        tokio::net::UnixSocket::new_stream()?.bind(&socket)?;
        agent_stop_command(&context, &mut Vec::new())?;
        assert!(!pid_file.exists());
        assert!(!socket.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn failed_second_worker_preserves_the_existing_agent_endpoint()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::{UnixListener, UnixStream};

        let directory = tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let context = temp_context(&directory);
        let socket = agent_socket_path(&context);
        let pid_file = agent_pid_path(&context);
        let listener = UnixListener::bind(&socket)?;
        let existing_pid = format!("{}\n", std::process::id());
        fs::write(&pid_file, &existing_pid)?;
        let args = InternalAgentServeArgs { socket, pid_file, require_session_monitoring: false };

        let result = run_internal_agent_worker(
            &args,
            &context.store_path,
            &context.config_path,
            &crate::agent_log_path(&context),
        );

        assert!(matches!(
            result,
            Err(CliError::Typed { kind: locket_core::LocketError::AgentSocketInUse, .. })
        ));
        assert_eq!(fs::read_to_string(&args.pid_file)?, existing_pid);
        let _peer = UnixStream::connect(&args.socket)?;
        let _connection = listener.accept()?;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn startup_reports_pid_written_between_socket_bind_and_first_reply()
    -> Result<(), Box<dyn std::error::Error>> {
        struct LatePidLauncher(std::path::PathBuf);

        impl AgentDaemonLauncher for LatePidLauncher {
            fn spawn(&self, socket: &Path, _pid_file: &Path) -> Result<(), CliError> {
                // The daemon binds first, then initializes its observer and writes its PID.
                fs::write(socket, b"")?;
                Ok(())
            }

            fn status_snapshot(&self, _socket: &Path) -> Result<Value, io::Error> {
                fs::write(&self.0, format!("{}\n", std::process::id()))?;
                Ok(json!({"lock_state": "locked"}))
            }
        }

        let directory = tempdir()?;
        let context = temp_context(&directory);
        let report = ensure_agent_running_with_launcher(
            &context,
            &LatePidLauncher(agent_pid_path(&context)),
        )?;
        assert!(report.started);
        assert_eq!(report.pid, Some(std::process::id()));
        Ok(())
    }

    #[test]
    fn on_demand_startup_fails_closed_when_spawned_agent_is_unreachable()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let context = temp_context(&directory);
        let launcher = FakeLauncher::status_failing();

        let Err(error) = ensure_agent_running_with_launcher(&context, &launcher) else {
            return Err("unreachable agent must fail closed".into());
        };
        assert_eq!(launcher.spawn_calls(), 1);
        let CliError::Typed { kind, message } = error else {
            return Err("expected typed AgentUnavailable".into());
        };
        assert_eq!(kind, locket_core::LocketError::AgentUnavailable);
        assert!(message.contains("on-demand startup"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn on_demand_startup_tightens_agent_data_dir_to_owner_only()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempdir()?;
        let wide_dir = directory.path().join("agent-dir");
        fs::create_dir_all(&wide_dir)?;
        fs::set_permissions(&wide_dir, fs::Permissions::from_mode(0o755))?;
        let mut context = temp_context(&directory);
        context.agent_data_dir = Some(wide_dir.clone());
        let launcher = FakeLauncher::succeeding();

        ensure_agent_running_with_launcher(&context, &launcher)?;
        assert_eq!(fs::metadata(&wide_dir)?.permissions().mode() & 0o777, 0o700);
        Ok(())
    }

    /// Serves agent `Status` requests on `socket` for the rest of the
    /// process, reporting `version`, with the real agent listener and
    /// connection handler. Returns once the listener is listening.
    #[cfg(unix)]
    fn serve_agent_forever(socket: std::path::PathBuf, version: &'static str) {
        let (ready, listening) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            runtime.block_on(async move {
                let listener = locket_agent::bind_socket_listener(
                    &locket_agent::AgentSocketConfig::new(socket, version),
                )?;
                let _ignored = ready.send(());
                let state = locket_agent::AgentSocketState::locked(version);
                loop {
                    let (stream, _) = listener.accept().await?;
                    let _outcome = locket_agent::handle_connection(stream, state.clone()).await;
                }
            })
        });
        let _ignored = listening.recv();
    }

    /// Hands `agent start` a real agent listener on the socket it is given.
    #[cfg(unix)]
    struct HomeAgentLauncher {
        spawned: std::cell::RefCell<Vec<(std::path::PathBuf, std::path::PathBuf)>>,
    }

    #[cfg(unix)]
    impl AgentDaemonLauncher for HomeAgentLauncher {
        fn spawn(&self, socket: &Path, pid_file: &Path) -> Result<(), CliError> {
            self.spawned.borrow_mut().push((socket.to_path_buf(), pid_file.to_path_buf()));
            serve_agent_forever(socket.to_path_buf(), "home-agent");
            fs::write(pid_file, format!("{}\n", std::process::id()))?;
            Ok(())
        }

        fn status_snapshot(&self, socket: &Path) -> Result<Value, io::Error> {
            request_status_snapshot(socket)
        }
    }

    #[cfg(unix)]
    fn run_cli(
        context: &RuntimeContext,
        args: &[&str],
    ) -> Result<String, Box<dyn std::error::Error>> {
        use clap::Parser as _;
        let cli =
            crate::Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?;
        let mut output = Vec::new();
        crate::run_with_context(cli, context, &mut output)?;
        Ok(String::from_utf8(output)?)
    }

    /// `LOCKET_HOME=<dir> locket agent start` starts the agent on a socket
    /// under `<dir>`, and the CLI under the same `LOCKET_HOME` talks to that
    /// agent, never to a default agent that is also running. `doctor` and
    /// `status` print the home's paths, in text and JSON. Each child runs
    /// with `HOME` and the XDG directories in a sandbox.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn locket_home_agent_and_cli_share_the_home_socket_never_the_default_agent()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::PathBuf;

        const CHILD: &str = "LOCKET_CLI_HOME_AGENT_CHILD";
        const PROBE: &str = "LOCKET_CLI_HOME_AGENT_PROBE";
        const NAME: &str = "commands::agent::tests::locket_home_agent_and_cli_share_the_home_socket_never_the_default_agent";
        if let Some(mode) = std::env::var_os(CHILD) {
            if let Some(probe) = std::env::var_os(PROBE) {
                let default = locket_platform::default_data_dir().ok_or("no default data dir")?;
                fs::write(probe, default.as_os_str().as_encoded_bytes())?;
                return Ok(());
            }
            let home = PathBuf::from(std::env::var_os("LOCKET_HOME").ok_or("LOCKET_HOME unset")?);
            let context = RuntimeContext::default()?;
            let doctor = run_cli(&context, &["doctor"])?;
            match mode.to_str() {
                Some("missing") => {
                    assert!(doctor.contains("warn locket_home: home="), "{doctor}");
                    assert!(doctor.contains("did not exist"), "{doctor}");
                    return Ok(());
                }
                Some("default") => {
                    assert!(doctor.contains("side_by_side=no"), "{doctor}");
                    assert!(doctor.contains("is the default data directory"), "{doctor}");
                    assert_eq!(context.key_store.side_by_side_home(), None);
                    return Ok(());
                }
                _ => {}
            }
            let socket = home.join("agent.sock");
            assert_eq!(agent_socket_path(&context), socket);
            assert_eq!(context.key_store.side_by_side_home(), Some(home.as_path()));

            // A default agent is already running at the instance endpoint.
            let user_home = PathBuf::from(std::env::var_os("HOME").ok_or("HOME unset")?);
            let default_socket =
                crate::runtime::context::resolve_default_agent_data_dir(&user_home)
                    .join("agent.sock");
            fs::create_dir_all(default_socket.parent().ok_or("parent")?)?;
            serve_agent_forever(default_socket, "default-agent");

            let launcher = HomeAgentLauncher { spawned: std::cell::RefCell::new(Vec::new()) };
            let report = ensure_agent_running_with_launcher(&context, &launcher)?;
            assert!(report.started, "{report:?}");
            assert_eq!(
                launcher.spawned.borrow().as_slice(),
                [(socket.clone(), home.join("agent.pid"))]
            );

            let status = run_cli(&context, &["agent", "status"])?;
            assert!(status.contains("running: yes"), "{status}");
            assert!(status.contains("agent_version: home-agent"), "{status}");
            assert!(!status.contains("default-agent"), "{status}");

            let json: Value = serde_json::from_str(&run_cli(&context, &["status", "--json"])?)?;
            assert_eq!(json["agent_running"], true);
            let socket_text = socket.display().to_string();
            assert_eq!(json["locket_home"]["home"], home.display().to_string());
            assert_eq!(json["locket_home"]["store"], home.join("store.db").display().to_string());
            assert_eq!(
                json["locket_home"]["wrapped_keys"],
                home.join("master-keys.v1.json").display().to_string()
            );
            assert_eq!(json["locket_home"]["agent_socket"], socket_text);
            let text = run_cli(&context, &["status"])?;
            assert!(text.contains(&format!("locket_home_agent_socket: {socket_text}\n")), "{text}");
            let doctor = run_cli(&context, &["doctor"])?;
            assert!(
                doctor.contains(&format!("pass locket_home: home={}", home.display())),
                "{doctor}"
            );
            assert!(doctor.contains(&format!("agent_socket={socket_text}")), "{doctor}");
            let doctor_json: Value =
                serde_json::from_str(&run_cli(&context, &["doctor", "--json"])?)?;
            assert_eq!(doctor_json["locket_home"]["agent_socket"], socket_text);
            assert_eq!(doctor_json["locket_home"]["side_by_side"], true);
            return Ok(());
        }

        // Short paths: macOS limits Unix socket paths to about 104 bytes.
        let sandbox = tempfile::Builder::new().prefix("h").rand_bytes(3).tempdir()?;
        let user_home = sandbox.path().join("u");
        fs::create_dir_all(&user_home)?;
        let child = |mode: &str, locket_home: Option<&Path>, probe: Option<&Path>| {
            let mut command = std::process::Command::new(std::env::current_exe()?);
            command
                .args(["--exact", NAME, "--nocapture"])
                .current_dir(sandbox.path())
                .env(CHILD, mode)
                .env("HOME", &user_home)
                .env("XDG_DATA_HOME", user_home.join(".local/share"))
                .env("XDG_CONFIG_HOME", user_home.join(".config"))
                .env("XDG_CACHE_HOME", user_home.join(".cache"))
                .env("XDG_STATE_HOME", user_home.join(".local/state"))
                .env("XDG_RUNTIME_DIR", user_home.join("r"))
                .env_remove("LOCKET_HOME")
                .env_remove("LOCKET_AGENT_SOCKET")
                .env_remove("LOCKET_KEYRING_HOST_TEST");
            if let Some(home) = locket_home {
                command.env("LOCKET_HOME", home);
            }
            if let Some(probe) = probe {
                command.env(PROBE, probe);
            }
            let output = command.output()?;
            let transcript = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.status.success(), "{mode}: {transcript}");
            assert!(transcript.contains("1 passed"), "{mode}: {transcript}");
            Ok::<_, Box<dyn std::error::Error>>(())
        };
        let home = sandbox.path().join("n");
        fs::create_dir_all(&home)?;
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
        child("side", Some(&home), None)?;
        child("missing", Some(&sandbox.path().join("typo")), None)?;
        let probe = sandbox.path().join("p");
        child("probe", None, Some(&probe))?;
        let default_dir = PathBuf::from(fs::read_to_string(&probe)?);
        assert!(default_dir.starts_with(&user_home), "{}", default_dir.display());
        fs::create_dir_all(&default_dir)?;
        child("default", Some(&default_dir), None)?;
        Ok(())
    }
}
