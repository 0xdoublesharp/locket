//! Interactive two-step team enrollment.
#![allow(clippy::too_many_arguments, clippy::too_many_lines)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use ed25519_dalek::SigningKey;
use locket_agent::{AgentMethod, team_sync};
use locket_core::team_join::{Body, Code, DeliveryHint, GrantedProfile, InviteId, Message, phrase};
use locket_crypto::KeyBytes;
use locket_platform::LocalDevicePrivateKeyStorage;
use locket_store::Store;

use crate::commands::exec::run::agent_invoke;
use crate::commands::vault::lock::ensure_pairing_unlocked;
use crate::runtime::error::tty_required_error;
use crate::runtime::key_access::load_master_key;
use crate::runtime::prompts::prompts_disabled;
use crate::runtime::user_verification::require_user_verification;
use crate::{
    CliError, RuntimeContext, TeamInitArgs, TeamInviteArgs, TeamJoinArgs, TeamPendingArgs,
    ensure_trusted_project_root, metadata_invalid_error, now_unix_nanos, open_store,
    require_project,
};
use team_sync::pairing::{self, Attempt};

use super::{device, members, remote, sync::failure};

const POLL: Duration = Duration::from_secs(2);
const REVEAL_HINT_AFTER: Duration = Duration::from_secs(20);

fn now() -> team_sync::Result<i64> {
    now_unix_nanos()
        .map(|nanos| nanos / 1_000_000_000)
        .map_err(|_| team_sync::SyncError::Rejected("clock unavailable".into()))
}

fn interactive(context: &RuntimeContext) -> Result<(), CliError> {
    if prompts_disabled() || !context.confirmation_reader.is_interactive() {
        return Err(tty_required_error("team pairing requires an interactive terminal"));
    }
    Ok(())
}

fn ask(
    context: &RuntimeContext,
    output: &mut impl Write,
    prompt: &str,
) -> Result<String, CliError> {
    interactive(context)?;
    writeln!(output, "{prompt}")?;
    output.flush()?;
    Ok(context.confirmation_reader.read_confirmation("team pairing")?.trim().to_owned())
}

fn compare(context: &RuntimeContext, output: &mut impl Write) -> Result<bool, CliError> {
    Ok(ask(
        context,
        output,
        "Read the phrase to your teammate on a trusted call. Does it match? [y/N]",
    )?
    .eq_ignore_ascii_case("y"))
}

const PASTE_BEGIN: &str = "-----BEGIN LOCKET PAIRING-----";
const PASTE_END: &str = "-----END LOCKET PAIRING-----";

fn write_paste_block(output: &mut impl Write, message: &Message) -> Result<(), CliError> {
    let encoded = message.paste_block().map_err(failure)?;
    writeln!(output, "{PASTE_BEGIN}")?;
    for line in encoded.as_bytes().chunks(76) {
        output.write_all(line)?;
        writeln!(output)?;
    }
    writeln!(output, "{PASTE_END}")?;
    output.flush()?;
    Ok(())
}

fn paste(
    context: &RuntimeContext,
    output: &mut impl Write,
    prompt: &str,
) -> Result<Message, CliError> {
    let first = ask(context, output, prompt)?;
    read_paste(&first, || context.confirmation_reader.read_confirmation("team pairing"))
}

fn read_paste(
    first: &str,
    mut next_line: impl FnMut() -> Result<String, CliError>,
) -> Result<Message, CliError> {
    if first != PASTE_BEGIN {
        return Message::from_paste(first).map_err(failure);
    }
    let mut encoded = String::new();
    loop {
        let line = next_line()?;
        let line = line.trim();
        if line == PASTE_END {
            return Message::from_paste(&encoded).map_err(failure);
        }
        if line.is_empty()
            || encoded.len().saturating_add(line.len())
                > 2 * locket_core::team_join::MAX_MESSAGE_BYTES
        {
            return Err(metadata_invalid_error("incomplete or oversized pairing paste block"));
        }
        encoded.push_str(line);
    }
}

fn invite_id(text: &str) -> Result<InviteId, CliError> {
    HEXLOWER
        .decode(text.as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| metadata_invalid_error("use the invite ID shown by `locket team pending`"))
}

pub(super) fn invite(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &TeamInviteArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let project = resolved.config.project_id.as_str();
    let mut store = open_store(context)?;
    ensure_trusted_project_root(&store, &resolved)?;
    if args.revoke {
        let id = invite_id(&args.name)?;
        let master = load_master_key(context, project)?.0;
        let signer = owner_signer(context, &store, project)?;
        return cancel(output, &mut store, project, &id, &master, &signer, true);
    }
    interactive(context)?;
    members::validate_invitee_name(&args.name)?;
    if !pairing::can_invite(&store, project).map_err(failure)? {
        return Err(metadata_invalid_error("only the local team owner can invite teammates"));
    }
    pairing::check_invite_label_available(&store, project, &args.name, now().map_err(failure)?)
        .map_err(failure)?;
    let role = members::role_label(args.role);
    if role == "owner" {
        return Err(metadata_invalid_error(
            "team pairing can grant maintainer, developer, or read-only",
        ));
    }
    let ttl = members::invite_ttl_seconds(Some(args.expires_in.as_deref().unwrap_or("24h")))?;
    let selected = if args.profiles.is_empty() {
        vec![resolved.config.default_profile.to_string()]
    } else {
        args.profiles.clone()
    };
    let names = members::validate_invite_profiles(&store, project, &selected)?;
    let mut grants: Vec<_> = store
        .list_profiles(project)?
        .into_iter()
        .filter(|p| names.contains(&p.name))
        .map(|p| GrantedProfile { id: p.id, name: p.name, dangerous: p.dangerous })
        .collect();
    grants.sort_by(|a, b| a.id.cmp(&b.id));
    let dangerous = grants.iter().any(|p| p.dangerous);
    let delivery = pairing::delivery(&store, project).map_err(failure)?;
    let new_folder = if !args.manual && delivery.0 == DeliveryHint::Manual {
        let answer = ask(
            context,
            output,
            "Enter the shared folder path, or press Enter to exchange messages manually.",
        )?;
        if answer.is_empty() { None } else { Some(local_folder(context, Path::new(&answer))?) }
    } else {
        None
    };
    members::confirm_dangerous_profiles(context, output, &store, project, &names)?;
    let allow_automatic_dangerous = new_folder.is_some()
        && dangerous
        && ask(
            context,
            output,
            "Allow future automatic delivery of dangerous profiles through this folder? [y/N]",
        )?
        .eq_ignore_ascii_case("y");
    ensure_pairing_unlocked(context, &store, project)?;
    let (id, encoded_code) = if let Some(minutes) = agent_invite_minutes(ttl) {
        create_invite_via_agent(
            context,
            output,
            project,
            &args.name,
            role,
            &grants,
            minutes,
            dangerous,
            new_folder.as_deref(),
            args.manual,
            allow_automatic_dangerous,
        )?
    } else {
        create_invite_locally(
            context,
            &mut store,
            &resolved,
            args,
            role,
            &names,
            grants,
            delivery,
            new_folder,
            allow_automatic_dangerous,
            ttl,
        )?
    };
    writeln!(
        output,
        "Send this code to {}. From the project directory they run `locket team join <code>`.",
        args.name
    )?;
    writeln!(output, "{encoded_code}")?;
    writeln!(
        output,
        "Invite {}. Resume with `locket team pending {}`.",
        pairing::id_text(&id),
        pairing::id_text(&id)
    )?;
    output.flush()?;
    let master = load_master_key(context, project)?.0;
    review(context, output, &mut store, project, &id, &master, None, true)
}

#[derive(serde::Deserialize)]
struct CreatedInviteReply {
    code: String,
    id: String,
}

const fn agent_invite_minutes(ttl_seconds: u64) -> Option<i64> {
    if !ttl_seconds.is_multiple_of(60) {
        return None;
    }
    let minutes = ttl_seconds / 60;
    if minutes >= 5 && minutes <= 43_200 { Some(minutes.cast_signed()) } else { None }
}

#[allow(clippy::too_many_arguments)]
fn create_invite_via_agent(
    context: &RuntimeContext,
    output: &mut impl Write,
    project: &str,
    label: &str,
    role: &str,
    grants: &[GrantedProfile],
    expires_in_minutes: i64,
    confirm_dangerous: bool,
    folder: Option<&Path>,
    manual: bool,
    allow_automatic_dangerous: bool,
) -> Result<(InviteId, String), CliError> {
    writeln!(output, "Approve this team invite in the local verification prompt.")?;
    output.flush()?;
    let profile_ids: Vec<&str> = grants.iter().map(|grant| grant.id.as_str()).collect();
    let created: CreatedInviteReply = agent_invoke(
        context,
        AgentMethod::CreateJoinInvite,
        &serde_json::json!({
            "project_id": project,
            "label": label,
            "role": role,
            "profile_ids": profile_ids,
            "expires_in_minutes": expires_in_minutes,
            "confirm_dangerous": confirm_dangerous,
            "folder": folder,
            "manual": manual,
            "allow_automatic_dangerous": allow_automatic_dangerous,
        }),
        "create team invite",
    )?;
    let id = invite_id(&created.id)?;
    Ok((id, created.code))
}

#[allow(clippy::too_many_arguments)]
fn create_invite_locally(
    context: &RuntimeContext,
    store: &mut Store,
    resolved: &crate::ResolvedProject,
    args: &TeamInviteArgs,
    role: &str,
    names: &[String],
    grants: Vec<GrantedProfile>,
    mut delivery: (DeliveryHint, Option<PathBuf>),
    new_folder: Option<PathBuf>,
    allow_automatic_dangerous: bool,
    ttl: u64,
) -> Result<(InviteId, String), CliError> {
    let project = resolved.config.project_id.as_str();
    require_user_verification(
        context,
        "team invite",
        format!(
            "invite {} to Locket project {} as {} with profiles {} (expires in {})",
            locket_core::team_join::display_name(&args.name),
            locket_core::team_join::display_name(&resolved.config.name),
            role,
            names.join(", "),
            invite_expiry_label(ttl),
        ),
    )?;
    let local = device::ensure_pairing_device(context, store, resolved)?;
    let identity = team_sync::identity(&local).map_err(failure)?;
    if store.get_team_by_project(project)?.is_none() {
        members::team_init_command(
            context,
            &mut std::io::sink(),
            &TeamInitArgs { name: resolved.config.name.clone() },
        )?;
    }
    let master = load_master_key(context, project)?.0;
    team_sync::initialize_owner(store, project, &identity, now().map_err(failure)?)
        .map_err(failure)?;
    let key_root = device::device_private_key_root(context)?;
    if let Some(folder) = new_folder {
        team_sync::configure_folder(store, project, &folder, &key_root, allow_automatic_dangerous)
            .map_err(failure)?;
        delivery = (DeliveryHint::Folder, Some(folder));
    }
    let now = now_unix_nanos()? / 1_000_000_000;
    let expires =
        now.checked_add(i64::try_from(ttl).map_err(|_| CliError::Time)?).ok_or(CliError::Time)?;
    if args.manual && delivery.0 == DeliveryHint::Folder {
        delivery.0 = DeliveryHint::Manual;
    }
    let code = pairing::create_invite(
        store,
        project,
        &master,
        &args.name,
        role,
        grants,
        delivery.0,
        args.manual,
        &key_root,
        expires,
        now,
    )
    .map_err(failure)?;
    let id = code.ctx.invite_id;
    let encoded = code.encode().map_err(failure)?;
    Ok((id, encoded))
}

fn invite_expiry_label(mut seconds: u64) -> String {
    let mut parts = Vec::new();
    for (unit, size) in [("hour", 3600), ("minute", 60), ("second", 1)] {
        let count = seconds / size;
        if count > 0 {
            let suffix = if count == 1 { "" } else { "s" };
            parts.push(format!("{count} {unit}{suffix}"));
            seconds %= size;
        }
    }
    parts.join(" ")
}

fn owner_signer(
    context: &RuntimeContext,
    store: &Store,
    project: &str,
) -> Result<SigningKey, CliError> {
    let local = store
        .get_active_local_device(project)?
        .ok_or_else(|| metadata_invalid_error("local owner device is missing"))?;
    let wrapped = device::build_device_private_key_storage(context, project)?;
    Ok(SigningKey::from_bytes(&*wrapped.for_signing().load(&local.fingerprint)?))
}

pub(super) fn pending(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &TeamPendingArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let project = resolved.config.project_id.as_str();
    let mut store = open_store(context)?;
    ensure_trusted_project_root(&store, &resolved)?;
    if store.join_invites(project)?.is_empty() {
        writeln!(output, "No team pairing invites.")?;
        return Ok(());
    }
    if let Some(text) = &args.invite_id {
        let id = invite_id(text)?;
        let row = store
            .join_invite(project, &id)?
            .ok_or_else(|| metadata_invalid_error("unknown team invite"))?;
        if !args.reject
            && matches!(row.status.as_str(), "open" | "bound")
            && (row.manual || row.approval.is_none())
            && row.expires >= now().map_err(failure)?
        {
            interactive(context)?;
        }
        let master = load_master_key(context, project)?.0;
        if args.reject {
            let signer = owner_signer(context, &store, project)?;
            return cancel(output, &mut store, project, &id, &master, &signer, false);
        }
        if args.manual && !row.manual {
            return Err(metadata_invalid_error(
                "this owner invite uses its configured shared folder",
            ));
        }
        return review(
            context,
            output,
            &mut store,
            project,
            &id,
            &master,
            args.package.as_deref(),
            false,
        );
    }
    let master = load_master_key(context, project)?.0;
    pairing::poll_owner(&mut store, project, &master, now, None).map_err(failure)?;
    let mut pending = Vec::new();
    for row in store.join_invites(project)? {
        let info =
            pairing::inspect_invite(&store, project, &row.id, &master, now().map_err(failure)?)
                .map_err(failure)?;
        writeln!(output, "{}  {}  {}", info.id, info.label, info.state)?;
        if let Some(error) = &info.last_error {
            writeln!(output, "  {error}")?;
        }
        if let Some(fingerprint) = info.fingerprint {
            writeln!(output, "  Bound request {fingerprint}")?;
            pending.push(row.id);
        }
        if let Ok(requests) = pairing::other_requests(&store, project, &row.id) {
            for fingerprint in requests {
                writeln!(output, "  Additional request {fingerprint}")?;
            }
        }
    }
    if pending.len() == 1 && !prompts_disabled() && context.confirmation_reader.is_interactive() {
        review(context, output, &mut store, project, &pending[0], &master, None, false)?;
    } else if !pending.is_empty() {
        writeln!(output, "Review an invite with `locket team pending <invite-id>`.")?;
    }
    Ok(())
}

fn cancel(
    output: &mut impl Write,
    store: &mut Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    signer: &SigningKey,
    revoke: bool,
) -> Result<(), CliError> {
    let row = store
        .join_invite(project, id)?
        .ok_or_else(|| metadata_invalid_error("unknown team invite"))?;
    let msg =
        pairing::reject_invite(store, project, id, master, signer, revoke, now().map_err(failure)?)
            .map_err(failure)?;
    if row.manual {
        writeln!(output, "Send this cancellation to the joiner.")?;
        write_paste_block(output, &msg)?;
    } else {
        pairing::poll_owner(store, project, master, now, None).map_err(failure)?;
    }
    writeln!(output, "Invite {} canceled.", pairing::id_text(id))?;
    Ok(())
}

fn review(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    package: Option<&Path>,
    wait: bool,
) -> Result<(), CliError> {
    let signer = owner_signer(context, store, project)?;
    let mut info;
    let mut printed_wait_request = false;
    loop {
        pairing::poll_owner(store, project, master, now, None).map_err(failure)?;
        info = pairing::inspect_invite(store, project, id, master, now().map_err(failure)?)
            .map_err(failure)?;
        match info.state.as_str() {
            "open" if info.manual => {
                let msg = paste(context, output, "Paste the joiner's signed request.")?;
                if !matches!(msg.body, Body::Request(_))
                    || !pairing::receive(store, project, id, master, &signer, &msg, now, None)
                        .map_err(failure)?
                {
                    return Err(metadata_invalid_error("request does not match this open invite"));
                }
            }
            "open" if wait && info.last_error.is_none() => {
                if !printed_wait_request {
                    writeln!(
                        output,
                        "Waiting for {}'s request (press Ctrl-C to stop; resume with `locket team pending {}`).",
                        info.label, info.id
                    )?;
                    output.flush()?;
                    printed_wait_request = true;
                }
                std::thread::sleep(POLL);
            }
            "bound" => break,
            _ => return finish_owner(context, output, store, project, id, master, &info, package),
        }
    }
    if info.manual {
        let reveal =
            pairing::reveal_message(store, project, id, master, &signer).map_err(failure)?;
        writeln!(output, "Send this signed reveal to the joiner.")?;
        write_paste_block(output, &reveal)?;
    }
    if !info.approved {
        let (Some(transcript), Some(reason)) = (info.transcript_hash, info.reason.as_deref())
        else {
            return Err(metadata_invalid_error("no bound pairing request"));
        };
        let teammate = crate::runtime::prompts::display_text(&info.label, 120);
        writeln!(output, "Teammate: {teammate}")?;
        if let Some(prefix) = info.fingerprint.as_deref().and_then(|fp| fp.get(..12)) {
            writeln!(output, "Device: {prefix}")?;
        }
        writeln!(output, "{reason}")?;
        if !compare(context, output)? {
            return cancel(output, store, project, id, master, &signer, false);
        }
        ensure_pairing_unlocked(context, store, project)?;
        writeln!(output, "Approve this phrase and grant in the local verification prompt.")?;
        output.flush()?;
        let _: serde_json::Value = agent_invoke(
            context,
            AgentMethod::ApproveJoin,
            &serde_json::json!({
                "project_id": project, "invite_id":id, "transcript_hash":transcript,
            }),
            "approve team join",
        )?;
    }
    let mut printed_wait_confirm = false;
    loop {
        pairing::poll_owner(store, project, master, now, None).map_err(failure)?;
        info = pairing::inspect_invite(store, project, id, master, now().map_err(failure)?)
            .map_err(failure)?;
        if info.state != "bound" {
            return finish_owner(context, output, store, project, id, master, &info, package);
        }
        if info.manual {
            let msg =
                paste(context, output, "Paste the joiner's signed confirmation or rejection.")?;
            if !matches!(msg.body, Body::Confirm(_) | Body::Reject(_))
                || !pairing::receive(store, project, id, master, &signer, &msg, now, None)
                    .map_err(failure)?
            {
                return Err(metadata_invalid_error("decision does not match the bound transcript"));
            }
        } else if wait && info.last_error.is_none() {
            if !printed_wait_confirm {
                writeln!(
                    output,
                    "Waiting for {} to confirm the phrase (press Ctrl-C to stop; resume with `locket team pending {}`).",
                    info.label, info.id
                )?;
                output.flush()?;
                printed_wait_confirm = true;
            }
            std::thread::sleep(POLL);
        } else {
            return finish_owner(context, output, store, project, id, master, &info, package);
        }
    }
}

fn finish_owner(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    info: &pairing::InviteSummary,
    file: Option<&Path>,
) -> Result<(), CliError> {
    if info.state != "used" {
        writeln!(output, "Invite {} is {}.", info.id, info.state)?;
        if let Some(error) = &info.last_error {
            writeln!(output, "{error}")?;
        }
        return Ok(());
    }
    let hint = pairing::delivery(store, project).map_err(failure)?.0;
    let default_path = context.cwd.join(format!("team-join-{}.lkpkg", info.id));
    if let Some(path) = file.or_else(|| info.manual.then_some(default_path.as_path())) {
        let bytes = pairing::package_for_invite(store, project, id).map_err(failure)?;
        if !team_sync::read_package_file(path).is_ok_and(|existing| existing == bytes) {
            let mut options = fs::OpenOptions::new();
            options.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut package = options.open(path)?;
            package.write_all(&bytes)?;
            package.sync_all()?;
        }
        writeln!(
            output,
            "Send {} to the joiner. They run `locket team join --package <file>`.",
            path.display()
        )?;
    }
    if hint != DeliveryHint::Manual {
        team_sync::flush_pairing_outbox_with_master(store, project, id, Some(master))
            .map_err(failure)?;
    }
    writeln!(output, "Added {} to the team.", info.label)?;
    Ok(())
}

fn local_folder(context: &RuntimeContext, path: &Path) -> Result<PathBuf, CliError> {
    let path = if path.is_absolute() { path.to_owned() } else { context.cwd.join(path) };
    pairing::confirmed_folder(
        &path,
        &context.store_path,
        &device::device_private_key_root(context)?,
    )
    .map_err(failure)
}

fn join_folder(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &TeamJoinArgs,
    saved: Option<&Attempt>,
    code: &Code,
) -> Result<Option<PathBuf>, CliError> {
    if let Some(attempt) = saved {
        if (args.manual && attempt.folder.is_some())
            || args
                .folder
                .as_deref()
                .map(|path| local_folder(context, path))
                .transpose()?
                .is_some_and(|path| Some(&path) != attempt.folder.as_ref())
        {
            let saved_location = attempt.folder.as_ref().map_or_else(
                || "manual pairing".to_owned(),
                |folder| format!("the saved folder {}", folder.display()),
            );
            return Err(metadata_invalid_error(format!(
                "resume this invite with {saved_location}. To start over, run `locket team join --abandon` and ask the owner for a new code"
            )));
        }
        return Ok(attempt.folder.clone());
    }
    if code.ctx.delivery_hint.requires_manual() {
        if args.folder.is_some() {
            return Err(metadata_invalid_error("this join uses manual pairing"));
        }
        return Ok(None);
    }
    let path = if let Some(path) = &args.folder {
        path.clone()
    } else {
        PathBuf::from(ask(context, output, "Enter your local path to the shared folder.")?)
    };
    if path.as_os_str().is_empty() {
        return Err(metadata_invalid_error("a shared folder path is required"));
    }
    Ok(Some(local_folder(context, &path)?))
}

pub(super) fn join(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &TeamJoinArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let project = resolved.config.project_id.as_str();
    let supplied = args
        .target
        .as_deref()
        .map(|path| {
            let text = path
                .to_str()
                .ok_or_else(|| metadata_invalid_error("pairing code must be UTF-8"))?;
            Code::decode(text).map_err(failure)
        })
        .transpose()?;
    if supplied.as_ref().is_some_and(|code| code.ctx.project_id != project) {
        return Err(metadata_invalid_error("invite belongs to a different project"));
    }
    let read_only = if context.store_path.try_exists()? {
        Some(Store::open_read_only(&context.store_path)?)
    } else {
        None
    };
    if let Some(store) = &read_only
        && store.get_project(project)?.is_some()
    {
        ensure_trusted_project_root(store, &resolved)?;
    }
    let saved = read_only
        .as_ref()
        .map(|store| pairing::load_attempt(store, project))
        .transpose()
        .map_err(failure)?
        .flatten();
    if args.abandon {
        if let Some(attempt) = saved {
            let mut store = open_store(context)?;
            pairing::expire_or_abandon(&mut store, &attempt, now().map_err(failure)?, true)
                .map_err(failure)?;
            writeln!(output, "Pairing attempt closed.")?;
        } else {
            writeln!(output, "No saved team join.")?;
        }
        return Ok(());
    }
    let code =
        supplied.as_ref().or_else(|| saved.as_ref().map(|attempt| &attempt.code)).ok_or_else(
            || metadata_invalid_error("no saved team join; use `locket team join <code>`"),
        )?;
    if saved.is_none() && args.manual && !code.ctx.delivery_hint.requires_manual() {
        return Err(metadata_invalid_error(
            "this invite uses a shared folder, not manual pairing. Re-run `locket team join <code>` (or pass `--folder <path>`), or ask the owner to issue a `--manual` invite",
        ));
    }
    let checked_at = now().map_err(failure)?;
    if let Some(store) = &read_only {
        pairing::check_join_preflight(store, project, code, checked_at).map_err(failure)?;
    } else if checked_at > code.ctx.expires {
        return Err(metadata_invalid_error("team invite expired"));
    }
    if let Some(attempt) = &saved
        && (checked_at >= code.ctx.cutoff()
            || (checked_at > code.ctx.expires && attempt.approval.is_none()))
    {
        let mut store = open_store(context)?;
        check_deadline(&mut store, attempt)?;
    }
    if saved.as_ref().is_none_or(|attempt| attempt.approval.is_none()) {
        interactive(context)?;
    }
    let folder = join_folder(context, output, args, saved.as_ref(), code)?;
    drop(read_only);
    let mut store = open_store(context)?;
    pairing::check_join_preflight(&store, project, code, now().map_err(failure)?)
        .map_err(failure)?;
    let local = device::ensure_pairing_device(context, &mut store, &resolved)?;
    let identity = team_sync::identity(&local).map_err(failure)?;
    let master = load_master_key(context, project)?.0;
    let storage = device::build_device_private_key_storage(context, project)?;
    let sealing = storage.load(&local.id)?;
    let signer = SigningKey::from_bytes(&*storage.for_signing().load(&local.fingerprint)?);
    let attempt = pairing::begin_join(
        &mut store,
        project,
        code,
        &identity,
        &master,
        folder.as_deref(),
        now().map_err(failure)?,
    )
    .map_err(failure)?;
    let newly_approved = attempt.approval.is_none();
    if newly_approved
        && !join_phrase(context, output, &mut store, &attempt, &master, &sealing, &signer)?
    {
        return Ok(());
    }
    let attempt = pairing::load_attempt(&store, project)
        .map_err(failure)?
        .ok_or_else(|| metadata_invalid_error("pairing attempt closed"))?;
    wait_for_package(context, output, &mut store, args, &attempt, &master, &sealing, newly_approved)
}

fn check_deadline(store: &mut Store, attempt: &Attempt) -> Result<(), CliError> {
    if pairing::expire_or_abandon(store, attempt, now().map_err(failure)?, false)
        .map_err(failure)?
    {
        return Err(metadata_invalid_error(if attempt.approval.is_some() {
            "no valid package from the owner arrived"
        } else {
            "team invite expired"
        }));
    }
    Ok(())
}

fn send_join_request(
    output: &mut impl Write,
    attempt: &Attempt,
    signer: &SigningKey,
) -> Result<Option<Instant>, CliError> {
    let req = Message::sign(Body::Request(attempt.request.clone()), signer).map_err(failure)?;
    if let Some(folder) = &attempt.folder {
        pairing::put_message(folder, &req, None).map_err(failure)?;
        writeln!(output, "Wrote the .lkreq request to {}.", folder.display())?;
        writeln!(output, "Waiting for the owner. You can resume with `locket team join`.")?;
        output.flush()?;
        Ok(Some(Instant::now()))
    } else {
        writeln!(output, "Send this signed request to the owner.")?;
        write_paste_block(output, &req)?;
        Ok(None)
    }
}

fn join_phrase(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    attempt: &Attempt,
    master: &KeyBytes,
    sealing: &KeyBytes,
    signer: &SigningKey,
) -> Result<bool, CliError> {
    let id = &attempt.code.ctx.invite_id;
    let mut waiting_since = send_join_request(output, attempt, signer)?;
    loop {
        check_deadline(store, attempt)?;
        let messages = if let Some(folder) = &attempt.folder {
            pairing::folder_messages(folder, id).map_err(failure)?
        } else {
            vec![paste(context, output, "Paste the owner's signed reveal or cancellation.")?]
        };
        for message in &messages {
            if pairing::stop_on_owner_reject(
                store,
                attempt,
                master,
                message,
                now().map_err(failure)?,
            )
            .map_err(failure)?
            {
                writeln!(output, "The owner canceled this invite.")?;
                return Ok(false);
            }
        }
        for message in &messages {
            let Some(peer) =
                pairing::read_reveal(store, attempt, message, sealing, now().map_err(failure)?)
                    .map_err(failure)?
            else {
                continue;
            };
            let ctx = &attempt.code.ctx;
            let profiles = ctx
                .profiles
                .iter()
                .map(GrantedProfile::prompt_label)
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                output,
                "Project {} ({}), team {}, owner {}, role {}, profiles {}.",
                peer.names.project_name,
                ctx.project_id,
                peer.names.team_name,
                peer.names.owner_label,
                ctx.role,
                profiles
            )?;
            writeln!(output, "Phrase: {}", phrase(&peer.transcript).map_err(failure)?)?;
            let phrase_matches = compare(context, output)?;
            let dangerous = ctx.profiles.iter().any(|p| p.dangerous);
            let dangerous_consent = phrase_matches
                && dangerous
                && ask(
                    context,
                    output,
                    "This grant includes dangerous profiles. Type 'allow dangerous profiles' to continue.",
                )? == "allow dangerous profiles";
            let yes = phrase_matches && (!dangerous || dangerous_consent);
            let decision = pairing::decide(
                store,
                attempt,
                message,
                master,
                sealing,
                signer,
                yes,
                dangerous_consent,
                now().map_err(failure)?,
            )
            .map_err(failure)?;
            if !yes {
                send_decision(output, attempt, &decision)?;
                writeln!(output, "Pairing rejected.")?;
            }
            return Ok(yes);
        }
        if let Some(folder) = &attempt.folder {
            if waiting_since.is_some_and(|started| started.elapsed() >= REVEAL_HINT_AFTER) {
                writeln!(
                    output,
                    "Still watching {}. Check that both machines are using the same synced folder and that the owner's agent is unlocked.",
                    folder.display()
                )?;
                output.flush()?;
                waiting_since = None;
            }
            std::thread::sleep(POLL);
        } else {
            writeln!(output, "The pasted message could not be verified for this invite.")?;
        }
    }
}

fn send_decision(
    output: &mut impl Write,
    attempt: &Attempt,
    decision: &Message,
) -> Result<(), CliError> {
    if let Some(folder) = &attempt.folder {
        pairing::put_message(folder, decision, Some(&attempt.request.device)).map_err(failure)?;
    } else {
        writeln!(output, "Send this signed decision to the owner.")?;
        write_paste_block(output, decision)?;
    }
    Ok(())
}

fn wait_for_package(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    args: &TeamJoinArgs,
    attempt: &Attempt,
    master: &KeyBytes,
    sealing: &KeyBytes,
    newly_approved: bool,
) -> Result<(), CliError> {
    let ctx = &attempt.code.ctx;
    let (_, decision) = attempt
        .approval
        .as_ref()
        .ok_or_else(|| metadata_invalid_error("local phrase approval required"))?;
    check_deadline(store, attempt)?;
    // A saved confirmation is replayed byte-for-byte. With an explicit manual package
    // the owner has already received it, so no paste step is necessary on that resume.
    if newly_approved || attempt.folder.is_some() || args.package.is_none() {
        send_decision(output, attempt, decision)?;
    }
    let fetch_remote = args.remote
        && matches!(ctx.delivery_hint, DeliveryHint::S3 { .. } | DeliveryHint::WebDav { .. });
    if attempt.folder.is_none() && args.package.is_none() && !fetch_remote {
        if args.manual
            && !newly_approved
            && context.confirmation_reader.is_interactive()
            && !prompts_disabled()
        {
            let first = ask(
                context,
                output,
                "Paste a signed owner cancellation, or press Enter to resume later.",
            )?;
            if !first.is_empty() {
                let message = read_paste(&first, || {
                    context.confirmation_reader.read_confirmation("team pairing")
                })?;
                if pairing::stop_on_owner_reject(
                    store,
                    attempt,
                    master,
                    &message,
                    now().map_err(failure)?,
                )
                .map_err(failure)?
                {
                    writeln!(output, "The owner canceled this invite.")?;
                    return Ok(());
                }
                return Err(metadata_invalid_error(
                    "cancellation could not be verified for this invite",
                ));
            }
        }
        if matches!(ctx.delivery_hint, DeliveryHint::S3 { .. } | DeliveryHint::WebDav { .. }) {
            writeln!(
                output,
                "When the owner finalizes, fetch the first package with `locket team join --remote` (with read credentials in the environment) or `locket team join --package <file>`."
            )?;
        } else {
            writeln!(
                output,
                "When the owner sends the encrypted first package, run `locket team join --package <file>`."
            )?;
        }
        return Ok(());
    }
    let mut printed_waiting_pkg = false;
    loop {
        check_deadline(store, attempt)?;
        if let Some(folder) = &attempt.folder {
            for message in pairing::folder_messages(folder, &ctx.invite_id).map_err(failure)? {
                if pairing::stop_on_owner_reject(
                    store,
                    attempt,
                    master,
                    &message,
                    now().map_err(failure)?,
                )
                .map_err(failure)?
                {
                    writeln!(output, "The owner canceled this invite.")?;
                    return Ok(());
                }
            }
        }
        let at = now().map_err(failure)?;
        let bytes = if let Some(path) = &args.package {
            pairing::select_package(
                [team_sync::read_package_file(path)],
                attempt,
                sealing,
                at,
                true,
            )
        } else if let Some(folder) = &attempt.folder {
            let config =
                team_sync::TransportConfig::Folder { path: folder.to_string_lossy().into_owned() };
            let candidates = team_sync::list_and_read_join_packages_for_recipient(
                &config,
                None,
                &attempt.request.device.fingerprint,
            )
            .map_err(failure)?;
            pairing::select_package(
                candidates.map(|row| row.map(|(_, bytes)| bytes)),
                attempt,
                sealing,
                at,
                false,
            )
        } else if fetch_remote {
            let candidates = remote_hint_join_packages(
                store,
                &ctx.project_id,
                master,
                &ctx.delivery_hint,
                &attempt.request.device.fingerprint,
            )?;
            pairing::select_package(
                candidates.map(|row| row.map(|(_, bytes)| bytes)),
                attempt,
                sealing,
                at,
                false,
            )
        } else {
            return Err(metadata_invalid_error("first package file required"));
        }
        .map_err(failure)?;
        if let Some(bytes) = bytes {
            let result = pairing::apply_join(
                store,
                &ctx.project_id,
                &bytes,
                master,
                sealing,
                args.allow_dangerous,
                &device::device_private_key_root(context)?,
                now,
            )
            .map_err(failure)?;
            writeln!(output, "Joined the team. {}", serde_json::to_string(&result)?)?;
            show_remote_hint(output, &ctx.delivery_hint)?;
            return Ok(());
        }
        if !printed_waiting_pkg {
            writeln!(
                output,
                "Waiting for the owner's first package (press Ctrl-C to stop; resume with `locket team join{}`).",
                if fetch_remote { " --remote" } else { "" }
            )?;
            output.flush()?;
            printed_waiting_pkg = true;
        }
        std::thread::sleep(POLL);
    }
}

fn remote_hint_join_packages(
    store: &Store,
    project: &str,
    master: &KeyBytes,
    hint: &DeliveryHint,
    recipient_fingerprint: &str,
) -> Result<team_sync::JoinPackages, CliError> {
    if team_sync::has_configured_transport(store, project).map_err(failure)? {
        return team_sync::list_and_read_configured_join_packages_for_recipient(
            store,
            project,
            Some(master),
            recipient_fingerprint,
        )
        .map_err(failure);
    }
    let config = match hint {
        DeliveryHint::S3 { bucket, region, prefix, endpoint, path_style } => {
            team_sync::TransportConfig::S3 {
                bucket: bucket.clone(),
                region: region.clone(),
                prefix: prefix.clone(),
                endpoint: endpoint.clone(),
                path_style: *path_style,
                credential_mode: team_sync::CredentialMode::Env,
            }
        }
        DeliveryHint::WebDav { url } => {
            let has_secret = remote::env_value(remote::WEBDAV_SECRET)?.is_some();
            let username = std::env::var("LOCKET_WEBDAV_USERNAME")
                .ok()
                .filter(|value| !value.trim().is_empty());
            let (auth_kind, credential_mode) = if !has_secret {
                (team_sync::WebDavAuthKind::None, team_sync::CredentialMode::None)
            } else if username.is_some() {
                (team_sync::WebDavAuthKind::Basic, team_sync::CredentialMode::Env)
            } else {
                (team_sync::WebDavAuthKind::Bearer, team_sync::CredentialMode::Env)
            };
            team_sync::TransportConfig::WebDav {
                url: url.clone(),
                auth_kind,
                username,
                credential_mode,
            }
        }
        DeliveryHint::Manual | DeliveryHint::Folder => {
            return Err(metadata_invalid_error(
                "this invite does not specify an S3 or WebDAV remote backend",
            ));
        }
    };
    team_sync::list_and_read_join_packages_for_recipient(&config, None, recipient_fingerprint)
        .map_err(failure)
}

fn show_remote_hint(output: &mut impl Write, hint: &DeliveryHint) -> Result<(), CliError> {
    match hint {
        DeliveryHint::S3 { bucket, region, prefix, endpoint, path_style } => {
            writeln!(
                output,
                "Verified S3 delivery. Bucket {bucket}, region {region}, prefix {prefix}."
            )?;
            if let Some(endpoint) = endpoint {
                writeln!(output, "Endpoint {endpoint}.")?;
            }
            if *path_style {
                writeln!(output, "Use path-style addressing.")?;
            }
        }
        DeliveryHint::WebDav { url } => writeln!(output, "Verified WebDAV delivery at {url}.")?,
        _ => return Ok(()),
    }
    writeln!(
        output,
        "Use `locket team remote set` with your read credentials for future updates."
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use locket_core::team_join::{Context, Decision};

    #[test]
    fn folder_invite_rejects_manual_without_saving_an_attempt()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context =
            crate::tests::init_project_in(&crate::tests::test_context(&directory), "app")?;
        let project_id = require_project(&context)?.config.project_id.into_string();
        let code = Code::new(
            Context {
                v: 1,
                project_id: project_id.clone(),
                team_id: "team".to_owned(),
                invite_id: [1; 16],
                owner_fingerprint: "ab".repeat(32),
                expires: now()? + 3600,
                delivery_hint: DeliveryHint::Folder,
                role: "developer".to_owned(),
                profiles: vec![GrantedProfile {
                    id: "profile".to_owned(),
                    name: "dev".to_owned(),
                    dangerous: false,
                }],
            },
            &[2; 32],
        )?
        .encode()?;
        let cli = crate::Cli::try_parse_from(["locket", "team", "join", &code, "--manual"])?;
        let Some(crate::Command::Team { command: crate::TeamCommand::Join(args) }) = cli.command
        else {
            return Err("expected Team Join command".into());
        };
        let mut output = Vec::new();
        let error = crate::runtime::prompts::with_prompts_disabled(true, || {
            join(&context, &mut output, &args)
        })
        .err()
        .ok_or("manual pairing unexpectedly accepted a folder invite")?;
        assert_eq!(error.locket_kind(), Some(locket_core::LocketError::MetadataInvalid));
        assert!(error.to_string().contains("this invite uses a shared folder"), "{error}");
        assert_eq!(output, [] as [u8; 0]);
        let store = Store::open_read_only(&context.store_path)?;
        assert!(pairing::load_attempt(&store, &project_id)?.is_none());
        Ok(())
    }

    #[test]
    fn manual_paste_blocks_fit_terminal_line_limits_and_round_trip()
    -> Result<(), Box<dyn std::error::Error>> {
        let message = Message::sign(
            Body::Confirm(Decision {
                project_id: "project".into(),
                invite_id: [5; 16],
                transcript_hash: [2; 32],
            }),
            &SigningKey::from_bytes(&[1; 32]),
        )?;
        let mut content = Vec::new();
        write_paste_block(&mut content, &message)?;
        let content = String::from_utf8(content)?;
        let mut lines = content.lines();
        let first = lines.next().ok_or("missing paste header")?;
        assert!(content.lines().all(|line| line.len() <= 76));
        assert_eq!(read_paste(first, || Ok(lines.next().unwrap_or_default().into()))?, message);
        assert!(read_paste(first, || Ok(String::new())).is_err());
        Ok(())
    }

    #[test]
    fn team_join_accepts_remote_without_owner_for_two_step_resume()
    -> Result<(), Box<dyn std::error::Error>> {
        let cli = crate::Cli::try_parse_from(["locket", "team", "join", "--remote"])?;
        let Some(crate::Command::Team { command: crate::TeamCommand::Join(args) }) = cli.command
        else {
            return Err("expected Team Join command".into());
        };
        assert!(args.remote);
        assert!(args.owner.is_none());
        assert!(args.target.is_none());
        Ok(())
    }
}
