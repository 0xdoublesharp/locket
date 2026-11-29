// Thin wrappers around the desktop's typed Tauri commands. Each exposes
// a promise-typed result so callers can branch on success vs typed error
// without juggling Tauri's invoke() exceptions.

import { invoke, isTauri } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  DesktopProjectContext,
  DesktopFilePickerOptions,
  DesktopMcpConfigSnippet,
  DiscoverSecretsRequest,
  DiscoveredSecretWire,
  ProjectListRequest,
  ProjectSummaryWire,
  DesktopImportEnvRequest,
  DesktopImportEnvResponse,
  DesktopLinkSecretRequest,
  DesktopLinkSecretResponse,
  DesktopUnlinkSecretRequest,
  DesktopUnlinkSecretResponse,
  DesktopListSharedUsagesRequest,
  DesktopListSharedUsagesResponse,
  DesktopListDuplicatesRequest,
  DesktopListDuplicatesResponse,
  DesktopCreateProfileRequest,
  DesktopCreateProfileResponse,
  DesktopDeleteSecretRequest,
  DesktopDeleteSecretResponse,
  DesktopCopySecretToSharedRequest,
  DesktopCopySecretToSharedResponse,
  DesktopDetectCommandsRequest,
  DetectedCommandRow,
  DesktopSavePolicyRequest,
  UnlockRequest,
} from './types';

import type {
  AgentClientError,
  AgentConfigSettings,
  AgentStatus,
  AgentStatusEvent,
  BackupActionResponse,
  ExportBundleRequest,
  ImportBundleRequest,
  ListDeviceMembersRequest,
  ListDeviceMembersResponse,
  ListAuditRequest,
  ListAuditResponse,
  ListPoliciesRequest,
  ListPoliciesResponse,
  ListVersionsRequest,
  ListVersionsResponse,
  ListRuntimeSessionsRequest,
  ListRuntimeSessionsResponse,
  ListSecretsRequest,
  ListSecretsResponse,
  PolicyDoctorRequest,
  PolicyDoctorResponse,
  PrepareExecRequest,
  PrepareExecResponse,
  ReadConfigRequest,
  RecoveryRotateRequest,
  RegisterCommandPoliciesRequest,
  ResolveRequest,
  ResolveResponse,
  SetActiveProfileRequest,
  SetActiveProfileResponse,
  RevealRequest,
  RevealResponse,
  ScanRequest,
  ScanResponse,
  WriteConfigRequest,
  WriteConfigResponse,
  VerifyAuditRequest,
  VerifyAuditResponse,
  VerifyBundleRequest,
  VerifyBundleResponse,
} from './types';

export type AgentStatusResult =
  { ok: true; status: AgentStatus } | { ok: false; error: AgentClientError };

export type AgentResult<T> = { ok: true; value: T } | { ok: false; error: AgentClientError };

const browserParams =
  import.meta.env.DEV && typeof window !== 'undefined' && !isTauri()
    ? new URLSearchParams(window.location?.search)
    : null;
export const previewParams = browserParams?.get('preview') === '1' ? browserParams : null;
const previewRuntime =
  import.meta.env.DEV && previewParams
    ? import('../preview/mockRuntime').then(({ createMockRuntime }) =>
        createMockRuntime(previewParams),
      )
    : null;

export function desktopActionsAvailable(): boolean {
  return isTauri() || previewRuntime !== null;
}

const AGENT_STATUS_EVENT = 'agent-status';
const AGENT_STATUS_ERROR_EVENT = 'agent-status-error';
const AGENT_STATUS_DISCONNECTED_EVENT = 'agent-status-disconnected';

function tauriUnavailableError(): Extract<AgentClientError, { kind: 'unavailable' }> {
  return {
    kind: 'unavailable',
    reason: 'desktop shell not running inside a Tauri webview',
    display_reason: 'The local agent is unavailable.',
    next_action: 'Run locket agent start, then retry.',
    socket_path: '',
  };
}

/**
 * Issue a single `Status` request to the agent.
 *
 * Returns a typed `AgentClientError` for every failure mode — connection,
 * protocol, or agent-side rejection. Outside a Tauri webview (e.g. a
 * plain `vite preview` shell) returns an `unavailable` result so the UI
 * can render a sensible fallback banner instead of crashing.
 */
export async function fetchStatus(): Promise<AgentStatusResult> {
  const result = await callTyped<AgentStatus>('agent_status', {});
  return result.ok ? { ok: true, status: result.value } : result;
}

/**
 * Optional handlers passed to {@link subscribeStatus}.
 *
 * - `onStatus`: receives only `kind === 'status'` events. Heartbeats
 *   are filtered out so callers do not re-render on idle keepalives.
 * - `onHeartbeat`: receives every event (status or heartbeat). Used by
 *   the connection-health badge to update the "last seen" timestamp
 *   without spamming the rest of the UI.
 * - `onDisconnected`: fires once whenever the underlying socket closes.
 *   The Tauri loop reconnects automatically so callers should treat
 *   this as a hint to mark the connection as stale.
 */
export interface SubscribeStatusOptions {
  onHeartbeat?: (event: AgentStatusEvent) => void;
  onDisconnected?: () => void;
}

export async function subscribeStatus(
  onStatus: (event: AgentStatusEvent) => void,
  onError: (error: AgentClientError) => void,
  options: SubscribeStatusOptions = {},
): Promise<AgentResult<UnlistenFn>> {
  if (previewRuntime) {
    return { ok: true, value: () => {} };
  }
  if (!isTauri()) {
    return {
      ok: false,
      error: tauriUnavailableError(),
    };
  }

  const listeners: UnlistenFn[] = [];
  const cleanup = (): void => {
    for (const unlisten of listeners.splice(0)) {
      unlisten();
    }
  };

  try {
    listeners.push(
      await listen<AgentStatusEvent>(AGENT_STATUS_EVENT, (event) => {
        handleStatusEvent(event.payload, onStatus, options.onHeartbeat);
      }),
    );
    listeners.push(
      await listen<unknown>(AGENT_STATUS_ERROR_EVENT, (event) => {
        onError(normalizeError(event.payload));
      }),
    );
    listeners.push(
      await listen<unknown>(AGENT_STATUS_DISCONNECTED_EVENT, () => {
        options.onDisconnected?.();
      }),
    );
    await invoke<void>('agent_subscribe_status');
  } catch (raw) {
    cleanup();
    return { ok: false, error: normalizeError(raw) };
  }

  return {
    ok: true,
    value: cleanup,
  };
}

/**
 * Pure dispatcher that splits a raw status frame into the live state
 * callback and the heartbeat keepalive callback. Heartbeats never reach
 * `onStatus` so the Vue store doesn't re-render on idle frames.
 *
 * Exported for unit tests so the heartbeat-filter behavior is pinned
 * without spinning up a Tauri listener.
 */
export function handleStatusEvent(
  event: AgentStatusEvent,
  onStatus: (event: AgentStatusEvent) => void,
  onHeartbeat?: (event: AgentStatusEvent) => void,
): void {
  onHeartbeat?.(event);
  if (event.kind !== 'heartbeat') {
    onStatus(event);
  }
}

function normalizeError(raw: unknown): AgentClientError {
  if (raw && typeof raw === 'object' && 'kind' in raw) {
    const fields = raw as Record<string, unknown>;
    const stringField = (key: string, fallback = ''): string => {
      const value = fields[key];
      return typeof value === 'string' ? value : fallback;
    };
    if (raw.kind === 'unavailable') {
      const fallback = tauriUnavailableError();
      return {
        kind: 'unavailable',
        reason: stringField('reason', fallback.reason),
        display_reason: stringField('display_reason', fallback.display_reason),
        next_action: stringField('next_action', fallback.next_action),
        socket_path: stringField('socket_path'),
      };
    }
    if (raw.kind === 'rejected' && typeof fields.code === 'string') {
      return {
        kind: 'rejected',
        code: fields.code,
        message: stringField('message'),
        display_reason: stringField('display_reason'),
        next_action: stringField('next_action'),
        retryable: fields.retryable === true,
      };
    }
    if (raw.kind === 'protocol' && typeof fields.reason === 'string') {
      return { kind: 'protocol', reason: fields.reason };
    }
  }
  return {
    kind: 'protocol',
    reason: typeof raw === 'string' ? raw : 'unknown agent error',
  };
}

async function callTyped<T>(
  command: string,
  args: Record<string, unknown>,
): Promise<AgentResult<T>> {
  if (!desktopActionsAvailable()) {
    return { ok: false, error: tauriUnavailableError() };
  }
  try {
    if (previewRuntime) {
      const mockInvoke = await previewRuntime;
      return { ok: true, value: (await mockInvoke(command, args)) as T };
    }
    return { ok: true, value: await invoke<T>(command, args) };
  } catch (raw) {
    return { ok: false, error: normalizeError(raw) };
  }
}

export async function reveal(request: RevealRequest): Promise<AgentResult<RevealResponse>> {
  return callTyped<RevealResponse>('agent_reveal', { request });
}

export async function lockVault(): Promise<AgentResult<void>> {
  return callTyped<void>('agent_lock', {});
}

export async function scan(request: ScanRequest): Promise<AgentResult<ScanResponse>> {
  return callTyped<ScanResponse>('agent_scan', { request });
}

export async function resolveReference(
  request: ResolveRequest,
): Promise<AgentResult<ResolveResponse>> {
  return callTyped<ResolveResponse>('agent_resolve', { request });
}

export async function prepareExec(
  request: PrepareExecRequest,
): Promise<AgentResult<PrepareExecResponse>> {
  return callTyped<PrepareExecResponse>('agent_prepare_exec', { request });
}

export async function policyDoctor(
  request: PolicyDoctorRequest,
): Promise<AgentResult<PolicyDoctorResponse>> {
  return callTyped<PolicyDoctorResponse>('agent_policy_doctor', { request });
}

export async function exportBundle(
  request: ExportBundleRequest,
): Promise<AgentResult<BackupActionResponse>> {
  return callTyped<BackupActionResponse>('agent_export_bundle', { request });
}

export async function importBundle(
  request: ImportBundleRequest,
): Promise<AgentResult<BackupActionResponse>> {
  return callTyped<BackupActionResponse>('agent_import_bundle', { request });
}

export async function verifyBundle(
  request: VerifyBundleRequest,
): Promise<AgentResult<VerifyBundleResponse>> {
  return callTyped<VerifyBundleResponse>('agent_verify_bundle', { request });
}

export async function recoveryRotate(
  request: RecoveryRotateRequest,
): Promise<AgentResult<BackupActionResponse>> {
  return callTyped<BackupActionResponse>('agent_recovery_rotate', { request });
}

export async function listRuntimeSessions(
  request: ListRuntimeSessionsRequest,
): Promise<AgentResult<ListRuntimeSessionsResponse>> {
  return callTyped<ListRuntimeSessionsResponse>('agent_list_runtime_sessions', { request });
}

export async function listPolicies(
  request: ListPoliciesRequest,
): Promise<AgentResult<ListPoliciesResponse>> {
  return callTyped<ListPoliciesResponse>('agent_list_policies', { request });
}

/**
 * Replace the agent's in-memory snapshot for a project. The desktop
 * policy editor calls this for create / edit / delete operations; the
 * agent appends the metadata-only `POLICY_UPDATE` audit row server-side.
 */
export async function registerCommandPolicies(
  request: RegisterCommandPoliciesRequest,
): Promise<AgentResult<void>> {
  return callTyped<void>('agent_register_command_policies', { request });
}

/**
 * Switch the active project profile. The agent enforces dangerous-
 * profile gating via the typed `confirmation` field; the desktop
 * surfaces a typed-confirmation modal before forwarding it.
 */
export async function setActiveProfile(
  request: SetActiveProfileRequest,
): Promise<AgentResult<SetActiveProfileResponse>> {
  return callTyped<SetActiveProfileResponse>('agent_set_active_profile', { request });
}

export async function listDeviceMembers(
  request: ListDeviceMembersRequest,
): Promise<AgentResult<ListDeviceMembersResponse>> {
  return callTyped<ListDeviceMembersResponse>('agent_list_device_members', { request });
}

export async function listSecrets(
  request: ListSecretsRequest,
): Promise<AgentResult<ListSecretsResponse>> {
  return callTyped<ListSecretsResponse>('agent_list_secrets', { request });
}

/**
 * Wire shape for the `agent_set_secret` and `agent_rotate_secret`
 * Tauri commands. The desktop forwards a plaintext value through a
 * single Tauri invoke; the agent's `SetSecret` handler validates the
 * live grant, encrypts the value, and never echoes it back.
 */
export interface SetSecretRequest {
  project_id: string;
  profile_id: string;
  secret_name: string;
  value: string;
  source?: string;
  grace_until?: number;
  grant_id?: string;
  store_path?: string;
  confirm_dangerous_profile?: string;
}

export interface SetSecretResponse {
  action: string;
  secret_id: string;
  version: number;
  source: string;
}

export async function setSecret(
  request: SetSecretRequest,
): Promise<AgentResult<SetSecretResponse>> {
  return callTyped<SetSecretResponse>('agent_set_secret', { request });
}

export async function rotateSecret(
  request: SetSecretRequest,
): Promise<AgentResult<SetSecretResponse>> {
  return callTyped<SetSecretResponse>('agent_rotate_secret', { request });
}

export async function readConfig(
  request: ReadConfigRequest,
): Promise<AgentResult<AgentConfigSettings>> {
  return callTyped<AgentConfigSettings>('agent_read_config', { request });
}

export async function writeConfig(
  request: WriteConfigRequest,
): Promise<AgentResult<WriteConfigResponse>> {
  return callTyped<WriteConfigResponse>('agent_write_config', { request });
}

export async function listAudit(
  request: ListAuditRequest,
): Promise<AgentResult<ListAuditResponse>> {
  return callTyped<ListAuditResponse>('agent_list_audit', { request });
}

export async function verifyAudit(
  request: VerifyAuditRequest,
): Promise<AgentResult<VerifyAuditResponse>> {
  return callTyped<VerifyAuditResponse>('agent_verify_audit', { request });
}

export async function listVersions(
  request: ListVersionsRequest,
): Promise<AgentResult<ListVersionsResponse>> {
  return callTyped<ListVersionsResponse>('agent_list_versions', { request });
}

/**
 * Wire shape for the `agent_copy_secret` Tauri command. The desktop
 * shell calls the agent's `Copy` RPC, writes the returned value to the
 * clipboard, and schedules a TTL-bound clear; the webview only sees
 * the metadata-only outcome.
 */
export interface CopySecretRequest {
  secret_name: string;
  profile_id: string;
  project_id?: string;
  store_path?: string;
  grant_id?: string;
  confirm_dangerous_profile?: string;
}

export type CopySecretResponse =
  { kind: 'copied'; ttl_seconds: number } | { kind: 'unsupported'; unsupported_reason: string };

export async function copySecret(
  request: CopySecretRequest,
): Promise<AgentResult<CopySecretResponse>> {
  return callTyped<CopySecretResponse>('agent_copy_secret', { request });
}

export function desktopGetLaunchAtLogin(): Promise<AgentResult<boolean>> {
  return callTyped('desktop_get_launch_at_login', {});
}

export function desktopSetLaunchAtLogin(enabled: boolean): Promise<AgentResult<boolean>> {
  return callTyped('desktop_set_launch_at_login', { enabled });
}

export function desktopPickDirectory(title?: string): Promise<AgentResult<string | null>> {
  return callTyped('desktop_pick_directory', title === undefined ? {} : { title });
}

export function desktopPickFile(
  options: DesktopFilePickerOptions = {},
): Promise<AgentResult<string | null>> {
  return callTyped('desktop_pick_file', { ...options });
}

export function desktopCopyTextPlain(text: string): Promise<AgentResult<void>> {
  return callTyped('desktop_copy_text_plain', { text });
}

export function desktopMcpConfigSnippet(): Promise<AgentResult<DesktopMcpConfigSnippet>> {
  return callTyped('desktop_mcp_config_snippet', {});
}

export function discoverSecrets(
  request: DiscoverSecretsRequest,
): Promise<AgentResult<DiscoveredSecretWire[]>> {
  return callTyped('agent_discover_secrets', { request });
}

export function listProjects(
  request: ProjectListRequest,
): Promise<AgentResult<ProjectSummaryWire[]>> {
  return callTyped('agent_list_projects', { request });
}

export async function desktopListProjects(): Promise<AgentResult<DesktopProjectContext[]>> {
  return callTyped('desktop_list_projects', {});
}
export async function desktopOpenProject(request: {
  path: string;
}): Promise<AgentResult<DesktopProjectContext>> {
  return callTyped('desktop_open_project', { request });
}
export async function desktopOpenSharedVault(request?: {
  project_id?: string;
}): Promise<AgentResult<DesktopProjectContext>> {
  return callTyped('desktop_open_shared_vault', request ? { request } : {});
}
export async function desktopInspectProjectFolder(request: {
  path: string;
}): Promise<AgentResult<import('./types').DesktopFolderInspection>> {
  return callTyped('desktop_inspect_project_folder', { request });
}
export async function desktopInitializeProject(request: {
  path: string;
}): Promise<AgentResult<DesktopProjectContext>> {
  return callTyped('desktop_initialize_project', { request });
}
export async function desktopImportEnv(
  request: DesktopImportEnvRequest,
): Promise<AgentResult<DesktopImportEnvResponse>> {
  return callTyped('desktop_import_env', { request });
}
export async function desktopStartAgent(request: {
  project_id?: string;
}): Promise<AgentResult<void>> {
  return callTyped('desktop_start_agent', { request });
}
export async function desktopRunPolicy(request: {
  project_id: string;
  policy_name: string;
}): Promise<AgentResult<{ launched: boolean; command: string }>> {
  return callTyped('desktop_run_policy', { request });
}
export async function desktopScanProject(request: {
  project_id: string;
}): Promise<AgentResult<{ launched: boolean; command: string }>> {
  return callTyped('desktop_scan_project', { request });
}
export function desktopCreateProfile(
  request: DesktopCreateProfileRequest,
): Promise<AgentResult<DesktopCreateProfileResponse>> {
  return callTyped('desktop_create_profile', { request });
}
export function desktopDeleteSecret(
  request: DesktopDeleteSecretRequest,
): Promise<AgentResult<DesktopDeleteSecretResponse>> {
  return callTyped('desktop_delete_secret', { request });
}
export function desktopCopySecretToShared(
  request: DesktopCopySecretToSharedRequest,
): Promise<AgentResult<DesktopCopySecretToSharedResponse>> {
  return callTyped('desktop_copy_secret_to_shared', { request });
}
export function linkSecret(
  request: DesktopLinkSecretRequest,
): Promise<AgentResult<DesktopLinkSecretResponse>> {
  return callTyped('desktop_link_secret', { request });
}
export function unlinkSecret(
  request: DesktopUnlinkSecretRequest,
): Promise<AgentResult<DesktopUnlinkSecretResponse>> {
  return callTyped('desktop_unlink_secret', { request });
}
export function listSharedUsages(
  request: DesktopListSharedUsagesRequest,
): Promise<AgentResult<DesktopListSharedUsagesResponse>> {
  return callTyped('desktop_list_shared_usages', { request });
}
export function listDuplicates(
  request: DesktopListDuplicatesRequest = {},
): Promise<AgentResult<DesktopListDuplicatesResponse>> {
  return callTyped('desktop_list_duplicates', { request });
}
export function desktopDetectCommands(
  request: DesktopDetectCommandsRequest,
): Promise<AgentResult<DetectedCommandRow[]>> {
  return callTyped('desktop_detect_commands', { request });
}
export async function desktopSavePolicy(
  request: DesktopSavePolicyRequest,
): Promise<AgentResult<void>> {
  return callTyped('desktop_save_policy', { request });
}
export async function unlockVault(request: UnlockRequest): Promise<AgentResult<void>> {
  return callTyped('agent_unlock', { request });
}
export function actionError(error: AgentClientError): string {
  if (error.kind === 'unavailable')
    return `${error.display_reason} ${error.next_action} Desktop actions require the Locket desktop app.`;
  if (error.kind === 'rejected')
    return `${error.display_reason || error.message || error.code} (${error.code}). ${error.next_action || 'Check this project and environment access, then retry.'}`;
  return `${error.reason.replace(/\.+$/, '')}. Fix the reported issue, then retry.`;
}

export async function desktopVariableReadiness(request: {
  project_id: string;
  policy_name?: string;
}): Promise<AgentResult<import('./types').VariableReadinessResponse>> {
  return callTyped('desktop_variable_readiness', { request });
}
export async function desktopTeamSyncStatus(request: {
  project_id: string;
}): Promise<AgentResult<import('./types').TeamSyncStatus>> {
  return callTyped('desktop_team_sync_status', { request });
}
export async function desktopTeamSyncConfigure(request: {
  project_id: string;
  folder?: string;
  transport?: import('./types').TeamSyncTransportInput;
  allow_dangerous: boolean;
  confirm_dangerous_profile?: string;
}): Promise<AgentResult<import('./types').TeamSyncStatus>> {
  return callTyped('desktop_team_sync_configure', { request });
}
export async function desktopTeamSyncTestRemote(request: {
  project_id: string;
  transport?: import('./types').TeamSyncTransportInput;
  confirm_dangerous_profile?: string;
}): Promise<AgentResult<import('./types').TeamSyncTestResult>> {
  return callTyped('desktop_team_sync_test_remote', { request });
}
export async function desktopTeamSyncClear(request: {
  project_id: string;
  confirm_dangerous_profile?: string;
}): Promise<AgentResult<import('./types').TeamSyncStatus>> {
  return callTyped('desktop_team_sync_clear', { request });
}
export async function desktopTeamSyncNow(request: {
  project_id: string;
  confirm_dangerous_profile?: string;
}): Promise<AgentResult<import('./types').TeamSyncStatus>> {
  return callTyped('desktop_team_sync_now', { request });
}

export async function desktopTeamSyncRenameProfile(
  request: import('./types').TeamSyncRenameProfileRequest,
): Promise<AgentResult<import('./types').TeamSyncStatus>> {
  return callTyped('desktop_team_sync_rename_profile', { request });
}
export async function desktopTeamSyncPreserveOverride(
  request: import('./types').TeamSyncPreserveOverrideRequest,
): Promise<AgentResult<import('./types').TeamSyncStatus>> {
  return callTyped('desktop_team_sync_preserve_override', { request });
}

export function desktopTeamJoinList(request: {
  project_id: string;
}): Promise<AgentResult<import('../team/join').JoinInvites>> {
  return callTyped('desktop_team_join_list', { request });
}

export function desktopTeamJoinInvite(
  request: import('../team/join').CreateJoinInvite,
): Promise<AgentResult<import('../team/join').CreatedJoinInvite>> {
  return callTyped('desktop_team_join_invite', { request });
}

export function desktopTeamJoinApprove(request: {
  project_id: string;
  invite_id: string;
  transcript_hash: number[];
}): Promise<AgentResult<void>> {
  return callTyped('desktop_team_join_approve', { request });
}

export function desktopTeamJoinCancel(request: {
  project_id: string;
  invite_id: string;
  action: 'reject' | 'revoke';
}): Promise<AgentResult<{ cancellation: string | null }>> {
  return callTyped('desktop_team_join_cancel', { request });
}
