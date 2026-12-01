import { createRequire } from 'node:module';
import type * as vscode from 'vscode';

import { AgentClient, AgentClientError, StatusEvent } from './agentClient';
import {
  StatusBarPlan,
  connectingStatusBarPlan,
  heartbeatTooltipPlan,
  reconnectDelayMs,
  statusEventBarPlan,
  statusPayloadBarPlan,
  unavailableStatusBarPlan,
} from './statusBarModel';

const WINDOWS_STATUS_POLL_INTERVAL_MS = 1000;

export function registerLocketStatusBar(agentClient: AgentClient, onReconnect?: () => void): vscode.Disposable {
  const vscodeApi = loadVscodeApi();
  const item = vscodeApi.window.createStatusBarItem(
    'locket.status',
    vscodeApi.StatusBarAlignment.Left,
    100,
  );
  item.name = 'Locket Agent Status';
  item.command = 'locket.revealSecret';
  const controller = new LocketStatusBarController(agentClient, {
    showItem: () => item.show(),
    apply: (plan) => applyPlanTo(vscodeApi, item, plan),
    setTimeout: (handler, ms) => globalThis.setTimeout(handler, ms),
    clearTimeout: (handle) => {
      // The host abstraction stores the handle as `unknown` so tests
      // can swap in numeric handles; cast here at the boundary with
      // the real Node API.
      globalThis.clearTimeout(handle as ReturnType<typeof globalThis.setTimeout>);
    },
    disposeItem: () => item.dispose(),
    onReconnect,
  });
  controller.start();
  return controller;
}

export interface StatusBarHost {
  readonly showItem: () => void;
  readonly apply: (plan: StatusBarPlan) => void;
  readonly setTimeout: (handler: () => void, ms: number) => unknown;
  readonly clearTimeout: (handle: unknown) => void;
  readonly disposeItem: () => void;
  readonly onReconnect?: () => void;
}

/// The Windows agent pipe handles only unary requests, so the status bar
/// polls there and subscribes to the status stream on Unix. Both paths
/// retry a failed connection with exponential backoff.
export class LocketStatusBarController implements vscode.Disposable {
  private stream: { dispose: () => void } | undefined;
  private disposed = false;
  private reconnectAttempts = 0;
  private refreshHandle: unknown;
  private currentPlan: StatusBarPlan = connectingStatusBarPlan();

  public constructor(
    private readonly agentClient: AgentClient,
    private readonly host: StatusBarHost,
    private readonly platform: NodeJS.Platform = process.platform,
  ) {}

  public start(): void {
    this.applyPlan(connectingStatusBarPlan());
    this.host.showItem();
    this.refresh();
  }

  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    if (this.refreshHandle !== undefined) {
      this.host.clearTimeout(this.refreshHandle);
      this.refreshHandle = undefined;
    }
    this.stream?.dispose();
    this.stream = undefined;
    if (this.platform !== 'win32') {
      void this.agentClient.invoke('CancelSubscription', {}).catch(() => undefined);
    }
    this.host.disposeItem();
  }

  private refresh(): void {
    if (this.disposed) {
      return;
    }
    if (this.platform === 'win32') {
      this.pollStatus();
      return;
    }
    this.subscribe();
  }

  private pollStatus(): void {
    this.agentClient.status()
      .then((status) => {
        if (this.disposed) {
          return;
        }
        this.markConnected();
        this.applyPlan(statusPayloadBarPlan(status));
        this.scheduleRefresh(WINDOWS_STATUS_POLL_INTERVAL_MS);
      })
      .catch((error: unknown) => this.onStatusError(toAgentClientError(error)));
  }

  private subscribe(): void {
    this.agentClient
      .subscribeStatus(
        (event) => this.onEvent(event),
        (error) => this.onStatusError(error),
      )
      .then((stream) => {
        if (this.disposed) {
          stream.dispose();
          return;
        }
        this.stream = stream;
      })
      .catch((error: unknown) => this.onStatusError(toAgentClientError(error)));
  }

  private onEvent(event: StatusEvent): void {
    if (this.disposed) {
      return;
    }
    // A connected socket can close before the agent sends any status.
    this.markConnected();
    const next = statusEventBarPlan(event);
    if (
      event.kind === 'heartbeat' &&
      this.currentPlan.text === next.text &&
      this.currentPlan.background === next.background
    ) {
      // Refresh the live countdown and "last seen" tooltip without
      // recomputing an unchanged badge.
      this.applyPlan(heartbeatTooltipPlan(this.currentPlan, event));
      return;
    }
    this.applyPlan(next);
  }

  private markConnected(): void {
    if (this.reconnectAttempts > 0) {
      this.reconnectAttempts = 0;
      this.host.onReconnect?.();
    }
  }

  private onStatusError(error: AgentClientError): void {
    if (this.disposed) {
      return;
    }
    this.stream = undefined;
    this.applyPlan(unavailableStatusBarPlan(error));
    this.reconnectAttempts += 1;
    this.scheduleRefresh(reconnectDelayMs(this.reconnectAttempts));
  }

  private scheduleRefresh(delay: number): void {
    if (this.disposed) {
      return;
    }
    this.refreshHandle = this.host.setTimeout(() => {
      this.refreshHandle = undefined;
      this.refresh();
    }, delay);
  }

  private applyPlan(plan: StatusBarPlan): void {
    this.currentPlan = plan;
    this.host.apply(plan);
  }
}

function applyPlanTo(
  vscodeApi: typeof import('vscode'),
  item: vscode.StatusBarItem,
  plan: StatusBarPlan,
): void {
  item.text = plan.text;
  item.tooltip = plan.tooltip;
  item.backgroundColor =
    plan.background === 'warning'
      ? new vscodeApi.ThemeColor('statusBarItem.warningBackground')
      : undefined;
}

function loadVscodeApi(): typeof import('vscode') {
  const moduleRequire = createRequire(__filename);
  return moduleRequire('vscode') as typeof import('vscode');
}

function toAgentClientError(error: unknown): AgentClientError {
  if (error instanceof AgentClientError) {
    return error;
  }
  if (error instanceof Error) {
    return AgentClientError.unavailable(error.message);
  }
  return AgentClientError.unavailable('unknown agent status failure');
}
