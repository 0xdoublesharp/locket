import * as path from 'node:path';
import * as vscode from 'vscode';

import { AgentClient } from './agentClient';
import {
  LocketDiagnosticPlan,
  LocketSecretMetadata,
  hasLocketEnvironmentReferences,
  locketDiagnosticPlans,
} from './diagnosticsModel';
import { resolveProjectForCwd } from './vscodeProject';

const LOCKET_DIAGNOSTIC_SELECTOR: vscode.DocumentSelector = [
  { scheme: 'file', pattern: '**/.env' },
  { scheme: 'file', pattern: '**/.env.*' },
  { scheme: 'file', pattern: '**/.env.example' },
  { scheme: 'file', language: 'json' },
  { scheme: 'file', language: 'jsonc' },
  { scheme: 'file', language: 'toml' },
  { scheme: 'file', language: 'yaml' },
  { scheme: 'file', language: 'shellscript' },
  { scheme: 'file', language: 'javascript' },
  { scheme: 'file', language: 'javascriptreact' },
  { scheme: 'file', language: 'typescript' },
  { scheme: 'file', language: 'typescriptreact' },
  { scheme: 'file', language: 'python' },
  { scheme: 'file', language: 'rust' },
  { scheme: 'file', language: 'go' },
  { scheme: 'file', language: 'java' },
  { scheme: 'file', language: 'c' },
  { scheme: 'file', language: 'cpp' },
  { scheme: 'file', language: 'csharp' },
  { scheme: 'file', language: 'php' },
  { scheme: 'file', language: 'ruby' },
  { scheme: 'file', language: 'swift' },
  { scheme: 'file', language: 'kotlin' },
];

const METADATA_TTL_MS = 15_000;
const METADATA_CACHE_CAPACITY = 32;

interface CachedSecrets {
  readonly expiresAt: number;
  readonly activeSecrets?: readonly LocketSecretMetadata[];
}

export function registerLocketDiagnostics(agentClient: AgentClient, onWorkspaceRefresh?: () => void): LocketDiagnostics {
  const collection = vscode.languages.createDiagnosticCollection('locket');
  return new LocketDiagnostics(collection, agentClient, onWorkspaceRefresh);
}

class LocketDiagnostics implements vscode.Disposable {
  private readonly cache = new Map<string, CachedSecrets>();
  private readonly pending = new Map<string, vscode.TextDocument>();
  private readonly disposables: vscode.Disposable[];
  private scopeRevision = 0;
  private refreshing = false;
  private disposed = false;

  public constructor(
    private readonly collection: vscode.DiagnosticCollection,
    private readonly agentClient: AgentClient,
    private readonly onWorkspaceRefresh?: () => void,
  ) {
    const configWatcher = vscode.workspace.createFileSystemWatcher('**/locket.toml');
    const onConfigChange = () => this.refreshWorkspace();
    this.disposables = [
      collection,
      vscode.workspace.onDidOpenTextDocument((document) => this.refreshDocument(document)),
      vscode.workspace.onDidChangeTextDocument((event) => this.refreshDocument(event.document)),
      vscode.workspace.onDidCloseTextDocument((document) => {
        this.pending.delete(document.uri.fsPath);
        this.collection.delete(document.uri);
      }),
      vscode.workspace.onDidChangeWorkspaceFolders(() => this.refreshWorkspace()),
      vscode.workspace.onDidGrantWorkspaceTrust(() => this.refreshWorkspace()),
      configWatcher.onDidCreate(onConfigChange),
      configWatcher.onDidChange(onConfigChange),
      configWatcher.onDidDelete(onConfigChange),
      configWatcher,
      vscode.window.onDidChangeActiveTextEditor((editor) => {
        if (editor !== undefined) this.refreshDocument(editor.document);
      }),
    ];
    this.refreshWorkspace();
  }

  public dispose(): void {
    this.disposed = true;
    this.scopeRevision += 1;
    this.pending.clear();
    this.cache.clear();
    for (const disposable of this.disposables) {
      disposable.dispose();
    }
  }

  public refreshWorkspace(): void {
    if (this.disposed) return;
    this.scopeRevision += 1;
    this.onWorkspaceRefresh?.();
    this.cache.clear();
    this.pending.clear();
    for (const document of vscode.workspace.textDocuments) {
      this.collection.delete(document.uri);
      this.refreshDocument(document);
    }
  }

  private refreshDocument(document: vscode.TextDocument): void {
    if (this.disposed) return;
    if (!vscode.workspace.isTrusted || document.uri.scheme !== 'file' ||
        !matchesDiagnosticSelector(document) ||
        !hasLocketEnvironmentReferences(document.getText(), document.languageId)) {
      this.pending.delete(document.uri.fsPath);
      this.collection.delete(document.uri);
      return;
    }
    this.pending.set(document.uri.fsPath, document);
    if (!this.refreshing) void this.refreshPending();
  }

  private async refreshPending(): Promise<void> {
    this.refreshing = true;
    try {
      // Resolve one directory at a time. Documents in the same directory share
      // the result, and edits replace the queued document before it is rendered.
      for (const file of this.pending.keys()) {
        const directory = path.dirname(file);
        let entry = this.cache.get(directory);
        if (entry === undefined || entry.expiresAt <= Date.now()) {
          const pendingDocument = this.pending.get(file);
          if (pendingDocument !== undefined) this.collection.delete(pendingDocument.uri);
          const revision = this.scopeRevision;
          const activeSecrets = await this.loadSecretNames(directory, revision);
          if (revision !== this.scopeRevision) continue;
          this.cache.delete(directory);
          const oldest = this.cache.keys().next().value;
          if (oldest !== undefined && this.cache.size >= METADATA_CACHE_CAPACITY) this.cache.delete(oldest);
          entry = { activeSecrets, expiresAt: Date.now() + METADATA_TTL_MS };
          this.cache.set(directory, entry);
        }
        const document = this.pending.get(file);
        this.pending.delete(file);
        if (document !== undefined) this.render(document, entry.activeSecrets);
      }
    } finally {
      this.refreshing = false;
    }
  }

  private async loadSecretNames(directory: string, revision: number): Promise<readonly LocketSecretMetadata[] | undefined> {
    try {
      const project = await resolveProjectForCwd(directory);
      if (project === undefined || revision !== this.scopeRevision || !vscode.workspace.isTrusted) return;
      const result = await this.agentClient.invoke<{ rows: Array<LocketSecretMetadata & { profile_id: string }> }>('ListSecrets', {
        store_path: project.storePath,
        project_id: project.projectId,
        profile_id: project.defaultProfileId,
      });
      if (!Array.isArray(result.rows) || result.rows.some((row) =>
        row?.profile_id !== project.defaultProfileId || typeof row?.name !== 'string')) {
        return undefined;
      }
      return result.rows.map(({ name }) => ({ name }));
    } catch {
      // An unavailable project or agent cannot establish that a name is missing.
      return undefined;
    }
  }

  private render(document: vscode.TextDocument, activeSecrets?: readonly LocketSecretMetadata[]): void {
    if (document.isClosed || !vscode.workspace.isTrusted || activeSecrets === undefined) {
      this.collection.delete(document.uri);
      return;
    }
    const diagnostics = locketDiagnosticPlans(document.getText(), {
      activeSecrets,
      versions: [],
      nowUnixNanos: Date.now() * 1_000_000,
      languageId: document.languageId,
    }).map((plan) => toDiagnostic(document, plan));
    this.collection.set(document.uri, diagnostics);
  }
}

function matchesDiagnosticSelector(document: vscode.TextDocument): boolean {
  return vscode.languages.match(LOCKET_DIAGNOSTIC_SELECTOR, document) > 0;
}

function toDiagnostic(document: vscode.TextDocument, plan: LocketDiagnosticPlan): vscode.Diagnostic {
  const diagnostic = new vscode.Diagnostic(
    new vscode.Range(document.positionAt(plan.startOffset), document.positionAt(plan.endOffset)),
    plan.message,
    diagnosticSeverity(plan.severity),
  );
  diagnostic.source = 'Locket';
  diagnostic.code = plan.code;
  return diagnostic;
}

function diagnosticSeverity(severity: LocketDiagnosticPlan['severity']): vscode.DiagnosticSeverity {
  switch (severity) {
    case 'error':
      return vscode.DiagnosticSeverity.Error;
    case 'warning':
      return vscode.DiagnosticSeverity.Warning;
  }
}
