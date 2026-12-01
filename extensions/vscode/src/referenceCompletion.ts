import * as path from 'node:path';
import * as vscode from 'vscode';

import {
  REFERENCE_COMPLETION_TRIGGER_CHARACTERS,
  ReferenceCompletionPlan,
  locateReferenceFragment,
  referenceCompletionPlans,
} from './referenceCompletionModel';
import { resolveProjectForCwd } from './vscodeProject';

const PROFILE_CACHE_TTL_MS = 5_000;
const PROFILE_CACHE_CAPACITY = 32;

const REFERENCE_DOCUMENT_SELECTOR: vscode.DocumentSelector = [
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

interface ReferenceCompletionRegistration extends vscode.Disposable {
  clearProjectCache(): void;
}

interface CachedProfile {
  readonly name: Promise<string | null>;
  expiresAt: number;
}

export function registerReferenceCompletionProvider(): ReferenceCompletionRegistration {
  const provider = new LocketReferenceCompletionProvider();
  const registration = vscode.languages.registerCompletionItemProvider(
    REFERENCE_DOCUMENT_SELECTOR,
    provider,
    ...REFERENCE_COMPLETION_TRIGGER_CHARACTERS,
  );
  return {
    clearProjectCache: () => provider.clearProjectCache(),
    dispose: () => {
      registration.dispose();
      provider.clearProjectCache();
    },
  };
}

class LocketReferenceCompletionProvider implements vscode.CompletionItemProvider {
  private readonly profileCache = new Map<string, CachedProfile>();
  private scopeRevision = 0;

  public clearProjectCache(): void {
    this.scopeRevision += 1;
    this.profileCache.clear();
  }

  public async provideCompletionItems(
    document: vscode.TextDocument,
    position: vscode.Position,
    token: vscode.CancellationToken,
  ): Promise<vscode.CompletionItem[] | undefined> {
    if (token.isCancellationRequested) return undefined;
    const linePrefix = document.lineAt(position.line).text.slice(0, position.character);
    const fragment = locateReferenceFragment(linePrefix);
    if (fragment === undefined) {
      return undefined;
    }
    const revision = this.scopeRevision;
    const name = document.uri.scheme === 'file' && vscode.workspace.isTrusted
      ? await this.profileNameForDirectory(path.dirname(document.uri.fsPath))
      : null;
    if (token.isCancellationRequested) return undefined;
    const activeProfileName = revision === this.scopeRevision && vscode.workspace.isTrusted ? name : null;
    const range = new vscode.Range(position.line, fragment.startOffset, position.line, position.character);
    return referenceCompletionPlans(fragment.text, activeProfileName).map((plan) => completionItem(plan, range));
  }

  private profileNameForDirectory(directory: string): Promise<string | null> {
    const existing = this.profileCache.get(directory);
    if (existing !== undefined && existing.expiresAt > Date.now()) {
      return existing.name;
    }
    this.profileCache.delete(directory);
    if (this.profileCache.size >= PROFILE_CACHE_CAPACITY) {
      const oldest = this.profileCache.keys().next();
      if (!oldest.done) this.profileCache.delete(oldest.value);
    }
    // Share the pending request between keystrokes and keep the result briefly.
    const entry: CachedProfile = {
      name: resolveProjectForCwd(directory).then(
        (project) => project?.profileName ?? null,
        () => null,
      ).finally(() => { entry.expiresAt = Date.now() + PROFILE_CACHE_TTL_MS; }),
      expiresAt: Number.POSITIVE_INFINITY,
    };
    this.profileCache.set(directory, entry);
    return entry.name;
  }
}

function completionItem(plan: ReferenceCompletionPlan, range: vscode.Range): vscode.CompletionItem {
  const item = new vscode.CompletionItem(plan.label, completionItemKind(plan.kind));
  item.insertText = new vscode.SnippetString(plan.insertText);
  item.range = range;
  item.detail = plan.detail;
  return item;
}

function completionItemKind(kind: ReferenceCompletionPlan['kind']): vscode.CompletionItemKind {
  switch (kind) {
    case 'reference':
      return vscode.CompletionItemKind.Reference;
    case 'source':
      return vscode.CompletionItemKind.EnumMember;
    case 'version':
      return vscode.CompletionItemKind.Value;
  }
}
