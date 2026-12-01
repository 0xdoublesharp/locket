import assert from 'node:assert/strict';
import Module from 'node:module';
import test from 'node:test';
import { setImmediate } from 'node:timers/promises';
import type * as vscode from 'vscode';

import { AgentClient, AgentClientError, AgentMethod, StatusEvent, StatusPayload } from './agentClient';
import { LOCKET_EDITOR_COMMAND_IDS } from './commandsModel';
import { LOCKET_IDE_ENV_SESSION_VARIABLE } from './ideEnvSession';
import * as projectContext from './projectContext';

class Disposable {
  public constructor(private readonly cleanup: () => void) {}
  public dispose(): void { this.cleanup(); }
  public static from(...items: Disposable[]): Disposable {
    return new Disposable(() => items.forEach((item) => item.dispose()));
  }
}

function event<T>() {
  const listeners = new Set<(value: T) => void>();
  return {
    subscribe(listener: (value: T) => void) {
      listeners.add(listener);
      return new Disposable(() => { listeners.delete(listener); });
    },
    fire(value: T) { listeners.forEach((listener) => listener(value)); },
    get count() { return listeners.size; },
  };
}

class Range {
  public readonly coordinates: readonly unknown[];

  public constructor(...coordinates: unknown[]) { this.coordinates = coordinates; }
}

class CompletionItem {
  public constructor(public readonly label: string, public readonly kind: number) {}
}

class SnippetString {
  public constructor(public readonly value: string) {}
}

class Diagnostic {
  public source?: string;
  public code?: string;
  public constructor(public readonly range: Range, public readonly message: string, public readonly severity: number) {}
}

class ThemeColor {
  public constructor(public readonly id: string) {}
}

function document(
  text: string,
  languageId = 'typescript',
  scheme = 'file',
  fsPath = '/workspace/demo/src/settings.ts',
): vscode.TextDocument {
  return {
    uri: { scheme, fsPath },
    languageId,
    lineAt: () => ({ text }),
    getText: () => text,
    positionAt: (character: number) => ({ line: 0, character }),
  } as unknown as vscode.TextDocument;
}

test('activated extension drives VS Code features and tears down its registrations', async (t) => {
  const project: projectContext.ProjectContext = {
    root: '/workspace/demo',
    projectId: 'fixture-project',
    projectName: 'demo',
    defaultProfileId: 'fixture-profile',
    profileName: 'dev',
    storePath: '/local/store.db',
    cliPath: '/trusted/locket',
  };
  const snapshot: StatusPayload = {
    lock_state: 'locked',
    agent_version: 'fixture',
    live_grant_count: 0,
  };
  const commands = new Map<string, () => Promise<void>>();
  const editorDocument = document('const key = process.env.API_KEY;');
  const openDocuments = [editorDocument];
  const openDocument = event<vscode.TextDocument>();
  const changeDocument = event<{ document: vscode.TextDocument }>();
  const closeDocument = event<vscode.TextDocument>();
  const changeFolders = event<void>();
  const createProjectConfig = event<vscode.Uri>();
  const changeProjectConfig = event<vscode.Uri>();
  const deleteProjectConfig = event<vscode.Uri>();
  const disposeProjectConfigWatcher = t.mock.fn();
  const grantTrust = event<void>();
  const changeEditor = event<{ document: vscode.TextDocument } | undefined>();
  const openTerminal = event<{ creationOptions: { cwd?: string } }>();
  const diagnostics = new Map<vscode.Uri, Diagnostic[]>();
  const terminalCalls: Array<{ options: vscode.TerminalOptions; shown: boolean }> = [];
  const errors: string[] = [];
  const warnings: string[] = [];
  const collection = new Map([[LOCKET_IDE_ENV_SESSION_VARIABLE, 'stale-session']]);
  const statusItem = {
    name: '', command: '', text: '', tooltip: '', backgroundColor: undefined as ThemeColor | undefined,
    show: t.mock.fn(), dispose: t.mock.fn(),
  };
  const completionKind = { Reference: 1, EnumMember: 2, Value: 3 };
  const severity = { Error: 0, Warning: 1 };
  let completion: { selector: vscode.DocumentSelector; provider: vscode.CompletionItemProvider; triggers: string[] } | undefined;
  let trusted = true;
  let folders = [{ name: 'demo', uri: { fsPath: project.root } }];
  let editor = { document: editorDocument };
  let pickProject = true;
  const vscodeApi = {
    Disposable, Range, CompletionItem, SnippetString, Diagnostic, ThemeColor,
    CompletionItemKind: completionKind, DiagnosticSeverity: severity, StatusBarAlignment: { Left: 1 },
    commands: {
      registerCommand(id: string, callback: () => Promise<void>) {
        assert.ok(!commands.has(id), `duplicate command ${id}`);
        commands.set(id, callback);
        return new Disposable(() => { commands.delete(id); });
      },
    },
    languages: {
      createDiagnosticCollection(name: string) {
        assert.equal(name, 'locket');
        return {
          set: (uri: vscode.Uri, entries: Diagnostic[]) => diagnostics.set(uri, entries),
          delete: (uri: vscode.Uri) => diagnostics.delete(uri),
          dispose: () => diagnostics.clear(),
        };
      },
      match(selector: readonly vscode.DocumentFilter[], item: vscode.TextDocument) {
        return selector.some(({ scheme, language }) => item.uri.scheme === scheme && item.languageId === language) ? 1 : 0;
      },
      registerCompletionItemProvider(
        selector: vscode.DocumentSelector, provider: vscode.CompletionItemProvider, ...triggers: string[]
      ) {
        completion = { selector, provider, triggers };
        return new Disposable(() => { completion = undefined; });
      },
    },
    workspace: {
      get isTrusted() { return trusted; },
      get workspaceFolders() { return folders; },
      textDocuments: openDocuments,
      onDidOpenTextDocument: openDocument.subscribe,
      onDidChangeTextDocument: changeDocument.subscribe,
      onDidCloseTextDocument: closeDocument.subscribe,
      onDidChangeWorkspaceFolders: changeFolders.subscribe,
      onDidGrantWorkspaceTrust: grantTrust.subscribe,
      createFileSystemWatcher(pattern: string) {
        assert.equal(pattern, '**/locket.toml');
        return {
          onDidCreate: createProjectConfig.subscribe,
          onDidChange: changeProjectConfig.subscribe,
          onDidDelete: deleteProjectConfig.subscribe,
          dispose: disposeProjectConfigWatcher,
        };
      },
    },
    window: {
      get activeTextEditor() { return editor; },
      onDidChangeActiveTextEditor: changeEditor.subscribe,
      onDidOpenTerminal: openTerminal.subscribe,
      createStatusBarItem(id: string, align: number, priority: number) {
        assert.deepEqual([id, align, priority], ['locket.status', 1, 100]);
        return statusItem;
      },
      createTerminal(options: vscode.TerminalOptions) {
        const entry = { options, shown: false };
        terminalCalls.push(entry);
        const cwd = typeof options.cwd === 'string' ? options.cwd : undefined;
        openTerminal.fire({ creationOptions: { cwd } });
        return { show: () => { entry.shown = true; } };
      },
      showQuickPick: async <T>(items: readonly T[]) => pickProject ? items[0] : undefined,
      showWarningMessage: async (message: string) => { warnings.push(message); },
      showErrorMessage: async (message: string) => { errors.push(message); },
    },
  };
  const moduleLoader = Module as unknown as {
    _load(request: string, parent: NodeJS.Module | null, isMain: boolean): unknown;
  };
  const load = moduleLoader._load;
  let activeProfileId = project.defaultProfileId;
  let activeProfileName = project.profileName;
  const resolveProject = t.mock.fn<typeof projectContext.resolveProjectContext>(async () => ({
    ...project, defaultProfileId: activeProfileId, profileName: activeProfileName,
  }));
  t.mock.method(moduleLoader, '_load', (request: string, parent: NodeJS.Module | null, isMain: boolean) => {
    if (request === 'vscode') { return vscodeApi; }
    if (request === './projectContext') { return { ...projectContext, resolveProjectContext: resolveProject }; }
    return load.call(moduleLoader, request, parent, isMain);
  });

  let onStatus: ((value: StatusEvent) => void) | undefined;
  let onStatusError: ((value: AgentClientError) => void) | undefined;
  let policies = [{ allowed_secrets: ['API_KEY'] }];
  let listedSecrets: string[] | undefined;
  let listingBarrier: Promise<void> | undefined;
  const disposeStream = t.mock.fn();
  const disposeClient = t.mock.method(AgentClient.prototype, 'dispose');
  const status = t.mock.method(AgentClient.prototype, 'status', async () => ({ ...snapshot, profile_name: 'staging' }));
  const subscribe = t.mock.method(AgentClient.prototype, 'subscribeStatus', async (
    event: (value: StatusEvent) => void, error: (value: AgentClientError) => void,
  ) => {
    onStatus = event;
    onStatusError = error;
    return { dispose: disposeStream };
  });
  const invoke = t.mock.method(AgentClient.prototype, 'invoke', async (method: AgentMethod, payload: unknown) => {
    if (method === 'ListSecrets') {
      const profileId = activeProfileId;
      assert.deepEqual(payload, {
        store_path: project.storePath, project_id: project.projectId, profile_id: profileId,
      });
      await listingBarrier;
      if (listedSecrets === undefined) throw AgentClientError.unavailable('agent offline');
      return { rows: listedSecrets.map((name) => ({ name, profile_id: profileId })) };
    }
    if (method === 'ListPolicies') {
      assert.deepEqual(payload, { project_id: project.projectId, privacy_redact_names: false });
      return { rows: policies };
    }
    return {};
  });
  const metadataRequests = () => invoke.mock.calls.filter(({ arguments: args }) => args[0] === 'ListSecrets').length;

  const { activate, deactivate } = await import('./extension.js');
  const subscriptions: vscode.Disposable[] = [];
  t.after(() => subscriptions.splice(0).forEach((item) => item.dispose()));
  activate({
    subscriptions,
    environmentVariableCollection: {
      delete: (name: string) => collection.delete(name),
      replace: (name: string, value: string) => collection.set(name, value),
    },
  } as unknown as vscode.ExtensionContext);

  assert.deepEqual([...commands.keys()].sort(), [...LOCKET_EDITOR_COMMAND_IDS].sort());
  assert.equal(collection.size, 0);
  assert.equal(subscribe.mock.callCount(), 1);
  assert.equal(statusItem.command, 'locket.revealSecret');
  assert.equal(statusItem.name, 'Locket Agent Status');
  assert.equal(statusItem.show.mock.callCount(), 1);
  assert.equal(statusItem.text, '$(sync~spin) Locket');
  assert.equal(statusItem.backgroundColor, undefined);

  await t.test('diagnostics retry once when the agent becomes available', async (subtest) => {
    subtest.mock.timers.enable({ apis: ['setTimeout'] });
    assert.ok(onStatusError);
    onStatusError(AgentClientError.unavailable('agent offline'));
    await setImmediate();
    assert.equal(metadataRequests(), 1);
    assert.equal(diagnostics.has(editorDocument.uri), false);

    listedSecrets = [];
    subtest.mock.timers.tick(500);
    assert.equal(subscribe.mock.callCount(), 2);
    assert.ok(onStatus);
    onStatus({ ...snapshot, kind: 'status', sequence: 6 });
    await setImmediate();
    assert.equal(diagnostics.get(editorDocument.uri)?.[0]?.code, 'locket.missingEnvSecret');
    assert.equal(metadataRequests(), 2);

    onStatus({ ...snapshot, kind: 'heartbeat', sequence: 7 });
    await setImmediate();
    assert.equal(statusItem.text, '$(lock) Locket');
    assert.match(statusItem.tooltip, /last seen sequence 7/u);
    assert.equal(metadataRequests(), 2);
  });

  await t.test('completion suggests the trusted document profile and preserves typed source and version variants', async (subtest) => {
    subtest.after(() => {
      trusted = true;
      activeProfileName = project.profileName;
    });
    assert.ok(completion);
    assert.deepEqual(completion.triggers, ['l', 'k', ':', '/', '?', '@']);
    assert.ok(Array.isArray(completion.selector));
    assert.ok(completion.selector.some((filter) => filter.language === 'typescript' && filter.scheme === 'file'));
    async function complete(prefix: string, isCancellationRequested = false) {
      assert.ok(completion);
      const token = { isCancellationRequested, onCancellationRequested: event<void>().subscribe };
      const context = { triggerKind: 0, triggerCharacter: undefined };
      const position = { line: 0, character: prefix.length } as vscode.Position;
      const requestingDocument = document(prefix + '"', 'typescript', 'file', '/workspace/demo/other/example.ts');
      return completion.provider.provideCompletionItems(requestingDocument, position, token, context);
    }
    const startingResolutions = resolveProject.mock.callCount();
    assert.equal(await complete('const plain = '), undefined);
    assert.equal(resolveProject.mock.callCount(), startingResolutions);

    const prefix = 'const ref = "lk://preview/API_KEY';
    const [items, repeated] = await Promise.all([complete(prefix), complete('lk')]);
    assert.ok(Array.isArray(items));
    assert.deepEqual(items.map(({ label, kind }) => [label, kind]), [
      ['lk://dev/KEY', completionKind.Reference],
      ['lk://preview/API_KEY@v1', completionKind.Value],
      ['lk://preview/API_KEY?source=user-local', completionKind.EnumMember],
      ['lk://preview/API_KEY?source=machine-local', completionKind.EnumMember],
      ['lk://preview/API_KEY?source=team-managed', completionKind.EnumMember],
    ]);
    assert.deepEqual(items[0]?.insertText, new SnippetString('lk://dev/${1:KEY}'));
    assert.deepEqual(items[0]?.range, new Range(0, prefix.indexOf('lk://'), 0, prefix.length));
    assert.ok(Array.isArray(repeated));
    assert.equal(repeated[0]?.label, 'lk://dev/KEY');
    assert.equal(await complete('lk', true), undefined);
    assert.equal(resolveProject.mock.callCount(), startingResolutions + 1);
    assert.equal(resolveProject.mock.calls.at(-1)?.arguments[0].cwd, '/workspace/demo/other');

    trusted = false;
    const neutral = await complete('lk');
    assert.ok(Array.isArray(neutral));
    assert.equal(neutral[0]?.label, 'lk://profile/KEY');
    assert.equal(resolveProject.mock.callCount(), startingResolutions + 1);
    trusted = true;

    activeProfileName = 'testing';
    changeProjectConfig.fire({ scheme: 'file', fsPath: `${project.root}/locket.toml` } as vscode.Uri);
    const refreshed = await complete('lk');
    assert.ok(Array.isArray(refreshed));
    assert.equal(refreshed[0]?.label, 'lk://testing/KEY');
    assert.equal(status.mock.callCount(), 0);
  });

  await t.test('diagnostics follow the document project and refresh on config and workspace changes', async (subtest) => {
    subtest.after(() => { activeProfileId = project.defaultProfileId; });
    await setImmediate();
    const [missing] = diagnostics.get(editorDocument.uri) ?? [];
    assert.equal(missing?.source, 'Locket');
    assert.equal(missing?.code, 'locket.missingEnvSecret');
    assert.equal(missing?.severity, severity.Warning);
    assert.deepEqual(missing?.range.coordinates, [{ line: 0, character: 12 }, { line: 0, character: 31 }]);

    const initialRequests = metadataRequests();
    activeProfileId = 'new-fixture-profile';
    listedSecrets = ['API_KEY'];
    changeProjectConfig.fire({ scheme: 'file', fsPath: `${project.root}/locket.toml` } as vscode.Uri);
    await setImmediate();
    assert.deepEqual(diagnostics.get(editorDocument.uri), []);
    assert.equal(metadataRequests(), initialRequests + 1);

    const changed = { ...editorDocument, getText: () => 'process.env.OTHER_KEY' };
    changeDocument.fire({ document: changed });
    await setImmediate();
    assert.match(diagnostics.get(editorDocument.uri)?.[0]?.message ?? '', /OTHER_KEY/u);
    assert.equal(metadataRequests(), initialRequests + 1);

    activeProfileId = project.defaultProfileId;
    changeFolders.fire();
    await setImmediate();
    assert.deepEqual(diagnostics.get(editorDocument.uri), []);
    assert.equal(metadataRequests(), initialRequests + 2);

    listedSecrets = undefined;
    changeFolders.fire();
    await setImmediate();
    assert.equal(diagnostics.has(editorDocument.uri), false);
    assert.equal(metadataRequests(), initialRequests + 3);

    let finishListing: () => void = () => assert.fail('expected a pending metadata request');
    listingBarrier = new Promise((resolve) => { finishListing = resolve; });
    listedSecrets = [];
    changeFolders.fire();
    await setImmediate();
    assert.equal(metadataRequests(), initialRequests + 4);
    closeDocument.fire(editorDocument);
    openDocuments.length = 0;
    finishListing();
    listingBarrier = undefined;
    openDocument.fire(document('process.env.OTHER_KEY', 'typescript', 'untitled'));
    trusted = false;
    openDocument.fire(editorDocument);
    await setImmediate();
    trusted = true;
    assert.equal(diagnostics.size, 0);
    assert.equal(metadataRequests(), initialRequests + 4);
  });

  await t.test('terminal sessions are scoped to explicitly created terminals and workspace events clear stale state', async () => {
    const createTerminal = commands.get('locket.createTerminal');
    assert.ok(createTerminal);
    const projectResolutions = resolveProject.mock.callCount();
    const firstRequest = invoke.mock.callCount();
    await createTerminal();
    await setImmediate();
    const first = terminalCalls[0];
    assert.ok(first);
    const sessionId = first.options.env?.[LOCKET_IDE_ENV_SESSION_VARIABLE];
    assert.match(sessionId ?? '', /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u);
    assert.deepEqual(first, {
      options: { cwd: project.root, name: 'Locket', env: { [LOCKET_IDE_ENV_SESSION_VARIABLE]: sessionId } },
      shown: true,
    });
    const sessionRequests = invoke.mock.calls.slice(firstRequest);
    assert.deepEqual(sessionRequests.map(({ arguments: args }) => args[0]), [
      'ListPolicies', 'RegisterIdeEnvSession',
    ]);
    assert.equal(resolveProject.mock.callCount(), projectResolutions + 1);
    const registration = sessionRequests[1];
    assert.deepEqual(registration?.arguments[1], {
      session_id: sessionId, project_id: project.projectId, store_path: project.storePath,
      profile_id: project.defaultProfileId, env_names: ['API_KEY'], ttl_seconds: 1800,
    });
    assert.equal(collection.size, 0);
    assert.deepEqual(warnings, []);

    policies = [];
    await createTerminal();
    assert.deepEqual(terminalCalls[1], {
      options: { cwd: project.root, name: 'Locket', env: { [LOCKET_IDE_ENV_SESSION_VARIABLE]: null } },
      shown: true,
    });

    collection.set(LOCKET_IDE_ENV_SESSION_VARIABLE, 'stale-session');
    changeFolders.fire();
    assert.equal(collection.size, 0);

    const beforeOpen = resolveProject.mock.callCount();
    const requestsBeforeOpen = invoke.mock.callCount();
    openTerminal.fire({ creationOptions: { cwd: project.root } });
    await setImmediate();
    assert.equal(resolveProject.mock.callCount(), beforeOpen);
    assert.equal(invoke.mock.callCount(), requestsBeforeOpen);
    assert.equal(terminalCalls.length, 2);
    assert.equal(collection.size, 0);

    trusted = false;
    await createTerminal();
    trusted = true;
    resolveProject.mock.mockImplementationOnce(async () => { throw undefined; });
    await createTerminal();
    assert.deepEqual(errors, ['Locket requires a trusted workspace.', 'Locket project is unavailable.']);

    folders = [...folders, { name: 'other', uri: { fsPath: '/workspace/other' } }];
    editor = { document: document('', 'typescript', 'untitled') };
    pickProject = false;
    await createTerminal();
    assert.equal(terminalCalls.length, 2);
  });

  assert.ok(onStatusError);
  onStatusError(AgentClientError.unavailable('agent offline'));
  assert.deepEqual(statusItem.backgroundColor, new ThemeColor('statusBarItem.warningBackground'));
  collection.set(LOCKET_IDE_ENV_SESSION_VARIABLE, 'stale-session');
  deactivate();
  subscriptions.splice(0).forEach((item) => item.dispose());
  assert.equal(commands.size, 0);
  assert.equal(completion, undefined);
  assert.deepEqual([openDocument, changeDocument, closeDocument, changeFolders, openTerminal].map((item) => item.count), [0, 0, 0, 0, 0]);
  assert.deepEqual([createProjectConfig.count, changeProjectConfig.count, deleteProjectConfig.count], [0, 0, 0]);
  assert.equal(disposeProjectConfigWatcher.mock.callCount(), 1);
  assert.equal(collection.size, 0);
  assert.equal(statusItem.dispose.mock.callCount(), 1);
  assert.equal(disposeClient.mock.callCount(), 1);
  assert.ok(invoke.mock.calls.some(({ arguments: args }) => args[0] === 'CancelSubscription'));
});
