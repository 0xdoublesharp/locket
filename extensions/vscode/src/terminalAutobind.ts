import * as vscode from 'vscode';
import { AgentClient } from './agentClient';
import {
  LOCKET_IDE_ENV_SESSION_VARIABLE,
  clearIdeEnvSessionFromTerminals,
  registerIdeEnvSessionWithAgent,
} from './ideEnvSession';
import { resolveActiveProjectContext } from './vscodeProject';

export function registerLocketTerminalAutobind(context: vscode.ExtensionContext, agentClient: AgentClient): vscode.Disposable {
  const clearGlobalSession = (): void => clearIdeEnvSessionFromTerminals(context.environmentVariableCollection);
  clearGlobalSession();
  const createTerminal = async (): Promise<void> => {
    clearGlobalSession();
    try {
      const project = await resolveActiveProjectContext();
      if (project === undefined) { return; }
      const session = await registerIdeEnvSessionWithAgent({ agentClient, project, storePath: project.storePath });
      const terminal = vscode.window.createTerminal({
        cwd: project.root,
        name: 'Locket',
        env: { [LOCKET_IDE_ENV_SESSION_VARIABLE]: session?.sessionId ?? null },
      });
      terminal.show();
    } catch (error) {
      void vscode.window.showErrorMessage(error instanceof Error ? error.message : 'Locket project is unavailable.');
    }
  };
  return vscode.Disposable.from(
    vscode.commands.registerCommand('locket.createTerminal', createTerminal),
    vscode.workspace.onDidChangeWorkspaceFolders(clearGlobalSession),
    new vscode.Disposable(clearGlobalSession),
  );
}
