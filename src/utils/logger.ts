import * as vscode from 'vscode';

let outputChannel: vscode.OutputChannel | undefined;

function getChannel(): vscode.OutputChannel {
  if (!outputChannel) {
    outputChannel = vscode.window.createOutputChannel('BEYLIM VSC Scanner');
  }
  return outputChannel;
}

export function logInfo(message: string): void {
  getChannel().appendLine(`[INFO] ${message}`);
}

export function logWarn(message: string): void {
  getChannel().appendLine(`[WARN] ${message}`);
}

export function logError(message: string, error?: unknown): void {
  const suffix = error instanceof Error ? `: ${error.message}` : error ? `: ${String(error)}` : '';
  getChannel().appendLine(`[ERROR] ${message}${suffix}`);
}

export function disposeLogger(): void {
  outputChannel?.dispose();
  outputChannel = undefined;
}
