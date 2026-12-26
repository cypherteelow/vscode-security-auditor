import * as vscode from 'vscode';
import * as path from 'path';
import { RuntimeEvent, RuntimeEventType } from '../types';
import { logInfo } from '../utils/logger';

const SENSITIVE_FILE_PATTERN = /(?:^|[\\/])(?:\.env(?:\.[\w.-]+)?|\.npmrc|\.pypirc|\.netrc|id_(?:rsa|dsa|ecdsa|ed25519)|\.git-credentials|credentials(?:\.json)?|\.aws[\\/]credentials|\.kube[\\/]config|\.docker[\\/]config\.json|\.ssh[\\/]config)$/i;
const MAX_EVENTS = 500;

/**
 * Lightweight workspace activity log. VS Code does not expose which extension performed a file or
 * network operation, so this service does not attribute events to extensions and never raises
 * notifications. It records when sensitive files are written and when terminals are created so the
 * information can be shown in the dashboard as context.
 */
export class RuntimeMonitorService {
  private events: RuntimeEvent[] = [];
  private monitoringEnabled = false;
  private readonly eventEmitter = new vscode.EventEmitter<RuntimeEvent>();
  public readonly onRuntimeEvent = this.eventEmitter.event;
  private disposables: vscode.Disposable[] = [];

  public initialize(context: vscode.ExtensionContext): void {
    const enabled = vscode.workspace.getConfiguration('securityAuditor').get<boolean>('enableRuntimeMonitoring', false);
    this.monitoringEnabled = enabled;
    if (!enabled) {
      logInfo('Runtime activity log disabled (securityAuditor.enableRuntimeMonitoring = false).');
      return;
    }

    this.disposables.push(
      vscode.workspace.onDidSaveTextDocument(document => {
        if (document.uri.scheme !== 'file') {
          return;
        }
        if (SENSITIVE_FILE_PATTERN.test(document.uri.fsPath)) {
          this.recordEvent({
            extensionId: 'workspace',
            timestamp: new Date(),
            eventType: RuntimeEventType.CREDENTIAL_ACCESS,
            details: { file: path.basename(document.uri.fsPath), path: document.uri.fsPath, action: 'saved' },
            riskScore: 20
          });
        }
      }),
      vscode.window.onDidOpenTerminal(terminal => {
        this.recordEvent({
          extensionId: 'workspace',
          timestamp: new Date(),
          eventType: RuntimeEventType.COMMAND_EXECUTION,
          details: { terminal: terminal.name, action: 'opened' },
          riskScore: 5
        });
      })
    );

    context.subscriptions.push(...this.disposables, this.eventEmitter);
    logInfo('Runtime activity log enabled.');
  }

  private recordEvent(event: RuntimeEvent): void {
    this.events.push(event);
    if (this.events.length > MAX_EVENTS) {
      this.events = this.events.slice(-MAX_EVENTS);
    }
    this.eventEmitter.fire(event);
  }

  public getExtensionEvents(extensionId: string, limit: number = 100): RuntimeEvent[] {
    return this.events.filter(e => e.extensionId === extensionId).slice(-limit);
  }

  public getRecentEvents(limit: number = 100): RuntimeEvent[] {
    return this.events.slice(-limit).reverse();
  }

  public getEventStatistics(): { total: number; byType: Record<string, number>; sensitiveFileWrites: number; terminalsOpened: number } {
    const byType: Record<string, number> = {};
    for (const event of this.events) {
      byType[event.eventType] = (byType[event.eventType] || 0) + 1;
    }
    return {
      total: this.events.length,
      byType,
      sensitiveFileWrites: byType[RuntimeEventType.CREDENTIAL_ACCESS] || 0,
      terminalsOpened: byType[RuntimeEventType.COMMAND_EXECUTION] || 0
    };
  }

  public detectAnomalies(): string[] {
    return [];
  }

  public clearEvents(): void {
    this.events = [];
  }

  public setMonitoringEnabled(enabled: boolean): void {
    this.monitoringEnabled = enabled;
  }

  public isMonitoringEnabled(): boolean {
    return this.monitoringEnabled;
  }

  public dispose(): void {
    for (const disposable of this.disposables) {
      disposable.dispose();
    }
    this.disposables = [];
  }
}
