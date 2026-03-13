import * as vscode from 'vscode';
import { RuntimeEvent, RuntimeEventType, ExtensionInfo } from '../types';
import { logInfo } from '../utils/logger';

/**
 * Service for monitoring extension runtime behavior
 */
export class RuntimeMonitorService {
  private events: RuntimeEvent[] = [];
  private monitoringEnabled: boolean = true;
  private eventEmitter = new vscode.EventEmitter<RuntimeEvent>();
  public readonly onRuntimeEvent = this.eventEmitter.event;

  /**
   * Initialize runtime monitoring
   */
  public initialize(context: vscode.ExtensionContext): void {
    logInfo('Initializing runtime monitor...');
    
    // Monitor workspace file system changes
    this.monitorFileSystemActivity(context);
    
    // Monitor terminal activity
    this.monitorTerminalActivity(context);
    
    // Monitor clipboard activity
    this.monitorClipboardActivity(context);

    logInfo('Runtime monitor initialized');
  }

  /**
   * Monitor file system activity
   */
  private monitorFileSystemActivity(context: vscode.ExtensionContext): void {
    // Watch for file creation
    const createWatcher = vscode.workspace.createFileSystemWatcher('**/*');
    
    createWatcher.onDidCreate((uri) => {
      this.recordEvent({
        extensionId: 'unknown',
        timestamp: new Date(),
        eventType: RuntimeEventType.FILE_WRITE,
        details: { path: uri.fsPath, action: 'create' },
        riskScore: 3
      });
    });

    // Watch for file changes
    createWatcher.onDidChange((uri) => {
      this.recordEvent({
        extensionId: 'unknown',
        timestamp: new Date(),
        eventType: RuntimeEventType.FILE_WRITE,
        details: { path: uri.fsPath, action: 'modify' },
        riskScore: 2
      });
    });

    context.subscriptions.push(createWatcher);
  }

  /**
   * Monitor terminal activity
   */
  private monitorTerminalActivity(context: vscode.ExtensionContext): void {
    vscode.window.onDidOpenTerminal((terminal) => {
      this.recordEvent({
        extensionId: 'unknown',
        timestamp: new Date(),
        eventType: RuntimeEventType.COMMAND_EXECUTION,
        details: { terminal: terminal.name, action: 'opened' },
        riskScore: 5
      });
    });

    vscode.window.onDidCloseTerminal((terminal) => {
      this.recordEvent({
        extensionId: 'unknown',
        timestamp: new Date(),
        eventType: RuntimeEventType.COMMAND_EXECUTION,
        details: { terminal: terminal.name, action: 'closed' },
        riskScore: 2
      });
    });
  }

  /**
   * Monitor clipboard activity
   */
  private monitorClipboardActivity(context: vscode.ExtensionContext): void {
    // Note: Direct clipboard monitoring is limited in VSCode
    // This is a placeholder for future enhanced monitoring
  }

  /**
   * Record a runtime event
   */
  private recordEvent(event: RuntimeEvent): void {
    if (!this.monitoringEnabled) {
      return;
    }

    this.events.push(event);
    this.eventEmitter.fire(event);

    // Keep only recent events (last 1000)
    if (this.events.length > 1000) {
      this.events = this.events.slice(-1000);
    }

    // Check for suspicious patterns
    this.analyzeSuspiciousPatterns(event);
  }

  /**
   * Analyze events for suspicious patterns
   */
  private analyzeSuspiciousPatterns(event: RuntimeEvent): void {
    // Check for rapid file access (potential scanning)
    const recentFileEvents = this.events.filter(e => 
      e.eventType === RuntimeEventType.FILE_READ &&
      Date.now() - e.timestamp.getTime() < 5000 // Last 5 seconds
    );

    if (recentFileEvents.length > 50) {
      vscode.window.showWarningMessage(
        'BEYLIM VSC Scanner: Detected rapid file access pattern - potential scanning behavior'
      );
    }

    // Check for suspicious file access patterns
    if (event.eventType === RuntimeEventType.FILE_READ || 
        event.eventType === RuntimeEventType.FILE_WRITE) {
      const path = event.details.path?.toLowerCase() || '';
      
      if (path.includes('.ssh') || 
          path.includes('.aws') || 
          path.includes('credentials') ||
          path.includes('.env')) {
        vscode.window.showWarningMessage(
          `BEYLIM VSC Scanner: Sensitive file accessed: ${path}`
        );
      }
    }
  }

  /**
   * Get events for a specific extension
   */
  public getExtensionEvents(extensionId: string, limit: number = 100): RuntimeEvent[] {
    return this.events
      .filter(e => e.extensionId === extensionId)
      .slice(-limit);
  }

  /**
   * Get all recent events
   */
  public getRecentEvents(limit: number = 100): RuntimeEvent[] {
    return this.events.slice(-limit);
  }

  /**
   * Get event statistics
   */
  public getEventStatistics(): {
    totalEvents: number;
    eventsByType: Map<RuntimeEventType, number>;
    suspiciousEvents: number;
  } {
    const stats = {
      totalEvents: this.events.length,
      eventsByType: new Map<RuntimeEventType, number>(),
      suspiciousEvents: 0
    };

    for (const event of this.events) {
      const count = stats.eventsByType.get(event.eventType) || 0;
      stats.eventsByType.set(event.eventType, count + 1);

      if (event.riskScore > 7) {
        stats.suspiciousEvents++;
      }
    }

    return stats;
  }

  /**
   * Detect anomalous behavior
   */
  public detectAnomalies(extensionId: string): string[] {
    const anomalies: string[] = [];
    const extensionEvents = this.getExtensionEvents(extensionId, 1000);

    // Check for unusual network activity patterns
    const networkEvents = extensionEvents.filter(e => e.eventType === RuntimeEventType.NETWORK_REQUEST);
    if (networkEvents.length > 100) {
      anomalies.push('High volume of network requests detected');
    }

    // Check for rapid file access
    const fileEvents = extensionEvents.filter(e => 
      e.eventType === RuntimeEventType.FILE_READ || 
      e.eventType === RuntimeEventType.FILE_WRITE
    );
    if (fileEvents.length > 200) {
      anomalies.push('Excessive file system activity detected');
    }

    // Check for credential access
    const credentialEvents = extensionEvents.filter(e => 
      e.eventType === RuntimeEventType.CREDENTIAL_ACCESS
    );
    if (credentialEvents.length > 0) {
      anomalies.push('Credential access activity detected');
    }

    return anomalies;
  }

  /**
   * Clear event history
   */
  public clearEvents(): void {
    this.events = [];
  }

  /**
   * Enable/disable monitoring
   */
  public setMonitoringEnabled(enabled: boolean): void {
    this.monitoringEnabled = enabled;
  }

  /**
   * Check if monitoring is enabled
   */
  public isMonitoringEnabled(): boolean {
    return this.monitoringEnabled;
  }
}

