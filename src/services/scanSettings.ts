import * as vscode from 'vscode';

export type TrustSensitivity = 'strict' | 'normal' | 'lenient';

export interface ScanSettings {
  aiMonitoring: boolean;
  liveCve: boolean;
  nvdCrossCheck: boolean;
  onlineReputation: boolean;
  githubReputation: boolean;
  scanDevDependencies: boolean;
  trustedVendorScoring: boolean;
  trustedVendorSensitivity: TrustSensitivity;
  cacheMaxAgeMinutes: number;
  maxFilesPerExtension: number;
  maxFileSizeBytes: number;
  maxTotalBytes: number;
}

export function readScanSettings(): ScanSettings {
  const config = vscode.workspace.getConfiguration('securityAuditor');
  const sensitivityRaw = config.get<string>('trustedVendorSensitivity', 'normal');
  const sensitivity: TrustSensitivity = sensitivityRaw === 'strict' || sensitivityRaw === 'lenient' ? sensitivityRaw : 'normal';

  return {
    aiMonitoring: config.get<boolean>('enableAIMonitoring', true),
    liveCve: config.get<boolean>('enableLiveCveChecks', true),
    nvdCrossCheck: config.get<boolean>('enableNvdCrossCheck', true),
    onlineReputation: config.get<boolean>('enableOnlineReputation', true),
    githubReputation: config.get<boolean>('enableGitHubReputation', true),
    scanDevDependencies: config.get<boolean>('scanDevDependencies', false),
    trustedVendorScoring: config.get<boolean>('enableTrustedVendorScoring', true),
    trustedVendorSensitivity: sensitivity,
    cacheMaxAgeMinutes: Math.max(0, config.get<number>('scanCacheMaxAgeMinutes', 120)),
    maxFilesPerExtension: Math.max(50, config.get<number>('maxFilesPerExtension', 800)),
    maxFileSizeBytes: 6 * 1024 * 1024,
    maxTotalBytes: 96 * 1024 * 1024
  };
}
