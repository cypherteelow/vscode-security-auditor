export interface PackageJSON {
  name?: string;
  displayName?: string;
  version?: string;
  publisher?: string;
  description?: string;
  activationEvents?: string[];
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  contributes?: {
    commands?: unknown[];
    configuration?: unknown;
    views?: unknown;
    debuggers?: unknown[];
    terminal?: unknown;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface ExtensionInfo {
  id: string;
  displayName: string;
  version: string;
  publisher: string;
  description: string;
  installPath: string;
  isBuiltin: boolean;
  packageJSON: PackageJSON;
  lastScanned?: Date;
  riskScore?: number;
  riskLevel?: RiskLevel;
  findings?: SecurityFinding[];
  communityReputation?: CommunityReputation;
  communitySignals?: CommunityReputation[];
}

export interface CommunityReputation {
  source: 'vscode-marketplace' | 'github';
  marketplaceFound?: boolean;
  repositoryFound?: boolean;
  installs?: number;
  averageRating?: number;
  ratingCount?: number;
  latestVersion?: string;
  installedVersion?: string;
  updateAvailable?: boolean;
  stars?: number;
  openIssues?: number;
  archived?: boolean;
  repositoryUrl?: string;
  sentiment: 'positive' | 'mixed' | 'caution' | 'unknown';
  summary: string;
}

export interface SecurityFinding {
  id: string;
  severity: Severity;
  category: FindingCategory;
  findingType?: FindingType;
  title: string;
  description: string;
  evidence: string;
  recommendation: string;
  cwe?: string;
  cveId?: string;
  location?: CodeLocation;
  confidence: number;
}

export enum FindingType {
  BEHAVIORAL = 'behavioral',
  OVER_PRIVILEGED = 'over-privileged',
  VULNERABILITY = 'vulnerability',
  CVE = 'cve',
  REPUTATION = 'reputation'
}

export interface CodeLocation {
  file: string;
  line?: number;
  column?: number;
  snippet?: string;
}

export enum RiskLevel {
  SAFE = 'safe',
  LOW = 'low',
  MEDIUM = 'medium',
  HIGH = 'high',
  CRITICAL = 'critical'
}

export enum Severity {
  INFO = 'info',
  LOW = 'low',
  MEDIUM = 'medium',
  HIGH = 'high',
  CRITICAL = 'critical'
}

export enum FindingCategory {
  OBFUSCATION = 'obfuscation',
  SUSPICIOUS_API = 'suspicious-api',
  NETWORK_ACTIVITY = 'network-activity',
  FILE_ACCESS = 'file-access',
  CREDENTIAL_ACCESS = 'credential-access',
  CODE_EXECUTION = 'code-execution',
  DATA_EXFILTRATION = 'data-exfiltration',
  AI_INTEGRATION = 'ai-integration',
  UNSAFE_DEPENDENCY = 'unsafe-dependency',
  PERMISSIONS = 'permissions',
  TELEMETRY = 'telemetry',
  MALICIOUS_PATTERN = 'malicious-pattern',
  REPUTATION = 'reputation'
}

export interface ScanResult {
  extensionInfo: ExtensionInfo;
  scanDate: Date;
  riskScore: number;
  riskLevel: RiskLevel;
  findings: SecurityFinding[];
  summary: ScanSummary;
  riskBreakdown?: RiskScoreBreakdown;
}

export interface RiskTypeContributions {
  cve: number;
  vulnerability: number;
  overPrivileged: number;
  behavioral: number;
  reputation: number;
}

export interface RiskScoreBreakdown {
  weightedFindingScore: number;
  typeContributions: RiskTypeContributions;
  characteristicsMultiplier: number;
  categoryBonus: number;
  preNormalizationScore: number;
  finalScore: number;
}

export interface ScanTrendSummary {
  hasBaseline: boolean;
  previousScannedAt?: string;
  currentScannedAt: string;
  riskDistributionDelta: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    safe: number;
  };
  movedToHigherRisk: number;
  movedToLowerRisk: number;
  unchangedRisk: number;
  newlyObserved: number;
  noLongerObserved: number;
}

export interface ScanSummary {
  totalFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  infoFindings: number;
  categoryCounts: Map<FindingCategory, number>;
}

export interface ScannerConfig {
  enableStaticAnalysis: boolean;
  enableRuntimeMonitoring: boolean;
  enableAIMonitoring: boolean;
  riskThreshold: RiskLevel;
  autoScanOnStartup: boolean;
  scanInterval: number;
  blockedExtensions: string[];
  allowedExtensions: string[];
}

export interface RuntimeEvent {
  extensionId: string;
  timestamp: Date;
  eventType: RuntimeEventType;
  details: any;
  riskScore: number;
}

export enum RuntimeEventType {
  FILE_READ = 'file-read',
  FILE_WRITE = 'file-write',
  NETWORK_REQUEST = 'network-request',
  COMMAND_EXECUTION = 'command-execution',
  CREDENTIAL_ACCESS = 'credential-access',
  SUSPICIOUS_BEHAVIOR = 'suspicious-behavior'
}

export interface AIExtensionBehavior {
  extensionId: string;
  aiEndpoints: string[];
  dataTransmitted: boolean;
  promptInjectionDetected: boolean;
  codeSharing: boolean;
  riskLevel: RiskLevel;
}

export interface PolicyConfig {
  enforcementMode: 'monitor' | 'warn' | 'block';
  allowList: string[];
  blockList: string[];
  riskThresholds: {
    [key in RiskLevel]?: PolicyAction;
  };
}

export enum PolicyAction {
  ALLOW = 'allow',
  WARN = 'warn',
  BLOCK = 'block'
}

export interface AuditReport {
  generatedAt: Date;
  totalExtensions: number;
  scannedExtensions: number;
  riskDistribution: Map<RiskLevel, number>;
  topRisks: ExtensionInfo[];
  findings: SecurityFinding[];
  recommendations: string[];
  scanResults?: ScanResult[];
  trend?: ScanTrendSummary;
}
