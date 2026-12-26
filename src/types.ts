export interface PackageJSON {
  name?: string;
  displayName?: string;
  version?: string;
  publisher?: string;
  description?: string;
  main?: string;
  browser?: string;
  activationEvents?: string[];
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  extensionDependencies?: string[];
  extensionKind?: string[];
  enabledApiProposals?: string[];
  capabilities?: {
    untrustedWorkspaces?: { supported?: boolean | 'limited'; description?: string };
    virtualWorkspaces?: boolean | { supported?: boolean | 'limited' };
    [key: string]: unknown;
  };
  repository?: string | { type?: string; url?: string; repo?: string };
  homepage?: string;
  bugs?: string | { url?: string };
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

export type ExtensionProvenance = 'gallery' | 'vsix' | 'builtin' | 'unknown';

export interface BundleStats {
  totalFiles: number;
  scannedFiles: number;
  skippedFiles: number;
  totalBytes: number;
  nativeBinaries: string[];
  executables: string[];
  scripts: string[];
  bundlerDetected: boolean;
  hasNodeModules: boolean;
}

export interface ExtensionInfo {
  id: string;
  displayName: string;
  version: string;
  publisher: string;
  publisherDisplayName?: string;
  description: string;
  installPath: string;
  isBuiltin: boolean;
  packageJSON: PackageJSON;
  provenance?: ExtensionProvenance;
  installedAt?: number;
  isPreRelease?: boolean;
  mainEntry?: string;
  bundle?: BundleStats;
  trustTier?: TrustTier;
  lastScanned?: Date;
  riskScore?: number;
  riskLevel?: RiskLevel;
  findings?: SecurityFinding[];
  communityReputation?: CommunityReputation;
  communitySignals?: CommunityReputation[];
}

export type TrustTier =
  | 'builtin'
  | 'trusted-publisher'
  | 'verified-established'
  | 'verified'
  | 'established'
  | 'community'
  | 'unlisted'
  | 'unknown';

export interface CommunityReputation {
  source: 'vscode-marketplace' | 'github';
  marketplaceFound?: boolean;
  repositoryFound?: boolean;
  lookupError?: string;
  installs?: number;
  averageRating?: number;
  ratingCount?: number;
  latestVersion?: string;
  installedVersion?: string;
  updateAvailable?: boolean;
  publisherVerified?: boolean;
  publisherDomain?: string;
  publisherDisplayName?: string;
  releaseDate?: string;
  lastUpdated?: string;
  preview?: boolean;
  sourceUrl?: string;
  stars?: number;
  openIssues?: number;
  archived?: boolean;
  pushedAt?: string;
  license?: string;
  repositoryUrl?: string;
  sentiment: 'positive' | 'mixed' | 'caution' | 'unknown';
  summary: string;
}

export type FindingSource =
  | 'static'
  | 'manifest'
  | 'bundle'
  | 'dependency'
  | 'offline-db'
  | 'osv'
  | 'nvd'
  | 'marketplace'
  | 'github'
  | 'provenance'
  | 'scanner';

export interface FindingReference {
  label: string;
  url: string;
}

export interface FindingPackageInfo {
  name: string;
  version: string;
  declaredRange?: string;
  installed: boolean;
  fixedVersion?: string;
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
  confidence: number;
  cwe?: string;
  cveId?: string;
  location?: CodeLocation;
  locations?: CodeLocation[];
  occurrences?: number;
  source?: FindingSource;
  references?: FindingReference[];
  cvss?: { score: number; vector?: string; version?: string; source?: 'osv' | 'nvd' };
  kev?: boolean;
  package?: FindingPackageInfo;
  /** Verified evidence (published CVE, malicious indicator). Never discounted by trust context. */
  hard?: boolean;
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
  REPUTATION = 'reputation',
  PERSISTENCE = 'persistence',
  IMPERSONATION = 'impersonation'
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

export interface FindingImpact {
  findingId: string;
  title: string;
  type: FindingType;
  severity: Severity;
  confidence: number;
  occurrences: number;
  hard: boolean;
  impact: number;
}

export interface RiskScoreBreakdown {
  model: 'beylim-v2';
  topDriver?: FindingImpact;
  topImpact: number;
  additionalImpact: number;
  additionalCount: number;
  additionalCap: number;
  aggregate: number;
  combinationMultiplier: number;
  combinationReasons: string[];
  contextMultiplier: number;
  contextReasons: string[];
  contextSkippedReason?: string;
  floor?: { value: number; reason: string };
  preClampScore: number;
  finalScore: number;
  typeContributions: RiskTypeContributions;
  findingImpacts: FindingImpact[];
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
  movers?: Array<{ extensionId: string; displayName?: string; from: RiskLevel; to: RiskLevel; fromScore: number; toScore: number }>;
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
  details: Record<string, unknown>;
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

export const RISK_LEVEL_ORDER: RiskLevel[] = [
  RiskLevel.CRITICAL,
  RiskLevel.HIGH,
  RiskLevel.MEDIUM,
  RiskLevel.LOW,
  RiskLevel.SAFE
];

export const SEVERITY_ORDER: Severity[] = [
  Severity.CRITICAL,
  Severity.HIGH,
  Severity.MEDIUM,
  Severity.LOW,
  Severity.INFO
];

export function severityRank(severity: Severity | string): number {
  switch (String(severity).toLowerCase()) {
    case Severity.CRITICAL: return 0;
    case Severity.HIGH: return 1;
    case Severity.MEDIUM: return 2;
    case Severity.LOW: return 3;
    case Severity.INFO: return 4;
    default: return 5;
  }
}

export function riskRank(level: RiskLevel | string): number {
  switch (String(level).toLowerCase()) {
    case RiskLevel.CRITICAL: return 4;
    case RiskLevel.HIGH: return 3;
    case RiskLevel.MEDIUM: return 2;
    case RiskLevel.LOW: return 1;
    default: return 0;
  }
}
