# BEYLIM VSC Scanner - Technical Architecture

## Overview

The BEYLIM VSC Scanner is a comprehensive security extension designed to identify, analyze, and monitor potentially malicious or high-risk VSCode extensions. This document describes the technical architecture, design decisions, and implementation details.

## 0.3.0 Architecture Updates

- Added a **dashboard-first UX layer** with Reports Center workflows.
- Added **policy-aware tree grouping** (BLOCKLIST top-level, ALLOWLIST under SAFE).
- Added **scan trend persistence** and risk-delta calculations across snapshots.
- Added **timed suppression lifecycle** (parse, cleanup, apply) during scan execution.
- Added **incremental scan cache** with configurable TTL and telemetry counters.
- Added **scan lock hardening** to recover from stale in-progress states.
- Added **on-demand detail scan fallback** for extensions without cached result entries.

## Architecture Components

### 1. Core Services Layer

#### ExtensionDiscoveryService
**Purpose**: Discover and enumerate installed VSCode extensions

**Key Responsibilities**:
- Query VSCode Extension API for all installed extensions
- Extract metadata from package.json files
- Analyze extension capabilities and permissions
- Track installation history and sources
- Build extension inventory

**Implementation Details**:
- Uses `vscode.extensions.all` API
- Recursive file system traversal for extension analysis
- Caching mechanism for performance
- Metadata extraction from package.json

```typescript
class ExtensionDiscoveryService {
  async discoverExtensions(): Promise<ExtensionInfo[]>
  async getExtensionInfo(extensionId: string): Promise<ExtensionInfo>
  async analyzeExtensionCapabilities(info: ExtensionInfo): Promise<string[]>
  async getExtensionMetadata(info: ExtensionInfo): Promise<any>
}
```

#### StaticScannerService
**Purpose**: Perform static code analysis on extension files

**Key Responsibilities**:
- Scan JavaScript/TypeScript source files
- Apply pattern-based detection rules
- Analyze package.json for suspicious configurations
- Check dependencies for known vulnerabilities
- Detect code obfuscation techniques

**Implementation Details**:
- Pattern matching using regular expressions
- File system traversal with depth limits
- Multi-category threat detection
- Evidence collection with line numbers
- Confidence scoring for findings
- Incremental cache keying by version/install timestamp/settings
- Timed suppression filtering with expiry cleanup
- Session telemetry including cache hits/misses and suppressed findings

**Detection Categories**:
- Obfuscation (4 patterns)
- Network Activity (4 patterns)
- File Access (3 patterns)
- Code Execution (2 patterns)
- Credential Access (3 patterns)
- AI Integration (3 patterns)
- Malicious Patterns (3 patterns)
- Telemetry (2 patterns)

```typescript
class StaticScannerService {
  async scanExtension(info: ExtensionInfo): Promise<SecurityFinding[]>
  private scanPackageJSON(info: ExtensionInfo): SecurityFinding[]
  private async scanSourceCode(info: ExtensionInfo): Promise<SecurityFinding[]>
  private scanDependencies(info: ExtensionInfo): SecurityFinding[]
  private analyzePermissions(info: ExtensionInfo): SecurityFinding[]
}
```

#### RiskAnalyzerService
**Purpose**: Calculate risk scores and generate risk assessments

**Key Responsibilities**:
- Calculate comprehensive risk scores (0-100)
- Map scores to risk levels (Safe, Low, Medium, High, Critical)
- Generate explainable risk assessments
- Provide actionable recommendations
- Compare scan results over time

**Explainable score model (0.3.0)**:
- Weighted per-finding contributions are tracked by type:
  - CVE
  - Vulnerability
  - Over-Privileged
  - Behavioral
  - Reputation
- The engine then applies characteristics multiplier + category bonus and clamps to 0-100.
- Reports and extension details expose this breakdown for auditability.

**Risk Calculation Algorithm**:
```
Base Score = Σ(Severity Score × Confidence) for all findings

Severity Scores:
- Critical: 25 points
- High: 15 points
- Medium: 8 points
- Low: 3 points
- Info: 1 point

Multipliers:
- Builtin extensions: × 0.5
- Trusted publishers: × 0.7
- Pre-release versions: × 1.2

Category Bonuses:
- Multiple high-risk findings: +5 per additional finding
- Network + File Access: +10
- Network + Credentials: +15

Final Score = min(100, max(0, Base Score × Multipliers + Bonuses))
```

**Risk Level Mapping**:
- 0-19: Safe
- 20-39: Low
- 40-59: Medium
- 60-79: High
- 80-100: Critical

```typescript
class RiskAnalyzerService {
  calculateRiskScore(info: ExtensionInfo, findings: SecurityFinding[]): number
  getRiskLevel(score: number): RiskLevel
  generateScanResult(info: ExtensionInfo, findings: SecurityFinding[]): ScanResult
  explainRiskScore(result: ScanResult): string
  getRecommendedActions(result: ScanResult): string[]
}
```

#### RuntimeMonitorService
**Purpose**: Monitor extension runtime behavior

**Key Responsibilities**:
- Track file system operations
- Monitor terminal activity
- Detect suspicious runtime patterns
- Alert on anomalous behavior
- Collect runtime telemetry

**Implementation Details**:
- FileSystemWatcher for file operations
- Terminal event listeners
- Event buffering (last 1000 events)
- Pattern-based anomaly detection
- Real-time alerting

**Monitored Events**:
- File read/write operations
- Terminal open/close
- Clipboard changes (limited)
- Network requests (limited visibility)

```typescript
class RuntimeMonitorService {
  initialize(context: ExtensionContext): void
  getExtensionEvents(extensionId: string, limit: number): RuntimeEvent[]
  detectAnomalies(extensionId: string): string[]
  getEventStatistics(): EventStats
}
```

#### ReportGeneratorService
**Purpose**: Generate comprehensive security reports

**Key Responsibilities**:
- Aggregate scan results
- Generate audit reports
- Export to multiple formats (JSON, Markdown, HTML)
- Create executive summaries
- Provide recommendations

**Report Contents**:
- Total extensions scanned
- Risk distribution
- Top-risk extensions
- All findings
- Recommendations
- Summary statistics

```typescript
class ReportGeneratorService {
  generateAuditReport(results: ScanResult[]): AuditReport
  async exportToJSON(report: AuditReport): Promise<string>
  async exportToMarkdown(report: AuditReport): Promise<string>
  async exportToHTML(report: AuditReport): Promise<string>
  async saveReport(report: AuditReport, format: string): Promise<string>
}
```

#### PolicyManagerService
**Purpose**: Enforce security policies and governance

**Key Responsibilities**:
- Manage allow/block lists
- Evaluate extensions against policies
- Enforce risk-based rules
- Import/export policies
- Provide policy recommendations

**Policy Evaluation Flow**:
1. Check blocklist → BLOCK if present
2. Check allowlist → ALLOW if present
3. Evaluate risk level → Apply threshold rules
4. Default to ALLOW if not scanned

**Conflict Handling (0.3.0)**:
- If extension exists in both lists, **blocklist precedence** is enforced.
- Interactive prompts resolve conflicts on startup and during list updates.

```typescript
class PolicyManagerService {
  evaluateExtension(info: ExtensionInfo): {allowed, action, reason}
  async addToAllowList(extensionId: string): Promise<void>
  async addToBlockList(extensionId: string): Promise<void>
  async enforcePolicy(info: ExtensionInfo): Promise<void>
  exportPolicy(): string
  async importPolicy(policyJson: string): Promise<void>
}
```

### 2. User Interface Layer

#### DashboardViewProvider
**Purpose**: Webview dashboard for primary operations and reports.

**Key Features**:
- Risk snapshot cards and primary quick actions
- Reports Center export and history management
- Search/filter/sort/archive/delete workflows for report files
- Settings and command orchestration surface

#### treeGrouping Utilities
**Purpose**: Centralized policy-aware grouping logic used by tree UI.

**Key Features**:
- Excludes allowlisted results from regular risk buckets
- Keeps blocklist IDs in separate top-level collection
- Maintains deterministic sorting and dedup behavior

#### SecurityTreeViewProvider
**Purpose**: Provide visual representation of scan results

**Key Features**:
- Tree view in Explorer sidebar
- Grouping by risk level or publisher
- Color-coded risk indicators
- Click-to-view details
- Context menu actions

**Tree Structure**:
```
BEYLIM VSC Scanner
├─ 🔴 CRITICAL (2)
│  ├─ Extension A (95/100)
│  └─ Extension B (87/100)
├─ 🟠 HIGH (5)
│  ├─ Extension C (72/100)
│  └─ ...
└─ 🟡 MEDIUM (10)
   └─ ...
```

### 3. Detection Patterns

#### Pattern Categories

**Obfuscation Detection**:
- Base64 encoding/decoding
- Hex-encoded strings
- Dynamic code evaluation (eval, Function)
- String obfuscation (charCodeAt, fromCharCode)

**Network Activity Detection**:
- HTTP/HTTPS requests
- WebSocket connections
- Suspicious domains (pastebin, hastebin)
- Hardcoded IP addresses

**File Access Detection**:
- File write operations
- Sensitive file access (.ssh, .aws, credentials)
- Home directory access

**Code Execution Detection**:
- Process spawning (exec, spawn)
- Shell access (bash, powershell)

**Credential Access Detection**:
- Environment variable access
- VSCode secret storage
- Keychain access

**AI Integration Detection**:
- OpenAI API usage
- Code transmission patterns
- Other AI service integrations

**Malicious Pattern Detection**:
- Cryptocurrency mining
- Reverse shells/backdoors
- Data exfiltration patterns

## Data Flow

### Scan Flow
```
User triggers scan
    ↓
ExtensionDiscoveryService discovers extensions
    ↓
For each extension:
    StaticScannerService scans code
    ↓
    Generates SecurityFindings
    ↓
    RiskAnalyzerService calculates risk
    ↓
    PolicyManagerService evaluates policy
    ↓
    ScanResult created
    ↓
SecurityTreeViewProvider updates UI
    ↓
User views results
```

### Scan + Governance Flow (Visual)

```mermaid
flowchart LR
  A[Discover Extensions] --> B[Static + Live CVE + Reputation Checks]
  B --> C[Suppression Expiry Cleanup]
  C --> D[Apply Timed Suppressions]
  D --> E[Incremental Cache Decision]
  E --> F[Explainable Risk Score]
  F --> G[Policy Evaluation]
  G --> H[Tree + Dashboard Update]
  H --> I[Trend Snapshot Persist]
  I --> J[Report Generation]
```

### Runtime Monitoring Flow
```
Extension performs action
    ↓
VSCode event fired
    ↓
RuntimeMonitorService captures event
    ↓
Event analyzed for suspicious patterns
    ↓
If suspicious: Alert generated
    ↓
Event stored in buffer
```

## Performance Considerations

### Optimization Strategies

1. **Lazy Loading**: Services initialized only when needed
2. **Caching**: Incremental scan cache reused when extension/version/settings key is unchanged and cache is fresh
3. **Depth Limiting**: File traversal limited to 5-10 levels
4. **Exclusions**: node_modules, .git, dist folders skipped
5. **Batch Processing**: Extensions scanned in sequence to control resource usage
6. **Event Buffering**: Runtime events limited to last 1000
7. **Stale Lock Recovery**: scanInProgress lock auto-recovers when stale

### Performance Metrics

- Extension discovery: ~100ms for 50 extensions
- Static scan: 500ms - 2s per extension (depends on size)
- Risk calculation: <10ms per extension
- UI update: <100ms

## Security Considerations

### Extension Permissions

The BEYLIM VSC Scanner requires minimal permissions:
- Read access to extension directories
- No network access required
- No credential access
- Read-only file system access

### Privacy

- No data transmitted externally
- All scanning performed locally
- No telemetry by default
- User data never accessed

### False Positives

Strategies to minimize false positives:
- Confidence scoring
- Context-aware pattern matching
- Publisher reputation consideration
- Builtin extension trust
- User feedback mechanism (planned)

## Extension Points

### Adding New Detection Patterns

1. Define pattern in `src/utils/patterns.ts`:
```typescript
{
  id: 'CUSTOM_001',
  name: 'Pattern Name',
  pattern: /regex/gi,
  category: 'category-name',
  severity: 'high',
  description: 'What this detects',
  confidence: 0.8
}
```

2. Add to appropriate pattern array
3. Pattern automatically included in scans

### Custom Risk Scoring

Modify `RiskAnalyzerService.calculateRiskScore()` to adjust:
- Severity scores
- Multipliers
- Category bonuses

## Configuration

### Settings Structure

```json
{
  "securityAuditor.autoScanOnStartup": boolean,
  "securityAuditor.scanInterval": number,
  "securityAuditor.riskThreshold": "low"|"medium"|"high"|"critical",
  "securityAuditor.enableRuntimeMonitoring": boolean,
  "securityAuditor.enableAIMonitoring": boolean,
  "securityAuditor.alertOnAllowlistedHighRisk": boolean,
  "securityAuditor.alertOnHighRisk": boolean,
  "securityAuditor.staleScanDays": number,
  "securityAuditor.scanCacheMaxAgeMinutes": number,
  "securityAuditor.blockedExtensions": string[],
  "securityAuditor.allowedExtensions": string[],
  "securityAuditor.suppressedFindings": object,
  "securityAuditor.reportHistoryFolders": string[],
  "securityAuditor.reportArchiveFolder": string
}
```

## Testing Strategy

### Unit Tests
- Service method testing
- Pattern matching validation
- Risk calculation verification

### Integration Tests
- End-to-end scan flow
- UI interaction testing
- Policy enforcement testing

### Manual Testing
- Install various extensions
- Trigger scans
- Verify results accuracy
- Test false positive rate

## Future Enhancements

### Planned Features

1. **Machine Learning**: Train ML model on known malicious patterns
2. **Threat Intelligence**: Integration with external threat feeds
3. **Network Monitoring**: Intercept and analyze network traffic
4. **Code Similarity**: Detect code copied from known malware
5. **Reputation Database**: Maintain extension reputation scores
6. **Team Features**: Share policies across teams
7. **CI/CD Integration**: Scan extensions in build pipelines
8. **Advanced Behavioral Analysis**: Deep runtime monitoring

### Architecture Evolution

- Microservice architecture for scalability
- Cloud-based threat intelligence
- Real-time collaboration features
- Enterprise management console

## Troubleshooting

### Common Issues

**Slow Scans**:
- Check extension count
- Review scan depth settings
- Exclude large directories

**High Memory Usage**:
- Reduce event buffer size
- Clear scan cache
- Disable runtime monitoring

**False Positives**:
- Review pattern confidence scores
- Add to allowlist
- Adjust risk thresholds

## References

- [VSCode Extension API](https://code.visualstudio.com/api)
- [Extension Security Best Practices](https://code.visualstudio.com/api/references/extension-manifest)
- [OWASP Security Patterns](https://owasp.org/)
- [CWE Top 25](https://cwe.mitre.org/top25/)

