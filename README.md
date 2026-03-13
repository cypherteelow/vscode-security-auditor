# BEYLIM VSC Scanner

A security scanner for VS Code extensions — built for **individual developers** and **teams** alike. BEYLIM VSC Scanner detects CVEs, suspicious code patterns, over-privileged permissions, and behavioral anomalies in your installed extensions, helping you protect your environment, source code, credentials, and intellectual property.

Whether you're a solo developer vetting your own extensions or a security team enforcing governance across an organization, BEYLIM gives you practical, evidence-based visibility and control.

Learn more at [beylim.ca](https://beylim.ca/).

## 🔒 Overview

VS Code extensions operate with significant access to your workspace, files, credentials, and system resources. Most tools lack visibility into extension behavior, creating a growing attack surface in development environments. BEYLIM VSC Scanner provides practical, evidence-based security visibility for individual developers, engineering teams, and security teams.

## ✨ Features

### 🔍 Extension Discovery & Enumeration
- Automatically detect all installed extensions
- Collect comprehensive metadata about each extension
- Monitor extension capabilities and permissions

### 🛡️ Static Code Analysis
- Scan extension code for malicious patterns
- Detect obfuscated or suspicious code
- Identify unsafe API usage
- Analyze dependencies for vulnerabilities
- Resolve live CVE exposure using NIST NVD as primary with OSV corroboration by default
- Detect suspicious network endpoints
- Identify credential access patterns

### 📊 Risk Scoring & Assessment
- Calculate comprehensive risk scores (0-100)
- Classify extensions by risk level (Safe, Low, Medium, High, Critical)
- Provide explainable risk analysis
- Generate detailed security findings with recommendations

### 👁️ Runtime Behavioral Monitoring
- Monitor file system activity
- Track network communications
- Detect abnormal extension behavior
- Alert on suspicious patterns
- Monitor credential access attempts

### 🤖 AI Extension Monitoring
- Detect code transmission to AI services
- Monitor OpenAI, Anthropic, and other AI platforms
- Identify potential data exfiltration to AI endpoints
- Track prompt injection attempts

### 📈 Reporting & Visibility
- Generate comprehensive audit reports
- Open a visual in-editor security report panel
- Export reports in JSON, Markdown, or HTML formats
- Generate and export a one-page executive security view in HTML or Markdown
- Generate and export extension-specific breakdown reports
- Verify scanner behavior with a settings evidence report
- Track risk movement with a dedicated trend view
- Manage past reports from the Dashboard (search, filter, sort, archive, delete)
- View detailed security findings
- Track findings by severity and category
- Executive summary generation

### 🔐 Policy Enforcement & Governance
- Maintain allow/block lists for extensions
- Configure risk-based policies
- Automated policy enforcement
- Enforce blocklist precedence over allowlist with conflict guardrails
- Time-bound false-positive suppressions with expiration
- Detect stale scan data and show freshness indicators in tree views
- Centralized policy management for any VS Code user
- Bulk policy management

## 🆕 Version 0.3.4 Highlights

- **Redesigned Extension Detail view** now renders as a visual technical breakdown instead of a flat report:
  - Rich card-based layout with hero header, risk ring, severity chips, and metadata grid
  - Community intelligence panel with side-by-side Marketplace and GitHub signal cards
  - Grouped finding cards with severity badges, CVE advisory links, and confidence indicators
  - Top score-contributor table with weighted values for risk-driver transparency
- **Improved GitHub repository validation**:
  - Enhanced URL extraction from `repository`, `repository.repo`, `bugs.url`, and `homepage` fields
  - Robust URL parsing for `git+https://`, `git+ssh://`, `git@github.com:owner/repo` SSH, and standard HTTPS formats
  - HTTP-specific error messages: 404 (not found/private), 403 (rate limit), 422 (invalid path)
  - New REP_010 positive finding for well-maintained repos (100+ stars, <50 open issues)
  - REP_003 now triggers only on actual lookup failures, not missing URLs
- **Updated Beylim SVG logo** displayed centered in the Dashboard hero section
- **Scope-safe reporting clarity** across full, executive, and extension reports:
  - side-by-side comparison of extension risk-level counts vs finding-severity counts
  - explicit labels for all-findings totals vs subset tables
  - extension-only scope messaging in extension breakdown reports
- **Detailed findings now include explicit finding type labels** in JSON, Markdown, and HTML exports.
- **Configurable detailed finding filtering** via `securityAuditor.reportDetailedFindingTypes`.
- **Configurable risk type weighting** via `securityAuditor.findingTypeWeights` with recommended baseline defaults:
  - CVE `1.6`, Vulnerability `1.2`, Over-Privileged `0.75`, Reputation `0.5`, Behavioral `1.3`
- **Expanded in-product deep dive** (`How Scanning Works`) with:
  - end-to-end scan pipeline
  - score interpretation guidance
  - active settings display
  - glossary of key terms
- **NVD/OSV evidence model and telemetry remain aligned** with settings-verification output.

## 🆕 Version 0.3.6 Highlights

- **All five risk levels always visible** in Scan Results tree view — zero-count groups display as non-expandable instead of being hidden.
- **All five finding type driver counts** (CVE, Vulnerability, Over-Privileged, Behavioral, Reputation) shown in tree view group descriptions and tooltips.
- **Dedicated detail sections for all five finding types** in every report format: Vulnerability Findings, Behavioral Findings, and Reputation Findings join the existing CVE and Over-Privileged sections.
- **Scoring Methodology section** embedded in every report format (JSON, Markdown, HTML, Executive, Extension) explaining the complete formula, weights, multipliers, and risk thresholds.
- **Trusted vendor CRITICAL cap** — trusted publishers without CVEs or HIGH/CRITICAL behavioral findings are capped at HIGH (79); category bonuses are scaled by the trust multiplier for consistent reduction.
- **`enableTrustedVendorScoring` setting** — toggle all trusted vendor scoring reductions on/off.
- **Checklist-style Allow/Block Extension** commands with multi-select quick picks for managing policy lists.
- **JSON export expanded** with `vulnerabilityRegistry`, `behavioralRegistry`, and `reputationRegistry` arrays.
- **Documentation fully synchronized** across ARCHITECTURE.md, PROJECT_SUMMARY.md, DEVELOPMENT.md, USER_GUIDE.md, CHANGELOG.md, and README.md.

Detailed release narrative:

- `release-notes/BSA Release Notes V0.3.4.md`

## 📘 0.3 Deep Dive Guide

For a full operator-level walkthrough of every new capability, including step-by-step usage and visual workflows, see:

- `Docs/WHATS_NEW_0.3_DEEP_DIVE.md`

```mermaid
flowchart TD
  A[Run Scan] --> B[Review Details / Breakdown]
  B --> C[Apply Policy or Timed Suppression]
  C --> D[Check Trend Delta]
  D --> E[Export + Archive Reports]
```

## 🚀 Getting Started

### Installation

1. Open VSCode
2. Go to Extensions (Ctrl+Shift+X)
3. Search for "BEYLIM VSC Scanner"
4. Click Install

### Quick Start

1. After installation, the extension activates automatically
2. Open the **BEYLIM VSC Scanner** view in the Explorer sidebar
3. Click "Scan All Extensions" or run the command:
   - Press `Ctrl+Shift+P` (Windows/Linux) or `Cmd+Shift+P` (Mac)
   - Type "BEYLIM VSC Scanner: Scan All Extensions"
4. Review the results in the BEYLIM VSC Scanner panel

## 🖼️ UI Preview

```text
Explorer Sidebar
└─ BEYLIM VSC Scanner
   ├─ Dashboard (webview)
   │  ├─ Risk Snapshot cards
   │  ├─ Reports Center
   │  ├─ Security Settings actions
    │  ├─ All Dashboard Actions selector
    │  └─ How It Works panel
   ├─ Scan Results
   │  ├─ BLOCKLIST (top-level)
   │  ├─ CRITICAL/HIGH/MEDIUM/LOW/SAFE groups
   │  └─ ALLOWLIST subgroup under SAFE
   └─ Quick Actions
```

```mermaid
flowchart LR
  A[Discover Extensions] --> B[Static + Live CVE Scan (NVD Primary + OSV Corroboration)]
  B --> C[Suppression + Cache Layer]
  C --> D[Explainable Risk Scoring]
  D --> E[Policy Evaluation]
  E --> F[Tree + Dashboard Views]
  F --> G[Reports + Trend View]
```

## 📋 Commands

Access all commands via Command Palette (`Ctrl+Shift+P` or `Cmd+Shift+P`):

- **BEYLIM VSC Scanner: Scan All Extensions** - Scan all installed extensions
- **BEYLIM VSC Scanner: Scan Specific Extension** - Scan a single extension
- **BEYLIM VSC Scanner: Open Dashboard** - Focus the BEYLIM VSC Scanner sidebar UI
- **BEYLIM VSC Scanner: Show Security Report** - Open visual in-editor security report panel
- **BEYLIM VSC Scanner: Show Executive View** - Open one-page executive security summary
- **BEYLIM VSC Scanner: Show Extension Breakdown** - Open one extension's full report panel
- **BEYLIM VSC Scanner: Export Report** - Export report in multiple formats
- **BEYLIM VSC Scanner: Export Executive View** - Save one-page executive security summary as HTML/Markdown
- **BEYLIM VSC Scanner: Export Extension Breakdown** - Save one extension's detailed report
- **BEYLIM VSC Scanner: Refresh Extension List** - Refresh the extension list
- **BEYLIM VSC Scanner: View Extension Details** - Open visual technical breakdown with risk ring, community intelligence, and grouped findings
- **BEYLIM VSC Scanner: Block Extension** - Open checklist to add or remove blocked extensions
- **BEYLIM VSC Scanner: Allow Extension** - Open checklist to add or remove allowed extensions
- **BEYLIM VSC Scanner: Show Risk Trend View** - View movement and deltas since prior scans
- **BEYLIM VSC Scanner: Suppress Finding (Timed)** - Suppress validated false positives until expiry
- **BEYLIM VSC Scanner: How Scanning Works** - Open a deep-dive explainer for pipeline, scoring logic, section scope, and glossary
- **BEYLIM VSC Scanner: About BEYLIM** - Open product and platform information
- **BEYLIM VSC Scanner: Verify Settings Effectiveness** - Open a runtime evidence report proving settings behavior from the latest scan
- **BEYLIM VSC Scanner: Open Settings** - Open BEYLIM VSC Scanner settings

## 🗂️ Reports Center

Use the BEYLIM VSC Scanner Dashboard to manage report lifecycle in one place:

- Open **BEYLIM VSC Scanner: Open Dashboard**
- Go to **Reports Center**
- Export new reports (JSON, Markdown, HTML, Executive View)
- Manage past reports with actions:
  - **Open**
  - **Reveal**
  - **Folder**
  - **Archive**
  - **Delete** (with confirmation)
- Find reports quickly with built-in search, format filtering, and sorting

## 🧭 What the Scanner Checks

BEYLIM VSC Scanner classifies findings into five clear types:

- **Known CVEs**: Dependency version matches a known vulnerable range with a CVE identifier.
- **Vulnerabilities**: Risky dependency/security issues that may not have a CVE identifier.
- **Over-Privileged**: Broad capabilities (for example always-active extension, terminal/debugger access).
- **Reputation**: Marketplace and repository trust/freshness context.
- **Behavioral/Suspicious Patterns**: Obfuscation, suspicious execution, credential access, or potential exfiltration indicators.

### Trusted Vendor Handling

- Extensions from trusted vendors and built-in extensions receive a trust adjustment to reduce false positives.
- Trusted status does **not** suppress known CVE findings.
- Risk score remains a prioritization signal; findings should be reviewed in context.

## 🔄 Live Intelligence (How Data Stays Current)

- **Live CVEs:** During each scan, dependency CVEs are checked with NVD as primary and OSV corroboration enabled by default.
- **Community Signals:** During each scan, Marketplace and (optionally) GitHub metadata are refreshed.
- **GitHub Repository Validation:** Extracts repository URLs from `repository`, `repository.repo`, `bugs.url`, and `homepage` fields in `package.json`. Supports `git+https://`, `git+ssh://`, `git@github.com:` SSH, and standard HTTPS URL formats. Reports specific HTTP errors (404 not found/private, 403 rate limit, 422 invalid path) instead of generic failure messages.
- **Version Freshness:** Installed extension version is compared with latest Marketplace version when available.
- **Built-in Extensions:** Some built-in VS Code components may not have Marketplace listings; this is expected.
- **Important:** Community and popularity signals are supporting context, not proof of safety.

## 🧠 How Scanning Works (Deep Dive + Glossary)

Use command: **BEYLIM VSC Scanner: How Scanning Works** to open the in-product deep dive.

The deep dive explains:

- End-to-end scan stages from discovery to report generation
- Why section counts can differ (extension risk counts vs finding severity counts vs filtered detailed findings)
- Risk-score drivers and current active settings
- Recommended baseline weight profile and tuning guidance
- Full glossary for key security and scoring terms

## ⚙️ Configuration

Configure the extension via VSCode settings (`File > Preferences > Settings` or `Ctrl+,`):

### General Settings

```json
{
  // Auto-scan extensions on VSCode startup
  "securityAuditor.autoScanOnStartup": true,
  
  // Scan interval in milliseconds (default: 1 hour)
  "securityAuditor.scanInterval": 3600000,
  
  // Minimum risk level to trigger alerts
  "securityAuditor.riskThreshold": "medium",
  
  // Show notifications for high-risk extensions
  "securityAuditor.alertOnHighRisk": true,

  // Alert if an allowlisted extension escalates to HIGH/CRITICAL
  "securityAuditor.alertOnAllowlistedHighRisk": true,

  // Mark results stale after this many days
  "securityAuditor.staleScanDays": 3,

  // Incremental cache max age (0 disables cache reuse)
  "securityAuditor.scanCacheMaxAgeMinutes": 120,

  // Trusted vendor sensitivity: strict | normal | lenient
  "securityAuditor.trustedVendorSensitivity": "normal",

  // Enable/disable trusted vendor scoring reductions and CRITICAL cap
  "securityAuditor.enableTrustedVendorScoring": true
}
```

### Monitoring Settings

```json
{
  // Enable runtime behavioral monitoring
  "securityAuditor.enableRuntimeMonitoring": true,
  
  // Monitor AI-powered extensions
  "securityAuditor.enableAIMonitoring": true,

  // Enable live CVE checks using NVD (primary) plus OSV corroboration
  "securityAuditor.enableLiveCveChecks": true,

  // Validate discovered CVEs against NIST NVD and mark dual-source corroboration
  "securityAuditor.enableNvdCrossCheck": true,

  // Query VS Code Marketplace for community trust signals
  "securityAuditor.enableOnlineReputation": true,

  // Include GitHub repository activity signal when repository URL is available
  "securityAuditor.enableGitHubReputation": true
}
```

### Policy Settings

```json
{
  // Explicitly allowed extensions (bypass scanning)
  "securityAuditor.allowedExtensions": [
    "ms-vscode.cpptools",
    "ms-python.python"
  ],
  
  // Blocked extensions
  "securityAuditor.blockedExtensions": [
    "suspicious-publisher.extension-id"
  ],

  // Timed finding suppressions (false-positive control)
  "securityAuditor.suppressedFindings": {
    "publisher.extension": [
      {
        "findingId": "PKG_001",
        "createdAt": "2026-03-08T14:00:00.000Z",
        "expiresAt": "2026-04-07T14:00:00.000Z",
        "reason": "Validated false positive"
      }
    ]
  }
}
```

### Report Settings

```json
{
  // Additional folders to include in Dashboard > Past Reports
  "securityAuditor.reportHistoryFolders": [
    "C:\\SecurityReports",
    "%USERPROFILE%\\Documents\\VSCodeSecurityReports"
  ],

  // Archive destination used by Dashboard > Archive action
  "securityAuditor.reportArchiveFolder": "security-report-archive",

  // Which finding types appear in detailed findings sections
  // (summary totals remain unfiltered)
  "securityAuditor.reportDetailedFindingTypes": [
    "cve",
    "vulnerability",
    "over-privileged",
    "reputation",
    "behavioral"
  ]
}
```

### Risk Scoring Settings

```json
{
  // Relative type importance in risk scoring (recommended baseline)
  "securityAuditor.findingTypeWeights": {
    "cve": 1.6,
    "vulnerability": 1.2,
    "overPrivileged": 0.75,
    "reputation": 0.5,
    "behavioral": 1.3
  }
}
```

- `reportHistoryFolders` supports absolute paths, relative paths, and environment variables.
- Relative paths resolve from the first workspace folder.
- There is no in-dashboard "pin folder" button; additional folders are set with `securityAuditor.reportHistoryFolders`.
- `reportDetailedFindingTypes` controls only detailed tables/cards in report outputs.
- `findingTypeWeights` adjusts score emphasis by finding type.

## 🎯 Risk Levels

Extensions are classified into five risk levels:

Risk levels are based on finding drivers (for example CVEs, over-privileged permissions, vulnerabilities, and behavioral indicators), not only a single severity label.

| Risk Level | Score Range | Description |
|------------|-------------|-------------|
| 🛡️ **SAFE** | 0-19 | No significant security concerns |
| 🟢 **LOW** | 20-39 | Minor concerns, generally safe |
| 🟡 **MEDIUM** | 40-59 | Moderate concerns, review recommended |
| 🟠 **HIGH** | 60-79 | Significant concerns, careful review required |
| 🔴 **CRITICAL** | 80-100 | Severe security risks, immediate action required |

### Score Interpretation

- Scores are normalized to `0..100` for prioritization.
- Scoring reflects finding severity, confidence, risk type, and extension context.
- The extension details view shows top weighted findings to explain major risk drivers.

Trusted/built-in extensions get multiplier reductions, but severe findings (especially CVE/high-risk behavioral) can still produce HIGH/CRITICAL scores. Without those severe findings, trusted vendors are capped at HIGH (79) and cannot reach CRITICAL.

## 🔍 Detection Categories

The scanner detects security issues across multiple categories:

### 🎭 Obfuscation
- Base64 encoding/decoding
- Hex-encoded strings
- Dynamic code evaluation (`eval`, `Function`)
- String obfuscation techniques
- Minified or packed code

### 🌐 Network Activity
- HTTP/HTTPS requests
- WebSocket connections
- Communication with paste sites
- Hardcoded IP addresses
- Suspicious endpoints

### 📁 File Access
- File system operations
- Access to sensitive directories (`.ssh`, `.aws`, credentials)
- Home directory access
- Unusual file permissions

### ⚙️ Code Execution
- Command execution
- Shell access
- Process spawning
- Dynamic script loading

### 🔑 Credential Access
- Environment variable access
- VSCode secret storage
- Keychain/credential manager access
- API keys and tokens

### 🤖 AI Integration
- OpenAI API usage
- Code transmission patterns
- Third-party AI services
- Data sharing with AI platforms

### ⚠️ Malicious Patterns
- Cryptocurrency mining
- Reverse shells/backdoors
- Data exfiltration patterns
- Known malware signatures

### 📡 Telemetry
- Analytics tracking
- Telemetry reporters
- Usage data collection

## 📊 Understanding Findings

Each security finding includes:

- **Severity**: Critical, High, Medium, Low, or Info
- **Category**: The type of security concern
- **Description**: What was detected
- **Evidence**: Specific code or patterns found
- **Location**: File and line number (when applicable)
- **Confidence**: How likely this is a real issue (0-100%)
- **Recommendation**: Suggested actions

## 🛠️ Use Cases

### For Individual Developers
- Audit your personal extensions before using them
- Identify extensions that may access your credentials
- Monitor which extensions communicate with external services
- Make informed decisions about which extensions to trust
- Stay ahead of newly discovered CVEs in your extension stack

### For Security Teams
- Establish centralized extension governance
- Monitor extension usage across development teams
- Enforce security policies with allow/block lists
- Generate compliance reports
- Detect rogue or malicious extensions

### For Organizations
- Maintain approved extension lists
- Block high-risk extensions automatically
- Monitor AI-powered coding assistants
- Audit extension permissions and capabilities
- Generate executive security reports
- Ensure compliance with company security policies

## 📖 Best Practices

### Regular Scanning
- Enable auto-scan on startup
- Perform manual scans after installing new extensions
- Review findings weekly

### Policy Management
- Maintain an allowlist of vetted extensions
- Block extensions with critical risk levels
- Review and update policies regularly

### Risk Assessment
- Investigate all Critical and High-risk findings
- Understand why an extension needs specific permissions
- Look for alternative extensions with better security

### Monitoring
- Enable runtime monitoring for production use
- Review anomaly detection alerts
- Track changes in extension risk scores

## 🔬 Technical Details

### Scanning Methodology

1. **Discovery Phase**: Enumerate all installed extensions and collect metadata
2. **Static Analysis**: Scan extension code for suspicious patterns using regex and AST analysis
3. **Dependency Analysis**: Check for known vulnerable or suspicious dependencies
4. **Risk Calculation**: Calculate risk score based on findings, confidence, and extension characteristics
5. **Policy Evaluation**: Check against allow/block lists and risk thresholds
6. **Reporting**: Generate detailed findings with context and recommendations

### Risk Scoring Algorithm

Risk scores are calculated using:
- **Finding Severity Weight**: Critical (25), High (15), Medium (8), Low (3), Info (1)
- **Confidence Multiplier**: Each finding's confidence score (0–1)
- **Finding Type Weight**: CVE (1.6), Behavioral (1.3), Vulnerability (1.2), Over-Privileged (0.75), Reputation (0.5) — configurable via `securityAuditor.findingTypeWeights`
- **Characteristics Multiplier**: Built-in (× 0.5), trusted publisher (varies by `trustedVendorSensitivity`: strict 0.85, normal 0.7, lenient 0.6), pre-release 0.x (× 1.2)
- **Category Bonuses**: Network + file access (+10), network + credentials (+15), repeated high-risk categories (+5 per additional). For trusted vendors, category bonuses are also scaled by the characteristics multiplier.
- **Formula**: `finalScore = round(min(100, max(0, Σ(severity × confidence × typeWeight) × characteristicsMultiplier + scaledCategoryBonus)))`
- **Trusted Vendor CRITICAL Cap**: Trusted vendors without CVEs or HIGH/CRITICAL behavioral findings are capped at HIGH (79) — they cannot reach CRITICAL on over-privileged or reputation signals alone. Toggle this behavior with `securityAuditor.enableTrustedVendorScoring`.

### Performance Considerations

- Static scanning is performed in the background
- Runtime monitoring has minimal performance impact (<1% CPU)
- Large extensions may take longer to scan
- Results are cached to avoid redundant scans

## ⚠️ Limitations

- Cannot detect all types of malicious behavior
- Some legitimate extensions may trigger false positives
- Obfuscated code may evade detection
- Runtime monitoring cannot capture all events
- Cannot prevent extensions from executing (only alert/recommend)

## 🐛 Troubleshooting

### Scan Takes Too Long
- Large extensions with many files take longer
- Check if you have many extensions installed
- Consider excluding builtin extensions from scans

### False Positives
- Some legitimate uses trigger security patterns
- Use the allowlist for trusted extensions
- Review the specific finding context

### Extension Not Detected
- Ensure the extension is installed and enabled
- Try refreshing the extension list
- Check VSCode's extension manager

## 🤝 Contributing

This extension is designed for individual developers and enterprise security monitoring. For issues, feature requests, or contributions, please refer to the project repository.

## 📄 License

See LICENSE file for details.

## 🔗 Resources

- [beylim.ca](https://beylim.ca/)
- [VSCode Extension Security Best Practices](https://code.visualstudio.com/api/references/extension-manifest)
- [OWASP Secure Coding Practices](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/)
- [CWE - Common Weakness Enumeration](https://cwe.mitre.org/)

---

**⚠️ Important**: This tool aids in identifying security risks but does not guarantee complete protection. Always exercise caution when installing extensions and follow your organization's security policies.

