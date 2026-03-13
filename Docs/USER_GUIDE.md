# User Guide - BEYLIM VSC Scanner

## Table of Contents

1. [Getting Started](#getting-started)
2. [What Changed in 0.3.4](#what-changed-in-034)
3. [0.3 Feature Playbooks](#03-feature-playbooks)
4. [Basic Usage](#basic-usage)
5. [Understanding Results](#understanding-results)
6. [Managing Extensions](#managing-extensions)
7. [Configuration](#configuration)
8. [Reports and Export](#reports-and-export)
9. [Best Practices](#best-practices)
10. [Troubleshooting](#troubleshooting)

## Getting Started

### Installation

1. Open Visual Studio Code
2. Click on Extensions icon in the sidebar (or press `Ctrl+Shift+X`)
3. Search for "BEYLIM VSC Scanner"
4. Click "Install"
5. Reload VSCode if prompted

### First Scan

After installation, the extension will:
1. Activate automatically
2. Show a welcome message
3. Optionally auto-scan on startup (if enabled in settings)

To perform your first manual scan:
1. Press `Ctrl+Shift+P` (Windows/Linux) or `Cmd+Shift+P` (Mac)
2. Type "BEYLIM VSC Scanner: Scan All Extensions"
3. Press Enter
4. Wait for the scan to complete

## What Changed in 0.3.4

This release delivers a visual redesign of the Extension Detail view, improved GitHub repository validation, updated branding, and operator-tunable controls:

- **Extension Detail view redesigned as a visual technical breakdown**
  - Card-based layout with hero header, metadata grid, risk ring with numeric score, and severity chip bar.
  - Community Intelligence panel with side-by-side Marketplace and GitHub signal cards (installs, ratings, stars, open issues, etc.).
  - Top Score Contributors table showing finding ID, type, severity, confidence, and weighted value.
  - Grouped Finding Cards per type (CVE, Vulnerability, Over-Privileged, Reputation, Behavioral) with severity badges, advisory links, evidence rows, and confidence indicators.
- **Improved GitHub repository validation**
  - Enhanced URL extraction from `repository`, `repository.repo`, `bugs.url`, and `homepage` fields in `package.json`.
  - Robust URL parsing for `git+https://`, `git+ssh://`, `git@github.com:owner/repo` SSH formats, and standard HTTPS.
  - HTTP-specific error messages: 404 (not found/private), 403 (rate limit), 422 (invalid path).
  - New REP_010 positive finding for well-maintained repositories (100+ stars, <50 open issues).
  - REP_003 now triggers only on actual lookup failures, not on missing GitHub URLs.
- **Updated Beylim SVG logo** displayed centered in the Dashboard hero section.
- **Cross-section count clarity**
  - Added side-by-side comparison blocks that distinguish extension risk-level counts from finding severity counts.
  - Added explicit section labels for all-findings totals vs filtered/detail subsets.
- **Extension breakdown scope hardening**
  - Extension breakdown reports now explicitly declare extension-only scope.
  - Summary and detailed sections use consistent extension-scoped wording.
- **Detailed finding type visibility**
  - Detailed findings now include explicit finding type labels in JSON, Markdown, and HTML outputs.
- **Detailed findings filtering**
  - Added `securityAuditor.reportDetailedFindingTypes` to control which finding types appear in detailed report sections.
  - Summary totals remain intentionally unfiltered.
- **Risk weighting controls**
  - Added `securityAuditor.findingTypeWeights` for configurable type importance in score calculation.
  - Recommended baseline defaults are now built in:
    - CVE `1.6`, Vulnerability `1.2`, Over-Privileged `0.75`, Reputation `0.5`, Behavioral `1.3`.
- **How Scanning Works deep dive expansion**
  - The in-product explainer now includes pipeline internals, score interpretation, active settings context, and glossary content.
- **Settings verification evidence alignment**
  - Verification and telemetry language remain aligned to NVD-first with OSV corroboration behavior.

## 0.3 Feature Playbooks

For complete step-by-step usage of every new 0.3 capability (trend view, timed suppression, extension breakdown reports, policy conflict resolution, cache tuning), see:

- `Docs/WHATS_NEW_0.3_DEEP_DIVE.md`

Quick lifecycle visual:

```mermaid
flowchart LR
  A[Scan] --> B[Inspect Details]
  B --> C[Policy/Suppression Decision]
  C --> D[Trend Review]
  D --> E[Export + Archive]
```

## Basic Usage

### BEYLIM VSC Scanner Panel

The BEYLIM VSC Scanner panel appears in the Explorer sidebar:

```text
📁 EXPLORER
  └── 🔒 BEYLIM VSC Scanner
      ├── 🔴 CRITICAL (0)
      ├── 🟠 HIGH (2)
      ├── 🟡 MEDIUM (5)
      ├── 🟢 LOW (8)
      └── 🛡️ SAFE (25)
```

### Visual Tour

```text
Dashboard (webview)
├─ Risk Snapshot cards
├─ Reports Center
│  ├─ Download report type cards
│  ├─ Search / filter / sort
│  └─ Open / Reveal / Folder / Archive / Delete actions
├─ Security Settings actions
└─ All Dashboard Actions selector
```

```mermaid
flowchart TD
  A[Scan All Extensions] --> B[Tree View Updated]
  B --> C[Dashboard Updated]
  C --> D[Policy Checks]
  D --> E[Trend Snapshot Stored]
  E --> F[Reports Center / Exports]
```

**Panel Features**:
- **Risk grouping**: Extensions grouped by risk level
- **Color coding**: Visual risk indicators
- **Quick info**: Risk scores shown beside each extension
- **Click to expand**: View extensions in each category
- **Click extension**: View detailed security analysis

### Available Commands

Access all commands via Command Palette (`Ctrl+Shift+P`):

#### Scanning Commands

**1. Scan All Extensions**
- Scans every installed extension
- Takes 30 seconds to several minutes
- Shows progress notification
- Updates BEYLIM VSC Scanner panel

**2. Scan Specific Extension**
- Select one extension from a list
- Faster than scanning all
- Useful for checking new installations

**3. Refresh Extension List**
- Refreshes the BEYLIM VSC Scanner panel
- Doesn't rescan, just updates UI

#### Viewing Commands

**4. Show Security Report**
- Opens a visual in-VS Code report panel
- Shows all scan results with improved layout
- Includes risk distribution and finding-type mix
- Lists top risk extensions with actionable recommendations

**5. View Extension Details**
- Open Activity Bar -> **BEYLIM VSC Scanner** -> **Scan Results**
- Click any extension row, or right-click and choose **View Extension Details**
- Opens a visual technical breakdown panel with:
  - Risk ring showing numeric score and risk level
  - Metadata grid (publisher, version, ID, trust status)
  - Community Intelligence cards for Marketplace and GitHub
  - Grouped finding cards with severity badges and evidence
  - Top score-contributor table explaining risk drivers
- Provides recommendations and policy context

#### Management Commands

**6. Block Extension**
- Right-click extension in panel
- Adds to blocklist
- Shows warning when extension is active
- Manual disable still required

**7. Allow Extension**
- Right-click extension in panel
- Adds to allowlist
- Bypasses risk scoring
- Useful for trusted extensions

**8. Export Report**
- Choose format: JSON, Markdown, or HTML
- Save to file system
- Share with security team
- Archive for compliance

**9. Open Settings**
- Quick access to BEYLIM VSC Scanner settings
- Configure scanning behavior
- Set risk thresholds

**10. Show Risk Trend View**
- Displays movement since prior scan
- Shows higher/lower/unchanged transitions
- Includes distribution deltas (critical/high/medium/low/safe)

**11. Suppress Finding (Timed)**
- Select extension and finding ID
- Apply 7/30/90-day suppression window
- Optional reason metadata
- Automatically expires and is cleaned on future scans

**12. Show/Export Extension Breakdown (HTML)**
- Detailed extension-level report panel/export
- Includes findings and explainable score breakdown

**13. How Scanning Works**
- Opens a deep-dive explainer panel
- Covers scan pipeline, score math, section-scope differences, and glossary
- Shows active detailed-finding filters and type-weight settings

## Understanding Results

### Risk Levels

Each extension receives a risk level based on its risk score (0-100):

#### 🛡️ SAFE (0-19)
- **Meaning**: No significant security concerns detected
- **Action**: Safe to use
- **Example**: Simple theme extensions

#### 🟢 LOW (20-39)
- **Meaning**: Minor concerns, generally safe
- **Action**: Safe to use, review findings
- **Example**: Extensions with basic telemetry

#### 🟡 MEDIUM (40-59)
- **Meaning**: Moderate security concerns
- **Action**: Review findings carefully
- **Example**: Extensions with network activity

#### 🟠 HIGH (60-79)
- **Meaning**: Significant security concerns
- **Action**: Careful review required, consider alternatives
- **Example**: Extensions with file access + network activity

#### 🔴 CRITICAL (80-100)
- **Meaning**: Severe security risks detected
- **Action**: Immediate action - disable extension
- **Example**: Extensions with malicious patterns

### Security Findings

Each finding includes:

**Severity**: Critical, High, Medium, Low, or Info

**Category**: Type of security concern
- Obfuscation
- Network Activity
- File Access
- Code Execution
- Credential Access
- AI Integration
- Malicious Pattern
- Telemetry
- Permissions
- Unsafe Dependency

**Title**: Brief description of the issue

**Description**: Detailed explanation

**Evidence**: What was detected (code patterns, files, etc.)

**Location**: File and line number where found (if applicable)

**Confidence**: How confident we are (0-100%)

**Recommendation**: Suggested action

### Example Finding

```markdown
#### Base64 Encoded Content

- **Category:** obfuscation
- **Description:** Base64 decoding detected - may be used to hide malicious code
- **Evidence:** Found 3 occurrence(s) in out/extension.js
- **Recommendation:** Review code for legitimate reasons for obfuscation
- **Confidence:** 70%
- **Location:** out/extension.js:145
```

**What this means**:
- The extension uses base64 encoding
- Could be legitimate (e.g., encoding images) or hiding malicious code
- Found in 3 places in the extension.js file
- 70% confidence this is worth investigating

### How Scanning Works (Deep Dive)

Run command: `BEYLIM VSC Scanner: How Scanning Works`

The deep dive explains:
- End-to-end pipeline (discover -> analyze -> enrich -> score -> policy -> report)
- Why top summary counts can differ from detailed tables
- How finding-type weights influence the final risk score
- How detailed-finding report filters work
- A complete glossary of core scanner terms

### Scoring Methodology

Each extension's risk score (0–100) is calculated using a weighted formula:

```
weightedFindingScore = Σ(severityWeight × confidence × findingTypeWeight)
scaledCategoryBonus = trustedVendor ? categoryBonus × characteristicsMultiplier : categoryBonus
finalScore = round(min(100, max(0, weightedFindingScore × characteristicsMultiplier + scaledCategoryBonus)))
// + CRITICAL cap at 79 for trusted vendors without CVE or HIGH/CRITICAL behavioral findings
```

**Severity Weights**: Critical = 25, High = 15, Medium = 8, Low = 3, Info = 1

**Finding Type Weights** (recommended baseline, configurable via `securityAuditor.findingTypeWeights`):
| Type | Weight | Rationale |
|---|---:|---|
| CVE | 1.6 | Externally tracked known vulnerability evidence |
| Behavioral | 1.3 | Suspicious runtime/malicious-pattern signals |
| Vulnerability | 1.2 | Technical weakness without CVE requirement |
| Over-Privileged | 0.75 | Least-privilege signal with context-dependent legitimacy |
| Reputation | 0.5 | Supporting context, lower than hard technical evidence |

**Characteristics Multiplier** (compounded):
- Built-in extensions: × 0.5
- Trusted publisher (varies by `trustedVendorSensitivity`): Strict × 0.85, Normal × 0.7, Lenient × 0.6
- Additional trusted discount (when no CVE or high-behavioral findings): Strict × 0.9, Normal × 0.7, Lenient × 0.6
- Pre-release versions (0.x): × 1.2

**Category Bonuses** (scaled by characteristicsMultiplier for trusted vendors):
- Network + File system access: +10 points
- Network + Credential handling: +15 points
- Repeated high-risk categories: +5 per repeat above the first

**Trusted Vendor CRITICAL Cap**:
- Trusted vendors without CVEs or HIGH/CRITICAL behavioral findings are capped at HIGH (79).
- They cannot reach CRITICAL on over-privileged or reputation signals alone.
- CVEs or HIGH/CRITICAL behavioral findings bypass the cap and can still push trusted vendors to CRITICAL.
- Toggle all trusted vendor scoring with `securityAuditor.enableTrustedVendorScoring` (default: on).

**Risk Levels**: Safe (0–19), Low (20–39), Medium (40–59), High (60–79), Critical (80–100)

### Finding Types

All scan results classify findings into five types:

1. **CVE**: Known vulnerabilities with CVE identifiers traced to NVD/OSV.
2. **Vulnerability**: Risky dependency or security issues without a CVE identifier.
3. **Over-Privileged**: Broad capabilities such as always-active activation, terminal access, or debugger access.
4. **Behavioral**: Suspicious patterns including obfuscation, credential access, or potential exfiltration indicators.
5. **Reputation**: Marketplace and repository trust/freshness context signals.

Reports include dedicated detail sections for each of these five finding types.

### Why Some Numbers Can Differ

Different report areas can intentionally use different scopes:
- **Extension risk level counts**: number of extensions in each risk bucket.
- **Finding severity counts**: number of findings by severity.
- **Detailed findings tables**: findings shown after applying `securityAuditor.reportDetailedFindingTypes`.

This is expected behavior, not inconsistent math.

## Managing Extensions

### Reviewing High-Risk Extensions

When you find a high-risk extension:

1. **View Details**: Click the extension in the panel
2. **Read Findings**: Review each security finding
3. **Assess Necessity**: Do you really need this extension?
4. **Check Alternatives**: Look for safer alternatives
5. **Make Decision**:
   - **Keep**: Add to allowlist if you trust it
   - **Remove**: Uninstall the extension
   - **Block**: Add to blocklist to prevent accidental use

### Allow/Block Lists

**Allowlist** (Trusted Extensions):
- Bypasses security scanning
- Shows as "ALLOW: Extension is in allowlist"
- Use for extensions you've vetted
- Examples: Microsoft official extensions

**Blocklist** (Forbidden Extensions):
- Marked as blocked in scans
- Shows warning if active
- Manual disable still required
- Use for known malicious extensions
- Appears as a dedicated top-level tree group for easier triage

**Policy Precedence**:
- If an extension appears in both allowlist and blocklist, blocklist wins.
- Conflict prompts guide you to resolve overlaps safely.

### Managing Lists

**Add to Allowlist**:
1. Right-click extension in panel
2. Select "Allow Extension"
3. Or edit settings: `securityAuditor.allowedExtensions`

**Add to Blocklist**:
1. Right-click extension in panel
2. Select "Block Extension"
3. Or edit settings: `securityAuditor.blockedExtensions`

**Edit Lists in Settings**:
```json
{
  "securityAuditor.allowedExtensions": [
    "ms-vscode.cpptools",
    "ms-python.python"
  ],
  "securityAuditor.blockedExtensions": [
    "suspicious.extension"
  ]
}
```

## Configuration

### Opening Settings

1. `File > Preferences > Settings` (or `Ctrl+,`)
2. Search for "BEYLIM VSC Scanner"
3. Or use command: "BEYLIM VSC Scanner: Open Settings"

### Key Settings

#### Auto-Scan on Startup
```json
"securityAuditor.autoScanOnStartup": true
```
- Automatically scans extensions when VSCode starts
- Recommended: `true` for continuous monitoring
- Disable if startup performance is a concern

#### Alert on High Risk
```json
"securityAuditor.alertOnHighRisk": true
```
- Shows notification for high/critical risk extensions
- Recommended: `true` for immediate awareness
- Disable if you find notifications disruptive

#### Allowlisted High-Risk Escalation Alert
```json
"securityAuditor.alertOnAllowlistedHighRisk": true
```
- Warns when an allowlisted extension escalates to HIGH or CRITICAL
- Helps catch trust drift over time

#### Stale Scan Indicator Threshold
```json
"securityAuditor.staleScanDays": 3
```
- Marks results as stale in tree and dashboard after configured days
- Helps teams identify outdated scan evidence

#### Incremental Scan Cache TTL
```json
"securityAuditor.scanCacheMaxAgeMinutes": 120
```
- Reuses recent scan outputs to improve performance for large extension sets
- Set `0` to disable cache reuse

#### Risk Threshold
```json
"securityAuditor.riskThreshold": "medium"
```
- Minimum risk level to trigger alerts
- Options: `"low"`, `"medium"`, `"high"`, `"critical"`
- Recommended: `"medium"` for balanced alerting

#### Runtime Monitoring
```json
"securityAuditor.enableRuntimeMonitoring": true
```
- Monitors extension behavior at runtime
- Detects suspicious file access, network activity
- Recommended: `true` for comprehensive protection
- Minimal performance impact

#### AI Monitoring
```json
"securityAuditor.enableAIMonitoring": true
```
- Monitors AI-powered extensions
- Detects code transmission to AI services
- Recommended: `true` if you use AI extensions

#### Timed Suppression Store
```json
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
```
- Stores time-limited suppression rules for findings
- Expired rules are automatically cleaned

#### Detailed Findings Type Filter
```json
"securityAuditor.reportDetailedFindingTypes": [
  "cve",
  "vulnerability",
  "over-privileged",
  "reputation",
  "behavioral"
]
```
- Controls what appears in detailed findings sections in report outputs
- Summary totals remain unfiltered to preserve full scan context

#### Finding Type Weights (Recommended Baseline)
```json
"securityAuditor.findingTypeWeights": {
  "cve": 1.6,
  "vulnerability": 1.2,
  "overPrivileged": 0.75,
  "reputation": 0.5,
  "behavioral": 1.3
}
```
- **CVE 1.6**: strongest weight for externally tracked known vulnerability evidence
- **Behavioral 1.3**: high emphasis for suspicious runtime/malicious-pattern signals
- **Vulnerability 1.2**: strong technical weakness signal without CVE requirement
- **Over-Privileged 0.75**: important least-privilege signal with context-dependent legitimacy
- **Reputation 0.5**: supporting context, intentionally lower than hard technical evidence

### Complete Configuration Example

```json
{
  "securityAuditor.autoScanOnStartup": true,
  "securityAuditor.scanInterval": 3600000,
  "securityAuditor.riskThreshold": "medium",
  "securityAuditor.enableRuntimeMonitoring": true,
  "securityAuditor.enableAIMonitoring": true,
  "securityAuditor.alertOnHighRisk": true,
  "securityAuditor.findingTypeWeights": {
    "cve": 1.6,
    "vulnerability": 1.2,
    "overPrivileged": 0.75,
    "reputation": 0.5,
    "behavioral": 1.3
  },
  "securityAuditor.reportDetailedFindingTypes": [
    "cve",
    "vulnerability",
    "over-privileged",
    "reputation",
    "behavioral"
  ],
  "securityAuditor.allowedExtensions": [
    "ms-vscode.cpptools",
    "ms-python.python",
    "github.copilot"
  ],
  "securityAuditor.blockedExtensions": [],
  "securityAuditor.reportHistoryFolders": [
    "C:\\SecurityReports",
    "%USERPROFILE%\\Documents\\VSCodeSecurityReports"
  ],
  "securityAuditor.reportArchiveFolder": "security-report-archive"
}
```

## Reports and Export

### Viewing Reports

**In-Editor Report**:
1. Run "BEYLIM VSC Scanner: Show Security Report"
2. A visual report panel opens inside VS Code
3. Review risk summary, finding mix, and top-risk extension cards
4. Export to JSON/Markdown/HTML from the Dashboard when needed

**Trend View**:
1. Run "BEYLIM VSC Scanner: Show Risk Trend View"
2. Review movement to higher/lower risk since previous scan
3. Use delta data to focus remediation work

**Report Contents**:
- Executive summary
- Risk distribution table
- Top 10 risky extensions
- Detailed findings
- Recommendations
- Risk trend deltas (when prior scan baseline exists)

### Exporting Reports

**Export Options**:
1. Run "BEYLIM VSC Scanner: Export Report"
2. Choose format:
   - **JSON**: Machine-readable, for automation
   - **Markdown**: Human-readable, for documentation
   - **HTML**: Formatted, for presentations

**JSON Export** - Best for:
- Automation and scripting
- Integration with other tools
- Programmatic analysis

**Markdown Export** - Best for:
- Documentation
- GitHub/GitLab wikis
- Technical reports

**HTML Export** - Best for:
- Executive presentations
- Email reports
- Offline viewing with formatting

### Past Reports Dashboard

Use the Dashboard **Reports Center** to manage previous exports:

1. Open BEYLIM VSC Scanner sidebar -> Dashboard
2. Go to **Reports Center** -> **Past Reports**
3. Use built-in controls:
   - Search by file name or path
   - Filter by format (JSON/Markdown/HTML/Executive)
   - Sort by newest, oldest, or name
4. Use per-report actions:
   - **Open**: Open the report in VS Code
   - **Reveal**: Reveal file in your OS file explorer
   - **Folder**: Open the containing folder
   - **Archive**: Move report to archive folder
   - **Delete**: Remove report (with confirmation)

### Report History Settings

Configure report history to include folders outside the workspace:

```json
{
  "securityAuditor.reportHistoryFolders": [
    "C:\\SecurityReports",
    "%USERPROFILE%\\Documents\\VSCodeSecurityReports"
  ],
  "securityAuditor.reportArchiveFolder": "security-report-archive"
}
```

Notes:
- `reportHistoryFolders`: additional locations scanned for past reports.
- `reportArchiveFolder`: target location for the **Archive** action.
- Relative paths are resolved from the first workspace folder.
- Absolute paths and environment variables are supported.
- There is no in-dashboard "pin folder" action; use `reportHistoryFolders` in Settings.

### Report Scheduling

For automated regular reports:

1. Enable auto-scan on startup
2. Use VSCode tasks or external scheduler
3. Export reports programmatically
4. Archive for compliance

## Best Practices

### For Individual Developers

1. **Scan regularly**: Run weekly scans
2. **Review new extensions**: Scan immediately after installing
3. **Keep allowlist updated**: Add trusted extensions
4. **Investigate findings**: Don't ignore warnings
5. **Stay informed**: Read security findings carefully

### For Teams

1. **Share policies**: Export and import allowlist/blocklist
2. **Standardize settings**: Use workspace settings
3. **Review together**: Discuss high-risk findings in team
4. **Document decisions**: Track why extensions are allowed/blocked
5. **Audit regularly**: Generate monthly reports

### For Organizations

1. **Establish policies**: Define risk tolerance levels
2. **Centralize governance**: Maintain organization-wide lists
3. **Monitor compliance**: Regular audit reports
4. **Educate developers**: Train on security risks
5. **Respond to incidents**: Have a process for handling high-risk findings

### Security Hygiene

- ✅ **DO**: Scan before installing extensions
- ✅ **DO**: Review high-risk extensions immediately
- ✅ **DO**: Use allowlist for trusted extensions
- ✅ **DO**: Keep extensions updated
- ✅ **DO**: Remove unused extensions

- ❌ **DON'T**: Ignore critical risk warnings
- ❌ **DON'T**: Install extensions from unknown publishers
- ❌ **DON'T**: Disable security monitoring
- ❌ **DON'T**: Share credentials through extensions
- ❌ **DON'T**: Trust extensions blindly

## Troubleshooting

### Scan Takes Too Long

**Problem**: Scanning takes over 5 minutes

**Solutions**:
- You may have many extensions (normal)
- Large extensions take longer to scan
- Ensure VSCode isn't under heavy load
- Consider scanning specific extensions instead

### False Positives

**Problem**: Safe extension marked as high-risk

**Reasons**:
- Legitimate minified code triggers obfuscation detection
- Common libraries flagged for network activity
- Normal telemetry marked as suspicious

**Solutions**:
- Review findings carefully - read the evidence
- Check extension source code if available
- Add to allowlist if you trust it
- Report false positive for pattern refinement

### Extension Not Detected

**Problem**: Newly installed extension not showing

**Solutions**:
- Run "BEYLIM VSC Scanner: Refresh Extension List"
- Reload VSCode window
- Run a new scan
- Check extension is actually installed and enabled

### High Memory Usage

**Problem**: VSCode using too much memory

**Solutions**:
- Clear scan cache (reload window)
- Disable runtime monitoring temporarily
- Reduce scan frequency
- Scan smaller batches

### Settings Not Saving

**Problem**: Configuration changes don't persist

**Solutions**:
- Check you're editing User settings (not Workspace)
- Verify JSON syntax is correct
- Reload VSCode window
- Check file permissions for settings.json

### Can't Block Extension

**Problem**: Extension still active after blocking

**Note**: The BEYLIM VSC Scanner can only flag and warn about blocked extensions. You must manually disable or uninstall the extension:

1. Go to Extensions panel
2. Find the extension
3. Click "Disable" or "Uninstall"

## FAQ

**Q: Does this extension send data externally?**
A: No, all scanning is performed locally. No data is transmitted.

**Q: Will this slow down VSCode?**
A: Minimal impact. Scanning is background process. Runtime monitoring uses <1% CPU.

**Q: Can it automatically disable malicious extensions?**
A: No, for safety reasons. It alerts you to take manual action.

**Q: How often should I scan?**
A: Weekly, or immediately after installing new extensions.

**Q: Are builtin extensions safe?**
A: Generally yes, but they're still scanned with reduced risk weighting.

**Q: What about extensions from Microsoft?**
A: Trusted publishers get risk reduction, but are still scanned.

**Q: Can I trust the risk scores?**
A: Use as guidance, not absolute truth. Review findings yourself.

**Q: How do I report a false positive?**
A: Document the finding and extension details for issue tracking.

---

For more technical details, see [ARCHITECTURE.md](ARCHITECTURE.md) and [DEVELOPMENT.md](DEVELOPMENT.md).

