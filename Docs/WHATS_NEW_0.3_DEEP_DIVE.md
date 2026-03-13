# BEYLIM VSC Scanner 0.3.0 Deep Dive

This guide explains every major 0.3.0 capability in practical terms:

- what changed
- why it matters
- exactly how to use it
- what success looks like

Use this document as the operator playbook after upgrading.

## 1) At-a-Glance Upgrade Map

```mermaid
flowchart LR
  A[Scan Entry Point] --> B[Static + Live Intelligence]
  B --> C[Suppression + Cache Layer]
  C --> D[Explainable Risk Model]
  D --> E[Policy Evaluation]
  E --> F[Tree + Dashboard]
  F --> G[Trend Snapshot]
  G --> H[Reports Center Lifecycle]
```

## 2) New Features and How to Use Them

### 2.1 On-Demand Extension Detail Scan Fallback

**What changed**:
- Opening extension details now scans on-demand if no cached result exists.

**Why it matters**:
- You can inspect a single extension without needing a full scan first.

**How to use**:
1. Open Activity Bar -> **BEYLIM VSC Scanner** -> **Scan Results**.
2. Select an extension row (or right-click it and choose **View Extension Details (HTML)**).
3. If that extension is not yet cached, wait for the on-demand details scan notification.
4. Review the generated details panel.

**Where this appears in VS Code**:
- Sidebar container: `BEYLIM VSC Scanner`
- View name: `Scan Results`
- Command name: `BEYLIM VSC Scanner: View Extension Details (HTML)`

**Success criteria**:
- You see a details panel instead of a "not scanned" dead end.

### 2.2 Scan Lock Recovery

**What changed**:
- Stale `scanInProgress` state is auto-recovered after timeout.

**Why it matters**:
- Interrupted scans no longer permanently block future scans.

**How to use**:
1. Run a scan.
2. If an old lock exists, scanner recovers automatically and continues.
3. Start a new scan as normal.

**Success criteria**:
- No persistent "Scan already in progress" deadlock after stale state.

### 2.3 Explainable Risk Score Breakdown

**What changed**:
- Score now exposes weighted contribution buckets:
  - CVE
  - Vulnerability
  - Over-Privileged
  - Behavioral
  - Reputation

**Why it matters**:
- Security reviewers can explain score drivers to engineering and leadership.

**How to use**:
1. Open extension details.
2. Locate score breakdown and contribution categories.
3. Compare highest contributors to findings list.
4. Prioritize remediation by highest weighted driver.

**Success criteria**:
- You can articulate why an extension reached its risk score.

### 2.4 Risk Trend View

**What changed**:
- Snapshot history persists and compares latest scan to prior baseline.

**Why it matters**:
- You can monitor risk drift over time, not just point-in-time severity.

**How to use**:
1. Run at least two scans over time.
2. Execute `BEYLIM VSC Scanner: Show Risk Trend View`.
3. Review:
   - moved to higher risk
   - moved to lower risk
   - unchanged
   - risk distribution deltas

**Success criteria**:
- Trend view reflects scan-to-scan movement with meaningful deltas.

```mermaid
flowchart TD
  A[Scan #1 Baseline] --> B[Scan #2 Current]
  B --> C[Compute Delta]
  C --> D[Higher / Lower / Unchanged]
  C --> E[Critical/High/Medium/Low/Safe Distribution Delta]
```

### 2.5 Timed Finding Suppression

**What changed**:
- Findings can be suppressed for 7/30/90 days with optional reason.
- Expired suppressions are automatically cleaned.

**Why it matters**:
- Teams can reduce known false-positive noise without permanently hiding risk.

**How to use**:
1. Run a scan.
2. Execute `BEYLIM VSC Scanner: Suppress Finding (Timed)`.
3. Choose extension and finding ID.
4. Select duration (7/30/90 days).
5. Enter optional reason.
6. Re-scan and confirm suppressed finding is hidden.

**Success criteria**:
- Suppressed finding does not appear until suppression expires.

```mermaid
flowchart LR
  A[Finding Detected] --> B[Suppress Timed]
  B --> C[Stored in securityAuditor.suppressedFindings]
  C --> D[Filtered During Scan]
  D --> E[Auto Cleanup on Expiry]
```

### 2.6 Policy Conflict Guardrails + Blocklist Precedence

**What changed**:
- Blocklist has explicit precedence over allowlist.
- Conflict prompts guide safe resolution.

**Why it matters**:
- Prevents ambiguous trust policy outcomes.

**How to use**:
1. Add extension to allowlist and blocklist (conflict scenario).
2. Observe conflict prompt.
3. Choose desired resolution path.
4. Validate resulting policy list state.

**Success criteria**:
- Conflicts are resolved and precedence is clear.

```mermaid
flowchart TD
  A[Extension in Both Lists] --> B{Conflict Prompt}
  B -->|Keep Blocklist| C[Remove from Allowlist]
  B -->|Keep Allowlist| D[Remove from Blocklist]
  B -->|Remove From Both| E[Remove from Both Lists]
  C --> F[Policy Stable]
  D --> F
  E --> F
```

### 2.7 Allowlisted Risk Escalation Alerts

**What changed**:
- Optional warning when allowlisted extension becomes HIGH/CRITICAL.

**Why it matters**:
- Trust decisions are continuously re-validated over time.

**How to use**:
1. Ensure `securityAuditor.alertOnAllowlistedHighRisk` is `true`.
2. Keep key trusted tools allowlisted.
3. Run regular scans.
4. Respond to escalation alerts with report review + allowlist governance.

**Success criteria**:
- Escalated allowlisted tools trigger policy review workflow.

### 2.8 Incremental Scan Cache + TTL Controls

**What changed**:
- Scanner reuses recent findings based on cache key + TTL.

**Why it matters**:
- Faster rescans for large extension inventories.

**How to use**:
1. Set `securityAuditor.scanCacheMaxAgeMinutes` (for example `120`).
2. Run scan.
3. Re-run scan before TTL expiry.
4. Confirm quicker completion and telemetry cache hits.

**Success criteria**:
- Repeat scans complete faster when extension state is unchanged.

### 2.9 Risk Scoring Interpretation and Trusted Vendor Context

**What changed**:
- Extension details now include concise scoring context and vendor trust classification text.
- Extension details now include a top weighted findings mini-table for immediate risk-driver visibility.

**Why it matters**:
- Teams can see exactly why an extension is HIGH/CRITICAL even when publisher is well known.

**How scoring is presented**:
1. Score is shown as a normalized `0-100` prioritization signal.
2. Findings are weighted by severity, confidence, and risk type.
3. Extension context and category effects are reflected in the final result.
4. Top weighted findings are shown so reviewers can immediately see key drivers.

**Risk thresholds**:
- `SAFE 0-19`
- `LOW 20-39`
- `MEDIUM 40-59`
- `HIGH 60-79`
- `CRITICAL 80-100`

**Trusted vendor behavior**:
- Built-in VS Code extensions and trusted vendors receive multiplier reductions.
- Category bonuses are also scaled by the trust multiplier for consistent reduction.
- Trust reduces score; it does not zero out severe findings.
- Trusted vendors without CVEs or HIGH/CRITICAL behavioral findings are capped at HIGH (79) — they cannot reach CRITICAL on over-privileged or reputation signals alone.
- CVEs and high-risk behavioral findings bypass the cap and can still drive trusted extensions to CRITICAL.
- Toggle trusted vendor scoring on/off with `securityAuditor.enableTrustedVendorScoring`.

## 3) Reports Center Workflows

### 3.1 Export Workflows

Use Dashboard -> Reports Center -> Download Report Type:

- Security Report (JSON)
- Security Report (Markdown)
- Security Report (HTML)
- Executive View (HTML)
- Executive View (Markdown)
- Individual Extension Breakdown (HTML)

### 3.2 Past Reports Operations

Supported actions per report entry:

- Open
- Reveal
- Folder
- Archive
- Delete

### 3.3 History Discovery Sources

Past Reports aggregates from:

- workspace report files
- configured `securityAuditor.reportHistoryFolders`
- tracked export history from current extension session data

Notes:
- There is no "pin folder" button in Reports Center.
- External folders are configured in settings via `securityAuditor.reportHistoryFolders`.

```mermaid
flowchart LR
  A[New Export] --> B[Record Export Path]
  B --> C[Reports Center History]
  C --> D[Search/Filter/Sort]
  D --> E[Open|Reveal|Folder|Archive|Delete]
```

## 4) Command Playbook for 0.3 Features

| Command | When to Use | Typical Outcome |
|---|---|---|
| `BEYLIM VSC Scanner: Show Risk Trend View` | Weekly governance review | Risk movement and distribution deltas |
| `BEYLIM VSC Scanner: Suppress Finding (Timed)` | Validated false positive | Reduced alert noise with expiry |
| `BEYLIM VSC Scanner: Show Extension Breakdown` | Targeted investigation | Deep report for one extension |
| `BEYLIM VSC Scanner: Export Extension Breakdown` | Share one extension review | Portable HTML extension report |
| `BEYLIM VSC Scanner: Verify Settings Effectiveness` | Configuration audit | Runtime evidence of setting impact |

## 5) Configuration Cookbook for New Features

```json
{
  "securityAuditor.alertOnAllowlistedHighRisk": true,
  "securityAuditor.staleScanDays": 3,
  "securityAuditor.scanCacheMaxAgeMinutes": 120,
  "securityAuditor.suppressedFindings": {},
  "securityAuditor.reportHistoryFolders": [
    "C:\\SecurityReports",
    "%USERPROFILE%\\Documents\\VSCodeSecurityReports"
  ],
  "securityAuditor.reportArchiveFolder": "security-report-archive"
}
```

## 6) Recommended Team Operating Rhythm

Daily:
1. Scan all extensions.
2. Triage HIGH/CRITICAL.
3. Investigate new details on-demand for unknown entries.

Weekly:
1. Review trend view.
2. Review allowlist escalation alerts.
3. Export executive + full reports.

Monthly:
1. Review suppression entries and expiry windows.
2. Re-evaluate policy lists and stale scan indicators.
3. Archive reports for compliance evidence.

## 7) Verification Checklist

1. Details fallback scan works for unscanned extension.
2. Trend view shows deltas after at least two scans.
3. Timed suppression hides selected finding and later expires.
4. Allowlist/blocklist conflict prompt appears and resolves correctly.
5. Reports Center search/filter/sort/actions all function.
6. Cache behavior improves repeat scan performance when unchanged.

## 8) Related Docs

- `README.md`
- `Docs/USER_GUIDE.md`
- `Docs/ARCHITECTURE.md`
- `QUICK_REFERENCE.md`
- `release-notes/BSA Release Notes V0.3.md`
