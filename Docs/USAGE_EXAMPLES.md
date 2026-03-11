# Usage Examples and Scenarios

This document provides real-world scenarios and examples of using the BEYLIM VSC Scanner extension.

## Table of Contents

1. [Quick Start Scenarios](#quick-start-scenarios)
2. [Common Use Cases](#common-use-cases)
3. [Enterprise Scenarios](#enterprise-scenarios)
4. [Incident Response](#incident-response)
5. [Integration Examples](#integration-examples)
6. [Version 0.3.4 Scenarios](#version-034-scenarios)
7. [Version 0.3.0 Scenarios](#version-030-scenarios)

## Version 0.3.4 Scenarios

### Scenario: Visual Technical Breakdown of an Extension

**Goal**: Inspect an extension's risk profile using the redesigned detail view.

**Steps**:
1. Run `BEYLIM VSC Scanner: Scan All Extensions` (or scan a single extension).
2. In the BEYLIM VSC Scanner tree, click an extension to open its detail panel.
3. The panel now displays a **visual technical breakdown** instead of a flat markdown report:
   - **Hero section** — Extension name, publisher, version, and a metadata grid.
   - **Risk ring** — Animated SVG ring colour-coded to the risk level with an explanation and severity chip bar.
   - **Community Intelligence** — Side-by-side Marketplace and GitHub signal cards showing install count, rating, open issues, stars, and last push date.
   - **Top Contributors table** — Weighted breakdown of which findings contribute most to the score.
   - **Finding groups** — Cards grouped by finding type, each with severity badges, advisory links, and evidence rows.
4. Use the advisory links to jump directly to CVE or GitHub advisory pages.

**Outcome**: Engineers get a complete, at-a-glance technical profile without switching between reports.

### Scenario: Validating GitHub Repository Signals

**Goal**: Ensure the scanner correctly identifies and queries the GitHub repository for live community intelligence.

**Steps**:
1. Scan an extension that lists a `repository` URL in its `package.json`.
2. Open the extension detail view.
3. The **Community Intelligence** panel shows GitHub signals (stars, open issues, last push).
4. If the URL is invalid or missing, you will see finding `REP_010` ("No valid GitHub repository found") in the findings list with diagnostic detail about why the URL was rejected.

**What Changed in 0.3.4**:
- GitHub URL extraction now strips `.git` suffixes and trailing slashes.
- A strict `github.com/:owner/:repo` regex validates the URL before any API call.
- Invalid or non-GitHub URLs produce `REP_010` instead of silent failures.

## Version 0.3.0 Scenarios

### Visual Workflow Snapshot

```mermaid
flowchart TD
  A[Scan All Extensions] --> B[Tree + Dashboard Updated]
  B --> C[Policy Evaluation]
  C --> D[Trend Snapshot]
  D --> E[Report Export]
```

### Scenario: Triage with Trend + Suppression

**Goal**: Resolve a recurring false positive while keeping risk drift visibility.

**Steps**:
1. Run `BEYLIM VSC Scanner: Scan All Extensions`.
2. Open `BEYLIM VSC Scanner: Show Risk Trend View`.
3. Identify extension that moved to higher risk.
4. Open extension details and validate noisy finding.
5. Run `BEYLIM VSC Scanner: Suppress Finding (Timed)`.
6. Choose 30-day suppression and enter reason.
7. Rescan and confirm:
   - finding is hidden
   - trend still reflects overall risk movement
   - suppression expires automatically later

**Outcome**:
- Engineers reduce alert noise without losing governance transparency.
- Security teams retain trend and policy posture context.

## Quick Start Scenarios

### Scenario 1: First-Time User

**Goal**: Get started with the BEYLIM VSC Scanner

**Steps**:
1. Install the extension from the marketplace
2. Restart VSCode (or reload window)
3. Notice the BEYLIM VSC Scanner panel in Explorer sidebar
4. Press `Ctrl+Shift+P` and run "BEYLIM VSC Scanner: Scan All Extensions"
5. Wait for scan to complete (progress shown in notification)
6. Review results in the BEYLIM VSC Scanner panel

**What to Look For**:
- Any 🔴 CRITICAL or 🟠 HIGH risk extensions
- Extensions you don't remember installing
- Extensions from unknown publishers

**Next Steps**:
- Click on high-risk extensions to view details
- Read the security findings
- Decide whether to keep, block, or uninstall

### Scenario 2: Just Installed a New Extension

**Goal**: Verify a newly installed extension is safe

**Steps**:
1. Install new extension from marketplace
2. Run "BEYLIM VSC Scanner: Scan Specific Extension"
3. Select the newly installed extension
4. Review the scan results immediately

**Example Result**:
```
Risk Level: MEDIUM (Score: 45/100)

Total Findings: 3
  - High: 1
  - Medium: 2

Key Risk Factors:
  - HTTP Request (high)
  - Base64 Encoded Content (medium)
  - Telemetry Reporter (medium)

⚠️ RECOMMENDATION: Review findings and monitor this extension closely.
```

**Decision Tree**:
- **Score 0-39**: ✅ Proceed with confidence
- **Score 40-59**: ⚠️ Review findings, monitor usage
- **Score 60-79**: ⚠️ Consider alternatives, review carefully
- **Score 80-100**: 🛑 Don't use, find alternative

### Scenario 3: Periodic Security Audit

**Goal**: Regular security check of all extensions

**Schedule**: Weekly or Monthly

**Steps**:
1. Run "BEYLIM VSC Scanner: Scan All Extensions"
2. Review any new high-risk findings
3. Generate and archive a report
4. Update allowlist/blocklist as needed

**Workflow**:
```bash
Week 1: Scan + review any CRITICAL/HIGH
Week 2: Investigate MEDIUM findings
Week 3: Clean up unused extensions
Week 4: Generate monthly report
```

## Common Use Cases

### Use Case 1: AI Coding Assistant Safety

**Scenario**: You want to use GitHub Copilot, ChatGPT, or similar AI extensions, but need to verify they're safe with your proprietary code.

**Steps**:

1. **Enable AI Monitoring**:
```json
{
  "securityAuditor.enableAIMonitoring": true
}
```

2. **Scan the AI Extension**:
```
BEYLIM VSC Scanner: Scan Specific Extension
→ Select: GitHub Copilot (or your AI assistant)
```

3. **Review Findings**:
Look for:
- AI Integration findings
- Network activity to AI endpoints
- Code transmission patterns
- Data exfiltration risks

4. **Example Finding**:
```markdown
#### Code Transmission Pattern
- **Category:** ai-integration
- **Severity:** Medium
- **Description:** Extension transmits code or text to external services
- **Evidence:** Found pattern matching code transmission in src/extension.js
- **Recommendation:** Review what data is sent to AI services
```

5. **Make Decision**:
- ✅ **Acceptable**: Code sent to legitimate AI service with user consent
- ⚠️ **Caution**: Review privacy policy, use allowlist
- 🛑 **Block**: If unauthorized data transmission detected

6. **Monitor Runtime**:
- Watch for unusual network activity
- Check what files are being accessed
- Verify no credential access

### Use Case 2: Extension Allowlist for Team

**Scenario**: You're a team lead and want to establish a standard set of approved extensions.

**Steps**:

1. **Audit Common Extensions**:
```
Scan: ESLint, Prettier, GitLens, Python, Docker, etc.
```

2. **Create Allowlist**:
```json
{
  "securityAuditor.allowedExtensions": [
    "dbaeumer.vscode-eslint",      // ESLint (Safe)
    "esbenp.prettier-vscode",      // Prettier (Safe)
    "eamodio.gitlens",             // GitLens (Low)
    "ms-python.python",            // Python (Low)
    "ms-azuretools.vscode-docker", // Docker (Low)
    "github.copilot"               // Copilot (Medium, approved)
  ]
}
```

3. **Share with Team**:
- Export policy: `BEYLIM VSC Scanner: Export Report`
- Save allowlist to workspace settings
- Commit `.vscode/settings.json` to repository

4. **Team Members Import**:
```json
// .vscode/settings.json (in repo)
{
  "securityAuditor.allowedExtensions": [/* shared list */]
}
```

5. **Enforce**:
- Team members scan their extensions
- Any non-allowlisted high-risk extensions flagged
- Review and approve/reject new additions

### Use Case 3: Investigating Suspicious Behavior

**Scenario**: VSCode is behaving oddly - slow performance, unexpected network traffic, or unusual file access.

**Steps**:

1. **Enable Runtime Monitoring**:
```json
{
  "securityAuditor.enableRuntimeMonitoring": true
}
```

2. **Perform Full Scan**:
```
BEYLIM VSC Scanner: Scan All Extensions
```

3. **Sort by Risk**:
- Focus on CRITICAL and HIGH risk extensions
- Look for recently installed extensions

4. **Review Runtime Events**:
- Check for extensions accessing sensitive files
- Look for unusual network activity
- Identify excessive file system operations

5. **Investigate Findings**:

Example suspicious finding:
```markdown
#### Suspicious File Access
- **Category:** file-access
- **Severity:** Critical
- **Description:** Access to sensitive files detected
- **Evidence:** Found patterns for .ssh, .aws, credentials
- **Location:** extension.js:234
- **Recommendation:** This extension accessed sensitive credential files
```

6. **Take Action**:
- Disable suspicious extension immediately
- Run "BEYLIM VSC Scanner: Block Extension"
- Uninstall the extension
- Change any credentials that might have been accessed
- Report to extension marketplace

### Use Case 4: Pre-Installation Verification

**Scenario**: You found an extension in the marketplace that looks useful, but want to verify it's safe before installing.

**Steps**:

1. **Research First**:
- Check extension page on marketplace
- Read reviews and ratings
- Verify publisher reputation
- Check number of installs
- Review source code if available

2. **Check Publisher**:
- Microsoft (`ms-*`): Generally trusted
- Well-known companies: Usually safe
- Individual developers: More scrutiny needed
- New/unknown publishers: Proceed with caution

3. **Install in Test Workspace** (if possible):
```
1. Create new VSCode workspace
2. Install extension there
3. Scan immediately
4. Review findings
5. If safe, install in main workspace
```

4. **Review Permissions**:
Look at package.json (if accessible):
- What activation events?
- What commands does it contribute?
- What configuration does it need?

5. **Post-Install Scan**:
```
BEYLIM VSC Scanner: Scan Specific Extension
→ Select newly installed extension
```

6. **Decision Matrix**:

| Risk Level | Action |
|------------|--------|
| Safe/Low | ✅ Use freely |
| Medium | ⚠️ Allow with monitoring |
| High | ⚠️ Use only if essential, monitor closely |
| Critical | 🛑 Uninstall immediately |

## Enterprise Scenarios

### Enterprise Scenario 1: Organization-Wide Extension Governance

**Context**: Fortune 500 company with 1000+ developers

**Requirements**:
- Centralized extension approval
- Standardized security policies
- Compliance reporting
- Incident response capability

**Implementation**:

1. **Establish Security Policy**:
```json
{
  "securityAuditor.riskThreshold": "medium",
  "securityAuditor.alertOnHighRisk": true,
  "securityAuditor.blockedExtensions": [
    /* Known malicious extensions */
  ],
  "securityAuditor.allowedExtensions": [
    /* Pre-approved enterprise extensions */
  ]
}
```

2. **Deploy via Group Policy or Configuration Management**:
```powershell
# Example: Deploy settings to all dev machines
Copy-Item "enterprise-settings.json" `
  -Destination "$env:APPDATA\Code\User\settings.json" `
  -Force
```

3. **Monthly Audit Process**:
```
Week 1: Run security scan on all dev machines
Week 2: Aggregate reports from all developers
Week 3: Security team reviews high-risk findings
Week 4: Update allowlist/blocklist, deploy updates
```

4. **Compliance Reporting**:
```
1. Each developer runs: BEYLIM VSC Scanner: Export Report (JSON)
2. Submit to central repository
3. Aggregate using scripts
4. Generate executive dashboard
```

5. **Incident Response**:
```
1. High-risk extension detected
2. Security team investigates
3. If malicious: Add to blocklist
4. Push updated blocklist to all machines
5. Notify affected developers
6. Generate incident report
```

### Enterprise Scenario 2: Development Pipeline Integration

**Context**: CI/CD pipeline that builds and tests code

**Goal**: Scan extensions used in development environment

**Integration**:

1. **Pre-Commit Hook**:
```bash
#!/bin/bash
# .git/hooks/pre-commit

# Check for new/modified extensions
if [ -f ".vscode/extensions.json" ]; then
  echo "Scanning VSCode extensions..."
  # Trigger scan (would need custom script)
  # Check for high-risk extensions
  # Block commit if critical risk found
fi
```

2. **Build Pipeline Step**:
```yaml
# .github/workflows/security-scan.yml
name: Extension Security Scan

on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Scan Extensions
        run: |
          # Install VSCode
          # Install BEYLIM VSC Scanner
          # Run scan
          # Export report
          # Check for high-risk findings
          # Fail if critical risk found
```

3. **Scheduled Audits**:
```yaml
# Weekly security scan
on:
  schedule:
    - cron: '0 0 * * 0'  # Every Sunday

jobs:
  weekly-audit:
    steps:
      - name: Full Extension Audit
        run: |
          # Scan all development environments
          # Generate compliance report
          # Email to security team
```

### Enterprise Scenario 3: Compliance and Audit Trail

**Context**: Financial services company with strict compliance requirements

**Requirements**:
- Audit trail of all extensions
- Quarterly compliance reports
- Evidence of security controls
- Incident documentation

**Implementation**:

1. **Quarterly Compliance Report**:
```
BEYLIM VSC Scanner: Export Report (HTML)
→ Save to: Q1-2026-Security-Audit.html
→ Include in compliance documentation
→ Submit to auditors
```

2. **Document Extensions**:
```markdown
# Extension Inventory - Q1 2026

## Approved Extensions (15)
- ESLint (dbaeumer.vscode-eslint) - Risk: Safe
- Prettier (esbenp.prettier-vscode) - Risk: Safe
- [...]

## Blocked Extensions (3)
- Suspicious Extension (unknown.suspicious) - Risk: Critical
  - Reason: Malicious pattern detected
  - Date Blocked: 2026-01-15
  - Incident: INC-2026-001

## Exceptions (2)
- Legacy Tool (oldpublisher.legacytool) - Risk: High
  - Approved by: CTO (2026-01-10)
  - Justification: Critical for legacy system
  - Mitigation: Isolated environment, no network access
  - Review Date: 2026-07-10
```

3. **Incident Documentation**:
```markdown
# Security Incident: INC-2026-001

**Date**: 2026-01-15
**Severity**: Critical
**Status**: Resolved

## Summary
Developer installed extension with data exfiltration capability

## Detection
BEYLIM VSC Scanner flagged extension with Critical risk:
- Credential access detected
- Network transmission to unknown endpoint
- Obfuscated code

## Response
1. Extension immediately blocked
2. Developer contacted and extension removed
3. Credentials rotated
4. Network logs reviewed - no data transmitted
5. Extension added to global blocklist

## Prevention
- Updated training materials
- Enhanced pre-install verification process
```

## Incident Response

### Incident 1: Critical Risk Extension Discovered

**Alert**:
```
⚠️ SECURITY ALERT: Critical-risk extension detected
Extension: "Free Code Snippets Pro"
Risk Score: 95/100
Findings: Data exfiltration, credential access, C2 communication
```

**Response Checklist**:

- [ ] **Immediate** (within 1 hour):
  - [ ] Disable extension immediately
  - [ ] Block extension: `BEYLIM VSC Scanner: Block Extension`
  - [ ] Identify affected developers
  - [ ] Notify security team

- [ ] **Short-term** (within 24 hours):
  - [ ] Uninstall extension from all machines
  - [ ] Review extension findings in detail
  - [ ] Check if data was transmitted (network logs)
  - [ ] Identify what credentials/data were accessed
  - [ ] Rotate affected credentials

- [ ] **Medium-term** (within 1 week):
  - [ ] Forensic analysis of extension code
  - [ ] Determine scope of compromise
  - [ ] Report to marketplace
  - [ ] Update blocklist globally
  - [ ] Document incident

- [ ] **Long-term** (within 1 month):
  - [ ] Review security policies
  - [ ] Enhance detection rules
  - [ ] Developer training
  - [ ] Update procedures

### Incident 2: Supply Chain Attack

**Scenario**: Legitimate extension updated with malicious code

**Detection**:
```
Extension "Popular DevTool" updated from v1.5.0 to v1.5.1
New scan shows increased risk: Low → Critical
New findings:
- Obfuscated code injection
- Network beacon to C2 server
- Credential harvesting
```

**Response**:

1. **Immediate Containment**:
```
1. Block extension globally
2. Roll back to previous version (if possible)
3. Disable automatic extension updates temporarily
4. Alert all developers
```

2. **Investigation**:
```
1. Compare v1.5.0 vs v1.5.1 code
2. Identify malicious additions
3. Check extension publisher compromise
4. Review network logs for data exfiltration
5. Identify affected timeframe
```

3. **Remediation**:
```
1. Remove compromised version from all machines
2. Wait for clean version or find alternative
3. Rotate any potentially compromised credentials
4. Monitor for suspicious activity
```

4. **Prevention**:
```
1. Pin extension versions in team settings
2. Review updates before deploying
3. Use extension update policy
4. Monitor extension reputation changes
```

## Integration Examples

### Example 1: Automated Weekly Report

**Script**: `weekly-security-report.ps1`

```powershell
# Run weekly security scan and email report

# 1. Open VSCode (assuming it's in PATH)
code --new-window

# 2. Trigger scan via command (would need VSCode CLI enhancement)
# For now, manual trigger needed

# 3. Export report
$reportPath = "C:\SecurityReports\Security-Audit-$(Get-Date -Format 'yyyy-MM-dd').html"

# 4. Email report
Send-MailMessage `
  -To "security-team@company.com" `
  -From "devops@company.com" `
  -Subject "Weekly VSCode Extension Security Report" `
  -Body "Please find attached the weekly security audit report." `
  -Attachments $reportPath `
  -SmtpServer "smtp.company.com"
```

### Example 2: Extension Approval Workflow

**Process**:

```
Developer requests new extension
    ↓
Submit request with justification
    ↓
Security team installs in test environment
    ↓
Run BEYLIM VSC Scanner scan
    ↓
Risk Score < 60? → Approve → Add to allowlist
    ↓
Risk Score ≥ 60? → Review findings → Decision
    ↓
Notify developer of decision
```

**Request Form**:
```markdown
# Extension Approval Request

**Requested by**: John Doe
**Date**: 2026-02-07
**Extension**: Advanced Python Tools
**Publisher**: python-tools
**Justification**: Enhanced Python debugging capabilities

## Security Review
- **Risk Score**: 35/100
- **Risk Level**: LOW
- **Key Findings**:
  - Telemetry (low severity)
  - Network activity for package updates (medium severity)
- **Decision**: APPROVED
- **Reviewer**: Jane Smith (Security Team)
- **Date**: 2026-02-08
```

---

## Summary

This document covered:
- ✅ Quick start scenarios for new users
- ✅ Common use cases for daily operations
- ✅ Enterprise scenarios for organizations
- ✅ Incident response procedures
- ✅ Integration examples for automation

For more information:
- [User Guide](USER_GUIDE.md) - Detailed user documentation
- [Architecture](ARCHITECTURE.md) - Technical details
- [Development](DEVELOPMENT.md) - Developer guide

**Remember**: Security is an ongoing process, not a one-time check. Regular scanning and vigilance are essential for maintaining a secure development environment.

