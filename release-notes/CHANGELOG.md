# Change Log

All notable changes to the "BEYLIM VSC Scanner" extension will be documented in this file.

## [Unreleased]

- Reserved for upcoming changes.

## [0.3.6] - 2026-03-13

### Fixed

- Score Analysis breakdown now stores the trust-adjusted category bonus (`scaledCategoryBonus`) so the displayed math is always self-consistent: `weightedFindingScore × characteristicsMultiplier + categoryBonus = preNormalizationScore`.

### Changed

- All documentation surfaces updated with correct trusted vendor scoring logic: category bonus scaling, CRITICAL cap, and `enableTrustedVendorScoring` toggle documented in ARCHITECTURE.md, README.md, USER_GUIDE.md, WHATS_NEW_0.3_DEEP_DIVE.md, CHANGELOG.md, the in-product How Scanning Works panel, and the Scoring Methodology section embedded in every report format.

## [0.3.5] - 2026-03-12

### Added

- All five risk levels (Safe, Low, Medium, High, Critical) now always display in Scan Results tree view even when a group has zero extensions.
- All five finding type driver counts (CVE, Vulnerability, Over-Privileged, Behavioral, Reputation) shown in tree view group descriptions and tooltips.
- Dedicated Vulnerability Findings, Behavioral Findings, and Reputation Findings detail sections added to all six report formats (JSON, Markdown, HTML, Executive Markdown, Executive HTML, Extension Report).
- Scoring Methodology section embedded in every report format explaining severity weights, finding type weights, characteristics multiplier, category bonuses, and the final score formula.
- JSON export now includes `vulnerabilityRegistry`, `behavioralRegistry`, and `reputationRegistry` arrays.
- `securityAuditor.enableTrustedVendorScoring` setting (default: true) to toggle all trusted vendor scoring reductions and the CRITICAL cap.
- Trusted vendor CRITICAL cap: trusted vendors without CVEs or HIGH/CRITICAL behavioral findings are capped at HIGH (79) and cannot reach CRITICAL on over-privileged or reputation signals alone.
- Category bonuses are now scaled by the characteristics multiplier for trusted vendors, ensuring consistent trust reduction across all scoring components.
- Checklist-style Allow Extension / Block Extension commands with multi-select quick picks.

### Changed

- Tree view group items show all 5 finding type totals in the description line instead of only CVE and Over-Privileged counts.
- Extension tooltip in tree view always displays Risk Drivers line and includes Vulnerability contribution in Score Breakdown.
- Zero-count risk level groups render as non-expandable (collapsed state) instead of being hidden.
- Documentation fully synchronized: ARCHITECTURE.md scoring formula corrected, PROJECT_SUMMARY.md metrics updated, DEVELOPMENT.md test coverage documented, USER_GUIDE.md scoring methodology added.
- Scoring formula updated: `scaledCategoryBonus = trustedVendor ? categoryBonus × characteristicsMultiplier : categoryBonus`.

### Fixed

- Risk level groups that had zero extensions were previously hidden from Scan Results; now always visible for consistency.
- Tree view group descriptions and tooltips showed only 2 of 5 finding types; now show all 5.
- Trusted vendors (e.g., Microsoft) could previously reach CRITICAL on permission bloat alone; now capped at HIGH unless CVE or high-severity behavioral findings are present.

## [0.3.4] - 2026-03-10

### Added

- Redesigned Extension Detail view as a visual technical breakdown with card-based layout, risk ring, severity chips, community intelligence panel, and grouped finding cards.
- Centered Beylim SVG logo in the Dashboard hero section with webview-safe resource loading.
- REP_010 positive reputation finding for well-maintained GitHub repos (100+ stars, <50 open issues).
- Enhanced GitHub URL extraction from `repository.repo`, `bugs.url`, and `homepage` fields in `package.json`.
- Robust GitHub URL parsing for `git+https://`, `git+ssh://`, `git@github.com:owner/repo` SSH formats.
- HTTP-status-specific error messages for GitHub API failures (404, 403, 422).
- Detailed finding type labels across JSON/Markdown/HTML report outputs.
- Report-level detailed findings filter setting: `securityAuditor.reportDetailedFindingTypes`.
- Risk type weighting setting: `securityAuditor.findingTypeWeights` with recommended baseline defaults.
- Expanded in-product "How Scanning Works" deep-dive content with glossary and active settings context.

### Changed

- Extension Detail view now opens a custom HTML document with visual panels instead of a markdown-converted report.
- Extension icon updated to new Beylim SVG logo (`media/Beylim SVG logo.png`).
- REP_003 now triggers only on actual lookup failures, not on missing GitHub URLs.
- Default score weighting profile now uses a balanced baseline:
  - CVE `1.6`, Vulnerability `1.2`, Over-Privileged `0.75`, Reputation `0.5`, Behavioral `1.3`.
- Report sections now explicitly distinguish extension risk-level counts from finding severity counts.
- Extension breakdown exports now use explicit extension-only scope wording.
- README, USER_GUIDE, QUICK_REFERENCE, and INSTALL docs updated for 0.3.4 behavior and settings.

### Fixed

- GitHub repository links no longer incorrectly report "no repo found" when the URL format is valid.
- Improved GitHub API error handling with specific messages for rate limits, not-found, and invalid paths.
- Reduced count-mismatch confusion by clarifying metric scope and section labels in report outputs.
- Improved consistency between score explanations, report detail sections, and configuration semantics.

### Notes

- For expanded patch detail, see:
  - `BSA Release Notes V0.3.4.md`

## [0.3.3] - 2026-03-09

### Added

- Extension-attributed CVE and over-privileged reporting in all-scan exports (Markdown/HTML/JSON) including extension name and extension ID.
- Full-scan per-extension rollups for CVE and over-privileged findings.
- Dual-source advisory linking so corroborated findings include both NVD and OSV references.

### Changed

- CVE source attribution now prefers NVD for corroborated findings while retaining OSV corroboration context.
- Monitoring setting descriptions updated to document NVD-first plus OSV corroboration behavior.
- Extension marketplace metadata refreshed for current feature positioning and updated logo asset.

### Fixed

- Removed ambiguity in all-scan report sections by explicitly showing which extension each CVE/over-privileged finding belongs to.
- Aligned settings verification wording with live CVE source behavior.

### Notes

- For expanded patch detail, see:
  - `BSA Release Notes V0.3.3.md`

## [0.3.1] - 2026-03-08

### Added

- Detailed trust classification output in extension details (`built-in`, trusted namespace, trusted publisher, or untrusted).
- "Top weighted findings" mini-table in extension details for faster risk-driver triage.
- Self-extension scan safeguard to prevent BEYLIM from flagging its own detector implementation as malicious.

### Changed

- Hover-inline action clutter removed from Scan Results tree items; actions remain available via context menu.
- Risk explanation content shifted from formula-heavy presentation to concise interpretation guidance.
- Reports Center wording updated from "Pinned folders" to settings-driven "History folders"/"Configured Folder" language.
- Documentation expanded with clearer operator paths for opening extension details and handling report-history folder configuration.

### Fixed

- Resolved false-positive critical findings on BEYLIM itself caused by self-referential pattern matching.
- Tightened reverse-shell signature matching to reduce broad keyword-triggered false positives.
- Added defensive argument handling and detail-scan fallback improvements for extension-detail workflows.

### Operator Impact

- BEYLIM no longer appears as critical due to self-scan pattern artifacts and should surface as SAFE unless future logic explicitly changes this policy.
- Extension detail investigations are easier to interpret with direct top-driver visibility and clearer trust context.
- Scan Results UX is cleaner by default without hover-inline command noise.

### Notes

- For expanded patch detail, see:
  - `BSA Release Notes V0.3.1.md`

## [0.3.0] - 2026-03-08

### Added

- BEYLIM VSC Scanner branding across command surfaces and user documentation.
- Explainable risk score contribution breakdowns by finding type.
- Risk trend snapshot persistence and trend view deltas.
- Timed finding suppression workflow with expiration handling.
- Allowlisted high-risk escalation alerts.
- Incremental scan cache controls and cache telemetry counters.
- Policy-aware tree grouping regression tests.

### Changed

- Dashboard and report workflows refined with clearer action paths.
- Command naming aligned with BEYLIM VSC Scanner prefix.
- Documentation expanded with visual diagrams and 0.3.0 operational guidance.

### Fixed

- Scan state can recover from stale in-progress locks.
- Policy/enforcement prompts no longer block scan completion flow.
- "View Extension Details" now performs on-demand scan fallback when required.

### Notes

- For full release detail, see:
  - `BSA Release Notes V0.3.md`

## [0.1.0] - 2026-02-07

### Initial Release

#### Features

- **Extension Discovery & Enumeration**
  - Automatic detection of all installed VSCode extensions
  - Comprehensive metadata collection
  - Extension capability analysis
  - Installation history tracking

- **Static Code Analysis**
  - Pattern-based code scanning for 40+ security patterns
  - Detection of obfuscated or malicious code
  - Suspicious API usage identification
  - Dependency vulnerability checking
  - Network endpoint analysis
  - Credential access detection

- **Risk Assessment**
  - Comprehensive risk scoring (0-100)
  - Five-tier risk classification (Safe, Low, Medium, High, Critical)
  - Explainable risk analysis
  - Confidence-weighted findings
  - Publisher reputation consideration

- **Runtime Monitoring**
  - File system activity monitoring
  - Terminal activity tracking
  - Clipboard monitoring support
  - Anomaly detection
  - Suspicious behavior alerts

- **AI Extension Monitoring**
  - Detection of AI service integrations (OpenAI, Anthropic, etc.)
  - Code transmission pattern analysis
  - Data exfiltration to AI endpoints detection

- **Security Findings**
  - Detailed security finding reports
  - Multi-category classification:
    - Obfuscation
    - Network Activity
    - File Access
    - Code Execution
    - Credential Access
    - AI Integration
    - Malicious Patterns
    - Telemetry
  - Evidence and location information
  - Actionable recommendations

- **Reporting & Export**
  - Generate comprehensive audit reports
  - Export to JSON, Markdown, and HTML formats
  - Executive summary generation
  - Risk distribution visualization
  - Top-risk extension identification

- **Policy & Governance**
  - Extension allow/block lists
  - Risk-based policy enforcement
  - Configurable risk thresholds
  - Policy import/export
  - Bulk policy management

- **User Interface**
  - Tree view in Explorer sidebar
  - Risk-level grouping
  - Publisher grouping
  - Color-coded risk indicators
  - Detailed extension drill-down
  - Interactive commands

- **Configuration Options**
  - Auto-scan on startup
  - Configurable scan intervals
  - Risk threshold settings
  - Runtime monitoring toggle
  - AI monitoring toggle
  - Alert configuration

#### Commands

- Scan All Extensions
- Scan Specific Extension
- Show Security Report
- Export Report
- Refresh Extension List
- View Extension Details
- Block Extension
- Allow Extension
- Open Settings

#### Detection Patterns

- **Obfuscation**: Base64, hex encoding, eval, string obfuscation
- **Network**: HTTP requests, WebSockets, suspicious endpoints, hardcoded IPs
- **File Access**: Sensitive file access, home directory access
- **Execution**: Command execution, shell access
- **Credentials**: Environment variables, secret storage, keychain
- **AI**: OpenAI, Anthropic, code transmission
- **Malicious**: Crypto mining, reverse shells, data exfiltration
- **Telemetry**: Analytics, tracking services

### Known Issues

- Static analysis may produce false positives for legitimate minified code
- Runtime monitoring has limited visibility into extension internals
- Cannot automatically disable extensions (requires manual action)
- Large extensions (>100 files) may take longer to scan

### Future Enhancements

- Machine learning-based anomaly detection
- Integration with external threat intelligence feeds
- Advanced behavioral analysis
- Automatic extension sandboxing
- Network traffic interception and analysis
- Code similarity analysis
- Extension reputation database
- Team collaboration features
- CI/CD integration
- Enterprise policy synchronization

