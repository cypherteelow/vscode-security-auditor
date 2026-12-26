# BEYLIM VSC Scanner

**Know what your VS Code extensions really do.**

Every extension you install runs with your user's full permissions: it can spawn processes, read files, and talk to the network, and VS Code never asks. BEYLIM VSC Scanner audits the extensions you already have. It reads the code each one ships, checks its dependencies against OSV, NIST NVD and CISA KEV, verifies who published it and where it came from, and then explains, step by step, why it got the score it did.

Built for developers who want to know what is running inside their editor, and for teams that need allow/block governance and exportable evidence.

![BEYLIM VSC Scanner](media/beylim-scanner-banner.png)

## What it checks

| Layer | What is examined | Source |
|---|---|---|
| Shipped code | Every JavaScript/TypeScript and script file in the install folder, including `out/` and `dist/`. 40+ rules covering process execution, PowerShell evasion, download-and-execute, obfuscation, exfiltration channels (paste sites, chat webhooks, Tor), credential and browser-profile theft, wallet theft, persistence, keyloggers, AV tampering, AI provider usage and telemetry. | Local static analysis |
| Dependencies | Installed `node_modules` versions (or declared ranges when bundled) against published advisories, including malicious-package records. CVSS, CWE and Known-Exploited status are corroborated. | [OSV.dev](https://osv.dev), [NIST NVD 2.0](https://nvd.nist.gov), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), offline baseline |
| Manifest and bundle | Activation on every startup, install scripts, proposed APIs, debugger/terminal contributions, native add-ons, executables and scripts in the package. | Local |
| Provenance | Marketplace vs sideloaded VSIX vs built-in, install date, pre-release flag, look-alike detection against well-known extensions. | VS Code's own install records |
| Reputation | Publisher domain verification, installs, ratings, latest version and update gaps; repository stars, last push, archived state, license. | [VS Code Marketplace](https://marketplace.visualstudio.com), [GitHub](https://docs.github.com/rest) |

Only those five hosts are ever contacted. Lookups are cached locally with a time-to-live so repeated scans are fast and stay within rate limits. Optional API keys (NVD, GitHub) are stored in VS Code Secret Storage.

## How the score works (Risk Model v2)

Every finding gets an **impact**:

```
impact = base(severity) × (0.55 + 0.45 × confidence) × type weight × occurrence factor
base: CRITICAL 85 · HIGH 70 · MEDIUM 45 · LOW 22 · INFO 0
type weights: CVE 1.0 · behavioral 1.0 · vulnerability 0.85 · capability 0.6 · reputation 0.6
```

Then, per extension:

1. **Top driver.** The highest impact sets the score. Other findings add `impact × 0.35 × 0.65^(k−1)`, capped at +50% of the top driver. Ten LOW findings stay LOW.
2. **Capability combinations** multiply the aggregate when they form an attack chain: network + secrets ×1.15, network + exec ×1.10, obfuscation + network/exec ×1.15, exfiltration channel + secrets ×1.20, persistence + exec ×1.10. Capped at ×1.35.
3. **Context** applies only when there is no verified evidence (a HIGH+ CVE at ≥90% confidence, a CISA KEV entry, or a malicious-code indicator): trusted publisher ×0.75 (strict 0.90 / lenient 0.60), Marketplace-verified publisher with 100K+ installs ×0.85, sideloaded VSIX ×1.10, look-alike of a well-known extension ×1.10.
4. **Floors.** CISA KEV → 90. Known malicious package → 90. Malicious-code indicator → 85. Installed dependency with a CRITICAL advisory → 80. Reputation-only findings are capped at 39.
5. **Levels.** SAFE 0–19 · LOW 20–39 · MEDIUM 40–59 · HIGH 60–79 · CRITICAL 80–100.

The detail panel, the reports and the **How Scanning Works** command all show this calculation for each extension, with the top driver named.

## Interface

- **Overview** (sidebar): posture ring, counts by level, extensions needing attention, data-source status, trend since last scan, past reports and one-click exports. Follows your VS Code theme.
- **Extensions** (sidebar tree): grouped by risk, publisher, trust tier or install source. Each extension expands to its findings, and each finding to the code locations that triggered it. Right-click for details, rescan, allow/block, suppress, open on Marketplace, open repository, reveal folder, export.
- **Extension detail panel**: score waterfall, trust and provenance, Marketplace and repository cards, findings grouped by type with their impact, and an action toolbar.
- **Status bar**: worst level at a glance; click for the Overview.
- **Risk Trend**: stacked history of every scan, movers since the last one.

## Reports

All formats are generated from the same model, so the numbers agree.

| Format | Use |
|---|---|
| HTML | Standalone, printable, works offline in any browser |
| Markdown | Tickets, wikis, pull requests |
| JSON (schema v2) | Automation; includes per-extension breakdowns and the full finding list |
| SARIF 2.1.0 | Code-scanning dashboards and security tooling |
| CSV | One row per finding, for spreadsheets |
| Executive summary | One page: posture, what to do, who needs action |
| Extension breakdown | Everything about one extension |

Every full report includes the CVE register with OSV/GHSA/NVD links, capability, behavioral and reputation registers, AI service usage, update gaps, changes since the last scan, policy posture, data-source status and the scoring methodology.

## Getting started

1. Install from the VSIX (`code --install-extension vscode-security-auditor-0.4.0.vsix`) or from source (`npm install && npm run compile`, then F5).
2. The first scan starts a few seconds after VS Code opens. Open the **BEYLIM VSC Scanner** activity-bar icon to watch it.
3. Optional but recommended: run **BEYLIM: Set NVD API Key** ([free key](https://nvd.nist.gov/developers/request-an-api-key)) and **BEYLIM: Set GitHub Token** so lookups are not throttled.

## Commands

All commands are under the **BEYLIM** category in the Command Palette.

| Command | What it does |
|---|---|
| Scan All Extensions / Cancel Scan | Full scan with progress and cancellation |
| Scan Specific Extension… / Rescan Extension | Scan a selection, or one extension bypassing the cache |
| View Extension Details | Open the detail panel |
| Show Security Report / Show Executive Summary / Show Extension Breakdown | Themed in-editor reports |
| Export Report… / Export SARIF / Export CSV / Export Executive Summary… / Export Extension Breakdown… | Save to disk |
| Allow / Block / Unblock / Remove from Allowlist | Policy lists (blocklist wins) |
| Suppress Finding (Timed)… | Hide a finding for 7–365 days with a reason |
| Group Results By… | Risk, publisher, trust tier, install source |
| Open on Marketplace / Open Source Repository / Reveal Install Folder / Copy Extension ID | Navigation |
| Show Risk Trend | Scan history |
| How Scanning Works | The model, the rules, the sources, worked examples |
| Verify Settings Effectiveness | Each setting checked against evidence from the last scan |
| Set NVD API Key… / Set GitHub Token… / Clear Intelligence Cache | Data-source configuration |

## Settings

| Setting | Default | Notes |
|---|---|---|
| `securityAuditor.autoScanOnStartup` | `true` | Scan 5 s after startup |
| `securityAuditor.scanInterval` | `3600000` | Rescan interval in ms (0 disables) |
| `securityAuditor.riskThreshold` | `medium` | Minimum level for the post-scan alert |
| `securityAuditor.alertOnHighRisk` | `true` | One notification per scan |
| `securityAuditor.alertOnAllowlistedHighRisk` | `true` | Also alert for allowlisted HIGH/CRITICAL |
| `securityAuditor.staleScanDays` | `3` | Mark older results as stale |
| `securityAuditor.scanCacheMaxAgeMinutes` | `120` | Reuse unchanged results |
| `securityAuditor.maxFilesPerExtension` | `800` | Entry point and `out/`/`dist/` first |
| `securityAuditor.enableLiveCveChecks` | `true` | OSV.dev |
| `securityAuditor.enableNvdCrossCheck` | `true` | NVD + KEV corroboration |
| `securityAuditor.enableOnlineReputation` | `true` | Marketplace |
| `securityAuditor.enableGitHubReputation` | `true` | GitHub |
| `securityAuditor.enableAIMonitoring` | `true` | AI provider detection |
| `securityAuditor.scanDevDependencies` | `false` | devDependencies are not shipped |
| `securityAuditor.enableRuntimeMonitoring` | `false` | Activity log only; never alerts |
| `securityAuditor.enableTrustedVendorScoring` | `true` | Bounded discount for routine findings |
| `securityAuditor.trustedVendorSensitivity` | `normal` | strict ×0.90 · normal ×0.75 · lenient ×0.60 |
| `securityAuditor.findingTypeWeights` | see above | 0–1.5 per type |
| `securityAuditor.allowedExtensions` / `blockedExtensions` | `[]` | Policy lists |
| `securityAuditor.suppressedFindings` | `{}` | Timed suppressions |
| `securityAuditor.reportHistoryFolders` / `reportArchiveFolder` / `reportDetailedFindingTypes` | | Report management |

## Limits

- Static analysis sees the install folder; code downloaded at runtime is invisible to it.
- VS Code does not attribute file or network activity to a specific extension, so runtime monitoring is an activity log, not attribution.
- Dependency versions inferred from declared ranges (bundled extensions) are reported at lower confidence.
- Reputation describes popularity and maintenance, not safety; it only ever reduces a score or raises it slightly within LOW.
- VS Code does not allow one extension to disable another. Blocklisting records your decision; disable from the Extensions view.

## Development

```
npm install
npm run compile      # tsc
npm test             # unit tests (node --test with a vscode mock)
npm run test:e2e     # extension-host tests via @vscode/test-electron
npm run lint
npm run package      # builds the .vsix
```

See [Docs/ARCHITECTURE.md](Docs/ARCHITECTURE.md) for the service layout and [release-notes/](release-notes/) for version history.

## License

See [LICENSE](LICENSE).
