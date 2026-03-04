# Beylim Extension Auditor - Release Notes

**Release Date:** 2026-03-03  
**Commit:** `79af3d0`  
**Branch:** `master`

---

## 1) Executive Summary

This release is a major usability and governance upgrade focused on making Security Auditor easier to operate, more transparent for security teams, and more verifiable for engineering stakeholders.

The work spans UI/UX modernization, policy management redesign, risk-model clarity improvements, live intelligence enhancements, and a new settings-verification workflow that produces runtime evidence showing whether configuration toggles are actually affecting scanner behavior.

In short, this release moves the extension from a command-heavy workflow to a guided dashboard experience with stronger explainability and governance controls.

---

## 2) Why This Release Matters

### Primary goals addressed

- Improve day-to-day usability (fewer hidden actions, better dashboard-driven flow).
- Restore and improve policy workflows (allowlist/blocklist visibility and editing).
- Clarify risk meaning (CVE vs Vulnerability vs Over-Privileged vs Behavioral/Reputation).
- Add stronger external context (OSV, Marketplace, GitHub signals).
- Provide proof-oriented settings verification instead of static “trust me” config display.

### Outcome

- Security and platform teams can now triage faster, explain scores more clearly, and demonstrate operational evidence for settings behavior.

---

## 3) Scope of Change

### Commit statistics

- **15 files changed**
- **2,395 insertions**
- **212 deletions**
- **4 new files added**

### New files

- `src/ui/dashboardView.ts`
- `src/utils/http.ts`
- `src/utils/trustProfiles.ts`
- `media/Beylim_Security_Audit.svg`

---

## 4) User Experience and Workflow Changes

## 4.1 Dashboard-first operation

Added a dedicated Dashboard webview with:

- Top-level risk and policy metric cards.
- Quick Actions for most common workflows.
- Settings actions and report actions in one place.
- Action dropdown support for complete command coverage.

This reduces dependency on command palette memorization and keeps core workflows visible in the sidebar.

## 4.2 Quick Actions simplification

Quick Actions were trimmed to high-value operations to reduce noise:

- Open Dashboard
- Scan All Extensions
- Show Security Report
- Show/Export Executive View
- Verify Settings Effectiveness

## 4.3 Toolbar/title icon clutter removal

View title command clutter was removed so users interact through Dashboard and contextual actions rather than mini-toolbar icon overload.

## 4.4 Settings discoverability improvements

- `Open Security Settings` now routes to extension-scoped settings.
- Monitoring/intelligence controls are grouped inside standard settings categories.
- Dashboard/welcome actions route users to the right settings context quickly.

---

## 5) Policy and Governance Improvements

## 5.1 Interactive allowlist/blocklist manager

`Manage Allowlist` and `Manage Blocklist` no longer require manual JSON editing.

New behavior:

- Multi-select picker shows current state (checked = currently listed).
- Supports add/remove in one operation.
- Includes entries not currently installed (for policy continuity).
- Enforces allow/block conflict resolution automatically.
- Refreshes UI after changes.

## 5.2 Better operational ergonomics

- Reduced notification spam during bulk block operations.
- Consistent user feedback message summarizing add/remove counts and conflict cleanup.

---

## 6) Security Model and Explainability Upgrades

## 6.1 Finding taxonomy

Findings are now explicitly typed and surfaced as:

- `CVE`
- `VULNERABILITY`
- `OVER_PRIVILEGED`
- `BEHAVIORAL`
- `REPUTATION`

This is reflected in details, reports, and risk explanations.

## 6.2 Risk driver visibility in scan views

High/Medium/Low risk rows now include direct risk drivers (counts), e.g.:

- CVE count
- Over-Privileged count
- Vulnerability count

Drivers are shown in:

- Tree item descriptions
- Group descriptions/tooltips
- Summary text

This helps teams understand **why** an extension is high risk, not just that it is high risk.

## 6.3 Trusted-vendor sensitivity control

Risk scoring now supports configurable trust attenuation:

- `strict`
- `normal`
- `lenient`

This balances false-positive reduction with enterprise risk posture.

---

## 7) Live Intelligence and Reputation Enhancements

## 7.1 Live CVE checks via OSV

- Dependency versions are normalized and checked with OSV query batch API.
- CVE IDs are propagated and linked into findings/details.

## 7.2 Marketplace intelligence

- Lookup resilience improved (candidate/fallback matching).
- Captures installs, ratings, latest version, installed version.
- Detects and surfaces `updateAvailable` freshness gap.

## 7.3 GitHub repository signals

- Uses repository metadata (stars, issues, archived status) where available.
- Produces contextual reputation findings without over-claiming “safe/unsafe.”

---

## 8) Settings Verification (Proof, not just config)

A new command was introduced:

- `Security Auditor: Verify Settings Effectiveness`

It generates a runtime evidence report that validates whether key toggles influenced real scan behavior.

## 8.1 What is verified

- `enableLiveCveChecks` (OSV request counters/findings)
- `enableOnlineReputation` (Marketplace lookup counters)
- `enableGitHubReputation` (GitHub lookup counters)
- `enableAIMonitoring` (AI pattern scan/match evidence)
- `riskThreshold` + `alertOnHighRisk` (eligible vs shown alert counts)
- `enableRuntimeMonitoring` (monitor active state)
- `autoScanOnStartup` + `scanInterval` (startup/interval state evidence)
- policy consistency (allow/block overlap checks)

## 8.2 Implementation approach

- Scanner telemetry sessions now capture runtime counters per scan.
- Scan execution captures evidence snapshots (mode, threshold, alert behavior).
- Verification report consolidates config state + telemetry + policy state into one markdown view.

---

## 9) Reporting Enhancements

## 9.1 Executive View export

Added one-page executive markdown generation/export with:

- Executive snapshot counts
- Policy posture
- Top-risk extensions table
- Update-gap section
- 7-day recommended actions

## 9.2 Richer markdown reporting

- Added finding-type breakdown in summary statistics.
- Improved clarity for leadership and security operations handoff.

---

## 10) Command Surface Updates

### Added/expanded commands

- Show Executive View
- Export Executive View
- Verify Settings Effectiveness
- Open Dashboard
- Manage Allowlist / Manage Blocklist (interactive)

### Behavioral updates

- Open Settings now targets extension-scoped settings page.
- Settings workflows are consolidated under Security Settings categories.

---

## 11) Settings Model Reorganization

Settings were reorganized into categories for easier navigation:

- General
- Monitoring (includes intelligence toggles)
- Trust
- Policy

This keeps all controls centralized while preserving policy-specific workflows in the interactive list managers.

---

## 12) Visual Identity Updates

- Activity icon switched to `Beylim_Security_Audit.svg`.
- Icon was iterated for activity-bar legibility (shield + B balance) and cleaner small-size rendering.

---

## 13) Developer/Engineering Updates

## 13.1 Debug/run reliability

- Launch configuration uses compile prelaunch behavior for more predictable debug startup.

## 13.2 Utility modules introduced

- `src/utils/http.ts`: internal fetch helper for external intelligence calls.
- `src/utils/trustProfiles.ts`: trusted publisher logic + known dependency CVE rules.

## 13.3 Data model expansion

- Extended shared types for finding taxonomy, reputation signals, and version freshness metadata.

---

## 14) Validation and Build Status

Validation executed during this release cycle:

- TypeScript compile checks after each major patch set.
- Diagnostic scans on changed files.
- Git status and push verification.

Current status:

- ✅ Build compiles successfully (`npm run compile`)
- ✅ Commit pushed to `origin/master`
- ✅ Branch head synchronized

---

## 15) Files Updated in This Release

- `.vscode/launch.json`
- `README.md`
- `media/Beylim_Security_Audit.svg`
- `package.json`
- `src/config/policyManager.ts`
- `src/extension.ts`
- `src/services/reportGenerator.ts`
- `src/services/riskAnalyzer.ts`
- `src/services/staticScanner.ts`
- `src/types.ts`
- `src/ui/commandPalette.ts`
- `src/ui/dashboardView.ts`
- `src/ui/securityTreeView.ts`
- `src/utils/http.ts`
- `src/utils/trustProfiles.ts`

---

## 16) Suggested Team Verification Checklist

1. Launch Extension Development Host and open Security Auditor panel.
2. Confirm dashboard cards and quick actions render.
3. Run scan; validate risk rows show driver counts (CVE/Over-Privileged/Vulnerability).
4. Open `Manage Allowlist` and `Manage Blocklist`; verify checked-state reflects current policy.
5. Toggle intelligence/AI settings and rerun scan.
6. Run `Verify Settings Effectiveness`; confirm counters reflect toggles.
7. Generate executive view and verify markdown export works.
8. Validate icon readability in activity bar across theme variants.

---

## 17) Notes for Future Iterations

- Add automated regression harness for setting-toggle A/B verification.
- Optionally add a compact “risk driver legend” pinned in scan results header.
- Consider generating release notes automatically from commit metadata and command registry.
