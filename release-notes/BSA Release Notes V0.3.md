# BSA Release Notes V0.3

**Release Date:** 2026-03-08
**Version:** 0.3.0

---

## 1) Executive Summary

Version 0.3.0 focuses on reliability, explainability, and operational governance.

This release delivers:

- Full product rename to **BEYLIM VSC Scanner** in user-facing surfaces.
- Scan stability improvements (stale lock recovery + non-blocking policy prompts).
- Improved extension details UX with on-demand fallback scan.
- Explainable risk scoring and expanded trend visibility.
- Timed false-positive suppression controls.
- Broader and more detailed documentation with visuals.

---

## 2) Visual Overview

```mermaid
flowchart LR
  A[Discover Extensions] --> B[Static + Live Checks]
  B --> C[Suppression + Cache Layer]
  C --> D[Explainable Risk Score]
  D --> E[Policy Evaluation]
  E --> F[Tree + Dashboard]
  F --> G[Trend + Reports]
```

---

## 3) Reliability Fixes

### 3.1 Scan state recovery

- Added stale scan-lock detection and recovery.
- Prevents persistent "scan already in progress" states after interrupted workflows.

### 3.2 Non-blocking enforcement prompts

- Policy and escalation alerts no longer block scan completion.
- Improves user-perceived responsiveness and guarantees lock release paths.

### 3.3 Extension detail fallback scan

- If a user opens extension details without a cached result, scanner now performs an on-demand scan and renders details.

---

## 4) Scoring and Trend Intelligence

### 4.1 Explainable scoring model

Risk score now exposes weighted contributions from:

- CVE
- Vulnerability
- Over-Privileged
- Behavioral
- Reputation

Additional model factors include characteristics multiplier and category bonus before normalization.

### 4.2 Trend tracking

- Scan snapshots are persisted.
- Trend view shows:
  - movement to higher/lower/unchanged risk
  - risk distribution deltas
  - newly observed/no-longer-observed extensions

---

## 5) Governance Enhancements

### 5.1 Policy precedence and conflict handling

- Blocklist precedence is explicitly enforced over allowlist.
- Conflict prompts support safe resolution paths.

### 5.2 Allowlisted risk escalation alerts

- Optional alert triggers when allowlisted extensions become HIGH/CRITICAL.

### 5.3 Timed suppressions

- Suppress a finding ID per extension for 7/30/90 days.
- Suppressions auto-expire and are cleaned during scan flow.

---

## 6) Performance Improvements

### 6.1 Incremental scan cache

- Cache keyed by extension/version/install timestamp and relevant settings.
- Configurable cache max age via `securityAuditor.scanCacheMaxAgeMinutes`.

### 6.2 Telemetry extensions

Telemetry now includes:

- cache hits
- cache misses
- suppressed findings count

---

## 7) Documentation Refresh

The following docs were refreshed to reflect version 0.3.0 behavior and branding:

- `README.md`
- `QUICK_REFERENCE.md`
- `Docs/USER_GUIDE.md`
- `Docs/ARCHITECTURE.md`
- `Docs/DEVELOPMENT.md`
- `Docs/USAGE_EXAMPLES.md`
- `INSTALL.md`
- `PROJECT_SUMMARY.md`

### New Deep-Dive Playbook

- `Docs/WHATS_NEW_0.3_DEEP_DIVE.md`

This guide provides full operator instructions for every new 0.3 capability, including visuals and command-level usage steps.

```mermaid
flowchart TD
  A[Read Deep-Dive Guide] --> B[Run Feature-Specific Workflow]
  B --> C[Validate Output in Dashboard/Tree]
  C --> D[Export Evidence]
```

---

## 8) Upgrade Notes

### 8.1 Command prefix

User-visible command titles now use:

- `BEYLIM VSC Scanner: ...`

### 8.2 Extension version

- Extension manifest version updated to **0.3.0**.

### 8.3 Compatibility

- Internal command IDs and setting keys remain stable for compatibility.

---

## 9) Validation Snapshot

- TypeScript compile: success
- Test suite: passing
- Local deployment update: completed

---

## 10) Suggested Post-Upgrade Checks

1. Reload VS Code window.
2. Run `BEYLIM VSC Scanner: Scan All Extensions`.
3. Open `BEYLIM VSC Scanner: Show Risk Trend View`.
4. Open extension details for an unscanned extension and verify fallback behavior.
5. Confirm Reports Center export and history actions.
