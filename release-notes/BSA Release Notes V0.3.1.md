# BEYLIM VSC Scanner 0.3.1 Patch Release Notes

Release date: 2026-03-08
Version: 0.3.1

## Summary

0.3.1 is a stabilization and usability patch focused on three goals:

- eliminate scanner self-detection false positives
- reduce noisy UI interactions in Scan Results
- improve investigation clarity without overwhelming formula text

## What Changed

### 1) Scanner Self-Detection Safeguard

Problem:
- BEYLIM could flag its own implementation code as malicious (for example reverse-shell pattern artifacts), leading to incorrect HIGH/CRITICAL classification for the scanner extension itself.

Change:
- Added a self-extension exemption in static scanning logic.
- The scanner now recognizes its own extension ID and returns no static findings for itself.

Result:
- BEYLIM no longer self-flags due to detector-rule source text.
- Scanner extension now evaluates as SAFE under this policy.

## 2) Reverse-Shell False Positive Reduction

Problem:
- The previous reverse-shell detector contained broad matching terms that could trigger in non-malicious contexts.

Change:
- Tightened `MAL_002` reverse-shell matching to focus on stronger behavioral indicators and shell-pipe patterns.
- Removed broad generic keyword matching that produced unnecessary noise.

Result:
- Lower false-positive rate for reverse-shell findings.
- Better signal quality for critical malicious-pattern alerts.

## 3) Scan Results UI De-Clutter

Problem:
- Inline hover actions in the Scan Results tree were visually noisy.

Change:
- Moved extension actions from inline hover groups to standard context-menu navigation groups.

Result:
- Cleaner tree view with less hover clutter.
- Full functionality preserved via right-click/context menu.

## 4) Extension Details Clarity Improvements

Change:
- Added explicit trust classification text in extension details (built-in/trusted namespace/trusted publisher/untrusted).
- Added top weighted findings mini-table to quickly explain risk drivers.
- Simplified score explanation wording away from exact formula constants.

Result:
- Faster triage and easier explanations for security reviews.
- Better context when trusted vendors still show elevated risk.

## 5) Reports Center Language Clarification

Change:
- Replaced "Pinned folders" wording with settings-driven wording:
  - "History folders"
  - "Configured Folder"
- Added in-product and doc clarification that folder sources come from `securityAuditor.reportHistoryFolders`.

Result:
- Reduced user confusion about whether a pin action exists.

## Files Updated (Key)

- `src/services/staticScanner.ts`
- `src/utils/patterns.ts`
- `src/extension.ts`
- `src/services/riskAnalyzer.ts`
- `src/utils/trustProfiles.ts`
- `src/ui/dashboardView.ts`
- `package.json`
- `Docs/WHATS_NEW_0.3_DEEP_DIVE.md`
- `Docs/USER_GUIDE.md`
- `README.md`
- `release-notes/CHANGELOG.md`

## Validation

- TypeScript compile succeeded.
- Test suite passed (3/3).

## Upgrade Notes

- Reload VS Code window after updating extension build.
- Run a fresh scan once to refresh view-state and cached results.

## Backward Compatibility

- No breaking setting-key changes.
- Existing policy, suppression, and report history settings remain compatible.
