# BEYLIM VSC Scanner 0.3.3 Release Notes

Release date: 2026-03-09  
Version: 0.3.3

## Summary

Version 0.3.3 focuses on report attribution clarity and CVE source confidence.

This patch delivers:

- extension-attributed CVE and over-privileged findings in all-scan reports
- NVD-first CVE source attribution with OSV corroboration retained
- refreshed marketplace-facing metadata and logo asset

## What Changed

### 1) All-Scan Report Attribution (CVE + Over-Privileged)

Problem:
- In full-scan reports, CVE and over-privileged sections did not always show exactly which extension owned each finding.

Change:
- Updated all-scan report outputs (Markdown, HTML, JSON) to carry extension attribution for each CVE and over-privileged row.
- Added extension rollup sections:
  - CVE Findings by Extension
  - Over-Privileged Findings by Extension
- Registry tables now include extension name and extension ID.

Result:
- Analysts can immediately map each CVE or over-privileged finding to the exact extension without manual cross-referencing.

### 2) NVD-First + OSV Corroboration

Problem:
- CVE source labeling favored OSV even when NVD corroboration existed.

Change:
- Adjusted report source preference to label corroborated findings as NVD-primary.
- Preserved dual-source evidence and advisory links (NVD + OSV) for corroborated findings.
- Updated settings language to reflect NVD-first and OSV corroboration behavior.

Result:
- Advisory provenance is clearer and aligned with NIST/NVD credibility preference while maintaining broader OSV coverage.

### 3) Extension Metadata and Branding Refresh

Change:
- Updated extension description and keyword metadata for marketplace clarity.
- Switched extension icon to refreshed logo asset (`media/security-icon.png`).
- Bumped package version to 0.3.3.

Result:
- Extension details in the Extensions view better reflect current capabilities and branding.

## Files Updated (Key)

- `src/services/reportGenerator.ts`
- `src/services/staticScanner.ts`
- `src/extension.ts`
- `src/types.ts`
- `package.json`
- `README.md`
- `INSTALL.md`
- `release-notes/CHANGELOG.md`
- `release-notes/BSA Release Notes V0.3.3.md`

## Validation Plan

- Compile TypeScript: `npm run compile`
- Run tests: `npm test`
- Package VSIX for distribution and local install

## Backward Compatibility

- No breaking command or settings key renames.
- Existing policy, suppression, and report workflows remain compatible.
