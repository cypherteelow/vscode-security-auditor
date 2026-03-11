# BEYLIM VSC Scanner 0.3.4 Release Notes

Release date: 2026-03-10  
Version: 0.3.4

## Summary

Version 0.3.4 delivers a redesigned Extension Detail view, improved GitHub repository validation, updated branding, report interpretation clarity, and operator-tunable scoring controls.

This patch delivers:

- redesigned Extension Detail view as a visual technical breakdown (cards, risk ring, severity chips, community intelligence)
- robust GitHub repository URL parsing with HTTP-status-specific error messages
- new REP_010 positive reputation finding for well-maintained repositories
- centered Beylim SVG logo in the Dashboard hero section
- extension icon updated to new Beylim SVG logo
- explicit metric-scope clarity across report sections
- configurable detailed-finding filtering by finding type
- configurable risk weighting by finding type
- richer in-product explainability (deep dive + glossary)
- synchronized documentation updates for all new behavior

## Why This Release Was Needed

Operators were comparing values that represented different scopes and therefore looked inconsistent:

- extension risk-level counts (how many extensions are critical/high/etc.)
- finding severity counts (how many individual findings are critical/high/etc.)

Both are valid metrics, but they are not interchangeable. 0.3.4 makes this distinction explicit in report layout and wording.

## Detailed Changes

### 1) Extension Detail View — Visual Technical Breakdown

Problem:
- Extension details opened as a flat markdown-converted report, inconsistent with the polished dashboard style.

Change:
- Replaced markdown-based detail panel with a fully custom HTML document.
- New layout includes:
	- **Hero header** with extension metadata grid (publisher, version, ID, built-in, trusted vendor, classification)
	- **Risk ring** with numeric score, colored risk label, and severity chip bar
	- **Policy & Recommended Actions** panel with action items
	- **Community Intelligence** panel with side-by-side Marketplace and GitHub signal cards (table layout showing installs, ratings, stars, open issues, etc.)
	- **Top Score Contributors** table with finding ID, type, severity badge, confidence, and weighted value
	- **Grouped Finding Cards** per finding type (CVE, Vulnerability, Over-Privileged, Reputation, Behavioral) with severity badges, advisory links, evidence rows, and confidence indicators
- Visual style matches the existing dashboard aesthetic (same color palette, border radii, shadow, typography).

Result:
- Extension detail view now looks and feels like a professional technical breakdown rather than a text report.

### 2) GitHub Repository Validation Improvements

Problem:
- Scanner was finding GitHub links in extension metadata but then reporting "no repo found" due to URL parsing failures.
- Generic error messages did not help operators diagnose real issues.

Change:
- Enhanced `extractGitHubRepoUrl` to check additional package.json fields:
	- `repository.repo`
	- `bugs` (string) and `bugs.url` (when containing github.com)
	- `homepage` (existing, retained)
- Improved `parseGitHubOwnerRepo` to handle:
	- `git+https://` and `git+ssh://` prefixes
	- SSH format `git@github.com:owner/repo`
	- Lowercase normalization for owner/repo
	- Proper `.git` suffix removal
- Added HTTP-status-specific error messages in `fetchGitHubReputation`:
	- 404: "Repository not found. Verify URL is correct or repository may be private/deleted."
	- 403: "GitHub API rate limit exceeded."
	- 422: "Invalid repository path. Parsed as: owner/repo"
- REP_003 finding now only triggers on actual lookup failures (URL present but lookup failed), not when no GitHub URL exists.
- Added new REP_010 positive finding for well-maintained repositories (100+ stars, <50 open issues).
- Improved evidence formatting in REP_004 and REP_005 findings.

Result:
- GitHub links are now parsed correctly from a wider variety of URL formats.
- Operators see actionable error messages instead of generic "no repo found" text.
- Well-maintained repositories receive positive trust signals.

### 3) Dashboard Logo and Branding

Change:
- Extension icon in `package.json` updated to `media/Beylim SVG logo.png`.
- Dashboard hero section now displays the Beylim logo centered above the title.
- Logo loaded via webview-safe `asWebviewUri` with proper `localResourceRoots` configuration.

Result:
- Consistent branding across marketplace listing, extension icon, and dashboard UI.

### 4) Report Scope and Count Clarity

Problem:
- Reports could be interpreted as inconsistent when different sections used different counting scopes.

Change:
- Added side-by-side comparison sections for:
	- extension risk-level counts
	- finding severity counts
- Added explicit labels around all-findings totals vs subset/detail tables.
- Added clearer extension-only scope wording in extension breakdown reports.

Result:
- Report consumers can quickly understand why values differ and which metric each section represents.

### 5) Detailed Finding Type Labels in All Outputs

Problem:
- Detailed findings did not always make finding type explicit in every export format.

Change:
- Added explicit finding type labels in detailed findings for:
	- JSON
	- Markdown
	- HTML
- Type labeling is now consistent across full reports, executive outputs, and extension breakdown outputs.

Result:
- Analysts can immediately classify findings without inferring type from title/category text.

### 6) Detailed Findings Filter (Display Control)

Problem:
- Teams could not tailor detailed report sections to only the finding types they care about.

Change:
- Added setting:
	- `securityAuditor.reportDetailedFindingTypes`
- Supported values:
	- `cve`
	- `vulnerability`
	- `over-privileged`
	- `reputation`
	- `behavioral`
- Applied setting across report generation paths.
- Preserved unfiltered summary totals by design.

Result:
- Detailed tables can be narrowed to team priorities while preserving full-context summary metrics.

### 7) Finding Type Weights (Scoring Control)

Problem:
- Scoring emphasis by finding type was fixed and not operator-tunable.

Change:
- Added setting:
	- `securityAuditor.findingTypeWeights`
- Applied configured values in risk score contribution calculations.
- Updated risk explanations to show active type weights.
- Set recommended baseline defaults in settings and runtime defaults:
	- CVE: `1.6`
	- Vulnerability: `1.2`
	- Over-Privileged: `0.75`
	- Reputation: `0.5`
	- Behavioral: `1.3`

Result:
- Teams can tune score sensitivity by risk model preference while keeping explainability intact.

### 8) How Scanning Works Deep Dive + Glossary

Problem:
- Existing explainer was useful but not deep enough for operators who need complete model interpretation.

Change:
- Expanded in-product command output (`How Scanning Works`) with:
	- step-by-step scan pipeline
	- plain-language score model breakdown
	- explanation of section-scope differences
	- active settings context for filter/weights
	- glossary of key terms

Result:
- New and advanced users can self-serve interpretation and reduce onboarding friction.

### 9) Documentation Synchronization

Updated documentation to reflect 0.3.4 behavior and settings:

- `README.md`
- `Docs/USER_GUIDE.md`
- `QUICK_REFERENCE.md`
- `INSTALL.md`
- `release-notes/CHANGELOG.md`
- `release-notes/BSA Release Notes V0.3.4.md`

Result:
- Product behavior, settings schema, and operator guidance remain aligned.

## Configuration Reference Added/Updated

### Detailed Findings Filter

```json
"securityAuditor.reportDetailedFindingTypes": [
	"cve",
	"vulnerability",
	"over-privileged",
	"reputation",
	"behavioral"
]
```

### Finding Type Weights

```json
"securityAuditor.findingTypeWeights": {
	"cve": 1.6,
	"vulnerability": 1.2,
	"overPrivileged": 0.75,
	"reputation": 0.5,
	"behavioral": 1.3
}
```

## Operator Impact

- Faster triage due to clearer section semantics.
- Better governance flexibility through filtering and weighting settings.
- Improved trust and explainability through deeper in-product documentation.

## Validation

Recommended validation for this release:

- Compile: `npm run compile`
- Tests: `npm test`
- Package and install VSIX for manual report walkthrough verification

## Backward Compatibility

- Existing commands and settings keys remain compatible.
- New settings are additive and use safe defaults.
- Summary report totals continue to include all findings even when detailed sections are filtered.

