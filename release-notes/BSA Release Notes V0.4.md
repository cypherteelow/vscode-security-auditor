# BSA Release Notes V0.4

**Release Date:** 2026-12-25
**Branch:** `master`

---

## 1) Executive Summary

0.4.0 replaces the scoring engine, the detection rules, the data-source clients and the entire user interface of BEYLIM VSC Scanner. The goal of the release is that every score can be explained in one sentence, that a trusted publisher can never hide a real vulnerability, and that every number in the product traces back to a named public source (OSV.dev, NIST NVD, CISA KEV, the VS Code Marketplace, GitHub).

## 2) Why the old scores did not make sense

| Problem in 0.3 | Effect | Fix in 0.4 |
|---|---|---|
| Score was an additive sum over findings, one finding per file | A formatter with 40 harmless `child_process` call sites scored higher than an extension with one real CVE | Top-driver model: the worst finding sets the score; the rest add at most +50% |
| `.env` rule matched `process.env`, `.get(` matched any map lookup, `secrets.get` was HIGH | Nearly every extension carried CRITICAL/HIGH noise | Rules rewritten with word boundaries, look-behinds and bundler detection; CRITICAL is reserved for malicious-only patterns; calibrated so Microsoft, Anthropic and OpenAI extensions land in LOW while a sideloaded stager still scores CRITICAL |
| `out/` and `dist/` were skipped | The shipped code was never scanned | Scanner walks `out/`/`dist/` first, prioritising the entry point |
| Trust multiplier applied to everything | Microsoft extensions with a known CVE looked safe | Trust is skipped when verified evidence (HIGH+ CVE, KEV, malicious indicator) is present; floors enforce minimum scores |
| Runtime dependency not shipped in the VSIX | 0.4.0 pre-release failed to activate (`Cannot find module 'semver'`) and the views stayed on the loading bar | Entry point bundled with esbuild; VSIX is self-contained |
| Scan results stored in VS Code's state database | Over 10 MB of state, slow window start, VS Code warning | Results stored as a file under global storage; old entry migrated and removed |
| Synchronous file I/O during scans | Extension host froze for seconds; other extensions became unresponsive | Async I/O with event-loop yields between files |
| Publisher trust matched substrings | `microsoft-tools` inherited Microsoft's trust | Exact id match; impersonation detection added |
| OSV `querybatch` results were used without details | Every advisory defaulted to HIGH; NVD cross-check never ran on GHSA ids | Per-advisory details with real CVSS vectors; CVE aliases corroborated with NVD |
| devDependencies and declared ranges were checked | False CVEs for packages never shipped | Installed versions first; runtime dependencies only by default |

## 3) Risk Model v2 in one paragraph

impact = base(severity) × (0.55 + 0.45 × confidence) × type weight × occurrence factor. The top impact plus a capped, decaying sum of the others gives the aggregate. Capability combinations that enable an attack chain multiply it (max ×1.35). Publisher trust or sideloading adjusts it only when no verified evidence exists. Floors guarantee CRITICAL for KEV and malicious packages. SAFE 0–19, LOW 20–39, MEDIUM 40–59, HIGH 60–79, CRITICAL 80–100.

## 4) Interface

- **Overview** sidebar webview: posture ring, counts, extensions needing attention, data-source status, trend since last scan, past reports and export shortcuts. Follows the active VS Code theme.
- **Extensions** tree: grouped by risk (default), publisher, trust tier or install source; attention filter; findings under each extension; code locations open the file at the line.
- **Detail panel**: score waterfall, trust and provenance, Marketplace and repository cards, grouped findings with impact per finding, action toolbar.
- Status-bar item with the worst level; one post-scan notification instead of one per extension.

## 5) Reports

HTML (printable), Markdown, JSON schema v2, SARIF 2.1.0, CSV, executive one-pager, per-extension breakdown. All formats include the CVE register with OSV/GHSA/NVD links, capability/behavioral/reputation registers, AI usage, update gaps, trend, policy posture, data-source status and the methodology.

## 6) Upgrade notes

- Scores will change for every extension. Expect fewer HIGH/CRITICAL results and more LOW/SAFE; anything still HIGH or above now has a named top driver.
- Results persisted by 0.3 are rescored with the new model on first activation; trend history is preserved.
- `enableRuntimeMonitoring` now defaults to off and never shows popups.
- The Quick Actions view is gone; its commands live in the Overview, the Extensions view title bar and the Command Palette under the **BEYLIM** category.
- Optional: run **BEYLIM: Set NVD API Key** and **BEYLIM: Set GitHub Token** for faster and more complete lookups.
