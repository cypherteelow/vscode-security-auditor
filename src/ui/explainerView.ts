import * as vscode from 'vscode';
import { ALL_RULES } from '../utils/patterns';
import { TRUSTED_PUBLISHERS } from '../utils/trustProfiles';
import { RISK_THRESHOLDS } from '../services/riskAnalyzer';
import { ScannerTelemetrySnapshot } from '../services/staticScanner';
import { escapeHtml, formatDate, toSeverityLabel } from '../utils/format';
import { htmlDocument } from './webviewTheme';

let explainerPanel: vscode.WebviewPanel | undefined;
let verifyPanel: vscode.WebviewPanel | undefined;

export function showScanModelExplanation(toolVersion: string): void {
  if (!explainerPanel) {
    explainerPanel = vscode.window.createWebviewPanel('securityAuditor.explainer', 'How Scanning Works', vscode.ViewColumn.Active, { enableScripts: false });
    explainerPanel.iconPath = new vscode.ThemeIcon('book');
    explainerPanel.onDidDispose(() => { explainerPanel = undefined; });
  } else {
    explainerPanel.reveal();
  }
  explainerPanel.webview.html = buildExplainerHtml(toolVersion, explainerPanel.webview.cspSource);
}

export function buildExplainerHtml(toolVersion: string, cspSource?: string): string {
  const rulesByCategory = new Map<string, typeof ALL_RULES>();
  for (const rule of ALL_RULES) {
    const list = rulesByCategory.get(rule.category) || [];
    list.push(rule);
    rulesByCategory.set(rule.category, list);
  }

  const body = `
<div class="page" style="max-width:980px">
  <header class="hero card"><div class="title"><div class="muted small">BEYLIM VSC Scanner ${escapeHtml(toolVersion)}</div><h1>How Scanning Works</h1><div class="subtitle">What is checked, where the data comes from, and how a score is produced.</div></div></header>

  <h2>1. What gets scanned</h2>
  <div class="grid grid-2">
    <div class="card"><h3>Manifest and bundle</h3><p class="small">package.json activation events, lifecycle scripts, proposed APIs, debugger and terminal contributions; the install folder is walked for native add-ons (.node), executables (.exe/.dll/.so/.dylib) and scripts.</p></div>
    <div class="card"><h3>Shipped code</h3><p class="small">Every JavaScript/TypeScript and script file in the install folder, including <code>out/</code> and <code>dist/</code> where the real code lives. Bundler output is detected so minification-only rules do not fire on webpack/esbuild builds. Each rule produces one finding per extension with an occurrence count and up to five locations.</p></div>
    <div class="card"><h3>Dependencies</h3><p class="small">Installed <code>node_modules</code> versions are preferred; declared ranges are used at lower confidence when the extension is bundled. Packages are checked against OSV.dev, corroborated with NIST NVD (including CISA KEV status) and an offline baseline of common advisories.</p></div>
    <div class="card"><h3>Provenance and reputation</h3><p class="small">Install source (Marketplace vs sideloaded VSIX) from VS Code's own records, Marketplace publisher verification, installs, ratings and update gaps, GitHub repository activity, and look-alike detection against well-known extensions.</p></div>
  </div>

  <h2>2. Data sources</h2>
  <div class="card table-wrap"><table>
    <thead><tr><th>Source</th><th>Used for</th><th>Notes</th></tr></thead>
    <tbody>
      <tr><td><a href="https://osv.dev">OSV.dev</a></td><td>Dependency advisories (GHSA, CVE, MAL malicious packages) with CVSS vectors and fixed versions</td><td>Batch queries by exact package version; details fetched per advisory and cached 7 days.</td></tr>
      <tr><td><a href="https://nvd.nist.gov">NIST NVD 2.0</a></td><td>CVSS base scores, CWE, CISA Known Exploited Vulnerabilities flag</td><td>5 requests per 30 s without a key; add one via <em>BEYLIM: Set NVD API Key</em> for 50.</td></tr>
      <tr><td><a href="https://marketplace.visualstudio.com">VS Code Marketplace</a></td><td>Publisher verification, installs, ratings, latest version, release dates, source link</td><td>Same gallery API VS Code uses. Results are matched on the exact extension id.</td></tr>
      <tr><td><a href="https://docs.github.com/rest">GitHub REST</a></td><td>Stars, open issues, last push, archived state, license</td><td>60 requests per hour without a token; add one via <em>BEYLIM: Set GitHub Token</em>.</td></tr>
    </tbody>
  </table></div>
  <p class="muted small">Only these hosts are contacted; the HTTP layer rejects any other destination. Lookups are cached locally with a time-to-live so repeated scans stay fast and within rate limits.</p>

  <h2>3. Risk Model v2</h2>
  <div class="card">
    <ol class="steps">
      <li><span><strong>Per-finding impact</strong> = base(severity) × (0.55 + 0.45 × confidence) × type weight × occurrence factor.<br><span class="muted small">Base: CRITICAL 85 · HIGH 70 · MEDIUM 45 · LOW 22 · INFO 0. Type weights: CVE 1.0 · behavioral 1.0 · vulnerability 0.85 · capability 0.6 · reputation 0.6 (configurable). Occurrence factor adds at most +15%.</span></span><span class="val">impact</span></li>
      <li><span><strong>Aggregate</strong> = top impact + Σ(other impacts × 0.35 × 0.65<sup>k−1</sup>), capped at +50% of the top impact.<br><span class="muted small">The most serious finding sets the score; a long tail of LOW findings cannot push an extension into HIGH.</span></span><span class="val">aggregate</span></li>
      <li><span><strong>Capability combinations</strong>: network + secrets ×1.15 · network + exec ×1.10 · obfuscation + network/exec ×1.15 · exfiltration channel + secrets ×1.20 · persistence + exec ×1.10, capped at ×1.35.<br><span class="muted small">A capability only counts when its finding is LOW or above; generic HTTP-client usage (INFO) is universal and never triggers a multiplier.</span></span><span class="val">×combo</span></li>
      <li><span><strong>Context</strong> (only when no verified evidence is present): trusted publisher ×0.75 (strict 0.9 / lenient 0.6) · Marketplace-verified publisher with 100K+ installs ×0.85 · sideloaded VSIX ×1.10 · look-alike of a well-known extension ×1.10.<br><span class="muted small">Verified evidence = a HIGH or CRITICAL CVE at ≥90% confidence, a CISA KEV entry, or a malicious-code indicator (decode-then-execute, browser-credential or wallet theft, crypto-miner, reverse shell, AV tampering, keylogger). Trust never discounts those. Pattern matches that legitimate tooling also produces, such as <code>curl | sh</code> installers or PowerShell flags, stay HIGH/MEDIUM and remain subject to context.</span></span><span class="val">×context</span></li>
      <li><span><strong>Floors</strong>: CISA KEV → 90 · OSV malicious package → 90 · malicious-code indicator → 85 · installed dependency with a CRITICAL advisory → 80. Reputation-only findings are capped at 39.</span><span class="val">floor</span></li>
      <li class="total"><span>SAFE 0–${RISK_THRESHOLDS.low - 1} · LOW ${RISK_THRESHOLDS.low}–${RISK_THRESHOLDS.medium - 1} · MEDIUM ${RISK_THRESHOLDS.medium}–${RISK_THRESHOLDS.high - 1} · HIGH ${RISK_THRESHOLDS.high}–${RISK_THRESHOLDS.critical - 1} · CRITICAL ${RISK_THRESHOLDS.critical}–100</span><span class="val">0–100</span></li>
    </ol>
  </div>
  <div class="grid grid-3" style="margin-top:12px">
    <div class="card tight"><h4>Worked example A</h4><p class="small">A formatter from a trusted publisher spawns processes (LOW, 85%) and reads the home directory (LOW, 70%). Top impact 22 × 0.93 × 1.0 = 20.5; second adds 22 × 0.87 × 1.0 × 0.35 = 6.7 → 27.2; no combination; trusted ×0.75 → <strong>20 → LOW</strong>.</p></div>
    <div class="card tight"><h4>Worked example B</h4><p class="small">A community extension ships lodash 4.17.15 (CVE-2021-23337, HIGH, CVSS 7.2, installed). Impact 70 × 0.98 = 68.6; trust is skipped because the CVE is verified evidence → <strong>69 → HIGH</strong>. If NVD marks it KEV, the floor lifts it to <strong>90 → CRITICAL</strong>.</p></div>
    <div class="card tight"><h4>Worked example C</h4><p class="small">Sideloaded VSIX reads browser login databases (FILE_002, CRITICAL, 90%) and posts to a Discord webhook (NET_003, HIGH). 85 × 0.955 = 81.2 + 70 × 0.955 × 0.35 = 23.4 → 104.6 → ×1.15 (network+secrets) ×1.20 (exfil+secrets) = ×1.35 cap → trust skipped (malicious indicator) → floor 85 → <strong>100 → CRITICAL</strong>.</p></div>
  </div>

  <h2>4. Detection rules</h2>
  ${Array.from(rulesByCategory.entries()).map(([category, rules]) => `
  <details>
    <summary>${escapeHtml(category)} <span class="muted small" style="margin-left:auto">${rules.length} rule${rules.length === 1 ? '' : 's'}</span></summary>
    <div class="body table-wrap"><table>
      <thead><tr><th>Id</th><th>Rule</th><th>Severity</th><th class="num">Confidence</th><th>Notes</th></tr></thead>
      <tbody>${rules.map(r => `<tr><td class="mono">${escapeHtml(r.id)}</td><td>${escapeHtml(r.name)}<div class="muted small">${escapeHtml(r.description)}</div></td><td><span class="badge ${r.severity}">${toSeverityLabel(r.severity)}</span></td><td class="num">${Math.round(r.confidence * 100)}%</td><td class="small muted">${r.skipInBundles ? 'skipped in bundler output' : ''}${r.minOccurrences ? ` · needs ≥${r.minOccurrences} matches` : ''}${r.cwe ? ` · ${escapeHtml(r.cwe)}` : ''}</td></tr>`).join('')}</tbody>
    </table></div>
  </details>`).join('')}

  <h2>5. Trusted publishers</h2>
  <div class="card"><p class="small">Exact publisher-id matches only (a look-alike such as <code>microsoft-tools</code> does not inherit trust). Trust lowers the score of routine capabilities; it never discounts a published CVE, a KEV entry or a malicious indicator.</p><p class="mono small muted">${Array.from(TRUSTED_PUBLISHERS).sort().map(escapeHtml).join(' · ')}</p></div>

  <h2>6. Limits</h2>
  <div class="card"><ul class="small" style="margin:0;padding-left:18px">
    <li>Static analysis sees what is in the install folder; code downloaded at runtime is not visible.</li>
    <li>VS Code does not attribute file or network activity to a specific extension, so runtime monitoring is an activity log, not attribution.</li>
    <li>Dependency versions inferred from declared ranges (bundled extensions) are reported at lower confidence.</li>
    <li>Reputation signals describe popularity and maintenance, not safety; they only ever reduce or slightly raise a score within LOW.</li>
  </ul></div>
</div>`;
  return htmlDocument({ title: 'How Scanning Works', body, mode: 'webview', cspSource });
}

export interface SettingsVerificationInput {
  telemetry?: ScannerTelemetrySnapshot;
  lastScanAt?: Date;
  resultCount: number;
  alertsShownLastScan?: number;
  alertEligibleLastScan?: number;
  autoRescanActive: boolean;
  nvdKey: boolean;
  githubToken: boolean;
  cacheSize: number;
}

export function showSettingsVerificationReport(input: SettingsVerificationInput): void {
  if (!verifyPanel) {
    verifyPanel = vscode.window.createWebviewPanel('securityAuditor.verify', 'Settings Verification', vscode.ViewColumn.Active, { enableScripts: false });
    verifyPanel.iconPath = new vscode.ThemeIcon('checklist');
    verifyPanel.onDidDispose(() => { verifyPanel = undefined; });
  } else {
    verifyPanel.reveal();
  }
  verifyPanel.webview.html = buildSettingsVerificationHtml(input, verifyPanel.webview.cspSource);
}

type CheckState = 'pass' | 'warn' | 'info' | 'fail';

export function buildSettingsVerificationHtml(input: SettingsVerificationInput, cspSource?: string): string {
  const config = vscode.workspace.getConfiguration('securityAuditor');
  const t = input.telemetry;
  const rows: Array<{ setting: string; value: string; state: CheckState; evidence: string }> = [];
  const add = (setting: string, value: unknown, state: CheckState, evidence: string): void => {
    rows.push({ setting, value: typeof value === 'object' ? JSON.stringify(value) : String(value), state, evidence });
  };

  const autoScan = config.get<boolean>('autoScanOnStartup', true);
  const interval = config.get<number>('scanInterval', 3600000);
  add('autoScanOnStartup', autoScan, autoScan ? (input.resultCount > 0 ? 'pass' : 'warn') : 'info', autoScan ? (input.resultCount > 0 ? `Results present for ${input.resultCount} extensions.` : 'Enabled, but no results yet; the startup scan runs a few seconds after activation.') : 'Disabled; scans run only on demand.');
  add('scanInterval', `${interval} ms`, interval > 0 ? (input.autoRescanActive ? 'pass' : 'warn') : 'info', interval > 0 ? (input.autoRescanActive ? 'Interval timer is active.' : 'Interval configured but timer inactive (autoScanOnStartup off or reload needed).') : 'Interval rescans disabled.');

  const threshold = config.get<string>('riskThreshold', 'medium');
  const alertOn = config.get<boolean>('alertOnHighRisk', true);
  add('riskThreshold', threshold, 'info', 'Minimum level that counts toward the post-scan alert.');
  add('alertOnHighRisk', alertOn, input.alertsShownLastScan === undefined ? 'info' : alertOn ? 'pass' : input.alertsShownLastScan === 0 ? 'pass' : 'fail',
    input.alertsShownLastScan === undefined ? 'Run a scan to verify.' : `Last scan: ${input.alertEligibleLastScan ?? 0} eligible extension(s), ${input.alertsShownLastScan} alert(s) shown.`);

  const liveCve = config.get<boolean>('enableLiveCveChecks', true);
  add('enableLiveCveChecks', liveCve, !t ? 'info' : liveCve ? (t.intel.osvRequests + t.intel.osvCacheHits > 0 || t.liveCveQueries === 0 ? 'pass' : 'warn') : (t.intel.osvRequests === 0 ? 'pass' : 'fail'),
    !t ? 'Run a scan to verify.' : liveCve ? `OSV: ${t.liveCveQueries} package versions queried, ${t.intel.osvRequests} requests, ${t.intel.osvCacheHits} cache hits, ${t.liveCveFindings} advisories.` : `Disabled; OSV requests this scan: ${t.intel.osvRequests}.`);

  const nvd = config.get<boolean>('enableNvdCrossCheck', true);
  add('enableNvdCrossCheck', nvd, !t ? 'info' : nvd ? (t.intel.nvdRateLimited > 0 ? 'warn' : 'pass') : (t.intel.nvdRequests === 0 ? 'pass' : 'fail'),
    !t ? 'Run a scan to verify.' : nvd ? `NVD: ${t.intel.nvdRequests} requests, ${t.intel.nvdCacheHits} cache hits, ${t.nvdConfirmedFindings} CVEs corroborated, ${t.kevFindings} KEV${t.intel.nvdRateLimited ? `, rate limited ${t.intel.nvdRateLimited}×` : ''}${t.intel.nvdSkipped ? `, ${t.intel.nvdSkipped} skipped (budget)` : ''}. API key ${input.nvdKey ? 'configured' : 'not set'}.` : `Disabled; NVD requests this scan: ${t.intel.nvdRequests}.`);

  const rep = config.get<boolean>('enableOnlineReputation', true);
  add('enableOnlineReputation', rep, !t ? 'info' : rep ? 'pass' : (t.intel.marketplaceRequests === 0 ? 'pass' : 'fail'),
    !t ? 'Run a scan to verify.' : rep ? `Marketplace: ${t.intel.marketplaceRequests} requests, ${t.intel.marketplaceCacheHits} cache hits${t.intel.marketplaceErrors ? `, ${t.intel.marketplaceErrors} errors` : ''}.` : `Disabled; Marketplace requests: ${t.intel.marketplaceRequests}.`);

  const gh = config.get<boolean>('enableGitHubReputation', true);
  add('enableGitHubReputation', gh, !t ? 'info' : gh && rep ? (t.intel.githubRateLimited > 0 ? 'warn' : 'pass') : (t.intel.githubRequests === 0 ? 'pass' : 'fail'),
    !t ? 'Run a scan to verify.' : gh && rep ? `GitHub: ${t.intel.githubRequests} requests, ${t.intel.githubCacheHits} cache hits${t.intel.githubRateLimited ? ', rate limit reached' : ''}. Token ${input.githubToken ? 'configured' : 'not set'}.` : `Disabled; GitHub requests: ${t.intel.githubRequests}.`);

  const ai = config.get<boolean>('enableAIMonitoring', true);
  add('enableAIMonitoring', ai, !t ? 'info' : ai ? 'pass' : (t.aiPatternMatches === 0 ? 'pass' : 'fail'), !t ? 'Run a scan to verify.' : `AI pattern matches this scan: ${t.aiPatternMatches}.`);

  const devDeps = config.get<boolean>('scanDevDependencies', false);
  add('scanDevDependencies', devDeps, 'info', devDeps ? 'devDependencies are included in advisory checks (more noise; they are not shipped).' : 'Only runtime dependencies are checked (recommended).');

  const trusted = config.get<boolean>('enableTrustedVendorScoring', true);
  add('enableTrustedVendorScoring', trusted, 'info', trusted ? `Trusted publishers get ×${config.get<string>('trustedVendorSensitivity', 'normal') === 'strict' ? '0.90' : config.get<string>('trustedVendorSensitivity', 'normal') === 'lenient' ? '0.60' : '0.75'} on routine findings; never on verified CVEs/KEV.` : 'All publishers scored equally.');

  const cacheMinutes = config.get<number>('scanCacheMaxAgeMinutes', 120);
  add('scanCacheMaxAgeMinutes', cacheMinutes, !t ? 'info' : cacheMinutes > 0 ? 'pass' : (t.cacheHits === 0 ? 'pass' : 'fail'), !t ? 'Run a scan to verify.' : `Last scan: ${t.cacheHits} cache hits, ${t.cacheMisses} misses. Intel cache holds ${input.cacheSize} entries.`);

  add('suppressedFindings', `${Object.keys(config.get<Record<string, unknown>>('suppressedFindings') || {}).length} extension(s)`, 'info', t ? `${t.suppressedFindings} finding(s) suppressed in the last scan.` : 'Run a scan to verify.');
  add('allowedExtensions / blockedExtensions', `${(config.get<string[]>('allowedExtensions') || []).length} / ${(config.get<string[]>('blockedExtensions') || []).length}`, 'info', 'Blocklist takes precedence over allowlist.');
  add('enableRuntimeMonitoring', config.get<boolean>('enableRuntimeMonitoring', false), 'info', 'Activity log only; VS Code cannot attribute file or network events to an extension.');

  const icon = (state: CheckState): string => state === 'pass' ? '<span class="src-ok">●</span>' : state === 'warn' ? '<span class="src-warn">●</span>' : state === 'fail' ? '<span class="tc-critical">●</span>' : '<span class="src-off">○</span>';

  const body = `
<div class="page" style="max-width:980px">
  <header class="hero card"><div class="title"><div class="muted small">BEYLIM VSC Scanner</div><h1>Settings Verification</h1><div class="subtitle">Each setting is checked against evidence from the last scan (${t ? escapeHtml(formatDate(t.sessionEndedAt || t.sessionStartedAt)) : 'no scan yet'}).</div></div>
  <div class="row">
    <div class="metric"><span class="value tc-low">${rows.filter(r => r.state === 'pass').length}</span><span class="label">Verified</span></div>
    <div class="metric"><span class="value tc-high">${rows.filter(r => r.state === 'warn').length}</span><span class="label">Warnings</span></div>
    <div class="metric"><span class="value tc-critical">${rows.filter(r => r.state === 'fail').length}</span><span class="label">Failures</span></div>
    <div class="metric"><span class="value">${rows.filter(r => r.state === 'info').length}</span><span class="label">Informational</span></div>
  </div></header>
  <div class="card table-wrap" style="margin-top:14px"><table>
    <thead><tr><th></th><th>Setting</th><th>Value</th><th>Evidence</th></tr></thead>
    <tbody>${rows.map(r => `<tr><td>${icon(r.state)}</td><td class="mono small">securityAuditor.${escapeHtml(r.setting)}</td><td class="mono small">${escapeHtml(r.value)}</td><td class="small">${escapeHtml(r.evidence)}</td></tr>`).join('')}</tbody>
  </table></div>
  ${t ? `<p class="muted small" style="margin-top:10px">Scan session: ${t.scannedExtensions} extensions · ${t.filesScanned} files (${t.filesSkipped} skipped) · ${t.dependenciesChecked} dependencies · ${t.scanErrors} errors.</p>` : ''}
</div>`;
  return htmlDocument({ title: 'Settings Verification', body, mode: 'webview', cspSource });
}
