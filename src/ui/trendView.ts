import * as vscode from 'vscode';
import { RiskLevel, ScanTrendSummary } from '../types';
import { StoredScanSnapshot, MAX_SCAN_HISTORY } from '../services/scanHistory';
import { escapeHtml, formatDate, toRiskLabel } from '../utils/format';
import { htmlDocument } from './webviewTheme';

let panel: vscode.WebviewPanel | undefined;

export function showTrendView(snapshots: StoredScanSnapshot[], latest: ScanTrendSummary | undefined): void {
  if (!panel) {
    panel = vscode.window.createWebviewPanel('securityAuditor.trend', 'Risk Trend', vscode.ViewColumn.Active, { enableScripts: false });
    panel.iconPath = new vscode.ThemeIcon('graph-line');
    panel.onDidDispose(() => { panel = undefined; });
  } else {
    panel.reveal();
  }
  panel.webview.html = buildTrendViewHtml(snapshots, latest, panel.webview.cspSource);
}

export function buildTrendViewHtml(snapshots: StoredScanSnapshot[], latest: ScanTrendSummary | undefined, cspSource?: string): string {
  const recent = snapshots.slice(-24);
  const series = recent.map(s => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 } as Record<RiskLevel, number>;
    for (const e of s.entries) { counts[e.riskLevel] += 1; }
    const avg = s.entries.length ? s.entries.reduce((sum, e) => sum + e.riskScore, 0) / s.entries.length : 0;
    const worst = s.entries.reduce((max, e) => Math.max(max, e.riskScore), 0);
    return { scannedAt: s.scannedAt, counts, total: s.entries.length, avg, worst };
  });

  const maxTotal = Math.max(1, ...series.map(s => s.total));
  const chartWidth = 760;
  const chartHeight = 180;
  const barGap = 6;
  const barWidth = series.length ? Math.max(6, Math.min(40, (chartWidth - barGap * series.length) / series.length)) : 20;

  const bars = series.map((s, i) => {
    const x = i * (barWidth + barGap);
    let y = chartHeight;
    const order: RiskLevel[] = [RiskLevel.SAFE, RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL];
    const segments = order.map(level => {
      const h = (s.counts[level] / maxTotal) * chartHeight;
      y -= h;
      return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barWidth.toFixed(1)}" height="${h.toFixed(1)}" fill="var(--${level})"><title>${formatDate(s.scannedAt)} · ${toRiskLabel(level)} ${s.counts[level]}</title></rect>`;
    }).join('');
    return segments;
  }).join('');

  const linePoints = series.map((s, i) => {
    const x = i * (barWidth + barGap) + barWidth / 2;
    const y = chartHeight - (s.avg / 100) * chartHeight;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(' ');

  const last = series[series.length - 1];
  const first = series[0];

  const body = `
<div class="page" style="max-width:1000px">
  <header class="hero card">
    <div class="title">
      <div class="muted small">BEYLIM VSC Scanner</div>
      <h1>Risk Trend</h1>
      <div class="subtitle">${snapshots.length} snapshot${snapshots.length === 1 ? '' : 's'} (max ${MAX_SCAN_HISTORY}) · ${first ? `${escapeHtml(formatDate(first.scannedAt))} → ${escapeHtml(formatDate(last.scannedAt))}` : 'no scans recorded yet'}</div>
    </div>
    ${last ? `<div class="row">
      <div class="metric"><span class="value">${last.total}</span><span class="label">Extensions</span></div>
      <div class="metric"><span class="value tc-critical">${last.counts.critical}</span><span class="label">Critical</span></div>
      <div class="metric"><span class="value tc-high">${last.counts.high}</span><span class="label">High</span></div>
      <div class="metric"><span class="value">${last.avg.toFixed(1)}</span><span class="label">Avg score</span></div>
      <div class="metric"><span class="value">${last.worst}</span><span class="label">Worst score</span></div>
    </div>` : ''}
  </header>

  ${series.length === 0 ? '<div class="empty" style="margin-top:16px">Run at least one scan to start the trend history.</div>' : `
  <section class="card" style="margin-top:14px">
    <h3>Risk distribution per scan</h3>
    <p class="muted small">Stacked bars show how many extensions landed in each level; the line is the average score (0–100).</p>
    <svg viewBox="0 0 ${chartWidth} ${chartHeight + 24}" width="100%" height="${chartHeight + 24}" role="img" aria-label="Risk distribution per scan">
      ${bars}
      <polyline points="${linePoints}" fill="none" stroke="var(--fg)" stroke-width="2" stroke-dasharray="4 3" opacity="0.8"></polyline>
      ${series.map((s, i) => `<text x="${(i * (barWidth + barGap) + barWidth / 2).toFixed(1)}" y="${chartHeight + 16}" font-size="9" text-anchor="middle" fill="var(--muted)">${escapeHtml(new Date(s.scannedAt).toISOString().slice(5, 10))}</text>`).join('')}
    </svg>
    <div class="legend small" style="margin-top:6px">
      <span><i class="dot critical"></i>Critical</span><span><i class="dot high"></i>High</span><span><i class="dot medium"></i>Medium</span><span><i class="dot low"></i>Low</span><span><i class="dot safe"></i>Safe</span><span>— avg score</span>
    </div>
  </section>

  ${latest && latest.hasBaseline ? `
  <section class="card" style="margin-top:14px">
    <h3>Since last scan</h3>
    <p class="muted small">Compared with ${escapeHtml(formatDate(latest.previousScannedAt))}.</p>
    <div class="row" style="gap:20px">
      ${(['critical', 'high', 'medium', 'low', 'safe'] as const).map(level => `<div class="metric"><span class="value tc-${level}">${latest.riskDistributionDelta[level] > 0 ? '+' : ''}${latest.riskDistributionDelta[level]}</span><span class="label">${level}</span></div>`).join('')}
      <div class="metric"><span class="value">${latest.movedToHigherRisk}</span><span class="label">Moved up</span></div>
      <div class="metric"><span class="value">${latest.movedToLowerRisk}</span><span class="label">Moved down</span></div>
      <div class="metric"><span class="value">${latest.newlyObserved}</span><span class="label">New</span></div>
      <div class="metric"><span class="value">${latest.noLongerObserved}</span><span class="label">Removed</span></div>
    </div>
    ${latest.movers && latest.movers.length ? `<div class="table-wrap" style="margin-top:12px"><table><thead><tr><th>Extension</th><th>From</th><th>To</th><th class="num">Δ</th></tr></thead><tbody>${latest.movers.slice(0, 20).map(m => `<tr><td>${escapeHtml(m.displayName || m.extensionId)}<div class="muted small mono">${escapeHtml(m.extensionId)}</div></td><td><span class="badge ${m.from}">${toRiskLabel(m.from)}</span> ${m.fromScore}</td><td><span class="badge ${m.to}">${toRiskLabel(m.to)}</span> ${m.toScore}</td><td class="num ${m.toScore > m.fromScore ? 'tc-high' : 'tc-low'}">${m.toScore - m.fromScore > 0 ? '+' : ''}${m.toScore - m.fromScore}</td></tr>`).join('')}</tbody></table></div>` : '<p class="muted small" style="margin-top:8px">No extension changed risk level.</p>'}
  </section>` : ''}

  <section class="card" style="margin-top:14px">
    <h3>Snapshots</h3>
    <div class="table-wrap"><table>
      <thead><tr><th>Scanned</th><th class="num">Extensions</th><th class="num">Critical</th><th class="num">High</th><th class="num">Medium</th><th class="num">Low</th><th class="num">Safe</th><th class="num">Avg</th><th class="num">Worst</th></tr></thead>
      <tbody>${[...series].reverse().map(s => `<tr><td>${escapeHtml(formatDate(s.scannedAt))}</td><td class="num">${s.total}</td><td class="num">${s.counts.critical}</td><td class="num">${s.counts.high}</td><td class="num">${s.counts.medium}</td><td class="num">${s.counts.low}</td><td class="num">${s.counts.safe}</td><td class="num">${s.avg.toFixed(1)}</td><td class="num">${s.worst}</td></tr>`).join('')}</tbody>
    </table></div>
  </section>`}
</div>`;

  return htmlDocument({ title: 'Risk Trend', body, mode: 'webview', cspSource });
}
