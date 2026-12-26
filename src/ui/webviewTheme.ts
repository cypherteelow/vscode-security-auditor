import { nonce as makeNonce } from '../utils/format';

export type ThemeMode = 'webview' | 'standalone';

/**
 * Shared CSS for every HTML surface the extension renders. In `webview` mode colours come from the
 * active VS Code theme (`--vscode-*` variables) so the panels match light, dark and high-contrast
 * themes. In `standalone` mode a fixed light palette is used so exported reports look the same in
 * any browser and print cleanly.
 */
export function themeCss(mode: ThemeMode): string {
  const vars = mode === 'webview'
    ? `
:root {
  --bg: var(--vscode-editor-background);
  --fg: var(--vscode-editor-foreground);
  --muted: var(--vscode-descriptionForeground);
  --card: var(--vscode-sideBar-background, var(--vscode-editorWidget-background));
  --card-border: var(--vscode-widget-border, var(--vscode-panel-border, rgba(128,128,128,0.35)));
  --accent: var(--vscode-textLink-foreground);
  --accent-fg: var(--vscode-button-foreground);
  --accent-bg: var(--vscode-button-background);
  --accent-bg-hover: var(--vscode-button-hoverBackground);
  --secondary-bg: var(--vscode-button-secondaryBackground);
  --secondary-fg: var(--vscode-button-secondaryForeground);
  --secondary-bg-hover: var(--vscode-button-secondaryHoverBackground);
  --input-bg: var(--vscode-input-background);
  --input-fg: var(--vscode-input-foreground);
  --input-border: var(--vscode-input-border, var(--card-border));
  --code-bg: var(--vscode-textCodeBlock-background);
  --row-alt: var(--vscode-list-hoverBackground);
  --focus: var(--vscode-focusBorder);
  --shadow: none;
  --font: var(--vscode-font-family);
  --font-size: var(--vscode-font-size, 13px);
  --mono: var(--vscode-editor-font-family, Consolas, monospace);
  --critical: var(--vscode-errorForeground, #d13438);
  --high: var(--vscode-editorWarning-foreground, #e8731a);
  --medium: var(--vscode-editorInfo-foreground, #d9a400);
  --low: var(--vscode-testing-iconPassed, #3c9d5d);
  --safe: var(--vscode-charts-blue, #2b88d8);
  --info: var(--vscode-charts-blue, #2b88d8);
}`
    : `
:root {
  --bg: #f6f7f9;
  --fg: #1f2328;
  --muted: #59636e;
  --card: #ffffff;
  --card-border: #d9dee3;
  --accent: #0a5fb4;
  --accent-fg: #ffffff;
  --accent-bg: #0a5fb4;
  --accent-bg-hover: #084a8c;
  --secondary-bg: #e9edf1;
  --secondary-fg: #1f2328;
  --secondary-bg-hover: #dde3e9;
  --input-bg: #ffffff;
  --input-fg: #1f2328;
  --input-border: #c6ced6;
  --code-bg: #f0f2f5;
  --row-alt: #f8f9fb;
  --focus: #0a5fb4;
  --shadow: 0 1px 2px rgba(16, 24, 40, 0.06), 0 1px 3px rgba(16, 24, 40, 0.1);
  --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --font-size: 14px;
  --mono: "Cascadia Code", Consolas, "SFMono-Regular", Menlo, monospace;
  --critical: #c92a2a;
  --high: #d9480f;
  --medium: #b08800;
  --low: #2f9e44;
  --safe: #1c7ed6;
  --info: #1c7ed6;
}
@media print {
  :root { --bg: #ffffff; --shadow: none; }
  .no-print { display: none !important; }
  .card, .finding { break-inside: avoid; }
  details { open: true; }
  details > summary { list-style: none; }
  a { color: inherit; text-decoration: none; }
  body { font-size: 12px; }
}`;

  return `${vars}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--fg);
  font-family: var(--font);
  font-size: var(--font-size);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); }
a:hover { text-decoration: underline; }
h1, h2, h3, h4 { margin: 0 0 8px; line-height: 1.25; font-weight: 600; }
h1 { font-size: 1.6em; }
h2 { font-size: 1.25em; margin-top: 28px; padding-bottom: 6px; border-bottom: 1px solid var(--card-border); }
h3 { font-size: 1.05em; }
h4 { font-size: 0.95em; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
p { margin: 0 0 10px; }
code, pre, .mono { font-family: var(--mono); font-size: 0.92em; }
code { background: var(--code-bg); padding: 1px 5px; border-radius: 4px; }
pre { background: var(--code-bg); padding: 10px 12px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
.page { max-width: 1180px; margin: 0 auto; padding: 24px 28px 48px; }
.muted { color: var(--muted); }
.small { font-size: 0.88em; }
.nowrap { white-space: nowrap; }
.right { text-align: right; }
.center { text-align: center; }
.row { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; }
.between { justify-content: space-between; }
.stack { display: flex; flex-direction: column; gap: 8px; }
.grid { display: grid; gap: 14px; }
.grid-2 { grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); }
.grid-3 { grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); }
.grid-4 { grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }
.card {
  background: var(--card);
  border: 1px solid var(--card-border);
  border-radius: 10px;
  padding: 16px 18px;
  box-shadow: var(--shadow);
}
.card.tight { padding: 12px 14px; }
.card h3 { margin-bottom: 6px; }
.hero { display: flex; gap: 18px; align-items: center; flex-wrap: wrap; }
.hero .title { flex: 1 1 320px; }
.hero .subtitle { color: var(--muted); margin-top: 4px; }
.metric { display: flex; flex-direction: column; gap: 2px; }
.metric .value { font-size: 1.9em; font-weight: 700; line-height: 1.1; }
.metric .label { color: var(--muted); font-size: 0.86em; text-transform: uppercase; letter-spacing: 0.04em; }
.metric .hint { color: var(--muted); font-size: 0.86em; }
.badge, .chip {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 2px 9px; border-radius: 999px;
  font-size: 0.8em; font-weight: 600; letter-spacing: 0.02em;
  border: 1px solid var(--card-border);
  background: var(--secondary-bg); color: var(--secondary-fg);
  white-space: nowrap;
}
.badge.critical, .chip.critical { background: var(--critical); color: #fff; border-color: transparent; }
.badge.high, .chip.high { background: var(--high); color: #fff; border-color: transparent; }
.badge.medium, .chip.medium { background: var(--medium); color: #fff; border-color: transparent; }
.badge.low, .chip.low { background: var(--low); color: #fff; border-color: transparent; }
.badge.safe, .chip.safe, .badge.info, .chip.info { background: var(--safe); color: #fff; border-color: transparent; }
.badge.outline { background: transparent; color: var(--fg); }
.dot { display: inline-block; width: 9px; height: 9px; border-radius: 50%; }
.dot.critical { background: var(--critical); } .dot.high { background: var(--high); } .dot.medium { background: var(--medium); } .dot.low { background: var(--low); } .dot.safe, .dot.info { background: var(--safe); }
.tc-critical { color: var(--critical); } .tc-high { color: var(--high); } .tc-medium { color: var(--medium); } .tc-low { color: var(--low); } .tc-safe, .tc-info { color: var(--safe); }
table { width: 100%; border-collapse: collapse; font-size: 0.93em; }
th, td { padding: 8px 10px; text-align: left; vertical-align: top; border-bottom: 1px solid var(--card-border); }
th { color: var(--muted); font-weight: 600; font-size: 0.85em; text-transform: uppercase; letter-spacing: 0.04em; }
tbody tr:nth-child(even) { background: var(--row-alt); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.table-wrap { overflow-x: auto; }
.bar { position: relative; height: 8px; border-radius: 999px; background: var(--secondary-bg); overflow: hidden; }
.bar > span { position: absolute; left: 0; top: 0; bottom: 0; border-radius: 999px; }
.bar.critical > span { background: var(--critical); } .bar.high > span { background: var(--high); } .bar.medium > span { background: var(--medium); } .bar.low > span { background: var(--low); } .bar.safe > span { background: var(--safe); }
.score { display: inline-flex; align-items: baseline; gap: 4px; font-weight: 700; font-variant-numeric: tabular-nums; }
.score small { color: var(--muted); font-weight: 400; }
.ring { position: relative; width: 112px; height: 112px; flex: 0 0 auto; }
.ring svg { transform: rotate(-90deg); }
.ring .value { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; font-weight: 700; font-size: 1.5em; line-height: 1; }
.ring .value small { font-size: 0.5em; font-weight: 500; color: var(--muted); margin-top: 4px; letter-spacing: 0.06em; }
.legend { display: flex; gap: 12px; flex-wrap: wrap; font-size: 0.9em; }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
details { border: 1px solid var(--card-border); border-radius: 8px; background: var(--card); margin: 8px 0; }
details > summary { cursor: pointer; padding: 10px 14px; font-weight: 600; list-style: none; display: flex; gap: 10px; align-items: center; }
details > summary::-webkit-details-marker { display: none; }
details > summary::before { content: "▸"; color: var(--muted); font-size: 0.9em; transition: transform 0.15s ease; }
details[open] > summary::before { transform: rotate(90deg); }
details > .body { padding: 4px 14px 14px; border-top: 1px solid var(--card-border); }
.finding { border: 1px solid var(--card-border); border-left-width: 4px; border-radius: 8px; padding: 12px 14px; margin: 10px 0; background: var(--card); }
.finding.critical { border-left-color: var(--critical); } .finding.high { border-left-color: var(--high); } .finding.medium { border-left-color: var(--medium); } .finding.low { border-left-color: var(--low); } .finding.info { border-left-color: var(--safe); }
.finding .head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-bottom: 6px; }
.finding .head .title { font-weight: 600; flex: 1 1 240px; }
.finding .meta { color: var(--muted); font-size: 0.86em; display: flex; gap: 12px; flex-wrap: wrap; }
.finding .evidence { margin-top: 8px; }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; font-size: 0.93em; }
.kv dt { color: var(--muted); }
.kv dd { margin: 0; }
.steps { counter-reset: step; list-style: none; padding: 0; margin: 0; }
.steps li { display: grid; grid-template-columns: 26px 1fr max-content; gap: 10px; align-items: baseline; padding: 7px 0; border-bottom: 1px dashed var(--card-border); }
.steps li:last-child { border-bottom: 0; }
.steps li::before { counter-increment: step; content: counter(step); display: inline-flex; width: 22px; height: 22px; align-items: center; justify-content: center; border-radius: 50%; background: var(--secondary-bg); color: var(--secondary-fg); font-size: 0.8em; font-weight: 700; }
.steps li .val { font-weight: 700; font-variant-numeric: tabular-nums; }
.steps li.total { font-weight: 700; border-top: 2px solid var(--card-border); }
.btn {
  display: inline-flex; align-items: center; gap: 6px; cursor: pointer;
  border: 1px solid transparent; border-radius: 6px; padding: 6px 12px;
  background: var(--accent-bg); color: var(--accent-fg); font: inherit; font-size: 0.92em; text-decoration: none;
}
.btn:hover { background: var(--accent-bg-hover); text-decoration: none; }
.btn.secondary { background: var(--secondary-bg); color: var(--secondary-fg); }
.btn.secondary:hover { background: var(--secondary-bg-hover); }
.btn.sm { padding: 3px 9px; font-size: 0.85em; }
.btn:focus-visible, select:focus-visible, input:focus-visible { outline: 2px solid var(--focus); outline-offset: 1px; }
select, input[type=text], input[type=search] {
  background: var(--input-bg); color: var(--input-fg); border: 1px solid var(--input-border);
  border-radius: 6px; padding: 5px 8px; font: inherit; font-size: 0.92em;
}
.empty { color: var(--muted); padding: 18px; text-align: center; border: 1px dashed var(--card-border); border-radius: 8px; }
.toc { display: flex; gap: 8px 16px; flex-wrap: wrap; font-size: 0.92em; }
.footer { margin-top: 36px; color: var(--muted); font-size: 0.85em; border-top: 1px solid var(--card-border); padding-top: 12px; }
.src-ok { color: var(--low); } .src-warn { color: var(--high); } .src-off { color: var(--muted); }
ul.plain { list-style: none; padding: 0; margin: 0; }
ul.plain li { padding: 4px 0; }
.sparkline { display: flex; align-items: flex-end; gap: 2px; height: 36px; }
.sparkline span { flex: 1 1 0; background: var(--accent); opacity: 0.8; border-radius: 2px 2px 0 0; min-width: 3px; }
`;
}

export interface HtmlDocumentOptions {
  title: string;
  body: string;
  mode: ThemeMode;
  /** webview.cspSource for webview mode. */
  cspSource?: string;
  /** Inline script (webview mode only); a nonce is generated automatically. */
  script?: string;
  extraCss?: string;
  description?: string;
}

export function htmlDocument(options: HtmlDocumentOptions): string {
  const nonce = makeNonce();
  const csp = options.mode === 'webview'
    ? `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src ${options.cspSource || ''} https: data:; style-src ${options.cspSource || ''} 'unsafe-inline'; script-src 'nonce-${nonce}'; font-src ${options.cspSource || ''};">`
    : `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline';">`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
${options.description ? `<meta name="description" content="${escapeAttr(options.description)}">` : ''}
${csp}
<title>${escapeAttr(options.title)}</title>
<style>${themeCss(options.mode)}${options.extraCss || ''}</style>
</head>
<body>
${options.body}
${options.mode === 'webview' && options.script ? `<script nonce="${nonce}">${options.script}</script>` : ''}
</body>
</html>`;
}

/** SVG ring showing a 0–100 score in the risk level colour. */
export function scoreRing(score: number, levelClass: string, label: string, size: number = 112): string {
  const radius = (size - 12) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference * (1 - clamped / 100);
  return `<div class="ring" style="width:${size}px;height:${size}px" role="img" aria-label="Risk score ${Math.round(clamped)} of 100, ${label}">
  <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
    <circle cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="var(--secondary-bg)" stroke-width="10"></circle>
    <circle cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="var(--${levelClass})" stroke-width="10" stroke-linecap="round" stroke-dasharray="${circumference.toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}"></circle>
  </svg>
  <div class="value">${Math.round(clamped)}<small>${escapeAttr(label.toUpperCase())}</small></div>
</div>`;
}

/** SVG donut of risk-level counts. */
export function riskDonut(counts: Record<string, number>, size: number = 140): string {
  const order = ['critical', 'high', 'medium', 'low', 'safe'];
  const total = order.reduce((sum, key) => sum + (counts[key] || 0), 0);
  const radius = (size - 20) / 2;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;
  const segments = order.map(key => {
    const value = counts[key] || 0;
    if (!value || !total) { return ''; }
    const length = circumference * (value / total);
    const segment = `<circle cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="var(--${key})" stroke-width="16" stroke-dasharray="${length.toFixed(2)} ${(circumference - length).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"><title>${key}: ${value}</title></circle>`;
    offset += length;
    return segment;
  }).join('');
  return `<div class="ring" style="width:${size}px;height:${size}px" role="img" aria-label="Risk distribution">
  <svg width="${size}" height="${size}" viewBox="0 0 ${size} ${size}">
    <circle cx="${size / 2}" cy="${size / 2}" r="${radius}" fill="none" stroke="var(--secondary-bg)" stroke-width="16"></circle>
    ${segments}
  </svg>
  <div class="value">${total}<small>EXTENSIONS</small></div>
</div>`;
}

function escapeAttr(value: string): string {
  return String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
