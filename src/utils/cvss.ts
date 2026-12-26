/**
 * CVSS v3.0 / v3.1 base score calculator (FIRST specification).
 * Used to derive a severity from OSV/NVD vector strings when a numeric score is absent.
 */

export interface CvssResult {
  version: '3.0' | '3.1' | '4.0' | '2.0';
  score: number;
  severity: 'none' | 'low' | 'medium' | 'high' | 'critical';
  vector: string;
}

const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC: Record<string, number> = { L: 0.77, H: 0.44 };
const UI: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

function roundUp1(value: number): number {
  const intInput = Math.round(value * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function cvssSeverityFromScore(score: number): CvssResult['severity'] {
  if (score <= 0) { return 'none'; }
  if (score < 4) { return 'low'; }
  if (score < 7) { return 'medium'; }
  if (score < 9) { return 'high'; }
  return 'critical';
}

/**
 * Parse a CVSS vector string and compute the base score.
 * Supports CVSS:3.0 and CVSS:3.1. For 4.0 and 2.0 vectors only the version is recognised.
 */
export function parseCvssVector(vector: string | undefined | null): CvssResult | undefined {
  if (!vector || typeof vector !== 'string') {
    return undefined;
  }

  const trimmed = vector.trim();
  const versionMatch = trimmed.match(/^CVSS:(3\.0|3\.1|4\.0)\//i);
  if (!versionMatch) {
    return undefined;
  }

  const version = versionMatch[1] as '3.0' | '3.1' | '4.0';
  if (version === '4.0') {
    return undefined;
  }

  const metrics = new Map<string, string>();
  for (const part of trimmed.slice(versionMatch[0].length).split('/')) {
    const [key, value] = part.split(':');
    if (key && value) {
      metrics.set(key.toUpperCase(), value.toUpperCase());
    }
  }

  const av = AV[metrics.get('AV') || ''];
  const ac = AC[metrics.get('AC') || ''];
  const ui = UI[metrics.get('UI') || ''];
  const scope = metrics.get('S');
  const c = CIA[metrics.get('C') || ''];
  const i = CIA[metrics.get('I') || ''];
  const a = CIA[metrics.get('A') || ''];
  const prRaw = metrics.get('PR');

  if ([av, ac, ui, c, i, a].some(v => typeof v !== 'number') || !scope || !prRaw) {
    return undefined;
  }

  const changed = scope === 'C';
  let pr: number;
  switch (prRaw) {
    case 'N': pr = 0.85; break;
    case 'L': pr = changed ? 0.68 : 0.62; break;
    case 'H': pr = changed ? 0.5 : 0.27; break;
    default: return undefined;
  }

  const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;

  let score: number;
  if (impact <= 0) {
    score = 0;
  } else if (changed) {
    score = roundUp1(Math.min(1.08 * (impact + exploitability), 10));
  } else {
    score = roundUp1(Math.min(impact + exploitability, 10));
  }

  return {
    version,
    score,
    severity: cvssSeverityFromScore(score),
    vector: trimmed
  };
}
