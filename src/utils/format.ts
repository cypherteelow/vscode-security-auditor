import { FindingType, RiskLevel, Severity, TrustTier, ExtensionProvenance } from '../types';

export function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function escapeMarkdownCell(value: unknown): string {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

export function toFindingTypeLabel(type: FindingType | string | undefined): string {
  switch (type) {
    case FindingType.CVE: return 'CVE';
    case FindingType.VULNERABILITY: return 'Vulnerability';
    case FindingType.OVER_PRIVILEGED: return 'Capability';
    case FindingType.REPUTATION: return 'Reputation';
    case FindingType.BEHAVIORAL:
    default: return 'Behavioral';
  }
}

export function toFindingTypeLongLabel(type: FindingType | string | undefined): string {
  switch (type) {
    case FindingType.CVE: return 'Known CVEs and advisories';
    case FindingType.VULNERABILITY: return 'Dependency and code weaknesses';
    case FindingType.OVER_PRIVILEGED: return 'Capabilities and attack surface';
    case FindingType.REPUTATION: return 'Provenance and reputation';
    case FindingType.BEHAVIORAL:
    default: return 'Behavioral indicators';
  }
}

export function toRiskLabel(level: RiskLevel | string | undefined): string {
  return String(level || 'unknown').toUpperCase();
}

export function toSeverityLabel(severity: Severity | string | undefined): string {
  return String(severity || 'info').toUpperCase();
}

export function toTrustTierLabel(tier: TrustTier | undefined): string {
  switch (tier) {
    case 'builtin': return 'Built-in';
    case 'trusted-publisher': return 'Trusted publisher';
    case 'verified-established': return 'Verified & established';
    case 'verified': return 'Verified publisher';
    case 'established': return 'Established';
    case 'community': return 'Community';
    case 'unlisted': return 'Not on Marketplace';
    default: return 'Unknown';
  }
}

export function toProvenanceLabel(provenance: ExtensionProvenance | undefined): string {
  switch (provenance) {
    case 'gallery': return 'Marketplace';
    case 'vsix': return 'Sideloaded (VSIX)';
    case 'builtin': return 'Built-in';
    default: return 'Unknown';
  }
}

export function riskColor(level: RiskLevel | string | undefined): string {
  switch (String(level).toLowerCase()) {
    case RiskLevel.CRITICAL: return '#d13438';
    case RiskLevel.HIGH: return '#e8731a';
    case RiskLevel.MEDIUM: return '#d9a400';
    case RiskLevel.LOW: return '#3c9d5d';
    case RiskLevel.SAFE: return '#2b88d8';
    default: return '#8a8a8a';
  }
}

export function severityColor(severity: Severity | string | undefined): string {
  switch (String(severity).toLowerCase()) {
    case Severity.CRITICAL: return '#d13438';
    case Severity.HIGH: return '#e8731a';
    case Severity.MEDIUM: return '#d9a400';
    case Severity.LOW: return '#3c9d5d';
    case Severity.INFO: return '#2b88d8';
    default: return '#8a8a8a';
  }
}

export function formatNumber(value: number | undefined): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return '—';
  }
  return value.toLocaleString();
}

export function formatCompact(value: number | undefined): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return '—';
  }
  if (value >= 1_000_000) { return `${(value / 1_000_000).toFixed(value >= 10_000_000 ? 0 : 1)}M`; }
  if (value >= 1_000) { return `${(value / 1_000).toFixed(value >= 10_000 ? 0 : 1)}K`; }
  return String(value);
}

export function formatDate(value: Date | string | number | undefined): string {
  if (value === undefined || value === null || value === '') {
    return '—';
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  return date.toLocaleString();
}

export function formatDateOnly(value: Date | string | number | undefined): string {
  if (value === undefined || value === null || value === '') {
    return '—';
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  return date.toISOString().slice(0, 10);
}

export function formatRelative(value: Date | string | number | undefined): string {
  if (value === undefined || value === null || value === '') {
    return '—';
  }
  const date = value instanceof Date ? value : new Date(value);
  const ms = Date.now() - date.getTime();
  if (!Number.isFinite(ms)) { return '—'; }
  const minutes = Math.floor(ms / 60000);
  if (minutes < 1) { return 'just now'; }
  if (minutes < 60) { return `${minutes} min ago`; }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) { return `${hours} h ago`; }
  const days = Math.floor(hours / 24);
  if (days < 60) { return `${days} d ago`; }
  const months = Math.floor(days / 30);
  if (months < 24) { return `${months} mo ago`; }
  return `${Math.floor(months / 12)} y ago`;
}

export function formatBytes(bytes: number | undefined): string {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes)) { return '—'; }
  if (bytes < 1024) { return `${bytes} B`; }
  if (bytes < 1024 * 1024) { return `${(bytes / 1024).toFixed(1)} KB`; }
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function percent(value: number): string {
  return `${Math.round(value * 100)}%`;
}

export function sanitizeForFileName(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80) || 'extension';
}

export function nonce(): string {
  let text = '';
  const possible = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  for (let i = 0; i < 32; i++) {
    text += possible.charAt(Math.floor(Math.random() * possible.length));
  }
  return text;
}
