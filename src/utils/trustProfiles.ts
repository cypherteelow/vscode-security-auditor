import { ExtensionInfo } from '../types';

const TRUSTED_PUBLISHERS = new Set([
  'microsoft',
  'ms-vscode',
  'ms-python',
  'github',
  'redhat',
  'vscode',
  'visualstudioexptteam'
]);

const TRUSTED_EXTENSION_PREFIXES = [
  'vscode.',
  'ms-vscode.',
  'ms-python.',
  'github.',
  'redhat.'
];

export type TrustSource = 'builtin' | 'trusted-prefix' | 'trusted-publisher' | 'none';

export interface TrustAssessment {
  trusted: boolean;
  source: TrustSource;
  reason: string;
  matchedPrefix?: string;
  matchedPublisher?: string;
}

export interface CveDependencyRule {
  packageName: string;
  vulnerableRange: string;
  cveId: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  fixedVersion?: string;
  description: string;
}

export const KNOWN_CVE_DEPENDENCIES: CveDependencyRule[] = [
  {
    packageName: 'minimist',
    vulnerableRange: '<1.2.6',
    cveId: 'CVE-2021-44906',
    severity: 'high',
    fixedVersion: '1.2.6',
    description: 'Prototype pollution vulnerability in minimist.'
  },
  {
    packageName: 'lodash',
    vulnerableRange: '<4.17.21',
    cveId: 'CVE-2021-23337',
    severity: 'high',
    fixedVersion: '4.17.21',
    description: 'Command injection risk in lodash template handling.'
  },
  {
    packageName: 'axios',
    vulnerableRange: '<1.6.0',
    cveId: 'CVE-2023-45857',
    severity: 'medium',
    fixedVersion: '1.6.0',
    description: 'Axios SSRF-related request handling weakness.'
  }
];

function getTrustedPublisherMatch(normalizedPublisher: string): string | undefined {
  if (!normalizedPublisher) {
    return undefined;
  }

  if (TRUSTED_PUBLISHERS.has(normalizedPublisher)) {
    return normalizedPublisher;
  }

  for (const publisher of TRUSTED_PUBLISHERS) {
    if (normalizedPublisher.startsWith(`${publisher}.`) || normalizedPublisher.includes(publisher)) {
      return publisher;
    }
  }

  return undefined;
}

export function getTrustAssessment(extensionInfo: ExtensionInfo): TrustAssessment {
  const extensionId = (extensionInfo?.id || '').toLowerCase();
  const publisher = (extensionInfo?.publisher || '').toLowerCase();

  if (extensionInfo?.isBuiltin) {
    return {
      trusted: true,
      source: 'builtin',
      reason: 'Built-in VS Code extension'
    };
  }

  const matchedPrefix = TRUSTED_EXTENSION_PREFIXES.find(prefix => extensionId.startsWith(prefix));
  if (matchedPrefix) {
    return {
      trusted: true,
      source: 'trusted-prefix',
      reason: `Trusted extension namespace match (${matchedPrefix})`,
      matchedPrefix
    };
  }

  const matchedPublisher = getTrustedPublisherMatch(publisher);
  if (matchedPublisher) {
    return {
      trusted: true,
      source: 'trusted-publisher',
      reason: `Trusted publisher profile match (${matchedPublisher})`,
      matchedPublisher
    };
  }

  return {
    trusted: false,
    source: 'none',
    reason: 'Publisher/extension is not in the trusted profile set'
  };
}

export function isTrustedPublisher(publisher: string): boolean {
  const normalized = (publisher || '').toLowerCase();
  return !!getTrustedPublisherMatch(normalized);
}

export function isTrustedExtension(extensionInfo: ExtensionInfo): boolean {
  return getTrustAssessment(extensionInfo).trusted;
}
