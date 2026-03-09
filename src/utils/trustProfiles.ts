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

export function isTrustedPublisher(publisher: string): boolean {
  const normalized = (publisher || '').toLowerCase();
  if (!normalized) {
    return false;
  }

  if (TRUSTED_PUBLISHERS.has(normalized)) {
    return true;
  }

  return Array.from(TRUSTED_PUBLISHERS).some(p => normalized.startsWith(`${p}.`) || normalized.includes(p));
}

export function isTrustedExtension(extensionInfo: ExtensionInfo): boolean {
  const extensionId = (extensionInfo?.id || '').toLowerCase();
  if (!extensionId) {
    return false;
  }

  if (extensionInfo.isBuiltin) {
    return true;
  }

  if (TRUSTED_EXTENSION_PREFIXES.some(prefix => extensionId.startsWith(prefix))) {
    return true;
  }

  return isTrustedPublisher(extensionInfo.publisher || '');
}
