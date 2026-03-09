import { FindingCategory, FindingType, SecurityFinding } from '../types';

export interface FindingTypeCounts {
  cve: number;
  vulnerability: number;
  overPrivileged: number;
  reputation: number;
  behavioral: number;
}

export function resolveFindingType(finding: SecurityFinding): FindingType {
  if (finding.findingType) {
    return finding.findingType;
  }

  if (finding.cveId) {
    return FindingType.CVE;
  }

  if (finding.category === FindingCategory.PERMISSIONS) {
    return FindingType.OVER_PRIVILEGED;
  }

  if (finding.category === FindingCategory.UNSAFE_DEPENDENCY) {
    return FindingType.VULNERABILITY;
  }

  if (finding.category === FindingCategory.REPUTATION) {
    return FindingType.REPUTATION;
  }

  return FindingType.BEHAVIORAL;
}

export function countFindingsByType(findings: SecurityFinding[]): FindingTypeCounts {
  const counts: FindingTypeCounts = {
    cve: 0,
    vulnerability: 0,
    overPrivileged: 0,
    reputation: 0,
    behavioral: 0
  };

  for (const finding of findings) {
    const type = resolveFindingType(finding);

    switch (type) {
      case FindingType.CVE:
        counts.cve += 1;
        break;
      case FindingType.VULNERABILITY:
        counts.vulnerability += 1;
        break;
      case FindingType.OVER_PRIVILEGED:
        counts.overPrivileged += 1;
        break;
      case FindingType.REPUTATION:
        counts.reputation += 1;
        break;
      case FindingType.BEHAVIORAL:
      default:
        counts.behavioral += 1;
        break;
    }
  }

  return counts;
}

export function getVulnerabilityExposureCount(
  counts: Pick<FindingTypeCounts, 'cve' | 'vulnerability'>
): number {
  return counts.cve + counts.vulnerability;
}
