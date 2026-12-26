import { CommunityReputation, ExtensionInfo, TrustTier } from '../types';

/**
 * Publishers whose extensions are treated as trusted. Matching is exact on the publisher id
 * (the part before the dot in the extension id). Substring matching was removed in 0.4 because
 * it let look-alike publishers such as "microsoft-tools" inherit trust.
 */
export const TRUSTED_PUBLISHERS = new Set([
  'vscode',
  'microsoft',
  'ms-vscode',
  'ms-vscode-remote',
  'ms-vscode-remote-release',
  'ms-python',
  'ms-toolsai',
  'ms-dotnettools',
  'ms-azuretools',
  'ms-azure-devops',
  'ms-mssql',
  'ms-vsliveshare',
  'ms-playwright',
  'ms-edgedevtools',
  'ms-kubernetes-tools',
  'ms-ossdata',
  'ms-windows-ai-studio',
  'visualstudioexptteam',
  'github',
  'redhat',
  'vscjava',
  'golang',
  'rust-lang',
  'dbaeumer',
  'esbenp',
  'eamodio',
  'hashicorp',
  'docker',
  'anthropic',
  'openai',
  'google',
  'googlecloudtools',
  'amazonwebservices',
  'jetbrains',
  'sonarsource',
  'snyk-security',
  'gitlab',
  'atlassian',
  'vercel',
  'denoland',
  'svelte',
  'vue',
  'astro-build',
  'bradlc',
  'unifiedjs',
  'stripe',
  'mongodb',
  'prisma',
  'graphql',
  'apollographql',
  'firefox-devtools',
  'wallabyjs',
  'christian-kohler'
]);

export type TrustSource = 'builtin' | 'trusted-publisher' | 'verified-publisher' | 'none';

export interface TrustAssessment {
  trusted: boolean;
  source: TrustSource;
  reason: string;
  matchedPublisher?: string;
  tier: TrustTier;
}

export interface CveDependencyRule {
  packageName: string;
  vulnerableRange: string;
  cveId: string;
  ghsaId?: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  cvss?: number;
  fixedVersion?: string;
  description: string;
}

/**
 * Offline baseline of widely-bundled npm packages with well-known CVEs. OSV is the primary source;
 * this list is used when OSV is unreachable or disabled, and to corroborate OSV results.
 */
export const KNOWN_CVE_DEPENDENCIES: CveDependencyRule[] = [
  { packageName: 'minimist', vulnerableRange: '<1.2.6', cveId: 'CVE-2021-44906', ghsaId: 'GHSA-xvch-5gv4-984h', severity: 'critical', cvss: 9.8, fixedVersion: '1.2.6', description: 'Prototype pollution via constructor.prototype in minimist argument parsing.' },
  { packageName: 'minimist', vulnerableRange: '<0.2.4 || >=1.0.0 <1.2.3', cveId: 'CVE-2020-7598', ghsaId: 'GHSA-vh95-rmgr-6w4m', severity: 'medium', cvss: 5.6, fixedVersion: '1.2.3', description: 'Prototype pollution in minimist.' },
  { packageName: 'lodash', vulnerableRange: '<4.17.21', cveId: 'CVE-2021-23337', ghsaId: 'GHSA-35jh-r3h4-6jhm', severity: 'high', cvss: 7.2, fixedVersion: '4.17.21', description: 'Command injection through lodash template.' },
  { packageName: 'lodash', vulnerableRange: '<4.17.19', cveId: 'CVE-2020-8203', ghsaId: 'GHSA-p6mc-m468-83gw', severity: 'high', cvss: 7.4, fixedVersion: '4.17.19', description: 'Prototype pollution in zipObjectDeep.' },
  { packageName: 'axios', vulnerableRange: '>=0.8.1 <0.28.0 || >=1.0.0 <1.6.0', cveId: 'CVE-2023-45857', ghsaId: 'GHSA-wf5p-g6vw-rhxx', severity: 'medium', cvss: 6.5, fixedVersion: '1.6.0', description: 'XSRF-TOKEN cookie leaked to third-party hosts.' },
  { packageName: 'axios', vulnerableRange: '<0.21.1', cveId: 'CVE-2020-28168', ghsaId: 'GHSA-4w2v-q235-vp99', severity: 'medium', cvss: 5.9, fixedVersion: '0.21.1', description: 'Server-side request forgery via redirect handling.' },
  { packageName: 'node-fetch', vulnerableRange: '<2.6.7 || >=3.0.0 <3.1.1', cveId: 'CVE-2022-0235', ghsaId: 'GHSA-r683-j2x4-v87g', severity: 'medium', cvss: 6.1, fixedVersion: '2.6.7', description: 'Cookie and Authorization headers forwarded to cross-origin redirect targets.' },
  { packageName: 'semver', vulnerableRange: '<5.7.2 || >=6.0.0 <6.3.1 || >=7.0.0 <7.5.2', cveId: 'CVE-2022-25883', ghsaId: 'GHSA-c2qf-rxjj-qqgw', severity: 'high', cvss: 7.5, fixedVersion: '7.5.2', description: 'Regular expression denial of service in range parsing.' },
  { packageName: 'tar', vulnerableRange: '<4.4.18 || >=5.0.0 <5.0.10 || >=6.0.0 <6.1.9', cveId: 'CVE-2021-37713', ghsaId: 'GHSA-5955-9wpr-37jh', severity: 'high', cvss: 8.2, fixedVersion: '6.1.9', description: 'Arbitrary file creation and overwrite via path traversal on Windows.' },
  { packageName: 'json5', vulnerableRange: '<1.0.2 || >=2.0.0 <2.2.2', cveId: 'CVE-2022-46175', ghsaId: 'GHSA-9c47-m6qq-7p4h', severity: 'high', cvss: 7.1, fixedVersion: '2.2.2', description: 'Prototype pollution via __proto__ keys in JSON5.parse.' },
  { packageName: 'qs', vulnerableRange: '>=6.5.0 <6.5.3 || >=6.6.0 <6.6.1 || >=6.7.0 <6.7.3 || >=6.8.0 <6.8.3 || >=6.9.0 <6.9.7 || >=6.10.0 <6.10.3', cveId: 'CVE-2022-24999', ghsaId: 'GHSA-hrpp-h998-j3pp', severity: 'high', cvss: 7.5, fixedVersion: '6.10.3', description: 'Prototype pollution via __proto__ in query strings.' },
  { packageName: 'decode-uri-component', vulnerableRange: '<0.2.1', cveId: 'CVE-2022-38900', ghsaId: 'GHSA-w573-4hg7-7wgq', severity: 'high', cvss: 7.5, fixedVersion: '0.2.1', description: 'Denial of service via malformed percent-encoding.' },
  { packageName: 'ws', vulnerableRange: '>=2.1.0 <5.2.4 || >=6.0.0 <6.2.3 || >=7.0.0 <7.5.10 || >=8.0.0 <8.17.1', cveId: 'CVE-2024-37890', ghsaId: 'GHSA-3h5v-q93c-6h6q', severity: 'high', cvss: 7.5, fixedVersion: '8.17.1', description: 'Denial of service through a request with many HTTP headers.' },
  { packageName: 'braces', vulnerableRange: '<3.0.3', cveId: 'CVE-2024-4068', ghsaId: 'GHSA-grv7-fg5c-xmjg', severity: 'high', cvss: 7.5, fixedVersion: '3.0.3', description: 'Uncontrolled resource consumption on crafted brace patterns.' },
  { packageName: 'micromatch', vulnerableRange: '<4.0.8', cveId: 'CVE-2024-4067', ghsaId: 'GHSA-952p-6rrq-rcjv', severity: 'medium', cvss: 5.3, fixedVersion: '4.0.8', description: 'Regular expression denial of service in micromatch.braces.' },
  { packageName: 'follow-redirects', vulnerableRange: '<1.15.6', cveId: 'CVE-2024-28849', ghsaId: 'GHSA-cxjh-pqwp-8mfp', severity: 'medium', cvss: 6.5, fixedVersion: '1.15.6', description: 'Proxy-Authorization header leaked on cross-domain redirect.' },
  { packageName: 'ip', vulnerableRange: '<2.0.2', cveId: 'CVE-2024-29415', ghsaId: 'GHSA-2p57-rm9w-gvfp', severity: 'high', cvss: 8.1, fixedVersion: '2.0.2', description: 'isPublic misclassifies some addresses, enabling SSRF.' },
  { packageName: 'cross-spawn', vulnerableRange: '<6.0.6 || >=7.0.0 <7.0.5', cveId: 'CVE-2024-21538', ghsaId: 'GHSA-3xgq-45jj-v275', severity: 'high', cvss: 7.5, fixedVersion: '7.0.5', description: 'Regular expression denial of service in argument escaping.' },
  { packageName: 'path-to-regexp', vulnerableRange: '<0.1.12 || >=2.0.0 <3.3.0 || >=4.0.0 <6.3.0 || >=7.0.0 <8.0.0', cveId: 'CVE-2024-45296', ghsaId: 'GHSA-9wv6-86v2-598j', severity: 'high', cvss: 7.5, fixedVersion: '8.0.0', description: 'Backtracking regular expressions cause denial of service.' },
  { packageName: 'tough-cookie', vulnerableRange: '<4.1.3', cveId: 'CVE-2023-26136', ghsaId: 'GHSA-72xf-g2v4-qvf3', severity: 'medium', cvss: 6.5, fixedVersion: '4.1.3', description: 'Prototype pollution in cookie memstore.' },
  { packageName: 'xml2js', vulnerableRange: '<0.5.0', cveId: 'CVE-2023-0842', ghsaId: 'GHSA-776f-qx25-q3cc', severity: 'medium', cvss: 5.3, fixedVersion: '0.5.0', description: 'Prototype pollution via __proto__ in parsed XML.' },
  { packageName: 'ejs', vulnerableRange: '<3.1.7', cveId: 'CVE-2022-29078', ghsaId: 'GHSA-phwq-j96m-2c2q', severity: 'critical', cvss: 9.8, fixedVersion: '3.1.7', description: 'Server-side template injection via settings[view options][outputFunctionName].' },
  { packageName: 'handlebars', vulnerableRange: '<4.7.7', cveId: 'CVE-2021-23369', ghsaId: 'GHSA-f2jv-r9rf-7988', severity: 'critical', cvss: 9.8, fixedVersion: '4.7.7', description: 'Remote code execution when compiling untrusted templates.' },
  { packageName: 'shell-quote', vulnerableRange: '<1.7.3', cveId: 'CVE-2021-42740', ghsaId: 'GHSA-g4rg-993r-mgx7', severity: 'critical', cvss: 9.8, fixedVersion: '1.7.3', description: 'Command injection via unescaped operators.' },
  { packageName: 'node-forge', vulnerableRange: '<1.3.0', cveId: 'CVE-2022-24771', ghsaId: 'GHSA-cfm4-qjh2-4765', severity: 'high', cvss: 7.5, fixedVersion: '1.3.0', description: 'Improper RSA PKCS#1 v1.5 signature verification.' },
  { packageName: 'jsonwebtoken', vulnerableRange: '<9.0.0', cveId: 'CVE-2022-23529', ghsaId: 'GHSA-27h2-hvpr-p74q', severity: 'high', cvss: 7.6, fixedVersion: '9.0.0', description: 'Insecure key handling allows remote code execution with a malicious secret.' },
  { packageName: 'vm2', vulnerableRange: '<=3.9.19', cveId: 'CVE-2023-37466', ghsaId: 'GHSA-cchq-frgv-rjh5', severity: 'critical', cvss: 9.8, description: 'Sandbox escape via Promise handler sanitisation bypass. The package is discontinued; no fix is available.' },
  { packageName: 'yaml', vulnerableRange: '>=2.0.0-5 <2.2.2', cveId: 'CVE-2023-2251', ghsaId: 'GHSA-f9xv-q969-pqx4', severity: 'high', cvss: 7.5, fixedVersion: '2.2.2', description: 'Uncaught exception on crafted documents causes denial of service.' }
];

/**
 * Well-known extensions used to detect impersonation (typosquats and copies published under a
 * different publisher). The ids are the genuine publisher.name pairs.
 */
export const WELL_KNOWN_EXTENSIONS: Array<{ id: string; names: string[] }> = [
  { id: 'ms-python.python', names: ['Python'] },
  { id: 'ms-python.vscode-pylance', names: ['Pylance'] },
  { id: 'ms-python.debugpy', names: ['Python Debugger'] },
  { id: 'ms-python.black-formatter', names: ['Black Formatter'] },
  { id: 'ms-toolsai.jupyter', names: ['Jupyter'] },
  { id: 'ms-vscode.cpptools', names: ['C/C++'] },
  { id: 'ms-dotnettools.csharp', names: ['C#'] },
  { id: 'ms-dotnettools.csdevkit', names: ['C# Dev Kit'] },
  { id: 'ms-vscode.powershell', names: ['PowerShell'] },
  { id: 'ms-vscode-remote.remote-ssh', names: ['Remote - SSH'] },
  { id: 'ms-vscode-remote.remote-containers', names: ['Dev Containers'] },
  { id: 'ms-vscode-remote.remote-wsl', names: ['WSL'] },
  { id: 'ms-azuretools.vscode-docker', names: ['Docker'] },
  { id: 'ms-vsliveshare.vsliveshare', names: ['Live Share'] },
  { id: 'github.copilot', names: ['GitHub Copilot'] },
  { id: 'github.copilot-chat', names: ['GitHub Copilot Chat'] },
  { id: 'github.vscode-pull-request-github', names: ['GitHub Pull Requests'] },
  { id: 'github.vscode-github-actions', names: ['GitHub Actions'] },
  { id: 'anthropic.claude-code', names: ['Claude Code'] },
  { id: 'openai.chatgpt', names: ['ChatGPT', 'Codex'] },
  { id: 'esbenp.prettier-vscode', names: ['Prettier - Code formatter', 'Prettier'] },
  { id: 'dbaeumer.vscode-eslint', names: ['ESLint'] },
  { id: 'eamodio.gitlens', names: ['GitLens — Git supercharged', 'GitLens'] },
  { id: 'ritwickdey.liveserver', names: ['Live Server'] },
  { id: 'formulahendry.code-runner', names: ['Code Runner'] },
  { id: 'vscjava.vscode-java-pack', names: ['Extension Pack for Java'] },
  { id: 'redhat.java', names: ['Language Support for Java(TM) by Red Hat'] },
  { id: 'redhat.vscode-yaml', names: ['YAML'] },
  { id: 'redhat.vscode-xml', names: ['XML'] },
  { id: 'golang.go', names: ['Go'] },
  { id: 'rust-lang.rust-analyzer', names: ['rust-analyzer'] },
  { id: 'vue.volar', names: ['Vue (Official)', 'Vue - Official', 'Volar'] },
  { id: 'svelte.svelte-vscode', names: ['Svelte for VS Code'] },
  { id: 'bradlc.vscode-tailwindcss', names: ['Tailwind CSS IntelliSense'] },
  { id: 'christian-kohler.path-intellisense', names: ['Path Intellisense'] },
  { id: 'pkief.material-icon-theme', names: ['Material Icon Theme'] },
  { id: 'vscode-icons-team.vscode-icons', names: ['vscode-icons'] },
  { id: 'dracula-theme.theme-dracula', names: ['Dracula Official', 'Dracula Theme Official'] },
  { id: 'zhuangtongfa.material-theme', names: ['One Dark Pro'] },
  { id: 'wayou.vscode-todo-highlight', names: ['TODO Highlight'] },
  { id: 'streetsidesoftware.code-spell-checker', names: ['Code Spell Checker'] },
  { id: 'usernamehw.errorlens', names: ['Error Lens'] },
  { id: 'nomicfoundation.hardhat-solidity', names: ['Solidity', 'Hardhat Solidity'] },
  { id: 'juanblanco.solidity', names: ['solidity', 'Solidity'] },
  { id: 'hashicorp.terraform', names: ['HashiCorp Terraform', 'Terraform'] },
  { id: 'ms-kubernetes-tools.vscode-kubernetes-tools', names: ['Kubernetes'] },
  { id: 'humao.rest-client', names: ['REST Client'] },
  { id: 'rangav.vscode-thunder-client', names: ['Thunder Client'] },
  { id: 'mechatroner.rainbow-csv', names: ['Rainbow CSV'] },
  { id: 'yzhang.markdown-all-in-one', names: ['Markdown All in One'] },
  { id: 'shd101wyy.markdown-preview-enhanced', names: ['Markdown Preview Enhanced'] },
  { id: 'aaron-bond.better-comments', names: ['Better Comments'] },
  { id: 'coenraads.bracket-pair-colorizer-2', names: ['Bracket Pair Colorizer 2'] },
  { id: 'octref.vetur', names: ['Vetur'] },
  { id: 'xabikos.javascriptsnippets', names: ['JavaScript (ES6) code snippets'] },
  { id: 'dsznajder.es7-react-js-snippets', names: ['ES7+ React/Redux/React-Native snippets'] },
  { id: 'ms-vscode.live-server', names: ['Live Preview'] },
  { id: 'ms-vscode.vscode-typescript-next', names: ['JavaScript and TypeScript Nightly'] },
  { id: 'continue.continue', names: ['Continue'] },
  { id: 'codeium.codeium', names: ['Codeium', 'Windsurf Plugin'] },
  { id: 'tabnine.tabnine-vscode', names: ['Tabnine'] },
  { id: 'amazonwebservices.amazon-q-vscode', names: ['Amazon Q'] },
  { id: 'sonarsource.sonarlint-vscode', names: ['SonarQube for IDE', 'SonarLint'] },
  { id: 'snyk-security.snyk-vulnerability-scanner', names: ['Snyk Security'] }
];

export function normalizeName(value: string): string {
  return (value || '')
    .toLowerCase()
    .replace(/\(.*?\)/g, '')
    .replace(/[^a-z0-9]+/g, '')
    .trim();
}

export function levenshtein(a: string, b: string): number {
  if (a === b) { return 0; }
  if (!a.length) { return b.length; }
  if (!b.length) { return a.length; }
  const prev = new Array(b.length + 1).fill(0).map((_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let left = i;
    let diag = i - 1;
    for (let j = 1; j <= b.length; j++) {
      const temp = prev[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      prev[j] = Math.min(prev[j] + 1, left + 1, diag + cost);
      left = prev[j];
      diag = temp;
    }
    prev[0] = i;
  }
  return prev[b.length];
}

export interface ImpersonationMatch {
  genuineId: string;
  genuineName: string;
  reason: 'same-display-name' | 'similar-display-name' | 'similar-id';
}

/** Detects extensions that look like a well-known extension but come from a different publisher. */
export function detectImpersonation(extensionInfo: ExtensionInfo): ImpersonationMatch | undefined {
  const id = (extensionInfo.id || '').toLowerCase();
  const publisher = (extensionInfo.publisher || '').toLowerCase();
  const displayName = normalizeName(extensionInfo.displayName || '');
  const shortName = normalizeName(extensionInfo.packageJSON?.name || id.split('.')[1] || '');

  for (const known of WELL_KNOWN_EXTENSIONS) {
    const [knownPublisher, knownName] = known.id.split('.');
    if (publisher === knownPublisher) {
      continue;
    }

    for (const name of known.names) {
      const normalizedKnown = normalizeName(name);
      if (normalizedKnown.length < 4) {
        continue;
      }
      if (displayName === normalizedKnown) {
        return { genuineId: known.id, genuineName: name, reason: 'same-display-name' };
      }
      if (displayName.length >= 6 && levenshtein(displayName, normalizedKnown) <= 1) {
        return { genuineId: known.id, genuineName: name, reason: 'similar-display-name' };
      }
    }

    const normalizedKnownId = normalizeName(knownName);
    if (shortName.length >= 6 && normalizedKnownId.length >= 6 && shortName !== normalizedKnownId && levenshtein(shortName, normalizedKnownId) <= 1) {
      return { genuineId: known.id, genuineName: known.names[0], reason: 'similar-id' };
    }

    const normalizedPublisherKnown = normalizeName(knownPublisher);
    if (publisher.length >= 5 && normalizedPublisherKnown.length >= 5 && levenshtein(normalizeName(publisher), normalizedPublisherKnown) === 1 && shortName === normalizedKnownId) {
      return { genuineId: known.id, genuineName: known.names[0], reason: 'similar-id' };
    }
  }

  return undefined;
}

export function getTrustedPublisherMatch(publisher: string | undefined): string | undefined {
  const normalized = (publisher || '').toLowerCase().trim();
  if (!normalized) {
    return undefined;
  }
  return TRUSTED_PUBLISHERS.has(normalized) ? normalized : undefined;
}

export function computeTrustTier(extensionInfo: ExtensionInfo, marketplace?: CommunityReputation): TrustTier {
  if (extensionInfo.isBuiltin || extensionInfo.provenance === 'builtin') {
    return 'builtin';
  }
  if (getTrustedPublisherMatch(extensionInfo.publisher)) {
    return 'trusted-publisher';
  }
  if (!marketplace || marketplace.marketplaceFound === undefined) {
    return 'unknown';
  }
  if (!marketplace.marketplaceFound) {
    return 'unlisted';
  }
  const installs = marketplace.installs || 0;
  if (marketplace.publisherVerified && installs >= 100_000) {
    return 'verified-established';
  }
  if (marketplace.publisherVerified) {
    return 'verified';
  }
  if (installs >= 1_000_000) {
    return 'established';
  }
  return 'community';
}

export function getTrustAssessment(extensionInfo: ExtensionInfo, marketplace?: CommunityReputation): TrustAssessment {
  const signal = marketplace || extensionInfo.communitySignals?.find(s => s.source === 'vscode-marketplace') || extensionInfo.communityReputation;
  const tier = extensionInfo.trustTier || computeTrustTier(extensionInfo, signal);

  if (tier === 'builtin') {
    return { trusted: true, source: 'builtin', reason: 'Built-in VS Code extension', tier };
  }

  const matchedPublisher = getTrustedPublisherMatch(extensionInfo.publisher);
  if (matchedPublisher) {
    return {
      trusted: true,
      source: 'trusted-publisher',
      reason: `Trusted publisher (${matchedPublisher})`,
      matchedPublisher,
      tier
    };
  }

  if (tier === 'verified-established') {
    return {
      trusted: true,
      source: 'verified-publisher',
      reason: `Marketplace-verified publisher${signal?.publisherDomain ? ` (${signal.publisherDomain})` : ''} with ${Math.round((signal?.installs || 0) / 1000)}K+ installs`,
      tier
    };
  }

  return {
    trusted: false,
    source: 'none',
    reason: tier === 'verified'
      ? 'Verified publisher, limited adoption so far'
      : tier === 'established'
        ? 'Widely installed but publisher is not domain-verified'
        : tier === 'unlisted'
          ? 'Not listed on the VS Code Marketplace'
          : tier === 'community'
            ? 'Community publisher without verification'
            : 'Publisher is not in the trusted profile set',
    tier
  };
}

export function isTrustedPublisher(publisher: string): boolean {
  return Boolean(getTrustedPublisherMatch(publisher));
}

export function isTrustedExtension(extensionInfo: ExtensionInfo): boolean {
  return getTrustAssessment(extensionInfo).trusted;
}
