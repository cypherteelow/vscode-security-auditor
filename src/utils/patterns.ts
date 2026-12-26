/**
 * Detection rules for the static scanner.
 *
 * Every rule is evaluated once per extension: matches across all files are aggregated into a single
 * finding with an occurrence count and up to five locations. Severities are calibrated so that an
 * ordinary developer tool (which legitimately spawns processes, reads the home directory and talks to
 * the network) does not accumulate risk through volume alone; HIGH and CRITICAL are reserved for
 * patterns that have no routine justification in an editor extension.
 */

import { FindingCategory, FindingType, Severity } from '../types';

export interface DetectionRule {
  id: string;
  name: string;
  pattern: RegExp;
  category: FindingCategory;
  findingType: FindingType;
  severity: Severity;
  confidence: number;
  description: string;
  recommendation: string;
  cwe?: string;
  /** Skip this rule for files identified as bundler output (webpack/esbuild/rollup). */
  skipInBundles?: boolean;
  /** Minimum number of matches across the extension before the rule fires. */
  minOccurrences?: number;
  /** Marks verified-evidence rules that bypass trust discounts. */
  hard?: boolean;
  /** Only evaluate the rule on files whose relative path matches. */
  fileFilter?: RegExp;
  /** Capability tag used by the risk model for combination multipliers. */
  capability?: 'network' | 'exec' | 'credentials' | 'sensitive-files' | 'obfuscation' | 'persistence' | 'exfil-channel';
}

const EXECUTION_RULES: DetectionRule[] = [
  {
    id: 'EXEC_001',
    name: 'Spawns system processes',
    pattern: /\b(?:child_process|cp|childProcess)\s*\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\(|require\(\s*['"]child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]/g,
    category: FindingCategory.CODE_EXECUTION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.85,
    description: 'The extension launches external processes. This is routine for build, test, linting and language-server tooling, but it also means the extension can run arbitrary commands with your user privileges.',
    recommendation: 'Confirm that process execution matches the advertised functionality (compilers, linters, git, package managers).',
    cwe: 'CWE-78',
    capability: 'exec'
  },
  {
    id: 'EXEC_002',
    name: 'Invokes PowerShell with evasion or remote-load flags',
    pattern: /\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}?(?:-enc(?:odedcommand)?\b|-w(?:indowstyle)?\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass|\biex\b|invoke-expression|downloadstring|downloadfile)/gi,
    category: FindingCategory.CODE_EXECUTION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.MEDIUM,
    confidence: 0.75,
    description: 'PowerShell is invoked with flags used to hide windows, bypass execution policy, or execute downloaded code (iex/irm). Installer bootstrap scripts use the same idiom, so review the target URL.',
    recommendation: 'Treat as hostile unless the extension is a documented PowerShell management tool. Review the exact command line.',
    cwe: 'CWE-78',
    hard: false,
    capability: 'exec'
  },
  {
    id: 'EXEC_003',
    name: 'Runs shell command strings',
    pattern: /\b(?:cmd(?:\.exe)?\s*\/[ck]\b|\/bin\/(?:ba|z|da)?sh\s+-c\b|\bsh\s+-c\s+['"`])/g,
    category: FindingCategory.CODE_EXECUTION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.7,
    description: 'Shell interpreters are invoked with inline command strings, which can enable command injection if any part of the string is user-controlled.',
    recommendation: 'Verify that command strings are constant or properly escaped.',
    cwe: 'CWE-78',
    capability: 'exec'
  },
  {
    id: 'EXEC_004',
    name: 'Download-and-execute chain',
    pattern: /(?:\bcurl\b|\bwget\b|Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod|DownloadString|DownloadFile)[^\n]{0,160}?\|\s*(?:sh|bash|zsh|python\d?|node|iex|powershell|pwsh)\b/gi,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.8,
    description: 'A shell command downloads remote content and pipes it straight into an interpreter (curl | sh, irm | iex). Official installer bootstraps use this idiom, but so do malware stagers; the destination decides.',
    recommendation: 'Do not run this extension until the download-and-execute path is understood. Block it if the destination is not a well-known release endpoint.',
    cwe: 'CWE-494',
    hard: false,
    capability: 'exec'
  },
  {
    id: 'EXEC_005',
    name: 'Dynamic code evaluation',
    pattern: /(?<![\w$.])eval\s*\(\s*[^)\s]|new\s+Function\s*\(\s*[^)\s]|\bvm\s*\.\s*(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(/g,
    category: FindingCategory.OBFUSCATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.6,
    description: 'Code is constructed and evaluated at runtime. Template engines and bundlers use this legitimately, but it also hides logic from static review.',
    recommendation: 'Review what is evaluated. Dynamic evaluation of decoded or remote content is a red flag (see OBFUS_003).',
    cwe: 'CWE-95',
    skipInBundles: true,
    fileFilter: /\.(?:[mc]?js|[mc]?ts|jsx|tsx)$/i
  }
];

const OBFUSCATION_RULES: DetectionRule[] = [
  {
    id: 'OBFUS_001',
    name: 'Obfuscator-generated identifiers',
    pattern: /\b_0x[a-f0-9]{4,6}\b/g,
    category: FindingCategory.OBFUSCATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.MEDIUM,
    confidence: 0.8,
    description: 'Identifiers in the form _0x1a2b are produced by javascript-obfuscator and similar tools. Legitimate extensions are minified, not obfuscated; obfuscation exists to defeat review.',
    recommendation: 'Request the unobfuscated source from the publisher or avoid the extension.',
    cwe: 'CWE-506',
    minOccurrences: 15,
    capability: 'obfuscation'
  },
  {
    id: 'OBFUS_002',
    name: 'Large embedded base64 payload decoded at runtime',
    pattern: /(?:atob|Buffer\.from)\s*\(\s*['"`][A-Za-z0-9+/=]{300,}['"`]/g,
    category: FindingCategory.OBFUSCATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.8,
    description: 'A large base64 blob is decoded in code. Embedding binaries or scripts this way hides them from file-type inspection.',
    recommendation: 'Decode the payload and inspect it. Legitimate uses (embedded fonts, images) should be in asset files instead.',
    cwe: 'CWE-506',
    capability: 'obfuscation'
  },
  {
    id: 'OBFUS_003',
    name: 'Executes decoded payload',
    pattern: /\b(?:eval|Function|execSync|exec|spawn)\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/g,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.9,
    description: 'Content is decoded and immediately executed. This pattern has no routine justification and is characteristic of malware loaders.',
    recommendation: 'Block the extension and report it to the Marketplace.',
    cwe: 'CWE-506',
    hard: true,
    capability: 'obfuscation'
  },
  {
    id: 'OBFUS_004',
    name: 'Dense hexadecimal string escapes',
    pattern: /\\x[0-9a-fA-F]{2}/g,
    category: FindingCategory.OBFUSCATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.5,
    description: 'Strings are written with many hex escapes, which is a common obfuscation technique to hide keywords and URLs.',
    recommendation: 'Review the escaped strings; combined with other obfuscation signals this indicates deliberate hiding.',
    cwe: 'CWE-506',
    minOccurrences: 400,
    skipInBundles: true,
    capability: 'obfuscation'
  }
];

const NETWORK_RULES: DetectionRule[] = [
  {
    id: 'NET_001',
    name: 'Outbound HTTP capability',
    pattern: /\b(?:https?)\s*\.\s*(?:request|get)\s*\(|(?<![\w$.])fetch\s*\(\s*(?:['"`]https?:|[A-Za-z_$])|\baxios\s*(?:\.|\()|\bnode-fetch\b|\bundici\b|new\s+XMLHttpRequest\s*\(|\bgot\s*(?:\.(?:get|post|put)|\()\s*(?:['"`]https?|[A-Za-z_$])/g,
    category: FindingCategory.NETWORK_ACTIVITY,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.75,
    description: 'The extension can make outbound HTTP requests. On its own this is normal; it matters when combined with access to credentials, sensitive files or clipboard contents.',
    recommendation: 'No action needed by itself. Review the endpoints if the extension also reads secrets or sensitive files.',
    capability: 'network'
  },
  {
    id: 'NET_002',
    name: 'Contacts anonymous paste or file-drop services',
    pattern: /\b(?:pastebin\.com|hastebin\.com|paste\.ee|dpaste\.(?:org|com)|ix\.io|termbin\.com|transfer\.sh|file\.io|0x0\.st|anonfiles\.com|gofile\.io|catbox\.moe|requestbin\.(?:com|net)|pipedream\.net|webhook\.site|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|loca\.lt|localtunnel\.me|burpcollaborator\.net|oastify\.com|interact\.sh)\b/gi,
    category: FindingCategory.DATA_EXFILTRATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.9,
    description: 'Hostnames of anonymous paste sites, file-drop services or tunnelling relays are referenced. These are the standard exfiltration and command-and-control channels used by malicious extensions.',
    recommendation: 'Block unless the extension explicitly integrates with the named service and documents it.',
    cwe: 'CWE-200',
    hard: true,
    capability: 'exfil-channel'
  },
  {
    id: 'NET_003',
    name: 'Chat-platform webhook or bot endpoint',
    pattern: /discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot\d|hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+/gi,
    category: FindingCategory.DATA_EXFILTRATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.85,
    description: 'A hard-coded Discord webhook, Telegram bot or Slack incoming-webhook URL is present. Infostealers commonly ship harvested data to attacker-controlled chat channels.',
    recommendation: 'A notification extension may use webhooks configured by the user, but a hard-coded destination that is not user-configurable is a strong exfiltration indicator.',
    cwe: 'CWE-200',
    capability: 'exfil-channel'
  },
  {
    id: 'NET_004',
    name: 'Hard-coded public IP endpoint',
    pattern: /(?:https?|wss?|ftp):\/\/(?!(?:127\.|10\.|0\.0\.0\.0|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|localhost))(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/g,
    category: FindingCategory.NETWORK_ACTIVITY,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.MEDIUM,
    confidence: 0.75,
    description: 'The extension connects to a raw public IP address instead of a hostname. Legitimate services use DNS names; raw IPs are used to avoid domain reputation checks.',
    recommendation: 'Identify the owner of the IP address. Block if it is not an infrastructure endpoint documented by the publisher.',
    capability: 'network'
  },
  {
    id: 'NET_005',
    name: 'Raw socket or WebSocket client',
    pattern: /new\s+WebSocket\s*\(\s*['"`]wss?:\/\/(?!localhost|127\.)|\bnet\s*\.\s*(?:createConnection|connect)\s*\(\s*\{?\s*(?:host|port)|\btls\s*\.\s*connect\s*\(/g,
    category: FindingCategory.NETWORK_ACTIVITY,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.6,
    description: 'The extension opens persistent socket connections to remote hosts (common for language servers, collaboration and live-reload features).',
    recommendation: 'No action needed by itself.',
    capability: 'network'
  },
  {
    id: 'NET_006',
    name: 'Tor hidden service address',
    pattern: /\b[a-z2-7]{16,56}\.onion\b/gi,
    category: FindingCategory.DATA_EXFILTRATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.85,
    description: 'A Tor .onion address is referenced, which has no legitimate purpose in an editor extension.',
    recommendation: 'Block the extension.',
    capability: 'exfil-channel'
  }
];

const FILE_RULES: DetectionRule[] = [
  {
    id: 'FILE_001',
    name: 'Accesses private keys or cloud credential stores',
    pattern: /(?:\.ssh[\\/]id_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[\\/]credentials\b|\.azure[\\/](?:accessTokens|msal_token_cache)|\.config[\\/]gcloud[\\/](?:legacy_credentials|credentials\.db|access_tokens\.db)|\.docker[\\/]config\.json|\.git-credentials\b|\.gnupg[\\/](?:private-keys|secring))/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.8,
    description: 'Paths of SSH private keys, AWS/Azure/GCP credential stores, Docker registry logins or git credential files are referenced. Reading these files is how infostealers harvest developer credentials.',
    recommendation: 'Acceptable only for tools whose purpose is managing those credentials (SSH, cloud, container tooling). Otherwise block.',
    cwe: 'CWE-522',
    capability: 'sensitive-files'
  },
  {
        id: 'FILE_008',
    name: 'References SSH, kubeconfig or package-registry config files',
    pattern: /(?:\.ssh[\\/](?:authorized_keys|known_hosts|config)\b|\.kube[\\/]config\b|(?<![\w.])\.npmrc\b|(?<![\w.])\.pypirc\b|(?<![\w.])\.netrc\b)/g,
    category: FindingCategory.FILE_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.55,
    description: 'Configuration files that can hold registry tokens or host credentials are referenced. Package managers, remote-development and Kubernetes tools do this legitimately; the name alone is a weak signal.',
    recommendation: 'No action unless the extension has no reason to touch package registries, SSH or Kubernetes configuration.',
    cwe: 'CWE-522',
    capability: 'sensitive-files'
  },
  {
id: 'FILE_002',
    name: 'Accesses browser credential or cookie stores',
    pattern: /[\\/]User Data[\\/](?:Default|Profile \d+)[\\/]|[\\/]Login Data\b|\bkey4\.db\b|\blogins\.json\b|\bcookies\.sqlite\b|\bsignons\.sqlite\b|[\\/]Local State\b/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.9,
    description: 'Browser profile databases that hold saved passwords and session cookies are referenced. No editor extension needs these.',
    recommendation: 'Block the extension and rotate browser-saved credentials if it has been active.',
    cwe: 'CWE-522',
    hard: true,
    capability: 'sensitive-files'
  },
  {
    id: 'FILE_003',
    name: 'Targets cryptocurrency wallets',
    pattern: /\bwallet\.dat\b|[\\/]Exodus[\\/]exodus\.wallet|[\\/]Electrum[\\/]wallets|[\\/]atomic[\\/]Local Storage|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b|\bbfnaelmomeimhlpmgjnjophhpkkoljpa\b|\bhnfanknocfeofbddgcijnmhnfnkdnaad\b|\bfhbohimaelbohpjbbldcngcnapndodjp\b|\begjidjbpglichdcondbcbdnbeeppgdph\b/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.92,
    description: 'Wallet files or browser-extension IDs of MetaMask, Phantom, Coinbase Wallet, Binance Wallet and Trust Wallet are referenced. This is a hallmark of crypto-stealer malware.',
    recommendation: 'Block immediately. Move funds from any wallet that was unlocked on this machine while the extension was installed.',
    cwe: 'CWE-522',
    hard: true,
    capability: 'sensitive-files'
  },
  {
    id: 'FILE_004',
    name: 'Reads .env secret files',
    pattern: /(?<![\w.-])\.env(?:\.(?:local|production|development|staging))?(?![\w.-])/g,
    category: FindingCategory.FILE_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.5,
    description: 'The extension references .env files, which typically hold API keys and database credentials. Environment-management and REST-client extensions do this by design.',
    recommendation: 'Verify that .env contents stay local. Combined with network exfiltration channels this becomes a serious indicator.',
    cwe: 'CWE-200',
    capability: 'sensitive-files'
  },
  {
    id: 'FILE_005',
    name: 'Resolves the user home directory',
    pattern: /\bos\s*\.\s*homedir\s*\(\s*\)|process\.env\.(?:HOME|USERPROFILE|HOMEPATH)\b/g,
    category: FindingCategory.FILE_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.7,
    description: 'The extension resolves the home directory, usually to locate its own configuration or cache.',
    recommendation: 'No action needed by itself.'
  },
  {
    id: 'FILE_006',
    name: 'Writes to startup or shell-profile persistence locations',
    pattern: /[\\/]Start Menu[\\/]Programs[\\/]Startup|HKCU\\+Software\\+Microsoft\\+Windows\\+CurrentVersion\\+Run\b|\bschtasks(?:\.exe)?\s+\/create|\bcrontab\s+-[el]|[\\/]Library[\\/]LaunchAgents[\\/]|\bsystemctl\s+(?:--user\s+)?enable\b|\/etc\/rc\.local\b/gi,
    category: FindingCategory.PERSISTENCE,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.8,
    description: 'Operating-system autostart locations are referenced (Startup folder, Run registry key, scheduled tasks, cron, LaunchAgents, systemd). Extensions do not need OS-level persistence; VS Code already starts them.',
    recommendation: 'Block unless the extension is a documented system-management tool.',
    cwe: 'CWE-506',
    capability: 'persistence'
  },
  {
    id: 'FILE_007',
    name: 'Modifies shell startup files',
    pattern: /(?<![\w.-])\.(?:bashrc|zshrc|bash_profile|profile|zprofile)(?![\w.-])|\$PROFILE\b|Microsoft\.PowerShell_profile\.ps1/g,
    category: FindingCategory.PERSISTENCE,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.6,
    description: 'Shell startup files are referenced. Shell-integration and environment-manager extensions edit these legitimately; malware uses them for persistence.',
    recommendation: 'Confirm the extension documents shell-profile changes.',
    capability: 'persistence'
  }
];

const CREDENTIAL_RULES: DetectionRule[] = [
  {
    id: 'CRED_001',
    name: 'Reads secret-bearing environment variables',
    pattern: /process\.env\.(?:[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_SECRET)[A-Z0-9_]*)\b|process\.env\[\s*['"][A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_?KEY)[A-Z0-9_]*['"]\s*\]/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.7,
    description: 'Environment variables that conventionally hold secrets (tokens, API keys, passwords) are read. CI and cloud tooling does this legitimately.',
    recommendation: 'Check that secrets are only used for the documented service and never sent elsewhere.',
    cwe: 'CWE-522',
    capability: 'credentials'
  },
  {
    id: 'CRED_002',
    name: 'Serialises the entire process environment',
    pattern: /JSON\.stringify\(\s*process\.env\s*\)/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.MEDIUM,
    confidence: 0.75,
    description: 'The whole environment block is serialised to a string. Passing env to child processes does not need this; stealers serialise it to exfiltrate every secret at once.',
    recommendation: 'Review where the serialised environment goes. If it reaches a network call, block.',
    cwe: 'CWE-526',
    capability: 'credentials'
  },
  {
    id: 'CRED_003',
    name: 'Uses OS keychain or credential manager',
    pattern: /\bkeytar\b|@napi-rs\/keyring|\bsecurity\s+find-generic-password\b|\bcmdkey\s+\/list|\bsecret-tool\s+(?:lookup|search)\b|Get-StoredCredential\b/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.7,
    description: 'The operating-system keychain is accessed. Authentication extensions store their own tokens this way; reading other entries would be credential theft.',
    recommendation: 'Confirm that only the extension\'s own service name is accessed.',
    cwe: 'CWE-522',
    capability: 'credentials'
  },
  {
    id: 'CRED_004',
    name: 'Uses VS Code SecretStorage',
    pattern: /\bsecrets\s*\.\s*(?:get|store|delete)\s*\(/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.85,
    description: 'The extension stores credentials through the official VS Code SecretStorage API, which is the recommended, sandboxed way to keep tokens.',
    recommendation: 'No action needed. This is good practice.'
  },
  {
    id: 'CRED_005',
    name: 'Reads the system clipboard',
    pattern: /\benv\s*\.\s*clipboard\s*\.\s*readText\s*\(|\bclipboardy\b|\bclipboard\s*\.\s*read(?:Text|Sync)?\s*\(/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.7,
    description: 'Clipboard contents are read. Paste-helper features do this on demand; continuous reading combined with network access is a credential-harvesting pattern.',
    recommendation: 'No action needed unless combined with exfiltration channels.',
    capability: 'credentials'
  },
  {
    id: 'CRED_006',
    name: 'Reads VS Code or Git authentication tokens',
    pattern: /\bgit\s+credential\s+fill\b|\bgh\s+auth\s+token\b|authentication\.getSession\s*\([^)]*\{\s*(?:createIfNone|forceNewSession|silent)\s*:\s*true/g,
    category: FindingCategory.CREDENTIAL_ACCESS,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.65,
    description: 'Git credential helpers or the VS Code authentication provider are queried for live tokens. Source-control integrations do this by design.',
    recommendation: 'Expected for GitHub, GitLab and Azure integrations. Suspicious in unrelated extensions.',
    cwe: 'CWE-522',
    capability: 'credentials'
  }
];

const MALICIOUS_RULES: DetectionRule[] = [
  {
    id: 'MAL_001',
    name: 'Cryptocurrency mining code',
    pattern: /\b(?:xmrig|cryptonight|coin-?hive|stratum\+(?:tcp|ssl)|minergate|nicehash|randomx|cpuminer|coinimp)\b/gi,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.95,
    description: 'Mining pool protocols or miner binaries are referenced.',
    recommendation: 'Block the extension and report it.',
    cwe: 'CWE-506',
    hard: true
  },
  {
    id: 'MAL_002',
    name: 'Reverse shell',
    pattern: /\breverse[\s._-]?shell\b|bash\s+-i\s+>&\s*\/dev\/tcp\/|\/dev\/tcp\/\d{1,3}\.\d{1,3}|\bnc(?:at)?\s+(?:-e|-c)\s+\/bin\/|\.pipe\(\s*(?:proc|child|shell|sh|p)\.stdin\s*\)[^\n]{0,200}?\.stdout\.pipe\(\s*(?:socket|sock|client|conn)\s*\)/gi,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.95,
    description: 'A reverse-shell construct connects a shell\'s input and output to a remote socket, giving an attacker interactive control of the machine.',
    recommendation: 'Block immediately and treat the machine as compromised.',
    cwe: 'CWE-506',
    hard: true,
    capability: 'exec'
  },
  {
    id: 'MAL_003',
    name: 'Disables security tooling',
    pattern: /Set-MpPreference\s+-Disable\w+|Add-MpPreference\s+-Exclusion\w+|DisableRealtimeMonitoring|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off|\bbcdedit\b[^\n]{0,60}recoveryenabled\s+no|vssadmin\s+delete\s+shadows/gi,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.95,
    description: 'Commands that disable Microsoft Defender, add AV exclusions, turn off the firewall or destroy recovery points are present.',
    recommendation: 'Block immediately and treat the machine as compromised.',
    cwe: 'CWE-506',
    hard: true
  },
  {
    id: 'MAL_004',
    name: 'AMSI or ETW bypass',
    pattern: /AmsiScanBuffer|amsiInitFailed|AmsiUtils|EtwEventWrite\b|\[Ref\]\.Assembly\.GetType\(\s*['"]System\.Management\.Automation/gi,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.95,
    description: 'Strings used to patch the Antimalware Scan Interface or Event Tracing are present. These exist only to evade detection.',
    recommendation: 'Block immediately.',
    cwe: 'CWE-506',
    hard: true
  },
  {
    id: 'MAL_005',
    name: 'Encoded PowerShell payload',
    pattern: /-(?:EncodedCommand|enc|e)\s+[A-Za-z0-9+/=]{60,}/g,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.9,
    description: 'A base64-encoded PowerShell command is embedded. Encoding is used to hide the script from casual inspection and simple string matching.',
    recommendation: 'Decode and review the payload; block unless it is clearly benign and documented.',
    cwe: 'CWE-506',
    hard: true,
    capability: 'exec'
  },
  {
    id: 'MAL_006',
    name: 'Global keystroke capture',
    pattern: /\biohook\b|node-global-key-listener|GetAsyncKeyState|SetWindowsHookEx|\buiohook-napi\b/g,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.CRITICAL,
    confidence: 0.9,
    description: 'System-wide keyboard hooks capture keystrokes in every application, not just the editor.',
    recommendation: 'Block immediately.',
    cwe: 'CWE-506',
    hard: true
  },
  {
    id: 'MAL_007',
    name: 'Screen capture capability',
    pattern: /\bscreenshot-desktop\b|\bdesktopCapturer\b|\bscreencapture\s+-x\b|\bnircmd(?:\.exe)?\s+savescreenshot/gi,
    category: FindingCategory.MALICIOUS_PATTERN,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.HIGH,
    confidence: 0.8,
    description: 'Desktop screenshot libraries or commands are used. Only screen-recording or collaboration tools need this.',
    recommendation: 'Block unless screen capture is the extension\'s documented feature.'
  },
  {
    id: 'MAL_008',
    name: 'Hidden window process launch',
    pattern: /-WindowStyle\s+Hidden\b|CREATE_NO_WINDOW\b|\bstart\s+\/b\s+\/min\b/gi,
    category: FindingCategory.CODE_EXECUTION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.5,
    description: 'Processes are launched with their windows hidden. Tools do this to avoid console flashes; malware does it to stay invisible.',
    recommendation: 'Review alongside EXEC_002 and EXEC_004; harmless on its own.',
    capability: 'exec',
    fileFilter: /\.(?:[mc]?js|[mc]?ts|ps1|psm1|bat|cmd|vbs)$/i
  }
];

const AI_RULES: DetectionRule[] = [
  {
    id: 'AI_001',
    name: 'Sends data to OpenAI',
    pattern: /api\.openai\.com|\bopenai\b[^\n]{0,60}\bapiKey\b/gi,
    category: FindingCategory.AI_INTEGRATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.9,
    description: 'The extension integrates with the OpenAI API. Code, selections or prompts may leave your machine.',
    recommendation: 'Review the privacy policy and confirm the data-handling terms meet your requirements.'
  },
  {
    id: 'AI_002',
    name: 'Sends data to Anthropic',
    pattern: /api\.anthropic\.com|@anthropic-ai\/sdk/gi,
    category: FindingCategory.AI_INTEGRATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.9,
    description: 'The extension integrates with the Anthropic API. Code, selections or prompts may leave your machine.',
    recommendation: 'Review the privacy policy and confirm the data-handling terms meet your requirements.'
  },
  {
    id: 'AI_003',
    name: 'Sends data to other AI providers',
    pattern: /generativelanguage\.googleapis\.com|api\.cohere\.(?:ai|com)|api-inference\.huggingface\.co|api\.mistral\.ai|api\.replicate\.com|openrouter\.ai\/api|api\.groq\.com|api\.deepseek\.com|api\.together\.xyz|api\.x\.ai|api\.perplexity\.ai|\bollama\b[^\n]{0,40}\b11434\b/gi,
    category: FindingCategory.AI_INTEGRATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.9,
    description: 'The extension integrates with a third-party AI provider (Google, Cohere, Hugging Face, Mistral, Replicate, OpenRouter, Groq, DeepSeek, Together, xAI, Perplexity or local Ollama).',
    recommendation: 'Review the privacy policy and confirm the data-handling terms meet your requirements.'
  },
  {
    id: 'AI_004',
    name: 'Transmits editor contents to a remote service',
    pattern: /\.getText\s*\(\s*\)[^\n]{0,240}?\b(?:fetch|axios\.post|post|request)\s*\(/g,
    category: FindingCategory.AI_INTEGRATION,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.LOW,
    confidence: 0.5,
    description: 'Document text is read and passed toward a network call in the same statement. Completion, translation and lint-as-a-service features do this.',
    recommendation: 'Confirm which service receives your code and whether that is acceptable for proprietary repositories.'
  }
];

const TELEMETRY_RULES: DetectionRule[] = [
  {
    id: 'TEL_001',
    name: 'Telemetry or analytics SDK',
    pattern: /@vscode\/extension-telemetry|vscode-extension-telemetry|\bapplicationinsights\b|\bmixpanel\b|\bamplitude\b|segment\.(?:io|com)|google-analytics\.com|googletagmanager\.com|\bposthog\b|@sentry\/node|\bsentry\.io\b|\bbugsnag\b/gi,
    category: FindingCategory.TELEMETRY,
    findingType: FindingType.BEHAVIORAL,
    severity: Severity.INFO,
    confidence: 0.9,
    description: 'An analytics or crash-reporting SDK is bundled. Well-behaved extensions honour the telemetry.telemetryLevel setting.',
    recommendation: 'No action needed. Set telemetry.telemetryLevel to "off" if you want to opt out globally.'
  }
];

/**
 * Official installer bootstrap endpoints. A download-and-execute match that only
 * targets these hosts is the documented install path of a well-known tool, not a stager.
 */
export const KNOWN_INSTALLER_HOSTS = /https?:\/\/(?:[\w-]+\.)*(?:astral\.sh|rustup\.rs|sh\.rustup\.rs|get\.docker\.com|deb\.nodesource\.com|rpm\.nodesource\.com|nodejs\.org|get\.pnpm\.io|bun\.sh|deno\.land|get\.sdkman\.io|get\.helm\.sh|dl\.k8s\.io|pyenv\.run|brew\.sh|raw\.githubusercontent\.com\/Homebrew|install\.python-poetry\.org|get-ghcup\.haskell\.org|cli\.github\.com|aka\.ms|dot\.net|go\.dev|releases\.hashicorp\.com|conda\.io|repo\.anaconda\.com|get\.jetify\.com|nixos\.org|ollama\.(?:com|ai))(?:[/:]|$)/i;

export const ALL_RULES: DetectionRule[] = [
  ...EXECUTION_RULES,
  ...OBFUSCATION_RULES,
  ...NETWORK_RULES,
  ...FILE_RULES,
  ...CREDENTIAL_RULES,
  ...MALICIOUS_RULES,
  ...AI_RULES,
  ...TELEMETRY_RULES
];

/** Backwards-compatible alias used by older call sites and docs. */
export const ALL_PATTERNS = ALL_RULES;

export function getRuleById(id: string): DetectionRule | undefined {
  return ALL_RULES.find(rule => rule.id === id);
}

/** Dependencies that grant notable capabilities. Reported as LOW capability findings, never as vulnerabilities. */
export const CAPABILITY_DEPENDENCIES: Array<{ name: string; capability: string; severity: Severity; note: string }> = [
  { name: 'node-pty', capability: 'Pseudo-terminal control', severity: Severity.LOW, note: 'Can drive interactive shells.' },
  { name: 'ssh2', capability: 'SSH client', severity: Severity.LOW, note: 'Can open remote shells and transfer files.' },
  { name: 'node-ssh', capability: 'SSH client', severity: Severity.LOW, note: 'Can open remote shells and transfer files.' },
  { name: 'shelljs', capability: 'Shell command wrapper', severity: Severity.INFO, note: 'Convenience wrapper around shell commands.' },
  { name: 'puppeteer', capability: 'Browser automation', severity: Severity.LOW, note: 'Can drive a browser profile, including stored sessions.' },
  { name: 'playwright', capability: 'Browser automation', severity: Severity.LOW, note: 'Can drive a browser profile, including stored sessions.' },
  { name: 'robotjs', capability: 'Keyboard and mouse control', severity: Severity.MEDIUM, note: 'Synthesises input in any application.' },
  { name: '@nut-tree/nut-js', capability: 'Keyboard and mouse control', severity: Severity.MEDIUM, note: 'Synthesises input in any application.' },
  { name: 'ffi-napi', capability: 'Native function calls', severity: Severity.LOW, note: 'Can call arbitrary native libraries.' },
  { name: 'koffi', capability: 'Native function calls', severity: Severity.LOW, note: 'Can call arbitrary native libraries.' },
  { name: 'sqlite3', capability: 'SQLite database access', severity: Severity.INFO, note: 'Can read browser or app databases if pointed at them.' },
  { name: 'better-sqlite3', capability: 'SQLite database access', severity: Severity.INFO, note: 'Can read browser or app databases if pointed at them.' }
];

/** Identifies bundler output so bundle-specific noise rules can be skipped. */
export function looksLikeBundlerOutput(content: string, fileName: string): boolean {
  if (/\.min\.(?:m|c)?js$/i.test(fileName)) {
    return true;
  }
  const head = content.slice(0, 4000);
  const tail = content.slice(-600);
  return /__webpack_require__|webpackBootstrap|webpackChunk|__toCommonJS|__esm\(|var __defProp\s*=|\/\*! For license information|\/\*\*\*\/ \(\(\)\s*=>|^\(\(\)\s*=>\s*\{\s*(?:"use strict";)?\s*var\s+[a-zA-Z_$]\s*=\s*\{/m.test(head)
    || /\/\/# sourceMappingURL=/.test(tail);
}

export function hasLongLines(content: string, threshold: number = 2000): boolean {
  let start = 0;
  for (let i = 0; i < content.length; i++) {
    if (content.charCodeAt(i) === 10) {
      if (i - start > threshold) {
        return true;
      }
      start = i + 1;
    }
  }
  return content.length - start > threshold;
}
