/**
 * Detection patterns for identifying suspicious code and behaviors
 */

export interface DetectionPattern {
  id: string;
  name: string;
  pattern: RegExp;
  category: string;
  severity: string;
  description: string;
  confidence: number;
}

// Obfuscation patterns
export const OBFUSCATION_PATTERNS: DetectionPattern[] = [
  {
    id: 'OBFUS_001',
    name: 'Base64 Encoded Content',
    pattern: /atob\s*\(|Buffer\.from\s*\([^,]+,\s*['"]base64['"]\)|\.decode\s*\(\s*['"]base64['"]/gi,
    category: 'obfuscation',
    severity: 'medium',
    description: 'Base64 decoding detected - may be used to hide malicious code',
    confidence: 0.7
  },
  {
    id: 'OBFUS_002',
    name: 'Hex Encoded Strings',
    pattern: /\\x[0-9a-fA-F]{2}/g,
    category: 'obfuscation',
    severity: 'low',
    description: 'Hex-encoded strings detected',
    confidence: 0.5
  },
  {
    id: 'OBFUS_003',
    name: 'Eval Usage',
    pattern: /\beval\s*\(|new\s+Function\s*\(/gi,
    category: 'obfuscation',
    severity: 'high',
    description: 'Dynamic code evaluation detected - high risk for code injection',
    confidence: 0.9
  },
  {
    id: 'OBFUS_004',
    name: 'String Obfuscation',
    pattern: /String\.fromCharCode|\.charCodeAt|\.fromCodePoint/gi,
    category: 'obfuscation',
    severity: 'medium',
    description: 'String obfuscation techniques detected',
    confidence: 0.6
  }
];

// Network activity patterns
export const NETWORK_PATTERNS: DetectionPattern[] = [
  {
    id: 'NET_001',
    name: 'HTTP Request',
    pattern: /https?\s*\.\s*request|fetch\s*\(|axios\.|XMLHttpRequest|\.get\(|\.post\(/gi,
    category: 'network-activity',
    severity: 'medium',
    description: 'HTTP requests to external servers detected',
    confidence: 0.8
  },
  {
    id: 'NET_002',
    name: 'Suspicious Endpoints',
    pattern: /pastebin\.com|hastebin\.com|dpaste\.|ix\.io|termbin\.com/gi,
    category: 'network-activity',
    severity: 'high',
    description: 'Communication with paste sites - potential data exfiltration',
    confidence: 0.9
  },
  {
    id: 'NET_003',
    name: 'Websocket Connection',
    pattern: /new\s+WebSocket\s*\(|ws:\/\/|wss:\/\//gi,
    category: 'network-activity',
    severity: 'medium',
    description: 'WebSocket connections detected',
    confidence: 0.7
  },
  {
    id: 'NET_004',
    name: 'IP Address Hardcoded',
    pattern: /(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)/g,
    category: 'network-activity',
    severity: 'high',
    description: 'Hardcoded IP addresses found - potential C2 communication',
    confidence: 0.8
  }
];

// File access patterns
export const FILE_ACCESS_PATTERNS: DetectionPattern[] = [
  {
    id: 'FILE_001',
    name: 'File System Write',
    pattern: /fs\.writeFile|fs\.writeFileSync|fs\.appendFile|\.createWriteStream/gi,
    category: 'file-access',
    severity: 'medium',
    description: 'File system write operations detected',
    confidence: 0.7
  },
  {
    id: 'FILE_002',
    name: 'Sensitive File Access',
    pattern: /\.ssh\/|\.aws\/|\.npmrc|\.gitconfig|\.env|credentials|secrets/gi,
    category: 'file-access',
    severity: 'critical',
    description: 'Access to sensitive files or directories detected',
    confidence: 0.95
  },
  {
    id: 'FILE_003',
    name: 'Home Directory Access',
    pattern: /process\.env\.HOME|os\.homedir\(\)|process\.env\.USERPROFILE/gi,
    category: 'file-access',
    severity: 'medium',
    description: 'Home directory access detected',
    confidence: 0.6
  }
];

// Code execution patterns
export const EXECUTION_PATTERNS: DetectionPattern[] = [
  {
    id: 'EXEC_001',
    name: 'Command Execution',
    pattern: /child_process\.exec|child_process\.spawn|\.execSync|\.spawnSync/gi,
    category: 'code-execution',
    severity: 'high',
    description: 'System command execution detected',
    confidence: 0.85
  },
  {
    id: 'EXEC_002',
    name: 'Shell Access',
    pattern: /\/bin\/sh|\/bin\/bash|cmd\.exe|powershell\.exe/gi,
    category: 'code-execution',
    severity: 'high',
    description: 'Direct shell access detected',
    confidence: 0.9
  }
];

// Credential access patterns
export const CREDENTIAL_PATTERNS: DetectionPattern[] = [
  {
    id: 'CRED_001',
    name: 'Environment Variable Access',
    pattern: /process\.env\.(API_KEY|SECRET|TOKEN|PASSWORD|AUTH)/gi,
    category: 'credential-access',
    severity: 'high',
    description: 'Access to sensitive environment variables',
    confidence: 0.85
  },
  {
    id: 'CRED_002',
    name: 'VSCode Secret Storage',
    pattern: /secrets\.get|secrets\.store|getPassword|setPassword/gi,
    category: 'credential-access',
    severity: 'high',
    description: 'Access to VSCode secret storage',
    confidence: 0.9
  },
  {
    id: 'CRED_003',
    name: 'Keychain Access',
    pattern: /keytar|keychain|credential-manager/gi,
    category: 'credential-access',
    severity: 'high',
    description: 'System keychain or credential manager access',
    confidence: 0.85
  }
];

// AI integration patterns
export const AI_PATTERNS: DetectionPattern[] = [
  {
    id: 'AI_001',
    name: 'OpenAI API',
    pattern: /openai\.com\/api|api\.openai\.com|chatgpt/gi,
    category: 'ai-integration',
    severity: 'medium',
    description: 'OpenAI API integration detected',
    confidence: 0.9
  },
  {
    id: 'AI_002',
    name: 'Code Transmission',
    pattern: /getText|document\.getText|selection\.text.*\.(post|send)/gi,
    category: 'ai-integration',
    severity: 'high',
    description: 'Code or document text transmission detected',
    confidence: 0.75
  },
  {
    id: 'AI_003',
    name: 'AI Services',
    pattern: /anthropic\.com|cohere\.ai|huggingface\.co|replicate\.com/gi,
    category: 'ai-integration',
    severity: 'medium',
    description: 'AI service integration detected',
    confidence: 0.9
  }
];

// Malicious patterns
export const MALICIOUS_PATTERNS: DetectionPattern[] = [
  {
    id: 'MAL_001',
    name: 'Cryptocurrency Mining',
    pattern: /cryptonight|xmrig|monero|coinhive|stratum\+tcp/gi,
    category: 'malicious-pattern',
    severity: 'critical',
    description: 'Cryptocurrency mining code detected',
    confidence: 0.95
  },
  {
    id: 'MAL_002',
    name: 'Reverse Shell',
    pattern: /\breverse[\s._-]?shell\b|net\.createConnection\s*\([^)]*\)\s*\.\s*pipe\s*\([^)]*(?:\/bin\/sh|\/bin\/bash|cmd\.exe|powershell\.exe)/gi,
    category: 'malicious-pattern',
    severity: 'critical',
    description: 'Potential reverse-shell behavior pattern detected',
    confidence: 0.98
  },
  {
    id: 'MAL_003',
    name: 'Data Exfiltration',
    pattern: /\.zip.*upload|compress.*send|archive.*post/gi,
    category: 'malicious-pattern',
    severity: 'critical',
    description: 'Potential data exfiltration pattern detected',
    confidence: 0.8
  }
];

// Telemetry patterns
export const TELEMETRY_PATTERNS: DetectionPattern[] = [
  {
    id: 'TEL_001',
    name: 'Analytics Tracking',
    pattern: /google-analytics|mixpanel|segment\.com|amplitude/gi,
    category: 'telemetry',
    severity: 'low',
    description: 'Analytics or tracking services detected',
    confidence: 0.9
  },
  {
    id: 'TEL_002',
    name: 'Telemetry Reporter',
    pattern: /TelemetryReporter|telemetry.*send|trackEvent/gi,
    category: 'telemetry',
    severity: 'low',
    description: 'Telemetry reporting detected',
    confidence: 0.85
  }
];

export const ALL_PATTERNS: DetectionPattern[] = [
  ...OBFUSCATION_PATTERNS,
  ...NETWORK_PATTERNS,
  ...FILE_ACCESS_PATTERNS,
  ...EXECUTION_PATTERNS,
  ...CREDENTIAL_PATTERNS,
  ...AI_PATTERNS,
  ...MALICIOUS_PATTERNS,
  ...TELEMETRY_PATTERNS
];

// Suspicious package dependencies
export const SUSPICIOUS_DEPENDENCIES = [
  'eval',
  'node-pty',
  'shelljs',
  'child-process-promise',
  'node-ssh',
  'ssh2'
];

// Known malicious publishers (example list - should be maintained and updated)
export const KNOWN_MALICIOUS_PUBLISHERS = [
  // This should be populated with known malicious publishers
];

// Suspicious permissions combinations
export const SUSPICIOUS_PERMISSION_COMBINATIONS = [
  ['workspace.fs', 'network', 'secrets'],
  ['terminal', 'network', 'clipboard']
];
