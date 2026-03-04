# VSCode Security Auditor

A comprehensive security scanner and monitoring solution for Visual Studio Code extensions. This extension identifies malicious, unsafe, or high-risk VSCode extensions to protect your development environment, source code, credentials, and intellectual property.

## 🔒 Overview

VSCode extensions operate with significant access to your workspace, files, credentials, and system resources. Most security tools lack visibility into extension behavior, creating a growing attack surface in development environments. VSCode Security Auditor provides enterprise-grade security monitoring and governance for your extensions.

## ✨ Features

### 🔍 Extension Discovery & Enumeration
- Automatically detect all installed extensions
- Collect comprehensive metadata about each extension
- Track installation history and sources
- Monitor extension capabilities and permissions

### 🛡️ Static Code Analysis
- Scan extension code for malicious patterns
- Detect obfuscated or suspicious code
- Identify unsafe API usage
- Analyze dependencies for vulnerabilities
- Detect suspicious network endpoints
- Identify credential access patterns

### 📊 Risk Scoring & Assessment
- Calculate comprehensive risk scores (0-100)
- Classify extensions by risk level (Safe, Low, Medium, High, Critical)
- Provide explainable risk analysis
- Generate detailed security findings with recommendations

### 👁️ Runtime Behavioral Monitoring
- Monitor file system activity
- Track network communications
- Detect abnormal extension behavior
- Alert on suspicious patterns
- Monitor credential access attempts

### 🤖 AI Extension Monitoring
- Detect code transmission to AI services
- Monitor OpenAI, Anthropic, and other AI platforms
- Identify potential data exfiltration to AI endpoints
- Track prompt injection attempts

### 📈 Reporting & Visibility
- Generate comprehensive audit reports
- Export reports in JSON, Markdown, or HTML formats
- Generate and export a one-page executive security view in Markdown
- View detailed security findings
- Track findings by severity and category
- Executive summary generation

### 🔐 Policy Enforcement & Governance
- Maintain allow/block lists for extensions
- Configure risk-based policies
- Automated policy enforcement
- Centralized security governance
- Bulk policy management

## 🚀 Getting Started

### Installation

1. Open VSCode
2. Go to Extensions (Ctrl+Shift+X)
3. Search for "VSCode Security Auditor"
4. Click Install

### Quick Start

1. After installation, the extension activates automatically
2. Open the **Security Auditor** view in the Explorer sidebar
3. Click "Scan All Extensions" or run the command:
   - Press `Ctrl+Shift+P` (Windows/Linux) or `Cmd+Shift+P` (Mac)
   - Type "Security Auditor: Scan All Extensions"
4. Review the results in the Security Auditor panel

## 📋 Commands

Access all commands via Command Palette (`Ctrl+Shift+P` or `Cmd+Shift+P`):

- **Security Auditor: Scan All Extensions** - Scan all installed extensions
- **Security Auditor: Scan Specific Extension** - Scan a single extension
- **Security Auditor: Open Dashboard** - Focus the Security Auditor sidebar UI
- **Security Auditor: Show Security Report** - View comprehensive security report
- **Security Auditor: Show Executive View** - Open one-page executive security summary
- **Security Auditor: Export Report** - Export report in multiple formats
- **Security Auditor: Export Executive View** - Save one-page executive security summary as Markdown
- **Security Auditor: Refresh Extension List** - Refresh the extension list
- **Security Auditor: View Extension Details** - View detailed security analysis
- **Security Auditor: Block Extension** - Add extension to blocklist
- **Security Auditor: Allow Extension** - Add extension to allowlist
- **Security Auditor: Manage Allowlist** - View current allowlisted extensions and add/remove entries interactively
- **Security Auditor: Manage Blocklist** - View current blocklisted extensions and add/remove entries interactively
- **Security Auditor: How Scanning Works** - Explain CVEs vs vulnerabilities vs over-privileged findings
- **Security Auditor: Verify Settings Effectiveness** - Open a runtime evidence report proving settings behavior from the latest scan
- **Security Auditor: Open Settings** - Open Security Auditor settings

## 🧭 What the Scanner Checks

Security Auditor classifies findings into four clear types:

- **Known CVEs**: Dependency version matches a known vulnerable range with a CVE identifier.
- **Vulnerabilities**: Risky dependency/security issues that may not have a CVE identifier.
- **Over-Privileged**: Broad capabilities (for example always-active extension, terminal/debugger access).
- **Behavioral/Suspicious Patterns**: Obfuscation, suspicious execution, credential access, or potential exfiltration indicators.

### Trusted Vendor Handling

- Extensions from trusted vendors and built-in extensions receive a trust adjustment to reduce false positives.
- Trusted status does **not** suppress known CVE findings.
- Risk score remains a prioritization signal; findings should be reviewed in context.

## 🔄 Live Intelligence (How Data Stays Current)

- **Live CVEs:** During each scan, dependency versions are checked against live OSV advisories.
- **Community Signals:** During each scan, Marketplace and (optionally) GitHub metadata are refreshed.
- **Version Freshness:** Installed extension version is compared with latest Marketplace version when available.
- **Built-in Extensions:** Some built-in VS Code components may not have Marketplace listings; this is expected.
- **Important:** Community and popularity signals are supporting context, not proof of safety.

## ⚙️ Configuration

Configure the extension via VSCode settings (`File > Preferences > Settings` or `Ctrl+,`):

### General Settings

```json
{
  // Auto-scan extensions on VSCode startup
  "securityAuditor.autoScanOnStartup": true,
  
  // Scan interval in milliseconds (default: 1 hour)
  "securityAuditor.scanInterval": 3600000,
  
  // Minimum risk level to trigger alerts
  "securityAuditor.riskThreshold": "medium",
  
  // Show notifications for high-risk extensions
  "securityAuditor.alertOnHighRisk": true,

  // Trusted vendor sensitivity: strict | normal | lenient
  "securityAuditor.trustedVendorSensitivity": "normal"
}
```

### Monitoring Settings

```json
{
  // Enable runtime behavioral monitoring
  "securityAuditor.enableRuntimeMonitoring": true,
  
  // Monitor AI-powered extensions
  "securityAuditor.enableAIMonitoring": true,

  // Query OSV.dev for live dependency CVEs
  "securityAuditor.enableLiveCveChecks": true,

  // Query VS Code Marketplace for community trust signals
  "securityAuditor.enableOnlineReputation": true,

  // Include GitHub repository activity signal when repository URL is available
  "securityAuditor.enableGitHubReputation": true
}
```

### Policy Settings

```json
{
  // Explicitly allowed extensions (bypass scanning)
  "securityAuditor.allowedExtensions": [
    "ms-vscode.cpptools",
    "ms-python.python"
  ],
  
  // Blocked extensions
  "securityAuditor.blockedExtensions": [
    "suspicious-publisher.extension-id"
  ]
}
```

## 🎯 Risk Levels

Extensions are classified into five risk levels:

Risk levels are based on finding drivers (for example CVEs, over-privileged permissions, vulnerabilities, and behavioral indicators), not only a single severity label.

| Risk Level | Score Range | Description |
|------------|-------------|-------------|
| 🛡️ **SAFE** | 0-19 | No significant security concerns |
| 🟢 **LOW** | 20-39 | Minor concerns, generally safe |
| 🟡 **MEDIUM** | 40-59 | Moderate concerns, review recommended |
| 🟠 **HIGH** | 60-79 | Significant concerns, careful review required |
| 🔴 **CRITICAL** | 80-100 | Severe security risks, immediate action required |

## 🔍 Detection Categories

The scanner detects security issues across multiple categories:

### 🎭 Obfuscation
- Base64 encoding/decoding
- Hex-encoded strings
- Dynamic code evaluation (`eval`, `Function`)
- String obfuscation techniques
- Minified or packed code

### 🌐 Network Activity
- HTTP/HTTPS requests
- WebSocket connections
- Communication with paste sites
- Hardcoded IP addresses
- Suspicious endpoints

### 📁 File Access
- File system operations
- Access to sensitive directories (`.ssh`, `.aws`, credentials)
- Home directory access
- Unusual file permissions

### ⚙️ Code Execution
- Command execution
- Shell access
- Process spawning
- Dynamic script loading

### 🔑 Credential Access
- Environment variable access
- VSCode secret storage
- Keychain/credential manager access
- API keys and tokens

### 🤖 AI Integration
- OpenAI API usage
- Code transmission patterns
- Third-party AI services
- Data sharing with AI platforms

### ⚠️ Malicious Patterns
- Cryptocurrency mining
- Reverse shells/backdoors
- Data exfiltration patterns
- Known malware signatures

### 📡 Telemetry
- Analytics tracking
- Telemetry reporters
- Usage data collection

## 📊 Understanding Findings

Each security finding includes:

- **Severity**: Critical, High, Medium, Low, or Info
- **Category**: The type of security concern
- **Description**: What was detected
- **Evidence**: Specific code or patterns found
- **Location**: File and line number (when applicable)
- **Confidence**: How likely this is a real issue (0-100%)
- **Recommendation**: Suggested actions

## 🛠️ Use Cases

### For Developers
- Audit your personal extensions before using them
- Identify extensions that may access your credentials
- Monitor which extensions communicate with external services
- Ensure compliance with company security policies

### For Security Teams
- Establish centralized extension governance
- Monitor extension usage across development teams
- Enforce security policies
- Generate compliance reports
- Detect rogue or malicious extensions

### For Organizations
- Maintain approved extension lists
- Block high-risk extensions automatically
- Monitor AI-powered coding assistants
- Audit extension permissions and capabilities
- Generate executive security reports

## 📖 Best Practices

### Regular Scanning
- Enable auto-scan on startup
- Perform manual scans after installing new extensions
- Review findings weekly

### Policy Management
- Maintain an allowlist of vetted extensions
- Block extensions with critical risk levels
- Review and update policies regularly

### Risk Assessment
- Investigate all Critical and High-risk findings
- Understand why an extension needs specific permissions
- Look for alternative extensions with better security

### Monitoring
- Enable runtime monitoring for production use
- Review anomaly detection alerts
- Track changes in extension risk scores

## 🔬 Technical Details

### Scanning Methodology

1. **Discovery Phase**: Enumerate all installed extensions and collect metadata
2. **Static Analysis**: Scan extension code for suspicious patterns using regex and AST analysis
3. **Dependency Analysis**: Check for known vulnerable or suspicious dependencies
4. **Risk Calculation**: Calculate risk score based on findings, confidence, and extension characteristics
5. **Policy Evaluation**: Check against allow/block lists and risk thresholds
6. **Reporting**: Generate detailed findings with context and recommendations

### Risk Scoring Algorithm

Risk scores are calculated using:
- **Finding Severity**: Critical (25 pts), High (15 pts), Medium (8 pts), Low (3 pts)
- **Confidence Multiplier**: Each finding's confidence score (0-1)
- **Category Bonuses**: Multiple high-risk findings in the same category
- **Combination Penalties**: Certain finding combinations (e.g., network + file access)
- **Extension Characteristics**: Publisher reputation, builtin status, version

### Performance Considerations

- Static scanning is performed in the background
- Runtime monitoring has minimal performance impact (<1% CPU)
- Large extensions may take longer to scan
- Results are cached to avoid redundant scans

## ⚠️ Limitations

- Cannot detect all types of malicious behavior
- Some legitimate extensions may trigger false positives
- Obfuscated code may evade detection
- Runtime monitoring cannot capture all events
- Cannot prevent extensions from executing (only alert/recommend)

## 🐛 Troubleshooting

### Scan Takes Too Long
- Large extensions with many files take longer
- Check if you have many extensions installed
- Consider excluding builtin extensions from scans

### False Positives
- Some legitimate uses trigger security patterns
- Use the allowlist for trusted extensions
- Review the specific finding context

### Extension Not Detected
- Ensure the extension is installed and enabled
- Try refreshing the extension list
- Check VSCode's extension manager

## 🤝 Contributing

This extension is designed for enterprise security monitoring. For issues, feature requests, or contributions, please refer to the project repository.

## 📄 License

See LICENSE file for details.

## 🔗 Resources

- [VSCode Extension Security Best Practices](https://code.visualstudio.com/api/references/extension-manifest)
- [OWASP Secure Coding Practices](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/)
- [CWE - Common Weakness Enumeration](https://cwe.mitre.org/)

## 📞 Support

For support, security concerns, or feature requests, contact your security team or administrator.

---

**⚠️ Important**: This tool aids in identifying security risks but does not guarantee complete protection. Always exercise caution when installing extensions and follow your organization's security policies.
