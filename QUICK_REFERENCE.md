# Quick Reference Guide

## 🚀 Quick Start

### Install and Scan
1. Install "VSCode Security Auditor" from Extensions marketplace
2. Press `Ctrl+Shift+P` → "Security Auditor: Scan All Extensions"
3. View results in Security Auditor panel (Explorer sidebar)

### View Details
- Click any extension in the Security Auditor panel
- Or: `Ctrl+Shift+P` → "Security Auditor: View Extension Details"

## 📊 Risk Levels

| Icon | Level | Score | Meaning |
|------|-------|-------|---------|
| 🛡️ | SAFE | 0-19 | No concerns |
| 🟢 | LOW | 20-39 | Minor concerns |
| 🟡 | MEDIUM | 40-59 | Review needed |
| 🟠 | HIGH | 60-79 | Careful review |
| 🔴 | CRITICAL | 80-100 | Take action now |

## ⌨️ Commands

| Command | Shortcut | Description |
|---------|----------|-------------|
| Scan All Extensions | - | Scan all installed extensions |
| Scan Specific Extension | - | Scan one extension |
| Show Security Report | - | View comprehensive report |
| Export Report | - | Save report to file |
| View Extension Details | Click in panel | See detailed findings |
| Block Extension | Right-click | Add to blocklist |
| Allow Extension | Right-click | Add to allowlist |
| Refresh Extension List | - | Update panel |
| Open Settings | - | Configure extension |

Access commands: `Ctrl+Shift+P` (Windows/Linux) or `Cmd+Shift+P` (Mac)

## 🔍 Finding Categories

- **Obfuscation**: Hidden or encoded code
- **Network Activity**: External communications
- **File Access**: File system operations
- **Code Execution**: Running commands
- **Credential Access**: Accessing secrets/passwords
- **AI Integration**: AI service usage
- **Malicious Pattern**: Known bad patterns
- **Telemetry**: Usage tracking
- **Permissions**: Excessive permissions
- **Unsafe Dependency**: Risky dependencies

## ⚙️ Key Settings

```json
{
  // Auto-scan on startup
  "securityAuditor.autoScanOnStartup": true,
  
  // Alert on high risk
  "securityAuditor.alertOnHighRisk": true,
  
  // Minimum risk for alerts
  "securityAuditor.riskThreshold": "medium",
  
  // Enable runtime monitoring
  "securityAuditor.enableRuntimeMonitoring": true,
  
  // Monitor AI extensions
  "securityAuditor.enableAIMonitoring": true,
  
  // Trusted extensions (skip scanning)
  "securityAuditor.allowedExtensions": [
    "ms-vscode.cpptools"
  ],
  
  // Blocked extensions
  "securityAuditor.blockedExtensions": []
}
```

Open settings: `File > Preferences > Settings` → Search "Security Auditor"

## 📋 Common Workflows

### After Installing New Extension
```
1. Install extension
2. Scan All Extensions (or Scan Specific Extension)
3. Review findings
4. Decide: Keep, Allow, Block, or Uninstall
```

### Weekly Security Audit
```
1. Scan All Extensions
2. Review HIGH/CRITICAL findings
3. Investigate new findings
4. Update allowlist/blocklist
5. Generate and archive report
```

### Investigating Suspicious Behavior
```
1. Enable Runtime Monitoring (settings)
2. Scan All Extensions
3. Sort by risk (automatic in panel)
4. Review CRITICAL/HIGH extensions
5. Check runtime events
6. Take action: Block or Uninstall
```

### Team Extension Approval
```
1. Create allowlist of approved extensions
2. Share .vscode/settings.json in repository
3. Team members scan extensions
4. Flag non-approved high-risk extensions
5. Review and approve/reject
```

## 🎯 Decision Matrix

| Risk | Known Publisher | Unknown Publisher |
|------|----------------|-------------------|
| SAFE/LOW | ✅ Use | ✅ Use with caution |
| MEDIUM | ✅ Use, monitor | ⚠️ Review carefully |
| HIGH | ⚠️ Review | ⚠️ Avoid |
| CRITICAL | 🛑 Investigate | 🛑 Don't use |

### Trusted Publishers
- `ms-*` (Microsoft)
- `github.*` (GitHub)
- `redhat.*` (Red Hat)
- Major companies with reputation

## 🚨 Red Flags

Watch out for:
- ☠️ Critical risk score (80+)
- ☠️ Credential access + network activity
- ☠️ Obfuscated code + external connections
- ☠️ Unknown publisher + suspicious patterns
- ☠️ Access to `.ssh`, `.aws`, credentials
- ☠️ Cryptocurrency mining patterns
- ☠️ Reverse shell or backdoor patterns

## 📤 Export Formats

### JSON
- Machine-readable
- For automation/scripts
- Integration with other tools

### Markdown
- Human-readable
- For documentation
- GitHub/GitLab wikis

### HTML
- Formatted with styling
- For presentations
- Email reports

## 🔧 Troubleshooting

| Problem | Solution |
|---------|----------|
| Scan too slow | Normal for many/large extensions |
| False positives | Review context, add to allowlist |
| Extension not detected | Refresh list or reload window |
| Settings not saving | Check JSON syntax, reload window |
| Can't block extension | Manual disable still required |

## 💡 Best Practices

### ✅ DO
- Scan before installing extensions
- Review high-risk extensions immediately
- Use allowlist for trusted extensions
- Keep extensions updated
- Remove unused extensions
- Enable auto-scan on startup
- Generate regular reports

### ❌ DON'T
- Ignore critical warnings
- Install from unknown publishers without review
- Disable security monitoring unnecessarily
- Trust extensions blindly
- Share credentials through extensions
- Install extensions you don't need

## 📚 Documentation

- **README.md**: Overview and features
- **Docs/USER_GUIDE.md**: Comprehensive user guide
- **Docs/USAGE_EXAMPLES.md**: Real-world scenarios
- **Docs/ARCHITECTURE.md**: Technical details
- **Docs/DEVELOPMENT.md**: For developers
- **INSTALL.md**: Installation and build
- **release-notes/CHANGELOG.md**: Version history

## 🆘 Support

1. Review documentation (above)
2. Check troubleshooting section
3. Review existing issues
4. Contact your security team (enterprise)

## ⚡ Keyboard Shortcuts

| Action | Windows/Linux | Mac |
|--------|--------------|-----|
| Command Palette | `Ctrl+Shift+P` | `Cmd+Shift+P` |
| Settings | `Ctrl+,` | `Cmd+,` |
| Extensions Panel | `Ctrl+Shift+X` | `Cmd+Shift+X` |
| Explorer Panel | `Ctrl+Shift+E` | `Cmd+Shift+E` |

## 🎓 Understanding Findings

### Severity Levels
1. **Critical**: Severe risk, take immediate action
2. **High**: Significant risk, careful review required
3. **Medium**: Moderate risk, review recommended
4. **Low**: Minor concern, awareness suggested
5. **Info**: Informational, no action needed

### Confidence Score
- **90-100%**: Very likely a real issue
- **70-89%**: Likely an issue
- **50-69%**: Possibly an issue
- **<50%**: May be false positive

## 🔄 Regular Maintenance

### Daily
- Review security alerts (if auto-scan enabled)

### Weekly
- Run full scan
- Review new high-risk findings

### Monthly
- Generate audit report
- Update allowlist/blocklist
- Review extension necessity
- Clean up unused extensions

### Quarterly
- Comprehensive security audit
- Team policy review
- Update security procedures
- Compliance reporting

---

**Quick Help**: Press `Ctrl+Shift+P` and type "Security Auditor" to see all commands

**Panel Location**: Explorer sidebar → Security Auditor (🔒 icon)

**Current Version**: 0.1.0
