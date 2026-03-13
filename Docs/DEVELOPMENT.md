# Development Guide - BEYLIM VSC Scanner

## 0.3.4 Developer Update

- `src/extension.ts`: New `buildExtensionDetailDocument()` function generates a complete custom HTML technical breakdown for the extension detail webview (risk ring, severity chips, community intelligence cards, finding groups). The old markdown-based content generation was removed.
- `src/ui/dashboardView.ts`: Added `localResourceRoots` for the `media/` folder and renders the extension logo via `asWebviewUri` in the dashboard hero section.
- `src/services/riskAnalyzer.ts`: `extractGitHubUrl()` now normalises URLs (strips `.git`, trailing slashes) and validates against a strict `github.com/:owner/:repo` pattern before API calls. Invalid URLs produce finding `REP_010`.
- `package.json`: Extension icon updated to `media/Beylim SVG logo.png`.

## 0.3.0 Developer Update

This version introduces several internal workflow and architecture changes that affect development and debugging:

- `src/ui/dashboardView.ts`: dashboard webview + Reports Center interactions (history/search/filter/archive/delete).
- `src/ui/treeGrouping.ts`: policy-aware grouping helper used by the tree provider.
- `src/utils/suppressions.ts`: timed false-positive suppression model, parsing, and cleanup.
- `src/tests/treeGrouping.test.ts`: policy grouping regression coverage.
- `src/extension.ts`: scan lock recovery, trend snapshot persistence, on-demand detail scans, non-blocking policy popups.
- `src/services/staticScanner.ts`: incremental cache TTL and suppression-aware scan output.
- `src/services/riskAnalyzer.ts`: explainable weighted risk contribution breakdown.

When extending scanner behavior, validate all three surfaces together:

1. Tree experience (`SecurityTreeViewProvider` + grouping helpers)
2. Dashboard webview actions (`DashboardViewProvider`)
3. Report outputs (`ReportGeneratorService`)

## Setup Development Environment

### Prerequisites

- Node.js (v16 or higher)
- npm or yarn
- Visual Studio Code (latest version)
- Git

### Initial Setup

1. **Clone the repository**:
```bash
git clone <repository-url>
cd vscode-security-auditor
```

2. **Install dependencies**:
```bash
npm install
```

3. **Compile the extension**:
```bash
npm run compile
```

4. **Watch mode** (for development):
```bash
npm run watch
```

## Project Structure

```
BEYLIM VSC Scanner Extension/
├── .vscode/
│   ├── launch.json          # Debug configurations
│   ├── tasks.json           # Build tasks
│   └── extensions.json      # Recommended extensions
├── Docs/
│   ├── ARCHITECTURE.md      # Technical architecture
│   └── DEVELOPMENT.md       # This file
├── src/
│   ├── config/
│   │   └── policyManager.ts # Policy enforcement
│   ├── services/
│   │   ├── extensionDiscovery.ts  # Extension enumeration
│   │   ├── staticScanner.ts       # Static code analysis
│   │   ├── riskAnalyzer.ts        # Risk scoring
│   │   ├── runtimeMonitor.ts      # Runtime monitoring
│   │   └── reportGenerator.ts     # Report generation
│   ├── ui/
│   │   ├── commandPalette.ts        # Command palette helpers
│   │   ├── dashboardView.ts         # Dashboard webview provider
│   │   ├── securityTreeView.ts      # Tree view provider
│   │   └── treeGrouping.ts          # Policy-aware grouping
│   ├── utils/
│   │   ├── findingType.ts           # Finding type utilities
│   │   ├── http.ts                  # HTTP helpers
│   │   ├── patterns.ts              # Detection patterns
│   │   ├── suppressions.ts          # Timed suppression model
│   │   └── trustProfiles.ts         # Trust profile definitions
│   ├── tests/
│   │   ├── findingType.test.ts       # Finding type resolution tests
│   │   ├── httpValidation.test.ts    # URL validation / SSRF tests
│   │   ├── reportGenerator.test.ts   # Report generation tests
│   │   ├── riskAnalyzer.test.ts      # Risk scoring tests
│   │   ├── suppressions.test.ts      # Suppression model tests
│   │   └── treeGrouping.test.ts      # Policy grouping tests
│   ├── extension.ts                 # Main entry point
│   └── types.ts                     # TypeScript type definitions
├── out/                     # Compiled JavaScript (generated)
├── node_modules/            # Dependencies (generated)
├── .eslintrc.json          # ESLint configuration
├── .gitignore              # Git ignore rules
├── .vscodeignore           # Extension packaging exclusions
├── release-notes/          # Release documentation
│   ├── CHANGELOG.md        # Version history
│   ├── BSA Release Notes V0.2.md
│   ├── BSA Release Notes V0.3.md
│   ├── BSA Release Notes V0.3.1.md
│   ├── BSA Release Notes V0.3.3.md
│   └── BSA Release Notes V0.3.4.md  # Latest
├── package.json            # Extension manifest
├── README.md               # User documentation
└── tsconfig.json           # TypeScript configuration
```

## Development Workflow

### Running the Extension

1. Open the project in VSCode
2. Press `F5` or go to `Run > Start Debugging`
3. A new VSCode window will open with the extension loaded
4. Test commands from the Command Palette (`Ctrl+Shift+P`)

### Debugging

**Set Breakpoints**:
- Click in the gutter to the left of line numbers
- Breakpoints pause execution

**Debug Console**:
- View variable values
- Execute expressions
- View call stack

**Watch Variables**:
- Add variables to Watch panel
- See real-time value changes

### Making Changes

1. **Edit source files** in `src/`
2. **Save files** - watch mode will auto-compile
3. **Reload extension** in debug window:
   - Press `Ctrl+R` (Windows/Linux)
   - Press `Cmd+R` (Mac)
   - Or click the reload button in debug toolbar

## Key Development Tasks

### Adding a New Detection Pattern

1. **Edit** `src/utils/patterns.ts`
2. **Add pattern** to appropriate array:

```typescript
export const CUSTOM_PATTERNS: DetectionPattern[] = [
  {
    id: 'CUSTOM_001',
    name: 'My Detection Pattern',
    pattern: /suspicious.*pattern/gi,
    category: 'malicious-pattern',
    severity: 'high',
    description: 'Detects suspicious patterns',
    confidence: 0.85
  }
];
```

3. **Add to ALL_PATTERNS**:
```typescript
export const ALL_PATTERNS: DetectionPattern[] = [
  ...OBFUSCATION_PATTERNS,
  ...NETWORK_PATTERNS,
  // ... other patterns
  ...CUSTOM_PATTERNS  // Add your patterns
];
```

4. **Test the pattern** by scanning an extension that should match

### Adding a New Service Method

1. **Edit service file** in `src/services/`
2. **Add method**:

```typescript
export class StaticScannerService {
  // Existing methods...

  /**
   * Your new method
   */
  public async myNewScanFunction(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];
    
    // Implementation here
    
    return findings;
  }
}
```

3. **Call from** `extension.ts` or another service

### Adding a New Command

1. **Add command to** `package.json`:

```json
{
  "contributes": {
    "commands": [
      {
        "command": "vscode-security-auditor.myNewCommand",
        "title": "BEYLIM VSC Scanner: My New Command"
      }
    ]
  }
}
```

2. **Register handler in** `src/extension.ts`:

```typescript
function registerCommands(context: vscode.ExtensionContext) {
  // Existing commands...

  context.subscriptions.push(
    vscode.commands.registerCommand('vscode-security-auditor.myNewCommand', async () => {
      await myNewCommandHandler();
    })
  );
}

async function myNewCommandHandler(): Promise<void> {
  // Implementation
}
```

### Adding a Configuration Option

1. **Add to** `package.json`:

```json
{
  "contributes": {
    "configuration": {
      "properties": {
        "securityAuditor.myNewSetting": {
          "type": "boolean",
          "default": true,
          "description": "Description of my setting"
        }
      }
    }
  }
}
```

2. **Access in code**:

```typescript
const config = vscode.workspace.getConfiguration('securityAuditor');
const mySetting = config.get<boolean>('myNewSetting');
```

### Modifying Risk Calculation

Edit `src/services/riskAnalyzer.ts`:

```typescript
private getSeverityScore(severity: Severity): number {
  switch (severity) {
    case Severity.CRITICAL:
      return 30;  // Increase from 25
    // ... adjust other values
  }
}
```

### Adding Export Format

Edit `src/services/reportGenerator.ts`:

```typescript
export class ReportGeneratorService {
  /**
   * Export to CSV format
   */
  public async exportToCSV(report: AuditReport): Promise<string> {
    let csv = 'Extension,Publisher,Risk Level,Risk Score\n';
    
    for (const ext of report.topRisks) {
      csv += `${ext.displayName},${ext.publisher},${ext.riskLevel},${ext.riskScore}\n`;
    }
    
    return csv;
  }
}
```

## Testing

### Manual Testing

1. **Install test extensions**:
   - Extensions with various risk profiles
   - Known safe extensions
   - Extensions with suspicious patterns

2. **Run scans**:
```
1. Scan All Extensions
2. Verify findings accuracy
3. Check risk scores
4. Test UI interactions
```

3. **Test edge cases**:
   - Very large extensions
   - Extensions with no code
   - Builtin extensions
   - Newly installed extensions

### Unit Testing

The project has a comprehensive test suite using Node.js built-in test runner (`node:test`). Tests are in `src/tests/`:

- **findingType.test.ts**: Finding type resolution and counting
- **httpValidation.test.ts**: URL validation, SSRF protection, blocked hosts/protocols
- **reportGenerator.test.ts**: Audit report generation and risk distribution
- **riskAnalyzer.test.ts**: Risk scoring, severity weights, finding type weights, characteristics multiplier, category bonuses, adversarial inputs, scan comparison
- **suppressions.test.ts**: Suppression config parsing, expiry cleanup, upsert
- **treeGrouping.test.ts**: Policy-aware grouping, allowlist/blocklist handling

Run tests:
```bash
npm test
```

Current status: **83 tests across 22 suites, 0 failures**.

Test infrastructure uses `test-setup.js` which preloads `__mocks__/vscode.js` to provide mock VS Code API in the Node.js test runner. Tests use `setConfigOverride()` / `resetConfig()` for setting-dependent scenarios.

## Code Standards

### TypeScript Guidelines

- **Use strict type checking**
- **Avoid `any` type** - use proper types
- **Document public methods** with JSDoc comments
- **Use async/await** instead of promises
- **Handle errors** properly with try/catch

### Naming Conventions

- **Classes**: PascalCase (`ExtensionDiscoveryService`)
- **Methods**: camelCase (`scanExtension`)
- **Constants**: UPPER_SNAKE_CASE (`MAX_DEPTH`)
- **Interfaces**: PascalCase (`ExtensionInfo`)
- **Private members**: prefix with `_` or use TypeScript `private`

### Code Organization

- **One class per file**
- **Group related files in folders**
- **Export public APIs clearly**
- **Keep files under 500 lines**

### Error Handling

```typescript
try {
  // Risky operation
  const result = await someOperation();
} catch (error) {
  console.error('Operation failed:', error);
  vscode.window.showErrorMessage(`Failed: ${error}`);
  // Provide fallback or recovery
}
```

### Logging

```typescript
// Use console for development logging
console.log('Extension discovered:', extensionInfo.id);
console.error('Scan failed:', error);

// Use VSCode notifications for user-facing messages
vscode.window.showInformationMessage('Scan complete');
vscode.window.showWarningMessage('High-risk extension found');
vscode.window.showErrorMessage('Scan failed');
```

## Performance Optimization

### Best Practices

1. **Cache results**: Don't rescan unnecessarily
2. **Limit recursion depth**: Prevent infinite loops
3. **Use async operations**: Don't block UI thread
4. **Batch operations**: Process in chunks
5. **Lazy load**: Initialize only when needed

### Profiling

Use VSCode's built-in profiler:
1. Open debug console
2. Run `console.time('operation')` before operation
3. Run `console.timeEnd('operation')` after
4. Review timing in debug console

## Building and Packaging

### Compile for Production

```bash
npm run compile
```

### Package Extension

```bash
npm install -g @vscode/vsce
vsce package
```

This creates a `.vsix` file that can be:
- Installed locally
- Published to marketplace
- Distributed to users

### Install Packaged Extension

```bash
code --install-extension vscode-security-auditor-0.3.4.vsix
```

## Common Issues

### Extension Not Loading

- Check `out/` folder exists and has compiled .js files
- Verify `package.json` has correct `main` field
- Check console for activation errors

### TypeScript Errors

- Run `npm run compile` to see errors
- Check `tsconfig.json` configuration
- Ensure all imports are correct

### Watch Mode Not Working

- Stop watch task (`Ctrl+C`)
- Restart: `npm run watch`
- Check for TypeScript compilation errors

### Debugging Not Working

- Check `.vscode/launch.json` exists
- Verify `preLaunchTask` is set correctly
- Try `Reload Window` command

## Git Workflow

### Branching Strategy

- `main`: Production-ready code
- `dev`: Development branch
- `feature/*`: New features
- `bugfix/*`: Bug fixes
- `hotfix/*`: Critical fixes

### Commit Messages

```
feat: Add new detection pattern for crypto mining
fix: Resolve race condition in scanner
docs: Update architecture documentation
refactor: Simplify risk calculation logic
test: Add unit tests for risk analyzer
```

### Before Committing

1. **Compile**: `npm run compile`
2. **Lint**: `npm run lint`
3. **Test**: Manual testing
4. **Review changes**: Check diff

## Documentation

### Code Comments

```typescript
/**
 * Scan an extension for security issues
 * 
 * @param extensionInfo - The extension to scan
 * @returns Array of security findings
 * @throws Error if extension cannot be accessed
 */
public async scanExtension(extensionInfo: ExtensionInfo): Promise<SecurityFinding[]> {
  // Implementation
}
```

### Update Documentation

When adding features:
1. Update `README.md` for user-facing changes
2. Update `ARCHITECTURE.md` for technical changes
3. Update `release-notes/CHANGELOG.md` with changes
4. Add JSDoc comments to new methods

## Resources

### VSCode Extension Development

- [Extension API](https://code.visualstudio.com/api)
- [Extension Guidelines](https://code.visualstudio.com/api/references/extension-guidelines)
- [Extension Manifest](https://code.visualstudio.com/api/references/extension-manifest)
- [Contribution Points](https://code.visualstudio.com/api/references/contribution-points)

### TypeScript

- [TypeScript Handbook](https://www.typescriptlang.org/docs/handbook/intro.html)
- [TypeScript Deep Dive](https://basarat.gitbook.io/typescript/)

### Security

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)
- [Common Vulnerabilities](https://cve.mitre.org/)

## Getting Help

- Review existing code and comments
- Check VSCode Extension samples
- Search VSCode API documentation
- Review GitHub issues for similar problems

## Next Steps

After setup:
1. Run the extension in debug mode
2. Scan your own extensions
3. Review the code structure
4. Make a small change and test it
5. Add a new detection pattern
6. Experiment with risk scoring

Happy coding! 🚀

