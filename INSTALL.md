# Installation and Build Instructions

## Quick Installation (End Users)

### From VSCode Marketplace (When Published)

1. Open Visual Studio Code
2. Press `Ctrl+Shift+X` (Windows/Linux) or `Cmd+Shift+X` (Mac)
3. Search for "VSCode Security Auditor"
4. Click "Install"
5. Reload VSCode when prompted

### From VSIX File

If you have the `.vsix` package file:

```bash
code --install-extension vscode-security-auditor-0.1.0.vsix
```

Or through VSCode:
1. Press `Ctrl+Shift+P` (Windows/Linux) or `Cmd+Shift+P` (Mac)
2. Type "Install from VSIX"
3. Select the `.vsix` file
4. Reload VSCode

## Development Setup

### Prerequisites

Ensure you have the following installed:
- **Node.js**: v16.x or higher ([Download](https://nodejs.org/))
- **npm**: v8.x or higher (comes with Node.js)
- **Visual Studio Code**: Latest version ([Download](https://code.visualstudio.com/))
- **Git**: For version control ([Download](https://git-scm.com/))

Verify installations:
```bash
node --version   # Should show v16.x or higher
npm --version    # Should show v8.x or higher
code --version   # Should show VSCode version
git --version    # Should show git version
```

### Step 1: Clone or Navigate to Project

```bash
cd "c:\work\VSCode Security Auditor Extension"
```

### Step 2: Install Dependencies

```bash
npm install
```

This installs all required packages listed in `package.json`:
- TypeScript compiler
- VSCode extension types
- ESLint for code quality
- Other development dependencies

Expected output:
```
added 150 packages, and audited 151 packages in 45s
```

### Step 3: Compile TypeScript

Compile the TypeScript source code to JavaScript:

```bash
npm run compile
```

This creates the `out/` directory with compiled JavaScript files.

Expected output:
```
> vscode-security-auditor@0.1.0 compile
> tsc -p ./
```

### Step 4: Open in VSCode

```bash
code .
```

This opens the project in Visual Studio Code.

## Running the Extension (Development)

### Method 1: Using F5 (Recommended)

1. Open the project in VSCode
2. Press `F5` (or click `Run > Start Debugging`)
3. A new "Extension Development Host" window opens
4. The extension is loaded in this window
5. Test the extension commands:
   - Press `Ctrl+Shift+P`
   - Type "Security Auditor"
   - Select any command

### Method 2: Using Run Menu

1. Go to `Run > Start Debugging`
2. Or click the "Run and Debug" icon in the sidebar
3. Select "Run Extension" from the dropdown
4. Click the green play button

### Development Workflow

**Auto-compile on save**:
```bash
npm run watch
```

This runs TypeScript compiler in watch mode. Any changes to `.ts` files automatically trigger recompilation.

**Making changes**:
1. Edit source files in `src/`
2. Save the file (auto-compiles if watch mode is running)
3. In the Extension Development Host window:
   - Press `Ctrl+R` (Windows/Linux) or `Cmd+R` (Mac)
   - Or click the reload button in the debug toolbar
4. Test your changes

## Building for Production

### Step 1: Install VSCE

VSCE (Visual Studio Code Extensions) is the CLI tool for packaging extensions:

```bash
npm install -g @vscode/vsce
```

Verify installation:
```bash
vsce --version
```

### Step 2: Clean Build

```bash
# Remove old compiled files
rm -rf out
# Or on Windows:
# rmdir /s /q out

# Compile fresh
npm run compile
```

### Step 3: Package Extension

```bash
vsce package
```

This creates a `.vsix` file (e.g., `vscode-security-auditor-0.1.0.vsix`) in the project root.

Expected output:
```
Executing prepublish script 'npm run vscode:prepublish'...
...
DONE  Packaged: c:\work\VSCode Security Auditor Extension\vscode-security-auditor-0.1.0.vsix (150 files, 1.2MB)
```

### Step 4: Test the Package

Install the packaged extension:

```bash
code --install-extension vscode-security-auditor-0.1.0.vsix
```

Or:
1. Open VSCode
2. Press `Ctrl+Shift+P`
3. Type "Install from VSIX"
4. Select the `.vsix` file

## Publishing to Marketplace

### Prerequisites

1. **Create Publisher Account**:
   - Visit [Visual Studio Marketplace](https://marketplace.visualstudio.com/manage)
   - Sign in with Microsoft account
   - Create a publisher (choose a unique ID)

2. **Get Personal Access Token**:
   - Go to [Azure DevOps](https://dev.azure.com/)
   - Create a Personal Access Token with "Marketplace" permissions

### Publish

```bash
# Login (first time only)
vsce login your-publisher-id

# Publish extension
vsce publish
```

Or publish specific version:
```bash
vsce publish major  # 0.1.0 -> 1.0.0
vsce publish minor  # 0.1.0 -> 0.2.0
vsce publish patch  # 0.1.0 -> 0.1.1
```

## Troubleshooting

### Issue: "npm install" fails

**Solution**:
- Check Node.js version: `node --version`
- Clear npm cache: `npm cache clean --force`
- Delete `node_modules` and retry: `rm -rf node_modules && npm install`
- Check internet connection
- Try using npm registry: `npm config set registry https://registry.npmjs.org/`

### Issue: TypeScript compilation errors

**Solution**:
- Check TypeScript version: `npx tsc --version`
- Verify `tsconfig.json` is correct
- Check for missing type definitions
- Run: `npm run compile` and read error messages
- Fix errors in source files

### Issue: Extension doesn't load in debug mode

**Solution**:
- Check that compilation succeeded (check `out/` directory exists)
- Verify `package.json` has correct `main` field pointing to `./out/extension.js`
- Check debug console for errors
- Try reloading the Extension Development Host window
- Restart VSCode and try again

### Issue: "Cannot find module" errors

**Solution**:
- Run `npm install` to restore dependencies
- Check import statements are correct
- Verify file paths are correct
- Ensure compiled JavaScript exists in `out/` directory

### Issue: Watch mode not working

**Solution**:
- Stop watch task: `Ctrl+C`
- Clear compiled output: `rm -rf out`
- Restart watch: `npm run watch`
- Check for TypeScript errors
- Verify file watchers limit (Linux): `echo fs.inotify.max_user_watches=524288 | sudo tee -a /etc/sysctl.conf`

### Issue: VSCE packaging fails

**Solution**:
- Ensure all required files are present
- Check `.vscodeignore` isn't excluding necessary files
- Verify `package.json` is valid JSON
- Run `npm run compile` first
- Check for errors in `README.md` (must not have broken links)
- Ensure `package.json` has all required fields

## Project Structure After Build

```
VSCode Security Auditor Extension/
├── out/                          # Compiled JavaScript (generated)
│   ├── config/
│   ├── services/
│   ├── ui/
│   ├── utils/
│   ├── extension.js              # Main entry point (compiled)
│   └── types.js
├── node_modules/                 # Dependencies (generated)
├── src/                          # Source TypeScript
├── .vscode/
├── Docs/
├── package.json
├── tsconfig.json
└── vscode-security-auditor-0.1.0.vsix  # Packaged extension (generated)
```

## Updating Dependencies

Check for outdated packages:
```bash
npm outdated
```

Update all dependencies:
```bash
npm update
```

Update specific package:
```bash
npm update <package-name>
```

Update to latest versions (careful!):
```bash
npm install <package-name>@latest
```

## Clean Rebuild

If you encounter issues, try a clean rebuild:

```bash
# Remove generated files
rm -rf out
rm -rf node_modules
rm package-lock.json

# Or on Windows:
# rmdir /s /q out
# rmdir /s /q node_modules
# del package-lock.json

# Reinstall and rebuild
npm install
npm run compile
```

## Running Tests (When Implemented)

```bash
npm test
```

This will:
1. Compile the test files
2. Launch VSCode Extension Test Runner
3. Run all tests
4. Display results

## Continuous Integration

For CI/CD pipelines (GitHub Actions, Azure DevOps, etc.):

```yaml
# Example: .github/workflows/build.yml
name: Build and Test

on: [push, pull_request]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      
      - name: Setup Node.js
        uses: actions/setup-node@v2
        with:
          node-version: '16'
      
      - name: Install dependencies
        run: npm install
      
      - name: Compile
        run: npm run compile
      
      - name: Lint
        run: npm run lint
      
      - name: Package
        run: |
          npm install -g @vscode/vsce
          vsce package
      
      - name: Upload artifact
        uses: actions/upload-artifact@v2
        with:
          name: extension
          path: '*.vsix'
```

## Getting Help

- Review error messages carefully
- Check the [Development Guide](Docs/DEVELOPMENT.md)
- Review [VSCode Extension API](https://code.visualstudio.com/api)
- Search for similar issues on Stack Overflow
- Check VSCode extension samples

## Next Steps

After successful installation:
1. Review the [User Guide](Docs/USER_GUIDE.md)
2. Read the [Architecture documentation](Docs/ARCHITECTURE.md)
3. Check [Usage Examples](Docs/USAGE_EXAMPLES.md)
4. Start developing or using the extension

---

**Note**: This extension requires VSCode version 1.85.0 or higher. Check your VSCode version: `Help > About`
