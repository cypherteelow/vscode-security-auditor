// Bundles the extension host entry point into dist/extension.js so the VSIX
// carries its runtime dependencies (semver) without shipping node_modules.
const esbuild = require('esbuild');
const production = process.argv.includes('--production');
esbuild.build({
  entryPoints: ['src/extension.ts'],
  bundle: true,
  platform: 'node',
  target: 'node18',
  format: 'cjs',
  outfile: 'dist/extension.js',
  external: ['vscode'],
  sourcemap: !production,
  minify: false,
  logLevel: 'info'
}).catch(() => process.exit(1));
