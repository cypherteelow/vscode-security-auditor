import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { BundleStats, ExtensionInfo, ExtensionProvenance } from '../types';
import { logInfo, logError } from '../utils/logger';

interface ExtensionsJsonEntry {
  identifier?: { id?: string };
  version?: string;
  relativeLocation?: string;
  location?: { path?: string };
  metadata?: {
    source?: string;
    installedTimestamp?: number;
    isPreReleaseVersion?: boolean;
    preRelease?: boolean;
    publisherDisplayName?: string;
    isBuiltin?: boolean;
    pinned?: boolean;
  };
}

const NATIVE_EXTENSIONS = new Set(['.node']);
const EXECUTABLE_EXTENSIONS = new Set(['.exe', '.dll', '.so', '.dylib', '.msi', '.scr', '.com']);
const SCRIPT_EXTENSIONS = new Set(['.ps1', '.psm1', '.sh', '.bash', '.zsh', '.bat', '.cmd', '.vbs', '.wsf', '.jar']);
const SKIP_DIRS = new Set(['node_modules', '.git', '.vscode-test', 'coverage']);

/**
 * Discovers installed extensions and enriches them with provenance (Marketplace vs sideloaded),
 * install time, entry point and bundle statistics.
 */
export class ExtensionDiscoveryService {
  private discoveredExtensions: Map<string, ExtensionInfo> = new Map();
  private extensionsJsonCache: { dir: string; loadedAt: number; entries: Map<string, ExtensionsJsonEntry> } | undefined;

  public async discoverExtensions(): Promise<ExtensionInfo[]> {
    logInfo('Starting extension discovery...');
    this.discoveredExtensions.clear();

    const extensionInfos: ExtensionInfo[] = [];
    for (const ext of vscode.extensions.all) {
      try {
        const info = this.extractExtensionInfo(ext);
        this.discoveredExtensions.set(info.id, info);
        extensionInfos.push(info);
      } catch (error) {
        logError(`Failed to process extension ${ext.id}`, error);
      }
    }

    logInfo(`Discovered ${extensionInfos.length} extensions`);
    return extensionInfos;
  }

  public async getExtensionInfo(extensionId: string): Promise<ExtensionInfo | undefined> {
    const ext = vscode.extensions.getExtension(extensionId);
    if (!ext) {
      return undefined;
    }
    return this.extractExtensionInfo(ext);
  }

  public getAllExtensions(): ExtensionInfo[] {
    return Array.from(this.discoveredExtensions.values());
  }

  public clearCache(): void {
    this.discoveredExtensions.clear();
    this.extensionsJsonCache = undefined;
  }

  private extractExtensionInfo(extension: vscode.Extension<unknown>): ExtensionInfo {
    const packageJSON = (extension.packageJSON || {}) as ExtensionInfo['packageJSON'];
    const extensionPath = extension.extensionPath;
    const isBuiltin = extension.id.startsWith('vscode.') || this.isBuiltinPath(extensionPath);
    const metadata = this.lookupExtensionsJson(extensionPath, extension.id);
    const legacyMetadata = (packageJSON as { __metadata?: Record<string, unknown> }).__metadata || {};

    let provenance: ExtensionProvenance = 'unknown';
    if (isBuiltin) {
      provenance = 'builtin';
    } else if (metadata?.metadata?.source === 'gallery') {
      provenance = 'gallery';
    } else if (metadata?.metadata?.source === 'vsix') {
      provenance = 'vsix';
    } else if (typeof legacyMetadata.id === 'string' || typeof legacyMetadata.publisherId === 'string') {
      provenance = 'gallery';
    } else if (metadata) {
      provenance = 'vsix';
    }

    const installedAt = typeof metadata?.metadata?.installedTimestamp === 'number'
      ? metadata.metadata.installedTimestamp
      : typeof legacyMetadata.installedTimestamp === 'number'
        ? (legacyMetadata.installedTimestamp as number)
        : this.getDirectoryTimestamp(extensionPath);

    const info: ExtensionInfo = {
      id: extension.id,
      displayName: String(packageJSON.displayName || packageJSON.name || extension.id),
      version: String(packageJSON.version || '0.0.0'),
      publisher: String(packageJSON.publisher || extension.id.split('.')[0] || ''),
      publisherDisplayName: metadata?.metadata?.publisherDisplayName || (legacyMetadata.publisherDisplayName as string | undefined),
      description: String(packageJSON.description || ''),
      installPath: extensionPath,
      isBuiltin,
      packageJSON,
      provenance,
      installedAt,
      isPreRelease: Boolean(metadata?.metadata?.isPreReleaseVersion || metadata?.metadata?.preRelease || legacyMetadata.isPreReleaseVersion),
      mainEntry: this.resolveMainEntry(extensionPath, packageJSON)
    };

    return info;
  }

  private isBuiltinPath(extensionPath: string): boolean {
    const normalized = extensionPath.replace(/\\/g, '/').toLowerCase();
    return /\/resources\/app\/extensions\//.test(normalized) || normalized.includes(vscode.env.appRoot.replace(/\\/g, '/').toLowerCase() + '/extensions/');
  }

  private resolveMainEntry(extensionPath: string, packageJSON: ExtensionInfo['packageJSON']): string | undefined {
    const main = typeof packageJSON.main === 'string' ? packageJSON.main : typeof packageJSON.browser === 'string' ? packageJSON.browser : undefined;
    if (!main) {
      return undefined;
    }
    const candidates = [main, `${main}.js`, path.join(main, 'index.js')];
    for (const candidate of candidates) {
      const full = path.resolve(extensionPath, candidate);
      try {
        if (fs.statSync(full).isFile()) {
          return path.relative(extensionPath, full);
        }
      } catch {
        // try next candidate
      }
    }
    return main;
  }

  private lookupExtensionsJson(extensionPath: string, extensionId: string): ExtensionsJsonEntry | undefined {
    const dir = path.dirname(extensionPath);
    const file = path.join(dir, 'extensions.json');

    if (!this.extensionsJsonCache || this.extensionsJsonCache.dir !== dir || Date.now() - this.extensionsJsonCache.loadedAt > 60000) {
      const entries = new Map<string, ExtensionsJsonEntry>();
      try {
        if (fs.existsSync(file)) {
          const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
          if (Array.isArray(raw)) {
            for (const entry of raw as ExtensionsJsonEntry[]) {
              const id = entry?.identifier?.id;
              if (typeof id === 'string') {
                const relative = entry.relativeLocation || '';
                entries.set(`${id.toLowerCase()}|${relative.toLowerCase()}`, entry);
                if (!entries.has(id.toLowerCase())) {
                  entries.set(id.toLowerCase(), entry);
                }
              }
            }
          }
        }
      } catch (error) {
        logError(`Failed to read ${file}`, error);
      }
      this.extensionsJsonCache = { dir, loadedAt: Date.now(), entries };
    }

    const relative = path.basename(extensionPath).toLowerCase();
    return this.extensionsJsonCache.entries.get(`${extensionId.toLowerCase()}|${relative}`)
      || this.extensionsJsonCache.entries.get(extensionId.toLowerCase());
  }

  private getDirectoryTimestamp(dir: string): number | undefined {
    try {
      const stats = fs.statSync(dir);
      return Math.floor(stats.birthtimeMs || stats.mtimeMs);
    } catch {
      return undefined;
    }
  }

  /**
   * Walks the install directory (excluding node_modules) and records file counts, size, native
   * binaries, executables and scripts. Used by the scanner for capability findings.
   */
  public collectBundleStats(extensionInfo: ExtensionInfo, maxFiles: number = 20000): BundleStats {
    const stats: BundleStats = {
      totalFiles: 0,
      scannedFiles: 0,
      skippedFiles: 0,
      totalBytes: 0,
      nativeBinaries: [],
      executables: [],
      scripts: [],
      bundlerDetected: false,
      hasNodeModules: false
    };

    const root = extensionInfo.installPath;
    const queue: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];

    while (queue.length > 0 && stats.totalFiles < maxFiles) {
      const current = queue.shift();
      if (!current) { break; }
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(current.dir, { withFileTypes: true });
      } catch {
        continue;
      }

      for (const entry of entries) {
        const full = path.join(current.dir, entry.name);
        if (entry.isDirectory()) {
          if (entry.name === 'node_modules') {
            stats.hasNodeModules = true;
            continue;
          }
          if (SKIP_DIRS.has(entry.name) || current.depth >= 12) {
            continue;
          }
          queue.push({ dir: full, depth: current.depth + 1 });
          continue;
        }
        if (!entry.isFile()) {
          continue;
        }

        stats.totalFiles += 1;
        try {
          stats.totalBytes += fs.statSync(full).size;
        } catch {
          // ignore unreadable file
        }

        const ext = path.extname(entry.name).toLowerCase();
        const relative = path.relative(root, full).replace(/\\/g, '/');
        if (NATIVE_EXTENSIONS.has(ext)) {
          stats.nativeBinaries.push(relative);
        } else if (EXECUTABLE_EXTENSIONS.has(ext)) {
          stats.executables.push(relative);
        } else if (SCRIPT_EXTENSIONS.has(ext)) {
          stats.scripts.push(relative);
        }
      }
    }

    return stats;
  }
}
