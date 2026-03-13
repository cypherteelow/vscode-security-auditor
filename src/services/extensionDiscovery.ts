import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { ExtensionInfo } from '../types';
import { logInfo, logError } from '../utils/logger';

/**
 * Service for discovering and enumerating installed VSCode extensions
 */
export class ExtensionDiscoveryService {
  private discoveredExtensions: Map<string, ExtensionInfo> = new Map();

  /**
   * Discover all installed extensions in the workspace
   */
  public async discoverExtensions(): Promise<ExtensionInfo[]> {
    logInfo('Starting extension discovery...');
    this.discoveredExtensions.clear();

    const extensions = vscode.extensions.all;
    const extensionInfos: ExtensionInfo[] = [];

    for (const ext of extensions) {
      try {
        const info = await this.extractExtensionInfo(ext);
        this.discoveredExtensions.set(info.id, info);
        extensionInfos.push(info);
      } catch (error) {
        logError(`Failed to process extension ${ext.id}`, error);
      }
    }

    logInfo(`Discovered ${extensionInfos.length} extensions`);
    return extensionInfos;
  }

  /**
   * Get information about a specific extension
   */
  public async getExtensionInfo(extensionId: string): Promise<ExtensionInfo | undefined> {
    const ext = vscode.extensions.getExtension(extensionId);
    if (!ext) {
      return undefined;
    }

    return this.extractExtensionInfo(ext);
  }

  /**
   * Extract detailed information from an extension
   */
  private async extractExtensionInfo(extension: vscode.Extension<any>): Promise<ExtensionInfo> {
    const packageJSON = extension.packageJSON;
    const extensionPath = extension.extensionPath;

    const info: ExtensionInfo = {
      id: extension.id,
      displayName: packageJSON.displayName || packageJSON.name,
      version: packageJSON.version,
      publisher: packageJSON.publisher,
      description: packageJSON.description || '',
      installPath: extensionPath,
      isBuiltin: extension.id.startsWith('vscode.'),
      packageJSON: packageJSON
    };

    return info;
  }

  /**
   * Get extensions by risk level
   */
  public getExtensionsByRisk(riskLevel: string): ExtensionInfo[] {
    return Array.from(this.discoveredExtensions.values())
      .filter(ext => ext.riskLevel === riskLevel);
  }

  /**
   * Get all discovered extensions
   */
  public getAllExtensions(): ExtensionInfo[] {
    return Array.from(this.discoveredExtensions.values());
  }

  /**
   * Check if extension has specific capabilities
   */
  public async analyzeExtensionCapabilities(extensionInfo: ExtensionInfo): Promise<string[]> {
    const capabilities: string[] = [];
    const packageJSON = extensionInfo.packageJSON;

    // Check for various capabilities based on package.json
    if (packageJSON.contributes) {
      if (packageJSON.contributes.commands) {
        capabilities.push('commands');
      }
      if (packageJSON.contributes.configuration) {
        capabilities.push('configuration');
      }
      if (packageJSON.contributes.views) {
        capabilities.push('custom-views');
      }
      if (packageJSON.contributes.debuggers) {
        capabilities.push('debugger');
      }
      if (packageJSON.contributes.terminal) {
        capabilities.push('terminal');
      }
    }

    // Check activation events
    if (packageJSON.activationEvents) {
      if (packageJSON.activationEvents.includes('*')) {
        capabilities.push('always-active');
      }
      if (packageJSON.activationEvents.some((e: string) => e.startsWith('onFileSystem'))) {
        capabilities.push('filesystem-access');
      }
      if (packageJSON.activationEvents.includes('onStartupFinished')) {
        capabilities.push('startup-activation');
      }
    }

    // Check for network capabilities
    const dependencies = { ...packageJSON.dependencies, ...packageJSON.devDependencies };
    if (dependencies) {
      const networkPackages = ['axios', 'node-fetch', 'request', 'got', 'superagent'];
      if (networkPackages.some(pkg => pkg in dependencies)) {
        capabilities.push('network-access');
      }
    }

    return capabilities;
  }

  /**
   * Get extension metadata including size, file count, etc.
   */
  public async getExtensionMetadata(extensionInfo: ExtensionInfo): Promise<any> {
    const metadata: any = {
      installPath: extensionInfo.installPath,
      fileCount: 0,
      totalSize: 0,
      jsFiles: 0,
      tsFiles: 0,
      nodeModules: false
    };

    try {
      const files = await this.walkDirectory(extensionInfo.installPath);
      metadata.fileCount = files.length;
      metadata.jsFiles = files.filter(f => f.endsWith('.js')).length;
      metadata.tsFiles = files.filter(f => f.endsWith('.ts')).length;
      metadata.nodeModules = fs.existsSync(path.join(extensionInfo.installPath, 'node_modules'));

      // Calculate total size
      for (const file of files) {
        try {
          const stats = fs.statSync(file);
          metadata.totalSize += stats.size;
        } catch (err) {
          // Ignore files we can't stat
        }
      }
    } catch (error) {
      logError(`Failed to get metadata for ${extensionInfo.id}`, error);
    }

    return metadata;
  }

  /**
   * Walk directory recursively to get all files
   */
  private async walkDirectory(dir: string, maxDepth: number = 10, currentDepth: number = 0): Promise<string[]> {
    if (currentDepth > maxDepth) {
      return [];
    }

    const files: string[] = [];
    
    try {
      if (!fs.existsSync(dir)) {
        return files;
      }

      const entries = fs.readdirSync(dir, { withFileTypes: true });
      
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        
        // Skip node_modules and other large directories for performance
        if (entry.isDirectory() && ['node_modules', '.git', 'out', 'dist'].includes(entry.name)) {
          continue;
        }

        if (entry.isFile()) {
          files.push(fullPath);
        } else if (entry.isDirectory()) {
          const subFiles = await this.walkDirectory(fullPath, maxDepth, currentDepth + 1);
          files.push(...subFiles);
        }
      }
    } catch (error) {
      logError(`Error walking directory ${dir}`, error);
    }

    return files;
  }

  /**
   * Get extension installation history
   */
  public getInstallationInfo(extensionInfo: ExtensionInfo): any {
    try {
      const stats = fs.statSync(extensionInfo.installPath);
      return {
        installedDate: stats.birthtime,
        modifiedDate: stats.mtime,
        isBuiltin: extensionInfo.isBuiltin
      };
    } catch (error) {
      return null;
    }
  }

  /**
   * Clear discovered extensions cache
   */
  public clearCache(): void {
    this.discoveredExtensions.clear();
  }
}
