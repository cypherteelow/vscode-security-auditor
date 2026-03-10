import * as vscode from 'vscode';

export interface CommandItem {
  command: string;
  title: string;
  description: string;
  icon: string;
  category: string;
}

const AVAILABLE_COMMANDS: CommandItem[] = [
  {
    command: 'vscode-security-auditor.scanAllExtensions',
    title: 'Scan All Extensions',
    description: 'Perform security scan on all installed extensions',
    icon: 'scanner',
    category: 'Quick Actions'
  },
  {
    command: 'vscode-security-auditor.scanExtension',
    title: 'Scan Specific Extension',
    description: 'Choose one extension and run a targeted security scan',
    icon: 'target',
    category: 'Quick Actions'
  },
  {
    command: 'vscode-security-auditor.showReport',
    title: 'View Report (All Extensions)',
    description: 'Open the full security report covering all scanned extensions',
    icon: 'document',
    category: 'Quick Actions'
  },
  {
    command: 'vscode-security-auditor.showExtensionReport',
    title: 'View Report (Specific Extension)',
    description: 'Pick one scanned extension and open its detailed report',
    icon: 'file-code',
    category: 'Quick Actions'
  },
  {
    command: 'vscode-security-auditor.openSettings',
    title: 'Open Security Settings',
    description: 'Open extension settings for policy and scanner configuration',
    icon: 'gear',
    category: 'Quick Actions'
  },
  {
    command: 'vscode-security-auditor.showTrendView',
    title: 'Show Trend View',
    description: 'View risk movement and deltas since previous scans',
    icon: 'graph',
    category: 'Quick Actions'
  },
  {
    command: 'vscode-security-auditor.suppressFinding',
    title: 'Suppress Finding (Timed)',
    description: 'Suppress a finding ID for one extension with an expiration window',
    icon: 'mute',
    category: 'Quick Actions'
  },
  {
    command: 'vscode-security-auditor.openAbout',
    title: 'About BEYLIM',
    description: 'Open BEYLIM website and product information',
    icon: 'globe',
    category: 'Quick Actions'
  }
];

export class CommandPaletteItem extends vscode.TreeItem {
  constructor(
    public readonly commandItem: CommandItem,
    public readonly isCategory: boolean = false
  ) {
    super(
      isCategory ? commandItem.category : commandItem.title,
      isCategory ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.None
    );

    if (!isCategory) {
      this.description = commandItem.description;
      this.tooltip = new vscode.MarkdownString(
        `**${commandItem.title}**\n\n${commandItem.description}`
      );
      this.iconPath = new vscode.ThemeIcon(commandItem.icon);
      this.command = {
        command: commandItem.command,
        title: commandItem.title,
        arguments: []
      };
    } else {
      this.iconPath = new vscode.ThemeIcon('folder');
      this.contextValue = 'category';
    }
  }
}

export class CommandPaletteProvider implements vscode.TreeDataProvider<CommandPaletteItem> {
  private _onDidChangeTreeData = new vscode.EventEmitter<CommandPaletteItem | undefined | null | void>();
  readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  constructor() {}

  getTreeItem(element: CommandPaletteItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: CommandPaletteItem): Thenable<CommandPaletteItem[]> {
    if (!element) {
      // Root level - show direct actions for one-click access
      return Promise.resolve(
        AVAILABLE_COMMANDS.map(cmd => new CommandPaletteItem(cmd, false))
      );
    } else {
      return Promise.resolve([]);
    }
  }

  refresh(): void {
    this._onDidChangeTreeData.fire(null);
  }
}
