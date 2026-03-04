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
    command: 'vscode-security-auditor.openDashboard',
    title: 'Open Security Dashboard',
    description: 'Focus the Security Auditor sidebar panel',
    icon: 'shield',
    category: 'Navigation'
  },
  {
    command: 'vscode-security-auditor.scanAllExtensions',
    title: 'Scan All Extensions',
    description: 'Perform security scan on all installed extensions',
    icon: 'scanner',
    category: 'Scanning'
  },
  {
    command: 'vscode-security-auditor.showReport',
    title: 'Show Security Report',
    description: 'View the detailed security report for scanned extensions',
    icon: 'document',
    category: 'Reports'
  },
  {
    command: 'vscode-security-auditor.showExecutiveView',
    title: 'Show Executive View',
    description: 'Open a one-page summary for security and leadership reviews',
    icon: 'preview',
    category: 'Reports'
  },
  {
    command: 'vscode-security-auditor.exportExecutiveView',
    title: 'Export Executive View',
    description: 'Save the one-page executive summary as Markdown',
    icon: 'export',
    category: 'Reports'
  },
  {
    command: 'vscode-security-auditor.verifySettings',
    title: 'Verify Settings Effectiveness',
    description: 'Show runtime proof that configuration toggles are affecting scanner behavior',
    icon: 'beaker',
    category: 'Configuration'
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
