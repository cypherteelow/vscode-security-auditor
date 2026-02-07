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
    category: 'Scanning'
  },
  {
    command: 'vscode-security-auditor.scanExtension',
    title: 'Scan Specific Extension',
    description: 'Scan a single extension for security vulnerabilities',
    icon: 'search',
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
    command: 'vscode-security-auditor.exportReport',
    title: 'Export Report',
    description: 'Export security report in JSON, Markdown, or HTML format',
    icon: 'save',
    category: 'Reports'
  },
  {
    command: 'vscode-security-auditor.refreshExtensions',
    title: 'Refresh Extension List',
    description: 'Refresh the list of installed extensions',
    icon: 'refresh',
    category: 'Management'
  },
  {
    command: 'vscode-security-auditor.viewExtensionDetails',
    title: 'View Extension Details',
    description: 'View detailed security information about an extension',
    icon: 'info',
    category: 'Details'
  },
  {
    command: 'vscode-security-auditor.blockExtension',
    title: 'Block Extension',
    description: 'Add an extension to the blocklist',
    icon: 'stop',
    category: 'Policy'
  },
  {
    command: 'vscode-security-auditor.allowExtension',
    title: 'Allow Extension',
    description: 'Add an extension to the allowlist',
    icon: 'pass',
    category: 'Policy'
  },
  {
    command: 'vscode-security-auditor.openSettings',
    title: 'Open Settings',
    description: 'Configure Security Auditor settings and preferences',
    icon: 'settings',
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

  private categories: Map<string, CommandItem[]> = new Map();

  constructor() {
    this.organizeCommandsByCategory();
  }

  private organizeCommandsByCategory(): void {
    this.categories.clear();
    
    for (const cmd of AVAILABLE_COMMANDS) {
      if (!this.categories.has(cmd.category)) {
        this.categories.set(cmd.category, []);
      }
      this.categories.get(cmd.category)!.push(cmd);
    }
  }

  getTreeItem(element: CommandPaletteItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: CommandPaletteItem): Thenable<CommandPaletteItem[]> {
    if (!element) {
      // Root level - show categories
      const categoryItems: CommandPaletteItem[] = [];
      
      this.categories.forEach((commands, category) => {
        const categoryCmd: CommandItem = {
          command: '',
          title: '',
          description: '',
          icon: '',
          category: category
        };
        categoryItems.push(new CommandPaletteItem(categoryCmd, true));
      });

      return Promise.resolve(categoryItems);
    } else {
      // Show commands in category
      const categoryLabel = typeof element.label === 'string' ? element.label : '';
      const commands = this.categories.get(categoryLabel) || [];
      return Promise.resolve(
        commands.map(cmd => new CommandPaletteItem(cmd, false))
      );
    }
  }

  refresh(): void {
    this._onDidChangeTreeData.fire(null);
  }
}
