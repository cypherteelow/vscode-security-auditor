// Minimal vscode module mock for unit tests run outside the extension host.
// Supports per-test config overrides via setConfigOverride / resetConfig.

let _configOverrides = {};

const workspace = {
  getConfiguration: (section) => ({
    get: (key, defaultValue) => {
      const fullKey = `${section}.${key}`;
      if (fullKey in _configOverrides) {
        return _configOverrides[fullKey];
      }
      return defaultValue;
    },
    has: (key) => `${section}.${key}` in _configOverrides,
    inspect: () => undefined,
    update: () => Promise.resolve()
  }),
  workspaceFolders: []
};

const Uri = {
  file: (p) => ({ fsPath: p, scheme: 'file', path: p }),
  parse: (str) => ({ fsPath: str, scheme: 'file', path: str })
};

const window = {
  showSaveDialog: () => Promise.resolve(undefined),
  showInformationMessage: () => Promise.resolve(undefined),
  showErrorMessage: () => Promise.resolve(undefined),
  showWarningMessage: () => Promise.resolve(undefined),
  createOutputChannel: () => ({
    appendLine: () => {},
    append: () => {},
    show: () => {},
    dispose: () => {}
  })
};

/** Set a config override for tests. Key format: "section.key" */
function setConfigOverride(key, value) {
  _configOverrides[key] = value;
}

/** Clear all config overrides between tests. */
function resetConfig() {
  _configOverrides = {};
}

module.exports = { workspace, Uri, window, setConfigOverride, resetConfig };
