// Preload script: intercepts require('vscode') and redirects to the mock.
const Module = require('node:module');
const path = require('node:path');

const originalResolve = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
  if (request === 'vscode') {
    return path.join(__dirname, '__mocks__', 'vscode.js');
  }
  return originalResolve.call(this, request, parent, isMain, options);
};
