import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { computeTrustTier, detectImpersonation, getTrustAssessment, getTrustedPublisherMatch } from '../utils/trustProfiles';
import { ExtensionInfo } from '../types';

function ext(id: string, displayName: string, extra: Partial<ExtensionInfo> = {}): ExtensionInfo {
  const [publisher, name] = id.split('.');
  return { id, displayName, version: '1.0.0', publisher, description: '', installPath: '/tmp', isBuiltin: false, packageJSON: { name, publisher }, ...extra };
}

describe('trusted publisher matching', () => {
  test('matches exact ids case-insensitively', () => {
    assert.equal(getTrustedPublisherMatch('Microsoft'), 'microsoft');
    assert.equal(getTrustedPublisherMatch('ms-python'), 'ms-python');
  });

  test('does not match look-alikes or substrings', () => {
    assert.equal(getTrustedPublisherMatch('microsoft-tools'), undefined);
    assert.equal(getTrustedPublisherMatch('notmicrosoft'), undefined);
    assert.equal(getTrustedPublisherMatch(''), undefined);
  });
});

describe('trust tiers', () => {
  test('built-in beats everything', () => {
    assert.equal(computeTrustTier(ext('vscode.git', 'Git', { isBuiltin: true })), 'builtin');
  });

  test('verified publisher with large install base is verified-established', () => {
    const tier = computeTrustTier(ext('esbenp2.prettier', 'Prettier Fork'), { source: 'vscode-marketplace', marketplaceFound: true, publisherVerified: true, installs: 250_000, sentiment: 'positive', summary: '' });
    assert.equal(tier, 'verified-established');
    assert.equal(getTrustAssessment(ext('esbenp2.prettier', 'Prettier Fork', { trustTier: tier })).source, 'verified-publisher');
  });

  test('unlisted and unknown are distinguished', () => {
    assert.equal(computeTrustTier(ext('x.y', 'Y'), { source: 'vscode-marketplace', marketplaceFound: false, sentiment: 'caution', summary: '' }), 'unlisted');
    assert.equal(computeTrustTier(ext('x.y', 'Y')), 'unknown');
  });
});

describe('impersonation detection', () => {
  test('same display name from a different publisher', () => {
    const match = detectImpersonation(ext('evil-corp.python', 'Python'));
    assert.equal(match?.genuineId, 'ms-python.python');
    assert.equal(match?.reason, 'same-display-name');
  });

  test('typosquatted display name', () => {
    const match = detectImpersonation(ext('someone.prettier-vscode', 'Prettierr'));
    assert.equal(match?.genuineId, 'esbenp.prettier-vscode');
  });

  test('the genuine publisher is never flagged', () => {
    assert.equal(detectImpersonation(ext('ms-python.python', 'Python')), undefined);
    assert.equal(detectImpersonation(ext('esbenp.prettier-vscode', 'Prettier - Code formatter')), undefined);
  });

  test('unrelated names are not flagged', () => {
    assert.equal(detectImpersonation(ext('acme.widget-tools', 'Widget Tools')), undefined);
  });
});
